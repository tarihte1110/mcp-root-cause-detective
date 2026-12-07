"""Çoklu format log ayrıştırıcı (Log Normalizer & Metadata Extractor).

Bu modül düz metin, JSON/JSONL, Nginx/Apache, PostgreSQL, Syslog ve çok satırlı
stack trace çıktılarını standart bir `LogEntry` veri yapısına dönüştürür.

Temel sorumluluklar:
1. Tüm zaman damgalarını timezone-aware UTC formatına çevirmek (naive/aware çakışmasını önler).
2. JSON (Pino, OpenTelemetry, Logstash, iç içe attributes/context), Nginx/Apache access,
   PostgreSQL ve düz metin logları format eklentileriyle ayrıştırmak.
3. Dağıtık izleme ve korelasyon alanlarını (`trace_id`, `request_id`, `span_id`, `user_id`,
   `http_status`, `latency_ms`) otomatik çıkarmak.
4. Çok satırlı hata izlerini (stack trace'ler ve Postgres `DETAIL`/`STATEMENT`) katlamak.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from dateutil import parser as date_parser


@dataclass
class LogEntry:
    """Ayrıştırılmış ve yapılandırılmış tek bir log kaydını temsil eder.

    Attributes:
        timestamp: UTC olarak normalize edilmiş zaman damgası (yoksa None).
        source: Logun geldiği kaynak adı (örn. 'app.log', 'docker:api').
        level: Standart seviye ('DEBUG', 'INFO', 'WARN', 'ERROR', 'CRITICAL', 'UNKNOWN').
        message: Ana log mesajı (özetlenmiş/temizlenmiş metin).
        raw: Logun birleştirilmiş ham metni (çok satırlıysa tüm blok).
        stacktrace: Ana kayda bağlı çok satırlı hata izi veya Postgres detay satırları.
        line_number: Kaynak dosya/metin içindeki 1-tabanlı başlangıç satır numarası.
        trace_id: Dağıtık izleme kimliği (OpenTelemetry / W3C traceparent vb.).
        request_id: İstek veya korelasyon kimliği (`request_id`, `correlation_id`).
        span_id: İlgili alt işlem (span) kimliği.
        user_id: Kayıtta tespit edilen kullanıcı kimliği.
        http_status: Access veya HTTP istemci logundan çıkarılan durum kodu (örn. 502).
        latency_ms: İşlem gecikmesi (milisaniye cinsinden).
        format_hint: Algılanan log formatı ('json', 'nginx_access', 'postgres', 'syslog' vb.).
        cluster_signature: Korelasyon sırasında atanan Drain küme kimliği.
    """

    timestamp: Optional[datetime]
    source: str
    level: str
    message: str
    raw: str
    stacktrace: str = ""
    line_number: Optional[int] = None
    trace_id: Optional[str] = None
    request_id: Optional[str] = None
    span_id: Optional[str] = None
    user_id: Optional[str] = None
    http_status: Optional[int] = None
    latency_ms: Optional[float] = None
    format_hint: str = "plaintext"
    cluster_signature: Optional[str] = None


# ---------------------------------------------------------------------------
# Zaman Damgası, Seviye ve Format Regex Desenleri
# ---------------------------------------------------------------------------

ISO_TIMESTAMP_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

# Docker/Go/Rust loglarında 9 haneli nanosaniye bulunur; Python datetime en fazla 6 hane destekler.
NANOSECOND_FRACTION_REGEX = re.compile(r"([.,]\d{6})\d+")

# Nginx / Apache Common Log Format zaman damgası: 03/Dec/2026:03:00:11 +0000
CLF_TIMESTAMP_REGEX = re.compile(
    r"\[?(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]?"
)

# Syslog (RFC 3164) kısa tarih formatı: Dec  3 03:00:11
SYSLOG_TIMESTAMP_REGEX = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b")

# Go glog / klog (Kubernetes): E1203 03:00:12.345678 1234 main.go:42] mesaj
GLOG_REGEX = re.compile(
    r"^(?P<lvl>[IWEF])(?P<mo>\d{2})(?P<d>\d{2})\s+(?P<t>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\d+\s+\S+:\d+\]"
)
GLOG_LEVELS = {"I": "INFO", "W": "WARN", "E": "ERROR", "F": "FATAL"}

# Satır başındaki epoch zaman damgası (Loki / Promtail dışa aktarımı): 1764730812345678901 ...
LEADING_EPOCH_REGEX = re.compile(r"^(\d{10,19})(?:\s|$)")

# Bilinen log seviyesi anahtar kelimeleri
LEVEL_REGEX = re.compile(
    r"\b(TRACE|DEBUG|INFO|WARN|WARNING|ERR|ERROR|SEVERE|CRITICAL|FATAL|PANIC|EMERG|ALERT|EXCEPTION)\b",
    re.IGNORECASE,
)

# HTTP access loglarda yöntem, yol ve durum kodunu yakalar: "POST /checkout HTTP/1.1" 502
NGINX_ACCESS_REGEX = re.compile(
    r'"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?P<path>\S+)\s+HTTP/\d(?:\.\d)?"\s+'
    r"(?P<status>\d{3})\b"
)

# Genel HTTP durum kodu yakalayıcı (düz metin loglar için)
HTTP_STATUS_REGEX = re.compile(
    r"(?:"
    r'\bHTTP/\d(?:\.\d)?"\s+(?P<s1>[1-5]\d{2})\b'
    r"|\bHTTP\s+(?P<s2>[1-5]\d{2})\b"
    r"|\bstatus(?:_code)?\s*[=:]\s*(?P<s3>[1-5]\d{2})\b"
    r")",
    re.IGNORECASE,
)

# PostgreSQL standart log satırı: ... [9482] ERROR:  deadlock detected
POSTGRES_LINE_REGEX = re.compile(
    r"\[\d+\]\s+(?P<pg_level>LOG|INFO|NOTICE|WARNING|ERROR|FATAL|PANIC|DETAIL|HINT|CONTEXT|STATEMENT)\s*:\s*(?P<pg_msg>.+)$"
)
POSTGRES_CONTINUATION_TAGS = {"DETAIL", "HINT", "CONTEXT", "STATEMENT"}

# ---------------------------------------------------------------------------
# Yapısal Alan Çıkarıcı Regex'ler (Trace ID, Request ID, Latency, User ID)
# ---------------------------------------------------------------------------

# W3C traceparent başlığı: 00-<32hex trace_id>-<16hex span_id>-<flags>
TRACEPARENT_REGEX = re.compile(
    r"\btraceparent\s*[=:]\s*[\"']?00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}[\"']?",
    re.IGNORECASE,
)

TRACE_ID_REGEX = re.compile(
    r"\b(?:trace_?id|x-trace-id|otel_trace_id)\s*[=:]\s*[\"']?([A-Za-z0-9._-]{6,64})[\"']?",
    re.IGNORECASE,
)

REQUEST_ID_REGEX = re.compile(
    r"\b(?:request_?id|req_?id|correlation_?id|x-request-id|x-correlation-id)\s*[=:]\s*[\"']?([A-Za-z0-9._-]{4,64})[\"']?",
    re.IGNORECASE,
)

SPAN_ID_REGEX = re.compile(
    r"\b(?:span_?id)\s*[=:]\s*[\"']?([A-Za-z0-9._-]{4,32})[\"']?",
    re.IGNORECASE,
)

USER_ID_REGEX = re.compile(
    r"\b(?:user_?id|uid)\s*[=:]\s*[\"']?([A-Za-z0-9._-]{1,64})[\"']?",
    re.IGNORECASE,
)

# Gecikme süresi yakalayıcı: latency=120ms, duration_ms=45.5, rt=0.452, took 1.2s, " 240ms"
LATENCY_KV_REGEX = re.compile(
    r"\b(?:latency(?:_ms)?|duration(?:_ms)?|elapsed(?:_ms)?|response_time|rt)\s*[=:]\s*(\d+(?:\.\d+)?)\s*(ms|s)?\b",
    re.IGNORECASE,
)
LATENCY_INLINE_MS_REGEX = re.compile(r"\b(?:took\s+)?(\d+(?:\.\d+)?)\s*ms\b", re.IGNORECASE)

# Çok satırlı stack trace devam satırlarını tanımak için kullanılan desenler
STACKTRACE_START_REGEX = re.compile(
    r"^(?:"
    r"Traceback \(most recent call last\):"
    r"|During handling of the above exception, another exception occurred:"
    r"|The above exception was the direct cause of the following exception:"
    r"|Caused by:"
    r"|goroutine \d+"
    r"|--- End of stack trace"
    r")",
    re.IGNORECASE,
)
INDENTED_LINE_REGEX = re.compile(r"^(?:\s{2,}|\t+)\S")
EXCEPTION_TAIL_REGEX = re.compile(
    r"^(?:[A-Za-z_][\w.]*(?:Error|Exception|Fault|Failure|Panic|Interrupt))\s*:"
)

NUMERIC_LEVEL_MAP: Dict[int, str] = {
    10: "DEBUG",
    20: "DEBUG",
    30: "INFO",
    40: "WARN",
    50: "ERROR",
    60: "CRITICAL",
}

LEVEL_ALIASES: Dict[str, str] = {
    "TRACE": "DEBUG",
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "LOG": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERR": "ERROR",
    "ERROR": "ERROR",
    "SEVERE": "ERROR",
    "EXCEPTION": "ERROR",
    "CRITICAL": "CRITICAL",
    "FATAL": "CRITICAL",
    "PANIC": "CRITICAL",
    "EMERG": "CRITICAL",
    "ALERT": "CRITICAL",
}


def normalize_to_utc(dt: datetime, assume_naive_tz: timezone = timezone.utc) -> datetime:
    """Bir `datetime` nesnesini güvenli biçimde timezone-aware UTC formatına çevirir."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=assume_naive_tz).astimezone(timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_level(
    raw_level: Any,
    message: str = "",
    http_status: Optional[int] = None,
) -> str:
    """Metin/sayısal log seviyesini normalize eder ve HTTP 4xx/5xx durumunu yansıtır."""
    level = "INFO"

    if isinstance(raw_level, (int, float)) and not isinstance(raw_level, bool):
        level = NUMERIC_LEVEL_MAP.get(int(raw_level), "INFO")
    elif isinstance(raw_level, str) and raw_level.strip():
        cleaned = raw_level.strip().upper()
        if cleaned.isdigit():
            level = NUMERIC_LEVEL_MAP.get(int(cleaned), "INFO")
        else:
            level = LEVEL_ALIASES.get(cleaned, cleaned)

    # HTTP durum kodu varsa seviye yükseltmesi uygula (5xx -> ERROR, 4xx -> WARN)
    detected_status = http_status
    if detected_status is None and message:
        status_match = HTTP_STATUS_REGEX.search(message)
        if status_match:
            val = status_match.group("s1") or status_match.group("s2") or status_match.group("s3")
            detected_status = int(val)

    if detected_status is not None and level in {"DEBUG", "INFO"}:
        if detected_status >= 500:
            level = "ERROR"
        elif 400 <= detected_status < 500:
            level = "WARN"

    return level


def _parse_timestamp_value(ts_raw: Any) -> Optional[datetime]:
    """String veya sayısal epoch değerinden UTC `datetime` nesnesi üretir."""
    if ts_raw is None or ts_raw == "":
        return None

    if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool):
        epoch = float(ts_raw)
        try:
            if epoch > 1e14:
                epoch /= 1_000_000_000.0
            elif epoch > 1e11:
                epoch /= 1_000.0
            return datetime.fromtimestamp(epoch, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None

    text = str(ts_raw).strip()
    if not text:
        return None

    if re.fullmatch(r"\d{10,19}(?:\.\d+)?", text):
        try:
            return _parse_timestamp_value(float(text))
        except ValueError:
            pass

    normalized_text = NANOSECOND_FRACTION_REGEX.sub(r"\1", text).replace(",", ".")
    if re.match(r"^\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}", normalized_text):
        normalized_text = normalized_text.replace(":", " ", 1)

    # Hızlı yol: ISO-8601 için `fromisoformat` dateutil'den ~10 kat hızlıdır
    try:
        iso = normalized_text[:-1] + "+00:00" if normalized_text.endswith("Z") else normalized_text
        return normalize_to_utc(datetime.fromisoformat(iso))
    except ValueError:
        pass

    try:
        dt = date_parser.parse(normalized_text)
        return normalize_to_utc(dt)
    except (ValueError, TypeError, OverflowError):
        return None


def _extract_timestamp_from_text(line: str) -> Optional[datetime]:
    """Düz metin bir log satırından bilinen formatlardaki ilk zaman damgasını çıkarır."""
    glog = GLOG_REGEX.match(line)
    if glog:
        year = datetime.now(timezone.utc).year
        dt = _parse_timestamp_value(f"{year}-{glog['mo']}-{glog['d']} {glog['t']}")
        if dt is not None:
            return dt

    epoch = LEADING_EPOCH_REGEX.match(line)
    if epoch:
        dt = _parse_timestamp_value(epoch.group(1))
        if dt is not None:
            return dt

    iso_match = ISO_TIMESTAMP_REGEX.search(line)
    if iso_match:
        dt = _parse_timestamp_value(iso_match.group(1))
        if dt is not None:
            return dt

    clf_match = CLF_TIMESTAMP_REGEX.search(line)
    if clf_match:
        dt = _parse_timestamp_value(clf_match.group(1))
        if dt is not None:
            return dt

    sys_match = SYSLOG_TIMESTAMP_REGEX.search(line)
    if sys_match:
        current_year = datetime.now(timezone.utc).year
        dt = _parse_timestamp_value(f"{current_year} {sys_match.group(1)}")
        if dt is not None:
            return dt

    return None


def extract_text_metadata(text: str) -> Dict[str, Any]:
    """Düz metin log satırından izleme ve performans alanlarını çıkarır.

    Çıkarılan alanlar:
        trace_id, span_id, request_id, user_id, http_status, latency_ms
    """
    meta: Dict[str, Any] = {}

    # 1. W3C traceparent varsa hem trace_id hem span_id tek seferde çıkar
    tp_match = TRACEPARENT_REGEX.search(text)
    if tp_match:
        meta["trace_id"] = tp_match.group(1)
        meta["span_id"] = tp_match.group(2)

    if "trace_id" not in meta:
        tr_match = TRACE_ID_REGEX.search(text)
        if tr_match:
            meta["trace_id"] = tr_match.group(1)

    if "span_id" not in meta:
        sp_match = SPAN_ID_REGEX.search(text)
        if sp_match:
            meta["span_id"] = sp_match.group(1)

    req_match = REQUEST_ID_REGEX.search(text)
    if req_match:
        meta["request_id"] = req_match.group(1)

    usr_match = USER_ID_REGEX.search(text)
    if usr_match:
        meta["user_id"] = usr_match.group(1)

    # 2. HTTP durum kodu
    status_match = HTTP_STATUS_REGEX.search(text)
    if status_match:
        val = status_match.group("s1") or status_match.group("s2") or status_match.group("s3")
        meta["http_status"] = int(val)

    # 3. Gecikme süresi (ms cinsinden normalize edilir)
    lat_kv = LATENCY_KV_REGEX.search(text)
    if lat_kv:
        value = float(lat_kv.group(1))
        unit = (lat_kv.group(2) or "").lower()
        # Eğer alan saniye cinsindense (ör. rt=0.452 veya unit=='s') milisaniyeye çevir
        if unit == "s" or (not unit and "ms" not in lat_kv.group(0).lower() and value < 100):
            # 'latency_ms' açıkça ms değilse ve küçük ondalıklıysa dikkat: 'rt=' genelde saniyedir
            if unit == "s" or lat_kv.group(0).lower().startswith("rt"):
                value *= 1000.0
        meta["latency_ms"] = round(value, 2)
    else:
        lat_ms = LATENCY_INLINE_MS_REGEX.search(text)
        if lat_ms:
            meta["latency_ms"] = round(float(lat_ms.group(1)), 2)

    return meta


def _first_present(mapping: Dict[str, Any], keys: Tuple[str, ...]) -> Any:
    """Sözlükte (ve varsa alt context/attributes sözlüklerinde) ilk dolu anahtarı bulur."""
    for key in keys:
        if key in mapping and mapping[key] not in (None, ""):
            return mapping[key]
    for nested_key in ("attributes", "context", "extra", "http", "metadata", "labels", "log"):
        nested = mapping.get(nested_key)
        if isinstance(nested, dict):
            for key in keys:
                if key in nested and nested[key] not in (None, ""):
                    return nested[key]
    return None


def _try_parse_json(clean_line: str, source: str, line_number: Optional[int]) -> Optional[LogEntry]:
    """Satır geçerli bir JSON objesi ise yapılandırılmış alanları okuyarak `LogEntry` döndürür."""
    if not (clean_line.startswith("{") and clean_line.endswith("}")):
        return None

    try:
        data = json.loads(clean_line)
    except json.JSONDecodeError:
        return None

    if not isinstance(data, dict):
        return None

    # Elasticsearch / OpenSearch arama sonucu zarfı: asıl log `_source` içindedir
    if isinstance(data.get("_source"), dict):
        data = data["_source"]

    ts_raw = _first_present(data, ("timestamp", "@timestamp", "time", "ts", "Timestamp"))
    ts = _parse_timestamp_value(ts_raw)

    raw_msg = _first_present(data, ("message", "msg", "Body", "error", "err")) or clean_line
    if isinstance(raw_msg, dict):
        msg = str(raw_msg.get("message") or json.dumps(raw_msg, ensure_ascii=False))
    else:
        msg = str(raw_msg)

    # Trace / Request / User / Status / Latency alanlarını JSON'dan veya mesaj metninden çıkar
    text_meta = extract_text_metadata(msg)
    trace_id = _first_present(data, ("trace_id", "traceId", "TraceId", "otel_trace_id"))
    request_id = _first_present(
        data, ("request_id", "requestId", "req_id", "correlation_id", "correlationId")
    )
    span_id = _first_present(data, ("span_id", "spanId", "SpanId"))
    user_id = _first_present(data, ("user_id", "userId", "uid"))

    raw_status = _first_present(data, ("http_status", "status_code", "statusCode", "status"))
    http_status: Optional[int] = text_meta.get("http_status")
    if isinstance(raw_status, int) or (isinstance(raw_status, str) and raw_status.isdigit()):
        code = int(raw_status)
        if 100 <= code <= 599:
            http_status = code

    raw_latency = _first_present(
        data, ("latency_ms", "duration_ms", "elapsed_ms", "duration", "latency")
    )
    latency_ms: Optional[float] = text_meta.get("latency_ms")
    if isinstance(raw_latency, (int, float)) and not isinstance(raw_latency, bool):
        latency_ms = round(float(raw_latency), 2)

    raw_level = _first_present(data, ("level", "severity", "SeverityText", "lvl"))
    if raw_level is None:
        # Datadog: seviye `status` alanında ("error"); sayısal HTTP kodu değil
        raw_status_level = data.get("status")
        if isinstance(raw_status_level, str) and not raw_status_level.isdigit():
            raw_level = raw_status_level
    raw_level = raw_level or "INFO"
    level = normalize_level(raw_level, msg, http_status=http_status)

    stack = str(
        _first_present(data, ("stacktrace", "stack", "traceback", "exc_info")) or ""
    ).strip()

    return LogEntry(
        timestamp=ts,
        source=source,
        level=level,
        message=msg,
        raw=clean_line,
        stacktrace=stack,
        line_number=line_number,
        trace_id=str(trace_id) if trace_id is not None else text_meta.get("trace_id"),
        request_id=str(request_id) if request_id is not None else text_meta.get("request_id"),
        span_id=str(span_id) if span_id is not None else text_meta.get("span_id"),
        user_id=str(user_id) if user_id is not None else text_meta.get("user_id"),
        http_status=http_status,
        latency_ms=latency_ms,
        format_hint="json",
    )


def _try_parse_postgres(
    clean_line: str,
    source: str,
    ts: Optional[datetime],
    line_number: Optional[int],
) -> Optional[LogEntry]:
    """PostgreSQL log satırlarını (`[PID] ERROR:`, `DETAIL:`, `STATEMENT:`) ayrıştırır."""
    pg_match = POSTGRES_LINE_REGEX.search(clean_line)
    if not pg_match:
        return None

    pg_tag = pg_match.group("pg_level").upper()
    pg_msg = pg_match.group("pg_msg").strip()
    level = "INFO" if pg_tag in POSTGRES_CONTINUATION_TAGS else normalize_level(pg_tag, pg_msg)
    meta = extract_text_metadata(clean_line)

    return LogEntry(
        timestamp=ts,
        source=source,
        level=level,
        message=clean_line,
        raw=clean_line,
        line_number=line_number,
        trace_id=meta.get("trace_id"),
        request_id=meta.get("request_id"),
        span_id=meta.get("span_id"),
        user_id=meta.get("user_id"),
        http_status=meta.get("http_status"),
        latency_ms=meta.get("latency_ms"),
        format_hint="postgres",
    )


def _try_parse_nginx_access(
    clean_line: str,
    source: str,
    ts: Optional[datetime],
    line_number: Optional[int],
) -> Optional[LogEntry]:
    """Nginx / Apache access loglarını tanır ve HTTP durum koduna göre seviye atar."""
    ng_match = NGINX_ACCESS_REGEX.search(clean_line)
    if not ng_match:
        return None

    status = int(ng_match.group("status"))
    lvl_match = LEVEL_REGEX.search(clean_line)
    raw_level = lvl_match.group(1) if lvl_match else "INFO"
    level = normalize_level(raw_level, clean_line, http_status=status)
    meta = extract_text_metadata(clean_line)

    return LogEntry(
        timestamp=ts,
        source=source,
        level=level,
        message=clean_line,
        raw=clean_line,
        line_number=line_number,
        trace_id=meta.get("trace_id"),
        request_id=meta.get("request_id"),
        span_id=meta.get("span_id"),
        user_id=meta.get("user_id"),
        http_status=status,
        latency_ms=meta.get("latency_ms"),
        format_hint="nginx_access",
    )


def parse_log_line(line: str, source: str, line_number: Optional[int] = None) -> LogEntry:
    """Tek bir log satırını format eklentileri üzerinden geçirerek `LogEntry` üretir."""
    clean_line = line.strip()
    if not clean_line:
        return LogEntry(None, source, "UNKNOWN", "", line, line_number=line_number)

    # 1. JSON formatında log kontrolü
    json_entry = _try_parse_json(clean_line, source, line_number)
    if json_entry is not None:
        return json_entry

    # 2. Ortak zaman damgası çıkarımı
    ts = _extract_timestamp_from_text(clean_line)

    # 3. PostgreSQL format kontrolü
    pg_entry = _try_parse_postgres(clean_line, source, ts, line_number)
    if pg_entry is not None:
        return pg_entry

    # 4. Nginx / Apache Access log kontrolü
    nginx_entry = _try_parse_nginx_access(clean_line, source, ts, line_number)
    if nginx_entry is not None:
        return nginx_entry

    # 5. Genel düz metin (Plaintext / Syslog) ayrıştırma
    meta = extract_text_metadata(clean_line)
    glog = GLOG_REGEX.match(clean_line)
    lvl_match = LEVEL_REGEX.search(clean_line)
    if glog:
        raw_level = GLOG_LEVELS[glog["lvl"]]
    else:
        raw_level = lvl_match.group(1) if lvl_match else "INFO"
    level = normalize_level(raw_level, clean_line, http_status=meta.get("http_status"))
    fmt = "syslog" if SYSLOG_TIMESTAMP_REGEX.search(clean_line) else "plaintext"

    return LogEntry(
        timestamp=ts,
        source=source,
        level=level,
        message=clean_line,
        raw=clean_line,
        line_number=line_number,
        trace_id=meta.get("trace_id"),
        request_id=meta.get("request_id"),
        span_id=meta.get("span_id"),
        user_id=meta.get("user_id"),
        http_status=meta.get("http_status"),
        latency_ms=meta.get("latency_ms"),
        format_hint=fmt,
    )


def _is_continuation_line(raw_line: str, clean_line: str, prev_entry: Optional[LogEntry]) -> bool:
    """Zaman damgası olmayan bir satırın önceki log kaydının devamı olup olmadığını belirler."""
    if prev_entry is None:
        return False

    if clean_line.startswith("{") and clean_line.endswith("}"):
        return False

    if INDENTED_LINE_REGEX.match(raw_line):
        return True

    if STACKTRACE_START_REGEX.match(clean_line):
        return True

    prev_has_trace = (
        bool(prev_entry.stacktrace)
        or "Traceback (" in prev_entry.message
        or prev_entry.level in {"ERROR", "CRITICAL"}
    )
    if prev_has_trace and EXCEPTION_TAIL_REGEX.match(clean_line):
        return True

    return False


def _is_postgres_detail_continuation(candidate: LogEntry, prev_entry: Optional[LogEntry]) -> bool:
    """Postgres `DETAIL:`, `HINT:`, `CONTEXT:`, `STATEMENT:` satırlarını ana hataya bağlar."""
    if prev_entry is None or candidate.format_hint != "postgres":
        return False
    if prev_entry.format_hint != "postgres" or prev_entry.source != candidate.source:
        return False

    pg_match = POSTGRES_LINE_REGEX.search(candidate.message)
    if not pg_match:
        return False
    return pg_match.group("pg_level").upper() in POSTGRES_CONTINUATION_TAGS


def parse_log_lines(
    lines: Iterable[str],
    source: str,
    start_line_number: int = 1,
) -> List[LogEntry]:
    """Birden fazla log satırını çok satırlı stack trace ve DB detaylarını katlayarak ayrıştırır."""
    entries: List[LogEntry] = []

    for offset, raw_line in enumerate(lines):
        line_num = start_line_number + offset
        clean_line = raw_line.strip()

        if not clean_line:
            continue

        candidate = parse_log_line(raw_line, source=source, line_number=line_num)

        # Postgres DETAIL / HINT / STATEMENT satırları zaman damgalı olsa bile ana hataya katlanır
        if _is_postgres_detail_continuation(candidate, entries[-1] if entries else None):
            prev = entries[-1]
            line_text = raw_line.rstrip()
            prev.stacktrace = f"{prev.stacktrace}\n{line_text}" if prev.stacktrace else line_text
            prev.raw = f"{prev.raw}\n{line_text}"
            continue

        # Zaman damgası yoksa ve önceki kaydın stack trace / detay devamı ise katla
        if candidate.timestamp is None and entries and _is_continuation_line(
            raw_line, clean_line, entries[-1]
        ):
            prev = entries[-1]
            line_text = raw_line.rstrip()
            prev.stacktrace = f"{prev.stacktrace}\n{line_text}" if prev.stacktrace else line_text
            prev.raw = f"{prev.raw}\n{line_text}"

            if EXCEPTION_TAIL_REGEX.match(clean_line):
                if prev.level in {"UNKNOWN", "INFO"}:
                    prev.level = "ERROR"
                if "Traceback (most recent call last):" in prev.message:
                    prev.message = f"{prev.message} -> {clean_line}"
            continue

        if candidate.timestamp is None and STACKTRACE_START_REGEX.match(clean_line):
            candidate.level = "ERROR"

        entries.append(candidate)

    return entries
