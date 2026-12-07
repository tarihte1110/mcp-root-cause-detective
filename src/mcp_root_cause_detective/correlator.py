"""Korelasyon, Nedensellik Puanlaması ve Kök Neden Analiz Motoru (Detective).

Bu modül ayrıştırılmış `LogEntry` listesini işleyerek:
1. `DrainTemplateMiner` ile benzer hataları dinamik şablonlara (<*>, <IP>, <NUM>) indirger,
2. `trace_id` / `request_id` üzerinden çapraz servis akışını (`trace_correlations`) birleştirir,
3. Kritik hatalar öncesi tetikleyicileri nedensellik skoruyla (`root_cause_hypotheses`) sıralar,
4. Zaman serisi içinde ani hata patlamalarını (`error_spikes`) tespit eder,
5. Zaman damgasız stack trace çıktılarından istisna ve kök çağrı çerçevelerini ayıklar.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from dateutil import parser as date_parser

from .parser import LogEntry, normalize_to_utc, parse_log_lines
from .template_miner import DrainTemplateMiner

# Seviye filtrelemesi için önem sırası haritası
LEVEL_SEVERITY_ORDER: Dict[str, int] = {
    "UNKNOWN": 0,
    "DEBUG": 10,
    "INFO": 20,
    "WARN": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}

# Kritik olay olarak kabul edilen standart log seviyeleri
ERROR_LEVELS = {"ERROR", "CRITICAL", "FATAL", "EXCEPTION"}

# Nedensellik analizinde tetikleyici sinyal kabul edilen anahtar kelimeler
CAUSAL_KEYWORDS: Tuple[str, ...] = (
    "deadlock",
    "lock",
    "timeout",
    "timed out",
    "connection refused",
    "connection reset",
    "econnreset",
    "broken pipe",
    "pool",
    "oom",
    "out of memory",
    "killed",
    "disk full",
    "no space left",
    "502",
    "503",
    "504",
    "throttl",
    "rate limit",
    "circuit breaker",
)

# Python ve Java/JS stack trace çerçeve desenleri
PY_FRAME_REGEX = re.compile(r'File "([^"]+)", line (\d+)(?:, in (.+))?')
JAVA_JS_FRAME_REGEX = re.compile(r"at\s+([^\s(]+)\s*\(([^():]+):(\d+)(?::\d+)?\)")
EXCEPTION_LINE_REGEX = re.compile(
    r"^\s*([A-Za-z_][\w.]*(?:Error|Exception|Fault|Failure|Panic|Interrupt))\s*:\s*(.+)$"
)


def _format_timeline_line(entry: LogEntry) -> str:
    """Zaman çizelgesi bağlamında gösterilecek tek bir olay satırını biçimlendirir."""
    assert entry.timestamp is not None
    ts_str = entry.timestamp.strftime("%H:%M:%S.%f")[:-3] + "Z"
    line_info = f":L{entry.line_number}" if entry.line_number is not None else ""
    extra_tags: List[str] = []
    if entry.trace_id:
        extra_tags.append(f"trace={entry.trace_id[:12]}")
    elif entry.request_id:
        extra_tags.append(f"req={entry.request_id[:12]}")
    if entry.latency_ms is not None:
        extra_tags.append(f"{entry.latency_ms}ms")

    tag_str = f" {{{', '.join(extra_tags)}}}" if extra_tags else ""
    return f"[{ts_str}] ({entry.source}{line_info}) [{entry.level}]{tag_str} {entry.message[:220]}"


def _select_closest_events(
    timed_entries: List[LogEntry],
    center_ts: datetime,
    window_seconds: int,
    max_events: int = 20,
) -> List[LogEntry]:
    """Zaman penceresindeki olaylardan hedef hataya en yakın `max_events` tanesini seçer."""
    start_win = center_ts - timedelta(seconds=window_seconds)
    end_win = center_ts + timedelta(seconds=window_seconds)

    in_window = [
        e
        for e in timed_entries
        if e.timestamp is not None and start_win <= e.timestamp <= end_win
    ]

    if len(in_window) <= max_events:
        return in_window

    scored: List[Tuple[float, int, LogEntry]] = []
    for idx, entry in enumerate(in_window):
        assert entry.timestamp is not None
        distance = abs((entry.timestamp - center_ts).total_seconds())
        # ERROR/CRITICAL/WARN satırlarına küçük bir öncelik bonusu ver (merkez dışı sinyali korur)
        level_penalty = 0.0 if entry.level in ERROR_LEVELS or entry.level == "WARN" else 0.5
        scored.append((distance + level_penalty, idx, entry))

    scored.sort(key=lambda item: (item[0], item[1]))
    selected = [item[2] for item in scored[:max_events]]
    selected.sort(key=lambda e: e.timestamp)  # type: ignore[arg-type, return-value]
    return selected


def _score_causal_precursors(
    target_error: LogEntry,
    timed_entries: List[LogEntry],
    window_seconds: int,
    max_candidates: int = 3,
) -> List[Dict[str, Any]]:
    """Hedef hatadan hemen önce gerçekleşen olayları tetikleyici olma olasılığına göre puanlar.

    Kullanılan sinyaller:
    - Servisler arası öncelik (`source != target_error.source`): +0.35
    - Ortak `trace_id` veya `request_id` paylaşımı: +0.40
    - Seviye ağırlığı (`ERROR`/`CRITICAL`: +0.30, `WARN`: +0.25)
    - Nedensel anahtar kelime eşleşmesi (`deadlock`, `timeout`, `502` vb.): +0.25
    - Yüksek gecikme (`latency_ms >= 1000`): +0.15
    - Zamansal yakınlık bonusu: +0.00..0.15
    """
    if target_error.timestamp is None:
        return []

    start_win = target_error.timestamp - timedelta(seconds=window_seconds)
    candidates: List[Dict[str, Any]] = []

    for entry in timed_entries:
        if entry is target_error or entry.timestamp is None:
            continue
        if entry.timestamp < start_win or entry.timestamp > target_error.timestamp:
            continue

        delta_ms = round((target_error.timestamp - entry.timestamp).total_seconds() * 1000.0, 1)
        score = 0.0
        reasons: List[str] = []

        # 1. Aynı işlem izini (trace_id / request_id) paylaşma
        same_trace = bool(
            target_error.trace_id and entry.trace_id and target_error.trace_id == entry.trace_id
        )
        same_req = bool(
            target_error.request_id
            and entry.request_id
            and target_error.request_id == entry.request_id
        )
        if same_trace or same_req:
            score += 0.40
            reasons.append("shared_trace" if same_trace else "shared_request")

        # 2. Farklı bir servisten/kaynaktan önce gelen olay (zincirleme hata sinyali)
        if entry.source != target_error.source:
            score += 0.35
            reasons.append("cross_service")

        # 3. Seviye sinyali
        if entry.level in ERROR_LEVELS:
            score += 0.30
            reasons.append(f"level:{entry.level}")
        elif entry.level == "WARN":
            score += 0.25
            reasons.append("warn_before_error")

        # 4. Nedensel anahtar kelimeler
        lower_msg = entry.message.lower()
        matched_keywords = [kw for kw in CAUSAL_KEYWORDS if kw in lower_msg]
        if matched_keywords:
            score += 0.25
            reasons.append(f"keyword:{matched_keywords[0]}")

        # 5. Yüksek gecikme anomalisi
        if entry.latency_ms is not None and entry.latency_ms >= 1000.0:
            score += 0.15
            reasons.append(f"high_latency:{entry.latency_ms}ms")

        # Yalnızca gürültülü düz INFO satırlarını (hiçbir sinyali olmayanları) ele
        if score < 0.25:
            continue

        # 6. Zamansal yakınlık bonusu (hataya ne kadar yakınsa o kadar yüksek)
        denom = max(float(window_seconds), 1.0)
        proximity = max(0.0, 1.0 - (delta_ms / 1000.0) / denom)
        score += 0.15 * proximity

        confidence = min(1.0, round(score, 2))
        candidates.append(
            {
                "source": entry.source,
                "level": entry.level,
                "timestamp": entry.timestamp.isoformat(),
                "delta_ms_before_error": delta_ms,
                "confidence": confidence,
                "reasons": reasons,
                "message": entry.message[:220],
            }
        )

    # En yüksek güven skoru -> en kısa zaman farkı sırasıyla döndür
    candidates.sort(key=lambda c: (-c["confidence"], c["delta_ms_before_error"]))
    return candidates[:max_candidates]


def build_trace_correlations(
    entries: List[LogEntry],
    max_traces: int = 5,
) -> List[Dict[str, Any]]:
    """Aynı `trace_id` veya `request_id` değerini paylaşan logları uçtan uca birleştirir.

    Zaman penceresinden bağımsız olarak tek bir isteğin mikroservisler arası
    yolculuğunu ve ilk kırılma noktasını ortaya çıkarır.
    """
    grouped: Dict[str, List[LogEntry]] = defaultdict(list)

    for entry in entries:
        if entry.trace_id:
            grouped[f"trace_id:{entry.trace_id}"].append(entry)
        elif entry.request_id:
            grouped[f"request_id:{entry.request_id}"].append(entry)

    failing_traces: List[Tuple[int, int, str, List[LogEntry]]] = []
    for key, trace_entries in grouped.items():
        # Zaman damgasına göre (varsa) kronolojik sırala
        trace_entries.sort(
            key=lambda e: (
                e.timestamp is None,
                e.timestamp or datetime.max,
                e.line_number or 0,
            )
        )
        error_count = sum(1 for e in trace_entries if e.level in ERROR_LEVELS)
        warn_count = sum(1 for e in trace_entries if e.level == "WARN")
        has_slow = any((e.latency_ms or 0.0) >= 1000.0 for e in trace_entries)

        # Yalnızca hata, uyarı veya ciddi gecikme içeren izleri raporla (sağlıklı trafiği ele)
        if error_count == 0 and warn_count == 0 and not has_slow:
            continue

        services_count = len({e.source for e in trace_entries})
        # Birden fazla servise dokunan ve hata içeren izleri en üste al
        priority = (error_count * 10) + (services_count * 3) + warn_count
        failing_traces.append((priority, len(trace_entries), key, trace_entries))

    failing_traces.sort(key=lambda item: (-item[0], -item[1]))

    results: List[Dict[str, Any]] = []
    for _, _, key, trace_entries in failing_traces[:max_traces]:
        services = list(dict.fromkeys(e.source for e in trace_entries))
        first_failure = next(
            (e for e in trace_entries if e.level in ERROR_LEVELS),
            next((e for e in trace_entries if e.level == "WARN"), trace_entries[0]),
        )

        path = [
            {
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "source": e.source,
                "level": e.level,
                "message": e.message[:220],
                "http_status": e.http_status,
                "latency_ms": e.latency_ms,
            }
            for e in trace_entries[:25]
        ]

        results.append(
            {
                "correlation_key": key,
                "services_involved": services,
                "total_events": len(trace_entries),
                "first_failure_source": first_failure.source,
                "first_failure_message": first_failure.message[:220],
                "execution_path": path,
            }
        )

    return results


def detect_error_spikes(
    timed_errors: List[LogEntry],
    entry_templates: Dict[int, str],
) -> List[Dict[str, Any]]:
    """Zaman eksenindeki ani hata yoğunluğu patlamalarını (error burst / spike) yakalar."""
    if len(timed_errors) < 3:
        return []

    first_ts = timed_errors[0].timestamp
    last_ts = timed_errors[-1].timestamp
    assert first_ts is not None and last_ts is not None

    span_seconds = (last_ts - first_ts).total_seconds()
    # Log aralığı 30 dakikadan uzunsa 60sn, değilse 10sn'lik kovalar kullan
    bucket_seconds = 60 if span_seconds > 1800 else 10

    buckets: Dict[int, List[LogEntry]] = defaultdict(list)
    for err in timed_errors:
        assert err.timestamp is not None
        bucket_idx = int(err.timestamp.timestamp() // bucket_seconds)
        buckets[bucket_idx].append(err)

    counts = [len(items) for items in buckets.values()]
    avg_count = sum(counts) / len(counts)
    variance = sum((c - avg_count) ** 2 for c in counts) / len(counts)
    std_dev = math.sqrt(variance)

    spikes: List[Dict[str, Any]] = []
    for bucket_idx, items in sorted(buckets.items()):
        count = len(items)
        # Tek bir yoğun kovada >=5 hata varsa veya ortalama + 1.5*std eşiği aşıldıysa spike say
        is_isolated_burst = len(buckets) <= 2 and count >= 5
        is_statistical_spike = (
            len(buckets) >= 3
            and count >= 3
            and count >= max(avg_count * 2.0, avg_count + 1.5 * std_dev)
        )

        if not (is_isolated_burst or is_statistical_spike):
            continue

        bucket_start = datetime.fromtimestamp(bucket_idx * bucket_seconds, tz=first_ts.tzinfo)
        bucket_end = bucket_start + timedelta(seconds=bucket_seconds)

        # Bu patlama anında en sık görülen hata şablonunu bul
        tmpl_counter = Counter(entry_templates.get(id(e), e.message[:120]) for e in items)
        dominant_template, _ = tmpl_counter.most_common(1)[0]

        spikes.append(
            {
                "bucket_start": bucket_start.isoformat(),
                "bucket_end": bucket_end.isoformat(),
                "bucket_seconds": bucket_seconds,
                "error_count": count,
                "baseline_avg": round(avg_count, 2),
                "spike_ratio": round(count / max(avg_count, 1.0), 2),
                "dominant_template": dominant_template[:200],
            }
        )

    spikes.sort(key=lambda s: s["error_count"], reverse=True)
    return spikes[:5]


def analyze_entries(
    entries: List[LogEntry],
    window_seconds: int = 5,
    max_correlations: int = 5,
) -> Dict[str, Any]:
    """Ayrıştırılmış log kayıtlarını Drain3-benzeri şablonlarla kümeler ve kök neden analizi üretir.

    Args:
        entries: `parse_log_lines` veya `parse_log_line` ile üretilmiş log listesi.
        window_seconds: Kritik hatanın öncesi ve sonrasında taranacak süre (saniye).
        max_correlations: Raporlanacak maksimum kritik kırılma anı sayısı.
    """
    timed_entries: List[LogEntry] = []
    untimed_count = 0
    for entry in entries:
        if entry.timestamp is not None:
            entry.timestamp = normalize_to_utc(entry.timestamp)
            timed_entries.append(entry)
        else:
            untimed_count += 1

    timed_entries.sort(key=lambda x: x.timestamp)  # type: ignore[arg-type, return-value]

    error_entries = [e for e in entries if e.level in ERROR_LEVELS]
    timed_errors = [e for e in timed_entries if e.level in ERROR_LEVELS]

    # 1. Drain Tabanlı Hata Kümeleme (Deduplication & Template Mining)
    miner = DrainTemplateMiner(similarity_threshold=0.55)
    clusters_meta: Dict[str, Dict[str, Any]] = {}
    entry_cluster_map: Dict[int, str] = {}
    entry_template_map: Dict[int, str] = {}

    for err in error_entries:
        mined = miner.add_message(err.message)
        sig = mined.cluster_id
        err.cluster_signature = sig
        entry_cluster_map[id(err)] = sig
        entry_template_map[id(err)] = mined.template

        ts_iso = err.timestamp.isoformat() if err.timestamp else "Bilinmiyor"
        trace_ref = err.trace_id or err.request_id

        if sig not in clusters_meta:
            clusters_meta[sig] = {
                "signature": sig,
                "template": mined.template[:300],
                "count": 0,
                "source": err.source,
                "sources": [err.source],
                "level": err.level,
                "sample_message": err.message[:400],
                "sample_stacktrace": err.stacktrace[:800] if err.stacktrace else None,
                "sample_line_number": err.line_number,
                "trace_ids_sample": [],
                "first_seen": ts_iso,
                "last_seen": ts_iso,
            }

        meta = clusters_meta[sig]
        # Drain şablonu yeni örneklerle `<*>` olarak genelleştikçe güncel şablonu yansıt
        meta["template"] = mined.template[:300]
        meta["count"] += 1
        if err.source not in meta["sources"]:
            meta["sources"].append(err.source)
        if (
            trace_ref
            and trace_ref not in meta["trace_ids_sample"]
            and len(meta["trace_ids_sample"]) < 5
        ):
            meta["trace_ids_sample"].append(trace_ref)

        if err.timestamp:
            if meta["first_seen"] == "Bilinmiyor" or ts_iso < meta["first_seen"]:
                meta["first_seen"] = ts_iso
            if meta["last_seen"] == "Bilinmiyor" or ts_iso > meta["last_seen"]:
                meta["last_seen"] = ts_iso

        if meta["sample_stacktrace"] is None and err.stacktrace:
            meta["sample_stacktrace"] = err.stacktrace[:800]

    # 2. Zaman Çizelgesi Korelasyonu ve Nedensellik Puanlaması
    correlations: List[Dict[str, Any]] = []
    hypotheses: List[Dict[str, Any]] = []
    seen_buckets: set[Tuple[Any, str]] = set()

    for err in timed_errors:
        assert err.timestamp is not None
        sig = entry_cluster_map[id(err)]
        bucket_key = (err.timestamp.replace(microsecond=0), sig)
        if bucket_key in seen_buckets:
            continue
        seen_buckets.add(bucket_key)

        surrounding = _select_closest_events(
            timed_entries,
            center_ts=err.timestamp,
            window_seconds=window_seconds,
            max_events=20,
        )
        causal_candidates = _score_causal_precursors(
            target_error=err,
            timed_entries=timed_entries,
            window_seconds=window_seconds,
            max_candidates=3,
        )

        corr_item: Dict[str, Any] = {
            "trigger_error": f"({err.source}) {err.message[:200]}",
            "signature": sig,
            "template": entry_template_map.get(id(err), err.message[:200]),
            "timestamp": err.timestamp.isoformat(),
            "timeline_context": [_format_timeline_line(e) for e in surrounding],
        }
        if causal_candidates:
            corr_item["causal_candidates"] = causal_candidates
            top = causal_candidates[0]
            hypotheses.append(
                {
                    "affected_error": f"({err.source}) {err.message[:160]}",
                    "suspected_trigger_source": top["source"],
                    "suspected_trigger_message": top["message"],
                    "delta_ms_before_error": top["delta_ms_before_error"],
                    "confidence": top["confidence"],
                    "reasons": top["reasons"],
                }
            )

        correlations.append(corr_item)
        if len(correlations) >= max_correlations:
            break

    hypotheses.sort(key=lambda h: (-h["confidence"], h["delta_ms_before_error"]))

    # 3. Trace / Request ID Bazlı Çapraz Servis İzleme
    trace_correlations = build_trace_correlations(entries, max_traces=5)

    # 4. Hata Patlaması (Spike) Tespiti
    error_spikes = detect_error_spikes(timed_errors, entry_template_map)

    result: Dict[str, Any] = {
        "total_lines_scanned": len(entries),
        "timed_entries_count": len(timed_entries),
        "untimed_entries_count": untimed_count,
        "total_errors_found": len(error_entries),
        "unique_error_clusters": sorted(
            clusters_meta.values(),
            key=lambda x: x["count"],
            reverse=True,
        ),
        "timeline_correlations": correlations,
    }

    if hypotheses:
        result["root_cause_hypotheses"] = hypotheses
    if trace_correlations:
        result["trace_correlations"] = trace_correlations
    if error_spikes:
        result["error_spikes"] = error_spikes

    mermaid = build_mermaid_sequence_diagram(trace_correlations, hypotheses)
    if mermaid:
        result["mermaid_sequence_diagram"] = mermaid

    return result


def apply_token_budget(result: Dict[str, Any], max_tokens: int) -> Dict[str, Any]:
    """Raporu yaklaşık `max_tokens` (4 karakter ≈ 1 token) altına indirir.

    Atılanlar `omitted` alanına yazılır.

    En az değerli veriden başlar: Mermaid, zaman çizelgesi bağlamı, trace'ler, düşük sayılı
    hata kümeleri, korelasyonlar, hipotezler. İlk hipotez ve ilk küme hiçbir zaman atılmaz.
    `max_tokens <= 0` sınırı kapatır. Tam veri oturum deposunda kalır (drill-down araçları).
    """
    if max_tokens <= 0:
        return result

    def size() -> int:
        return len(json.dumps(result, default=str, ensure_ascii=False)) // 4

    omitted: Dict[str, int] = {}

    def note(key: str, n: int) -> None:
        if n:
            omitted[key] = omitted.get(key, 0) + n

    if size() > max_tokens and result.pop("mermaid_sequence_diagram", None):
        note("mermaid_sequence_diagram", 1)

    # Her korelasyonun bağlam satırlarını 3'e indir
    for corr in result.get("timeline_correlations", []):
        ctx = corr.get("timeline_context", [])
        if size() > max_tokens and len(ctx) > 3:
            note("timeline_context_lines", len(ctx) - 3)
            corr["timeline_context"] = ctx[:3]

    # (alan, korunacak minimum) — sondan başa doğru en az önemliden at
    for key, keep in (
        ("trace_correlations", 0),
        ("error_spikes", 0),
        ("unique_error_clusters", 1),
        ("timeline_correlations", 1),
        ("root_cause_hypotheses", 1),
    ):
        items = result.get(key)
        while items and len(items) > keep and size() > max_tokens:
            items.pop()
            note(key, 1)

    if omitted:
        result["omitted"] = omitted
        result.setdefault("warnings", []).append(
            f"Çıktı {max_tokens} token bütçesine sığdırılmak için kısaltıldı: {omitted}. "
            "Ayrıntı için inspect_error_cluster / get_timeline_slice kullanın."
        )
    return result


def _sanitize_mermaid_id(name: str) -> str:
    """Mermaid participant kimliği için güvenli alfanümerik tanımlayıcı üretir."""
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name)
    return cleaned or "service"


def _sanitize_mermaid_text(text: str, max_len: int = 70) -> str:
    """Mermaid ok etiketlerinde sözdizimini bozabilecek karakterleri temizler."""
    safe = text.replace(":", " -").replace(";", ",").replace("\n", " ").replace('"', "'")
    return safe[:max_len].strip()


def build_mermaid_sequence_diagram(
    trace_correlations: List[Dict[str, Any]],
    hypotheses: List[Dict[str, Any]],
) -> Optional[str]:
    """Çapraz servis izlerinden veya kök neden hipotezlerinden Mermaid sekans diyagramı üretir."""
    # Öncelik 1: Birden fazla servisi içeren hatalı bir trace_id akışı varsa doğrudan onu çiz
    multi_svc_trace = next(
        (t for t in trace_correlations if len(t.get("services_involved", [])) >= 2),
        None,
    )
    if multi_svc_trace:
        lines = ["sequenceDiagram"]
        seen_participants: set[str] = set()
        for svc in multi_svc_trace["services_involved"]:
            pid = _sanitize_mermaid_id(svc)
            if pid not in seen_participants:
                seen_participants.add(pid)
                lines.append(f"    participant {pid} as {svc}")

        path = multi_svc_trace.get("execution_path", [])
        for idx, step in enumerate(path):
            curr = _sanitize_mermaid_id(step["source"])
            label = _sanitize_mermaid_text(f"[{step['level']}] {step['message']}")
            if idx == 0:
                lines.append(f"    Note over {curr}: {label}")
            else:
                prev = _sanitize_mermaid_id(path[idx - 1]["source"])
                arrow = "--x" if step["level"] in ERROR_LEVELS else "->>"
                lines.append(f"    {prev}{arrow}{curr}: {label}")
        return "\n".join(lines)

    # Öncelik 2: Çapraz servis kök neden hipotezi varsa tetikleyici -> etkilenen servis akışını çiz
    cross_hyp = next(
        (h for h in hypotheses if "cross_service" in h.get("reasons", [])),
        None,
    )
    if cross_hyp:
        trigger_src = cross_hyp["suspected_trigger_source"]
        affected_raw = cross_hyp["affected_error"]
        affected_src = affected_raw[1:].split(")", 1)[0] if affected_raw.startswith("(") else "app"
        t_id = _sanitize_mermaid_id(trigger_src)
        a_id = _sanitize_mermaid_id(affected_src)
        if t_id != a_id:
            t_msg = _sanitize_mermaid_text(cross_hyp["suspected_trigger_message"])
            a_msg = _sanitize_mermaid_text(affected_raw.split(")", 1)[-1])
            delta = cross_hyp["delta_ms_before_error"]
            return "\n".join(
                [
                    "sequenceDiagram",
                    f"    participant {t_id} as {trigger_src}",
                    f"    participant {a_id} as {affected_src}",
                    f"    Note over {t_id}: {t_msg}",
                    f"    {t_id}--x{a_id}: +{delta}ms sonra tetiklendi - {a_msg}",
                ]
            )

    return None


def query_cluster_details(
    entries: List[LogEntry],
    signature: str,
    max_samples: int = 5,
) -> Dict[str, Any]:
    """Belirli bir küme imzasına ait ham log örneklerini ve tam stack trace'leri getirir."""
    matched = [e for e in entries if e.cluster_signature == signature]
    if not matched:
        return {"found": False, "samples": [], "sources": [], "total_occurrences": 0}

    sources = list(dict.fromkeys(e.source for e in matched))
    samples = [
        {
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "source": e.source,
            "line_number": e.line_number,
            "level": e.level,
            "trace_id": e.trace_id,
            "request_id": e.request_id,
            "message": e.message,
            "stacktrace": e.stacktrace or None,
        }
        for e in matched[: max(1, max_samples)]
    ]
    return {
        "found": True,
        "total_occurrences": len(matched),
        "sources": sources,
        "samples": samples,
    }


def query_trace_flow(entries: List[LogEntry], correlation_id: str) -> Dict[str, Any]:
    """Belirli bir `trace_id` veya `request_id` akışının servis adımlarını kronolojik döndürür."""
    clean_id = correlation_id.strip()
    if clean_id.startswith("trace_id:"):
        clean_id = clean_id.split(":", 1)[1]
    elif clean_id.startswith("request_id:"):
        clean_id = clean_id.split(":", 1)[1]

    matched = [
        e for e in entries if e.trace_id == clean_id or e.request_id == clean_id
    ]
    if not matched:
        return {"found": False, "services_involved": [], "steps": [], "total_duration_ms": None}

    matched.sort(
        key=lambda e: (
            e.timestamp is None,
            e.timestamp or datetime.max,
            e.line_number or 0,
        )
    )
    timed = [e.timestamp for e in matched if e.timestamp is not None]
    total_duration_ms: Optional[float] = None
    if len(timed) >= 2:
        total_duration_ms = round((timed[-1] - timed[0]).total_seconds() * 1000.0, 2)

    services = list(dict.fromkeys(e.source for e in matched))
    steps = [
        {
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "source": e.source,
            "level": e.level,
            "message": e.message,
            "http_status": e.http_status,
            "latency_ms": e.latency_ms,
        }
        for e in matched
    ]
    return {
        "found": True,
        "services_involved": services,
        "total_duration_ms": total_duration_ms,
        "steps": steps,
    }


def query_timeline_slice(
    entries: List[LogEntry],
    center_timestamp: str,
    window_seconds: int = 5,
    sources: Optional[List[str]] = None,
    min_level: str = "DEBUG",
    limit: int = 50,
) -> Dict[str, Any]:
    """Belirli bir UTC anı etrafındaki ham log kesitini kaynak ve seviye filtresiyle döner."""
    parsed_center = normalize_to_utc(date_parser.parse(center_timestamp))
    start_win = parsed_center - timedelta(seconds=max(0, window_seconds))
    end_win = parsed_center + timedelta(seconds=max(0, window_seconds))

    min_sev = LEVEL_SEVERITY_ORDER.get(min_level.strip().upper(), 0)
    source_filter = set(sources) if sources else None

    filtered: List[LogEntry] = []
    for entry in entries:
        if entry.timestamp is None:
            continue
        ts = normalize_to_utc(entry.timestamp)
        if not (start_win <= ts <= end_win):
            continue
        if source_filter and entry.source not in source_filter:
            continue
        if LEVEL_SEVERITY_ORDER.get(entry.level, 20) < min_sev:
            continue
        filtered.append(entry)

    filtered.sort(key=lambda e: e.timestamp)  # type: ignore[arg-type, return-value]
    capped = filtered[: max(1, limit)]

    return {
        "center_utc": parsed_center.isoformat(),
        "total_matched": len(filtered),
        "entries": [
            {
                "timestamp": e.timestamp.isoformat() if e.timestamp else "",
                "source": e.source,
                "line_number": e.line_number,
                "level": e.level,
                "trace_id": e.trace_id,
                "request_id": e.request_id,
                "message": e.message,
                "stacktrace": e.stacktrace or None,
            }
            for e in capped
        ],
    }


def _compute_percentile(values: List[float], pct: float) -> Optional[float]:
    """Sıralanmış veya sırasız sayı listesinin belirtilen yüzdelik (ör. 50, 95) değerini döner."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = int(math.floor(rank))
    high = int(math.ceil(rank))
    if low == high:
        return round(ordered[low], 2)
    interpolated = ordered[low] + (ordered[high] - ordered[low]) * (rank - low)
    return round(interpolated, 2)


def compare_log_entries(
    baseline_entries: List[LogEntry],
    incident_entries: List[LogEntry],
    window_seconds: int = 5,
    max_items_per_category: int = 15,
) -> Dict[str, Any]:
    """Sağlıklı (baseline) ve sorunlu (incident) log setlerini karşılaştırarak fark raporu üretir.

    İki dönemi aynı `DrainTemplateMiner` örneğinden geçirir; böylece dinamik değişkenleri
    farklılaşan aynı hata tipleri tek bir şablon altında birebir eşleştirilir.

    Returns:
        Yeni ortaya çıkan hatalar (`new_error_templates`), artış gösteren regresyonlar
        (`regression_spikes`), kaybolan hatalar (`resolved_error_templates`), kaynak bazlı
        `p50/p95` gecikme sıçramaları ve olay dönemi kök neden hipotezlerini içeren sözlük.
    """
    miner = DrainTemplateMiner(similarity_threshold=0.55)
    bucket: Dict[str, Dict[str, Any]] = {}

    def _ingest(entries_list: List[LogEntry], is_incident: bool) -> int:
        error_count = 0
        for entry in entries_list:
            if entry.level not in ERROR_LEVELS:
                continue
            error_count += 1
            mined = miner.add_message(entry.message)
            sig = mined.cluster_id

            if sig not in bucket:
                bucket[sig] = {
                    "signature": sig,
                    "template": mined.template[:300],
                    "level": entry.level,
                    "sources": [],
                    "baseline_count": 0,
                    "incident_count": 0,
                    "sample_message": entry.message[:300],
                    "first_seen_in_incident": None,
                }

            rec = bucket[sig]
            rec["template"] = mined.template[:300]
            if entry.source not in rec["sources"]:
                rec["sources"].append(entry.source)

            if is_incident:
                rec["incident_count"] += 1
                rec["sample_message"] = entry.message[:300]
                if entry.timestamp is not None:
                    ts_iso = normalize_to_utc(entry.timestamp).isoformat()
                    if (
                        rec["first_seen_in_incident"] is None
                        or ts_iso < rec["first_seen_in_incident"]
                    ):
                        rec["first_seen_in_incident"] = ts_iso
            else:
                rec["baseline_count"] += 1
        return error_count

    baseline_errors = _ingest(baseline_entries, is_incident=False)
    incident_errors = _ingest(incident_entries, is_incident=True)

    # Hata oranlarını (%) ve çarpanı hesapla
    base_total = len(baseline_entries)
    inc_total = len(incident_entries)
    base_rate = round((baseline_errors / base_total) * 100.0, 2) if base_total else 0.0
    inc_rate = round((incident_errors / inc_total) * 100.0, 2) if inc_total else 0.0
    rate_multiplier: Optional[float] = None
    if base_rate > 0:
        rate_multiplier = round(inc_rate / base_rate, 2)

    new_errors: List[Dict[str, Any]] = []
    regressions: List[Dict[str, Any]] = []
    resolved: List[Dict[str, Any]] = []

    for rec in bucket.values():
        b_cnt = rec["baseline_count"]
        i_cnt = rec["incident_count"]
        delta = i_cnt - b_cnt
        item = {
            "signature": rec["signature"],
            "template": rec["template"],
            "level": rec["level"],
            "sources": rec["sources"],
            "baseline_count": b_cnt,
            "incident_count": i_cnt,
            "delta_count": delta,
            "growth_ratio": round(i_cnt / b_cnt, 2) if b_cnt > 0 else None,
            "sample_message": rec["sample_message"],
            "first_seen_in_incident": rec["first_seen_in_incident"],
        }

        if b_cnt == 0 and i_cnt > 0:
            new_errors.append(item)
        elif b_cnt > 0 and i_cnt == 0:
            resolved.append(item)
        elif b_cnt > 0 and i_cnt > b_cnt and (i_cnt / b_cnt) >= 1.5:
            regressions.append(item)

    new_errors.sort(key=lambda x: -x["incident_count"])
    regressions.sort(key=lambda x: (-(x["growth_ratio"] or 0.0), -x["delta_count"]))
    resolved.sort(key=lambda x: -x["baseline_count"])

    # Kaynak bazlı p50 / p95 gecikme karşılaştırması
    base_latencies: Dict[str, List[float]] = defaultdict(list)
    inc_latencies: Dict[str, List[float]] = defaultdict(list)
    for e in baseline_entries:
        if e.latency_ms is not None:
            base_latencies[e.source].append(e.latency_ms)
    for e in incident_entries:
        if e.latency_ms is not None:
            inc_latencies[e.source].append(e.latency_ms)

    latency_regressions: List[Dict[str, Any]] = []
    for src in sorted(set(base_latencies) & set(inc_latencies)):
        b_vals = base_latencies[src]
        i_vals = inc_latencies[src]
        b_p50 = _compute_percentile(b_vals, 50)
        i_p50 = _compute_percentile(i_vals, 50)
        b_p95 = _compute_percentile(b_vals, 95)
        i_p95 = _compute_percentile(i_vals, 95)
        if b_p95 is None or i_p95 is None:
            continue
        ratio = round(i_p95 / b_p95, 2) if b_p95 > 0 else None
        # En az %20 p95 artışı gösteren kaynakları regresyon olarak raporla
        if ratio is not None and ratio >= 1.2:
            latency_regressions.append(
                {
                    "source": src,
                    "baseline_samples": len(b_vals),
                    "incident_samples": len(i_vals),
                    "baseline_p50_ms": b_p50,
                    "incident_p50_ms": i_p50,
                    "baseline_p95_ms": b_p95,
                    "incident_p95_ms": i_p95,
                    "p95_delta_ms": round(i_p95 - b_p95, 2),
                    "p95_ratio": ratio,
                }
            )
    latency_regressions.sort(key=lambda x: -(x["p95_ratio"] or 0.0))

    # Olay döneminin kendi kök neden hipotezlerini de özet olarak ekle
    incident_analysis = analyze_entries(incident_entries, window_seconds=window_seconds)

    return {
        "baseline_total_lines": base_total,
        "incident_total_lines": inc_total,
        "baseline_error_count": baseline_errors,
        "incident_error_count": incident_errors,
        "baseline_error_rate_pct": base_rate,
        "incident_error_rate_pct": inc_rate,
        "error_rate_multiplier": rate_multiplier,
        "new_error_templates": new_errors[:max_items_per_category],
        "regression_spikes": regressions[:max_items_per_category],
        "resolved_error_templates": resolved[:max_items_per_category],
        "latency_regressions": latency_regressions,
        "incident_root_cause_hypotheses": incident_analysis.get("root_cause_hypotheses", [])[:5],
    }


def extract_stacktrace_insights(raw_log_text: str) -> List[Dict[str, Any]]:
    """Zaman damgasız ham terminal/stack trace metninden istisna ve çağrı çerçevelerini ayıklar."""
    insights: List[Dict[str, Any]] = []
    frames: List[Dict[str, Any]] = []
    exc_type: Optional[str] = None
    exc_msg: Optional[str] = None

    for line in raw_log_text.splitlines():
        py_match = PY_FRAME_REGEX.search(line)
        if py_match:
            frames.append(
                {
                    "file": py_match.group(1),
                    "line": int(py_match.group(2)),
                    "function": (py_match.group(3) or "").strip() or "<module>",
                }
            )
            continue

        java_js_match = JAVA_JS_FRAME_REGEX.search(line)
        if java_js_match:
            frames.append(
                {
                    "file": java_js_match.group(2),
                    "line": int(java_js_match.group(3)),
                    "function": java_js_match.group(1),
                }
            )
            continue

        exc_match = EXCEPTION_LINE_REGEX.match(line)
        if exc_match:
            exc_type = exc_match.group(1)
            exc_msg = exc_match.group(2).strip()
            insights.append(
                {
                    "exception_type": exc_type,
                    "exception_message": exc_msg,
                    "frames_count": len(frames),
                    "root_frame": frames[-1] if frames else None,
                    "frames_preview": frames[-5:],
                }
            )
            frames = []

    if not insights and frames:
        insights.append(
            {
                "exception_type": exc_type or "UnknownException",
                "exception_message": exc_msg or "",
                "frames_count": len(frames),
                "root_frame": frames[-1],
                "frames_preview": frames[-5:],
            }
        )

    return insights


def analyze_raw_stacktrace(
    raw_log_text: str,
    source_name: str = "terminal_output",
    window_seconds: int = 5,
) -> Dict[str, Any]:
    """Ham terminal çıktısı veya stack trace metnini katlayarak analiz eder."""
    entries = parse_log_lines(raw_log_text.splitlines(), source=source_name)
    result = analyze_entries(entries, window_seconds=window_seconds)

    stack_insights = extract_stacktrace_insights(raw_log_text)
    if stack_insights:
        result["stacktrace_insights"] = stack_insights

    return result
