"""FastMCP / MCPServer Sunucu Katmanı (Tools, Resources, Prompts & Transports).

Bu modül `mcp-root-cause-detective` aracını MCP istemcilerine `stdio`, `streamable-http`
veya `sse` üzerinden sunar.

Sağlanan MCP Araçları (Tools):
- `analyze_log_files`: Yerel / glob / `.gz` log dosyalarını analiz eder.
- `analyze_docker_containers`: Çalışan Docker konteynerlerinin loglarını toplar.
- `analyze_kubernetes_pods`: Kubernetes pod loglarını ve küme olaylarını (events) ilişkilendirir.
- `diagnose_raw_stacktrace`: Yapıştırılan ham stack trace çıktılarını çözümler.
- `inspect_error_cluster`: Belirli bir hata kümesinin tam stack trace ve ham örneklerini getirir.
- `trace_request_flow`: Belirli bir `trace_id` / `request_id` akışını uçtan uca izler.
- `get_timeline_slice`: Şüpheli bir zaman damgası etrafındaki ham log kesitini filtreler.
- `correlate_with_git_changes`: Olay başlangıç zamanını son Git commit'leriyle eşleştirir.

Sağlanan Kaynaklar (Resources) ve Şablonlar (Prompts):
- `detective://sessions`, `detective://analysis/latest`, `detective://analysis/{analysis_id}`
- `incident_postmortem`, `k8s_pod_triage`, `db_bottleneck_investigation`
"""

from __future__ import annotations

import argparse
import asyncio
import glob
import gzip
import json
import os
import subprocess
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dateutil import parser as date_parser

try:
    # mcp 2.x SDK standart içe aktarmaları
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.types import ToolAnnotations
except ImportError:  # pragma: no cover - mcp 1.x geriye dönük uyumluluk
    from mcp.server.fastmcp import Context  # type: ignore[import-not-found, no-redef]
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[import-not-found, no-redef]
    from mcp.types import ToolAnnotations  # type: ignore[import-not-found]

from .correlator import (
    analyze_entries,
    analyze_raw_stacktrace,
    compare_log_entries,
    query_cluster_details,
    query_timeline_slice,
    query_trace_flow,
)
from .models import (
    AnalysisReport,
    ClusterDetailsReport,
    ClusterOccurrenceModel,
    GitCommitModel,
    GitCorrelationReport,
    LogDiffReport,
    TimelineSliceEntryModel,
    TimelineSliceReport,
    TraceFlowReport,
    TraceStepModel,
)
from .parser import LogEntry, normalize_to_utc, parse_log_lines
from .redactor import redact_entries, redact_text
from .session_store import AnalysisSessionStore

# Büyük dosyalarda tüm dosyayı RAM'e yüklememek için sondan blok okuma eşiği (5 MB)
FAST_TAIL_SIZE_THRESHOLD_BYTES = 5 * 1024 * 1024
TAIL_CHUNK_SIZE_BYTES = 64 * 1024
SUBPROCESS_TIMEOUT_SECONDS = 15
# Paralel dosya ve alt süreç okuma sırasında sistem kaynaklarını korumak için eşzamanlılık sınırı
MAX_CONCURRENT_IO = 8

# Tüm araçlarımız salt-okunur ve deterministik teşhis araçlarıdır
READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

# Aşamalı keşif (drill-down) araçlarının paylaştığı bellek içi oturum deposu
session_store = AnalysisSessionStore(max_sessions=10)

# Çalışma zamanı güvenlik politikası (--allowed-roots ve --no-redact ile yapılandırılır)
_ALLOWED_ROOTS: List[Path] = []
_REDACT_SECRETS: bool = True


def configure_security(
    allowed_roots: Optional[List[str]] = None,
    redact_secrets: bool = True,
) -> None:
    """Sunucunun dosya erişim sınırlarını ve gizli veri maskeleme ayarını yapılandırır."""
    global _ALLOWED_ROOTS, _REDACT_SECRETS
    _ALLOWED_ROOTS = [Path(r).resolve() for r in (allowed_roots or []) if r.strip()]
    _REDACT_SECRETS = redact_secrets


def is_path_allowed(candidate: Path) -> bool:
    """Çözümlenmiş dosya yolunun `allowed_roots` sınırları içinde olup olmadığını denetler."""
    if not _ALLOWED_ROOTS:
        return True
    resolved = candidate.resolve()
    return any(resolved.is_relative_to(root) for root in _ALLOWED_ROOTS)


def _load_env_allowed_roots() -> List[str]:
    """`MCP_RCA_ALLOWED_ROOTS` ortam değişkeninden izin verilen dizin listesini okur."""
    raw = os.environ.get("MCP_RCA_ALLOWED_ROOTS", "").strip()
    if not raw:
        return []
    return [part.strip() for part in raw.split(os.pathsep) if part.strip()]

mcp = MCPServer(
    "RootCauseDetective",
    instructions=(
        "Sen kıdemli bir Sistem ve Hata Ayıklama Mühendisisin. "
        "İlk adımda `analyze_*` araçlarından gelen `root_cause_hypotheses`, `trace_correlations`, "
        "`error_spikes`, `mermaid_sequence_diagram` ve `unique_error_clusters[].template` "
        "alanlarını kullan. Sağlıklı dönemle karşılaştırma istendiğinde `compare_log_windows` "
        "aracını çalıştır. Detaya inmen gerektiğinde `analysis_id` ile `inspect_error_cluster`, "
        "`trace_request_flow`, `get_timeline_slice` ve `correlate_with_git_changes` araçlarını "
        "çağır. Sonuçları programcıya şu yapıda sun: "
        "1) Kök Neden Özeti (Tek cümlede asıl suçlu ve güven skoru), "
        "2) Olay Zinciri (Hangi servisin hangi sırayla diğerini tetiklediği + Mermaid diyagramı), "
        "3) Teknik Kanıt (Log satırı, satır numarası, şablon ve UTC zaman damgası), "
        "4) Adım Adım Çözüm Önerisi."
    ),
)


async def _report_progress(
    ctx: Optional[Context],
    progress: float,
    total: float,
    message: str,
) -> None:
    """Aktif bir MCP bağlamı varsa istemciye ilerleme ve bilgi mesajı gönderir."""
    if ctx is None:
        return
    try:
        await ctx.report_progress(progress=progress, total=total, message=message)
    except Exception:
        # İstemci progress desteklemiyorsa sessizce devam et
        pass


async def _run_subprocess(
    cmd: List[str],
    timeout: int = SUBPROCESS_TIMEOUT_SECONDS,
    combine_stderr: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Alt süreç komutlarını async olay döngüsünü kilitlemeden iş parçacığında çalıştırır."""

    def _exec() -> subprocess.CompletedProcess[str]:
        if combine_stderr:
            return subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout,
                check=True,
            )
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=True,
        )

    return await asyncio.to_thread(_exec)


def _fast_tail_plain_file(path: Path, max_lines: int) -> List[str]:
    """Çok büyük düz metin dosyalarının yalnızca son `max_lines` satırını sondan okuyarak alır."""
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        if file_size == 0:
            return []

        buffer = b""
        position = file_size
        lines_found = 0

        while position > 0 and lines_found <= max_lines:
            read_size = min(TAIL_CHUNK_SIZE_BYTES, position)
            position -= read_size
            f.seek(position)
            chunk = f.read(read_size)
            buffer = chunk + buffer
            lines_found = buffer.count(b"\n")

        decoded = buffer.decode("utf-8", errors="replace")
        return decoded.splitlines()[-max_lines:]


def read_tail_lines(path: Path, max_lines: int) -> Tuple[List[str], int]:
    """Bir log dosyasının son `max_lines` satırını ve başlangıç satır numarasını döndürür."""
    if max_lines <= 0:
        return [], 1

    # Sıkıştırılmış (.gz) dosyalar geriye seek desteklemediği için akış halinde deque ile okunur
    if path.suffix.lower() == ".gz":
        window: deque[str] = deque(maxlen=max_lines)
        total_lines = 0
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                total_lines += 1
                window.append(line.rstrip("\r\n"))
        start_line = max(1, total_lines - len(window) + 1)
        return list(window), start_line

    file_size = path.stat().st_size
    if file_size > FAST_TAIL_SIZE_THRESHOLD_BYTES:
        return _fast_tail_plain_file(path, max_lines), 1

    window = deque(maxlen=max_lines)
    total_lines = 0
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            total_lines += 1
            window.append(line.rstrip("\r\n"))
    start_line = max(1, total_lines - len(window) + 1)
    return list(window), start_line


def resolve_log_paths(
    file_paths: List[str],
) -> Tuple[List[Path], List[str], List[str]]:
    """Verilen dosya yollarını ve glob desenlerini güvenlik sınırlarıyla birlikte çözümler.

    Returns:
        (izin_verilen_dosyalar, bulunamayan_yollar, guvenlik_nedeniyle_reddedilenler)
    """
    resolved: List[Path] = []
    seen: set[Path] = set()
    missing: List[str] = []
    rejected: List[str] = []

    for raw_path in file_paths:
        if glob.has_magic(raw_path):
            matches = sorted(glob.glob(raw_path, recursive=True))
            if not matches:
                missing.append(raw_path)
                continue
            for match in matches:
                p = Path(match).resolve()
                if not p.is_file():
                    continue
                if not is_path_allowed(p):
                    rejected.append(str(p))
                    continue
                if p not in seen:
                    seen.add(p)
                    resolved.append(p)
            continue

        candidate = Path(raw_path)
        if not candidate.is_file():
            missing.append(raw_path)
            continue

        resolved_path = candidate.resolve()
        if not is_path_allowed(resolved_path):
            rejected.append(str(resolved_path))
            continue

        if resolved_path not in seen:
            seen.add(resolved_path)
            resolved.append(resolved_path)

    return resolved, missing, rejected


def _finalize_analysis_report(
    entries: List[LogEntry],
    sources: List[str],
    window_seconds: int,
    warnings: Optional[List[str]] = None,
    raw_dict_override: Optional[Dict[str, Any]] = None,
) -> AnalysisReport:
    """Gizli verileri maskeleyip analizi oturum deposuna kaydeder ve `AnalysisReport` döndürür."""
    if _REDACT_SECRETS:
        redact_entries(entries)

    result_dict = (
        raw_dict_override
        if raw_dict_override is not None
        else analyze_entries(entries, window_seconds=window_seconds)
    )
    result_dict["sources_scanned"] = sources
    if warnings:
        result_dict["warnings"] = warnings

    analysis_id = session_store.save(entries=entries, sources=sources, report_dict=result_dict)
    result_dict["analysis_id"] = analysis_id
    return AnalysisReport.model_validate(result_dict)


# ---------------------------------------------------------------------------
# Ana Analiz MCP Araçları (Tools)
# ---------------------------------------------------------------------------


async def _read_single_log_file(
    path: Path,
    tail_lines: int,
    semaphore: asyncio.Semaphore,
) -> Tuple[List[LogEntry], Optional[str]]:
    """Tek bir log dosyasını semafor koruması altında iş parçacığında okuyup ayrıştırır."""
    async with semaphore:
        try:
            lines, start_line = await asyncio.to_thread(read_tail_lines, path, tail_lines)
            entries = parse_log_lines(lines, source=path.name, start_line_number=start_line)
            return entries, None
        except OSError as exc:
            return [], f"{path}: {exc}"


async def _collect_log_entries_parallel(
    file_paths: List[str],
    tail_lines: int,
    ctx: Optional[Context] = None,
) -> Tuple[List[LogEntry], List[str], List[str]]:
    """Verilen dosya listesini `asyncio.gather` ile paralel okuyup uyarılarla birlikte döndürür."""
    resolved_files, missing_files, rejected_files = resolve_log_paths(file_paths)
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_IO)

    await _report_progress(
        ctx,
        1,
        2,
        f"{len(resolved_files)} dosya paralel okunuyor",
    )

    tasks = [_read_single_log_file(path, tail_lines, semaphore) for path in resolved_files]
    results = await asyncio.gather(*tasks) if tasks else []

    all_entries: List[LogEntry] = []
    read_errors: List[str] = []
    for entries, err in results:
        all_entries.extend(entries)
        if err:
            read_errors.append(err)

    warnings: List[str] = []
    if rejected_files:
        warnings.append(
            f"İzin verilen dizinler (allowed_roots) dışındaki yollar reddedildi: {rejected_files}"
        )
    if missing_files:
        warnings.append(f"Şu dosyalar veya desenler bulunamadı: {missing_files}")
    if read_errors:
        warnings.append(f"Okuma hatası oluşan dosyalar: {read_errors}")

    return all_entries, [p.name for p in resolved_files], warnings


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def analyze_log_files(
    file_paths: List[str],
    window_seconds: int = 5,
    tail_lines: int = 1000,
    ctx: Optional[Context] = None,
) -> AnalysisReport:
    """Birden fazla log dosyasını (.log, .txt, .jsonl, .gz) paralel okur ve korelasyon yapar.

    Glob desenlerini (ör. `./logs/*.log`) destekler, dönen `analysis_id` ile sonraki
    drill-down araçlarına (`inspect_error_cluster`, `trace_request_flow`) bağlanabilir.
    """
    safe_window = max(0, window_seconds)
    safe_tail = max(1, tail_lines)

    all_entries, sources, warnings = await _collect_log_entries_parallel(
        file_paths=file_paths,
        tail_lines=safe_tail,
        ctx=ctx,
    )
    await _report_progress(ctx, 2, 2, "Korelasyon çalıştırılıyor")

    return _finalize_analysis_report(
        entries=all_entries,
        sources=sources,
        window_seconds=safe_window,
        warnings=warnings,
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def compare_log_windows(
    baseline_paths: List[str],
    incident_paths: Optional[List[str]] = None,
    split_timestamp: Optional[str] = None,
    tail_lines: int = 2000,
    window_seconds: int = 5,
    ctx: Optional[Context] = None,
) -> LogDiffReport:
    """Sağlıklı (baseline) ve sorunlu (incident) dönem loglarını karşılaştırarak fark analizi yapar.

    İki kullanım modu destekler:
    1) Ayrı dosya/glob listeleri: `baseline_paths` (dün) vs `incident_paths` (bugün).
    2) Tek dosya/set üzerinde zaman kesmesi: `incident_paths` boş bırakılıp `split_timestamp`
       (ör. '2026-12-03T03:00:00Z') verilirse öncesi baseline, sonrası incident sayılır.
    """
    safe_tail = max(1, tail_lines)
    safe_window = max(0, window_seconds)

    if incident_paths is None and not split_timestamp:
        return LogDiffReport(
            error=(
                "Karşılaştırma için ya `incident_paths` listesi ya da tek seti ikiye bölecek "
                "`split_timestamp` (ör. '2026-12-03T03:00:00Z') parametresi verilmelidir."
            )
        )

    split_dt: Optional[datetime] = None
    if split_timestamp:
        try:
            split_dt = normalize_to_utc(date_parser.parse(split_timestamp))
        except (ValueError, TypeError) as exc:
            return LogDiffReport(
                error=f"Geçersiz `split_timestamp` değeri '{split_timestamp}': {exc}"
            )

    warnings: List[str] = []
    if incident_paths is not None:
        # Her iki dönemin dosyalarını aynı anda paralel topla
        (base_entries, base_sources, base_warn), (inc_entries, inc_sources, inc_warn) = (
            await asyncio.gather(
                _collect_log_entries_parallel(baseline_paths, safe_tail, ctx=ctx),
                _collect_log_entries_parallel(incident_paths, safe_tail, ctx=None),
            )
        )
        warnings.extend(base_warn)
        warnings.extend(inc_warn)
    else:
        assert split_dt is not None
        combined_entries, sources, base_warn = await _collect_log_entries_parallel(
            baseline_paths, safe_tail, ctx=ctx
        )
        warnings.extend(base_warn)
        base_sources = list(sources)
        inc_sources = list(sources)
        base_entries = [
            e
            for e in combined_entries
            if e.timestamp is not None and normalize_to_utc(e.timestamp) < split_dt
        ]
        inc_entries = [
            e
            for e in combined_entries
            if e.timestamp is not None and normalize_to_utc(e.timestamp) >= split_dt
        ]

    if _REDACT_SECRETS:
        redact_entries(base_entries)
        redact_entries(inc_entries)

    diff_dict = compare_log_entries(
        baseline_entries=base_entries,
        incident_entries=inc_entries,
        window_seconds=safe_window,
    )
    diff_dict["baseline_sources"] = base_sources
    diff_dict["incident_sources"] = inc_sources
    diff_dict["split_timestamp"] = split_dt.isoformat() if split_dt else None
    if warnings:
        diff_dict["warnings"] = warnings

    return LogDiffReport.model_validate(diff_dict)


async def _fetch_docker_container_entries(
    name: str,
    safe_tail: int,
    since: Optional[str],
    semaphore: asyncio.Semaphore,
) -> Tuple[str, List[LogEntry]]:
    """Tek bir Docker konteynerinin loglarını semafor korumasıyla paralel olarak çeker."""
    clean_name = name.strip()
    src_name = f"docker:{clean_name}"

    if not clean_name or clean_name.startswith("-"):
        return src_name, [
            LogEntry(None, src_name, "ERROR", f"Geçersiz konteyner adı: {name}", "")
        ]

    cmd = ["docker", "logs", "--timestamps", "--tail", str(safe_tail)]
    if since and since.strip():
        cmd.extend(["--since", since.strip()])
    cmd.append(clean_name)

    async with semaphore:
        try:
            logs_proc = await _run_subprocess(cmd, combine_stderr=True)
            return src_name, parse_log_lines(logs_proc.stdout.splitlines(), source=src_name)
        except subprocess.TimeoutExpired:
            return src_name, [
                LogEntry(
                    None,
                    src_name,
                    "ERROR",
                    f"Log okuma zaman aşımına uğradı ({SUBPROCESS_TIMEOUT_SECONDS}s)",
                    "",
                )
            ]
        except subprocess.CalledProcessError as exc:
            err_detail = exc.stderr.strip() if exc.stderr else str(exc)
            return src_name, [
                LogEntry(None, src_name, "ERROR", f"Log okuma hatası: {err_detail}", "")
            ]


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def analyze_docker_containers(
    container_names: Optional[List[str]] = None,
    tail_lines: int = 300,
    window_seconds: int = 5,
    since: Optional[str] = None,
    ctx: Optional[Context] = None,
) -> AnalysisReport:
    """Çalışan Docker konteynerlerinin loglarını paralel toplar ve hataları ilişkilendirir.

    Args:
        container_names: İncelenecek konteynerler (boşsa çalışan tüm konteynerler taranır).
        tail_lines: Her konteynerden alınacak son log satırı sayısı.
        window_seconds: Korelasyon zaman penceresi (saniye).
        since: İsteğe bağlı Docker zaman filtresi (ör. '15m', '1h', '2026-12-03T02:55:00Z').
    """
    safe_window = max(0, window_seconds)
    safe_tail = max(1, tail_lines)

    if since and since.strip().startswith("-"):
        return AnalysisReport(error=f"Geçersiz 'since' parametresi: {since}")

    try:
        if not container_names:
            ps_proc = await _run_subprocess(["docker", "ps", "--format", "{{.Names}}"])
            container_names = [c.strip() for c in ps_proc.stdout.splitlines() if c.strip()]
    except FileNotFoundError:
        return AnalysisReport(error="Docker CLI ('docker') sistemde bulunamadı.")
    except subprocess.TimeoutExpired:
        return AnalysisReport(
            error=f"Docker servisi {SUBPROCESS_TIMEOUT_SECONDS} saniye içinde yanıt vermedi."
        )
    except subprocess.CalledProcessError as exc:
        err_detail = exc.stderr.strip() if exc.stderr else str(exc)
        return AnalysisReport(error=f"Docker servisine erişilemedi: {err_detail}")

    if not container_names:
        return AnalysisReport(
            error="Çalışan veya belirtilen herhangi bir Docker konteyneri bulunamadı."
        )

    await _report_progress(
        ctx, 1, 2, f"{len(container_names)} Docker konteyneri paralel taranıyor"
    )
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_IO)
    results = await asyncio.gather(
        *[
            _fetch_docker_container_entries(name, safe_tail, since, semaphore)
            for name in container_names
        ]
    )

    all_entries: List[LogEntry] = []
    sources: List[str] = []
    for src_name, entries in results:
        sources.append(src_name)
        all_entries.extend(entries)

    await _report_progress(ctx, 2, 2, "Korelasyon tamamlanıyor")
    return _finalize_analysis_report(
        entries=all_entries,
        sources=sources,
        window_seconds=safe_window,
    )


async def _fetch_k8s_pod_entries(
    clean_ns: str,
    pod: str,
    safe_tail: int,
    since: Optional[str],
    semaphore: asyncio.Semaphore,
) -> Tuple[str, List[LogEntry]]:
    """Tek bir Kubernetes podunun loglarını semafor korumasıyla paralel olarak çeker."""
    clean_pod = pod.strip()
    src_name = f"k8s:{clean_ns}/{clean_pod}"

    if not clean_pod or clean_pod.startswith("-"):
        return src_name, [LogEntry(None, src_name, "ERROR", f"Geçersiz pod adı: {pod}", "")]

    log_cmd = [
        "kubectl",
        "logs",
        "-n",
        clean_ns,
        clean_pod,
        "--all-containers=true",
        "--timestamps=true",
        f"--tail={safe_tail}",
    ]
    if since and since.strip():
        log_cmd.append(f"--since={since.strip()}")

    async with semaphore:
        try:
            proc = await _run_subprocess(log_cmd, combine_stderr=True)
            return src_name, parse_log_lines(proc.stdout.splitlines(), source=src_name)
        except subprocess.TimeoutExpired:
            return src_name, [
                LogEntry(None, src_name, "ERROR", "Pod log okuma zaman aşımına uğradı", "")
            ]
        except subprocess.CalledProcessError as exc:
            err_detail = exc.stderr.strip() if exc.stderr else str(exc)
            return src_name, [
                LogEntry(None, src_name, "ERROR", f"Pod log okuma hatası: {err_detail}", "")
            ]


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def analyze_kubernetes_pods(
    namespace: str = "default",
    label_selector: Optional[str] = None,
    pod_names: Optional[List[str]] = None,
    tail_lines: int = 300,
    window_seconds: int = 5,
    since: Optional[str] = None,
    include_events: bool = True,
    ctx: Optional[Context] = None,
) -> AnalysisReport:
    """Kubernetes pod loglarını paralel toplar ve küme olaylarıyla (events) ilişkilendirir.

    Args:
        namespace: Taranacak Kubernetes namespace'i (varsayılan 'default').
        label_selector: İsteğe bağlı etiket filtresi (ör. 'app=payment').
        pod_names: Açık pod adları listesi (boş bırakılırsa namespace içindeki podlar listelenir).
        tail_lines: Her poddan alınacak son log satırı sayısı.
        window_seconds: Korelasyon zaman penceresi (saniye).
        since: İsteğe bağlı zaman filtresi (ör. '30m', '2h').
        include_events: True ise `kubectl get events` uyarı/hata olaylarını zaman çizelgesine ekler.
    """
    clean_ns = namespace.strip()
    if not clean_ns or clean_ns.startswith("-"):
        return AnalysisReport(error=f"Geçersiz namespace: {namespace}")
    if label_selector and label_selector.strip().startswith("-"):
        return AnalysisReport(error=f"Geçersiz label_selector: {label_selector}")
    if since and since.strip().startswith("-"):
        return AnalysisReport(error=f"Geçersiz since parametresi: {since}")

    safe_window = max(0, window_seconds)
    safe_tail = max(1, tail_lines)

    try:
        if not pod_names:
            get_cmd = ["kubectl", "get", "pods", "-n", clean_ns]
            if label_selector and label_selector.strip():
                get_cmd.extend(["-l", label_selector.strip()])
            get_cmd.extend(["-o", "jsonpath={.items[*].metadata.name}"])
            pods_proc = await _run_subprocess(get_cmd)
            pod_names = [p.strip() for p in pods_proc.stdout.split() if p.strip()]
    except FileNotFoundError:
        return AnalysisReport(error="Kubernetes CLI ('kubectl') sistemde bulunamadı.")
    except subprocess.TimeoutExpired:
        return AnalysisReport(
            error=f"kubectl komutu {SUBPROCESS_TIMEOUT_SECONDS} saniye içinde yanıt vermedi."
        )
    except subprocess.CalledProcessError as exc:
        err_detail = exc.stderr.strip() if exc.stderr else str(exc)
        return AnalysisReport(error=f"Kubernetes podları listelenemedi: {err_detail}")

    if not pod_names:
        return AnalysisReport(error=f"'{clean_ns}' namespace'inde eşleşen pod bulunamadı.")

    await _report_progress(ctx, 1, 2, f"{len(pod_names)} pod logu paralel alınıyor")
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_IO)
    pod_results = await asyncio.gather(
        *[
            _fetch_k8s_pod_entries(clean_ns, pod, safe_tail, since, semaphore)
            for pod in pod_names
        ]
    )

    all_entries: List[LogEntry] = []
    sources: List[str] = []
    for src_name, entries in pod_results:
        sources.append(src_name)
        all_entries.extend(entries)

    warnings: List[str] = []
    if include_events:
        await _report_progress(ctx, 2, 2, "Kubernetes events alınıyor")
        try:
            evt_proc = await _run_subprocess(
                ["kubectl", "get", "events", "-n", clean_ns, "-o", "json"]
            )
            evt_data = json.loads(evt_proc.stdout or "{}")
            evt_source = f"k8s-events:{clean_ns}"
            sources.append(evt_source)
            for item in evt_data.get("items", []):
                evt_type = str(item.get("type") or "Normal")
                reason = str(item.get("reason") or "Event")
                message = str(item.get("message") or "")
                obj_name = str(item.get("involvedObject", {}).get("name") or "")
                ts_raw = (
                    item.get("lastTimestamp")
                    or item.get("eventTime")
                    or item.get("metadata", {}).get("creationTimestamp")
                )
                ts_dt: Optional[datetime] = None
                if ts_raw:
                    try:
                        ts_dt = normalize_to_utc(date_parser.parse(str(ts_raw)))
                    except Exception:
                        ts_dt = None

                # Warning olaylarını (BackOff, OOMKilling, Unhealthy) güçlü sinyal say
                level = "INFO"
                if evt_type.lower() == "warning":
                    is_critical = any(
                        kw in f"{reason} {message}".lower()
                        for kw in ("oom", "kill", "backoff", "failed", "unhealthy")
                    )
                    level = "ERROR" if is_critical else "WARN"

                full_msg = f"[{reason}] ({obj_name}) {message}".strip()
                all_entries.append(
                    LogEntry(
                        timestamp=ts_dt,
                        source=evt_source,
                        level=level,
                        message=full_msg,
                        raw=full_msg,
                        format_hint="k8s_event",
                    )
                )
        except Exception as exc:
            warnings.append(f"Kubernetes eventleri okunamadı: {exc}")

    return _finalize_analysis_report(
        entries=all_entries,
        sources=sources,
        window_seconds=safe_window,
        warnings=warnings,
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def diagnose_raw_stacktrace(
    raw_log_text: str,
    source_name: str = "terminal_output",
    window_seconds: int = 5,
    ctx: Optional[Context] = None,
) -> AnalysisReport:
    """Terminalden yapıştırılan karmaşık hata çıktılarını ve stack trace yığınlarını analiz eder."""
    await _report_progress(ctx, 1, 1, "Stack trace ayrıştırılıyor")
    sanitized_text = redact_text(raw_log_text) if _REDACT_SECRETS else raw_log_text
    entries = parse_log_lines(sanitized_text.splitlines(), source=source_name)
    raw_dict = analyze_raw_stacktrace(
        raw_log_text=sanitized_text,
        source_name=source_name,
        window_seconds=max(0, window_seconds),
    )
    return _finalize_analysis_report(
        entries=entries,
        sources=[source_name],
        window_seconds=max(0, window_seconds),
        raw_dict_override=raw_dict,
    )


# ---------------------------------------------------------------------------
# Aşamalı Derinleşme (Drill-Down) & Git Korelasyon Araçları
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def inspect_error_cluster(
    signature: str,
    analysis_id: Optional[str] = None,
    max_samples: int = 5,
) -> ClusterDetailsReport:
    """Belirli bir hata kümesinin (`signature`) tam stack trace ve ham örneklerini getirir.

    Önceki `analyze_*` çıktısında görülen küme kimliğiyle çağrılır; dosyaları yeniden okumaz.
    """
    session = session_store.get(analysis_id)
    if session is None:
        return ClusterDetailsReport(
            analysis_id=analysis_id or "none",
            signature=signature,
            error=(
                "Aktif veya belirtilen analysis_id oturumu bulunamadı. "
                "Önce bir analyze_* aracı çalıştırın."
            ),
        )

    details = query_cluster_details(session.entries, signature=signature, max_samples=max_samples)
    if not details["found"]:
        return ClusterDetailsReport(
            analysis_id=session.analysis_id,
            signature=signature,
            error=f"'{signature}' imzasına sahip hata kümesi bu oturumda bulunamadı.",
        )

    cluster_meta = next(
        (
            c
            for c in session.report_dict.get("unique_error_clusters", [])
            if c.get("signature") == signature
        ),
        {},
    )
    return ClusterDetailsReport(
        analysis_id=session.analysis_id,
        signature=signature,
        template=str(cluster_meta.get("template", "")),
        total_occurrences=details["total_occurrences"],
        sources=details["sources"],
        samples=[ClusterOccurrenceModel.model_validate(s) for s in details["samples"]],
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def trace_request_flow(
    correlation_id: str,
    analysis_id: Optional[str] = None,
) -> TraceFlowReport:
    """Belirli bir `trace_id` veya `request_id` değerinin tüm servislerdeki akışını çıkarır."""
    session = session_store.get(analysis_id)
    if session is None:
        return TraceFlowReport(
            analysis_id=analysis_id or "none",
            correlation_id=correlation_id,
            error="Aktif veya belirtilen analysis_id oturumu bulunamadı.",
        )

    flow = query_trace_flow(session.entries, correlation_id=correlation_id)
    if not flow["found"]:
        return TraceFlowReport(
            analysis_id=session.analysis_id,
            correlation_id=correlation_id,
            error=f"'{correlation_id}' kimliğine ait hiçbir log kaydı bulunamadı.",
        )

    return TraceFlowReport(
        analysis_id=session.analysis_id,
        correlation_id=correlation_id,
        services_involved=flow["services_involved"],
        total_events=len(flow["steps"]),
        total_duration_ms=flow["total_duration_ms"],
        steps=[TraceStepModel.model_validate(s) for s in flow["steps"]],
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def get_timeline_slice(
    center_timestamp: str,
    window_seconds: int = 5,
    sources: Optional[List[str]] = None,
    min_level: str = "DEBUG",
    analysis_id: Optional[str] = None,
    limit: int = 50,
) -> TimelineSliceReport:
    """Şüpheli bir UTC anının ±N saniye etrafındaki filtrelenmiş ham log kesitini döndürür."""
    session = session_store.get(analysis_id)
    if session is None:
        return TimelineSliceReport(
            analysis_id=analysis_id or "none",
            center_timestamp=center_timestamp,
            window_seconds=window_seconds,
            error="Aktif veya belirtilen analysis_id oturumu bulunamadı.",
        )

    try:
        sliced = query_timeline_slice(
            session.entries,
            center_timestamp=center_timestamp,
            window_seconds=window_seconds,
            sources=sources,
            min_level=min_level,
            limit=limit,
        )
    except (ValueError, TypeError) as exc:
        return TimelineSliceReport(
            analysis_id=session.analysis_id,
            center_timestamp=center_timestamp,
            window_seconds=window_seconds,
            error=f"Geçersiz zaman damgası formatı '{center_timestamp}': {exc}",
        )

    return TimelineSliceReport(
        analysis_id=session.analysis_id,
        center_timestamp=sliced["center_utc"],
        window_seconds=max(0, window_seconds),
        total_matched=sliced["total_matched"],
        entries=[TimelineSliceEntryModel.model_validate(e) for e in sliced["entries"]],
    )


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS, structured_output=True)
async def correlate_with_git_changes(
    repo_path: str = ".",
    incident_timestamp: Optional[str] = None,
    lookback_hours: int = 24,
    max_commits: int = 20,
) -> GitCorrelationReport:
    """Son Git commit'lerini olay zamanıyla eşleştirerek olası hatalı değişiklikleri bulur.

    `incident_timestamp` boş bırakılırsa en son analiz oturumundaki en erken hata zamanı kullanılır.
    """
    safe_lookback = max(1, lookback_hours)
    safe_max = max(1, min(100, max_commits))

    if not is_path_allowed(Path(repo_path)):
        return GitCorrelationReport(
            repo_path=repo_path,
            lookback_hours=safe_lookback,
            error=f"Güvenlik sınırları (allowed_roots) dışındaki depo yolu reddedildi: {repo_path}",
        )

    target_dt: Optional[datetime] = None
    if incident_timestamp:
        try:
            target_dt = normalize_to_utc(date_parser.parse(incident_timestamp))
        except (ValueError, TypeError) as exc:
            return GitCorrelationReport(
                repo_path=repo_path,
                lookback_hours=safe_lookback,
                error=f"Geçersiz incident_timestamp '{incident_timestamp}': {exc}",
            )
    else:
        latest = session_store.get()
        if latest:
            first_seens = [
                c.get("first_seen")
                for c in latest.report_dict.get("unique_error_clusters", [])
                if c.get("first_seen") and c.get("first_seen") != "Bilinmiyor"
            ]
            if first_seens:
                earliest_iso = min(first_seens)
                target_dt = normalize_to_utc(date_parser.parse(earliest_iso))

    cmd = [
        "git",
        "-C",
        repo_path,
        "log",
        f"-n{safe_max}",
        "--format=%H%x1f%an%x1f%aI%x1f%s",
    ]
    try:
        proc = await _run_subprocess(cmd)
    except FileNotFoundError:
        return GitCorrelationReport(
            repo_path=repo_path,
            lookback_hours=safe_lookback,
            error="Git CLI ('git') sistemde bulunamadı.",
        )
    except subprocess.TimeoutExpired:
        return GitCorrelationReport(
            repo_path=repo_path,
            lookback_hours=safe_lookback,
            error=f"git log komutu {SUBPROCESS_TIMEOUT_SECONDS} saniye içinde yanıt vermedi.",
        )
    except subprocess.CalledProcessError as exc:
        err_detail = exc.stderr.strip() if exc.stderr else str(exc)
        return GitCorrelationReport(
            repo_path=repo_path,
            lookback_hours=safe_lookback,
            error=f"Git geçmişi okunamadı: {err_detail}",
        )

    commits: List[GitCommitModel] = []
    suspect_count = 0
    lookback_minutes = safe_lookback * 60.0

    for line in proc.stdout.splitlines():
        parts = line.split("\x1f")
        if len(parts) != 4:
            continue
        commit_hash, author, raw_ts, subject = parts
        minutes_before: Optional[float] = None
        is_suspect = False

        try:
            commit_dt = normalize_to_utc(date_parser.parse(raw_ts))
            if target_dt is not None:
                minutes_before = round((target_dt - commit_dt).total_seconds() / 60.0, 1)
                # Olaydan hemen önceki [0, lookback_hours] aralığındaki commit'leri işaretle
                if 0.0 <= minutes_before <= lookback_minutes:
                    is_suspect = True
                    suspect_count += 1
        except (ValueError, TypeError):
            pass

        commits.append(
            GitCommitModel(
                commit_hash=commit_hash[:10],
                author=author,
                timestamp=raw_ts,
                subject=subject,
                minutes_before_incident=minutes_before,
                is_recent_suspect=is_suspect,
            )
        )

    return GitCorrelationReport(
        repo_path=str(Path(repo_path).resolve()),
        incident_timestamp=target_dt.isoformat() if target_dt else None,
        lookback_hours=safe_lookback,
        commits_analyzed=len(commits),
        suspect_commits_count=suspect_count,
        commits=commits,
    )


# ---------------------------------------------------------------------------
# MCP Kaynakları (Resources)
# ---------------------------------------------------------------------------


@mcp.resource("detective://sessions", mime_type="application/json")
def get_sessions_resource() -> str:
    """Bellekte tutulan analiz oturumlarının özet listesini JSON olarak döndürür."""
    return json.dumps({"sessions": session_store.list_sessions()}, ensure_ascii=False, indent=2)


@mcp.resource("detective://analysis/latest", mime_type="application/json")
def get_latest_analysis_resource() -> str:
    """En son gerçekleştirilen analiz raporunu JSON olarak döndürür."""
    session = session_store.get()
    if session is None:
        return json.dumps(
            {"message": "Henüz tamamlanmış bir analiz oturumu yok."},
            ensure_ascii=False,
        )
    return json.dumps(session.report_dict, ensure_ascii=False, indent=2)


@mcp.resource("detective://analysis/{analysis_id}", mime_type="application/json")
def get_analysis_by_id_resource(analysis_id: str) -> str:
    """Belirli bir `analysis_id` oturumunun özet raporunu JSON olarak döndürür."""
    session = session_store.get(analysis_id)
    if session is None:
        return json.dumps(
            {"error": f"'{analysis_id}' kimlikli analiz oturumu bulunamadı."},
            ensure_ascii=False,
        )
    return json.dumps(session.report_dict, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# MCP İstem Şablonları (Prompts)
# ---------------------------------------------------------------------------


@mcp.prompt(
    description="SRE standartlarında olay sonrası kök neden ve postmortem raporu hazırlar."
)
def incident_postmortem(service_name: str, incident_summary: str = "") -> str:
    """Kapsamlı bir olay sonrası inceleme (Postmortem) istemi üretir."""
    summary_clause = f" Olay özeti: {incident_summary}." if incident_summary else ""
    return (
        f"'{service_name}' servisindeki olay için SRE Postmortem başlat.{summary_clause}\n"
        "Adımlar:\n"
        "1. İlgili log dosyalarını (`analyze_log_files`), Docker konteynerlerini "
        "(`analyze_docker_containers`) veya podları (`analyze_kubernetes_pods`) tara.\n"
        "2. En yüksek güven skorlu `root_cause_hypotheses` ve `trace_correlations` kayıtlarını "
        "belirle.\n"
        "3. Gerekirse `inspect_error_cluster` ile tam stack trace'i ve "
        "`correlate_with_git_changes` ile olay öncesi son commit'leri kontrol et.\n"
        "4. Çıktıyı şu başlıklarla üret: Kök Neden Özeti, Etki ve Zaman Çizelgesi "
        "(Mermaid diyagramı dahil), Teknik Kanıtlar, Kalıcı Çözüm ve Önleyici Aksiyonlar."
    )


@mcp.prompt(
    description="Kubernetes pod çökme ve OOMKilled durumları için adım adım triage rehberi."
)
def k8s_pod_triage(namespace: str = "default", label_selector: str = "") -> str:
    """Kubernetes pod teşhisi için hazır iş akışı istemi üretir."""
    selector_note = f" (label_selector='{label_selector}')" if label_selector else ""
    return (
        f"Kubernetes '{namespace}' namespace'indeki{selector_note} podları incele:\n"
        "1. `analyze_kubernetes_pods` aracını `include_events=True` ile çalıştır.\n"
        "2. OOMKilled, CrashLoopBackOff, Readiness/Liveness probe veya ImagePullBackOff "
        "sinyallerini ayır.\n"
        "3. Tekrarlayan hata kümeleri için `inspect_error_cluster` ile kök stack trace'i "
        "kontrol et.\n"
        "4. Somut `kubectl` doğrulama ve YAML/kaynak limiti çözüm önerileri sun."
    )


@mcp.prompt(
    description="Veritabanı kilitlenmesi (deadlock/lock) ve uygulama 5xx korelasyonu başlatır."
)
def db_bottleneck_investigation(db_log_path: str, app_log_path: str) -> str:
    """Veritabanı ve uygulama loglarını birlikte korele etmek için istem üretir."""
    return (
        f"Veritabanı ({db_log_path}) ve uygulama ({app_log_path}) loglarını birlikte analiz et:\n"
        "1. Her iki dosyayı `analyze_log_files` ile `window_seconds=10` kullanarak tara.\n"
        "2. `root_cause_hypotheses` içinde `db_log` kaynaklı `WARN`/`ERROR` veya "
        "`DETAIL`/`STATEMENT` kayıtlarının uygulama `500`/`502`/`504` hatalarından "
        "kaç milisaniye önce oluştuğunu belirle.\n"
        "3. Gerekirse `get_timeline_slice` ile kilitlenme anındaki tüm sorgu sırasını çıkar."
    )


# ---------------------------------------------------------------------------
# CLI Giriş Noktası (stdio / streamable-http / sse)
# ---------------------------------------------------------------------------


def build_cli_parser() -> argparse.ArgumentParser:
    """Komut satırı transport seçeneklerini ayrıştıran parser'ı oluşturur."""
    cli = argparse.ArgumentParser(
        prog="mcp-root-cause-detective",
        description="Çok kaynaklı log korelasyonu ve kök neden analizi yapan MCP sunucusu.",
    )
    cli.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="Kullanılacak MCP iletişim katmanı (varsayılan: stdio).",
    )
    cli.add_argument(
        "--host",
        default="127.0.0.1",
        help="HTTP/SSE transportu için dinlenecek adres (varsayılan: 127.0.0.1).",
    )
    cli.add_argument(
        "--port",
        type=int,
        default=8000,
        help="HTTP/SSE transportu için port numarası (varsayılan: 8000).",
    )
    cli.add_argument(
        "--allowed-roots",
        nargs="*",
        default=None,
        help="Okumaya izin verilen kök dizinler (boşsa MCP_RCA_ALLOWED_ROOTS kullanılır).",
    )
    cli.add_argument(
        "--no-redact",
        action="store_true",
        help="Otomatik Secret ve PII maskelemeyi devre dışı bırakır (yalnızca yerel test için).",
    )
    return cli


def main(argv: Optional[List[str]] = None) -> None:
    """MCP sunucusunu güvenlik politikasıyla yapılandırıp seçilen transport ile başlatır."""
    args = build_cli_parser().parse_args(argv)
    roots = args.allowed_roots if args.allowed_roots is not None else _load_env_allowed_roots()
    configure_security(allowed_roots=roots, redact_secrets=not args.no_redact)

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        mcp.run(transport=args.transport, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
