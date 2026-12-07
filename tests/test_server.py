"""server.py araçları, kaynakları, promptları ve I/O yardımcıları için testler."""

import asyncio
import gzip
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from mcp_root_cause_detective.log_reader import FAST_TAIL_SIZE_THRESHOLD_BYTES
from mcp_root_cause_detective.server import (
    analyze_docker_containers,
    analyze_kubernetes_pods,
    analyze_log_files,
    build_cli_parser,
    compare_log_windows,
    configure_security,
    correlate_with_git_changes,
    diagnose_raw_stacktrace,
    get_latest_analysis_resource,
    get_sessions_resource,
    get_timeline_slice,
    inspect_error_cluster,
    mcp,
    read_tail_lines,
    session_store,
    trace_request_flow,
)


def setup_function() -> None:
    """Her test öncesinde oturum deposunu ve varsayılan güvenlik ayarlarını sıfırlar."""
    session_store.clear()
    configure_security(allowed_roots=None, redact_secrets=True)


def test_analyze_log_files_glob_and_missing_warning() -> None:
    """Glob deseni ile dosya okuma, structured output ve bulunamayan dosya uyarısını doğrular."""
    sample_glob = str(Path(__file__).parent / "sample_logs" / "*.log")
    missing_path = str(Path(__file__).parent / "non_existent_file.log")

    result = asyncio.run(
        analyze_log_files([sample_glob, missing_path], window_seconds=5, tail_lines=100)
    )

    assert result.analysis_id is not None
    assert result.total_errors_found == 3
    assert set(result.sources_scanned) == {"app.log", "db.log"}
    assert any("non_existent_file.log" in w for w in result.warnings)
    assert result.mermaid_sequence_diagram is not None
    assert "sequenceDiagram" in result.mermaid_sequence_diagram


def test_read_tail_lines_gzip_support(tmp_path: Path) -> None:
    """.gz uzantılı sıkıştırılmış log dosyalarının son N satırının okunabildiğini test eder."""
    gz_file = tmp_path / "rotated.log.1.gz"
    content = "\n".join(f"2026-12-03 03:00:{i:02d}.000 INFO line {i}" for i in range(1, 21))
    with gzip.open(gz_file, "wt", encoding="utf-8") as f:
        f.write(content + "\n")

    lines, start_line = read_tail_lines(gz_file, max_lines=5)

    assert len(lines) == 5
    assert start_line == 16
    assert "line 16" in lines[0]
    assert "line 20" in lines[-1]


def test_read_tail_lines_large_file_fast_seek(tmp_path: Path) -> None:
    """5 MB eşiğinden büyük düz metin dosyalarında sondan blok okuma yolunu doğrular."""
    big_file = tmp_path / "huge.log"
    chunk_line = "2026-12-03 03:00:00.000 INFO " + ("X" * 200) + "\n"
    repeat_count = (FAST_TAIL_SIZE_THRESHOLD_BYTES // len(chunk_line)) + 50

    with big_file.open("w", encoding="utf-8") as f:
        f.write(chunk_line * repeat_count)
        f.write("2026-12-03 03:01:00.000 ERROR Final tail error\n")

    lines, _ = read_tail_lines(big_file, max_lines=3)

    assert len(lines) == 3
    assert "Final tail error" in lines[-1]


def test_drilldown_inspect_trace_and_timeline_slice(tmp_path: Path) -> None:
    """inspect_error_cluster, trace_request_flow ve get_timeline_slice araçlarını test eder."""
    gw_log = tmp_path / "gateway.log"
    pay_log = tmp_path / "payment.log"
    gw_log.write_text(
        "2026-12-03T03:00:10.000Z INFO trace_id=tr-abc123 POST /pay started\n"
        "2026-12-03T03:00:10.500Z ERROR trace_id=tr-abc123 Gateway got 502 from payment\n",
        encoding="utf-8",
    )
    pay_log.write_text(
        "2026-12-03T03:00:10.200Z ERROR trace_id=tr-abc123 DB pool exhausted\n"
        "Traceback (most recent call last):\n"
        '  File "pay.py", line 10, in charge\n'
        "TimeoutError: pool wait timed out\n",
        encoding="utf-8",
    )

    report = asyncio.run(analyze_log_files([str(gw_log), str(pay_log)], window_seconds=5))
    assert report.analysis_id is not None

    # 1. Küme detay incelemesi (payment.log hatasının katlanmış stack trace'ini doğrulama)
    pay_cluster = next(
        c for c in report.unique_error_clusters if c.source == "payment.log"
    )
    details = asyncio.run(
        inspect_error_cluster(signature=pay_cluster.signature, analysis_id=report.analysis_id)
    )
    assert details.error is None
    assert details.total_occurrences == 1
    assert details.samples[0].stacktrace is not None
    assert "TimeoutError: pool wait timed out" in details.samples[0].stacktrace

    # 2. Trace akışı incelemesi
    flow = asyncio.run(trace_request_flow("trace_id:tr-abc123", analysis_id=report.analysis_id))
    assert flow.error is None
    assert flow.services_involved == ["gateway.log", "payment.log"]
    assert flow.total_events == 3
    assert flow.total_duration_ms == 500.0

    # 3. Zaman kesiti incelemesi (yalnızca ERROR seviyesi filtresiyle)
    sliced = asyncio.run(
        get_timeline_slice(
            center_timestamp="2026-12-03T03:00:10.300Z",
            window_seconds=2,
            min_level="ERROR",
            analysis_id=report.analysis_id,
        )
    )
    assert sliced.total_matched == 2
    assert all(e.level == "ERROR" for e in sliced.entries)

    # 4. MCP Resource çıktıları
    sessions_json = json.loads(get_sessions_resource())
    assert len(sessions_json["sessions"]) == 1
    latest_json = json.loads(get_latest_analysis_resource())
    assert latest_json["analysis_id"] == report.analysis_id


def test_analyze_docker_containers_timeout_and_success() -> None:
    """Docker komutlarında zaman aşımı korumasını ve başarılı log toplama akışını doğrular."""
    ps_mock = MagicMock(stdout="api\n")
    logs_mock = MagicMock(
        stdout="2026-12-03T03:00:12.000Z ERROR Connection refused to postgres\n"
    )

    with patch("mcp_root_cause_detective.server.subprocess.run", side_effect=[ps_mock, logs_mock]):
        ok_res = asyncio.run(
            analyze_docker_containers(tail_lines=50, window_seconds=5, since="15m")
        )

    assert ok_res.error is None
    assert ok_res.total_errors_found == 1
    assert ok_res.unique_error_clusters[0].source == "docker:api"

    with patch(
        "mcp_root_cause_detective.server.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="docker ps", timeout=15),
    ):
        timeout_res = asyncio.run(analyze_docker_containers())

    assert timeout_res.error is not None
    assert "yanıt vermedi" in timeout_res.error

    invalid_res = asyncio.run(analyze_docker_containers(container_names=["--privileged"]))
    assert invalid_res.total_errors_found == 1
    assert "Geçersiz konteyner adı" in invalid_res.unique_error_clusters[0].sample_message


def test_analyze_kubernetes_pods_with_events() -> None:
    """Kubernetes pod logları ve k8s Warning eventlerinin birlikte korele edildiğini doğrular."""
    pods_out = MagicMock(stdout="payment-pod-1\n")
    pod_logs_out = MagicMock(
        stdout="2026-12-03T03:00:12.010Z ERROR Worker exited with signal 9\n"
    )
    events_payload = {
        "items": [
            {
                "type": "Warning",
                "reason": "OOMKilling",
                "message": "Memory cgroup out of memory: Killed process 42",
                "involvedObject": {"name": "payment-pod-1"},
                "lastTimestamp": "2026-12-03T03:00:11.900Z",
            }
        ]
    }
    events_out = MagicMock(stdout=json.dumps(events_payload))

    with patch(
        "mcp_root_cause_detective.server.subprocess.run",
        side_effect=[pods_out, pod_logs_out, events_out],
    ):
        res = asyncio.run(analyze_kubernetes_pods(namespace="prod", label_selector="app=payment"))

    assert res.error is None
    assert res.total_errors_found == 2
    assert "k8s-events:prod" in res.sources_scanned
    assert res.root_cause_hypotheses
    assert res.root_cause_hypotheses[0].suspected_trigger_source == "k8s-events:prod"


def test_correlate_with_git_changes_detects_recent_suspect() -> None:
    """Olay zamanından hemen önce yapılan commit'lerin şüpheli işaretlendiğini doğrular."""
    git_stdout = (
        "abcdef1234567890\x1fAlice\x1f2026-12-03T02:45:00+00:00\x1ffix: tune db pool size\n"
        "1234567890abcdef\x1fBob\x1f2026-11-01T10:00:00+00:00\x1fchore: initial commit\n"
    )
    git_mock = MagicMock(stdout=git_stdout)

    with patch("mcp_root_cause_detective.server.subprocess.run", return_value=git_mock):
        res = asyncio.run(
            correlate_with_git_changes(
                repo_path=".",
                incident_timestamp="2026-12-03T03:00:00Z",
                lookback_hours=2,
            )
        )

    assert res.error is None
    assert res.commits_analyzed == 2
    assert res.suspect_commits_count == 1
    assert res.commits[0].is_recent_suspect is True
    assert res.commits[0].minutes_before_incident == 15.0
    assert res.commits[1].is_recent_suspect is False


def test_diagnose_raw_stacktrace_tool() -> None:
    """MCP tool sarmalayıcısının ham stack trace analizini döndürdüğünü doğrular."""
    res = asyncio.run(
        diagnose_raw_stacktrace("Traceback (most recent call last):\nValueError: bad id")
    )
    assert res.total_errors_found == 1
    assert res.analysis_id is not None


def test_mcp_server_registers_tools_resources_prompts_and_cli() -> None:
    """MCP sunucusunun tüm araç, şema, kaynak, prompt ve CLI seçeneklerini doğrular."""
    tools = asyncio.run(mcp.list_tools())
    tool_names = {t.name for t in tools}
    expected_tools = {
        "analyze_log_files",
        "compare_log_windows",
        "analyze_docker_containers",
        "analyze_kubernetes_pods",
        "diagnose_raw_stacktrace",
        "inspect_error_cluster",
        "trace_request_flow",
        "get_timeline_slice",
        "correlate_with_git_changes",
    }
    assert expected_tools.issubset(tool_names)
    for tool in tools:
        assert tool.output_schema is not None
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True

    prompts = asyncio.run(mcp.list_prompts())
    prompt_names = {p.name for p in prompts}
    assert {"incident_postmortem", "k8s_pod_triage", "db_bottleneck_investigation"}.issubset(
        prompt_names
    )

    resources = asyncio.run(mcp.list_resources())
    resource_uris = {str(r.uri) for r in resources}
    assert "detective://sessions" in resource_uris
    assert "detective://analysis/latest" in resource_uris

    args = build_cli_parser().parse_args(
        [
            "--transport",
            "streamable-http",
            "--port",
            "9090",
            "--allowed-roots",
            "/var/log",
            "--no-redact",
        ]
    )
    assert args.transport == "streamable-http"
    assert args.port == 9090
    assert args.allowed_roots == ["/var/log"]
    assert args.no_redact is True


def test_allowed_roots_blocks_path_traversal_and_redacts_secrets(tmp_path: Path) -> None:
    """`allowed_roots` dışı yolların reddedildiğini ve gizli verilerin maskelendiğini doğrular."""
    allowed_dir = tmp_path / "allowed"
    secret_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    secret_dir.mkdir()

    safe_log = allowed_dir / "app.log"
    outside_log = secret_dir / "private.log"
    safe_log.write_text(
        "2026-12-03T03:00:12Z ERROR DB auth failed for postgresql://dbuser:RealPass123@db:5432/app\n",
        encoding="utf-8",
    )
    outside_log.write_text(
        "2026-12-03T03:00:12Z ERROR Should never be read\n",
        encoding="utf-8",
    )

    configure_security(allowed_roots=[str(allowed_dir)], redact_secrets=True)

    traversal_attempt = str(allowed_dir / ".." / "outside" / "private.log")
    report = asyncio.run(analyze_log_files([str(safe_log), traversal_attempt]))

    assert report.sources_scanned == ["app.log"]
    assert any("allowed_roots" in w for w in report.warnings)
    assert "RealPass123" not in report.unique_error_clusters[0].sample_message
    assert "<REDACTED_CREDENTIALS>" in report.unique_error_clusters[0].sample_message

    git_res = asyncio.run(correlate_with_git_changes(repo_path=str(secret_dir)))
    assert git_res.error is not None
    assert "allowed_roots" in git_res.error


def test_compare_log_windows_two_files_and_split_timestamp(tmp_path: Path) -> None:
    """`compare_log_windows` aracının hem iki dosya hem de tek dosya zaman kesme modunu doğrular."""
    yesterday = tmp_path / "app.yesterday.log"
    today = tmp_path / "app.today.log"
    yesterday.write_text(
        "2026-12-02T03:00:00Z INFO GET /ok 200 latency=15ms\n"
        "2026-12-02T03:00:01Z ERROR Old minor error\n",
        encoding="utf-8",
    )
    today.write_text(
        "2026-12-03T03:00:00Z INFO GET /ok 200 latency=900ms\n"
        "2026-12-03T03:00:01Z ERROR New Redis OOM password=supersecret\n"
        "2026-12-03T03:00:02Z ERROR New Redis OOM password=supersecret\n",
        encoding="utf-8",
    )

    # 1. Ayrı dosyalar modu
    diff_two = asyncio.run(
        compare_log_windows(
            baseline_paths=[str(yesterday)],
            incident_paths=[str(today)],
        )
    )
    assert diff_two.error is None
    assert diff_two.baseline_error_count == 1
    assert diff_two.incident_error_count == 2
    assert len(diff_two.new_error_templates) == 1
    assert "supersecret" not in diff_two.new_error_templates[0].sample_message
    assert "<REDACTED_SECRET>" in diff_two.new_error_templates[0].sample_message

    # 2. Tek dosya + split_timestamp modu
    combined = tmp_path / "combined.log"
    combined.write_text(
        "2026-12-03T02:50:00Z INFO Health OK\n"
        "2026-12-03T03:05:00Z ERROR Upstream 502 Bad Gateway\n",
        encoding="utf-8",
    )
    diff_split = asyncio.run(
        compare_log_windows(
            baseline_paths=[str(combined)],
            split_timestamp="2026-12-03T03:00:00Z",
        )
    )
    assert diff_split.error is None
    assert diff_split.baseline_error_count == 0
    assert diff_split.incident_error_count == 1
    assert len(diff_split.new_error_templates) == 1

    # 3. Eksik parametre kontrolü
    invalid = asyncio.run(compare_log_windows(baseline_paths=[str(combined)]))
    assert invalid.error is not None


def test_parallel_docker_multi_container_ingestion() -> None:
    """Birden fazla Docker konteynerinin paralel olarak toplanıp ilişkilendirildiğini doğrular."""

    def _fake_docker(cmd: list[str], **kwargs: object) -> MagicMock:
        container = cmd[-1]
        if container == "db":
            return MagicMock(stdout="2026-12-03T03:00:11.900Z WARN Deadlock lock wait\n")
        if container == "api":
            return MagicMock(stdout="2026-12-03T03:00:12.000Z ERROR HTTP 500 Checkout aborted\n")
        return MagicMock(stdout="2026-12-03T03:00:11.500Z INFO Worker ready\n")

    with patch("mcp_root_cause_detective.server.subprocess.run", side_effect=_fake_docker):
        res = asyncio.run(analyze_docker_containers(container_names=["worker", "db", "api"]))

    assert res.error is None
    assert set(res.sources_scanned) == {"docker:worker", "docker:db", "docker:api"}
    assert res.total_errors_found == 1
    assert res.root_cause_hypotheses
    assert res.root_cause_hypotheses[0].suspected_trigger_source == "docker:db"
