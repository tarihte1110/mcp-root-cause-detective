"""correlator.py modülü için birim ve senaryo testleri."""

from pathlib import Path

from mcp_root_cause_detective.correlator import (
    analyze_entries,
    analyze_raw_stacktrace,
    compare_log_entries,
)
from mcp_root_cause_detective.parser import parse_log_lines


def test_mixed_naive_and_aware_timestamps_correlate_safely() -> None:
    """Farklı timezone biçimlerinin TypeError olmadan sıralanıp ilişkilendirildiğini test eder."""
    db_logs = parse_log_lines(
        ["2026-12-03T03:00:11.900Z WARN Table orders locked"],
        source="db.log",
    )
    app_logs = parse_log_lines(
        ["2026-12-03 03:00:12.010 ERROR Checkout failed due to upstream"],
        source="app.log",
    )

    result = analyze_entries(db_logs + app_logs, window_seconds=5)

    assert result["total_errors_found"] == 1
    assert len(result["timeline_correlations"]) == 1
    timeline = result["timeline_correlations"][0]["timeline_context"]
    assert len(timeline) == 2
    assert "db.log" in timeline[0]
    assert "app.log" in timeline[1]


def test_signature_normalization_masks_dynamic_tokens() -> None:
    """UUID, IP:port, hex adres ve sayıların aynı hata imzasında kümelendiğini doğrular."""
    lines = [
        (
            "2026-12-03 03:00:10.000 ERROR Failed conn to 10.0.1.5:5432 "
            "req 550e8400-e29b-41d4-a716-446655440000 ptr 0x7f9a1c user 101"
        ),
        (
            "2026-12-03 03:00:11.000 ERROR Failed conn to 192.168.9.22:5432 "
            "req 123e4567-e89b-12d3-a456-426614174000 ptr 0xdeadbeef user 999"
        ),
    ]
    entries = parse_log_lines(lines, source="api.log")
    result = analyze_entries(entries)

    assert result["total_errors_found"] == 2
    assert len(result["unique_error_clusters"]) == 1
    assert result["unique_error_clusters"][0]["count"] == 2


def test_closest_events_keeps_error_in_noisy_window() -> None:
    """Gürültülü log akışında bile tetikleyici hatanın 20 olaylık pencerede korunduğunu doğrular."""
    lines = [f"2026-12-03 03:00:10.{i:03d} INFO noisy event {i}" for i in range(40)]
    lines.append("2026-12-03 03:00:13.000 WARN Upstream slow")
    lines.append("2026-12-03 03:00:13.500 ERROR Payment gateway timeout")

    entries = parse_log_lines(lines, source="noisy.log")
    result = analyze_entries(entries, window_seconds=5)

    context = result["timeline_correlations"][0]["timeline_context"]
    assert len(context) == 20
    assert any("Payment gateway timeout" in line for line in context)
    assert any("Upstream slow" in line for line in context)


def test_sample_logs_end_to_end() -> None:
    """Örnek app.log ve db.log dosyalarının kök neden zincirini doğru yakaladığını doğrular."""
    sample_dir = Path(__file__).parent / "sample_logs"
    app_entries = parse_log_lines(
        (sample_dir / "app.log").read_text(encoding="utf-8").splitlines(),
        source="app.log",
    )
    db_entries = parse_log_lines(
        (sample_dir / "db.log").read_text(encoding="utf-8").splitlines(),
        source="db.log",
    )

    result = analyze_entries(app_entries + db_entries, window_seconds=5)

    assert result["total_lines_scanned"] == 6
    assert result["total_errors_found"] == 3
    first_timeline = result["timeline_correlations"][0]["timeline_context"]
    joined = "\n".join(first_timeline)
    assert "Long-running lock detected" in joined
    assert "Deadlock found" in joined
    assert "PaymentService failed" in joined


def test_diagnose_raw_stacktrace_without_timestamps() -> None:
    """Zaman damgasız Python stack trace'inden istisna ve kök çerçevenin çıkarıldığını doğrular."""
    raw_tb = (
        "Traceback (most recent call last):\n"
        '  File "src/app.py", line 14, in handler\n'
        "    return calculate(0)\n"
        '  File "src/math_utils.py", line 42, in calculate\n'
        "    return 10 / x\n"
        "ZeroDivisionError: division by zero\n"
    )
    result = analyze_raw_stacktrace(raw_tb, source_name="pytest_terminal")

    assert result["total_errors_found"] == 1
    assert "stacktrace_insights" in result
    insight = result["stacktrace_insights"][0]
    assert insight["exception_type"] == "ZeroDivisionError"
    assert insight["exception_message"] == "division by zero"
    assert insight["root_frame"]["file"] == "src/math_utils.py"
    assert insight["root_frame"]["line"] == 42
    assert insight["root_frame"]["function"] == "calculate"


def test_trace_id_cross_service_correlation_filters_healthy_traces() -> None:
    """Aynı trace_id'li servis loglarının birleştiğini ve sağlıklı izlerin elendiğini doğrular."""
    gw = parse_log_lines(
        [
            "2026-12-03T03:00:10.000Z INFO trace_id=ok-trace-1 GET /health 200",
            "2026-12-03T03:00:11.000Z INFO trace_id=fail-trace-99 POST /checkout",
        ],
        source="gateway",
    )
    pay = parse_log_lines(
        [
            "2026-12-03T03:00:11.250Z ERROR trace_id=fail-trace-99 Payment timeout latency=2500ms",
        ],
        source="payment",
    )

    result = analyze_entries(gw + pay, window_seconds=5)

    assert "trace_correlations" in result
    assert len(result["trace_correlations"]) == 1
    trace = result["trace_correlations"][0]
    assert trace["correlation_key"] == "trace_id:fail-trace-99"
    assert trace["services_involved"] == ["gateway", "payment"]
    assert trace["first_failure_source"] == "payment"
    assert len(trace["execution_path"]) == 2


def test_causal_scoring_identifies_db_trigger_for_app_error() -> None:
    """Farklı servisteki deadlock/lock uyarılarının kök neden hipotezinde öne çıktığını doğrular."""
    sample_dir = Path(__file__).parent / "sample_logs"
    app_entries = parse_log_lines(
        (sample_dir / "app.log").read_text(encoding="utf-8").splitlines(),
        source="app.log",
    )
    db_entries = parse_log_lines(
        (sample_dir / "db.log").read_text(encoding="utf-8").splitlines(),
        source="db.log",
    )

    result = analyze_entries(app_entries + db_entries, window_seconds=5)

    assert "root_cause_hypotheses" in result
    top_hypothesis = result["root_cause_hypotheses"][0]
    assert top_hypothesis["suspected_trigger_source"] == "db.log"
    assert top_hypothesis["confidence"] >= 0.7
    assert "cross_service" in top_hypothesis["reasons"]


def test_detect_error_spikes_flags_burst_interval() -> None:
    """Normal hata hızının çok üzerine çıkan ani hata patlamalarının yakalandığını doğrular."""
    lines = [
        "2026-12-03T03:00:01Z ERROR DB hiccup 1",
        "2026-12-03T03:00:15Z ERROR DB hiccup 2",
        "2026-12-03T03:00:25Z ERROR DB hiccup 3",
    ]
    # 03:00:40 - 03:00:49 kovasında 8 adet ardışık hata patlaması oluştur
    for i in range(8):
        lines.append(f"2026-12-03T03:00:4{i}Z ERROR Upstream 503 overloaded worker={i}")

    entries = parse_log_lines(lines, source="api.log")
    result = analyze_entries(entries, window_seconds=5)

    assert "error_spikes" in result
    top_spike = result["error_spikes"][0]
    assert top_spike["error_count"] == 8
    assert top_spike["spike_ratio"] >= 2.0
    assert "Upstream <NUM> overloaded" in top_spike["dominant_template"]


def test_mermaid_sequence_diagram_generated_for_cross_service_trace() -> None:
    """Çoklu servis hatası içeren trace için geçerli Mermaid diyagramı üretildiğini doğrular."""
    gw = parse_log_lines(
        ["2026-12-03T03:00:11.000Z INFO trace_id=t-100 POST /orders"],
        source="api-gateway",
    )
    db = parse_log_lines(
        ["2026-12-03T03:00:11.300Z ERROR trace_id=t-100 Deadlock detected"],
        source="postgres-db",
    )
    result = analyze_entries(gw + db)

    diagram = result.get("mermaid_sequence_diagram", "")
    assert diagram.startswith("sequenceDiagram")
    assert "api_gateway--xpostgres_db" in diagram


def test_compare_log_entries_detects_new_regressions_resolved_and_latency() -> None:
    """Fark analizinin yeni, artan, çözülen şablonları ve p95 gecikmeyi bulduğunu doğrular."""
    baseline = parse_log_lines(
        [
            "2026-12-02T03:00:01Z INFO GET /pay 200 latency=20ms",
            "2026-12-02T03:00:02Z INFO GET /pay 200 latency=30ms",
            "2026-12-02T03:00:03Z ERROR Cache miss for key alpha",
            "2026-12-02T03:00:04Z ERROR Legacy deprecated warning timeout",
        ],
        source="api.log",
    )
    incident = parse_log_lines(
        [
            "2026-12-03T03:00:01Z INFO GET /pay 200 latency=1500ms",
            "2026-12-03T03:00:02Z INFO GET /pay 200 latency=1800ms",
            "2026-12-03T03:00:03Z ERROR Cache miss for key beta",
            "2026-12-03T03:00:04Z ERROR Cache miss for key gamma",
            "2026-12-03T03:00:05Z ERROR Cache miss for key delta",
            "2026-12-03T03:00:06Z ERROR Deadlock detected on table orders",
            "2026-12-03T03:00:07Z ERROR Deadlock detected on table orders",
        ],
        source="api.log",
    )

    diff = compare_log_entries(baseline, incident)

    assert diff["baseline_error_count"] == 2
    assert diff["incident_error_count"] == 5
    assert diff["new_error_templates"][0]["incident_count"] == 2
    assert "Deadlock detected" in diff["new_error_templates"][0]["template"]
    assert diff["regression_spikes"][0]["baseline_count"] == 1
    assert diff["regression_spikes"][0]["incident_count"] == 3
    assert diff["regression_spikes"][0]["growth_ratio"] == 3.0
    assert "Legacy deprecated" in diff["resolved_error_templates"][0]["template"]
    assert len(diff["latency_regressions"]) == 1
    assert diff["latency_regressions"][0]["p95_ratio"] > 10.0


def test_apply_token_budget_trims_and_reports_omitted():
    from mcp_root_cause_detective.correlator import apply_token_budget

    result = {
        "unique_error_clusters": [
            {"signature": str(i), "sample_message": "x" * 400} for i in range(20)
        ],
        "root_cause_hypotheses": [{"confidence": 1.0, "m": "y" * 400} for _ in range(5)],
    }
    out = apply_token_budget(result, 500)
    assert len(out["unique_error_clusters"]) >= 1
    assert len(out["root_cause_hypotheses"]) >= 1
    assert out["omitted"]["unique_error_clusters"] > 0
    assert "token bütçesine" in out["warnings"][0]


def test_apply_token_budget_zero_is_noop():
    from mcp_root_cause_detective.correlator import apply_token_budget

    result = {"unique_error_clusters": [{"a": "x" * 5000}]}
    assert "omitted" not in apply_token_budget(result, 0)
