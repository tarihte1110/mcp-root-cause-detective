"""parser.py modülü için birim testleri."""

from datetime import datetime, timezone

from mcp_root_cause_detective.parser import parse_log_line, parse_log_lines


def test_utc_normalization_across_mixed_timezones() -> None:
    """Naive, Z ve +03:00 zaman damgalarının aynı UTC anına eşitlendiğini doğrular."""
    naive_entry = parse_log_line("2026-12-03 03:00:11.500 INFO naive log", "svc-a")
    z_entry = parse_log_line("2026-12-03T03:00:11.500Z INFO utc log", "svc-b")
    plus3_entry = parse_log_line("2026-12-03T06:00:11.500+03:00 INFO istanbul log", "svc-c")

    assert naive_entry.timestamp == datetime(2026, 12, 3, 3, 0, 11, 500000, tzinfo=timezone.utc)
    assert naive_entry.timestamp == z_entry.timestamp == plus3_entry.timestamp


def test_json_and_pino_numeric_levels() -> None:
    """JSON Pino sayısal seviyelerini (50 -> ERROR) ve gömülü stack alanını test eder."""
    line = (
        '{"@timestamp": "2026-12-03T03:00:12Z", "level": 50, '
        '"msg": "DB failed", "stacktrace": "line1\\nline2"}'
    )
    entry = parse_log_line(line, "api.jsonl", line_number=42)

    assert entry.level == "ERROR"
    assert entry.message == "DB failed"
    assert entry.stacktrace == "line1\nline2"
    assert entry.line_number == 42
    assert entry.timestamp == datetime(2026, 12, 3, 3, 0, 12, tzinfo=timezone.utc)


def test_docker_nanosecond_timestamp() -> None:
    """Docker 9 haneli nanosaniye formatının sorunsuz okunduğunu doğrular."""
    line = "2026-12-03T03:00:12.123456789Z ERROR Container OOM warning"
    entry = parse_log_line(line, "docker:web")

    assert entry.level == "ERROR"
    assert entry.timestamp == datetime(2026, 12, 3, 3, 0, 12, 123456, tzinfo=timezone.utc)


def test_http_5xx_auto_promotion_and_false_positive_guard() -> None:
    """HTTP 5xx access loglarının ERROR olduğunu, user_id=500'ün INFO kaldığını doğrular."""
    access_502 = parse_log_line(
        '03/Dec/2026:03:00:11 +0000 INFO "POST /checkout HTTP/1.1" 502 120ms',
        "nginx.log",
    )
    safe_info = parse_log_line(
        "2026-12-03 03:00:11.000 INFO User profile updated user_id=500",
        "app.log",
    )

    assert access_502.level == "ERROR"
    assert access_502.timestamp == datetime(2026, 12, 3, 3, 0, 11, tzinfo=timezone.utc)
    assert safe_info.level == "INFO"


def test_syslog_timestamp_parsing() -> None:
    """Syslog kısa zaman damgasının mevcut UTC yılıyla ayrıştırıldığını test eder."""
    entry = parse_log_line(
        "Dec  3 03:00:11 host kernel: Out of memory: Killed process 1234",
        "syslog",
    )

    assert entry.timestamp is not None
    assert entry.timestamp.month == 12
    assert entry.timestamp.day == 3
    assert entry.timestamp.tzinfo == timezone.utc


def test_multiline_python_traceback_folding() -> None:
    """Çok satırlı bir Python Traceback bloğunun tek LogEntry altında katlandığını doğrular."""
    lines = [
        "2026-12-03 03:00:10.000 INFO Request started",
        "2026-12-03 03:00:11.000 ERROR Unhandled exception in worker",
        "Traceback (most recent call last):",
        '  File "/app/worker.py", line 88, in run',
        "    process_item(item)",
        "ValueError: invalid order amount",
        "2026-12-03 03:00:12.000 INFO Worker recovered",
    ]
    entries = parse_log_lines(lines, source="worker.log")

    assert len(entries) == 3
    err_entry = entries[1]
    assert err_entry.level == "ERROR"
    assert err_entry.line_number == 2
    assert "Traceback (most recent call last):" in err_entry.stacktrace
    assert "ValueError: invalid order amount" in err_entry.stacktrace


def test_multiline_java_stacktrace_folding() -> None:
    """Java 'at ...' ve 'Caused by:' devam satırlarının tek kayıtta toplandığını doğrular."""
    lines = [
        "2026-12-03 03:00:11.000 ERROR java.lang.NullPointerException: missing user",
        "\tat com.example.Service.handle(Service.java:45)",
        "Caused by: java.sql.SQLException: connection closed",
        "\tat com.example.Repo.query(Repo.java:12)",
    ]
    entries = parse_log_lines(lines, source="java.log")

    assert len(entries) == 1
    assert entries[0].level == "ERROR"
    assert "Caused by: java.sql.SQLException" in entries[0].stacktrace


def test_trace_and_latency_metadata_extraction() -> None:
    """W3C traceparent, request_id, user_id ve latency_ms alanlarının çıkarıldığını doğrular."""
    line = (
        "2026-12-03T03:00:11.500Z INFO "
        "traceparent=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01 "
        "request_id=req-9981 user_id=4091 latency=145.5ms POST /checkout"
    )
    entry = parse_log_line(line, "gateway.log")

    assert entry.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert entry.span_id == "00f067aa0ba902b7"
    assert entry.request_id == "req-9981"
    assert entry.user_id == "4091"
    assert entry.latency_ms == 145.5


def test_nested_json_attributes_and_http_status_promotion() -> None:
    """İç içe JSON attributes alanlarını ve HTTP 503->ERROR / 404->WARN yükseltmesini doğrular."""
    line_503 = (
        '{"timestamp": "2026-12-03T03:00:12Z", "level": "INFO", "message": "Upstream call", '
        '"attributes": {"trace_id": "tr-123456", "status_code": 503, "duration_ms": 2100}}'
    )
    line_404 = (
        '{"timestamp": "2026-12-03T03:00:13Z", "level": "INFO", "message": "Missing item", '
        '"attributes": {"status_code": 404}}'
    )
    e503 = parse_log_line(line_503, "otel.jsonl")
    e404 = parse_log_line(line_404, "otel.jsonl")

    assert e503.format_hint == "json"
    assert e503.trace_id == "tr-123456"
    assert e503.http_status == 503
    assert e503.latency_ms == 2100.0
    assert e503.level == "ERROR"
    assert e404.level == "WARN"


def test_postgres_detail_and_statement_folding() -> None:
    """PostgreSQL DETAIL ve STATEMENT satırlarının ana ERROR kaydına katlandığını doğrular."""
    lines = [
        "2026-12-03 03:00:12.005 UTC [9482] ERROR:  deadlock detected",
        "2026-12-03 03:00:12.005 UTC [9482] DETAIL:  Process 9482 waits for ShareLock",
        "2026-12-03 03:00:12.005 UTC [9482] STATEMENT:  UPDATE orders SET status = 'paid'",
    ]
    entries = parse_log_lines(lines, source="postgres.log")

    assert len(entries) == 1
    assert entries[0].format_hint == "postgres"
    assert entries[0].level == "ERROR"
    assert "DETAIL:  Process 9482 waits" in entries[0].stacktrace
    assert "STATEMENT:  UPDATE orders" in entries[0].stacktrace


def test_nginx_access_log_format_detection() -> None:
    """Nginx access logundan format_hint, http_status ve latency_ms çıkarıldığını test eder."""
    line = '10.0.0.5 - - [03/Dec/2026:03:00:11 +0000] "POST /api/pay HTTP/1.1" 502 184 rt=1.25'
    entry = parse_log_line(line, "nginx.log")

    assert entry.format_hint == "nginx_access"
    assert entry.http_status == 502
    assert entry.level == "ERROR"
    assert entry.latency_ms == 1250.0


def test_parse_extra_formats():
    from mcp_root_cause_detective.parser import parse_log_line

    dd = parse_log_line(
        '{"timestamp":"2026-12-03T03:00:12Z","status":"error","message":"boom"}', "s"
    )
    assert dd.level == "ERROR"

    es = parse_log_line(
        '{"_source":{"@timestamp":"2026-12-03T03:00:12Z","log":{"level":"error"},"message":"x"}}',
        "s",
    )
    assert es.timestamp is not None and es.level == "ERROR" and es.message == "x"

    loki = parse_log_line('1764730812345678901 level=error msg="boom"', "s")
    assert loki.timestamp is not None and loki.timestamp.year == 2025 and loki.level == "ERROR"

    glog = parse_log_line("E1203 03:00:12.345678 1234 main.go:42] failed to connect", "s")
    assert glog.timestamp is not None and glog.level == "ERROR"
