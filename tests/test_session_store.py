from mcp_root_cause_detective.parser import parse_log_lines
from mcp_root_cause_detective.session_store import AnalysisSessionStore


def test_sessions_survive_restart_and_prune(tmp_path):
    db = str(tmp_path / "s.db")
    entries = parse_log_lines(["2026-12-03 03:00:12.005 ERROR boom trace_id=abc123"], source="a")

    store = AnalysisSessionStore(max_sessions=2, db_path=db)
    first = store.save(entries, ["a"], {"total_errors_found": 1})
    store.save(entries, ["a"], {})
    store.save(entries, ["a"], {})  # ilk oturum budanır

    reborn = AnalysisSessionStore(max_sessions=2, db_path=db)
    assert reborn.get(first) is None
    latest = reborn.get()
    assert latest is not None and len(reborn.list_sessions()) == 2
    restored = latest.entries[0]
    assert restored.timestamp == entries[0].timestamp and restored.level == "ERROR"
    assert restored.trace_id == entries[0].trace_id
