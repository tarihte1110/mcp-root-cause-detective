"""Yol izin listesi (allowed_roots) ve çıktı maskeleme için sertleştirme testleri."""

import asyncio
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from mcp_root_cause_detective.server import (
    analyze_log_files,
    configure_security,
    correlate_with_git_changes,
    session_store,
)


def setup_function() -> None:
    session_store.clear()
    configure_security(allowed_roots=None, redact_secrets=True)


def test_symlink_escaping_allowed_root_is_rejected(tmp_path: Path) -> None:
    allowed, outside = tmp_path / "allowed", tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (outside / "private.log").write_text("2026-12-03T03:00:12Z ERROR leak\n", encoding="utf-8")
    link = allowed / "innocent.log"
    try:
        os.symlink(outside / "private.log", link)
    except (OSError, NotImplementedError):
        pytest.skip("sembolik bağ oluşturulamadı (Windows'ta yetki gerekir)")

    configure_security(allowed_roots=[str(allowed)])
    report = asyncio.run(analyze_log_files([str(link)]))

    assert report.sources_scanned == []
    assert any("allowed_roots" in w for w in report.warnings)


def test_glob_matches_outside_allowed_root_are_rejected(tmp_path: Path) -> None:
    allowed, outside = tmp_path / "allowed", tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    (allowed / "ok.log").write_text("2026-12-03T03:00:12Z ERROR fine\n", encoding="utf-8")
    (outside / "bad.log").write_text("2026-12-03T03:00:12Z ERROR leak\n", encoding="utf-8")

    configure_security(allowed_roots=[str(allowed)])
    pattern = str(allowed / ".." / "*" / "*.log")
    report = asyncio.run(analyze_log_files([pattern]))

    assert report.sources_scanned == ["ok.log"]
    assert any("allowed_roots" in w for w in report.warnings)


def test_git_commit_subject_is_redacted(tmp_path: Path) -> None:
    line = "abcdef1234567890\x1fdev\x1f2026-12-03T02:00:00+00:00\x1ffix: password=Hunter2xx\n"
    fake = MagicMock(stdout=line)

    async def _fake_run(*_a, **_k):
        return fake

    with patch("mcp_root_cause_detective.server._run_subprocess", _fake_run):
        result = asyncio.run(correlate_with_git_changes(repo_path=str(tmp_path)))

    assert "Hunter2xx" not in result.commits[0].subject
