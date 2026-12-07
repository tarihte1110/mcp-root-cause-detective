"""Ham log boyutu ile ajana dönen özet boyutunu karşılaştırır.

Token tahmini: ~4 karakter = 1 token (tokenizer bağımlılığı yok, kaba ama tutarlı oran).
Çalıştır: python benchmarks/token_savings.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT.parent / "src")]

from scenarios import SCENARIO_NAMES, generate  # noqa: E402

from mcp_root_cause_detective.correlator import analyze_entries  # noqa: E402
from mcp_root_cause_detective.models import AnalysisReport  # noqa: E402
from mcp_root_cause_detective.parser import parse_log_lines  # noqa: E402


def tokens(text: str) -> int:
    return len(text) // 4


def measure(name: str, noise: int) -> tuple[int, int, int]:
    files = generate(name, noise_per_source=noise)
    raw = "\n".join("\n".join(v) for v in files.values())
    entries = []
    for src, lines in files.items():
        entries += parse_log_lines(lines, source=src)
    report = analyze_entries(entries)
    report["sources_scanned"] = list(files)
    summary = AnalysisReport.model_validate(report).model_dump_json()
    return len(raw.splitlines()), tokens(raw), tokens(summary)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    print(f"{'senaryo':<18}{'satır':>8}{'ham token':>12}{'özet token':>12}{'tasarruf':>10}")
    for noise in (100, 1000, 5000):
        for name in SCENARIO_NAMES:
            lines, raw_t, sum_t = measure(name, noise)
            print(f"{name:<18}{lines:>8}{raw_t:>12}{sum_t:>12}{1 - sum_t / raw_t:>10.1%}")
        print()


if __name__ == "__main__":
    main()
