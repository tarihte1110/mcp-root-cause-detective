"""Kök neden sıralama doğruluğu: bilinen tetikleyici hipotez listesinde kaçıncı sırada?

Çalıştır: python benchmarks/accuracy.py   (başarısızlık varsa çıkış kodu 1)
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT.parent / "src")]

from scenarios import SCENARIO_NAMES, generate  # noqa: E402

from mcp_root_cause_detective.correlator import analyze_entries  # noqa: E402
from mcp_root_cause_detective.parser import parse_log_lines  # noqa: E402


def rank_of_root_cause(name: str, marker: str, noise: int = 1000) -> int | None:
    entries = []
    for src, lines in generate(name, noise_per_source=noise).items():
        entries += parse_log_lines(lines, source=src)
    hyps = analyze_entries(entries).get("root_cause_hypotheses", [])
    for i, h in enumerate(hyps, 1):
        if marker.lower() in h["suspected_trigger_message"].lower():
            return i
    return None


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    top1 = top3 = 0
    failed = []
    for name, marker in SCENARIO_NAMES.items():
        rank = rank_of_root_cause(name, marker)
        top1 += rank == 1
        top3 += rank is not None and rank <= 3
        print(f"{name:<18} rank={rank}")
        if (rank is None or rank > 3):
            failed.append(name)
    n = len(SCENARIO_NAMES)
    print(f"\ntop-1: {top1}/{n}  top-3: {top3}/{n}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
