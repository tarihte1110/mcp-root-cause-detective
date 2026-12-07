"""Sentetik senaryolarda gerçek kök neden ilk 3 hipotez içinde olmalı (regresyon kapısı)."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmarks"))

from accuracy import rank_of_root_cause  # noqa: E402
from scenarios import SCENARIO_NAMES  # noqa: E402


@pytest.mark.parametrize("name,marker", SCENARIO_NAMES.items())
def test_root_cause_in_top3(name, marker):
    rank = rank_of_root_cause(name, marker, noise=200)
    assert rank is not None and rank <= 3
