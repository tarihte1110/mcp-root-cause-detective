"""Sentetik olay senaryoları: gürültü + bilinen kök neden. Token ve doğruluk ölçümü paylaşır."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, List

BASE = datetime(2026, 12, 3, 3, 0, 0)
Lines = Dict[str, List[str]]  # kaynak adı -> log satırları


@dataclass
class Scenario:
    name: str
    marker: str  # kök neden satırında geçmesi beklenen metin (küçük/büyük harf duyarsız)
    build: "callable"  # (add) -> None; add(source, offset_s, level, msg)


def _fmt(ts: datetime, level: str, msg: str) -> str:
    return f"{ts:%Y-%m-%d %H:%M:%S}.{ts.microsecond // 1000:03d} {level} {msg}"


def _incident(name: str, add) -> None:
    t = 1800  # olay 30. dakikada
    if name == "db_deadlock":
        add("db.log", t - 1.5, "WARN", "Long-running lock detected on table 'orders' (PID 9482)")
        add("db.log", t, "ERROR", "Deadlock found when trying to get lock; try restarting transaction")
        for i in range(40):
            add("app.log", t + 0.01 * i, "ERROR", f"PaymentService failed: HTTP 500 order={1000 + i}")
        add("app.log", t + 1, "CRITICAL", "Checkout worker crashed unexpectedly")
    elif name == "pool_exhaustion":
        add("app.log", t - 4, "WARN", "Connection pool exhausted 50/50, waiting for free connection")
        for i in range(30):
            add("app.log", t + 0.05 * i, "ERROR", f"Request failed: could not acquire connection req={i}")
        add("gateway.log", t + 1, "ERROR", "HTTP 503 Service Unavailable upstream=app")
    elif name == "upstream_timeout":
        add("payments.log", t - 2, "WARN", "Upstream bank API timed out after 30000ms")
        for i in range(25):
            add("gateway.log", t + 0.1 * i, "ERROR", f"HTTP 504 Gateway Timeout path=/pay/{i}")
    elif name == "oom_kill":
        add("worker.log", t - 6, "WARN", "Memory usage at 97% of container limit")
        add("worker.log", t, "ERROR", "Out of memory: Killed process 4411 (worker)")
        for i in range(20):
            add("api.log", t + 0.2 * i, "ERROR", f"connection refused: worker:9000 attempt={i}")
    elif name == "disk_full":
        add("db.log", t, "ERROR", "No space left on device while writing WAL segment")
        for i in range(20):
            add("app.log", t + 0.3 * i, "ERROR", f"Write failed for order {i}: database unavailable")
    elif name == "bad_config":
        # Anahtar kelime YOK: zor vaka. Tetikleyici yalnızca zamansal öncelik taşır.
        add("deploy.log", t - 3, "WARN", "Config reloaded: feature flag new_checkout=true")
        for i in range(25):
            add("app.log", t + 0.1 * i, "ERROR", f"NullPointerException in CheckoutHandler id={i}")


SCENARIO_NAMES = {
    "db_deadlock": "Deadlock",
    "pool_exhaustion": "pool exhausted",
    "upstream_timeout": "timed out",
    "oom_kill": "Out of memory",
    "disk_full": "No space left",
    "bad_config": "Config reloaded",
}


def generate(name: str, noise_per_source: int = 2000, seed: int = 7) -> Lines:
    """Bir senaryo için kaynak başına log satırı üretir (gürültü + olay)."""
    rng = random.Random(seed)
    out: Dict[str, List[tuple]] = {}

    def add(src: str, off: float, level: str, msg: str) -> None:
        out.setdefault(src, []).append((off, level, msg))

    for src in ("app.log", "db.log", "gateway.log"):
        for _ in range(noise_per_source):
            off = rng.uniform(0, 3600)
            if rng.random() < 0.01:
                add(src, off, "WARN", f"Slow query {rng.randint(100, 900)}ms on table t{rng.randint(1, 9)}")
            else:
                add(
                    src, off, "INFO",
                    f"GET /api/v1/items/{rng.randint(1, 99999)} 200 {rng.randint(5, 300)}ms "
                    f"user={rng.randint(1, 5000)} ip=10.0.{rng.randint(0, 255)}.{rng.randint(1, 254)}",
                )
    _incident(name, add)
    return {
        src: [_fmt(BASE + timedelta(seconds=o), lv, m) for o, lv, m in sorted(rows)]
        for src, rows in out.items()
    }
