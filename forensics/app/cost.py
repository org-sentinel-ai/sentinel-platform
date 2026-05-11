"""Tier-2 spend tracker.

Per-tenant daily spend is recorded in a tiny SQLite DB.  The default
limit is ``$MAX_SPEND_USD_PER_DAY`` (env, defaults to 50).  Once the
limit is exceeded the forensics service returns a degraded response
(template-only) rather than calling Claude.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Tuple


DEFAULT_DAILY_CAP_USD = 50.0


class CostTracker:
    def __init__(self, db_path: str | None = None, daily_cap_usd: float | None = None):
        self.db_path = Path(db_path or os.environ.get("COST_DB_PATH", "/var/lib/sentinel/cost.sqlite"))
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            self.db_path = Path("/tmp/sentinel-cost.sqlite")
        self.daily_cap = float(daily_cap_usd if daily_cap_usd is not None
                               else os.environ.get("MAX_SPEND_USD_PER_DAY", DEFAULT_DAILY_CAP_USD))
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS spend ("
                "tenant_id TEXT NOT NULL,"
                "day TEXT NOT NULL,"
                "usd REAL NOT NULL DEFAULT 0,"
                "PRIMARY KEY (tenant_id, day))"
            )
            conn.commit()

    def _today(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime())

    def current_spend(self, tenant_id: str) -> float:
        with self._lock, sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT usd FROM spend WHERE tenant_id=? AND day=?",
                (tenant_id, self._today()),
            ).fetchone()
            return row[0] if row else 0.0

    def would_exceed(self, tenant_id: str, projected_usd: float) -> bool:
        return self.current_spend(tenant_id) + projected_usd > self.daily_cap

    def record(self, tenant_id: str, usd: float) -> Tuple[float, float]:
        """Add usd to today's spend.  Returns (new_total, cap)."""
        with self._lock, sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO spend(tenant_id, day, usd) VALUES (?,?,?) "
                "ON CONFLICT(tenant_id, day) DO UPDATE SET usd = usd + excluded.usd",
                (tenant_id, self._today(), usd),
            )
            conn.commit()
            row = conn.execute(
                "SELECT usd FROM spend WHERE tenant_id=? AND day=?",
                (tenant_id, self._today()),
            ).fetchone()
            return row[0], self.daily_cap
