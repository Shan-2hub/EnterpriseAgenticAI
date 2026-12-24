from __future__ import annotations

import sqlite3
from datetime import date
from pathlib import Path


class BudgetExceeded(RuntimeError):
    pass


DEFAULT_BUDGETS = {"tenant_a": 1000, "tenant_b": 500}  # token units per tenant per day


class TokenBudget:
    def __init__(self, db_path: str | Path, budgets: dict[str, int] | None = None) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.budgets = dict(budgets or DEFAULT_BUDGETS)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS token_spend (tenant_id TEXT NOT NULL, day TEXT NOT NULL, used INTEGER NOT NULL, PRIMARY KEY(tenant_id,day))")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, timeout=10, isolation_level=None)

    def charge(self, tenant_id: str, tokens: int, day: str | None = None) -> dict:
        if not tenant_id or not isinstance(tokens, int) or tokens <= 0:
            raise ValueError("tenant_id and a positive integer token amount are required")
        day = day or date.today().isoformat()
        cap = self.budgets.get(tenant_id, 250)
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT used FROM token_spend WHERE tenant_id=? AND day=?", (tenant_id, day)).fetchone()
            used = int(row[0]) if row else 0
            if used + tokens > cap:
                db.execute("ROLLBACK")
                raise BudgetExceeded(f"{tenant_id} daily token budget exhausted: used={used}, requested={tokens}, cap={cap}")
            new_used = used + tokens
            db.execute("INSERT INTO token_spend(tenant_id,day,used) VALUES(?,?,?) ON CONFLICT(tenant_id,day) DO UPDATE SET used=excluded.used",
                       (tenant_id, day, new_used))
            db.execute("COMMIT")
            pct = new_used / cap if cap else 1.0
            return {"tenant_id": tenant_id, "day": day, "used_tokens": new_used, "cap_tokens": cap,
                    "percent_used": round(pct * 100, 2), "warn": pct >= 0.8,
                    "remaining_tokens": cap - new_used, "hard_stop": False}
        finally:
            db.close()

    def remaining(self, tenant_id: str, day: str | None = None) -> dict:
        day = day or date.today().isoformat()
        cap = self.budgets.get(tenant_id, 250)
        with self._connect() as db:
            row = db.execute("SELECT used FROM token_spend WHERE tenant_id=? AND day=?", (tenant_id, day)).fetchone()
        used = int(row[0]) if row else 0
        return {"tenant_id": tenant_id, "day": day, "used_tokens": used,
                "cap_tokens": cap, "remaining_tokens": max(0, cap - used)}
