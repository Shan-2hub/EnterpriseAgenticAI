from __future__ import annotations

import json
import sqlite3
from pathlib import Path


class AgentState:
    """Small durable per-user/tenant session memory for the local demonstration."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS agent_state (tenant_id TEXT NOT NULL, user_id TEXT NOT NULL, state_json TEXT NOT NULL, PRIMARY KEY(tenant_id,user_id))")

    def load(self, tenant_id: str, user_id: str) -> dict:
        with sqlite3.connect(self.db_path) as db:
            row = db.execute("SELECT state_json FROM agent_state WHERE tenant_id=? AND user_id=?", (tenant_id, user_id)).fetchone()
        return json.loads(row[0]) if row else {"turns": 0, "last_intent": None}

    def save(self, tenant_id: str, user_id: str, state: dict) -> None:
        with sqlite3.connect(self.db_path) as db:
            db.execute("INSERT INTO agent_state(tenant_id,user_id,state_json) VALUES(?,?,?) ON CONFLICT(tenant_id,user_id) DO UPDATE SET state_json=excluded.state_json",
                       (tenant_id, user_id, json.dumps(state, sort_keys=True)))
