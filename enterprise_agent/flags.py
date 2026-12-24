from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path


DEFAULT_FLAGS = {
    "agent_enabled": True,
    "agent_can_write": False,
    "rollout_pct": 10,
    "agent_version": "canary",
    "stable_version": "stable",
}


class FeatureFlags:
    def __init__(self, path: str | Path, initial: dict | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        if self.path.exists():
            self.flags = json.loads(self.path.read_text(encoding="utf-8"))
        else:
            self.flags = dict(initial or DEFAULT_FLAGS)
            self._save()

    def _save(self) -> None:
        temp = self.path.with_suffix(self.path.suffix + ".tmp")
        temp.write_text(json.dumps(self.flags, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temp.replace(self.path)

    def enabled_for(self, user_id: str) -> bool:
        with self._lock:
            if not self.flags.get("agent_enabled", False):
                return False
            pct = int(self.flags.get("rollout_pct", 0))
            if not 0 <= pct <= 100:
                return False
            digest = hashlib.sha256(user_id.encode("utf-8")).hexdigest()
            bucket = int(digest[:8], 16) % 100
            return bucket < pct

    def visible_snapshot(self) -> dict:
        with self._lock:
            return dict(self.flags)

    def kill_switch(self) -> str:
        with self._lock:
            self.flags["agent_enabled"] = False
            self._save()
            return "KILL SWITCH: agent disabled for all users"

    def rollback(self) -> str:
        """Route traffic to the previous stable version after disabling the canary."""
        with self._lock:
            self.flags["agent_enabled"] = True
            self.flags["agent_version"] = self.flags.get("stable_version", "stable")
            self.flags["rollout_pct"] = 100
            self.flags["agent_can_write"] = False
            self._save()
            return f"ROLLBACK: serving {self.flags['agent_version']} at 100%; writes remain disabled"
