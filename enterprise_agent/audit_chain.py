"""Append-only JSONL audit log with a hash chain and a separately stored tail anchor."""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


_LOCK = threading.RLock()


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class AuditTrail:
    def __init__(self, log_path: str | Path, anchor_path: str | Path | None = None) -> None:
        self.log_path = Path(log_path)
        self.anchor_path = Path(anchor_path) if anchor_path else self.log_path.with_suffix(".anchor.json")
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.anchor_path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: dict[str, Any]) -> str:
        if not isinstance(event, dict) or not event:
            raise ValueError("event must be a non-empty dictionary")
        with _LOCK:
            ok, bad_record = self.verify_chain()
            if not ok:
                raise RuntimeError(f"audit chain verification failed at record {bad_record}; refusing append")
            records = self._read_records()
            prev = records[-1]["hash"] if records else "genesis"
            body = {
                "seq": len(records) + 1,
                "ts": datetime.now(timezone.utc).isoformat(),
                "prev": prev,
                "event": event,
            }
            digest = hashlib.sha256(_canonical(body)).hexdigest()
            row = {**body, "hash": digest}
            # O_APPEND ensures this process writes at the end; no update/delete API is exposed.
            fd = os.open(self.log_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            try:
                os.write(fd, (json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._write_anchor({"seq": row["seq"], "hash": digest})
            return digest

    def _write_anchor(self, anchor: dict[str, Any]) -> None:
        temp = self.anchor_path.with_suffix(self.anchor_path.suffix + ".tmp")
        temp.write_text(json.dumps(anchor, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        os.replace(temp, self.anchor_path)

    def _read_records(self) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        records: list[dict[str, Any]] = []
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
        return records

    def verify_chain(self) -> tuple[bool, int]:
        """Return (valid, bad_record_number); zero means fully valid."""
        with _LOCK:
            if not self.log_path.exists():
                records: list[dict[str, Any]] = []
            else:
                records = []
                try:
                    lines = self.log_path.read_text(encoding="utf-8").splitlines()
                except OSError:
                    return False, 1
                for index, line in enumerate(lines, 1):
                    try:
                        records.append(json.loads(line))
                    except (json.JSONDecodeError, TypeError):
                        return False, index
            previous = "genesis"
            for index, row in enumerate(records, 1):
                if not isinstance(row, dict) or not {"seq", "ts", "prev", "event", "hash"}.issubset(row):
                    return False, index
                if row["seq"] != index or row["prev"] != previous:
                    return False, index
                supplied_hash = row["hash"]
                body = {key: value for key, value in row.items() if key != "hash"}
                expected_hash = hashlib.sha256(_canonical(body)).hexdigest()
                if not isinstance(supplied_hash, str) or supplied_hash != expected_hash:
                    return False, index
                previous = supplied_hash
            # The separate checkpoint makes truncation of the final log record detectable.
            if self.anchor_path.exists():
                try:
                    anchor = json.loads(self.anchor_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    return False, max(1, len(records))
                expected_seq = len(records)
                expected_hash = records[-1]["hash"] if records else "genesis"
                if anchor.get("seq") != expected_seq or anchor.get("hash") != expected_hash:
                    return False, max(1, len(records) + 1)
            elif records:
                # An absent checkpoint is acceptable only for a chain not yet checkpointed;
                # all records produced by AuditTrail.record() always create one.
                return False, len(records)
            return True, 0
