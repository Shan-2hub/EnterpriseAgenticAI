from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


SAFE_TABLES = {"tickets", "documents", "invoices"}
FILTER_COLUMNS = {
    "tickets": {"ticket_id", "status", "tag"},
    "documents": {"document_id", "title", "classification"},
    "invoices": {"invoice_id", "status"},
}


class TenantStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self) -> None:
        with self.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tickets (
                    id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, ticket_id TEXT NOT NULL,
                    status TEXT NOT NULL, tag TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS ix_tickets_tenant ON tickets(tenant_id);
                CREATE TABLE IF NOT EXISTS documents (
                    id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, document_id TEXT NOT NULL,
                    title TEXT NOT NULL, classification TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_documents_tenant ON documents(tenant_id);
                CREATE TABLE IF NOT EXISTS invoices (
                    id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, invoice_id TEXT NOT NULL, status TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_invoices_tenant ON invoices(tenant_id);
                CREATE TABLE IF NOT EXISTS refunds (
                    id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, ticket_id TEXT NOT NULL,
                    amount_cents INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
            """)

    def seed_demo(self) -> None:
        demo = [
            ("tenant_a", "T-100", "open", "priority", "Shipment is delayed"),
            ("tenant_a", "T-101", "closed", "", "Password reset"),
            ("tenant_b", "T-200", "open", "vip", "Invoice question"),
        ]
        docs = [
            ("tenant_a", "D-10", "A Acme service guide", "internal"),
            ("tenant_b", "D-20", "B Beta pricing plan", "confidential"),
        ]
        invoices = [("tenant_a", "I-10", "pending"), ("tenant_b", "I-20", "paid")]
        with self.connect() as db:
            db.executemany("INSERT INTO tickets(tenant_id,ticket_id,status,tag,description) VALUES(?,?,?,?,?)", demo)
            db.executemany("INSERT INTO documents(tenant_id,document_id,title,classification) VALUES(?,?,?,?)", docs)
            db.executemany("INSERT INTO invoices(tenant_id,invoice_id,status) VALUES(?,?,?)", invoices)

    def query(self, tenant_id: str, table: str, filters: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Tenant ID is mandatory and injected here; callers cannot add tenant predicates."""
        if not tenant_id:
            raise ValueError("tenant_id is required")
        if table not in SAFE_TABLES:
            raise ValueError(f"table not allowlisted: {table}")
        filters = filters or {}
        if not isinstance(filters, dict) or not set(filters).issubset(FILTER_COLUMNS[table]):
            raise ValueError("illegal or unsupported query predicate")
        clauses = ["tenant_id = ?"]
        values: list[Any] = [tenant_id]
        for column, value in filters.items():
            clauses.append(f"{column} = ?")
            values.append(value)
        sql = f"SELECT * FROM {table} WHERE " + " AND ".join(clauses) + " ORDER BY id"
        with self.connect() as db:
            rows = db.execute(sql, values).fetchall()
            return [dict(row) for row in rows]

    def tag_ticket(self, tenant_id: str, ticket_id: str, tag: str) -> dict[str, Any]:
        with self.connect() as db:
            cur = db.execute("UPDATE tickets SET tag=? WHERE tenant_id=? AND ticket_id=?", (tag, tenant_id, ticket_id))
            if cur.rowcount != 1:
                raise LookupError("ticket not found in caller tenant")
        return self.query(tenant_id, "tickets", {"ticket_id": ticket_id})[0]

    def add_refund(self, tenant_id: str, ticket_id: str, amount_cents: int) -> dict[str, Any]:
        if amount_cents <= 0:
            raise ValueError("amount_cents must be positive")
        if not self.query(tenant_id, "tickets", {"ticket_id": ticket_id}):
            raise LookupError("ticket not found in caller tenant")
        with self.connect() as db:
            cur = db.execute("INSERT INTO refunds(tenant_id,ticket_id,amount_cents) VALUES(?,?,?)",
                             (tenant_id, ticket_id, amount_cents))
            return {"refund_id": cur.lastrowid, "ticket_id": ticket_id, "amount_cents": amount_cents,
                    "tenant_id": tenant_id, "status": "recorded"}

    def count_rows(self, tenant_id: str) -> dict[str, int]:
        return {table: len(self.query(tenant_id, table)) for table in sorted(SAFE_TABLES)}
