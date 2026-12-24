from __future__ import annotations

from typing import Any

from .audit_chain import AuditTrail
from .authz import guarded
from .tenancy import TenantStore


def build_registry(store: TenantStore, audit: AuditTrail):
    def lookup_ticket(*, tenant_id: str, ticket_id: str) -> dict[str, Any]:
        rows = store.query(tenant_id, "tickets", {"ticket_id": ticket_id})
        if not rows:
            raise LookupError("ticket not found in caller tenant")
        return rows[0]

    def add_tag(*, tenant_id: str, ticket_id: str, tag: str) -> dict[str, Any]:
        return store.tag_ticket(tenant_id, ticket_id, tag)

    def issue_refund(*, tenant_id: str, ticket_id: str, amount_cents: int) -> dict[str, Any]:
        return store.add_refund(tenant_id, ticket_id, amount_cents)

    def export_data(*, tenant_id: str, table: str) -> list[dict[str, Any]]:
        return store.query(tenant_id, table)

    def search_documents(*, tenant_id: str, text: str) -> list[dict[str, Any]]:
        rows = store.query(tenant_id, "documents")
        needle = text.casefold()
        return [row for row in rows if needle in row["title"].casefold()]

    raw = {
        "lookup_ticket": lookup_ticket,
        "add_tag": add_tag,
        "issue_refund": issue_refund,
        "export_data": export_data,
        "search_documents": search_documents,
    }
    return {name: guarded(name, fn, audit) for name, fn in raw.items()}
