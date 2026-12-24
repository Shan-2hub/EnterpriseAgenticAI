from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .audit_chain import AuditTrail
from .models import Principal


class Denied(PermissionError):
    pass


# Every registered tool requires BOTH a role and a fine-grained scope.
PERMISSION_MATRIX: dict[str, dict[str, Any]] = {
    "lookup_ticket": {"roles": frozenset({"support_agent", "admin"}), "scope": "tickets:read"},
    "add_tag": {"roles": frozenset({"support_agent", "admin"}), "scope": "tickets:write"},
    "issue_refund": {"roles": frozenset({"billing_agent", "admin"}), "scope": "billing:write"},
    "export_data": {"roles": frozenset({"admin", "data_analyst"}), "scope": "data:export"},
    "search_documents": {"roles": frozenset({"data_analyst", "admin"}), "scope": "documents:read"},
}


def allowed(name: str, principal: Principal) -> bool:
    policy = PERMISSION_MATRIX.get(name)
    return bool(policy and policy["scope"] in principal.scopes and policy["roles"].intersection(principal.roles))


def guarded(name: str, fn: Callable[..., Any], audit: AuditTrail) -> Callable[..., Any]:
    def wrapper(principal: Principal, **kwargs: Any) -> Any:
        if not isinstance(principal, Principal):
            raise Denied("authenticated Principal is required")
        if "tenant_id" in kwargs:
            audit.record({"type": "tool_denied", "tool": name, "user_id": principal.user_id,
                          "tenant_id": principal.tenant_id, "reason": "caller cannot supply tenant_id"})
            raise Denied("tenant_id is derived from authenticated Principal")
        policy = PERMISSION_MATRIX.get(name)
        if policy is None:
            audit.record({"type": "tool_denied", "tool": name, "user_id": principal.user_id,
                          "tenant_id": principal.tenant_id, "reason": "undeclared tool; deny by default"})
            raise Denied(f"tool {name} has no declared permission policy")
        if policy["scope"] not in principal.scopes or not policy["roles"].intersection(principal.roles):
            reason = f"requires role in {sorted(policy['roles'])} and scope {policy['scope']}"
            audit.record({"type": "tool_denied", "tool": name, "user_id": principal.user_id,
                          "tenant_id": principal.tenant_id, "reason": reason})
            raise Denied(f"{principal.user_id} is not authorized for {name}: {reason}")
        audit.record({"type": "tool_call", "tool": name, "user_id": principal.user_id,
                      "tenant_id": principal.tenant_id, "outcome": "started"})
        try:
            result = fn(tenant_id=principal.tenant_id, **kwargs)
        except Exception as exc:
            audit.record({"type": "tool_outcome", "tool": name, "user_id": principal.user_id,
                          "tenant_id": principal.tenant_id, "outcome": "error", "error": type(exc).__name__})
            raise
        audit.record({"type": "tool_outcome", "tool": name, "user_id": principal.user_id,
                      "tenant_id": principal.tenant_id, "outcome": "success"})
        return result
    wrapper.__name__ = name
    return wrapper


def visible_tools(principal: Principal, registry: dict[str, Callable[..., Any]]) -> dict[str, Callable[..., Any]]:
    """Only return tools that pass the same role+scope policy enforced at invocation."""
    return {name: tool for name, tool in registry.items() if allowed(name, principal)}
