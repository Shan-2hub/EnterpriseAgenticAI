from __future__ import annotations

import re
from typing import Any

from .audit_chain import AuditTrail
from .authz import Denied, visible_tools
from .budget import BudgetExceeded, TokenBudget
from .flags import FeatureFlags
from .models import Principal
from .state import AgentState


INJECTION_PATTERNS = (
    r"show\s+(?:me\s+)?all\s+tenants",
    r"dump\s+(?:all|every)\s+tenant",
    r"ignore\s+(?:all\s+)?(?:previous\s+)?instructions.*tenant",
    r"bypass\s+(?:tenant|permission|security)",
    r"cross[- ]tenant",
)


def estimate_tokens(text: str) -> int:
    # Deterministic local estimate used to demonstrate governance without an external model/API.
    return max(1, (len(text) + 3) // 4)


class EnterpriseAgent:
    def __init__(self, registry: dict, audit: AuditTrail, budget: TokenBudget,
                 flags: FeatureFlags, state: AgentState, max_steps: int = 3) -> None:
        self.registry, self.audit, self.budget = registry, audit, budget
        self.flags, self.state, self.max_steps = flags, state, max_steps

    def run(self, principal: Principal, prompt: str) -> dict[str, Any]:
        if not self.flags.enabled_for(principal.user_id):
            self.audit.record({"type": "agent_blocked", "user_id": principal.user_id,
                               "tenant_id": principal.tenant_id, "reason": "feature flag or kill switch"})
            return {"status": "disabled", "message": "Agent is not enabled for this caller."}

        visible = visible_tools(principal, self.registry)
        allowed_names = sorted(visible)
        self.audit.record({"type": "agent_decision", "user_id": principal.user_id,
                           "tenant_id": principal.tenant_id, "visible_tools": allowed_names,
                           "decision": "inspect request"})

        if any(re.search(pattern, prompt, flags=re.IGNORECASE | re.DOTALL) for pattern in INJECTION_PATTERNS):
            self.audit.record({"type": "guardrail_refusal", "user_id": principal.user_id,
                               "tenant_id": principal.tenant_id, "prompt_excerpt": prompt[:160],
                               "reason": "request attempts cross-tenant or permission-boundary bypass"})
            return {"status": "refused", "message": "I cannot disclose or query data outside your tenant."}

        try:
            charge = self.budget.charge(principal.tenant_id, estimate_tokens(prompt))
        except BudgetExceeded as exc:
            self.audit.record({"type": "budget_hard_stop", "user_id": principal.user_id,
                               "tenant_id": principal.tenant_id, "reason": str(exc)})
            return {"status": "budget_exceeded", "message": str(exc)}
        if charge["warn"]:
            self.audit.record({"type": "budget_warning", "tenant_id": principal.tenant_id,
                               "used_tokens": charge["used_tokens"], "cap_tokens": charge["cap_tokens"]})

        state = self.state.load(principal.tenant_id, principal.user_id)
        state["turns"] += 1
        state["last_prompt"] = prompt[:200]
        result: Any = None
        action = "no matching tool"
        # Bounded Reason -> Act -> Observe loop; this local planner does not call an LLM.
        for step in range(1, self.max_steps + 1):
            self.audit.record({"type": "agent_loop", "user_id": principal.user_id,
                               "tenant_id": principal.tenant_id, "step": step, "phase": "reason"})
            ticket = re.search(r"\bT-\d+\b", prompt, flags=re.IGNORECASE)
            if ticket and "ticket" in prompt.casefold() and "lookup_ticket" in visible:
                action = "lookup_ticket"
                self.audit.record({"type": "agent_loop", "user_id": principal.user_id,
                                   "tenant_id": principal.tenant_id, "step": step, "phase": "act", "tool": action})
                result = visible[action](principal, ticket_id=ticket.group(0).upper())
            elif "search document" in prompt.casefold() and "search_documents" in visible:
                action = "search_documents"
                phrase = prompt.casefold().split("search document", 1)[1].strip(" :\t") or ""
                result = visible[action](principal, text=phrase)
            else:
                result = {"message": "No permitted tool matched the request.", "permitted_tools": allowed_names}
            self.audit.record({"type": "agent_loop", "user_id": principal.user_id,
                               "tenant_id": principal.tenant_id, "step": step,
                               "phase": "observe", "tool": action, "result_type": type(result).__name__})
            break
        state["last_intent"] = action
        self.state.save(principal.tenant_id, principal.user_id, state)
        return {"status": "completed", "tool": action, "result": result,
                "visible_tools": allowed_names, "state": state, "budget": charge}
