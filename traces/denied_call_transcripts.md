# Three denied-call transcripts

**1. `add_tag` — scope absent**

Caller: `support-17` (role: `support_agent`; scope: `tickets:read`)

Attempt: `add_tag(ticket_id="T-100", tag="urgent")`

Result: `DENIED` — caller lacks the required `tickets:write` scope.

**2. `issue_refund` — role and scope absent**

Caller: `support-17` (role: `support_agent`; scope: `tickets:read`)

Attempt: `issue_refund(ticket_id="T-100", amount_cents=500)`

Result: `DENIED` — requires the `billing_agent` or `admin` role and `billing:write` scope.

**3. `unknown_tool` — no policy**

Caller: `support-17`

Attempt: invoke a tool without a permission-matrix entry.

Result: `DENIED` — undeclared tools are denied by default.

Machine-readable details are in `authz_denials.json`.
