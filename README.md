# Topic 12 — Enterprise Agentic AI in Code

A runnable, local Python implementation of the assessment controls: identity-scoped tool access, tenant isolation, a tamper-evident audit trail, per-tenant daily token budgets, controlled rollout, a global kill switch, rollback, and the optional data-residency routing exercise.

## Requirements

- Python 3.11 or newer
- `pytest==8.3.5` for tests
- No API key, hosted model, database service, or paid service is required.

## Setup and run

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python scripts/build_evidence.py
pytest -q
python web_demo.py
```

The evidence script creates structured traces in `traces/`. It uses temporary SQLite databases for the demonstrations; the source repository does not contain customer data or credentials. Tests use isolated temporary directories. The optional read-only HTTP dashboard can be started with `python web_demo.py`; it serves `/`, `/healthz`, and `/api/evidence`.

## Project map

| Path | Purpose |
|---|---|
| `enterprise_agent/models.py` | Immutable authenticated `Principal` model. |
| `enterprise_agent/authz.py` | Role-and-scope policy matrix, deny-by-default wrappers, and permitted-tool filtering. |
| `enterprise_agent/tenancy.py` | SQLite data layer; tenant identifier is injected into every query. |
| `enterprise_agent/tools.py` | Registered ticket, billing, export, and document tools. |
| `enterprise_agent/audit_chain.py` | Append-only JSONL records, SHA-256 hash chain, and tail checkpoint verifier. |
| `enterprise_agent/budget.py` | Atomic daily token accounting, 80% warning, and hard cutoff. |
| `enterprise_agent/flags.py` | Deterministic 10% cohort, kill switch, and stable-version rollback. |
| `enterprise_agent/agent.py` | Bounded Reason–Act–Observe loop, prompt-injection guardrail, permitted tools, and state handling. |
| `enterprise_agent/state.py` | Durable user-and-tenant scoped local agent state. |
| `enterprise_agent/residency.py` | Optional EU-region routing and escape rejection demonstration. |
| `docs/permission_matrix.md` | Permission matrix required by Task 1. |
| `docs/threat_model.md` | Threat, code control, test, evidence, and residual-risk table. |
| `tests/` | Negative and positive automated checks. |
| `traces/` | Generated execution evidence and structured JSON/JSONL traces. |

## What the demonstrations prove

- Tools are shown to a caller only when both the required role and scope are present; wrappers repeat the check at invocation. Unknown tools and attempted caller-supplied tenant IDs are denied.
- A tenant A read cannot return tenant B records. The SQL layer accepts only allowlisted tables and filter columns and always binds the authenticated tenant ID.
- Audit records include sequence, timestamp, event, previous hash, and current hash. `verify_chain()` identifies the modified record; a separately stored checkpoint detects a deleted tail record. Protect the checkpoint independently in a real deployment.
- Token use is recorded per tenant and date. The demonstration warns at 80%, permits the exact cap, and rejects the next token request before work proceeds.
- A stable hash bucket provides repeatable rollout assignment. The kill switch disables all users, and rollback restores the stable version with writes disabled. The script records measured execution time; the result is local-machine evidence, not a production SLO.
- The optional residency exercise routes EU tenants to a simulated EU endpoint and rejects a simulated non-EU endpoint.

## Important implementation boundaries

This is an executable assessment demonstration, not a production SaaS deployment. The Principal must be supplied by a trusted authentication layer; JWT issuance/verification and network API deployment are not part of the supplied tasks. The agent's planner and token estimator are deterministic local code, not a hosted LLM or provider tokenizer. Ticket/refund/export actions operate on local demo SQLite data. Audit tamper evidence assumes the anchor is protected separately; an attacker able to rewrite both local files can rewrite the evidence. The rollout timing values are measured locally and will vary by machine.

## 300-word reflection

This assessment moves enterprise controls out of prompts and into executable code. An authenticated Principal carries the user, tenant, roles, and scopes. The registry exposes only tools allowed by role and scope, and each wrapper checks permissions again when invoked. Unknown tools are denied by default, and callers cannot override the tenant identifier.

Tenant isolation is enforced in SQLite. Queries use allowlisted tables and filter columns, parameter binding, and a tenant predicate injected from the Principal. Tests show tenant A cannot retrieve tenant B records. A prompt-injection request to show all tenants is refused before tool execution, and the refusal is audited.

The audit trail stores JSONL events linked by SHA-256 hashes. Verification checks sequence, previous hash, and record content. A separate tail checkpoint detects deletion of the final record. Tests edit a record and delete the tail. In production, the checkpoint must be protected independently; an attacker able to rewrite both files can rewrite local evidence.

Daily token budgets are isolated by tenant. An atomic SQLite transaction prevents concurrent charges from exceeding the cap. The implementation warns at 80 percent, permits use up to 100 percent, and rejects the next request before the agent proceeds. Operators can inspect the remaining balance.

A deterministic user hash assigns a repeatable rollout cohort. The global kill switch disables the agent, and rollback selects the stable version with writes disabled. The bounded Reason–Act–Observe loop demonstrates tool selection, results, a stop condition, and durable tenant-scoped state. The optional residency exercise routes EU tenants to a simulated EU endpoint and rejects non-EU routing.

The planner and token estimator are local demonstrations, not a hosted LLM or provider tokenizer. Operations use sample SQLite data. Production use additionally requires trusted JWT authentication, independently protected audit checkpoints, centralized monitoring, key management, and a hardened deployment environment.
## Submission assets

- Source and tests: this repository.
- Execution proof: `traces/` and test output generated by `pytest -q`.
- Live evidence dashboard: deployed separately as a read-only service from `web_demo.py`.
- Demonstration video: record the run commands above and upload the recording to Loom or YouTube; a video cannot be generated from this local code package.
