# Topic 12 - Enterprise Agentic AI in Code

Executable assessment implementation covering identity-scoped tool access, tenant isolation, a tamper-evident audit trail, per-tenant token budgets, controlled rollout, kill switch, rollback, and the optional EU data-residency guard.

## Project package

- `Topic12_Enterprise_Agentic_AI_Final.zip` - complete source package, tests, setup instructions, permission matrix, threat model, web demo, and generated traces.
- `Topic12_Enterprise_Agentic_AI_Final_Report.pdf` - implementation report and local validation evidence.

## Run locally

1. Download and extract the ZIP.
2. Open a terminal in the extracted `Topic12_Enterprise_Agentic_AI` folder.
3. Run:

```bash
python -m pip install -r requirements.txt
python scripts/build_evidence.py
python -m pytest -q
python app.py
```

Open `http://localhost:8000`. The health endpoint is `/healthz`; the JSON demonstration endpoint is `/api/demo`.

## What is demonstrated

- Role-and-scope authorization, filtered model-visible tools, and deny-by-default tool wrappers.
- Tenant ID injected by the SQLite data layer; caller-supplied tenant predicates are rejected.
- SHA-256 hash-chained JSONL audit events with a separate tail checkpoint.
- Atomic daily token budgets with an 80% warning and a hard stop above 100%.
- Deterministic 10% rollout, global kill switch, and stable-version rollback.
- EU region routing guard and a blocked non-EU escape attempt.
- Bounded Reason-Act-Observe agent loop and tenant/user-scoped local state.

## Validation evidence

The submitted local PowerShell run generated 13 evidence files and reported **12 tests passed**. The traces are included in the source package.

## Important scope note

This is an assessment demonstration, not a production SaaS system. The web interface uses fixed synthetic identities and data. It does not implement JWT authentication, connect to a hosted LLM, or process real customer data. The agent planner and token estimator are deterministic local code; the EU routing endpoints are simulated. Protect audit checkpoints independently and add a trusted identity boundary before production use.

No API keys, access tokens, credentials, or personal data are required.
