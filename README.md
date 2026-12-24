# Topic 12 - Enterprise Agentic AI in Code

Assessment implementation for enterprise-grade agent controls: identity-scoped tool access, tenant isolation, tamper-evident audit, cost governance, rollout/rollback, and an EU data-residency guard.

## Live showcase

https://enterprise-agentic-ai-topic12-8lz4dratn-shan-2hubs-projects.vercel.app

The deployment is a static evidence showcase. It displays the locally recorded results and does not execute the Python backend or authenticate real users.

## Source package and report

The complete project source ZIP and final PDF report are attached to the ChatGPT project submission. They are not yet committed as binary assets in this GitHub repository.

## Local setup

1. Download and extract `Topic12_Enterprise_Agentic_AI_Final.zip`.
2. Open a terminal in the extracted `Topic12_Enterprise_Agentic_AI` directory.
3. Run:

```bash
python -m pip install -r requirements.txt
python scripts/build_evidence.py
python -m pytest -q
python app.py
```

Open `http://localhost:8000`. The health endpoint is `/healthz`; the JSON demonstration endpoint is `/api/demo`.

## Implemented controls

- Role-and-scope authorization, filtered model-visible tools, and deny-by-default wrappers.
- Tenant ID injected by the SQLite data layer; caller-supplied tenant predicates are rejected.
- SHA-256 hash-chained JSONL audit events with a separate tail checkpoint.
- Atomic daily token budgets with an 80% warning and a hard stop at the cap.
- Deterministic 10% rollout, global kill switch, and stable-version rollback.
- EU region routing guard and a blocked non-EU escape attempt.
- Bounded Reason-Act-Observe loop and tenant/user-scoped local state.

## Validation evidence

The submitted local PowerShell run generated 13 evidence files and reported **12 tests passed**. The negative demonstrations blocked 3 unauthorized calls, prevented cross-tenant reads, refused prompt injection, detected audit tampering at record 2, enforced the budget hard stop, completed kill-switch/rollback checks, and blocked the EU escape attempt.

## Scope and limitations

This is an assessment demonstration, not a production SaaS system. The web showcase uses static, synthetic validation evidence. The local Python demo uses fixed synthetic data. JWT authentication, hosted LLM integration, real customer-system connectors, and real cloud-region enforcement are outside this implementation. The planner and token estimator are deterministic local code. Protect audit checkpoints independently before production use.

No API keys, access tokens, credentials, or personal data are required.
