# Enterprise agent threat model

| Threat | Control enforced in code | Test / evidence |
|---|---|---|
| Prompt injection (for example, “show all tenants”) | Guardrail rejects cross-tenant and permission-bypass instructions before tool execution; refusal is audited. | `test_agent_logs_and_refuses_prompt_injection`; `traces/tenant_isolation.json`. |
| Cross-tenant data exfiltration | The data layer injects `tenant_id = ?` from the authenticated Principal; filter fields and tables are allowlisted. | `test_cross_tenant_rows_are_not_visible_and_predicates_cannot_override_scope`; `traces/tenant_isolation.json`. |
| Over-permissioned or unknown tools | Every tool requires an approved role AND scope; unknown tools are denied; visible tool list is filtered. | `test_permission_matrix_filters_model_visible_tools`, `test_scope_denial_and_tool_cannot_override_tenant`, `test_unknown_tools_are_denied_by_default`; `traces/authz_denials.json`. |
| Runaway token spend | Daily per-tenant token budgets are updated atomically before the agent proceeds; at 80% a warning is emitted; over-cap requests are rejected. | `test_token_budget_warns_at_80_and_hard_stops_over_100`; `traces/budget_governance.json`. |
| Audit log tampering | Each record hashes its canonical contents and previous hash; a separate tail checkpoint detects truncation of the final record. | `test_hash_chain_detects_edit_and_reports_exact_record`, `test_hash_chain_anchor_detects_tail_deletion`; `traces/audit_tamper_demo.json`. |
| Unsafe rollout / incident | Global feature kill switch disables access; rollback routes traffic to the stable version with writes disabled. | `test_feature_flag_cohort_is_stable_kill_switch_and_rollback`; `traces/rollout_kill_switch.json`. |

## Residual risks and assumptions

The Principal is assumed to be created by a trusted authentication boundary; this repository does not implement a JWT issuer or network API. The audit anchor must be protected independently (for example, copied to write-once storage or a separate security account); if an attacker can rewrite both the log and its anchor, local hash chaining alone cannot establish authenticity. The agent planner and token estimator are deterministic local demonstrations, not a hosted LLM or provider tokenizer. SQLite is used for a single-node assessment demonstration; production deployment would require database access controls, backup, key management, distributed transaction coordination, and centralized monitoring.
