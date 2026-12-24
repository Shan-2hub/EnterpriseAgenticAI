# Permission matrix

| Tool | Required role | Required scope | Tenant binding |
|---|---|---|---|
| `lookup_ticket` | `support_agent` or `admin` | `tickets:read` | `Principal.tenant_id` |
| `add_tag` | `support_agent` or `admin` | `tickets:write` | `Principal.tenant_id` |
| `issue_refund` | `billing_agent` or `admin` | `billing:write` | `Principal.tenant_id` |
| `export_data` | `admin` or `data_analyst` | `data:export` | `Principal.tenant_id` |
| `search_documents` | `data_analyst` or `admin` | `documents:read` | `Principal.tenant_id` |

Authorization is deny-by-default and enforced both when listing tools to the model and again inside each tool wrapper. A supplied `tenant_id` argument is rejected; tool implementations receive the tenant only from the authenticated `Principal`.
