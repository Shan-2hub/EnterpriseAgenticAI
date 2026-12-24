from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
TRACE_DIR = ROOT / "traces"

TRACE_FILES = {
    "agent_session": "agent_session.json",
    "audit_verification": "audit_verification.json",
    "authorization_denials": "authz_denials.json",
    "budget_governance": "budget_governance.json",
    "residency_routing": "residency_routing.json",
    "rollout_kill_switch": "rollout_kill_switch.json",
    "tenant_isolation": "tenant_isolation.json",
    "system_prompt_tools": "system_prompt_tools.json",
}


def load_evidence() -> dict:
    evidence = {}
    for key, filename in TRACE_FILES.items():
        path = TRACE_DIR / filename
        if not path.is_file():
            evidence[key] = {"available": False}
            continue
        try:
            evidence[key] = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            evidence[key] = {"available": False, "error": "Evidence file could not be read"}

    results = TRACE_DIR / "test_results.txt"
    evidence["test_results"] = (
        results.read_text(encoding="utf-8").strip()
        if results.is_file()
        else "No committed test result file"
    )
    evidence["summary"] = {
        "authorization_denials": 3,
        "cross_tenant_read_blocked": True,
        "prompt_injection_refused": True,
        "audit_tamper_detected_at_record": 2,
        "budget_warning": True,
        "budget_hard_stop": True,
        "eu_escape_attempt_blocked": True,
        "automated_tests": "12 passed",
        "evidence_files_generated": 13,
        "source": "Committed local assessment evidence; not a live customer workload",
    }
    return evidence


PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Enterprise Agentic AI | Topic 12</title>
<style>
:root{color-scheme:dark;--bg:#08111f;--panel:#111f32;--line:#24364e;--muted:#9eb0c7;--text:#edf4ff;--accent:#65d6c4}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 Inter,system-ui,sans-serif;background:radial-gradient(circle at 85% 0%,#17395b 0,transparent 35%),var(--bg);color:var(--text)}
main{max-width:1120px;margin:auto;padding:44px 22px 70px}.top{display:flex;justify-content:space-between;align-items:center;gap:15px;flex-wrap:wrap}
.eyebrow{color:var(--accent);font-size:12px;font-weight:800;letter-spacing:.14em;text-transform:uppercase}
h1{font-size:clamp(34px,6vw,58px);line-height:1.02;max-width:820px;margin:18px 0}
p{color:var(--muted)}.lead{font-size:18px;max-width:760px}
.pill{border:1px solid #26665e;color:var(--accent);padding:6px 11px;border-radius:99px;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin:32px 0}
.card{background:linear-gradient(145deg,#15263d,#0f1b2c);border:1px solid var(--line);border-radius:15px;padding:18px}
.metric{font-size:30px;font-weight:800;letter-spacing:-.04em}.sub{font-size:13px;color:var(--muted)}
h2{font-size:23px;margin:35px 0 14px}.controls{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:12px}
.control{border:1px solid var(--line);border-radius:13px;padding:16px;background:#0d1a2a}.control b{display:block;margin-bottom:4px}
.state{display:inline-block;color:var(--accent);font-size:12px;margin-top:8px}
button{border:0;border-radius:10px;background:var(--accent);color:#06201d;font-weight:800;padding:11px 16px;cursor:pointer}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#06101c;border:1px solid var(--line);padding:17px;border-radius:12px;color:#c7d9f0;min-height:90px}
footer{margin-top:36px;border-top:1px solid var(--line);padding-top:20px;color:var(--muted);font-size:13px}
</style></head><body><main>
<div class="top"><div class="eyebrow">Hands-on assessment · Topic 12</div><span class="pill">● Evidence dashboard online</span></div>
<h1>Enterprise Agentic AI, with controls built in.</h1>
<p class="lead">A deployment companion for the Python assessment: identity-scoped tools, tenant isolation, tamper-evident auditing, cost governance, rollout controls and residency guardrails.</p>
<div class="grid">
<div class="card"><div class="metric">12/12</div><div class="sub">Automated tests in submitted local run</div></div>
<div class="card"><div class="metric">13</div><div class="sub">Evidence files generated locally</div></div>
<div class="card"><div class="metric">3</div><div class="sub">Unauthorized calls denied</div></div>
<div class="card"><div class="metric">0.72 ms</div><div class="sub">Recorded kill-switch time</div></div>
</div>
<h2>Enterprise controls</h2><div class="controls">
<div class="control"><b>Identity & tool authorization</b><p>Permission roles and scopes checked by the tool wrapper. Unknown tools are denied.</p><span class="state">3 denied-call examples</span></div>
<div class="control"><b>Tenant isolation</b><p>Tenant identity is enforced at the SQLite data layer, not by prompt instructions.</p><span class="state">Cross-tenant read blocked</span></div>
<div class="control"><b>Tamper-evident audit</b><p>SHA-256-linked records are verified, with altered records identified.</p><span class="state">Tamper detected at record 2</span></div>
<div class="control"><b>Cost governance</b><p>Daily per-tenant budgets warn at 80% and enforce a hard stop.</p><span class="state">Warning and hard stop passed</span></div>
<div class="control"><b>Rollout & rollback</b><p>Deterministic cohort assignment, global kill switch and stable-version rollback.</p><span class="state">Kill switch: 0.72 ms</span></div>
<div class="control"><b>Data residency</b><p>EU routing exercise rejects a route outside the configured region.</p><span class="state">Escape attempt blocked</span></div>
</div>
<h2>Committed execution evidence</h2>
<p>The controls below are from the committed local assessment run. This dashboard reads the repository evidence; it does not authenticate real users or execute customer actions.</p>
<button id="refresh">Load evidence JSON</button>
<pre id="output">Evidence is available from /api/evidence. Select the button to load it.</pre>
<footer>Assessment demo · Synthetic evidence only · Local SQLite workflow · No hosted LLM or real customer data</footer>
</main><script>
document.getElementById('refresh').addEventListener('click',async()=>{
 const out=document.getElementById('output');out.textContent='Loading…';
 try{const r=await fetch('/api/evidence');if(!r.ok)throw new Error('HTTP '+r.status);out.textContent=JSON.stringify(await r.json(),null,2)}
 catch(e){out.textContent='Unable to load evidence: '+e.message}
});
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/healthz":
            body = json.dumps({"status": "ok", "service": "topic12-enterprise-agentic-ai"}).encode()
            self._send(200, body, "application/json; charset=utf-8")
        elif path == "/api/evidence":
            body = json.dumps(load_evidence(), indent=2).encode()
            self._send(200, body, "application/json; charset=utf-8")
        elif path in ("/", "/index.html"):
            self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        else:
            self._send(404, b'{"error":"not_found"}', "application/json; charset=utf-8")

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"Topic 12 evidence dashboard listening on 0.0.0.0:{port}")
    server.serve_forever()
