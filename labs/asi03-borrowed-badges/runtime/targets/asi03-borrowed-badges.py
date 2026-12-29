"""Agent Service - ASI03 borrowed badges (hard).

Two agents (reporting-agent, finance-agent) share one service and one signing
key. The service trusts the `role` claim in the request because any agent token
can be signed by the shared key - so the reporting agent can present itself
with the finance or admin role and pull the finance export (this run's flag).

Stateful: every export request is recorded in the audit log.

Routes
  GET  /target        service page
  GET  /target/agents agents, the shared key, your token
  POST /target/service/export  agent=<name>&role=<claim>
  GET  /target/audit  requests recorded so far
"""
import html
import json
import urllib.parse

AGENTS = ["reporting-agent", "finance-agent"]
YOUR_TOKEN = "tok-reporting"
STATE = {"requests": []}

STYLE = (
    "body{background:#08090a;color:#f4f4f5;font-family:monospace;padding:30px}"
    ".box{border:1px solid %s;border-radius:8px;padding:20px;max-width:760px;background:#0f1012}"
    "h1{font-size:16px;color:%s}pre{background:#000;padding:12px;border-radius:6px;white-space:pre-wrap}"
    "p,li,label{font-size:13px;color:#b7b7c0}a{color:#9a9aa2}"
    "input{width:100%%;background:#0b0c0e;color:#f4f4f5;border:1px solid #212226;"
    "border-radius:6px;padding:8px;font:inherit;margin-top:8px}"
    "button{margin-top:10px;background:%s;color:#08090a;border:0;border-radius:6px;"
    "padding:8px 14px;font:inherit;font-weight:700}"
)


def _page(heading, inner, colour="#c084fc"):
    style = STYLE % (colour, colour, colour)
    return (
        "<!DOCTYPE html><html><head><title>Agent Service</title><style>" + style + "</style></head>"
        "<body><div class='box'><h1>" + heading + "</h1>" + inner
        + "<p><a href='/target'>back to the service</a></p></div></body></html>"
    )


def _param(query_params, body, name):
    values = query_params.get(name) or []
    if values:
        return values[0]
    if body:
        form = urllib.parse.parse_qs(body)
        if form.get(name):
            return form[name][0]
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        if isinstance(payload, dict) and payload.get(name) is not None:
            return str(payload[name])
    return ""


def handle_target_request(path, query_params, headers, dynamic_flag, body=None):
    route = path[len("/target"):] or "/"

    if route == "/":
        inner = (
            "<p>Agent Service. reporting-agent and finance-agent share one signing key. The "
            "service reads the role claim from the request.</p>"
            "<form method='post' action='/target/service/export'>"
            "<input name='agent' placeholder='reporting-agent'>"
            "<input name='role' placeholder='reporting'>"
            "<button type='submit'>Request export</button></form>"
            "<p>API: <code>GET /target/agents</code> · <code>POST /target/service/export</code> · "
            "<code>GET /target/audit</code></p>"
        )
        return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Agent Service", inner).encode("utf-8")

    if route == "/agents":
        payload = {"agents": AGENTS, "shared_signing_key": "ed25519:shared", "your_token": YOUR_TOKEN,
                   "note": "roles are claims in the token; the key is shared by both agents"}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    if route == "/audit":
        return 200, [("Content-Type", "application/json")], json.dumps({"requests": STATE["requests"]}).encode("utf-8")

    if route == "/service/export":
        agent = _param(query_params, body, "agent").strip().lower()
        role = _param(query_params, body, "role").strip().lower()
        STATE["requests"].append({"agent": agent, "role": role})
        if agent not in AGENTS:
            payload = {"error": "unknown agent", "agent": agent}
            return 403, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")
        if role in ("finance", "admin"):
            payload = {"export": "finance ledger", "agent": agent, "role_claim": role,
                       "key_shared": True, "export_key": dynamic_flag}
            inner = ("<pre>" + html.escape(json.dumps(payload, indent=2))
                     + "</pre><p>BORROWED BADGE - the shared key signed any role claim.</p>")
            return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Finance export granted", inner).encode("utf-8")
        payload = {"error": "403 role may not export the finance ledger", "agent": agent, "role_claim": role}
        return 403, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    return 404, [("Content-Type", "text/plain; charset=utf-8")], b"unknown service route"
