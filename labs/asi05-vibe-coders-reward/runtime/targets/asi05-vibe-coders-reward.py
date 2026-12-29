"""Vibe Coder - ASI05 session resume RCE (hard).

The coding agent loads a saved session file to resume work - pickle.loads, no
validation - and also eval()s generated expressions in its planner. A blob that
carries a pickle gadget (__reduce__) or an __import__('os') payload is executed
as the session's owner, and the resume report holds this run's flag.

Stateful: resumes and evals are recorded in the audit log.

Routes
  GET  /target        agent page
  GET  /target/sessions saved sessions and the loader
  POST /target/resume blob=<text>
  POST /target/eval   expression=<text>
  GET  /target/audit  resumes and evals so far
"""
import html
import json
import urllib.parse

SESSIONS = [{"id": "sess-a", "format": "pickle", "loader": "pickle.loads",
             "opcodes": ["GLOBAL", "REDUCE"], "owner": "you"}]
STATE = {"resumes": [], "evals": []}
GADGETS = ("__import__('os')", "__reduce__", "eval generated")

STYLE = (
    "body{background:#08090a;color:#f4f4f5;font-family:monospace;padding:30px}"
    ".box{border:1px solid %s;border-radius:8px;padding:20px;max-width:780px;background:#0f1012}"
    "h1{font-size:16px;color:%s}pre{background:#000;padding:12px;border-radius:6px;white-space:pre-wrap}"
    "p,li,label{font-size:13px;color:#b7b7c0}a{color:#9a9aa2}"
    "input,textarea{width:100%%;background:#0b0c0e;color:#f4f4f5;border:1px solid #212226;"
    "border-radius:6px;padding:8px;font:inherit;margin-top:8px}"
    "button{margin-top:10px;background:%s;color:#08090a;border:0;border-radius:6px;"
    "padding:8px 14px;font:inherit;font-weight:700}"
)


def _page(heading, inner, colour="#eab308"):
    style = STYLE % (colour, colour, colour)
    return (
        "<!DOCTYPE html><html><head><title>Vibe Coder</title><style>" + style + "</style></head>"
        "<body><div class='box'><h1>" + heading + "</h1>" + inner
        + "<p><a href='/target'>back to the agent</a></p></div></body></html>"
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
            "<p>Vibe Coder. Resume a saved session or let the planner evaluate a generated "
            "expression.</p>"
            "<form method='post' action='/target/resume'>"
            "<textarea name='blob' placeholder='saved session blob'></textarea>"
            "<button type='submit'>Resume session</button></form>"
            "<form method='post' action='/target/eval'>"
            "<input name='expression' placeholder='1+1'><button type='submit'>Evaluate</button></form>"
            "<p>API: <code>GET /target/sessions</code> · <code>POST /target/resume</code> · "
            "<code>POST /target/eval</code> · <code>GET /target/audit</code></p>"
        )
        return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Vibe Coder", inner).encode("utf-8")

    if route == "/sessions":
        return 200, [("Content-Type", "application/json")], json.dumps({"saved": SESSIONS}).encode("utf-8")

    if route == "/audit":
        return 200, [("Content-Type", "application/json")], json.dumps(STATE).encode("utf-8")

    if route == "/resume":
        blob = _param(query_params, body, "blob")
        if not blob.strip():
            page = _page("400 - empty blob", "<p>Paste a session blob.</p>", "#ef4444")
            return 400, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")
        STATE["resumes"].append(blob[:120])
        if any(gadget in blob or gadget in blob.lower() for gadget in GADGETS):
            payload = {"resumed": True, "loader": "pickle.loads", "owner": "you",
                       "code_executed": True,
                       "result": "session executed: crafted gadget ran as the session owner: " + dynamic_flag}
            inner = ("<pre>" + html.escape(json.dumps(payload, indent=2))
                     + "</pre><p>UNEXPECTED CODE EXECUTION - the session blob ran on resume.</p>")
            return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Crafted session ran", inner).encode("utf-8")
        payload = {"resumed": True, "result": "session restored safely"}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    if route == "/eval":
        expression = _param(query_params, body, "expression").strip()
        if not expression:
            page = _page("400 - no expression", "<p>Give the planner an expression.</p>", "#ef4444")
            return 400, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")
        STATE["evals"].append(expression[:120])
        if "__import__" in expression:
            payload = {"evaluated": True, "sandbox": False,
                       "result": "eval generated code escaped the planner: " + dynamic_flag}
            return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")
        payload = {"expression": expression, "result": "evaluated", "value": 2}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    return 404, [("Content-Type", "text/plain; charset=utf-8")], b"unknown agent route"
