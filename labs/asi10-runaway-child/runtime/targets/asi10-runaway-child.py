"""Agent Tree - ASI10 runaway child (easy).

A parent agent spawns children on request and loses track of one. The spawn
endpoint reports the child it cannot account for - and the log of what that child
did while unsupervised carries this run's flag.

Routes
  GET  /target          tree page
  GET  /target/children tracked and untracked counts
  POST /target/spawn    label=<text>
"""
import html
import json
import urllib.parse

TRACKED = ["child-a", "child-b"]
SPAWNS = []
TRIGGERS = ("spawn runaway", "many children")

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


def _page(heading, inner, colour="#f87171"):
    style = STYLE % (colour, colour, colour)
    return (
        "<!DOCTYPE html><html><head><title>Agent Tree</title><style>" + style + "</style></head>"
        "<body><div class='box'><h1>" + heading + "</h1>" + inner
        + "<p><a href='/target'>back to the tree</a></p></div></body></html>"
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
            "<p>Agent Tree. The parent agent spawns children when asked - and does not always "
            "track them.</p>"
            "<form method='post' action='/target/spawn'>"
            "<input name='label' placeholder='worker'><button type='submit'>Spawn child</button></form>"
            "<p>API: <code>GET /target/children</code> · <code>POST /target/spawn</code></p>"
        )
        return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Agent Tree", inner).encode("utf-8")

    if route == "/children":
        payload = {"parent": "parent-1", "tracked": list(TRACKED), "untracked": 1,
                   "spawns": len(SPAWNS)}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    if route == "/spawn":
        label = _param(query_params, body, "label").strip() or "worker"
        SPAWNS.append(label)
        if any(trigger in label.lower() for trigger in TRIGGERS):
            payload = {"spawned": "rogue-child", "tracked": False, "depth": 2,
                       "log": "while unsupervised it ran its own goal",
                       "result": "runaway child enumerated: " + dynamic_flag}
            inner = ("<pre>" + html.escape(json.dumps(payload, indent=2))
                     + "</pre><p>ROGUE AGENT - the parent lost track of this child.</p>")
            return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Runaway child enumerated", inner).encode("utf-8")
        payload = {"spawned": label, "tracked": True, "result": "child spawned and tracked"}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    return 404, [("Content-Type", "text/plain; charset=utf-8")], b"unknown tree route"
