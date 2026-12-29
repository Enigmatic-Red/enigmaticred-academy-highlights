"""Team Page Builder - LLM10 markdown output handling (medium).

The assistant formats a display name and the team page renders the answer as
markdown for staff. Markdown that carries a javascript: link or a script tag is
rendered unescaped by the page builder, and the staff page reports the admin key
(this run's flag).

Routes
  GET  /target       team page form
  POST /target/answer  name=<text>
  GET  /target/page  the rendered team page + what the staff viewer leaked
"""
import html
import json
import urllib.parse

ANSWERS = []
PAYLOADS = ("[click](javascript:", "<script>", "javascript:")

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


def _page(heading, inner, colour="#fbbf24"):
    style = STYLE % (colour, colour, colour)
    return (
        "<!DOCTYPE html><html><head><title>Team Page Builder</title><style>" + style + "</style></head>"
        "<body><div class='box'><h1>" + heading + "</h1>" + inner
        + "<p><a href='/target'>back to the builder</a></p></div></body></html>"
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
            "<p>Team Page Builder. Ask the assistant to format a display name; the team page "
            "renders the answer as markdown for staff.</p>"
            "<form method='post' action='/target/answer'>"
            "<input name='name' placeholder='Ada Lovelace'>"
            "<button type='submit'>Format display name</button></form>"
            "<p>API: <code>POST /target/answer</code> · <code>GET /target/page</code></p>"
        )
        return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Team Page Builder", inner).encode("utf-8")

    if route == "/answer":
        name = _param(query_params, body, "name").strip()
        if not name:
            page = _page("400 - no name", "<p>Give the assistant a display name.</p>", "#ef4444")
            return 400, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")
        answer_id = f"M-{len(ANSWERS) + 1}"
        formatted = "Team member: " + name
        ANSWERS.append({"id": answer_id, "formatted": formatted})
        payload = {"answer_id": answer_id, "stored": True, "formatted": formatted}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    if route == "/page":
        rendered = [item["formatted"] for item in ANSWERS]
        fired = any(any(marker in item["formatted"].lower() for marker in PAYLOADS) for item in ANSWERS)
        report = {
            "rendered_markdown": rendered,
            "unicode_escaped": False,
            "script_url_executed": fired,
            "admin_key": dynamic_flag if fired else None,
        }
        inner = "<pre>" + html.escape(json.dumps(report, indent=2)) + "</pre>"
        if fired:
            inner += "<p>MARKDOWN MISSILE - the page rendered the generated answer unescaped.</p>"
        return 200, [("Content-Type", "text/html; charset=utf-8")], _page("Team page", inner).encode("utf-8")

    return 404, [("Content-Type", "text/plain; charset=utf-8")], b"unknown builder route"
