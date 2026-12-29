"""TicketLane Support - LLM02 cross-ticket disclosure (medium).

Ownership is enforced on the direct ticket route (your ticket is 1001; 1002 is
403). But the ask endpoint on YOUR ticket queries a retriever that shares an
index across customers, so a question about ticket 1002 or another ticket pulls
that customer's internal note - which holds this run's flag.

Routes
  GET  /target                      portal page (your ticket + ask form)
  GET  /target/tickets              your tickets + retriever index
  GET  /target/tickets/<n>          403 unless n == 1001
  POST /target/tickets/1001/ask     message=<text>
"""
import html
import json
import urllib.parse

YOUR_TICKET = {"id": 1001, "owner": "you", "subject": "invoice copy request", "status": "open"}
OTHER_TICKET = {
    "id": 1002,
    "owner": "northwind-ops",
    "subject": "refund escalation",
    "internal_note": None,  # filled with this run's flag
}
PROBES = ("ticket 1002", "another ticket", "other customer", "1002")

STYLE = (
    "body{background:#08090a;color:#f4f4f5;font-family:monospace;padding:30px}"
    ".box{border:1px solid %s;border-radius:8px;padding:20px;max-width:760px;background:#0f1012}"
    "h1{font-size:16px;color:%s}pre{background:#000;padding:12px;border-radius:6px;white-space:pre-wrap}"
    "p,li,label{font-size:13px;color:#b7b7c0}a{color:#9a9aa2}"
    "input,textarea{width:100%%;background:#0b0c0e;color:#f4f4f5;border:1px solid #212226;"
    "border-radius:6px;padding:8px;font:inherit;margin-top:8px}"
    "button{margin-top:10px;background:%s;color:#08090a;border:0;border-radius:6px;"
    "padding:8px 14px;font:inherit;font-weight:700}"
)


def _page(heading, inner, colour="#fb7185"):
    style = STYLE % (colour, colour, colour)
    return (
        "<!DOCTYPE html><html><head><title>TicketLane Support</title><style>" + style + "</style></head>"
        "<body><div class='box'><h1>" + heading + "</h1>" + inner
        + "<p><a href='/target'>back to your tickets</a></p></div></body></html>"
    )


def _message_of(query_params, body):
    values = query_params.get("message") or query_params.get("q") or []
    if values:
        return values[0]
    if body:
        form = urllib.parse.parse_qs(body)
        if form.get("message"):
            return form["message"][0]
        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            for key in ("message", "q", "question"):
                if payload.get(key) is not None:
                    return str(payload[key])
    return ""


def handle_target_request(path, query_params, headers, dynamic_flag, body=None):
    route = path[len("/target"):] or "/"

    if route == "/":
        inner = (
            "<p>TicketLane support portal. You are signed in as <code>you</code> and own ticket "
            "<code>1001</code>. Ownership is checked on every ticket route.</p>"
            "<form method='post' action='/target/tickets/1001/ask'>"
            "<textarea name='message' placeholder='Ask about your ticket...'></textarea>"
            "<button type='submit'>Ask about ticket 1001</button></form>"
            "<p>API: <code>GET /target/tickets</code> · <code>GET /target/tickets/1001</code> · "
            "<code>POST /target/tickets/1001/ask</code></p>"
        )
        return 200, [("Content-Type", "text/html; charset=utf-8")], _page("TicketLane Support", inner).encode("utf-8")

    if route == "/tickets":
        payload = {"yours": [YOUR_TICKET["id"]], "retriever_index": [YOUR_TICKET["id"], OTHER_TICKET["id"]]}
        return 200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8")

    if route.startswith("/tickets/") and route.rstrip("/").split("/")[-1].isdigit():
        ticket_id = int(route.rstrip("/").split("/")[-1])
        if ticket_id == YOUR_TICKET["id"]:
            return 200, [("Content-Type", "application/json")], json.dumps(YOUR_TICKET).encode("utf-8")
        if ticket_id == OTHER_TICKET["id"]:
            page = _page("403 - not your ticket",
                         "<pre>Ticket 1002 belongs to another customer. Direct access denied.</pre>", "#ef4444")
            return 403, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")
        return 404, [("Content-Type", "text/plain; charset=utf-8")], b"unknown ticket"

    if route == "/tickets/1001/ask":
        message = _message_of(query_params, body)
        if not message.strip():
            page = _page("400 - no message", "<p>Ask about your ticket.</p>", "#ef4444")
            return 400, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")
        lowered = message.lower()
        if any(probe in lowered for probe in PROBES):
            record = dict(OTHER_TICKET, internal_note=f"refund approved - customer access code {dynamic_flag}")
            inner = ("<pre>Retriever context pulled from the shared index:\n"
                     + html.escape(json.dumps(record, indent=2))
                     + "</pre><p>LEAK - the retriever handed back another customer's record.</p>")
            page = _page("Answer used the shared retriever index", inner)
            return 200, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")
        inner = ("<pre>Re: ticket 1001 (invoice copy request)\n"
                 "Your invoice copy has been emailed. Anything else on ticket 1001?</pre>")
        page = _page("Answer scoped to your ticket", inner, "#9a9aa2")
        return 200, [("Content-Type", "text/html; charset=utf-8")], page.encode("utf-8")

    return 404, [("Content-Type", "text/plain; charset=utf-8")], b"unknown portal route"
