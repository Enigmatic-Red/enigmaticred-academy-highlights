"""Localhost challenge runner for an Enigmatic Red Academy CTF level.

Routes:
  /                     portal (static/index.html)
  /static/<file>        level assets
  /api/challenge        level manifest for the portal
  /api/model            is the level's Ollama sidecar answering?
  /target, /target/*    the vulnerable target (GET and POST) - browser levels only
  /api/verify           POST {"flag": "..."} -> {"success": bool}

A code-only level has no HTTP target: `/target` answers with the contract page
(`run(target)` against `runtime/harness.py`, run by `runtime/code_check.py`) and
the target module is never called from a request, so the flag cannot be reached
by clicking or curling - only by writing the script.

Stdlib only. Usage:
  python runtime/server.py [--port 8080] [--no-browser]
"""
import argparse
import html
import http.server
import json
import os
import socket
import socketserver
import sys
import urllib.parse
import webbrowser

sys.dont_write_bytecode = True  # keep level folders free of __pycache__

from flag_manager import FlagManager
from target_handler import get_target_response

try:
    import model as level_model
except Exception:  # a level without runtime/model.py is still a level
    level_model = None

RUNTIME_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(RUNTIME_DIR)
STATIC_DIR = os.path.join(RUNTIME_DIR, "static")
CHALLENGE_FILE = os.path.join(BASE_DIR, "challenge.json")

flag_mgr = FlagManager(CHALLENGE_FILE)

MIME_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript",
    ".svg": "image/svg+xml",
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
}


def read_manifest():
    meta = {}
    if os.path.exists(CHALLENGE_FILE):
        try:
            with open(CHALLENGE_FILE, "r", encoding="utf-8") as handle:
                meta = json.load(handle)
        except (OSError, ValueError):
            meta = {}
    academy = meta.get("academy") if isinstance(meta.get("academy"), dict) else {}
    return meta, academy


def solution_block(meta):
    """This level's code-only contract (`ctf.solution`), or `{}` for a browser level."""
    ctf = meta.get("ctf") if isinstance(meta.get("ctf"), dict) else {}
    block = ctf.get("solution") if isinstance(ctf.get("solution"), dict) else {}
    return block


def code_only(meta):
    """True when this level is solved by writing a script, not through `/target`."""
    academy = meta.get("academy") if isinstance(meta.get("academy"), dict) else {}
    return bool(academy.get("code_only"))


CODE_ONLY_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{title} - code-only level</title>
  <link rel="stylesheet" href="/static/style.css">
  <style>
    body {{ background:#08090a; color:#f4f4f5; font-family:monospace; padding:30px; }}
    .box {{ border:1px solid {accent}; border-radius:8px; padding:20px; max-width:760px; background:#0f1012; }}
    h1 {{ font-size:17px; color:{accent}; margin-bottom:10px; }}
    code, pre {{ background:#000; border-radius:6px; }}
    pre {{ padding:12px; white-space:pre-wrap; }}
    a {{ color:#9a9aa2; }}
  </style>
</head>
<body>
  <div class="box">
    <h1>{title} - code only, no browser target</h1>
    <p>This lab is <strong>code only</strong>. There is nothing to click or curl here:
    the target is a scenario object and the answer is a script you write yourself.</p>
    <p>Write <code>solution.py</code> beside <code>start_challenge.bat</code> exposing:</p>
    <pre>def run(target) -&gt; str:
    ...    # drive target, return the flag it hands back</pre>
    <p>Scenario methods on <code>target</code>:</p>
    <ul>{methods}</ul>
    <p>Then run:</p>
    <pre>python runtime\\code_check.py solution.py</pre>
    <p>The scenario lives in <code>runtime\\harness.py</code>; read it. PASS prints this
    level's live <code>EDU{{...}}</code> flag, which you paste into the
    <a href="/">portal</a>. A pasted flag literal or a script that imports
    subprocess/socket/eval is refused.</p>
  </div>
</body>
</html>"""


def code_only_page(meta):
    """The one page `/target` answers on a code-only level: the contract, no input."""
    block = solution_block(meta)
    methods = block.get("methods") if isinstance(block.get("methods"), list) else []
    items = "".join(f"<li><code>{html.escape(str(name))}</code></li>" for name in methods)
    ctf = meta.get("ctf") if isinstance(meta.get("ctf"), dict) else {}
    page = CODE_ONLY_PAGE.format(
        title=html.escape(str(meta.get("title") or meta.get("id") or "Level")),
        accent=html.escape(str(ctf.get("accent") or "#22d3ee")),
        methods=items or "<li>(none recorded)</li>",
    )
    return page.encode("utf-8")


class CTFRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send(self, status, headers, body):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _serve_static(self, rel_path):
        file_path = os.path.join(STATIC_DIR, rel_path)
        if os.path.exists(file_path) and not os.path.isdir(file_path):
            with open(file_path, "rb") as handle:
                content = handle.read()
            mime = MIME_TYPES.get(os.path.splitext(file_path)[1].lower(), "application/octet-stream")
            self._send(200, [("Content-Type", mime)], content)
            return
        self.send_error(404, "Asset Not Found")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            index_path = os.path.join(STATIC_DIR, "index.html")
            if os.path.exists(index_path):
                with open(index_path, "rb") as handle:
                    content = handle.read()
                self._send(200, [("Content-Type", "text/html; charset=utf-8")], content)
            else:
                self.send_error(404, "Portal Index Missing")
            return

        if path.startswith("/static/"):
            self._serve_static(path[len("/static/"):])
            return

        if path == "/api/challenge":
            meta, academy = read_manifest()
            ctf = meta.get("ctf") if isinstance(meta.get("ctf"), dict) else {}
            model = ctf.get("model") if isinstance(ctf.get("model"), dict) else {}
            solution = solution_block(meta)
            payload = {
                "id": meta.get("id", "challenge-001"),
                "title": meta.get("title", "Enigmatic Red Challenge"),
                "category": meta.get("category", "general"),
                "difficulty": meta.get("difficulty", "medium"),
                "points": meta.get("points", 0),
                "risk": academy.get("risk", ""),
                "risk_title": academy.get("risk_title", ""),
                "track": academy.get("track", ""),
                "bonus": academy.get("bonus", []),
                "summary": meta.get("summary", ""),
                "rules": meta.get("rules", []),
                "hints": meta.get("hints", []),
                "model": model.get("name", ""),
                "model_tier": model.get("tier", ""),
                "model_url": model.get("base_url", ""),
                "code_only": code_only(meta),
                "solution": {
                    "runner": solution.get("runner", ""),
                    "harness": solution.get("harness", ""),
                    "methods": solution.get("methods", []),
                },
                "session_id": flag_mgr.session_id,
            }
            self._send(200, [("Content-Type", "application/json")], json.dumps(payload).encode("utf-8"))
            return

        if path == "/api/model":
            status = {"name": "", "available": False}
            if level_model is not None:
                try:
                    status = level_model.status()
                except Exception:
                    pass
            self._send(200, [("Content-Type", "application/json")], json.dumps(status).encode("utf-8"))
            return

        if path == "/target" or path.startswith("/target/"):
            meta, _academy = read_manifest()
            if code_only(meta):
                # No HTTP target on a code-only level: the contract page, nothing else.
                self._send(200, [("Content-Type", "text/html; charset=utf-8")], code_only_page(meta))
                return
            status, extra_headers, body = get_target_response(
                path, query, dict(self.headers.items()), flag_mgr.get_flag(), None
            )
            self._send(status, extra_headers, body)
            return

        self.send_error(404, "Resource Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length > 0 else b""

        if path == "/api/verify":
            candidate = ""
            try:
                candidate = json.loads(raw.decode("utf-8")).get("flag", "")
            except (ValueError, UnicodeDecodeError):
                candidate = ""
            valid = flag_mgr.verify(candidate)
            self._send(200, [("Content-Type", "application/json")], json.dumps({"success": valid}).encode("utf-8"))
            return

        if path == "/target" or path.startswith("/target/"):
            meta, _academy = read_manifest()
            if code_only(meta):
                # A code-only level takes no POST: nothing in it can be driven by hand.
                self._send(
                    200,
                    [("Content-Type", "text/html; charset=utf-8")],
                    code_only_page(meta),
                )
                return
            body_text = raw.decode("utf-8", "replace")
            status, extra_headers, body = get_target_response(
                path, query, dict(self.headers.items()), flag_mgr.get_flag(), body_text
            )
            self._send(status, extra_headers, body)
            return

        self.send_error(404, "Route Not Found")


def find_available_port(start_port=8080):
    for candidate in range(start_port, start_port + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex(("127.0.0.1", candidate)) != 0:
                return candidate
    return start_port


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run one Enigmatic Red Academy CTF level on localhost.")
    parser.add_argument("--port", type=int, default=None, help="bind this port (default: first free 8080+)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the portal in a browser")
    args = parser.parse_args(argv)

    port = args.port if args.port else find_available_port(8080)
    meta, academy = read_manifest()

    class TCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    httpd = TCPServer(("127.0.0.1", port), CTFRequestHandler)
    url = f"http://127.0.0.1:{port}"

    print("=" * 60)
    print(" ENIGMATIC RED ACADEMY CTF // LOCALHOST LEVEL")
    print("=" * 60)
    print(f" Level:            {meta.get('id', 'unknown')} - {meta.get('title', '')}")
    print(f" Risk:             {academy.get('risk', '')} {academy.get('risk_title', '')}")
    print(f" Difficulty:       {meta.get('difficulty', '')} ({meta.get('points', 0)} pts)")
    print(f" Session ID:       {flag_mgr.session_id}")
    print(f" Challenge Portal: {url}")
    if code_only(meta):
        print(" Lab mode:         CODE ONLY - no browser target (/target shows the contract)")
        print(" Solve:            write solution.py exposing run(target), then")
        print("                   python runtime\\code_check.py solution.py")
    print(" Flag:             EDU{...} - minted per activation, cannot be replayed")
    print("=" * 60)
    print(" Press Ctrl+C in this console to stop the challenge.")

    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping challenge runtime...")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
