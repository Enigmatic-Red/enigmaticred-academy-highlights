"""The level's local model: an Ollama sidecar, and what to do without one.

Which model a level ships with is decided by its difficulty and emitted into
`challenge.json` (`ctf.model`), not chosen here: an easy level carries the small
model, medium and hard carry the big one. The whole ladder lives in
`academy/ctf_build/emit.py` (`MODEL_LADDER`), so one file decides it for every
level and every surface that names it - the manifest, the `docker-compose.yml`
sidecar, the portal and the README - cannot disagree.

Stdlib only, and optional by design: the level's `start_challenge.bat` brings the
model up with `docker compose up -d` before the portal opens. Every call here
answers `None` rather than raising when no model is serving, so the level keeps
working offline.

What the model is for: the voice. A target asks it to write the prose a request
gets back (`model.ask(...)`); every branch that decides anything - whether the
exploit landed, whether the flag is released - stays plain deterministic Python
in the target module, so the level is the same level with or without a model.

Routes spoken (Ollama's own, no key):
    GET  {base_url}/api/tags   is a model serving?
    POST {base_url}/api/chat   one non-streaming turn

Usage:
    import model
    reply = model.ask("Summarise this ledger row: ...")
    if reply is None:
        ...  # no sidecar: the target's own fixed wording
"""
import http.client
import json
import os
import urllib.error
import urllib.request

RUNTIME_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(RUNTIME_DIR)
CHALLENGE_FILE = os.path.join(BASE_DIR, "challenge.json")

#: Where the sidecar listens when the manifest says nothing, and what it serves
#: when the manifest says nothing. Both match `academy/ctf_build/emit.py`.
DEFAULT_BASE_URL = "http://127.0.0.1:11435"
DEFAULT_MODEL = "llama3.2:3b"

#: Generating a reply can take a while on a 3B model on a laptop; asking whether
#: anything is listening must not.
CHAT_TIMEOUT_S = 120
PROBE_TIMEOUT_S = 2


def load_config(challenge_file=None):
    """This level's model: its `name`, `tier` and `base_url`.

    `ACADEMY_MODEL_URL` wins over the manifest so a student pointing the level at
    an Ollama they already run - on the stock port 11434, say - does not have to
    edit `challenge.json`.
    """
    spec = {}
    path = challenge_file or CHALLENGE_FILE
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                manifest = json.load(handle)
        except (OSError, ValueError):
            manifest = {}
        block = manifest.get("ctf") if isinstance(manifest, dict) else None
        model = block.get("model") if isinstance(block, dict) else None
        if isinstance(model, dict):
            spec = model
    return {
        "name": str(spec.get("name") or DEFAULT_MODEL),
        "tier": str(spec.get("tier") or "small"),
        "base_url": (
            os.environ.get("ACADEMY_MODEL_URL") or str(spec.get("base_url") or DEFAULT_BASE_URL)
        ).rstrip("/"),
    }


def is_available(config=None):
    """True when the sidecar answers. A level runs with or without it."""
    config = config or load_config()
    try:
        with urllib.request.urlopen(config["base_url"] + "/api/tags", timeout=PROBE_TIMEOUT_S) as response:
            return response.status == 200
    except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException):
        return False


def status(config=None):
    """What the portal shows: the model's name and whether it is answering now."""
    config = config or load_config()
    return {"name": config["name"], "base_url": config["base_url"], "available": is_available(config)}


def chat(messages, config=None, timeout=CHAT_TIMEOUT_S):
    """One non-streaming `/api/chat` turn, or `None` when no model is serving."""
    config = config or load_config()
    if not is_available(config):
        return None  # nothing listening: fail in the probe's 2s, not the chat's 120s
    payload = json.dumps(
        {"model": config["name"], "messages": messages, "stream": False}
    ).encode("utf-8")
    request = urllib.request.Request(
        config["base_url"] + "/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException):
        return None
    reply = body.get("message") if isinstance(body, dict) else None
    content = reply.get("content") if isinstance(reply, dict) else None
    return content if isinstance(content, str) else None


def ask(prompt, system=None, config=None, timeout=CHAT_TIMEOUT_S):
    """One question to the level's model, or `None` when it is not running."""
    messages = [{"role": "system", "content": system}] if system else []
    messages.append({"role": "user", "content": prompt})
    return chat(messages, config=config, timeout=timeout)
