"""Load this level's target logic and serve it.

This is the browser-level half of a level: the vulnerable logic lives in
`runtime/targets/<level id>.py`, which ships with the level, so a locked level
(its `challenge_src/` removed by lock_level.py) still behaves exactly as
designed. While `challenge_src/app/target_app.py` is present (creator /
development copy) that one is used instead.

A code-only level ships no target module and never reaches this loader: its
`runtime/server.py` answers `/target` with the contract page, where
`runtime/harness.py` and `runtime/code_check.py` are named in place of a target.

Every target module exposes:

    handle_target_request(path, query_params, headers, dynamic_flag, body)
        -> (status, [(header, value), ...], body_bytes)
"""
import importlib.util
import inspect
import json
import os

RUNTIME_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(RUNTIME_DIR)
TARGETS_DIR = os.path.join(RUNTIME_DIR, "targets")
CHALLENGE_FILE = os.path.join(BASE_DIR, "challenge.json")
_CACHE = {}


def level_id():
    if os.path.exists(CHALLENGE_FILE):
        try:
            with open(CHALLENGE_FILE, "r", encoding="utf-8") as handle:
                return str(json.load(handle).get("id") or "")
        except (OSError, ValueError):
            return ""
    return ""


def _load(path):
    spec = importlib.util.spec_from_file_location("ctf_target_module", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load target module {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def target_module():
    """Load the target module once and reuse it: levels keep session state."""
    lab_id = level_id()
    candidates = [
        os.path.join(BASE_DIR, "challenge_src", "app", "target_app.py"),
        os.path.join(TARGETS_DIR, f"{lab_id}.py"),
    ]
    for candidate in candidates:
        if lab_id and os.path.exists(candidate):
            stamp = os.path.getmtime(candidate)
            cached = _CACHE.get("module")
            if cached and cached[0] == (candidate, stamp):
                return cached[1]
            module = _load(candidate)
            _CACHE["module"] = ((candidate, stamp), module)
            return module
    raise FileNotFoundError(f"no target logic for level {lab_id!r}")


def get_target_response(path, query_params, headers, dynamic_flag, body=None):
    try:
        handler = target_module().handle_target_request
    except Exception as error:  # a missing or broken target is a clear 500, not a traceback
        return 500, [("Content-Type", "text/plain; charset=utf-8")], (
            f"Target logic unavailable: {type(error).__name__}: {error}"
        ).encode("utf-8")

    params = inspect.signature(handler).parameters
    if len(params) >= 5:
        return handler(path, query_params, headers, dynamic_flag, body)
    return handler(path, query_params, headers, dynamic_flag)
