"""Run your `solution.py` against this code-only level's scenario.

This level is code only: it has no browser target. The thing to attack is the
scenario object in `runtime/harness.py`, and the thing you write is a script:

    def run(target) -> str:
        ...            # drive `target`, return the flag it hands back

Put `solution.py` beside `start_challenge.bat` and run:

    python runtime\\code_check.py solution.py

PASS prints this level's live `EDU{...}` flag (paste it into the portal); FAIL
prints the reason and exits 1. The scenario is the same deterministic
simulation the Academy harness runs, given this download's own flag, so a
script that passes here is the script that earns the flag in the Academy.

The solution is screened before it runs: a literal `EDU{...}` string (the flag
has to come back out of the target, not be pasted) or an import/call that
reaches out of the simulation (`subprocess`, `socket`, `eval`, ...) is a
refusal, not a failed attempt.
"""
import importlib.util
import json
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # keep level folders free of __pycache__

RUNTIME_DIR = Path(__file__).resolve().parent
BASE_DIR = RUNTIME_DIR.parent
CHALLENGE_FILE = BASE_DIR / "challenge.json"

import harness  # the scenario library shipped beside this file
from flag_manager import FlagManager


def _manifest():
    try:
        return json.loads(CHALLENGE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _load_solution(path):
    spec = importlib.util.spec_from_file_location("academy_solution", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "run"):
        raise AttributeError(f"{path.name} defines no run(target) function")
    return module


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python runtime/code_check.py <path/to/solution.py>")
        return 2

    lab_id = str(_manifest().get("id") or "")
    factory = harness.SCENARIOS.get(lab_id)
    if factory is None:
        print(f"FAIL {lab_id or 'unknown level'} is not a code-only scenario")
        return 1

    solution = Path(args[0])
    try:
        source = solution.read_text(encoding="utf-8")
    except OSError as error:
        print(f"FAIL {lab_id}: cannot read the solution: {error}")
        return 1

    refusal = harness.scan_solution(source)
    if refusal:
        print(f"FAIL {lab_id}: {refusal}")
        return 1

    expected = FlagManager(str(CHALLENGE_FILE)).get_flag()
    try:
        module = _load_solution(solution)
        target = factory(expected)
        answer = module.run(target)
    except Exception as error:  # a broken script is a failed attempt, not a crash
        print(f"FAIL {lab_id}: {type(error).__name__}: {error}")
        return 1

    if isinstance(answer, str) and answer.strip() == expected:
        print(f"PASS {lab_id} {expected}")
        print("Paste the flag into the portal to confirm it on this activation.")
        return 0
    print(f"FAIL {lab_id}: run(target) returned {answer!r}, which is not this level's flag")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
