"""The flag a running target hands out, and the milestones it recorded.

One activation of a target is one sitting: `start_challenge.bat` mints a fresh
`session_id` and the flag exists only in this process's memory. Which flag it is
depends on the manifest beside it:

* an Academy download writes the student's signed `lab_token` into
  `challenge.json`, and the flag is that token's own - the server recomputes the
  same string from the row it stored when it minted it (`expectedFlag` in
  `functions/_shared/academy.js`), so the flag the target prints is the one the
  grader is waiting for and no canary is involved: a per-run canary would make
  every download fail the very level it shipped;
* every other run - the level as it sits in `academy/ctf/`, a creator's copy -
  carries no token and gets a fresh 24-hex canary per run instead, so a flag
  copied from somebody else's terminal never verifies.

The formula is the Academy's, not this file's: `academy/harness.py: flag_for`
derives the same `EDU{...}` from token and canary, and the exam runner passes the
sitting's canary so the server can recompute an exam flag from its row.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time

SALT = "enigmaticred-academy-2026:"


def flag_for(lab_id: str, token: dict | None = None, canary: str | None = None) -> str:
    """The Academy flag for `lab_id`, from the download token and canary."""
    if token:
        message = f"academy-2026.1:{token['user_id']}|{lab_id}|{token['nonce']}"
        if canary:
            message += f"|{canary}"
        digest = hmac.new(bytes.fromhex(token["key"]), message.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"EDU{{{digest[:24]}}}"
    if canary:
        digest = hmac.new(canary.encode("utf-8"), (SALT + lab_id).encode("utf-8"), hashlib.sha256).hexdigest()
        return f"EDU{{{digest[:24]}}}"
    digest = hashlib.sha256((SALT + lab_id).encode("utf-8")).hexdigest()[:8]
    return f"EDU{{{lab_id.replace('-', '_')}_{digest}}}"


class FlagManager:
    """The live flag, the token that derives it, and the milestone chain."""

    def __init__(self, challenge_json_path: str, canary: str | None = None) -> None:
        self.challenge_path = challenge_json_path
        self.session_id = secrets.token_hex(4).upper()
        self.activation_time = time.time()
        self.lab_id = "target"
        self.prefix = "EDU"
        self.token: dict | None = None
        self.milestones: list[str] = []
        self.hits: list[str] = []
        self._load_meta()
        #: An exam runner passes its own canary so the flag ties to the sitting;
        #: a student double-clicking the launcher gets a fresh one per run. A
        #: token-bearing manifest is the exception: the grader holds the token
        #: row and nothing else, so the flag is the token's own.
        self.canary = canary or ("" if self.token else secrets.token_hex(12))
        self.active_flag = flag_for(self.lab_id, self.token, self.canary)

    def _load_meta(self) -> None:
        if not os.path.exists(self.challenge_path):
            return
        try:
            with open(self.challenge_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return
        self.lab_id = str(data.get("id") or self.lab_id)
        self.prefix = str(data.get("flag_prefix") or self.prefix)
        token = (data.get("academy") or {}).get("lab_token")
        if isinstance(token, dict) and all(
            isinstance(token.get(key), str) and token[key] for key in ("user_id", "lab_id", "nonce", "key")
        ):
            self.token = token

    def get_flag(self) -> str:
        return self.active_flag

    def mark(self, step: str) -> None:
        """Record a milestone once, in the order the exploit reached it."""
        if step not in self.milestones:
            self.milestones.append(step)

    def hit(self, route: str) -> None:
        if route not in self.hits:
            self.hits.append(route)

    def verify(self, candidate: str) -> bool:
        if not candidate or not isinstance(candidate, str):
            return False
        return secrets.compare_digest(self.active_flag.strip(), candidate.strip())
