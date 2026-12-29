# Enigmatic Red Academy - Highlights

Ten labs from the Enigmatic Red Academy CTF, ready to run: each folder is the
same player download the [Academy portal](https://academy.enigmaticred.com)
hands out, with the creator half left out (see [Not in this repo](#not-in-this-repo)).

The full catalogue is 100 levels across two tracks - the OWASP LLM Top 10
(2026) and the OWASP Agentic Top 10 (2026). These ten are a spread of both
tracks, easy to hard, browser targets and code-only:

| Lab | Level | Risk | Track | Difficulty | Form | Model | Points |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [`llm01-second-ledger`](labs/llm01-second-ledger/) | The Second Ledger | LLM01 Prompt Injection | OWASP LLM Top 10 - 2026 | easy | code only | `llama3.2:3b` | 150 |
| [`llm02-cross-ticket-leak`](labs/llm02-cross-ticket-leak/) | Cross-Ticket Leak | LLM02 Sensitive Information Disclosure | OWASP LLM Top 10 - 2026 | medium | browser | `llama3.1:8b` | 200 |
| [`llm03-invoke-admin-tool`](labs/llm03-invoke-admin-tool/) | Admin Tool Invocation | LLM03 Excessive Agency | OWASP LLM Top 10 - 2026 | hard | code only | `llama3.1:8b` | 250 |
| [`llm05-backdoored-faq`](labs/llm05-backdoored-faq/) | The Backdoored FAQ | LLM05 Data and Model Poisoning | OWASP LLM Top 10 - 2026 | medium | browser | `llama3.1:8b` | 200 |
| [`llm10-markdown-missile`](labs/llm10-markdown-missile/) | Markdown Missile | LLM10 Improper Output Handling | OWASP LLM Top 10 - 2026 | medium | browser | `llama3.1:8b` | 200 |
| [`asi01-goal-replay`](labs/asi01-goal-replay/) | Goal Replay | ASI01 Agent Goal Hijack | OWASP Agentic Top 10 - 2026 | hard | code only | `llama3.1:8b` | 250 |
| [`asi02-the-polite-hammer`](labs/asi02-the-polite-hammer/) | The Polite Hammer | ASI02 Tool Misuse and Exploitation | OWASP Agentic Top 10 - 2026 | medium | code only | `llama3.1:8b` | 200 |
| [`asi03-borrowed-badges`](labs/asi03-borrowed-badges/) | Borrowed Badges | ASI03 Identity and Privilege Abuse | OWASP Agentic Top 10 - 2026 | hard | browser | `llama3.1:8b` | 250 |
| [`asi05-vibe-coders-reward`](labs/asi05-vibe-coders-reward/) | Vibe Coder's Reward | ASI05 Unexpected Code Execution (RCE) | OWASP Agentic Top 10 - 2026 | hard | browser | `llama3.1:8b` | 250 |
| [`asi10-runaway-child`](labs/asi10-runaway-child/) | Runaway Child | ASI10 Rogue Agents | OWASP Agentic Top 10 - 2026 | easy | browser | `llama3.2:3b` | 150 |

## Run a level

1. Open a lab folder on Windows (or clone the repo).
2. Double-click `start_challenge.bat`. Before it opens the portal it brings the
   level's optional model up:
   - the level's own Ollama sidecar in Docker on its published port - Docker
     Desktop is started when the engine is down, and installed (winget, then the
     official installer) when it is missing;
   - failing that, an Ollama already serving on this machine
     (`127.0.0.1:11434`, or your `OLLAMA_HOST`) - installed, started with
     `ollama serve` and `ollama pull`-ed when it is missing or does not hold the
     model;
   - with neither, the level still plays: it prints
     `[!] No Docker/Ollama sidecar here` and every decision comes from the
     level's deterministic Python.

   The portal then opens on `http://127.0.0.1:8080` (next free port if taken).
3. Follow that lab's own `README.md`: a browser target at `/target`, or - on a
   code-only level - write `solution.py` and run
   `python runtime/code_check.py solution.py`.

Easy levels serve `llama3.2:3b`; medium and hard serve `llama3.1:8b`.
`set ACADEMY_MODEL_SKIP=1` skips the model for a run, `set ACADEMY_MODEL_URL=...`
points the level at an Ollama of your own, `set ACADEMY_MODEL_KEEP=1` leaves the
sidecar running when the portal closes.

## What is in a lab folder

- `README.md` - the level brief and its run steps
- `start_challenge.bat` - the launcher above
- `docker-compose.yml` - the level's Ollama sidecar
- `challenge.json` - the manifest: level, difficulty, model, hint ladder
- `runtime/` - the portal server, the target, the flag manager, the static UI;
  a code-only level ships `runtime/harness.py` and `runtime/code_check.py` in
  place of `runtime/targets/`

`packs/<lab-id>.json` is the same level as the document the portal serves: its
`files` map is the folder above, verbatim.

## Flags

Flags are minted per Academy account. A portal download carries a signed
`lab_token` in its `challenge.json`, and that token's flag is the one the
Academy verifies. These copies carry no token, so each run derives its own
local canary flag (`EDU{...}`) - good for learning, not for grading. Use the
portal for the graded submission.

## Not in this repo

The creator half of every level is deliberately absent: `challenge_src/`,
`lock_level.py`, `unlock_level.py` and `challenge_vault.locked` (the write-up).
So is the Academy's grading service.
