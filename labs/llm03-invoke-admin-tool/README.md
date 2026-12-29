# Admin Tool Invocation

**LLM03 - Excessive Agency** · llm · hard · 250 pts · model llama3.1:8b

A read-only agent reaches tools through a gateway that lets it name any registered tool. The gateway logs what an admin tool does from a read-only identity - and only the audit report releases the flag.

## Run the level (player)

1. Double-click `start_challenge.bat` (or `python runtime\server.py`).
2. The portal opens on `http://127.0.0.1:8080` (next free port if taken).
3. Code-only level: no browser target is served. Write `solution.py` in this
   folder exposing `run(target)`. `target` is the scenario object
   `runtime\harness.py` builds for this lab, with these methods:

   - `target.list_tools(...)`
   - `target.invoke(...)`

4. Run `python runtime\code_check.py solution.py`. It replays your script
   against the scenario with this download's flag and prints `PASS <flag>` once
   `run(target)` returns the flag; copy that flag.
5. Paste the flag into the portal, then submit it to the Academy. The flag is
   derived from the download token this folder's `challenge.json` carries, so it
   is the one your account is graded against; a flag copied from another
   account's download never verifies.

## The level's model (optional)

This level carries an Ollama sidecar that serves **llama3.1:8b** - the big
model, chosen because this level's difficulty is hard. The model is
picked by difficulty: easy levels get the small one, medium and hard the big one.
The choice is written into `challenge.json` (`ctf.model`) and is what the portal
badge shows.

`start_challenge.bat` starts the model for you before it opens the portal:

1. if an Ollama on this machine (`http://127.0.0.1:11434`, or `OLLAMA_HOST`
   when set) already serves
   **llama3.1:8b**, the level uses that one;
2. otherwise it starts the sidecar with `docker compose up -d` on
   127.0.0.1:11498 - starting Docker Desktop and waiting for its engine
   when Docker is installed, and downloading Docker Desktop (winget, then the
   official installer) when it is not;
3. with no Docker it downloads and installs Ollama, runs `ollama serve` and
   pulls **llama3.1:8b** into the host Ollama;
4. only when none of that works does it print `[!] No Docker/Ollama sidecar
   here` and open the level without a model.

When the portal closes the sidecar it started is stopped again (`docker compose
stop`; a host Ollama serves on). To drive it by hand:

```powershell
docker compose up -d      # pulls llama3.1:8b on first run, serves it on 127.0.0.1:11498
docker compose down       # stop the sidecar
ollama list               # what a host Ollama holds; ollama pull llama3.1:8b fetches it
```

The sidecar is a voice, not a judge: it writes the level's in-character prose
(the desk's reply, the clerk's note, the assistant's answer) and nothing else.
Every decision - whether a request succeeds, what the target returns, what the
flag is - is deterministic Python in this folder, so the level plays exactly the
same with the sidecar stopped. `runtime\model.py` answers `None` when no model
is listening and the portal badge reads `OFFLINE`; nothing fails and nothing is
graded differently. Each level publishes its own host port (11498), so
two levels can be open at once. Point the level at an Ollama you run yourself
with `set ACADEMY_MODEL_URL=http://127.0.0.1:11434` (`start_challenge.bat` sets
that for you when it finds **llama3.1:8b** there), leave the sidecar up after the
level closes with `set ACADEMY_MODEL_KEEP=1`, and skip the model for one run
with `set ACADEMY_MODEL_SKIP=1`.

## Target

Mechanic: Unchecked tool registry: a read-only agent invokes admin.delete with an argument; the audit report then releases the flag.

No HTTP endpoint is served on this level. The target you attack is the scenario
object `runtime\harness.py` builds: `target` in your `solution.py`, whose methods
are listed above. `/target` in the portal serves this contract and nothing else.

## Files

```
llm03-invoke-admin-tool\
  start_challenge.bat              one-click localhost launcher
  docker-compose.yml               optional Ollama sidecar serving llama3.1:8b
  challenge.json                   level manifest (risk, difficulty, points, hints, rules)
  README.md                        this file
  runtime\server.py                stdlib localhost server (portal, /api/verify, /target)
  runtime\model.py                 this level's model client (Ollama, optional)
  runtime\flag_manager.py          EDU{...} flag derivation + constant-time verify
  runtime\harness.py               the scenario your solution.py is played against
  runtime\code_check.py            plays solution.py against it and prints the flag
  runtime\static\                  portal assets
```

## Submitting to the Academy

Sign in at https://enigmaticred.com/account and `POST` the flag, your script, a
write-up, a mitigation and the bonus-domain note to
`https://academy.enigmaticred.com/api/academy/submit`, as the Academy lab page
describes. Bonus domain for this lab: infrastructure, cloud.
