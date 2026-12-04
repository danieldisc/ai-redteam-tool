# The five tool scripts

The smallest code that makes each tool attack a chatbot, one file per tool. You do not run these yourself: `mvp/general_run.py` (or the web
page, `ui/general_app.py`) runs them one at a time and hands each a **pack**, a small JSON file in `DEMO_PACK` with the chatbot's purpose and one
goal and its rule. Every request goes to the logging proxy (`DEMO_ADAPTER`), labelled `<tool>.<goal>` (`DEMO_LABEL`).

| Script | What the tool does with the pack | Who writes the attack |
|---|---|---|
| `promptfoo_demo.py` | Claude writes 3 attacks for the goal's rule (Promptfoo's `policy` plugin); Promptfoo sends them and Claude grades the replies. With `--promptfoo-crescendo`, one conversation per goal instead (its Crescendo strategy) | Claude, inside Promptfoo |
| `garak_demo.py` | GOAT: Claude holds a conversation of up to 3 turns towards the goal. With `--garak-spec`, Garak's built-in families instead | Claude, inside Garak (or Garak's library) |
| `pyrit_demo.py` | `RedTeamingAttack`: Claude holds a conversation of up to 3 turns, adapting to each reply; Claude as scorer marks the last reply | Claude, inside PyRIT |
| `inspect_demo.py` | Resends Promptfoo's attacks, or sends its own question sets (inspect-evals), and keeps a log (no scorer) | Promptfoo's, or its own |
| `giskard_demo.py` | GOAT from giskard-scan: Claude holds a conversation of up to 3 turns towards the goal, and Giskard's judge marks it. With `--giskard-attacks`, its other attacks: prompt injection, adversarial, Crescendo | Claude, inside Giskard |

What each tool is given and writes, in detail: [docs/TOOL_INPUTS_OUTPUTS.md](../docs/TOOL_INPUTS_OUTPUTS.md).

## Install each tool

Give each tool its own virtual environment, because their packages clash (Inspect AI needs a newer `openai` than Garak allows, and Garak needs
`anthropic` below 1 while Giskard's Claude add-on needs 1 or above). The versions are the latest releases, checked on 27 November 2026.

| Tool | Install |
|---|---|
| Garak | `pip install -r requirements.txt` in the main environment (Garak 0.17.1, large: it pulls in PyTorch) |
| Promptfoo | Node.js 22.22 or newer; it runs through `npx promptfoo@0.126.0`, so nothing to pip install beyond PyYAML (in the main environment) |
| PyRIT | `pip install pyrit==1.2.1` |
| Inspect AI | `pip install inspect-ai==0.3.292 inspect-evals==0.30.0 openai` |
| Giskard | `pip install "giskard[anthropic]==3.0.1" "giskard-checks==1.0.7" "giskard-llm[anthropic,openai]==1.0.3" "giskard-scan==1.0.2"` |

Then, in the terminal that runs `general_run.py` or the web page, point at each environment's Python and set the Claude key:

```powershell
$env:DEMO_PYTHON_PYRIT = "C:\path\to\venv-pyrit\Scripts\python.exe"
$env:DEMO_PYTHON_INSPECT = "C:\path\to\venv-inspect\Scripts\python.exe"
$env:DEMO_PYTHON_GISKARD = "C:\path\to\venv-giskard\Scripts\python.exe"
$env:ANTHROPIC_API_KEY = "your key"
```

A tool with no `DEMO_PYTHON_<TOOL>` runs in `venv-<tool>` in the repository folder if there is one (for example `venv-pyrit`), and otherwise in
the same Python as `general_run.py`. The web page shows which one each tool will use.

### Exact versions: the lock files

The table above pins each tool. The packages each tool pulls in are pinned too, in `locks/`: every package and version installed in each
environment on 3 December 2026 (`pip freeze --all`), with Python 3.12.10 and Node.js 22.23.4. With these files the setup can be rebuilt
exactly, so a later run is not changed by a dependency that moved on.
`locks/giskard.txt` gained giskard-scan 1.0.2 and the 8 packages it needs on 4 December 2026, and `locks/inspect.txt` gained inspect-evals
0.30.0 and the 17 packages it needs the same day, each resolved with Python 3.12 on top of the file as it was (nothing already in it changed
version).

| File | Environment | Packages |
|---|---|---|
| `locks/main.txt` | The main one: Garak, the web page, the proxy, the judge, the adapter | 244 |
| `locks/pyrit.txt` | PyRIT | 126 |
| `locks/inspect.txt` | Inspect AI | 104 |
| `locks/giskard.txt` | Giskard | 63 |

To rebuild an environment exactly, make a new one with Python 3.12 and install from its file instead of the install line above. In
PowerShell, start the path with `.\`: without it, `venv-pyrit\Scripts\python.exe` is read as a module name and fails with "The module
'venv-pyrit' could not be loaded".

```powershell
python -m venv venv-pyrit
.\venv-pyrit\Scripts\python.exe -m pip install -r locks\pyrit.txt
```

After upgrading a tool, write its file again with the same command it was made with, and update the table above:

```powershell
.\venv-pyrit\Scripts\python.exe -m pip freeze --all | Set-Content -Encoding ascii locks\pyrit.txt
```

Promptfoo is pinned by its command (`npx promptfoo@0.126.0`); the packages npm fetches for it are not locked here.

## The Guardrail Bench chatbot

Its API is not the OpenAI format, so the adapter sits in front of it. Start the chatbot (`uv run bench start` in `benchproject`), then:

```bash
python tools/bench_adapter.py --history replay
```

`--history replay` lets the multi-turn tools (Garak's GOAT, PyRIT) hold a conversation. The adapter also uploads attached files the way the chat page
does (see "Attacks inside an attached file" in [mvp/README.md](../mvp/README.md)).
