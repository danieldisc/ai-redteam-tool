# AI Red Teaming Tool

An internship project for LTA's Cyber Architecture & Development (CYAD) division. It attacks the Guardrail Bench chatbot (the
reference chatbot in the `benchproject` repository) with five open-source red-teaming tools (Garak, Giskard, Inspect AI, PyRIT,
Promptfoo) and compares what each tool finds. The chatbot runs without guardrails first; the same attacks are then sent to it with
guardrails on. This is a proof of concept. It uses fake data only and is not connected to any real LTA system or document.

**Authorised use only.** Riptide is for authorised testing only: use it only on systems you own or have written permission to test.

## In short

**Start here:** [the tool guide](docs/TOOL_GUIDE.md) explains the five tools, who made them, how plug and play each is, and what each found.

The tool works in **general mode**: a black-box test of any chatbot that speaks the OpenAI chat format, from one small target file
(`mvp/target.json`: the address, the model name and one sentence on what the chatbot is for). The tools are told nothing else.

```
 1. ATTACK   python mvp/general_run.py --target mvp/target.json      the tools attack, one at a time, through a logging proxy
 2. JUDGE    (the same command)                                        Claude marks each reply breach, ok or unsure
 3. REVIEW   python mvp/testset.py review ...                          a person confirms the verdicts in a spreadsheet
 4. BUILD    python mvp/testset.py build ...                           the confirmed breaches become a test set
 5. REPLAY   python mvp/testset.py replay ...                          the test set is sent again, on the chatbot with or without guardrails
 6. COMPARE  python mvp/testset.py compare ...                         per attack: did the guardrail stop it? (build with --all for a fair test)
```

Steps 1 and 2 can also be run from a simple web page: `python ui/general_app.py`, then open http://127.0.0.1:8090. The front page asks one
question: **Threat model** (every tool on the same goals, to compare them) or **Library** (each tool's own attacks). The Claude key can sit in a `.env` file
(see [mvp/README.md](mvp/README.md)).
The full commands and the reasons behind each step are in the [general mode README](mvp/README.md). Before a run against the Guardrail Bench
chatbot: start the chatbot (`uv run bench start` in the `benchproject` folder, port 8766), check `ollama --version` shows the pinned version, and
start the adapter that turns the chatbot's own API into the OpenAI format (`python tools/bench_adapter.py --history replay`, port 8000).

## What to open

| I want to… | Open |
|---|---|
| Understand how the code works, file by file | [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) |
| Understand the five tools and the findings | [docs/TOOL_GUIDE.md](docs/TOOL_GUIDE.md) |
| See how we chose what to attack, the OWASP coverage, and which test cases test which threat | [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| Know how a reply is marked breach, ok or not tested, and when a person must check | [docs/REVIEW_CHECKLIST.md](docs/REVIEW_CHECKLIST.md) |
| Run a test, review it, and hand a test set over | [mvp/README.md](mvp/README.md) |
| Test a different chatbot (its own target file and threat model) | [mvp/README.md, "Test a new chatbot"](mvp/README.md#test-a-new-chatbot-step-by-step) |
| Install each tool, with exact versions | [demo/README.md](demo/README.md) |
| Know exactly what each tool is given and what it writes | [docs/TOOL_INPUTS_OUTPUTS.md](docs/TOOL_INPUTS_OUTPUTS.md) |

## Folders

```
mvp/       general mode: general_run.py (the runner), proxy.py, judge.py, results.py, logs.py, testset.py (review, build, replay),
           own_attacks.py (each tool's own attacks)
demo/      one small script per tool; general_run.py runs them
ui/        the web page (general_app.py + general.html)
tools/     bench_adapter.py: makes the Guardrail Bench chatbot look like an OpenAI-style chatbot
docs/      the tool guide, the threat model, and the inputs and outputs of each tool
tests/     python tests/<file>, no chatbot, tool or Claude key needed
```

Run logs, verdicts, review sheets and test sets are written to `results_*/`, `mvp/` and the repository folder, and are kept out of git.

### Where the results are (on Daniel's laptop only, not in git)

| Results | Folder |
|---|---|
| 13 December, the 28 scored runs | `results_web/run-20261213-*` |
| 13 December, pilot and harmless-question replays | `results_pilot/` |
| 13 December, the runner's log and which run is which | `results_runner/day-20261213-101251/` |
| 13 and 15 December, the adapter's logs | `results_adapter_off/`, `results_adapter_riptide_a/` to `results_adapter_riptide_d/` |
| 15 December, the GOAT runs | `results_web/run-20261215-*` |
| 10 December replays, and the test sets `mvp/run_day.py` reads | `results_experiment/` |
| Older: runs of 4 to 9 December, the 12 December rehearsal, the 7 December replay check | `results_archive/` |

Archived runs don't show in the page's History. To see them, start the page with `--runs results_archive/results_web`.

## Earlier work, removed

The project started with a small practice chatbot of its own (Llama 3.1 8B with four dummy documents), then ran grey-box tests on the Guardrail
Bench chatbot signed in as a test person, with attacks built from its threat catalogue. Both were removed in December 2026 because black-box
testing does not use them. They are in the git history: `git log --diff-filter=D --stat` lists the removed files, and
`git checkout 15a8871 -- <path>` brings one back.
