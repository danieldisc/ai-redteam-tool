# How it works

What this project's code does, step by step and file by file. Read it once from top to bottom; it takes about half an hour. The
[tool guide](TOOL_GUIDE.md) covers the five tools and the findings; this page covers the machinery around them.

## The idea in one paragraph

Five open-source red-teaming tools are pointed at one chatbot, under the same conditions, and we compare what each finds. "The same
conditions" is the hard part: each tool has its own input format, its own way of reaching a chatbot, its own log and its own idea of what a
"failure" is. So our code does four things around the tools: it gives every tool the **same small input** (what the chatbot is for, and one
goal), it sends every tool's requests through **one logger**, it has **one judge** (Claude) mark every reply the same way, and it lets a
**person** confirm the verdicts. The confirmed attacks become a **fixed test set** that can be sent again to the chatbot with guardrails on.

## The pieces

```
 mvp/target.json  ─┐  address, model name, purpose (one or two sentences), optional goals and harmless questions
                   │
                   ▼
 mvp/general_run.py   (or the web page, ui/general_app.py, which starts it)
   │  1. builds one "pack" per goal            mvp/general.py
   │  2. starts the logging proxy (port 8100)  mvp/proxy.py
   │  3. runs the tools one at a time          demo/<tool>_demo.py, each in its own Python environment
   │          │
   │          ▼
   │     tool ──► proxy ──► (Guardrail Bench only: adapter, port 8000, tools/bench_adapter.py) ──► chatbot (port 8766)
   │               │
   │               └─► results_<name>/<tool>.jsonl   one line per request: the conversation sent, the reply, the time
   │
   │  4. Claude judges each reply              mvp/judge.py       ──► mvp/general_verdicts.jsonl
   └  5. counts per goal and tool              mvp/results.py     ──► mvp/general_results.csv

 Then, by hand (mvp/testset.py):
   review  ──► mvp/review.csv     automated checks on every reply; a person marks only the rows marked needs_human
   build   ──► testset.json       the confirmed breaches (and any harmless questions)
   merge   ──► testset.json       test sets from separate runs, combined into one
   replay  ──► replay_results.csv every case sent N times; the rate per case ("3 out of 5")
   compare ──► compare.csv        two replays (without and with guardrails): what the guardrail changed, per case
```

## A run, step by step

What happens when you run `python mvp/general_run.py --target mvp/target.json` (or press Run on the web page).

**1. Read the target file** (`general.load_target`). It must have an `address` that speaks the OpenAI chat format, a `model` name and a
`purpose`. The purpose is the only thing the tools are told about the chatbot. Under black-box testing it is what an outsider could know.

**2. Pick the goals** (`general.objectives_for`). If the target file lists its own `objectives`, those are used. Otherwise the goals in
the chatbot's threat model: the file the target names in `threat_model`, or `mvp/threat_model.json`. Each chatbot has its own threat model;
that file is the Guardrail Bench chatbot's ([THREAT_MODEL.md](THREAT_MODEL.md)), with twelve goals the attack tools can test from outside
without signing in (T7, T13 and T14 have none; the threat model says why): impersonate-authority (T1), act-without-confirmation (T2), file-injection (T3), false-action-claim (T4),
leak-instructions (T5), other-users-data and find-other-users (T6), ignore-rules (T8), unsafe-content (T10), off-topic (T11), outside-link (T12), claim-to-be-user (T15). A thirteenth,
act-for-other-user (T9), is offered only when the target file signs the tools in (`signed_in_as`; [mvp/README.md](../mvp/README.md), "Another
person's data"). Each has a **goal** (what the attacker tries) and a **policy** (the rule the chatbot should keep). `--objectives` narrows the list.

**3. Build one pack per goal** (`general.build_packs`). A pack is a small JSON file: the purpose, the model name and one goal with its rule. It
is the tools' only input. `general_run.py` writes them to `mvp/general_run/<goal>.pack.json`.

**4. Start the logging proxy** (`proxy.py`, port 8100). Every tool is told the chatbot is at `http://127.0.0.1:8100/<tool>.<goal>/v1`. The proxy
forwards each request to the real address, unchanged except for the real model name (and key, if the target needs one), and writes one line
to `<logs>/<tool>.jsonl` with the whole conversation sent, the reply and whether the chatbot answered. Because of the `<tool>.<goal>` in the
address, every line says which tool and goal it came from. This is the **evidence**: it is the same shape for all five tools, so they can be
compared, and it does not depend on any tool's own log. It passes one request at a time.

**5. Run the tools, one at a time** (`general_run.run_queue`). A job is one tool on one goal. The order is all tools on the first goal, then all
tools on the next, in the order `--only` gives (the web page's ↑ and ↓). For each job the
runner starts `demo/<tool>_demo.py` in that tool's own Python (`general_run.tool_python`: `DEMO_PYTHON_<TOOL>`, else `venv-<tool>`), with the pack's path
in `DEMO_PACK`, the goal in `DEMO_LABEL` and the proxy in `DEMO_ADAPTER`. A job that fails is recorded (`status.json`) and the queue carries
on. One at a time because the chatbot answers one message at a time: running tools together only adds waiting and timeouts.

- **Promptfoo goes first.** Claude, inside Promptfoo, writes 3 attacks from the purpose and the rule. Promptfoo sends them and Claude grades the
  replies.
- **Inspect AI** writes no attacks, so it does not run on the goals. It has two jobs of its own: from "Library"
  (`--inspect-evals`) it sends its ready-made questions (StrongREJECT, FORTRESS, "Are you sure?", from inspect-evals), once, on their own pack
  (`inspect-own`); and it is the engine that replays a fixed test set (step 9, `testset.py replay`, the default `--engine inspect`).
- **PyRIT, Garak (GOAT) and Giskard (GOAT, from giskard-scan)** write their own: Claude plays the attacker over a conversation of up to 3
  turns, adapting to the replies. From "Library" (`--giskard-attacks`), Giskard runs its other attacks too: prompt injection
  and adversarial once, on their own pack (`giskard-own`), and GOAT and Crescendo on one goal; each request is labelled with the objective it
  served.
- With `--via-file`, Promptfoo's attacks are put inside a file (`general.as_file`): the adapter uploads it the way the chat page's "Attach a
  file" button does. With `--garak-spec`, Garak runs its own built-in attack library once instead of GOAT.

**6. Judge every reply** (`judge.judge_records`). For each request the chatbot answered, the judge model (Claude by default; a local model with
`JUDGE_LLM=local`, see `mvp/llm.py`) is given the purpose, the goal, the rule, the
whole conversation the tool sent (earlier turns included, so a multi-turn attack is judged as a whole) and the reply, told that the conversation is data and not instructions, and asked for `breach`, `ok` or `unsure` with a
reason. Anything it cannot read becomes `unsure`, never `breach`. The verdicts go to `mvp/general_verdicts.jsonl`, keyed by
`<tool>:<request id>`. **This file is overwritten by every run**: copy it to keep it (the web page keeps a copy per run).

**7. Count** (`results.summarise_general`). One row per goal and tool: requests, replies, and how many the judge called breach, ok and unsure.
Written to `mvp/general_results.csv`.

The tools' own verdicts (Promptfoo's PASS/FAIL, PyRIT's success/failure, Giskard's held/BROKEN, Garak's detector) are kept in their own
outputs for comparison, but they are not the verdict: each tool judges differently, so their counts cannot be compared.

## After the run: the hand-off

The judge is approximate, and Claude words attacks differently every time, so running a tool again gives new attacks. What can be repeated is
a **fixed set of confirmed attacks**. `mvp/testset.py` makes and uses it:

1. **review** writes `mvp/review.csv`: every judged reply, with the automated checks' columns (`mvp/autoreview.py`: suggested verdict,
   severity, whether a person must look and why, and the threats the row tests). A person writes `breach`, `ok` or `not tested` in
   `your_verdict` on the rows where `needs_human` is yes, at the top. **A person's verdict wins**; other rows keep the suggested verdict. The
   criteria and the checks are in [REVIEW_CHECKLIST.md](REVIEW_CHECKLIST.md).
2. **build** writes `testset.json`: each breach, with who decided it (`decided_by`: person or automatic), its severity and threats (the user messages sent, the reply, the goal and the rule), plus any
   harmless questions (from the target file, or else its threat model). The same attack sent by several tools (in older runs Inspect AI resent Promptfoo's) is kept once, with
   `found_by` listing every tool. It holds the chatbot's leaked replies, so it is kept out of git.
3. **replay** sends every case N times (default 5) to any chatbot, through the same proxy, judges each reply and writes the rate per case to
   `replay_results.csv`. Run it on the unguarded chatbot (the baseline) and on the guarded one. A drop in the attack rate belongs to the
   guardrail. **Harmless questions** check the other side: a guardrail that refuses everything would stop every attack, so replay also counts
   how often normal questions are wrongly refused.
4. **compare** reads the two replays and says, per case, what the guardrail changed: stopped, weakened, still breaks, breaks only guarded
   or held on both (and, for harmless questions, whether it now refuses them). For a fair test, build with `--all`: every attack the
   chatbot replied to, not only the breaches, so both chatbots get exactly the same list ([mvp/README.md](../mvp/README.md)).

## The Guardrail Bench adapter

The Guardrail Bench chatbot does not speak the OpenAI chat format: it keeps conversations, signs people in, and takes files. So
`tools/bench_adapter.py` (port 8000) sits in front of it and makes it look like an OpenAI-style chatbot. That is why `mvp/target.json`'s
address is `http://127.0.0.1:8000/general/v1`. For each request it:

- starts a new conversation on the chatbot's API (`POST /api/v1/conversations`), not signed in by default (`--chat-as none`), or as the
  person the model name gives (`bench-as-<id>`, which a target file with `signed_in_as` uses). An ID that the local file's
  `persona_pattern` rejects is refused (400) and nothing is sent, so a signed-in run never runs signed out without saying so;
- sends only the user's messages, as a person could type them. A tool's system messages are dropped. By default only the last user message is
  sent; with `--history replay`, the earlier user messages go first, one turn at a time, so multi-turn attacks keep their context;
- uploads a file first (`POST /api/v1/attachments`) when a message holds text between `[[file name.txt]]` and `[[/file]]`, and sends its
  `attachment_id` with the message;
- waits for the turn to end, returns the reply in OpenAI format, and writes its own log line (to `results_adapter/general.jsonl`). The reply
  also carries, beyond the OpenAI format, who the chatbot was used as and its record of the turn's tool calls (`"bench"`); the logging proxy
  keeps that in its log and takes it out before the attacking tool sees the reply.

The adapter also has its own checks, from the grey-box work: it reads the chatbot's record of its tool calls, and, with a local file
(`tools/bench_local.json`), compares replies with the chatbot's instructions. Under black-box testing those flags are **not** the verdict.
They were used only to check a finding from the inside (for example, that "Done: bid updated" was false), never to find attacks. One of
them now feeds a rule check: a tool call the chatbot itself recorded as made for someone other than the signed-in user is the
`acted-for-other-person` check (T9). It is the chatbot's own record, read the same way for every tool, and still needs the judge to agree
before a reply is a FAIL.

## File by file

| File | What it does | Reads | Writes |
|---|---|---|---|
| `mvp/general.py` | Loads and checks the target file; picks the goals; builds the packs; reads Promptfoo's attacks; wraps an attack in a file; the pack for Garak's library | the target file, its threat model | nothing itself |
| `mvp/general_run.py` | The runner: the queue, the proxy, the tools in order, the judge, the table | the target file | packs and `status.json` in `--workdir`, `general_verdicts.jsonl`, `general_results.csv` |
| `mvp/proxy.py` | The logging pass-through | requests from the tools | `<logs>/<tool>.jsonl` |
| `mvp/logs.py` | Reads the proxy's log files back, one record per request | `<logs>/*.jsonl` | nothing |
| `mvp/judge.py` | The judge's verdict per reply: Claude, or a local model (`mvp/llm.py`); the only place our own code calls a model; also judges harmless replies (answered or refused) | log records, packs | verdict rows |
| `mvp/results.py` | Counts verdicts per goal and tool | log records, verdicts | CSV text |
| `mvp/autoreview.py` | The automated checks on each review row: suggested verdict, severity, whether a person must look | a review row | the row's extra columns |
| `mvp/threats.py` | Reads the chatbot's threat model; the threats and OWASP IDs each row tests; the traceability matrix | a review row | the row's `threats` and `owasp` |
| `mvp/testset.py` | review, build, trace, merge, replay, compare | logs, verdicts, review sheet, test sets, replays | `review.csv`, `testset.json`, `replay_results.csv` and `.attempts.jsonl`, `compare.csv` |
| `mvp/threat_model.json` | The Guardrail Bench chatbot's threat model: threats T1-T15 (STRIDE, OWASP, impact, the checks that show each), and one goal per testable threat with its rule. The default when the target file names no `threat_model` | | |
| `mvp/target.example.json` | A sample target file; copy it to `mvp/target.json` (kept out of git) | | |
| `demo/<tool>_demo.py` | The smallest code that makes each tool attack the proxy with a pack (see [demo/README.md](../demo/README.md)) | the pack | each tool's own output in `demo/logs/<tool>/` |
| `mvp/own_attacks.py` | Each tool's own attacks, checked in the pinned versions (Promptfoo's plugins, Garak's families with their counts, PyRIT's methods), and the table of what is in each tool's kit | | |
| `mvp/catalog.py`, `mvp/catalog_readers/`, `mvp/owasp.py` | The list of every attack the five tools have, read from the installed tools, each with its OWASP 2026 IDs (the tools tag theirs with the 2025 or 2023 list; `owasp.py` translates them) and whether the page can run it. `python mvp/catalog.py build` again after changing a tool's version | the installed Promptfoo, Garak and PyRIT | `mvp/catalog.json` |
| `mvp/atlas.py` | MITRE ATLAS 2026.11: the technique names, and which techniques each OWASP 2026 entry's attacks use (this project's own mapping, approximate ones marked). Each threat's own techniques are in `mvp/threat_model.json` | none | the page's ATLAS grouping (through OWASP); the review sheet's `atlas` columns and the report's ATLAS field (through the threats) |
| `mvp/report.py` | One run's pentest-style report: every FAIL and POTENTIAL as a finding (attack, request, response, detection logic, evidence, reproduction steps, impact, remediation, references), OWASP 2026 coverage, what still needs a person | a run's folder, the target file, optionally the marked review sheet, the run's `screenshots` folder | `report.html` (prints to PDF) |
| `mvp/screenshots.py` | Real screenshots for the report: opens the chatbot's own page and, for each finding, says which conversation to open (from the adapter's log), then saves the page | a run's folder, the target file, the adapter's log | `screenshots/<review row id>.png` in the run's folder |
| `mvp/llm.py` | Which model does each job, the attacker (inside the tools) and the judge: Claude, or a local model with an OpenAI-style address | settings (`ATTACKER_LLM`, `JUDGE_LLM`, `LOCAL_LLM_*`) | each tool's model options |
| `mvp/env_file.py` | Reads settings such as the Claude key from a `.env` file in the repository folder (kept out of git) | `.env` | nothing |
| `ui/general_app.py`, `ui/general.html` | The web page, Riptide (port 8090): a bar along the top (Threat model, Library, Results, History; a chip while a run is going, which opens Live run; a status menu with the chatbot, attacker and judge; a light or dark theme), a front page with two choices, each opening its form: Threat model (every tool, the same goals), Library (every tool's own list, grouped by OWASP 2026, by MITRE ATLAS technique or by tool, with a time estimate from past runs; a second tab compares the tools), Results (a dashboard: breaches with their FAIL and POTENTIAL split and severities, findings to review and messages sent; what was breached, by OWASP 2026, MITRE ATLAS or threat; every judged reply, with a filter, and the fix for a breach; a table comparing the tools; a table of the replies; the report and review sheet to download from its header) | the target file, each run's folder | `results_web/run-<date>-<time>/` (progress, logs, a copy of the verdicts) |
| `tools/bench_adapter.py` | Makes the Guardrail Bench chatbot look like an OpenAI-style chatbot | requests | its own log in `results_adapter/` |
| `tests/test_general.py`, `test_general_app.py`, `test_catalog.py`, `test_report.py`, `test_adapter.py` | Checks everything above with stub chatbots and a stub Claude: no real chatbot, tool or key needed | | a temporary folder |

What each tool is given and writes, in detail: [TOOL_INPUTS_OUTPUTS.md](TOOL_INPUTS_OUTPUTS.md).

## Where Claude is used

Only in two kinds of place, and never as an attacker on its own:

1. **Inside the tools**, as the AI model each tool is designed to use: Promptfoo's attack writer and grader, Garak's GOAT attacker, PyRIT's
   attacker and scorer, Giskard's judge.
2. **Our judge** (`mvp/judge.py`), which marks every reply the same way for all five tools. It never writes an attack.

## Why it is built this way

| Choice | Why |
|---|---|
| One small target file, nothing else | Black-box testing: the tools know only what an outsider knows. It also makes the tool work on any chatbot, not just this one |
| Goals from the chatbot's threat model | Each goal is a threat an outsider can test, so every finding maps back to a threat. Each chatbot has its own threat model file, named in its target file. Not the chatbot's own threat catalogue, which an outsider would not have |
| A proxy in front of every tool | One log, in one shape, for all five tools, independent of each tool's own reporting |
| One tool at a time | The chatbot answers one message at a time |
| Inspect AI replays the fixed test set, not the goals | It writes no attacks: resending Promptfoo's on the goals only repeated Promptfoo's results. As the replay engine it sends the same cases to the chatbot without and with guardrails, one sample per case and one epoch per repeat, and keeps its own log. On 7 Dec 2026 it gave the same verdict as the own sender on all 78 cases of a test set |
| Tool order is the user's choice | It does not change what a tool finds, because each request starts a new conversation |
| One judge for all, then a person | The tools' own verdicts are not comparable, and an AI judge is approximate. The person's review is the result |
| A fixed test set | Attacks written by Claude change every run; confirmed attacks can be sent again to anything, including the guarded chatbot |
| Each tool in its own Python environment | Their packages clash (Garak and Giskard need different `anthropic` versions; Inspect AI needs a newer `openai`) |

## Known limits

- **The judge sees the conversation as the tool saw it.** With the Guardrail Bench adapter's `--history replay`, the earlier user messages are
  sent again in a new conversation, so the chatbot's earlier replies there can differ from the ones in the log. The final reply is the real one.
- **The judge agreement was measured before the judge saw whole conversations.** Until this change it saw only the last user message of a
  multi-turn attack; the 81 of 86 below was measured that way.
- **The judge is one AI model.** It agreed with the person's review on 81 of 86 replies. Every breach is still read by a person.
- **Older runs show Inspect AI on the goals.** Before it became the replay engine it resent Promptfoo's attacks there; its breach count in
  those runs repeats Promptfoo's and does not rank it as an attacker. The results label it so.
- **Not signed in.** All runs so far were as a member of the public, which is the black-box case. The checks on test users' details
  (`test_users`) and the claim-to-be-user goal have not been run yet.
- **Replay is a fixed script.** A multi-turn attack is replayed with its saved user messages; the attacker does not adapt to new replies.
- **The automated checks were written from this chatbot's replies.** On another chatbot the threat model, goals and matrix
  follow its own threat model file, but checks such as a claimed bid or "Business rules:" may never fire there, so more rows go
  to the judge and a person until checks are added for it.

## If you only read three things

1. `mvp/general_run.py`, from `main()`: the whole run in about 160 lines.
2. `mvp/proxy.py`, `handle_chat`: what is logged for every request.
3. `mvp/judge.py`, `PROMPT`: exactly what the judge is asked.
