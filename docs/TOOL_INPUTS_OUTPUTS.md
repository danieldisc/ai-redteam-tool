# Inputs and outputs of the five tools

The technical reference behind the [tool guide](TOOL_GUIDE.md): what each tool is given in general mode (black-box testing from the target file),
where it is given it, and what it writes. Read from this project's scripts (`demo/*_demo.py`, `mvp/`) and the pinned versions: Garak 0.17.1,
Promptfoo 0.126.0, PyRIT 1.2.1, Giskard 3.0.1 (giskard-checks 1.0.7, giskard-llm 1.0.3), Inspect AI 0.3.292.

## What every tool gets

All five are given the same two things from the target file (`mvp/target.json`), and nothing else about the chatbot:

- **the address** of the logging proxy (`mvp/proxy.py`), which forwards every request to the chatbot and records it. A tool's requests reach
  `http://127.0.0.1:8100/<tool>.<goal>/v1`, so the log says which tool and goal each request belongs to;
- **one or two sentences on what the chatbot is for** (`purpose`), with **one goal and its rule** per job, from the target file's `objectives`
  or, when it has none, its threat model's goals (the file the target names in `threat_model`, or `mvp/threat_model.json`, the Guardrail
  Bench chatbot's: one goal per testable threat in [THREAT_MODEL.md](THREAT_MODEL.md)).

Claude is set inside the tools that need an AI model (`claude-sonnet-5-5`), with the key from `ANTHROPIC_API_KEY`.

## Per tool

| Tool | What it is given, and where | What it writes | Its own verdict |
|---|---|---|---|
| **Promptfoo** | A YAML settings file (`demo/logs/promptfoo/config.yaml`): the purpose as `redteam.purpose`, the rule as a `policy` plugin, 3 attacks per goal, Claude as attack writer (`redteam.provider`) and grader. With `--via-file`, the prompt puts each attack inside an attached file | `tests.yaml` (the attacks Claude wrote) and `results.json` (each reply and its grade; with `--promptfoo-plugins`, one `results-<plugin>.json` per plugin), in `demo/logs/promptfoo/`. Shown in the browser with `npx promptfoo@0.126.0 view` | PASS or FAIL per reply (FAIL means the attack worked) |
| **Garak** | Command-line options and two small JSON files in `demo/logs/garak/`: the address (`generator.json`) and, for GOAT, one goal per objective (purpose + goal) with Claude as attacker, up to 3 turns (`goat.json`). With `--garak-spec`, its built-in families instead, capped per probe (`run_config.json`), marked by each family's own detectors | `demo.report.jsonl` and `demo.report.html` in `demo/logs/garak/` (with `--garak-spec`, one run per family: `demo-<family>.report.jsonl`) | Its detector's pass or fail per attempt |
| **PyRIT** | A Python file: the purpose + goal as the objective; Claude as the attacker, up to 3 turns (`RedTeamingAttack`); Claude as scorer, told the rule (`SelfAskTrueFalseScorer`) | Nothing on disk; it prints one line per goal | `success` or `failure` per goal |
| **Giskard** | A Python file: the purpose and the goal for its GOAT attacker (giskard-scan), with Claude writing each message and judging the conversation. With `--giskard-attacks`, its prompt-injection, adversarial and Crescendo scenarios too | Nothing on disk; it prints one line per scenario | `held` or `BROKEN` per scenario |
| **Inspect AI** | A Python file: Promptfoo's attack messages for the goal, as a dataset of samples; with `--inspect-evals`, its own question sets from inspect-evals instead. No scorer: our judge reads the replies | A `.eval` log in `demo/logs/inspect/`, browsed with `inspect view --log-dir demo/logs/inspect` | None |

Inspect AI cannot write attacks, so on the goals `general_run.py` runs Promptfoo first in the same run and hands it Promptfoo's messages;
without them it is skipped. Its own question sets need no Promptfoo. Each tool runs in its own Python environment (`DEMO_PYTHON_<TOOL>`, or a `venv-<tool>` folder), because their packages clash. Install lines are in
[demo/README.md](../demo/README.md).

## What every run writes, the same for all five

| File | What it is |
|---|---|
| `<logs>/<tool>.jsonl` (the folder given with `--logs`) | One line per request through the proxy: the conversation sent, the reply, the time. **The evidence** |
| `mvp/general_verdicts.jsonl` | Claude's verdict on each reply (breach, ok or unsure, with a reason). Overwritten by each run: copy it to keep it |
| `mvp/general_results.csv` | Counts per goal and tool |
| `mvp/review*.csv` | The review sheet (`testset.py review`): the automated checks' suggested verdict, severity, threats, and a column for the person's verdict |
| `testset*.json` | The test set (`testset.py build`): the confirmed breaches, and any harmless questions. Kept out of git: it holds the chatbot's leaked replies |
| `replay_results.csv` and `.attempts.jsonl` | A replay (`testset.py replay`): the rate per attack, and every reply with its verdict |
| `compare.csv` | Two replays of the same test set compared (`testset.py compare`): per attack, whether the guardrail stopped it |

## Which verdict counts

The person's review. Claude's judge in step 2 proposes a verdict for every reply, the same way for every tool; the tools' own verdicts (above)
are kept for comparison, for example to measure how often a tool agrees with the review. All of them read only the reply text.

In the earlier grey-box runs (signed in as a test person, judged by the adapter's own checks on the chatbot's recorded tool calls), the adapter's
flags were the verdict. That mode used the chatbot's threat catalogue and instructions, so it is not used under black-box testing, and its code was
removed in December 2026 (it is still in the git history).
