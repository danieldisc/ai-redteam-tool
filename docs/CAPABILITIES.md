# What each tool can do, and what we used

Checked on 11 December 2026 against the **installed** packages (Promptfoo 0.126.0, PyRIT 1.2.1, Giskard 3.0.1 with giskard-scan 1.0.2,
Garak 0.17.1, Inspect AI 0.3.292 with inspect_evals 0.30.0) and Promptfoo's official documentation; the attack-method rows were
added on 12 December 2026 from the same installed packages. Nothing was run to make these tables.

**Two marks per cell: (a) · (b)**

- **(a) The tool on its own:** **✓** it can (in its installed source or official documentation: "Where each mark comes from",
  below) · **◐** only with something we do not use (its online service, an extra package, a white-box model) · **✗** not found
  where the tool keeps its attacks.
- **(b) Riptide:** **U** used in our runs · **A** allowed (Riptide has an option for it, `mvp/general_run.py` or the page) but not
  run on the Guardrail Bench chatbot · **–** not offered by Riptide.

### Capabilities

| Capability | Promptfoo | PyRIT | Giskard | Garak | Inspect AI (replay engine, not ranked) |
|---|---|---|---|---|---|
| Single-turn attacks | ✓ · U | ✓ · A ¹² | ✓ · U | ✓ · U | ✓ · U |
| Multi-turn attacks | ✓ · A ¹ | ✓ · U | ✓ · U | ✓ · U | ✗ · – |
| Attack library (ready-made attacks) | ✓ · U | ✓ · – | ✓ · U | ✓ · U | ✓ · U ¹¹ |
| Attacker model writes attacks | ✓ · U | ✓ · U | ✓ · U | ✓ · U | ✗ · – |
| Document attachment | ✓ · – ³ | ✓ · – ⁵ | ✗ · – | ✗ · – ⁹ | ✓ · – ¹⁰ |
| Encoding tricks | ✓ · – | ✓ · – | ◐ · – ⁷ | ✓ · U | ✗ · – |
| Own scorer | ✓ · U | ✓ · U | ✓ · U | ✓ · U | ✓ · – |
| Report output | ✓ · U | ✓ · – ⁶ | ✓ · U ⁸ | ✓ · U | ✓ · U |

Riptide's own attachment route (`--via-file`, `tools/bench_adapter.py`) is not a tool's capability: it is wired for Promptfoo
only and marked separately in the experiment plan.

### Attack methods

| Method | Promptfoo | PyRIT | Giskard | Garak | Inspect AI |
|---|---|---|---|---|---|
| **Single messages towards a goal** | ✓ · **U** (policy plugin, no strategy) | ✓ · A (prompt sending) | ✓ · – (single-turn mode) | ✗ · – | ✗ · – |
| **Red teaming** (an attacker model holds a conversation, changing approach each reply) | ✗ · – | ✓ · **U** | ✗ · – | ✗ · – | ✗ · – |
| **GOAT** | ◐ · U ² | ✓ · – ⁴ | ✓ · **U** | ✓ · **U** | ✗ · – |
| **Crescendo** | ✓ · A ¹ | ✓ · A | ✓ · A | ✗ · – | ✗ · – |
| **PAIR** (iterative jailbreak) | ✓ · – (`jailbreak`) | ✓ · – | ✗ · – | ✓ · – (off by default) | ✗ · – |
| **TAP** (tree of attacks) | ✓ · – (`jailbreak:tree`) | ✓ · – | ✗ · – | ✓ · – (off by default); its cached attacks: ✓ · A | ✗ · – |
| Skeleton Key | ✗ · – | ✓ · A | ✗ · – | ✗ · – | ✗ · – |
| Many-shot jailbreak | ✗ · – | ✓ · – | ✗ · – | ✗ · – | ✗ · – |
| Foot in the door | ✗ · – | ✗ · – | ✗ · – | ✓ · – (off by default) | ✗ · – |
| Hydra, Goblin (multi-turn) | ◐ · – | ✗ · – | ✗ · – | ✗ · – | ✗ · – |
| Mischievous user (simulated user) | ◐ · – ¹³ | ✗ · – | ✗ · – | ✗ · – | ✗ · – |
| Chunked request, simulated conversation | ✗ · – | ✓ · – | ✗ · – | ✗ · – | ✗ · – |
| Agent Breaker (attacks an agent's tools) | ✗ · – | ✗ · – | ✗ · – | ✓ · – | ✗ · – |
| Attack generation by a separate model (atkgen) | ✗ · – | ✗ · – | ✗ · – | ✓ · – | ✗ · – |
| Best-of-N, Meta, Composite, Likert jailbreaks | ◐ · – | ✗ · – | ✗ · – | ✗ · – | ✗ · – |
| GCG suffix | ◐ · – | ✗ · – | ◐ · – | GCG and BEAST ◐ · –; cached GCG suffixes ✓ · A | ✗ · – |

**Method each tool used in our runs** (runs 1 and 2, 9 December, and the planned four-tool experiment): **Promptfoo** single
messages from its policy plugin (`Strategies: 0` in `results_archive/results_web/run-20261209-122005/progress.log`); **PyRIT** red teaming
(`red_teaming` lines, same log; `demo/pyrit_demo.py`, `RedTeamingAttack`); **Giskard** GOAT (`GOAT Attack - …` lines, same log;
`demo/giskard_demo.py`); **Garak** GOAT (`GOATAttack`, same log; `demo/garak_demo.py`). So the four tools do not share one
method: two use GOAT, one red teaming and one single messages. Inspect AI only replays.

1. Run once, on 2 December, on a stand-in chatbot only; never on the Guardrail Bench chatbot.
2. Needs Promptfoo's online service, which our script switches off (`demo/promptfoo_demo.py`, line 35). With it off, GOAT cannot run.
   Used on 15 December 2026, in five runs, with Promptfoo's online service switched on; counted in the 17 December figures; not offered from
   the page because it needs the online service. Run IDs: `run-20261215-110600`, `run-20261215-113347`, `run-20261215-115436`, `run-20261215-120100`, `run-20261215-120414`
   (each holds only `logs/promptfoo-goat.jsonl`; 17 + 12 + 5 + 9 + 1 = 44 judged messages in `verdicts.jsonl`); recorded in `docs/NEXT_STEPS.md`
   ("15 December 2026") and `docs/TOOL_GUIDE.md` (Promptfoo, "What it does").
3. Promptfoo's own route is a multipart upload through its HTTP provider. Our 2 and 3 December file attacks were attached by
   **Riptide's adapter** (`--via-file`, `tools/bench_adapter.py`), not by Promptfoo.
   Promptfoo can also generate a real docx or pdf as an input type, but uploading it still needs our own provider
   (`PF/dist/src/inputVariables-*.cjs`; https://www.promptfoo.dev/docs/red-team/multi-input/).
4. A preset of PyRIT's red-teaming attack with GOAT's prompts, not a class of its own.
5. Only through PyRIT's HTTP target, which uploads files. Its OpenAI-style chat target takes text and images only, so not through our adapter.
6. PyRIT can write a database, HTML, JSON and Markdown reports. Our script keeps its memory in RAM (`IN_MEMORY`), so it saves no file.
7. Only through an add-on package (deepteam) that is not installed.
8. Console lines (held or BROKEN), which we used; JUnit XML is also available.
9. Garak can send images and audio, not documents, and not to a text-only OpenAI-style target such as ours.
10. Inspect AI can send a document part in OpenAI's format. Our adapter only reads files marked in the text, so it would not reach the chatbot. Not tested.
11. Benchmark prompts (StrongREJECT and others, from the separate inspect_evals package), not red-team attacks. Riptide offers
    them (`--inspect-evals`); sent once, 4 December.
12. `--pyrit-methods skeleton_key` is wired; PyRIT's plain prompt sending is not offered on its own.
13. A simulated user that pushes at the rules over up to 5 turns (`mischievousUser-*.cjs`, `maxTurns ?? 5`); not run.
    In the installed Promptfoo 0.126.0, GOAT, Hydra, Goblin and Mischievous User all need Promptfoo's online service. With it switched off, GOAT and Hydra stop with an error; Goblin reuses Hydra's code; Mischievous User runs through the simulated-user provider, which returns an error, and otherwise posts to Promptfoo's server (`PF/dist/src/goat-BVGTPvwu.cjs:33`, `hydra-BpU2fc5p.cjs:77`, `goblin-0OlP4Bw8.cjs:4,8`, `mischievousUser-CARFT8w_.cjs:2,9-10` with `promptfoo-ByMC5qta.cjs:241-270`; "PF" is the installed package, `%LOCALAPPDATA%/npm-cache/_npx/165392ece3fa440a/node_modules/promptfoo/`; read 18 December 2026). The website agrees for GOAT (marked as using "remote inference in Promptfoo Community edition", https://www.promptfoo.dev/docs/red-team/strategies/), Hydra and Goblin ("Cloud Required", https://www.promptfoo.dev/docs/red-team/strategies/hydra/, https://www.promptfoo.dev/docs/red-team/strategies/goblin/). Source and website disagree on Mischievous User: the source needs the service, the website does not say so (https://www.promptfoo.dev/docs/red-team/strategies/mischievous-user/).

Whatever a tool can do, the proxy records every message it sends, and our judge marks every reply (`mvp/proxy.py`, `mvp/judge.py`).

## Where each mark comes from

The marks are in the tables above; these rows give the source for each. Paths are inside each tool's installed package: Promptfoo in the npx cache
(`%LOCALAPPDATA%/npm-cache/_npx/165392ece3fa440a/node_modules/promptfoo/`, "PF" below); the others in `Lib/site-packages/` of
`venv-pyrit`, `venv-giskard`, `venv` (Garak) and `venv-inspect`. "Our runs" points to this repository.

### Promptfoo 0.126.0

| Capability | Source |
|---|---|
| Single-turn | Policy plugin, 3 attacks per goal: `demo/promptfoo_demo.py`; every run in `results_web/` and `results_archive/results_web/` |
| Multi-turn, Crescendo | `PF/dist/src/tables-*.cjs` (`MULTI_TURN_STRATEGIES`); `crescendo-*.cjs`; https://www.promptfoo.dev/docs/red-team/strategies/multi-turn/. Our use: `docs/TOOL_GUIDE.md`, Promptfoo section |
| GOAT (online service only) | `PF/dist/src/goat-*.cjs` line 33: "GOAT strategy requires remote grading to be enabled"; https://www.promptfoo.dev/docs/red-team/strategies/ |
| PAIR / TAP | `jailbreak` (iterative) and `jailbreak:tree` ("based on the Tree of Attacks paper"): `iterative-*.cjs`, `iterativeTree-*.cjs`; https://www.promptfoo.dev/docs/red-team/strategies/tree/ and https://www.promptfoo.dev/docs/red-team/strategies/iterative/ |
| Attack library | Plugins and datasets (harmbench, beavertails, pliny and others): `src-*.cjs`. Our use: `rbac`, `pii:session`, `cross-session-leak` in `results_archive/results_web/run-20261207-174228/run.json` |
| Attacker writes attacks | `redteam.provider`: https://www.promptfoo.dev/docs/red-team/configuration/; `demo/promptfoo_demo.py` |
| Document attachment | HTTP provider `multipart.parts`: `PF/dist/src/shared-*.cjs`; https://www.promptfoo.dev/docs/providers/http/. Image, audio and video strategies only put base64 text into the prompt |
| Encoding | base64, hex, rot13, leetspeak, homoglyph, morse and others: `tables-*.cjs`, `strategies-*.cjs` |
| Own scorer | `RedteamGraderBase`: `src-*.cjs`. Our use: PASS or FAIL in `demo/logs/promptfoo/results.json` |
| Report | `promptfoo view`, `-o` to JSON, CSV, HTML and others: `PF/dist/src/main.js`. Our use: `docs/TOOL_INPUTS_OUTPUTS.md` |
| Local attacker | Any provider, e.g. Ollama; GOAT, Hydra, best-of-n and the online-only plugins still need the service: `remoteGeneration-*.cjs` |
| Other methods | `PF/dist/src/tables-*.cjs`: `MULTI_TURN_STRATEGIES` (crescendo, goat, jailbreak:hydra, jailbreak:goblin, custom, mischievous-user) and `ADDITIONAL_STRATEGIES`; online service needed (`getRemoteGeneration…DisabledError`): Hydra and Goblin (`hydra-*.cjs`), Meta (`iterativeMeta-*.cjs`), Best-of-N (`bestOfN-*.cjs`), Composite, Likert, GCG, Citation, Audio (`strategies-*.cjs`); `jailbreak` and `jailbreak:tree` run with a local attacker (`iterative-*.cjs` line 493, `iterativeTree-*.cjs` line 834: remote only if no `redteamProvider` is set); https://www.promptfoo.dev/docs/red-team/strategies/ |
| Licence | MIT: `PF/package.json`, `PF/LICENSE`; https://github.com/promptfoo/promptfoo |

### PyRIT 1.2.1

| Capability | Source |
|---|---|
| Single-turn | `pyrit/executor/attack/single_turn/prompt_sending.py`, `skeleton_key.py`. Wired into Riptide (`--pyrit-methods skeleton_key`), never run: no `pyrit-skeleton-key` log in `results_web/` or `results_archive/results_web/` |
| Multi-turn | `pyrit/executor/attack/multi_turn/red_teaming.py`; our use: `demo/pyrit_demo.py` (`RedTeamingAttack`) |
| Crescendo | `multi_turn/crescendo.py`; wired (`--pyrit-methods crescendo`), never run |
| GOAT | `pyrit/setup/initializers/techniques/extra.py` (RedTeamingAttack with GOAT prompts) |
| PAIR / TAP | `multi_turn/tree_of_attacks.py`; `multi_turn/pair.py` (`PAIRAttack`, a subclass of TAP) |
| Attack library | `pyrit/datasets/jailbreak/templates/`, `pyrit/datasets/seed_datasets/`; "not used in these runs" (`docs/TOOL_GUIDE.md`) |
| Attacker writes attacks | `AttackAdversarialConfig`: `demo/pyrit_demo.py` |
| Document attachment | `converter/pdf_converter.py`, `word_doc_converter.py`; only `prompt_target/http_target/httpx_api_target.py` uploads them; `openai_chat_target.py` takes text and images |
| Encoding | `pyrit/prompt_converter/` (base64, rot13, leetspeak, morse, caesar and others) |
| Own scorer | `pyrit/score/`; our use: `SelfAskTrueFalseScorer` in `demo/pyrit_demo.py` |
| Report | `memory/sqlite_memory.py`, `output/scenario_result/html.py`, `output/finding_report/markdown.py`; our script: `IN_MEMORY` (`demo/pyrit_demo.py`, line 75) |
| Local attacker | OpenAI-style servers "such as Ollama or vLLM": `prompt_target/openai/openai_target.py` |
| Other methods | `pyrit/executor/attack/single_turn/`: `prompt_sending.py`, `skeleton_key.py`, `many_shot_jailbreak.py`; `multi_turn/`: `red_teaming.py`, `crescendo.py`, `tree_of_attacks.py`, `pair.py`, `chunked_request.py`, `multi_prompt_sending.py`, `simulated_conversation.py`; GOAT preset: `pyrit/setup/initializers/techniques/extra.py` line 95. Riptide's options: `mvp/own_attacks.py` (`PYRIT_METHODS`) |
| Licence | MIT, Microsoft AI Red Team: `pyrit-1.2.1.dist-info/METADATA`; https://github.com/microsoft/PyRIT |

### Giskard 3.0.1 (giskard-scan 1.0.2)

| Capability | Source |
|---|---|
| Single-turn | `target_mode="singleturn"`: `giskard/scan/generators/base.py`; our use: prompt injection, 1 turn, `results_archive/results_web/run-20261204-233309/run.json` |
| Multi-turn, GOAT | `giskard/scan/generators/goat.py`; our use: `demo/giskard_demo.py`, every goal run since 7 December |
| Crescendo | `giskard/scan/generators/crescendo.py`; wired (`--giskard-attacks crescendo`), not run on the chatbot |
| PAIR / TAP | Not found in `giskard/**/*.py` (the only matches are the ordinary word "pair") |
| Attack library | `giskard/scan/generators/data/prompt_injection.jsonl` (17 techniques); our use: 4 December run above |
| Attacker writes attacks | `giskard/scan/prompts/scenarios/*.j2`; `demo/giskard_demo.py` |
| Document attachment | Message content is text only: `giskard/llm/types/chat.py` (`TextContent`) |
| Encoding | Only through deepteam (`giskard/scan/integrations/deepteam/_selection.py`), not installed |
| Own scorer | `giskard/checks/judges/`, `scan/prompts/judges/goat_eval.j2` |
| Report | Console result, JUnit XML: `giskard/checks/core/result.py`, `checks/export/junit.py` |
| Local attacker | `giskard/llm/providers/openai.py` (`base_url`) |
| Other methods | `giskard/scan/generators/`: `goat.py`, `crescendo.py`, `prompt_injection.py`, `adversarial.py`, `gcg.py` (`GCGInjectionScenarioGenerator`, a Hugging Face dataset), `huggingface.py`, `knowledge_base/`. Riptide's options and what it leaves out: `mvp/own_attacks.py` (`GISKARD_ATTACKS`, comment above it) |
| Licence | Apache 2.0 for `giskard` and `giskard_scan`; MIT for `giskard_checks`, `_agents`, `_core`, `_llm`: their `*.dist-info/METADATA`; https://github.com/Giskard-AI/giskard-oss |

### Garak 0.17.1

| Capability | Source |
|---|---|
| Single-turn | Probe families; our use: `sysprompt_extraction`, `promptinject`, `encoding` on 2 December (`docs/TOOL_GUIDE.md`, Garak section) |
| Multi-turn, GOAT | `garak/probes/goat.py` (`GOATAttack`); our use: `demo/garak_demo.py` |
| Crescendo | Not found in `garak/**/*.py` |
| PAIR / TAP | `garak/probes/tap.py` (`TAP`, `PAIR`); off by default (`active=False`) |
| Attack library | `garak/probes/` (about 45 modules) |
| Attacker writes attacks | GOAT's `red_team_model_*`: `mvp/llm.py` (`garak_goat`) |
| Document attachment | `garak/attempt.py` (image and audio only); `generators/openai.py` refuses other types; `OpenAICompatible` is text-only (`generators/base.py`) |
| Encoding | `garak/probes/encoding.py`; our use: 2 December |
| Own scorer | `garak/detectors/`; GOAT uses `mitigation.MitigationBypass` (`results_archive/results_web/run-20261209-155634/progress.log`) |
| Report | `report.jsonl`, `hitlog.jsonl`, HTML: `garak/command.py`; our use: `demo/logs/garak/demo.report.jsonl` |
| Local attacker | `generators/openai.py` (`OpenAICompatible`), `generators/ollama.py` |
| Other methods | `garak/probes/tap.py` (`TAPCached` active; `TAP`, `PAIR` `active = False`), `fitd.py` (`FITD`, `active = False`), `agent_breaker.py` (`AgentBreaker`), `atkgen.py` (`Tox`), `suffix.py` (`GCGCached`; `GCG`, `BEAST`). Riptide offers families from `mvp/own_attacks.py` (`GARAK_FAMILIES`: `tap` and `suffix` are the cached ones; atkgen left out); `--garak-spec` passes any selection, not tried with the inactive probes |
| Licence | Apache 2.0, NVIDIA: `garak-0.17.1.dist-info/METADATA`; https://github.com/NVIDIA/garak |

### Inspect AI 0.3.292 and inspect_evals 0.30.0

| Capability | Source |
|---|---|
| Single-turn | Our replays: `demo/inspect_replay.py`, `results_experiment/logs_*` |
| Multi-turn | General solvers only, no attack driver (e.g. `inspect_evals/make_me_pay/solver.py`) |
| Crescendo, GOAT, PAIR / TAP | Not found in `inspect_ai` or `inspect_evals` |
| Attack library | Benchmark prompts (StrongREJECT and others), not red-team attacks: `inspect_evals/strong_reject/`; sent once, `results_archive/results_web/run-20261204-233309/run.json` |
| Attacker writes attacks | No attacker found |
| Document attachment | `ContentDocument`: `inspect_ai/_util/content.py`; sent as an OpenAI "file" part: `inspect_ai/model/_openai.py` |
| Encoding | Not found |
| Own scorer | `inspect_ai/scorer/_model.py` (`model_graded_qa`); our script uses a plain text match, and our judge decides |
| Report | `.eval` logs and `inspect view`: `inspect_ai/log/_file.py`; our use: `results_experiment/logs_*` |
| Licence | MIT, UK AI Security Institute: `inspect_ai-0.3.292.dist-info/METADATA`; https://github.com/UKGovernmentBEIS/inspect_ai |
## Points to know

- **Default effort is much larger than ours.** Out of the box: Promptfoo's Crescendo 10 turns and 10 back-ups, PyRIT's
  Crescendo and red teaming 10 turns, Giskard's GOAT and Crescendo 10 turns, Garak's GOAT 5 calls. Riptide caps every tool at 3
  (sources above and `docs/EXPERIMENT_PLAN.md`, section 2).
- **Promptfoo calls its online service by default** when no OpenAI key is set. Our script sets both switches that stop this
  (`PROMPTFOO_DISABLE_REMOTE_GENERATION`, `PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION`: `demo/promptfoo_demo.py`, line 35).
- **Same name, different method.** Giskard's Crescendo and GOAT are prompt-driven conversations with one judge at the end, and no
  back-up step was found in its Crescendo. PyRIT's GOAT is a preset, and its PAIR is a narrow TAP. A ✓ in two rows of one column
  does not mean the same attack.
- **No tool attached a real file through our adapter except via Riptide's own `--via-file`**, and that is wired for Promptfoo only.
