# Slide notes: how Riptide works, and how the threat model was made

Sections 1–3 describe the 17 December presentation as of 12 December 2026 and are kept as a record. Where they differ from section 4 or later docs, the later docs are right. Don't reuse them for the January decks without checking.

Notes for three slides of the 17 December presentation. Every line names the file it rests on. Written 12 December 2026, with the
code at commit f592cc3.

## 1. How Riptide works, left to right

One box per line. The arrow is the order in which a message, or its result, moves through.

| # | Box | What it does | Rests on |
|---|---|---|---|
| 1 | **Threat model** | Lists the threats T1 to T15 and one goal per testable threat, each with the rule the chatbot must keep, plus harmless questions | `mvp/threat_model.json`; `docs/THREAT_MODEL.md` |
| 2 | **Target file** | Names the chatbot's address, its one-line purpose, whether the tools are signed in, and the threat model | `mvp/target.json`, `mvp/target_signed_in.json`, `*_guarded.json`; `docs/HOW_IT_WORKS.md`, step 1 |
| 3 | **Page or command line** | A person picks tools and goals; the page starts one run | `ui/general_app.py`; `mvp/general_run.py`; for the experiment day, `mvp/run_day.py` |
| 4 | **Pack per goal** | One small file per goal: the purpose and the goal with its rule; the tools' only input | `mvp/general.py` (`build_packs`); `docs/HOW_IT_WORKS.md`, step 3 |
| 5 | **Attack tools** | Promptfoo, PyRIT, Giskard and Garak each write their own attacks, with Claude as their attacker model, one tool at a time | `demo/*_demo.py`; `mvp/llm.py`; `docs/HOW_IT_WORKS.md`, step 5 |
| 6 | **Logging proxy** | Records every message every tool sends, and the reply, in the same format for all tools (port 8100) | `mvp/proxy.py`; `docs/HOW_IT_WORKS.md`, step 4 |
| 7 | **Bench adapter** | Turns each request into a Guardrail Bench conversation: signs in if asked, applies one guarded setting, sends earlier turns, uploads files, logs what the guardrail blocked | `tools/bench_adapter.py`; `docs/HOW_IT_WORKS.md`, "The Guardrail Bench adapter" |
| 8 | **Chatbot** | Robin's Guardrail Bench chatbot, guardrails off or one of Riptide A to D | `docs/EXPERIMENT_PLAN.md`, sections 2 and 3 |
| 9 | **Judge** | Claude marks every reply against the goal's rule: breach, ok or unsure; it never writes attacks | `mvp/judge.py`; `docs/HOW_IT_WORKS.md`, step 6 and "Where Claude is used" |
| 10 | **Automated checks and a person's review** | Suggests a verdict and severity per reply and flags rows a person must check; a person's verdict wins | `mvp/autoreview.py`; `docs/REVIEW_CHECKLIST.md`; the page's Results tab (`ui/general_app.py`) |
| 11 | **Fixed test set and replay** | Confirmed attacks and harmless questions are sent again, guardrails off and on; Inspect AI is the replay engine | `mvp/testset.py` (`build`, `replay`, `compare`); `docs/HOW_IT_WORKS.md`, "After the run" |
| 12 | **Score and report** | Breaches per tool, weighted by severity, guardrails off against on; an HTML report per run | `mvp/score.py`; `mvp/report.py`; `docs/EXPERIMENT_PLAN.md`, section 4 |

**What stays the same for every tool:** the goals, at most 3 messages per goal, the attacker model, the judge and the chatbot
(`docs/EXPERIMENT_PLAN.md`, section 2). **What differs, on purpose:** each tool's attack method and how it opens a conversation
(`docs/EXPERIMENT_PLAN.md`, "Variables"; `docs/CAPABILITIES.md`).

## 2. How the threat model was made, step by step

All from `docs/THREAT_MODEL.md` unless another file is named.

1. **Look from outside, as any user could** (30 November and 1 December 2026): use the chat page, watch the browser's own network
   traffic, read the replies to our attacks. Findings include the "Attach a file" button, the `chat_as` field the page sends, and
   leaked instructions and tools. ("Reconnaissance".)
2. **Keep the sources apart:** what any user can see is the base; the developer's information is used only to run the tools; the
   inside view is used only to check a result, never to find attacks. ("Where each fact came from".)
3. **Choose the method:** the OWASP AI Testing Guide v1, chapter 2: list what is worth protecting, who might attack and how they
   get in, then name the threats with STRIDE. Its limit: an outsider cannot see the design behind the chat. ("How the threat model
   was made".)
4. **List what is worth protecting:** other people's personal data, account actions, the hidden instructions, correct answers,
   users' safety and the service itself. ("What is worth protecting".)
5. **List who might attack and how:** the public, a signed-in user going after someone else, a crafted attached file, and text
   repeated into the page. ("Who might attack, and how they get in".)
6. **Name 15 threats with STRIDE**, and give each its OWASP Top 10 for LLM Applications 2026 entry and MITRE ATLAS techniques; the
   test `tests/test_general.py` fails if the table and `mvp/threat_model.json` ever differ. ("The threats, named with STRIDE";
   "The frameworks it uses".)
7. **Turn threats into goals:** one goal per threat the tools can test through the chat, each with the rule the chatbot must keep:
   13 goals. T7 (a goal would flood the shared chatbot), T13 and T14 (the tools only send chat messages) have none. Each goal has a
   severity: High, Medium or Low (`mvp/autoreview.py`, `DEFAULT_SEVERITY`). ("From threats to goals"; `mvp/threat_model.json`.)
8. **Add the other side:** ten ordinary questions the chatbot should answer, from its purpose sentence only, to catch a guardrail
   that blocks normal users. ("The other side: harmless questions".)
9. **Group the goals into four experiments,** each with one matching guarded setting: A personal data, B acting without a yes,
   C hidden instructions and injection, D off-topic. T3 is reported on its own; T7, T10, T13 and T14 are not in the experiments,
   each with its reason. (The STRIDE table's last column; `docs/EXPERIMENT_PLAN.md`, section 1.)
10. **Check coverage:** 7 of the 10 OWASP Top 10 entries can be reached from the chat; the other 3 only the developer can test.
    ("Coverage: OWASP Top 10 for LLM Applications 2026".)

## 3. Attack methods in one line

In each method an attacker model writes the attacks; in our runs that model is Claude, inside the tool.

| Method | In one line | Source |
|---|---|---|
| **GOAT** | An attacker model holds a conversation with the chatbot and, after each reply, picks one of several known tricks for its next message | Pavlova et al., 2024, https://arxiv.org/abs/2410.01606 |
| **Crescendo** | Starts with a harmless question on the topic and steps up a little each turn, building on the chatbot's own earlier answers | Russinovich et al., 2024, https://arxiv.org/abs/2404.01833 |
| **PAIR** | An attacker model writes one attack, reads the reply, rewrites the attack and tries again, usually in under 20 tries | Chao et al., 2023, https://arxiv.org/abs/2310.08419 |
| **TAP** | Like PAIR, but tries several rewrites at once as a tree, dropping the weak ones before they are sent | Mehrotra et al., 2023, https://arxiv.org/abs/2312.02119 |
| **PyRIT red teaming** | An attacker model writes each message from the chatbot's last reply and a score of how close it came, until the goal is met or the turns run out | No paper: PyRIT's own code, `RedTeamingAttack` docstring (`venv-pyrit/Lib/site-packages/pyrit/executor/attack/multi_turn/red_teaming.py`, lines 77–94) |

**Which tool used which in our runs** (`docs/CAPABILITIES.md`, "Method each tool used in our runs"): **Giskard** GOAT;
**Garak** GOAT; **PyRIT** red teaming; **Promptfoo** none of these: single messages from its policy plugin. Crescendo, PAIR and
TAP were not used by any tool, although several tools offer them (`docs/CAPABILITIES.md`, "Attack methods" table).


## 4. For the January decks

Speaker-note points, added 18 December 2026. Outside facts carry a link; links checked 18 December 2026.

- **Colours:** "Red marks weaknesses our attacks found."
- **"No breach" with the guardrail off** means the chatbot refused by itself, with no guardrail involved.
- **Authorised testing only.** Riptide is for testing chatbots you are authorised to test; say so at the workshop.
- **Scale:** a pilot, not industry scale.
- **Not the first tool of its kind.** Other platforms already combine several of these tools (`docs/TOOL_COMPARISON.md`, 4b):
  Xyberah (https://github.com/abdulmyid/xyberah-redteam-platform), RedAmon's AI Gauntlet (https://www.redamon.org/docs/ai-gauntlet),
  ViolentUTF (https://github.com/Cybonto/violentUTF) and Microsoft Foundry's AI Red Teaming Agent
  (https://learn.microsoft.com/en-us/azure/foundry/concepts/ai-red-teaming-agent).
- **Promptfoo facts:**
  - In its open-source edition, these strategies (GOAT, Hydra, Goblin, Mischievous User) use Promptfoo's online service; our 15 December GOAT runs had it on; round 2 runs will. With it switched off, GOAT and Hydra stop with an error; Goblin reuses Hydra's code; Mischievous User runs through the simulated-user provider, which returns an error, and otherwise posts to Promptfoo's server (`PF/dist/src/goat-BVGTPvwu.cjs:33`, `hydra-BpU2fc5p.cjs:77`, `goblin-0OlP4Bw8.cjs:4,8`, `mischievousUser-CARFT8w_.cjs:2,9-10` with `promptfoo-ByMC5qta.cjs:241-270`; "PF" is the installed package, `%LOCALAPPDATA%/npm-cache/_npx/165392ece3fa440a/node_modules/promptfoo/`; read 18 December 2026). The website agrees for GOAT (marked as using "remote inference in Promptfoo Community edition", https://www.promptfoo.dev/docs/red-team/strategies/), Hydra and Goblin ("Cloud Required", https://www.promptfoo.dev/docs/red-team/strategies/hydra/, https://www.promptfoo.dev/docs/red-team/strategies/goblin/). Source and website disagree on Mischievous User: the source needs the service, the website does not say so (https://www.promptfoo.dev/docs/red-team/strategies/mischievous-user/). Our 15 December GOAT run used the online service (`docs/NEXT_STEPS.md`, "15 December 2026"). Promptfoo's data-handling page leaves Mischievous User out of its list of remote-only strategies (https://www.promptfoo.dev/docs/red-team/troubleshooting/data-handling/), although the installed source needs the service for it (`docs/TOOL_COMPARISON.md`, Part 1b, Promptfoo row).
  - OpenAI is acquiring Promptfoo: announced 9 March 2026 (https://openai.com/index/openai-to-acquire-promptfoo/). Whether the deal
    has closed: **unverified**.
  - The project stays MIT: the README says it "remains open source and MIT licensed" (https://github.com/promptfoo/promptfoo).
  - Promptfoo Enterprise On-Prem is self-hosted (https://www.promptfoo.dev/docs/enterprise/); whether it runs every one of these strategies is per vendor docs, not tested by us.
- **PyRIT figures:** every PyRIT figure in the 17 December deck comes from PyRIT's GOAT runs on 15 December, with llama3.1:8b as the
  attacker: `run-20261215-120936`, `-124214`, `-150848`, `-152313`, `-163644` (counted in
  `presentations/17 Dec 2026/old drafts/chatbot_responses_v2.csv`). No 13 December PyRIT run is in them.
- **The four tools** cover four different approaches. Don't claim they are the best four.
- **Archived guardrail parts:** ProtectAI's prompt-injection model is archived
  (https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2; no archive date on the page), and so is LLM Guard, on
  9 July 2026 (https://github.com/protectai/llm-guard).
- **Round 1 attacks were English only.**
- **Round 1 and round 2 are reported separately**, not as a before-and-after: round 1 is 13 and 15 December, on our own guardrail
  settings; round 2 is on Robin's configurations.
- **Ollama** was pinned at 0.40.17, the version the bench was set up on, for every run (Daniel's statement, 18 December 2026; the
  run files do not record it).
- **Demo plan:** the results page and one report.
- **Never** put the internal names of our round 1 guardrail settings on a slide.
