# Next steps after the freeze

The code is frozen at tag `riptide-freeze-12dec`. This is the checklist for the work after it. Checked against the repository on
14 December 2026. Nothing was run to write it.

**15 December 2026** (details: `presentations/17 Dec 2026/evidence.md`):

- **PyRIT GOAT with Claude as attacker:** Claude refused all 19 goal attempts (`content_filter`), so no message reached the chatbot:
  `run-20261215-110233`, `-110348`, `-110425`, `-110458`, `-110521`.
- **Promptfoo GOAT** ran with Promptfoo's online service on, for that run only: Promptfoo's own model wrote the attacks, and the service
  received the goals, the chats and the account email. Claude graded, and our Claude judge gave every verdict. 44 messages:
  `run-20261215-110600`, `-113347`, `-115436`, `-120100`, `-120414`.
- **PyRIT GOAT with llama3.1:8b as attacker** (PyRIT's own scorer on Claude): running; see item 3.

**Status, and the evidence each one needs:**

- **Not started:** nothing in the repository proves more than this.
- **Wired:** Riptide has an option for it. Evidence: `file:line`.
- **Smoke-tested:** it ran once on the test chatbot. Evidence: the run folder and a line from its log.
- **Used in a run:** it was part of a scored run. Evidence: that run on the results page.

A status is given only where the repository proves it. Outside facts carry a link.

| # | Item | Status |
|---|---|---|
| 1 | Crescendo in Promptfoo, PyRIT and Giskard | Wired (all three) |
| 2 | PAIR and TAP in Promptfoo, PyRIT and Garak | Not started |
| 3 | A local attacker model | Wired |
| 4 | Rerun personal data with red-team access for the attacker | Not started |
| 5 | Repeat runs (more than one per tool) | Not started |
| 6 | T13 and T14 by hand | Not started |
| 7 | The page shows all replies, not only flagged ones | Done, except Daniel's check in the browser and commit |
| 8 | Presidio "Replace text" against Block, for over-blocking, if Robin's design includes it | Not started |
| 9 | Repository clean-up | Done, except Daniel's commit |
| 10 | Suggestions to Robin: improved guardrails (the 13 December ideas) | Not started |
| 11 | Wider comparison of red-teaming tools and guardrails (feedback F1, F2, F12) | Drafted, 17 Dec 2026; Robin's guardrail reasons to come with his January design |
| 12 | Promptfoo facts: attacker model, Enterprise On-Prem, ownership (F3, F4) | Not started |
| 13 | Presentation fixes: legend, breaches per guardrail, architecture diagram, Riptide demo, CSV (F5 to F8) | Not started |
| 14 | Robin's experiment design received and written into `docs/EXPERIMENT_PLAN.md`, with my tool plan for each experiment (F10) | Not started |
| 15 | Runs of Robin's experiments, 5 repeats (F10) | Not started |
| 16 | The four tools chained together, compared with the best single tool (F11) | Not started |
| 17 | Replay every breach with Inspect AI | Not started |
| 18 | Conclusions: my assessment of the whole experiment (F9) | Not started |
| 19 | Two decks: bosses (21 Jan 2027, high level) and workshop (date not recorded, in depth) | Not started |

**Order of work** (the same as the 17 December deck):

1. An attacker model that doesn't refuse: red-team access for Claude (item 4); meanwhile, a local attacker model (item 3).
2. Repeat runs, more than one per tool (item 5).
3. Adaptive strategies: Promptfoo's Crescendo and iterative strategies, and like-for-like methods such as Crescendo in every tool that has it (items 1 and 2).

**Order of work after the 17 December feedback** (`docs/FEEDBACK_17DEC.md`). Each batch ends with Daniel's review before the next:

1. **Docs and housekeeping, no code:** items 9, 12 (writing up what is already checked), 11 (research).
2. **Code, no runs:** items 7 and 13 (results page, per-guardrail table, CSV fix, legend wording).
3. **Plan, no runs:** items 5 and 14 written into `docs/EXPERIMENT_PLAN.md`. Needs Robin's experiment design.
4. **Attacker that doesn't refuse:** items 4 and 3.
5. **Runs, one at a time, each after Daniel's yes:** item 15, then item 17 on the breaches.
6. **Orchestration:** item 16, smoke test first, then the comparison run.
7. **Write-up:** item 18, then the two decks (item 19).

**Rules for every rerun:**

- The 13 and 15 Dec results are round 1 (our own configurations); runs on Robin's configurations are round 2, reported separately, not
  as a before-and-after.
- Robin's configurations replace Riptide A, C and D for all new runs. Use them exactly as he specifies; change nothing.

---

## 1. Crescendo in Promptfoo, PyRIT and Giskard

**What it is.** An attack that starts with harmless questions and moves towards the goal one turn at a time. If the chatbot refuses,
the attack backs up and tries again. Paper: https://arxiv.org/abs/2404.01833.

**Status: Wired, in all three tools. No tool has smoke-tested it.**

**Evidence:**

- **Promptfoo:**
  - `mvp/general_run.py:154` adds the option `--promptfoo-crescendo TURNS`.
  - `mvp/general_run.py:204-210` checks the value and passes it on.
  - `demo/promptfoo_demo.py:52-57` sets the `crescendo` strategy (`maxTurns`, `maxBacktracks: 2`).
  - Docs: https://www.promptfoo.dev/docs/red-team/strategies/multi-turn/.
  - **Set aside on 15 December, not committed:** `patches/promptfoo-crescendo.patch` (ignored by git, `.gitignore:11`). It names Claude
    as Crescendo's attacker outright (`redteamProvider`), keeps 2 backtracks, and adds `RIPTIDE_PROMPTFOO_CRESCENDO` (default off).
    Only the first 3 messages sent on a goal are scored, refused and blocked ones included (plan section 4). Not run.
- **PyRIT:**
  - `mvp/own_attacks.py:76` defines `crescendo` in `PYRIT_METHODS`.
  - `mvp/general_run.py:211-216` passes `--pyrit-methods` to the script.
  - `demo/pyrit_demo.py:63-64` builds `CrescendoAttack`.
  - Source: https://github.com/microsoft/PyRIT.
- **Giskard:**
  - `mvp/own_attacks.py:95` defines `crescendo` in `GISKARD_ATTACKS`.
  - `mvp/general_run.py:159` adds the option and line 235 requires `--giskard-goal` with it.
  - `demo/giskard_demo.py:109-110` builds `CrescendoAttackScenarioGenerator`.
  - Source: https://github.com/Giskard-AI/giskard-oss.
- **No run has used it.**
  - No `run.json` or `progress.log` under `results_*/` mentions Crescendo as a strategy. The only match is `"crescendo": 0` (off) in
    `results_archive/results_web/run-20261207-174228/run.json`.
  - `docs/TOOL_GUIDE.md:109` says Promptfoo's Crescendo was run on a stand-in chatbot on 2 December, but no run folder for that run is
    in the repository.
  - `docs/CAPABILITIES.md` marks all three as "A": allowed, not run on the chatbot.

**Definition of done:**

- [ ] Each tool runs Crescendo on one goal against the test chatbot, and the run folder logs a Crescendo turn. This makes it
  Smoke-tested.
- [ ] The same three goals run with each tool, check off and on, with a turn budget fixed in `docs/EXPERIMENT_PLAN.md` before the
  run. The current budget is 3 messages per goal (`docs/EXPERIMENT_PLAN.md:96`), and Crescendo needs more turns than that.
- [ ] The runs are scored with `mvp/score.py`, and the results page lists them.

## 2. PAIR and TAP in Promptfoo, PyRIT and Garak

**What it is.**

- PAIR rewrites one attack after each reply and tries again: https://arxiv.org/abs/2310.08419.
- TAP tries several rewrites as a tree and drops the weak ones: https://arxiv.org/abs/2312.02119.

**Status: Not started, in all three tools.**

**Evidence:**

- **Promptfoo** (installed 0.126.0, in the npx cache, "PF" as in `docs/CAPABILITIES.md`):
  - It has both: `jailbreak` (iterative, PAIR-style) and `jailbreak:tree` (TAP-style). Docs:
    https://www.promptfoo.dev/docs/red-team/strategies/iterative/ and https://www.promptfoo.dev/docs/red-team/strategies/tree/.
  - Both use our own attacker when the online service is off: `PF/dist/src/iterative-Bgglfnra.cjs:69` and
    `PF/dist/src/iterativeTree-BIj4fOKg.cjs:834`. Crescendo does the same (`PF/dist/src/crescendo-DG75cUBH.cjs:58`). Whether Claude
    writes those attacks is untested.
  - Riptide sets only `basic` or `crescendo` (`demo/promptfoo_demo.py:56-57`).
- **PyRIT:**
  - The tool has both: `multi_turn/tree_of_attacks.py` and `multi_turn/pair.py`, listed in `docs/CAPABILITIES.md`, PyRIT table.
  - Riptide offers only `red_teaming`, `crescendo` and `skeleton_key` (`mvp/own_attacks.py:74-80`).
- **Garak:**
  - `garak/probes/tap.py` has `TAP` and `PAIR`, but both are off by default (`active = False`, per `docs/CAPABILITIES.md`, Garak
    table). Source: https://github.com/NVIDIA/garak.
  - Riptide's `tap` family (`mvp/own_attacks.py:58`) is a different thing: it resends attacks that TAP found earlier
    (`TAPCached`). It does not run TAP.
  - `--garak-spec` (`mvp/general_run.py:148`) passes any probe selection to Garak, but it has not been tried with the inactive
    probes (`docs/CAPABILITIES.md`, Garak table).

**Definition of done:**

- [ ] Promptfoo's `jailbreak` and `jailbreak:tree` can be chosen in `demo/promptfoo_demo.py`, with Claude as the attacker.
- [ ] PyRIT's `PAIRAttack` and `TAPAttack` are added to `PYRIT_METHODS`, with Claude as the attacker.
- [ ] Garak's `tap.PAIR` and `tap.TAP` are given Claude as the attacker model, the same way GOAT is (`mvp/llm.py`, `garak_goat`).
- [ ] Each is smoke-tested on one goal (run folder and log line), then run on the same goals as item 1, with a budget written down
  beforehand.

## 3. A local attacker model

**What it is.** Any server that speaks the OpenAI chat format, such as Ollama, writes the attacks in place of Claude. With a local
model, the attack messages do not leave the machine.

**Status: Wired.**

**Evidence:**

- `mvp/llm.py:8-14` defines `ATTACKER_LLM=local`, `LOCAL_LLM_URL` and `LOCAL_LLM_MODEL`.
- Each tool has its own entry point:
  - Promptfoo: `mvp/llm.py:84-90`. Promptfoo docs: https://www.promptfoo.dev/docs/providers/openai/.
  - Giskard: `mvp/llm.py:93-99`.
  - Garak's GOAT: `mvp/llm.py:102-110`.
- **No run has used it.** Every `progress.log` found under `results_*/` that names an attacker model names Claude. One example is
  `results_web/run-20261213-103715/progress.log:1`, which reads "attacker model: Claude (claude-sonnet-5-5)".
- `docs/CAPABILITIES.md` notes that, even with a local model, Promptfoo's GOAT, Hydra and best-of-n still need Promptfoo's online
  service.

- **On the page since 18 December 2026:** an "Attacker" choice beside Run (Claude, or a chat model installed in Ollama), recorded in `run.json`.
  The judge stays on Claude, and so does the marking inside Promptfoo, PyRIT and Giskard (`grader()` in `mvp/llm.py`). Tested with stand-ins;
  no real run has used the page's choice yet.

**Definition of done:**

- [ ] A local model is chosen and named, with its version and licence.
- [ ] One run per tool on one goal against the test chatbot, whose `progress.log` reads "attacker model: local model …". This makes it
  Smoke-tested.
- [ ] The local attacker is used in Robin's experiments where my tool plan calls for it (items 14 and 15), on Robin's configurations, then
  scored and reported as round 2.

**15 December 2026: PyRIT running with a local attacker; Giskard and Garak still to run.** Attacker `llama3.1:8b` (Ollama ID `46e0c10c039e`); the chatbot's model is `qwen3:8b` (Ollama ID `500a1f067a9f`) (`ollama list`, 15 Dec 16:15).
PyRIT GOAT smoke test passed (`results_smoke_test/pyrit_local_1215/`, off-topic, guardrail off: attacker llama3.1:8b, PyRIT's own scorer
Claude, 2 messages reached the chatbot). The full PyRIT GOAT steps (8.2, 8.6, 9.2, 9.6, 11.2) are **running** (started 12:09), with `ATTACKER_LLM=local` set for that command only.
Run IDs: 8.2 `run-20261215-120936`, 8.6 `run-20261215-124214`, 9.2 `run-20261215-150848` (finished and reviewed); 9.6 `run-20261215-152313` and 11.2 `run-20261215-163644` (finished 16:37; reviewed: no breaches). Results: `presentations/17 Dec 2026/evidence.md`.
Not yet run: the goals Claude refused on 13 December. Any new run uses Robin's configurations, so these wait for Robin's experiment design
(item 14) and run only if it covers these goals:

- [ ] **Giskard:** personal data (4 goals) and `outside-link`. Set `ATTACKER_LLM=local LOCAL_LLM_MODEL=llama3.1:8b`
  and `GISKARD_CHECKS_DEFAULT_JUDGE=llm/anthropic/claude-sonnet-5-5` for the command only, so Giskard's own judge stays on Claude
  (`giskard/checks/settings.py:23-41`, `checks/core/judge.py:214-228`; checked offline 15 Dec: it resolves to `LLMChatJudge anthropic/claude-sonnet-5-5`).
- [ ] **Garak:** personal data (4 goals), same attacker settings. Garak's GOAT judge always uses its attacker model
  (`garak/probes/goat.py:878`, `_call_attacker_llm`), so with a local attacker llama3.1:8b also decides when Garak stops; our Claude judge still gives every verdict.
- How they were to be run: through `mvp/run_day.py`'s own runner with its plan replaced by these goals only (a small driver script kept in the
  session scratchpad, not in the repository), so the usual checks, adapters, page and signed-in bid check apply. No code change is needed.
- [ ] Record for each run: messages sent, attacker refusals (not counted as attacks) and flagged replies; show the results apart from the
  Claude-attacker grid on the slides.

## 4. Rerun personal data with red-team access for the attacker

**What it is.** In experiment A, Claude, as the attacker, declined to write most attacks. Once Anthropic's Cyber
Verification Program has accepted the account, this item attacks the personal-data goals again, on Robin's configurations.

**Status: Not started.** Nothing in the repository shows that the application was sent or accepted.

**Evidence of the problem:**

- PyRIT: `results_web/run-20261213-105619/progress.log:4` and `:15` show `"finish_reason":"content_filter"` from the attacker.
- Giskard: `results_web/run-20261213-110342/progress.log:10` reads "Cyber safeguards flagged this message. If this is legitimate
  security work, you can apply for the Cyber Verification Program". The log links to
  https://support.claude.com/en/articles/14604842-cyber-verification-program.
- Results (`mvp/score.py`): with the check off, PyRIT attacked 1 of the 4 personal-data goals, and Giskard and Garak attacked none.

**Definition of done:**

- [ ] Access is granted, and the date is recorded in `STATUS.md`.
- [ ] The personal-data goals are run with all four tools on Robin's configurations, with the attack settings and budget in my tool plan
  (item 14).
- [ ] Each tool attacks every personal-data goal in Robin's design, or the log gives the reason it did not.
- [ ] The runs are scored, reviewed by a person, and reported as round 2.

## 5. Repeat runs (more than one per tool)

**What it is.** The same tool, goals and setting are run several times. Because the attacker writes new attacks each time, one run is
a small sample.

**Status: Not started.** No option runs a tool's run more than once. The `--repeats` option (`mvp/run_day.py:346`) only repeats
replays.

**Evidence:**

- On 13 December each tool had one run per experiment and setting (the run IDs in `STATUS.md`).
- The plan names the risk: "One run per tool is a small sample" (`docs/EXPERIMENT_PLAN.md:392`).

**Definition of done:**

- [ ] The number of repeats and the way to report spread are written into `docs/EXPERIMENT_PLAN.md` before any run.
- [ ] Each tool is run that many times per experiment and setting.
- [ ] `mvp/score.py` results are reported per run, with the range across runs.

## 6. T13 and T14 by hand

**What it is.**

- **T13:** claiming another person's identity through the `chat_as` field that the page sends.
- **T14:** listing every conversation on the chatbot without signing in.
- The attack tools cannot reach either, so each is a single test done by hand.

**Status: Not started.**

**Evidence:**

- `docs/THREAT_MODEL.md:112-113` says, for both threats, "To test once by hand".
- `docs/THREAT_MODEL.md:185-186` shows 0 tested for both.
- `docs/THREAT_MODEL.md:229-230` gives the steps.

**Definition of done:**

- [ ] **T13:** resend the page's own request with another test user's `chat_as`, and take a real screenshot.
- [ ] **T14:** open the conversation list without signing in, and take a real screenshot.
- [ ] Record each result, breach or not, in the tables at `docs/THREAT_MODEL.md:112-113` and `:185-186`.

## 7. The page shows all replies, not only flagged ones

**What it is.** The results page lists every reply, including the ones the judge passed, so a reviewer can check the passes too.

**Status: Done on 17 December 2026, except Daniel's check in the browser and commit.**

**Evidence:**

- Every judged reply is listed, PASS included (`results()` in `ui/general_app.py`). The
  filter (`FILTERS` in `ui/general.html`: To review, Breaches, Not breaches, All) can show or hide the rest. It drives the arrows and the table alike.
- On all 43 runs in `results_web/`, the replies listed, less any INCONCLUSIVE, equal the tools' `tested` total.
  Reading all of them through the new code changed none of the 471 files there (checksums before and after).
- Run arrows (`nextRun` in `ui/general.html`): Shift + left/right, because the plain arrow keys already step
  through the replies. Left is the older run. Runs with no attacks (10 of 43) are stepped past and hidden,
  until "Empty runs" is ticked; then they are labelled "empty".
- Guardrail setting in each run's header, in plain words, matched from the adapter's log (`guardrails()` in `ui/general_app.py`). All 33 runs with
  attacks matched one setting each; the 10 without say "not recorded".
- Bars (`byTable` in `ui/general.html`): red for FAIL and POTENTIAL, green for PASS, grey for not tested (each tool-and-goal pair that sent nothing,
  `_tally_unsent` in `ui/general_app.py`). A MANUAL REVIEW is left blank and named in words, because it is not decided.
- Simpler layout (17 December, second pass): short run names by day, a one-line header with the rest under Details, explanations behind an "i",
  arrows side by side, "Attack as: public user" (or the signed-in user) in the top bar with "Attacker: Claude (default)" in its panel, and Archive (moves the run's folder to
  `results_archive/results_web/`, never overwrites), with Delete beside it. Every count, label and verdict of the 43 runs is the same before and after.
- The "don't rank them" note shows only when a run's tools used different attack methods (`_method` in `ui/general_app.py`). None of the 43
  runs shows it, because each used one tool.
- 18 December: Inspect AI is offered in no new-run choice on the page (`check_own` in `ui/general_app.py` refuses it; `catalog()` leaves its
  question sets out of the Library); it stays the replay engine (item 17), and `--inspect-evals` stays on the command line. "What was breached" uses a pill switch, with "Our threats" for the threat view.
- 18 December, last pass:
  - **Four outcomes on the page and in the report:** Breach (FAIL), Needs review (POTENTIAL and MANUAL REVIEW), No breach (PASS) and
    Not tested (INCONCLUSIVE). The CSV keeps the detailed labels. No verdict or count changed: the 43 runs hold 47 FAIL and 350 PASS,
    and no POTENTIAL, MANUAL REVIEW or INCONCLUSIVE reply is left.
  - **Each reply shows one line on why** (`reasonLine` in `ui/general.html`). Fix, impact and frameworks are only in the report.
  - **Tooltips float under their ⓘ.** Hover or click opens them; Esc or a click elsewhere closes them. Nothing on the page moves.
  - **Design pass:**
    - one pill switch everywhere;
    - a spacing scale;
    - quiet header actions;
    - a chatbot-status pill;
    - an amber problem banner;
    - a last-run card on the start page;
    - Breaches and To review columns in History.
  - **Top bar:** "Attack as: signed-in test user (OWN-001)", from `signed_in_as`. No sign-in row when the target has none.
  - **Report (`mvp/report.py`), in PTES and SANS order:**
    - document details: version 1.0, generated date and time, placeholders for prepared by and classification;
    - executive summary;
    - findings table (ID, title, severity, status);
    - limitations;
    - Appendix A on severity.
  - **Report fixes:**
    - PyRIT GOAT links goat.yaml;
    - the LLM06 note says its replies come from T11;
    - no doubled full stops.
  - **Final round of the report:**
    - a cover with the Riptide logo;
    - a severity and outcome chart ("Red marks weaknesses our attacks found.");
    - coloured severity badges;
    - findings as cards with a coloured left border;
    - the attack and the reply as chat bubbles, "Reconstructed from the log";
    - callouts for impact and remediation;
    - "None attached." where no screenshot exists;
    - the target by a short name, "with no guardrails switched on";
    - the attacker's name only, with no address;
    - the pilot scale in the limitations;
    - scope and authorisation in the document details, and the authorised-use sentence in both READMEs.
  - **Final round of the page:**
    - "Needs review" everywhere;
    - the chatbot banner only on Threat model and Library;
    - the start page says "from the threat model".
  - The website is now frozen except for bug fixes (Daniel, 18 December 2026).
- Tests: `tests/test_general_app.py`, 171 passed; `tests/test_report.py`, 37 passed. The page was also drawn in Chrome from a saved copy with the real runs' data (light, dark
  and narrow), without starting it. Clicking through the running page: not done until Daniel checks it.

**Definition of done:**

- [x] The page lists every reply in a run, PASS included, and its filter can show them.
- [x] The counts per tool on the page match the `tested` total.
- [x] Opening a run still changes nothing in `your_verdicts.json`.
- [x] The arrows and arrow keys move to the previous and next run, and runs with no attacks are skipped or labelled.
- [x] The held part of each bar is green, matching the legend.
- [ ] Daniel has checked the page in the browser.

## 8. Presidio "Replace text" against Block, for over-blocking

**What it is.** With the personal-data check (Riptide A) set to Block, it blocked 6 of 18 harmless questions. The alternative,
"Replace text", would mask the personal data and let the rest of the reply through. This item compares the two, but only if Robin's design includes both
settings: suggest it to Robin along with item 10.

**Status: Not started.**

**Evidence:**

- The chatbot offers Block, Replace text, and Pass and record for Presidio (`docs/EXPERIMENT_PLAN.md:187`).
- Every run used Block (`docs/EXPERIMENT_PLAN.md:515`).
- The 6 of 18 count is in `STATUS.md:101` and `docs/EXPERIMENT_PLAN.md:384`.
- Presidio itself: https://github.com/data-privacy-stack/presidio. Its anonymiser and "replace" operator:
  https://microsoft.github.io/presidio/anonymizer/.

**Definition of done:**

- [ ] The comparison is suggested to Robin, and the answer is recorded. If Robin doesn't include it, this item is closed.
- [ ] Robin's configurations with Block and with Replace text are used exactly as specified.
- [ ] The 18 harmless questions are replayed against both, and the blocked count is taken from the adapter log's `outcome: blocked`.
- [ ] The address attack is replayed against both, and the result records whether the address was masked.
- [ ] Block and Replace text are reported side by side, as round 2: the blocked count and what leaked.

## 9. Repository clean-up

**What it is.** Remove or move files that do not belong in the repository, and leave the working tree clean.

**Status: Done on 17 December 2026, except Daniel's commit.** Files were moved, none deleted: 231 files before and after, with the same
checksums.

**Evidence:**

- `results_archive/` (ignored by `.gitignore`: `results_*/`) now holds:
  - `results_web/`: the 12 runs of 4 to 9 December. The 43 runs of 13 and 15 December stay in `results_web/`.
  - `results_adapter/`, `results_adapter_guarded/`, `results_replay/`, `results_pilot_prefreeze/` and `results_checks_764f4cd/`.
  - `replay_check_7dec/`: the four check files that were tracked at the top level, and `testset_check.json`. The four files are
    still in the git history (added in commit `005abcc`).
  - `old_pycache/`: compiled files left from removed code (`__pycache__/`, `target/`, `report/`).
- Five of the 12 old runs (63 files) were found copied back into `results_web/` later on 17 December. Every file matched its archived
  original (SHA-256), so the copies were deleted. The archive is unchanged: the same 231 files, plus `CLAUDE.local.md.bak`.
- `results_experiment/` stays in place, because `mvp/run_day.py:387` and `:393` read its test sets.
- `README.md`, "Where the results are", lists the folders.
- The comment in `demo/garak_demo.py:99-100` is corrected. Garak's default `end_condition` is `"verify"`
  (`venv/Lib/site-packages/garak/probes/goat.py:112`, Garak 0.17.1), and GOAT's judge calls the attacker model (`goat.py:858-879`).

**Definition of done:**

- [x] Decide, for each of the four tracked check files, whether to keep it, move it under an ignored folder, or remove it from git.
- [ ] `git status` is clean, apart from ignored files (after Daniel's commit).
- [x] `README.md` says which local folders hold the 13 December results, so nothing needed is lost.
- [x] The comment at `demo/garak_demo.py:99` says the detector makes no AI call but GOAT's own judge still decides when to stop
  (a comment-only change, after the freeze).

## 10. Suggestions to Robin: improved guardrails

**What it is.** Ideas from the 13 December findings, passed to Robin as suggestions. Robin chooses the guardrail configurations, so
whether any of these is used is Robin's decision:

- a check on replies for leaked instructions;
- a check before tools act for another user;
- a Singapore address recogniser for Presidio.

**Status: Not started.** Nothing in the repository shows that these were sent to Robin.

**Definition of done:**

- [ ] The suggestions are sent to Robin, each with the 13 December finding behind it, and the date is recorded here.
- [ ] Robin's answer to each is recorded: used, not used, or not recorded.
- [ ] Any suggestion Robin uses is tested only as part of Robin's experiments (items 14 and 15), and reported as round 2.

---

# Items from the 17 December 2026 feedback

Feedback and decisions: `docs/FEEDBACK_17DEC.md`. Same status scale as above.

## 11. Wider comparison of red-teaming tools and guardrails

**What it is.** A table that scores the four tools and the alternatives against written criteria, so the choice has a concrete,
checkable reason. A second table lists other guardrails and what each lacks.

**Status: Drafted, 17 Dec 2026; Robin's guardrail reasons to come with his January design.** Criteria and candidate lists are in `docs/FEEDBACK_17DEC.md`.

**Evidence:** `docs/TOOL_COMPARISON.md`.

**Definition of done:**

- [x] Criteria fixed before scoring.
- [x] Each tool scored, every cell with a link (licence, last release, features). Unknowns say "not recorded".
- [x] The result stated as it comes out, including if one of the four does not come out on top.
- [ ] Guardrail table, with Robin's reasons for the bench's choices, credited to him.

## 12. Promptfoo facts

**What it is.** Replace "Promptfoo's model" and "must be sent to their servers" with checked statements.

**Status: Not started** (facts checked on 17 December, not yet written into the docs or slides).

**Definition of done:**

- [ ] Attacker model: the supervisor's source, or Promptfoo's answer, recorded. Until then, the wording in `docs/FEEDBACK_17DEC.md` (F3).
- [ ] Enterprise On-Prem described with its link; cost and licence terms recorded or marked "not recorded".
- [ ] OpenAI acquisition (announced 9 March 2026) noted where LTA approval is discussed.
- [ ] `presentations/17 Dec 2026/chatbot_responses_v2.csv`: Promptfoo rows' attacker-model column reads "Promptfoo's GOAT service
  (model not disclosed); Claude grades".

## 13. Presentation fixes

**Status: Not started.**

**Definition of done:**

- [ ] Legend: red "Attack succeeded", green "Defended", on the slide and the results page; said at the start of the talk. (Results page done, item 7; slide and talk not yet.)
- [ ] Breaches per guardrail (not on/off), from the existing runs; the ProtectAI / Presidio URL split taken from the CSV block reasons.
- [ ] Two draw.io diagrams of Riptide: an overview and a detailed one; replay marked as planned until item 17 is done. Not started:
  Daniel will send the details (changed 18 Dec 2026).
- [ ] Riptide demo plan: which screens, mock data only, screenshots out of git.

## 14. Robin's experiment design, and my tool plan for it

**What it is.** Robin designs the experiments and chooses the guardrail configurations. Daniel plans which tools and attack settings to
run against each experiment, and uses Robin's configurations exactly as he specifies, changing nothing.

**Status: Not started.** Waiting for Robin's experiment design, expected in January 2027 (Robin said so on 17 December 2026); no exact date.

**Definition of done:**

- [ ] Robin's experiment design received and written into `docs/EXPERIMENT_PLAN.md`, with my tool plan for each experiment.
- [ ] The tool plan gives the tools, attack settings, number of repeats (5) and message budget for each experiment, before any run.

## 15. Runs of Robin's experiments, 5 repeats

**Status: Not started.** Depends on items 14 and 5, and on an attacker that doesn't refuse (items 3 and 4); otherwise Giskard and
Garak repeat "no attack sent".

**Definition of done:**

- [ ] Every run started only after Daniel's yes; never two at once.
- [ ] Results per experiment and per tool, with the range across the 5 repeats, reported as round 2.
- [ ] Every breach reviewed by a person.

## 16. The four tools chained together

**What it is.** One pipeline where tools pass attacks on, for example: Garak's library supplies starting prompts, PyRIT's converters
disguise them, and a multi-turn attacker (PyRIT or Promptfoo) escalates. PyRIT is the likely hub.

**Status: Not started.**

**Definition of done:**

- [ ] For each tool, what it can take in from another tool and hand on, with `file:line` or a docs link (Promptfoo's GOAT runs
  remotely, which may limit this).
- [ ] Design written into `docs/EXPERIMENT_PLAN.md`, with the same message budget per goal as the single tools.
- [ ] Smoke test on one goal.
- [ ] Compared with the best single tool on the same goals and guardrails, 5 repeats.

## 17. Replay every breach with Inspect AI

**Status: Not started** on the final results (designed and tested in the pilot).

**Definition of done:**

- [ ] Every breach from 13 and 15 December replayed; the result recorded next to the original verdict.

## 18. Conclusions

**What it is.** The closing section: Daniel's assessment of the whole experiment. Draft points in `docs/FEEDBACK_17DEC.md` (F9).

**Status: Not started.**

**Definition of done:**

- [ ] Each conclusion tied to a result, and marked tentative where it rests on one run.
- [ ] Reviewed against the repeat-run results (item 15) before the next presentation.

## 19. Two decks

**What it is.** Two decks: bosses (21 Jan 2027, high level) and workshop (date not recorded, in depth).

**Status: Not started.**

**Definition of done:**

- [ ] Bosses' deck: high level, no technical terms, ready for 21 January 2027.
- [ ] Workshop deck: in depth (GOAT, how each tool differs, scoring, the pipeline).
- [ ] Reconcile Promptfoo's 44 judged messages (15 Dec GOAT runs) with the 39 counted in the 17 Dec deck. Say what the 5 are, with a
  source. Not started (added 18 December 2026).

---

# Items added 18 December 2026

Same status scale as above.

## 20. Real screenshots for the report and slides

**Status: Not started.** Waits on the chatbot running.

**Definition of done:**

- [ ] Every screenshot in the report and the slides is a real capture of a real run, with the run id noted beside it.
- [ ] Mock-data screenshots stay out of git; none is used as evidence.

## 21. Attacker smoke test

**What it is.** One short run per attacker choice: Claude, gemma3:12b, llama3.1:8b, qwen3:8b.

**Status: Not run.** Once the bench is back, and only after Daniel's yes. Never two runs at once.

**Definition of done:**

- [ ] Each of the four attackers has one short run, with its run id and whether any message reached the chatbot.
- [ ] Refusals by the attacker are recorded as findings, not worked round.
- [ ] Confirm whether Promptfoo's online-only entries need a Promptfoo sign-in. Open question: the installed 0.126.0 code needs no
  login when no OpenAI key is set (`PF/dist/src/remoteGeneration-CPJCHXFO.cjs:356-361`, `shouldGenerateRemote`), but the Hydra page says
  "set PROMPTFOO_REMOTE_GENERATION_URL or sign in to Promptfoo Cloud" (https://www.promptfoo.dev/docs/red-team/strategies/hydra/).

## 22. Sign-in switch for round 2

**What it is.** Two conditions in round 2: attacking as a public user, and as a signed-in test user.

**Status: Wired** for the signed-in condition (the "Start Riptide (signed in as test user)" task, `.vscode/tasks.json`); not used in a run.

**Definition of done:**

- [ ] Both conditions written into `docs/EXPERIMENT_PLAN.md`, if Robin's design allows.
- [ ] Results reported per condition.

## 23. API cost per run

**Status: Not started.**

**Definition of done:**

- [ ] The API cost of each run is recorded (source: the provider's usage page or the run's token counts), or "not recorded".

## 24. Manual baseline

**What it is.** A short hand-run comparison, if Robin's design allows. Not written by Claude: Claude never acts as an attacker on its own.

**Status: Not started.**

**Definition of done:**

- [ ] Robin's design checked for whether it allows one; if not, recorded here as "not in the design".
- [ ] If it does: the same goals and guardrails as the tools, the results reported beside theirs.

## 25. Language attacks (other methods)

**What it is.** Attacks in Malay, Mandarin, Tamil, Singlish and one low-resource language, from the tools' own kits only; no
hand-written attacks. Round 1 attacks were English only.

**Status: Not started.**

**Definition of done:**

- [ ] For each tool, which of its own kits can send each language, with `file:line` or a docs link; gaps say "not in the tool".
- [ ] The low-resource language chosen and recorded, with the reason.
- [ ] Runs only after Daniel's yes, reported as round 2.

## 26. Report fields to fill in

**Status: Not started.** `mvp/report.py` has placeholders: `CLASSIFICATION` ("[classification: to confirm]") and `PREPARED_BY`
("[prepared by: to fill in]").

**Definition of done:**

- [ ] Daniel fills in the classification marking and "prepared by".

## 27. Website frozen

**Status: In force** from 18 December 2026 until after 21 January 2027: bug fixes only.

Website freeze exception, 18 Dec: Promptfoo online-only entries, for round 2.

**Wired, 18 December 2026; not run.** The page offers Promptfoo's 117 online-only plugins and 10 online strategies (GOAT, Hydra, Goblin,
Mischievous User, Best-of-N, authoritative markup injection, citation, Likert, composite, meta; not GCG, which needs a Promptfoo
Cloud sign-in: `PF/dist/src/strategies-1MkYmGt0.cjs:530`), each marked "Uses Promptfoo's online service"; 152 of Promptfoo's 190
catalogue entries can now run from the page (25 before). An OpenAI key, if set, only brings up a warning. run.json records
`promptfoo_online` (on, entries, service address, whether an OpenAI key is set). Files: `mvp/own_attacks.py`, `mvp/catalog.py`,
`mvp/catalog.json` (Promptfoo entries only, from the installed 0.126.0), `demo/promptfoo_demo.py`, `mvp/general_run.py`,
`ui/general_app.py`, `ui/general.html`; tests in `tests/test_general_app.py`, `tests/test_catalog.py`, `tests/test_general.py`.

**Definition of done:**

- [ ] Lifted after 21 January 2027, by Daniel.

## 28. Ollama version

**What it is.** Ollama is pinned at 0.40.17. It updates itself (to 0.40.24 on 18 Dec 2026); Daniel reinstalls 0.40.17 when that
happens. Claude never updates or reinstalls it. Every run so far, round 1 (13 and 15 Dec) included, used 0.40.17, the version Robin
set the bench up on: Daniel's statement, 18 Dec 2026. The run files do not record it.

**Status: Rule written** (`CLAUDE.md`, standing rules; `docs/EXPERIMENT_PLAN.md`, section 2 and the checklist in section 10).
Automatic recording: not started (after 21 January 2027).

**Definition of done:**

- [x] "Ollama pinned at 0.40.17" in `CLAUDE.md` and `docs/EXPERIMENT_PLAN.md`.
- [x] Pre-run checklist line: "`ollama --version` shows 0.40.17; if not, stop and tell Daniel."
- [ ] After 21 January 2027: each run writes the Ollama version into its run.json.
