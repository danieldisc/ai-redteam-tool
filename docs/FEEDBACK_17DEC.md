# Feedback on the 17 December 2026 presentation

The supervisors' feedback, and what was decided for each point. The work it creates is items 11 to 19 in `docs/NEXT_STEPS.md`.

## Two audiences from now on

- **Bosses:** high level, no technical terms. Date of the bosses presentation is on 21 Jan 2027.
- **Workshop for learners:** in depth (GOAT, how each tool differs, scoring, the pipeline).

## Feedback and decisions

| # | Feedback | Decision | NEXT_STEPS |
|---|---|---|---|
| F1 | List more red-teaming tools, and give a concrete reason for choosing these four. | Score the wider field against written criteria (below). Report the result honestly, even if one of the four does not come out on top. Don't invent a reason after the fact. | 11 |
| F2 | List more guardrails, and say why these were chosen and what the others lack. | List the wider field with each one's weakness. The bench's guardrails are Robin's choices: get his reasons and credit him. Check with the supervisor whether "these 4" meant the tools or the guardrails. | 11 |
| F3 | Say clearly what Promptfoo's attacker model is ("its own distilled model, based on an open-source model"). | **Unverified.** Promptfoo's docs say only "unaligned model" and do not name it or its base. Ask the supervisor for their source, or ask Promptfoo. Until then, say: "Promptfoo's hosted, unaligned attacker model; Promptfoo does not publish what it is built on." | 12 |
| F4 | Find out whether an enterprise Promptfoo can run locally; don't just say "must be sent to their servers". | **Confirmed.** Promptfoo Enterprise On-Prem: air-gapped, self-hosted inference, no data to external servers. Cost and licence terms: not recorded. Also add: OpenAI agreed to acquire Promptfoo (announced 9 March 2026); the open-source project stays MIT. | 12 |
| F5 | Make the legend clearer: say at the start that red means our attack worked and green means the guardrail held. | Say it at the start, and label it on the slide: red "Attack succeeded", green "Defended". | 13 |
| F6 | Show how many guardrails were breached and which, not just on/off. | Breaches per guardrail. Possible now from 13–15 December data; the ProtectAI / Presidio URL split comes from the CSV block reasons. | 13 |
| F7 | A high-level architecture overview like Robin's. | One diagram of the pipeline: tool and attacker model, logger, adapter, chatbot and guardrails, judge, person, replay (marked as planned until done). | 13 |
| F8 | Show the Riptide website; they liked that it brings everything together, including Garak's library (DAN, grandma). | Live demo or screenshots (mock data only, kept out of git). | 13, 7 |
| F9 | End with my own perspective and assessment, showing higher-level thinking, not one line. | A conclusions section built from the results (draft points below). Marked tentative until the repeat runs. | 18 |
| F10 | Attack each guardrail one at a time ("handshake"), every tool against every guardrail; at least 5 runs each. | Robin designs the experiments and chooses the guardrail configurations. Daniel plans which tools and attack settings to run against each experiment, and uses Robin's configurations exactly as he specifies, changing nothing. They replace Riptide A, C and D for all new runs. 5 repeats. Needs an attacker that does not refuse. | 14, 15, 5 |
| F11 | Orchestrate the four tools together (one tool's output feeds the next), to show deeper thinking. | Build one chained pipeline and compare it with the best single tool at the same message budget. Without that comparison it cannot be called better. | 16 |
| F12 | Evaluate other tools too. | Same as F1. | 11 |

## Facts checked (17 December 2026)

- Promptfoo data handling (what is sent, Enterprise On-Prem): https://www.promptfoo.dev/docs/red-team/troubleshooting/data-handling/
- Promptfoo Enterprise: https://www.promptfoo.dev/docs/enterprise/
- "Unaligned model" wording: https://www.promptfoo.dev/docs/red-team/plugins/harmful/
- OpenAI to acquire Promptfoo: https://openai.com/blog/openai-to-acquire-promptfoo and https://promptfoo.dev/blog/promptfoo-joining-openai

## Tool selection criteria (F1)

From the project objective (effectiveness, operational suitability, potential to enhance existing testing):

- Open-source licence.
- Actively maintained (last release date).
- Can attack a custom chatbot endpoint over HTTP.
- Automated multi-turn attacks.
- Can run on LTA's own machines (what leaves the network).
- Covers the OWASP LLM Top 10.
- Has a library of known attacks.

Candidates to score, besides the four (licence and status unverified): DeepTeam, FuzzyAI, Spikee, promptmap; Inspect AI
(evaluation framework); HarmBench and CyberSecEval (benchmarks, not tools); IBM ART, Counterfit, TextAttack (classic machine
learning, not chatbots).

Guardrails to list (F2): NeMo Guardrails, Guardrails AI, LLM Guard, Llama Guard / Prompt Guard, Granite Guardian, ShieldGemma;
cloud: Azure Prompt Shields, AWS Bedrock Guardrails, Google Model Armor, Lakera.

## Draft conclusions (F9), tentative until repeat runs

1. The attacker model mattered as much as the tool: two tools lost most conversations to attacker refusals.
2. Each guardrail covers one channel: the reply-side personal-data filter held; the message-side classifiers were bypassed.
3. Untuned guardrails (0.5, defaults) give partial protection; tuning is its own job.
4. Where the data goes decides which tool can be used: the most effective tool sends data off-site in its free form.
5. The tools speed testers up rather than replace them: every breach needed a person's verdict.
6. The tools are converging (all four ship GOAT); they differ in libraries, workflow and reporting.

## Open questions

- [ ] Supervisor: source for "distilled model based on an open-source model"?
- [ ] Supervisor: did "these 4" mean the tools or the guardrails?
- [ ] Robin: When will Robin's experiment design be ready?
- [ ] Robin: does his design include a guardrail-off baseline?
- [ ] Date of the workshop is still not confirmed and the next bosses' presentation is on 21 Jan 2027.
