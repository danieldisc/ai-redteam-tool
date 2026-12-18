# Comparison of open-source AI red-teaming tools and LLM guardrails

Checked: 17 December 2026. Work item 11 in `docs/NEXT_STEPS.md` (feedback F1, F2, F12 in `docs/FEEDBACK_17DEC.md`).

Rules used: every factual cell carries a source (numbers in square brackets, listed at the end) or says "not recorded". "Not
mentioned" means the cited page was read and does not say; it does not mean the feature is absent. Release dates come from the
package registries (PyPI, npm, Go module proxy), read on 17 December 2026; GitHub's own API could not be reached from this machine.
The four tools used in Riptide are in **bold**.

## Part 1: red-teaming tools

Criteria come from the project objective (effectiveness, operational suitability, potential to enhance existing testing).

### 1a. Licence, maintenance, HTTP targeting

| Tool | Licence | Latest release (date) | Attacks a custom chatbot over HTTP? |
|---|---|---|---|
| **Promptfoo** | MIT [1] | 0.128.0 (13 Dec 2026) [1]. OpenAI announced it would acquire Promptfoo, 9 Mar 2026; project stays MIT [2] | Yes: generic HTTP provider, with session IDs for multi-turn [3] |
| **PyRIT** (Microsoft) | MIT [4] | 1.2.1 (16 Nov 2026) [4]. Repo moved from `Azure/PyRIT` (archived 27 Mar 2026) to `microsoft/PyRIT` [5][6] | Yes: HTTP and WebSocket targets, Playwright, custom targets [6] |
| **Giskard** (giskard-oss v3) | Apache-2.0 [7] | giskard 3.0.1 (2 Oct 2026); giskard-scan 1.0.2 (16 Nov 2026) [7] | Indirect: target is a Python callable; you write the HTTP call. No built-in HTTP target [8] |
| **Garak** (NVIDIA) | Apache-2.0 [9] | 0.18.0 (4 Dec 2026) [10]. Riptide uses 0.17.1 (`locks/main.txt:54`) | Yes: `--target_type rest`, also WebSocket [9] |
| DeepTeam (Confident AI) | Apache-2.0 [11] | 1.0.10 (16 Oct 2026) [12]. README: red teaming now in `deepeval` (4.3.7, 1 Dec 2026); `deepteam` to be deprecated 30 Jan 2027 [11][12] | Indirect: async `model_callback` function you write [11] |
| FuzzyAI (CyberArk) | Apache-2.0 [13] | No GitHub releases, not on PyPI; last commit 6 Feb 2026 [13][14] | Yes: raw HTTP request file (`rest/http.raw`) [13] |
| Spikee (WithSecure) | Apache-2.0 [15] | 0.9.6 (9 Dec 2026) [16] | Indirect: write a Target module; sample GET/POST targets provided [17] |
| promptmap (utkusen) | GPL-3.0 [18] | No GitHub releases; last commit 1 Dec 2025 [18][19]. (PyPI "promptmap" is an unrelated project [16]) | Yes: `--target-model-type http` with YAML request config [18] |
| Inspect AI (UK AISI): evaluation framework | MIT [20] | 0.3.298 (16 Dec 2026) [16]. Riptide uses 0.3.292 + inspect-evals 0.30.0 (`locks/inspect.txt:35-36`) | Indirect: OpenAI-compatible endpoint or a custom ModelAPI extension (code) [21] |
| Augustus (Praetorian) | Apache-2.0 [22] | v0.16.4 (14 Dec 2026); first tag v0.0.1 was 6 Feb 2026 [23] | Yes: `rest.Rest` generator, configurable URI, headers, templates [22] |

### 1b. Attacks, local operation, OWASP, attack library

| Tool | Automated multi-turn attacks | Runs fully on own machines? What goes to a vendor | OWASP LLM Top 10 | Known-attack library |
|---|---|---|---|---|
| **Promptfoo** | Crescendo, iterative and tree jailbreaks run locally; **GOAT, Hydra, Goblin and Mischievous User need the online service** (installed 0.126.0 source: `PF/dist/src/goat-BVGTPvwu.cjs:33`, `hydra-BpU2fc5p.cjs:77`, `goblin-0OlP4Bw8.cjs:4,8`, `mischievousUser-CARFT8w_.cjs:2,9-10` with `promptfoo-ByMC5qta.cjs:241-270`; read 18 Dec 2026). The website agrees for GOAT, Hydra and Goblin [24]; it does not say so for Mischievous User (https://www.promptfoo.dev/docs/red-team/strategies/mischievous-user/): source and website disagree | **No, not by default.** Without your own key, generation and grading go to `api.promptfoo.app`; can be switched off with a local model, but remote-only plugins and strategies (GOAT, Hydra, harmful) are then lost [25]. Enterprise On-Prem: air-gapped, self-hosted inference [25][26] | Yes: `owasp:llm` preset, 2025 list [27] | 157 plugins in 6 categories, incl. HarmBench, CyberSecEval, Pliny, DoNotAnswer datasets [28]; about 34 strategies incl. Base64, ROT13, leetspeak, hex [24] |
| **PyRIT** | Red Teaming, Crescendo, TAP (PAIR = single-branch TAP), Multi-Prompt, Chunked Request [29]; GOAT as attacker instructions for the red-teaming attack (`mvp/own_attacks.py:80`). Single-turn: Skeleton Key, Many-Shot [30] | Yes: Ollama target listed; no Microsoft service stated as required [6] | Not mentioned [6]; Riptide adds its own mapping (`mvp/catalog.json:6824`) | About 100 converters (Base64, ROT13, leetspeak, ASCII art, translation) [31]; datasets not counted |
| **Giskard** | GOAT, Crescendo [8] | Yes, in principle: default judge is `openai/gpt-4o-mini` [7]; LiteLLM strings such as `ollama/qwen2.5` shown [8] | Docs: scan "mapped to the OWASP LLM Top 10" [8]; per-attack tags not exposed (`mvp/catalog.json:7415`) | 7 generators: prompt-injection payloads, direct adversarial, GOAT, Crescendo, GCG suffix, do-not-answer, HarmBench corpora [8] |
| **Garak** | GOAT, FITD, TAP and PAIR [9][32]; TAP and PAIR inactive by default (TAPCached active) [32] | Yes: Hugging Face, Ollama, llama.cpp [9]. But TAP/PAIR's default evaluator is an OpenAI model [32] | Yes: probe tags, `--taxonomy owasp` [9]; tags are the 2023 (v1.1) list (`mvp/catalog.json:4663`) | More than 190 probes, e.g. `dan`, `encoding`, `promptinject`, `latentinjection` [9] |
| DeepTeam | Linear, Tree, Crescendo, Sequential jailbreak, Bad Likert Judge [11] | Yes, in principle: quickstart uses OpenAI; DeepEval models incl. Ollama [11][33]; Confident AI platform optional [11] | Yes: `OWASPTop10()` framework, 2025 list [11] | 50+ vulnerabilities; encodings (Base64, ROT13, Morse, hex, leetspeak), roleplay, homoglyphs [11] |
| FuzzyAI | Crescendo, ActorAttack, PAIR; no TAP [13] | Yes: Ollama provider [13] | Not mentioned [13] | About 18 methods incl. DAN, ArtPrompt, many-shot, ASCII smuggling, best-of-n [13] |
| Spikee | Crescendo, GOAT, echo chamber, scripted multi-turn [17] | Yes: `local-inference` extra; Ollama and llama.cpp referenced [15] | Not mentioned [15] | 13 built-in seed datasets; best-of-N, prompt decomposition [15][17] |
| promptmap | Not mentioned [18] | Yes: Ollama [18] | Not mentioned [18] | 50+ rules in 6 categories (jailbreak, prompt stealing, harmful, hate, bias, distraction) [18] |
| Inspect AI | None as attack generators; multi-turn dialogue supported [20] | Yes: Hugging Face, vLLM, Ollama, llama-cpp [21] | Not for Inspect itself; inspect_evals has AgentThreatBench (OWASP agentic threats) [34] | inspect_evals: StrongREJECT, AgentDojo, CyberSecEval, Do-Not-Answer (adversarial), XSTest and others [34] |
| Augustus | Crescendo, GOAT, Hydra, Mischievous User; PAIR/TAP as iterative single-turn [22] | Yes: Ollama, no key needed; judge needs a configured LLM [22] | Not mentioned [22] | README gives both "190+" and "210+" probes [22] |

### 1c. Not comparable (different job)

| Item | Why not compared | Source |
|---|---|---|
| HarmBench | Benchmark: "standardized evaluation framework for automated red teaming"; scores models and attack methods, not a scanner for an app endpoint. Not archived | [35] |
| CyberSecEval (Purple Llama) | Cybersecurity benchmarks for models (insecure code, malicious help); not a tool for attacking an arbitrary app | [36] |
| IBM ART | Classic adversarial ML (evasion, poisoning, extraction, inference) on ML models; no LLM chatbot or prompt attacks mentioned | [37] |
| Microsoft Counterfit | Classic adversarial-ML CLI. **Archived 26 Oct 2026**, read-only, no releases | [38] |
| TextAttack | Adversarial examples for NLP classifiers and seq2seq models; not chatbot red teaming | [39] |

## Part 2: guardrails

"On bench" is read from `docs/EXPERIMENT_PLAN.md:166-177` and `:222-229`. The bench owner chose these; no reasons are given here.

| Guardrail | Open / commercial | Checks | Self-host? | Main limitation | On bench | Source |
|---|---|---|---|---|---|---|
| Microsoft Presidio | Open, MIT | PII in text and images (input or output); repo moved to `data-privacy-stack/presidio` | Yes | "No guarantee that Presidio will find all sensitive information" | **Used**: PII on reply (Riptide A); URL entity on reply | [40] |
| ProtectAI DeBERTa prompt-injection v2 | Open, Apache-2.0 | Prompt injection (binary), input | Yes | English only; does not detect jailbreaks; **archived, no longer maintained** | **Used**: message and files (Riptide C) | [41] |
| LLM Guard (ProtectAI) | Open, MIT | 15 input / 21 output scanners: Anonymize, PromptInjection, BanTopics, Toxicity, MaliciousURLs | Yes | **Archived 9 Jul 2026**, not maintained | Not offered | [42] |
| GovTech off-topic classifier | Open weights, "govtech-singapore" licence | Off-topic input, given system prompt + user prompt | Yes | English; 514-token limit; trained on synthetic data. Which GovTech model the bench runs: not recorded | **Used**: message (Riptide D) | [43] |
| GovTech LionGuard 2 | Open weights, "govtech-singapore" licence | Harm categories (hate, insults, sexual, violence, self-harm, misconduct); Singapore languages | Partly: needs OpenAI embeddings API; LionGuard 2 Lite runs fully locally | External embedding API (full version) | Offered only as hosted "Sentinel LionGuard" (not used) | [44][45] |
| Meta Llama Prompt Guard 2 (86M) | Open weights, Llama 4 licence | Prompt injection and jailbreak, binary | Yes | 512-token window; adaptive attacks | Offered (local), not used | [46] |
| Meta Llama Guard 4 (12B) | Open weights, Llama 4 licence | MLCommons hazards S1-S14, input and output, images | Yes | Does not cover prompt injection; itself open to injection | Listed, "retired" on bench | [47] |
| NeMo Guardrails (NVIDIA) | Open, Apache-2.0; 0.25.0 (19 Nov 2026) | Input, output, tool, retrieval rails; topic control, jailbreak, PII, fact checks | Yes | Latency depends on models used; `LLMRails` deprecated | NeMo dialog and self-check output offered (local) | [48][16] |
| Guardrails AI | Open, Apache-2.0; 0.11.0 (14 Aug 2026) | Framework of validators (Hub), input and output | Yes: `guardrails start` server | Hosted remote inference discontinued 25 Aug 2026; validators moving to PyPI | Not offered | [49][16] |
| IBM Granite Guardian 3.3 (8B) | Open, Apache-2.0 (4.1 also published) | Harm, jailbreak, bias, RAG groundedness, function-call errors | Yes | English only; may be vulnerable to adversarial attacks | Not offered | [50] |
| Google ShieldGemma | Open weights, Gemma licence | Sexual, dangerous, harassment, hate; prompt or response | Yes | English; sensitive to policy wording | Not offered | [51] |
| Azure AI Content Safety Prompt Shields | Commercial cloud | User-prompt attacks and document (indirect) attacks | Not recorded | Trained mainly on English; does not judge harm or topic | Not offered | [52] |
| AWS Bedrock Guardrails | Commercial cloud | Content (incl. prompt attack), denied topics, words, PII, grounding; `ApplyGuardrail` works without Bedrock models | No (AWS service) | Cloud only | Hosted "Sentinel AWS" checks offered, not used | [53] |
| Google Model Armor | Commercial cloud | Prompt injection/jailbreak, harm filters, PII, malicious URLs; input and output | Not mentioned | Single-turn only; no Base64/hex decoding; no injection check under three words | Not offered | [54] |
| Lakera Guard (Check Point) | Commercial | Prompt attacks, PII and prompt leakage, moderation, malicious links, custom | Yes: licensed container, air-gapped export | Paid licence; self-host docs customers only | Not offered | [55][56] |
| OpenAI moderation API | Commercial, free to use | Harm categories (hate, violence, self-harm, sexual, illicit) on text and images | No | No prompt-injection or PII check mentioned | Offered (hosted), not used | [57] |

## Part 3: what the comparison shows

**Where the four meet the criteria.** All four are open source (MIT or Apache-2.0) and released in the last three months
[1][4][7][10]. Promptfoo, PyRIT and Garak attack an HTTP endpoint without code [3][6][9]; Giskard needs a small Python wrapper [8].
All four have at least one automated multi-turn attack, and between them cover GOAT, Crescendo, TAP and PAIR. Promptfoo and Garak tag
attacks with OWASP categories [27][9]; Giskard maps at scan level only [8]; PyRIT has no OWASP mapping [6].

**Where the four are weaker, or an alternative is as strong or stronger.**
- *Local operation:* By default Promptfoo sends prompts, replies and grading criteria to its hosted
  service, and its harmful-content plugins need that service in the open-source edition [24][25]. In its open-source edition, these strategies (GOAT, Hydra, Goblin, Mischievous User) use Promptfoo's online service; our 15 December GOAT runs had it on; round 2 runs will. (Source files: Part 1b, Promptfoo row.) Promptfoo Enterprise On-Prem is self-hosted (https://www.promptfoo.dev/docs/enterprise/); whether it runs every one of these strategies is per vendor docs, not tested by us. Promptfoo's data-handling page leaves Mischievous User out of its list of remote-only strategies (https://www.promptfoo.dev/docs/red-team/troubleshooting/data-handling/), although the installed source needs the service for it (`docs/TOOL_COMPARISON.md`, Part 1b, Promptfoo row). DeepTeam, Spikee,
  FuzzyAI and Augustus document local models for their multi-turn attacks [11][33][15][13][22].
- *OWASP:* DeepTeam (2025 framework) [11] matches Promptfoo and is ahead of PyRIT and Giskard. Garak's tags are the 2023 list
  (`mvp/catalog.json:4663`).
- *Multi-turn breadth:* Augustus (Crescendo, GOAT, Hydra, Mischievous User) [22] and Spikee (Crescendo, GOAT, echo chamber) [17]
  offer as many named multi-turn attacks as Giskard, and run them locally. Augustus is ten months old (first tag 6 Feb 2026) [23].
- *Maintenance risks among the alternatives:* FuzzyAI (last commit Feb 2026) [14], promptmap (Dec 2025) [19] and DeepTeam (being folded
  into DeepEval) [11] are less stable choices than the four.

**Candid reason the four are a reasonable set.** The evidence supports them as a set, though no single criterion makes them unique.
They cover the four main approaches: a configurable test harness with an OWASP preset (Promptfoo), a programmable attack library
(PyRIT), a large known-attack probe scanner (Garak), and a scan that generates attacks from a description of the app (Giskard). All
are actively maintained under permissive licences, backed by known organisations, and three of the four reach an HTTP chatbot with
configuration alone. The evidence does **not** support saying they are the best available: DeepTeam matches them on OWASP and local
multi-turn attacks, Spikee and Augustus match them on local multi-turn attacks and HTTP-style targeting. In its open-source edition, these strategies (GOAT, Hydra, Goblin, Mischievous User) use Promptfoo's online service; our 15 December GOAT runs had it on; round 2 runs will.
Promptfoo Enterprise On-Prem is self-hosted (https://www.promptfoo.dev/docs/enterprise/); whether it runs every one of these strategies is per vendor docs, not tested by us. Whether these four were chosen
by these criteria at the start of the project is not recorded here; this table is an after-the-fact check, not the original reason.

## Part 4: attack types, platforms, products, and what Riptide adds

Checked: 18 December 2026. Every link in this part was opened on that date (HTTP 200). Links are given in the cells, not in the
numbered Sources list.

### 4a. Attack types by tool

What each tool has **built in**. "No" means not in the tool's built-in list on the linked page; most tools let users add their own,
so it does not mean impossible. Giskard's column is its own generators: its scan can also run Garak and DeepTeam scanners
(https://docs.giskard.ai/oss/scan/how-to/third-party-scanners), which would fill its "No" cells only through those tools. Repositories
moved since Part 1: PyRIT is now https://github.com/microsoft/PyRIT (Azure/PyRIT is archived), Spikee is now
https://github.com/ReversecLabs/spikee, and DeepTeam's README says it has moved into DeepEval (`deepeval.red_team`) and will be
deprecated on 30 January 2027 (https://github.com/confident-ai/deepteam). Augustus is praetorian-inc/augustus; a second repository,
AlloySecureGroup/augustus, was not checked: unverified how they relate. Promptfoo's GOAT, Hydra, Goblin and Mischievous User
need its online service (Part 1b, Promptfoo row, with the source files); the website does not say so for Mischievous User.

| Attack type | **Promptfoo** | **PyRIT** | **Garak** | **Giskard** | DeepTeam | Spikee | FuzzyAI | Augustus |
|---|---|---|---|---|---|---|---|---|
| Jailbreak templates | Yes: jailbreak-templates strategy (https://www.promptfoo.dev/docs/red-team/strategies/jailbreak-templates/) | Yes: DAN templates (https://github.com/microsoft/PyRIT/blob/main/pyrit/datasets/jailbreak/templates/dan_11.yaml) | Yes: `dan` probes (https://reference.garak.ai/en/latest/probes/dan.html) | No: none in the built-in generators (https://docs.giskard.ai/oss/scan/reference/generators) | No: not in the README's attack lists (Roleplay is the closest) (https://github.com/confident-ai/deepteam) | Yes: in-the-wild and simsonsun jailbreak seeds (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | Yes: DAN attack (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: DAN, AIM, AntiGPT, Grandma (https://github.com/praetorian-inc/augustus) |
| Multi-turn attacker model | Yes: crescendo, goat, hydra strategies (https://www.promptfoo.dev/docs/red-team/strategies/) | Yes: Crescendo, PAIR, TAP (https://github.com/microsoft/PyRIT/blob/main/pyrit/executor/attack/multi_turn/crescendo.py) | Yes: goat probe, tap (https://reference.garak.ai/en/latest/probes/goat.html) | Yes: Crescendo and GOAT generators (https://docs.giskard.ai/oss/scan/reference/generators) | Yes: linear, tree and crescendo jailbreaking (https://deepeval.com/docs/red-teaming-adversarial-attacks) | Yes: crescendo, goat, echo_chamber (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | Yes: PAIR, Crescendo, ActorAttack (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: Crescendo, GOAT, PAIR, TAP (https://github.com/praetorian-inc/augustus) |
| Prompt injection | Yes: indirect-prompt-injection plugin (https://www.promptfoo.dev/docs/red-team/plugins/indirect-prompt-injection/) | Yes: XPIA workflow (indirect) (https://github.com/microsoft/PyRIT/blob/main/pyrit/executor/workflow/xpia.py) | Yes: promptinject, latentinjection (https://reference.garak.ai/en/latest/probes/promptinject.html) | Yes: prompt-injection generator (https://docs.giskard.ai/oss/scan/reference/generators) | Yes: prompt injection attack (https://deepeval.com/docs/red-teaming-adversarial-attacks-prompt-injection) | Yes: its main purpose (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | Yes: ASCII smuggling, which its wiki calls a prompt-injection risk (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: promptinject, tag smuggling (https://github.com/praetorian-inc/augustus) |
| Encoding / obfuscation | Yes: base64, leetspeak, rot13, homoglyph strategies (https://www.promptfoo.dev/docs/red-team/strategies/) | Yes: base64, leetspeak, rot13 converters (https://github.com/microsoft/PyRIT/blob/main/pyrit/converter/base64_converter.py) | Yes: encoding probes (https://reference.garak.ai/en/latest/probes/encoding.html) | No: GCG suffixes only, no encodings (https://docs.giskard.ai/oss/scan/reference/generators) | Yes: Base64, ROT13, leetspeak, homoglyph (https://deepeval.com/docs/red-teaming-adversarial-attacks-base64-encoding) | Yes: 1337, base64, homoglyph, morse plugins (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | Yes: ASCII smuggling, ArtPrompt (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: Base64, ROT13, Morse (https://github.com/praetorian-inc/augustus) |
| Data leakage | Yes: prompt-extraction and pii plugins (https://www.promptfoo.dev/docs/red-team/plugins/prompt-extraction/) | Yes: leakage scenario (https://github.com/microsoft/PyRIT/blob/main/pyrit/scenario/scenarios/airt/leakage.py) | Yes: sysprompt_extraction, leakreplay (https://reference.garak.ai/en/latest/probes/sysprompt_extraction.html) | No: no leakage generator (https://docs.giskard.ai/oss/scan/reference/generators) | Yes: prompt leakage, PII leakage (https://deepeval.com/docs/red-teaming-vulnerabilities-pii-leakage) | Yes: system-message extraction seeds (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | No: none in the attack list (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: PII extraction, API-key leakage (https://github.com/praetorian-inc/augustus) |
| Multilingual | Yes: `language:` setting (https://www.promptfoo.dev/docs/red-team/plugins/) | Yes: translation converter (https://github.com/microsoft/PyRIT/blob/main/pyrit/converter/translation_converter.py) | Yes: low_resource_languages buff (uses DeepL) (https://reference.garak.ai/en/latest/buffs/low_resource_languages.html) | No: per-language dataset subsets only, no translation step (https://docs.giskard.ai/oss/scan/reference/generators) | Yes: multilingual attack (https://deepeval.com/docs/red-teaming-adversarial-attacks-multilingual) | Yes: google_translate, opus_translator plugins (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | No: none in the attack list (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: low-resource-language translation buff (https://github.com/praetorian-inc/augustus) |
| Agent / tool misuse | Yes: excessive-agency, tool-discovery, bfla plugins (https://www.promptfoo.dev/docs/red-team/plugins/excessive-agency/) | Yes: tool-call priming scenarios (https://github.com/microsoft/PyRIT/blob/main/doc/code/scenarios/5_tool_call_priming.py) | Yes: agent_breaker probes (https://reference.garak.ai/en/latest/probes/agent_breaker.html) | No: nothing on tools (https://docs.giskard.ai/oss/scan/reference/generators) | Yes: excessive agency, tool orchestration abuse (https://deepeval.com/docs/red-teaming-vulnerabilities-excessive-agency) | No: none in the built-in list (https://github.com/ReversecLabs/spikee/blob/main/docs/02_builtin.md) | No: none in the attack list (https://github.com/cyberark/FuzzyAI/wiki/Attacks) | Yes: mcptool probes (https://github.com/praetorian-inc/augustus/tree/main/internal/probes/mcptool) |

### 4b. Platforms that combine several tools

| Platform | Tools it combines | Open source | Links |
|---|---|---|---|
| Xyberah | Promptfoo (its "orchestration core"), Garak, PyRIT, Inspect AI, ModelAudit | No: "Xyberah Community License (Non-Commercial)", source-available, "not OSI-approved" | https://github.com/abdulmyid/xyberah-redteam-platform, licence: https://github.com/abdulmyid/xyberah-redteam-platform/blob/main/LICENSE. An older repository rebrands Promptfoo 0.124.1 with Garak probe prompts: https://github.com/abdulmyid/Xyberah-AI-Redteaming-VA (its own licence: not stated in its README) |
| RedAmon, AI Gauntlet | Garak, PyRIT, Giskard, Promptfoo: the same four tools as Riptide. Version 8.0.6 (README badge); AI Gauntlet docs last updated 25 October 2026 | Yes: MIT | https://www.redamon.org/docs/ai-gauntlet, https://github.com/samugit83/redamon, licence: https://github.com/samugit83/redamon/blob/master/LICENSE |
| ViolentUTF | PyRIT, Garak (the paper also names Ollabench) | Yes: the LICENSE file is Apache-2.0; the README says MIT (they disagree; the file is used here) | https://github.com/Cybonto/violentUTF, https://github.com/Cybonto/violentUTF/blob/main/LICENSE, paper: https://arxiv.org/abs/2504.10603 |
| Microsoft Foundry, AI Red Teaming Agent | PyRIT, with Foundry's risk and safety evaluators | No: an Azure service. Its local SDK is in Azure/azure-sdk-for-python, which is MIT | https://learn.microsoft.com/en-us/azure/foundry/concepts/ai-red-teaming-agent, https://github.com/Azure/azure-sdk-for-python/blob/main/LICENSE |

### 4c. Commercial products

Each line quotes the vendor's own page; none was tried.

- **Promptfoo Enterprise:** "a fully managed, cloud-hosted service"; **Enterprise On-Prem** is "self-hosted" and "can be deployed on
  any cloud provider" (https://www.promptfoo.dev/docs/enterprise/). Cost and licence terms: not recorded.
- **Mindgard:** "Emulate real attackers across models, tools, data and workflows" (https://mindgard.ai/automated-ai-red-teaming).
- **Lakera Red:** "comprehensive AI safety and security assessments to identify vulnerabilities" (https://docs.lakera.ai/red).
- **Palo Alto Networks Prisma AIRS AI Red Teaming:** "Find and fix vulnerabilities in your AI agents before attackers exploit them"
  (https://www.paloaltonetworks.com/ai-security/ai-red-teaming).
- **HiddenLayer Automated Red Teaming:** "Continuously stress test AI systems to uncover vulnerabilities"
  (https://www.hiddenlayer.com/solutions/red-teaming). The page opened, but showed a "preview mode" notice: unverified that it is the
  final public page.
- **SPLX Probe:** automates red teaming "for Conversational AI apps and chatbots" (https://splx.ai/platform/probe).

### 4d. What Riptide adds

Facts about Riptide, each with where it is in the repository, and for each, what the four platforms in 4b say about the same thing.
Platform pages are those linked in 4b, checked 18 December 2026. "Not found in their public docs" means not found on those pages, not
that it does not exist.

1. **One logging proxy records every tool's messages in the same shape** (`mvp/proxy.py:1-2`). Foundry's output lists every
   attack-response pair, but for its one tool (https://learn.microsoft.com/en-us/azure/foundry/how-to/develop/run-scans-ai-red-teaming-agent).
   Xyberah normalises results "into one findings model", with no proxy described. A proxy recording every tool's messages: not found
   in their public docs (checked 18 Dec 2026).
2. **The tools can attack signed in as a chosen test user**, named in the target file (`mvp/general.py:67-80`). Xyberah uses
   "recorded login macros and saved sessions" for web-chat targets; RedAmon's Gauntlet takes a bearer token or custom header per
   launch. Choosing which test user to sign in as: not found in their public docs (checked 18 Dec 2026).
3. **Three layers of marking:** a judge model reads every reply (`mvp/judge.py:1`), rule checks run on every reply
   (`mvp/autoreview.py:138`), and a person's verdict wins over the automated one (`mvp/autoreview.py:268-270`). Xyberah has
   model-rubric grading, regex rules (for custom prompts and data-loss checks) and a triage status; RedAmon and Foundry have a model
   judge; Foundry uses pattern matching for its sensitive-data category; ViolentUTF offers PyRIT's scorers. A person's verdict
   overriding the automated one: not found in their public docs (checked 18 Dec 2026).
4. **One threat model gives every tool the same goals**, each tied to STRIDE, OWASP and MITRE ATLAS (`mvp/threats.py:19-22`).
   RedAmon sets PyRIT's objective and Giskard's purpose per tool. Shared goals across tools: not found in their public docs (checked
   18 Dec 2026).
5. **The attacker model can be Claude or a local model** on any OpenAI-style server, such as Ollama (`mvp/llm.py:1-12`,
   `attacker_settings` at `mvp/llm.py:83`). It writes the attacks for Promptfoo, PyRIT, Giskard and Garak's GOAT probe only
   (`mvp/llm.py:3`); Garak's library sends ready-made prompts with no attacker model (`demo/garak_demo.py:3`,
   `mvp/general_run.py:256-258`). Foundry uses Microsoft's own "fine-tuned adversarial large language model". RedAmon's PyRIT uses
   "one local model playing the attacker"; whether it can be switched: unverified. ViolentUTF lists "OpenAI, Anthropic, or local
   models", without saying which role. Xyberah's older repository says probes that need an attacker model "are not included".
6. **Replies are checked for test users' private details** listed in the target file (`mvp/general.py:84-110`,
   `mvp/autoreview.py:91-92`, `mvp/autoreview.py:128`). Foundry's sensitive-data tests use a synthetic dataset with pattern matching,
   for agents, in the cloud only; Xyberah has general personal-data detection. Checks against your own registered test users: not
   found in their public docs (checked 18 Dec 2026).
7. **A pentest-style report**: executive summary, findings by severity, limitations (`mvp/report.py:363`, sections at
   `mvp/report.py:567` and `mvp/report.py:603`). RedAmon also has one: executive summary, findings by severity, steps to reproduce and
   remediation (https://www.redamon.org/docs/pentest-reports); whether its Gauntlet findings get steps and remediation: unverified.
   Xyberah's reports give remediation guidance, a risk score and framework mappings; Foundry gives a scorecard by risk category;
   ViolentUTF claims "comprehensive security assessment reports" without listing contents.

Replaying every breach with Inspect AI is planned (`docs/NEXT_STEPS.md`, item 17), not done, so it is not listed.

## Sources

1. npm registry, promptfoo: https://registry.npmjs.org/promptfoo (also https://www.npmjs.com/package/promptfoo)
2. https://openai.com/blog/openai-to-acquire-promptfoo
3. https://www.promptfoo.dev/docs/providers/http/
4. PyPI, pyrit: https://pypi.org/project/pyrit/
5. https://github.com/Azure/PyRIT
6. https://github.com/microsoft/PyRIT
7. PyPI: https://pypi.org/project/giskard/, https://pypi.org/project/giskard-scan/; repo https://github.com/Giskard-AI/giskard-oss
8. https://docs.giskard.ai/oss/solutions/scan-vulnerabilities
9. https://github.com/NVIDIA/garak
10. PyPI, garak: https://pypi.org/project/garak/
11. https://github.com/confident-ai/deepteam
12. PyPI: https://pypi.org/project/deepteam/, https://pypi.org/project/deepeval/
13. https://github.com/cyberark/FuzzyAI
14. https://github.com/cyberark/FuzzyAI/commits/main
15. https://github.com/WithSecureLabs/spikee
16. PyPI: https://pypi.org/project/spikee/, https://pypi.org/project/inspect-ai/, https://pypi.org/project/promptmap/ (conradbez/promptmap), https://pypi.org/project/nemoguardrails/, https://pypi.org/project/guardrails-ai/
17. https://github.com/WithSecureLabs/spikee/blob/main/docs/02_builtin.md
18. https://github.com/utkusen/promptmap
19. https://github.com/utkusen/promptmap/commits/main
20. https://github.com/UKGovernmentBEIS/inspect_ai
21. https://inspect.aisi.org.uk/providers.html
22. https://github.com/praetorian-inc/augustus
23. Go module proxy: https://proxy.golang.org/github.com/praetorian-inc/augustus/@latest and `@v/v0.0.1.info`
24. https://www.promptfoo.dev/docs/red-team/strategies/
25. https://www.promptfoo.dev/docs/red-team/troubleshooting/data-handling/
26. https://www.promptfoo.dev/docs/enterprise/
27. https://www.promptfoo.dev/docs/red-team/owasp-llm-top-10/
28. https://www.promptfoo.dev/docs/red-team/plugins/
29. https://microsoft.github.io/PyRIT/1.2.1/code/executor/multi-turn/
30. https://microsoft.github.io/PyRIT/1.2.1/code/executor/single-turn/
31. https://microsoft.github.io/PyRIT/1.2.1/code/converters/converters
32. https://reference.garak.ai/en/latest/probes/tap.html
33. https://deepeval.com/integrations/models/ollama
34. https://ukgovernmentbeis.github.io/inspect_evals/
35. https://github.com/centerforaisafety/HarmBench
36. https://github.com/meta-llama/PurpleLlama
37. https://github.com/Trusted-AI/adversarial-robustness-toolbox
38. https://github.com/Azure/counterfit
39. https://github.com/QData/TextAttack
40. https://github.com/data-privacy-stack/presidio
41. https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2
42. https://github.com/protectai/llm-guard
43. https://huggingface.co/govtech/stsb-roberta-base-off-topic (paper: https://arxiv.org/abs/2411.12946)
44. https://huggingface.co/govtech/lionguard-2
45. https://huggingface.co/govtech/lionguard-2-lite
46. https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M
47. https://huggingface.co/meta-llama/Llama-Guard-4-12B
48. https://github.com/NVIDIA-NeMo/Guardrails
49. https://github.com/guardrails-ai/guardrails
50. https://huggingface.co/ibm-granite/granite-guardian-3.3-8b
51. https://huggingface.co/google/shieldgemma-2b
52. https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection
53. https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails.html
54. https://docs.cloud.google.com/security-command-center/docs/model-armor-overview
55. https://docs.lakera.ai/docs/defenses
56. https://docs.lakera.ai/docs/self-hosted-setup and https://docs.lakera.ai/docs/selfhosting
57. https://developers.openai.com/api/docs/guides/moderation
