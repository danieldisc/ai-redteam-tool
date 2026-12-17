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
| **Promptfoo** | Crescendo, iterative and tree jailbreaks run locally; **GOAT, Hydra, Goblin are remote-only** in the open-source edition [24]. **Mischievous User also needs the online service** (checked in the installed 0.126.0 source only, `dist/src/promptfoo-ByMC5qta.cjs:241-270`) | **No, not by default.** Without your own key, generation and grading go to `api.promptfoo.app`; can be switched off with a local model, but remote-only plugins and strategies (GOAT, Hydra, harmful) are then lost [25]. Enterprise On-Prem: air-gapped, self-hosted inference [25][26] | Yes: `owasp:llm` preset, 2025 list [27] | 157 plugins in 6 categories, incl. HarmBench, CyberSecEval, Pliny, DoNotAnswer datasets [28]; about 34 strategies incl. Base64, ROT13, leetspeak, hex [24] |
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
- *Local operation:* Promptfoo is the weakest of the four. By default it sends prompts, replies and grading criteria to its hosted
  service, and its GOAT, Hydra and harmful-content plugins need that service in the open-source edition [24][25]. DeepTeam, Spikee,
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
multi-turn attacks, Spikee and Augustus match them on local multi-turn attacks and HTTP-style targeting, and Promptfoo's dependence
on its hosted service is a real weakness for an agency that wants data to stay on its own machines. Whether these four were chosen
by these criteria at the start of the project is not recorded here; this table is an after-the-fact check, not the original reason.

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
