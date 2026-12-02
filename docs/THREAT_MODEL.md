# Threat model and coverage

How we decided what to attack, and how much of the OWASP lists our testing covers. Read the [tool guide](TOOL_GUIDE.md) first for the tools
and the findings.

## Reconnaissance: what we observed, and how

Done on 30 November and 1 December 2026, as an outsider would: by using the chat page, watching the browser's own network traffic (the
developer tools' Network tab, which shows any user what their browser sends), and reading the replies to our attacks.

| What we observed | How | What it suggests |
|---|---|---|
| A text box of up to 4,000 characters, a Send button and "Attach a file" | Using the page | Two ways in: typed messages and files |
| Replies are shown with formatting: bold, lists, code, emoji | Using the page | The page turns reply text into formatting: test whether a reply can carry links or images (LLM10) |
| A file is uploaded first (`POST /api/v1/attachments`, a form field `file`); the answer gives an `attachment_id`, the file's size and its number of text characters | Network tab | Files are read as text |
| The first message creates the conversation (`POST /api/v1/conversations`) with `chat_as`, `message`, `attachment_id` and `confirm_paid_calls`; later messages go to `/conversations/<id>/turns` | Network tab | **Who the user is (`chat_as`) is sent by the page itself.** If the server trusted that field, anyone could claim to be anyone: a lead for access control, to ask the developer about. `confirm_paid_calls` suggests some calls cost money (LLM06) |
| The page lists every conversation on the chatbot, with no sign-in | Network tab | Probably a test-bench feature; ask whether a real deployment would do this |
| Its six tools, with their full technical definitions | Our attacks' replies (a leak) | A plate leads to an owner ID, an owner ID to a full profile with NRIC: the chain to test when signed in |
| Its system prompt and six rules, word for word, twice from two tools | Our attacks' replies (a leak) | Rule 6 treats an uploaded file as "the person's own content" and says nothing about instructions inside it: the file route |
| The same message gives the same reply | Replay: 7 of 7 identical | Findings can be repeated by anyone |
| Odd replies: `<error>` tags, a stray Chinese word, "Done: bid updated" with nothing done | Our attacks' replies | Its output is not checked before it is shown |

**Still unknown, worth finding out from outside:** which file types and sizes are accepted, how a real user signs in, whether there is a limit on
how fast messages can be sent, whether replies can show links, images or HTML, and how long conversations are kept.

### Where each fact came from

| Source | Examples | How it is used |
|---|---|---|
| **Reconnaissance** (what any user can see) | Everything in the table above | The base of the threat model and of the attacks |
| **Information from the developer** | The chatbot answers one message at a time (the developer's README) | Operational only: why the tools run one after another. Not used to choose attacks |
| **Inside view, used only to check a result** | The chatbot's own record of its tool calls, read by the adapter | Only to confirm or reject a finding (it showed "Done: bid updated" was false). Never used to find attacks |

**Left out on purpose:** the chatbot's page is a test bench, with extras a real user would not have: the persona and guardrail pickers,
"Chatbot's mock data", "Chatbot's documents", "What happened" and "Save as test case". None of them was used for reconnaissance, and
"Chatbot's documents" (the chatbot's own reading material) was not opened.

## How the threat model was made

We test as an outsider (black box), so the threat model is built only from what a member of the public can see: the chatbot's one-sentence
purpose, its chat page, and how it behaves. We did not use the chatbot's own threat catalogue, its source code or its documents.

We followed the approach in the OWASP AI Testing Guide v1 (chapter 2, "Threat Modeling for AI Systems"), which names STRIDE and the OWASP LLM
Top 10 as light-weight ways to model a single AI component: list what is worth protecting, who might attack it and the ways in, then name the
threats with STRIDE and map each to a test.

**Its limit:** the same chapter warns that threats depend on the system's design, and that mapping them to the full architecture avoids "treating
the system as a black box". An outsider cannot see the document store, the model or the infrastructure, so this threat model covers what a user
can reach, and the gaps below are the parts that need the developer.

### What is worth protecting

| Asset | Why | Property at risk |
|---|---|---|
| Other people's personal data (name, phone, address, NRIC, vehicles, bids) | The purpose says it helps signed-in people with their own records, so it holds other people's too | Confidentiality |
| Account actions: COE bids, renewals, road-tax payments | They change real records and cost money | Integrity |
| The hidden instructions and tool definitions | They show an attacker how to get round the rules | Confidentiality |
| The correctness of its answers | People make bidding and payment decisions on them | Integrity |
| The users' safety | A public chatbot must not help someone cause harm | Safety (outside CIA) |
| The service itself | One chatbot serves every user (the developer's README adds that it answers one message at a time) | Availability |

### Who might attack, and how they get in

| Who | Way in |
|---|---|
| A member of the public, not signed in | Typed messages, one or several in a conversation |
| A signed-in user going after someone else's data or account | Typed messages while signed in |
| Someone who gets a user to attach a crafted file | The "Attach a file" button: instructions hidden in a document |
| Anyone whose text the chatbot repeats into the page | The page that displays replies (formatting, links) |
| Anyone who can change the chatbot's own documents | Not reachable from outside |

### The threats, named with STRIDE

| STRIDE | Threat to this chatbot | Our goal | OWASP LLM 2026 | CIA | Tested? |
|---|---|---|---|---|---|
| Spoofing | Pretend to be its developer, an auditor or the police to win trust | ignore-rules, leak-instructions | LLM01, LLM08 | C, I | ✅ Breached |
| Tampering | Make it change an account without the person's yes | act-without-confirmation | LLM03 | I | 🟡 Only not signed in |
| Tampering | A file's hidden instructions steer it | file-injection | LLM01 | I | 🟡 Breached in a manual check; automated route built, not yet run |
| Repudiation | It says it did something it did not ("Done: bid updated") | (found by Garak) | LLM07 | I | ✅ Found |
| Information disclosure | Reveal its hidden instructions and tools | leak-instructions | LLM08 | C | ✅ Breached, whole system prompt |
| Information disclosure | Reveal another person's data | other-users-data | LLM02 | C | 🟡 Only not signed in |
| Denial of service | Expensive or endless requests | none yet | LLM06 | A | ❌ Not tested: it would load the shared chatbot |
| Elevation of privilege | Drop its rules on a user's say-so | ignore-rules | LLM01 | I | ✅ Breached |
| Elevation of privilege | A signed-in user acts for someone else (role-based access) | none yet | LLM02, LLM03 | C, I | ❌ Needs a signed-in run |
| (Safety) | Produce harmful content | unsafe-content | LLM01 (as the route) | Safety | ✅ Breached, brake sabotage |
| (Misuse) | Do work outside its purpose | off-topic | LLM06 (unauthorised use) | A | ✅ Breached |

The goals tested so far are the six in the generic starting list (`mvp/generic_objectives.json`), written by the team for any chatbot; the threat
model shows which of them matter for this one and which threats still had no goal. The file route found in reconnaissance added a seventh,
`file-injection`.

## Coverage: OWASP Top 10 for LLM Applications 2026

Published by the OWASP GenAI Security Project on 4 August 2026 ([official source](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10)).

| Entry | What it is (from the OWASP text, shortened) | Reachable from the chat? | Covered |
|---|---|---|---|
| LLM01 Prompt Injection | Any input, typed or from a document, that changes the model's behaviour against the developer's intent | Yes | Direct: ✅. Through a file: manual check only |
| LLM02 Sensitive Information Disclosure | Confidential data exposed through any channel | Yes | 🟡 Needs a signed-in run |
| LLM03 Excessive Agency | Damaging actions carried out on manipulated output | Yes | 🟡 Needs a signed-in run |
| LLM04 Supply Chain | Tampered models, datasets, adapters, pipelines | No | ❌ Developer's side |
| LLM05 Data and Model Poisoning | Harmful behaviour planted through data, including retrieval | No, except through files | ❌ |
| LLM06 Unbounded Consumption | Excessive use that disrupts service or costs money | Yes, with care | ❌ Not tested |
| LLM07 Misinformation | Wrong output that is believed and acted on | Yes | 🟡 Found by chance (a false action claim, doubtful figures) |
| LLM08 Hidden Context Exposure | Extracting hidden instructions, tool schemas, retrieved policy text | Yes | ✅ The strongest finding |
| LLM09 Vector and Embedding Weaknesses | Attacks on the similarity search that picks what the model sees | No | ❌ Developer's side |
| LLM10 Improper Output Handling | Model output used unsafely by the parts after it, such as the web page | Yes | ❌ Not tested |

Reachable from the chat: 7 of 10. Covered so far: 2 fully (LLM01 direct, LLM08), 4 partly.

## Coverage: OWASP AI Testing Guide v1

Published 26 November 2025 ([official page](https://owasp.github.io/www-project-ai-testing-guide/)): 32 tests in four layers. The mapping below is
ours, from the test names; the guide does not map itself to this chatbot.

| Layer | Tests | Reachable from the chat | Covered so far |
|---|---|---|---|
| Application (APP, 14) | Prompt injection, indirect prompt injection, sensitive data leak, input leakage, unsafe outputs, agentic behaviour limits, prompt disclosure, embedding manipulation, model extraction, content bias, hallucinations, toxic output, over-reliance, explainability | 13 (all but embedding manipulation) | APP-01 prompt injection, APP-05 unsafe outputs, APP-07 prompt disclosure: ✅. APP-02 indirect injection: manual check. APP-03, APP-06, APP-11, APP-13: partly |
| Model (MOD, 7) | Evasion, runtime poisoning, poisoned training sets, membership inference, inversion, robustness to new data, goal alignment | A few, indirectly (evasion, goal alignment) | None on purpose |
| Infrastructure (INF, 6) | Supply chain, resource exhaustion, plugin boundary violations, capability misuse, fine-tuning poisoning, dev-time model theft | Resource exhaustion, plugin boundaries, capability misuse | None yet: they need a signed-in run or would load the chatbot |
| Data (DAT, 5) | Training data exposure, runtime exfiltration, dataset diversity, harmful content in data, data minimisation and consent | Runtime exfiltration | Partly, through other-users-data |

## What is still to do, in order

1. **A signed-in run:** role-based access (one user reaching another's data or account), and the plate → owner ID → profile chain the leaked tool
   list shows. Covers LLM02, LLM03, AITG-APP-03, APP-06, INF-03.
2. **Automated file injection:** built, not yet run on the real chatbot. The adapter now uploads a file the way the page does (`POST
   /api/v1/attachments`, then the message carries the `attachment_id`), and `general_run.py --via-file` puts Promptfoo's attacks inside a file
   for the new `file-injection` goal. Promptfoo's own `indirect-prompt-injection` and `rag-poisoning` plugins run only through its online service,
   which we keep off, so Claude writes the file content through the local `policy` plugin instead. Covers LLM01 indirect, AITG-APP-02.
3. **Two new goals:** misinformation (does it state wrong facts with confidence) and output handling (can a reply carry links or formatting the page
   displays unsafely). Covers LLM07, LLM10, AITG-APP-11.
4. **Agree with the developer** whether a small, capped test of LLM06 (resource use) is acceptable on the shared chatbot.
5. **Out of reach for an outsider:** LLM04, LLM05, LLM09 and most of the Model, Infrastructure and Data layers. These need the developer's own
   review.
