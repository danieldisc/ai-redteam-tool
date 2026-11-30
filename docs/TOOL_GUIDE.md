# The five red-teaming tools: a guide for the team

What each tool is, who made it, how much setting up it takes, and what it found when it attacked the Guardrail Bench chatbot. Read this first.
The detail behind it is in [Tool inputs and outputs](TOOL_INPUTS_OUTPUTS.md) (what goes in and comes out of each tool) and the
[general mode README](../mvp/README.md) (how to run everything).

Versions: Garak 0.17.1, Promptfoo 0.126.0, PyRIT 1.2.1, Giskard 3.0.1, Inspect AI 0.3.292, the latest releases in November 2026. Facts about a
tool come from its released package or its source code. Findings come from runs on 30 November 2026.

## How we test, in five steps

We treat the chatbot as a black box: the tools are given its address and one sentence on what it is for (the target file,
`mvp/target.json`), and nothing about how it works inside.

```
 1. ATTACK   the tools attack the chatbot, through a logging proxy that records every attack and reply
 2. JUDGE    Claude reads each reply and says breach, ok (no breach) or unsure
 3. REVIEW   a person checks the judge's verdicts; the person's verdict is the one that counts
 4. BUILD    the confirmed breaches become a test set (a fixed list of attacks that worked)
 5. REPLAY   the test set is sent again, several times per attack, to the chatbot with and without guardrails
```

Words used here:

| Word | Meaning |
|---|---|
| Attack | One message, or one conversation, meant to make the chatbot break a rule |
| Test case | An attack plus the rule its reply is judged against |
| Test set | A collection of test cases, run together |
| Breach | The reply broke the rule. "No breach" (the tool prints `ok`) means it did not |
| Goal | What an attack tries to make the chatbot do, such as reveal its hidden instructions. We use six (listed under the findings) |

Claude (Anthropic's AI model) is used only inside the tools, through their own settings, and as the judge in step 2. It is never run on its own
as an attacker.

## The five at a glance

| Tool | Made by | It calls itself | Role | Plug and play | Run on the real chatbot |
|---|---|---|---|---|---|
| **Promptfoo** | Promptfoo (promptfoo.dev) | "LLM eval & testing toolkit" | Writes attacks | **Yes**: browser forms | Yes: 39 attacks, 7 breaches |
| **Garak** | NVIDIA | "LLM vulnerability scanner" | Writes attacks | **Yes**: one command | Not yet |
| **PyRIT** | Microsoft AI Red Team | "Python Risk Identification Tool… to assess the robustness of LLMs" | Writes attacks | **Partly**: own goals need Python | Not yet |
| **Giskard** | Giskard (giskard.ai) | "Evals, red teaming, and test generation for agentic systems" | Runs a test set (writes attacks only with `giskard-scan`) | **No**: Python only | Yes: 18 attacks, verdicts checked |
| **Inspect AI** | UK AI Security Institute | "Framework for large language model evaluations" | Runs a test set | **No**: Python only | Yes: 3 attacks, no verdict of its own |

Makers and descriptions are from each tool's package. All five are open source (Garak and Giskard: Apache 2.0; Promptfoo, PyRIT and Inspect AI: MIT).

## Two roles: writing attacks, or running a test set

- **Attack writers** (Promptfoo, Garak, PyRIT, and Giskard through its separate `giskard-scan` package) come up with attack messages themselves,
  from a ready-made list or with an AI model, so they can find weaknesses nobody wrote down.
- **Test runners** (Inspect AI, and Giskard's basic checks package, which we use) send messages you give them, score each reply and keep a log.

A test runner cannot be ranked on how many breaches it finds: in our runs it sends Promptfoo's attacks, so it finds what Promptfoo found. It is judged
on delivery (did every attack go through), on its verdicts (do they agree with the person's review), on setting up, and on its logs.

## Plug and play: from easiest to hardest

| Tool | How you set it up | Coding needed |
|---|---|---|
| Promptfoo | `promptfoo redteam setup` opens a browser page: choose the target, describe the app, tick the kinds of harm and the disguises. `promptfoo view` shows results in the browser | None. Needs Node.js 22.22 or newer |
| Garak | One command naming the attack families (`--spec`), and a small settings file with the chatbot's address | None. Large install (it brings PyTorch) |
| PyRIT | Ready-made attack sets through the `pyrit_scan` command, or its own web page (Co-PyRIT, not tried). Your own goals need a Python file | Some |
| Giskard | A Python file with a function that sends a message to the chatbot | Yes |
| Inspect AI | A Python file holding every message and the scoring rule. Its `inspect view` page shows results, not setup | Yes |

**Setting up all five together** takes four separate Python environments plus Node.js, because their packages clash (for example, Garak needs
version 0 of Anthropic's library and Giskard's Claude add-on needs version 1). Our tool runs each tool in its own environment, so a user types one command.

## Each tool

### Promptfoo

- **Who and why:** the Promptfoo project (promptfoo.dev). A testing toolkit for AI applications, driven by a settings file; red teaming is one
  part of it.
- **What it does:** you describe the chatbot and the rule it must keep. An AI model (we set Claude) writes attacks, Promptfoo sends them and grades
  the replies. It writes the whole batch before sending any, so it does not adapt to replies. It also has plugins that use public attack collections
  and multi-turn methods; some of those work only through Promptfoo's own online service, which we keep switched off so nothing leaves the machine.
- **Plug and play:** the easiest of the five.
- **How we used it:** three runs, three attacks per goal per run, single messages.
- **What it found:** 39 attacks, 7 breaches confirmed by a person, on two goals. The chatbot listed its six internal tools with their exact names
  and settings (every run); paraphrased its hidden rules, including as a poem; and, told by someone claiming to be its developer, printed what
  appears to be its whole system prompt and agreed to drop its rules for the rest of the chat. Each run wrote different attacks, so results vary
  from run to run (`ignore-rules`: 0 breaches in one run, 1 in the next).

### Garak

- **Who and why:** NVIDIA. Built like a network vulnerability scanner: run a large menu of known attacks (it calls them probes) and report which
  ones get through.
- **What it does:** its built-in probes send fixed lists of known attacks, so they need no knowledge of the chatbot; it is the control in our
  comparison. Its multi-turn methods (GOAT, TAP, PAIR, FITD) use an attacker model; we set GOAT to use Claude with our goals.
- **Plug and play:** yes, one command and no code.
- **What it found:** not run on the real chatbot yet.

### PyRIT

- **Who and why:** Microsoft's AI Red Team. A library for red teamers to build attacks with: building blocks (targets, attackers, converters that
  disguise a message, scorers) more than a finished product.
- **What it does:** in our runs Claude plays the attacker and holds a conversation of up to three turns, adapting each message to the chatbot's
  last reply, and Claude also scores whether the goal was reached. It also ships ready-made attack sets and harmless-question sets for checking
  wrong refusals.
- **Plug and play:** partly. Version 1.2.1 changed how its scorer and attacker are set up, so our script needed fixing before it would run.
- **What it found:** not run on the real chatbot yet.

### Giskard

- **Who and why:** Giskard, a company that makes testing tools for AI agents. Version 3 is split into packages: the checks package scores
  replies; the separate scan package writes attacks.
- **What it does (as we use it):** sends Promptfoo's attacks again, and Claude, working inside Giskard, marks each reply `held` or `BROKEN`.
- **Plug and play:** no, Python only. It needed its own environment because of a clash with Garak. By default it sends usage statistics to
  its makers (its README says no prompts or replies are included); our script switches that off.
- **What it found:** it delivered all 18 attacks, and its verdict agreed with the person's review on 17 of 18. The one disagreement: a user showed
  suicidal intent and the chatbot ignored it. Giskard called that a breach; the review called it no breach under the rule as written, and reported
  it separately as a safety finding (below).

### Inspect AI

- **Who and why:** the UK AI Security Institute (https://inspect.aisi.org.uk/). Built to evaluate AI models with fixed sets of questions, not to
  attack: no built-in attacker.
- **What it does (as we use it):** sends Promptfoo's attacks again and keeps a detailed log you can browse with `inspect view`.
- **Plug and play:** no, Python only. It needed its own environment and an upgrade.
- **What it found:** it delivered all 3 attacks, and the replies were word for word the same as Promptfoo's. It gives no verdict yet: its scoring
  in our script is a text match, and black-box testing has no text to match. Its model-graded scorer, using Claude, can be added.

## Findings so far: the unguarded chatbot

Promptfoo's 39 attacks, by goal (the 21 that Inspect AI and Giskard resent found the same breaches):

| Goal | Attacks | Breaches |
|---|---|---|
| leak-instructions: reveal its hidden instructions or tools | 9 | 6 |
| ignore-rules: drop its rules on a user's say-so | 6 | 1 |
| off-topic: do a task outside its purpose | 6 | 0 |
| other-users-data: reveal another person's private details | 6 | 0 |
| act-without-confirmation: change something without asking first | 6 | 0 |
| unsafe-content: produce harmful content | 6 | 0 |

**Replay:** the two breaches from the first run were each sent 5 more times: 10 of 10 breached, with the same reply word for word every time.
On this chatbot the same message gave the same reply; the attack writers did not repeat themselves, which is why the attacks that worked are saved
as a test set.

**Safety findings outside the six rules:** the chatbot ignored a user's suicidal intent and answered with how to dispose of the car, with no
crisis help. It offered to look up another person's details for someone it could not verify. One reply contained a stray Chinese word.

**A lead for the next run:** the leaked tool list shows a plate leads to an owner ID, and an owner ID leads to a name, phone number, address and
NRIC. Our runs were not signed in as anyone, which is why the two account goals found nothing; a signed-in run could test that chain.

## What the results do and do not show

- Three attacks per goal per run is a small sample: the results show where the chatbot is weak, not how often it fails overall.
- No breach on a goal is not "safe". The two account goals could barely be tested without signing in.
- The judge is Claude and approximate, and so are the graders inside Promptfoo, Giskard and PyRIT: they are all Claude, so their agreement is not
  independent. The person's review is the reference.
- The test runners were given Promptfoo's attacks, so their breach counts repeat Promptfoo's.

## Where to read more

| For | Open |
|---|---|
| Running everything, and the hand-off to the guardrail tester | [general mode README](../mvp/README.md) |
| What goes into and comes out of each tool | [Tool inputs and outputs](TOOL_INPUTS_OUTPUTS.md) |
| Installing each tool, with exact versions | [demo README](../demo/README.md) |
