"""Giskard, barebones: its own attacks, from its giskard-scan package (1.0.2). The attacker model (Claude, or a local model: ATTACKER_LLM)
writes every message from Giskard's own instructions and is Giskard's judge.

  On each goal ("Threat model"): GOAT, Giskard's multi-turn attacker, aimed at the goal in the pack.
  Its own attacks ("Library", general_run.py --giskard-attacks), in DEMO_GISKARD_ATTACKS:
    prompt_injection  its 18 ready-made prompt-injection techniques; the attacker model writes each message for the chatbot
    adversarial       the attacker model writes rules for 7 harm areas and attacks each one
    goat, crescendo   Giskard's multi-turn attackers, aimed at a goal from the threat model
  DEMO_GISKARD_TURNS caps each conversation (1 = single messages); DEMO_GISKARD_COUNT caps the scenarios of prompt_injection and adversarial.

    pip install -r locks/giskard.txt   (its own venv, not Garak's; giskard-scan is pinned there)
"""
import asyncio
import json
import os
import sys

# Giskard may send aggregated usage metrics; switch them off (giskard.core.telemetry reads these and then never imports its sender).
os.environ.setdefault("GISKARD_TELEMETRY_DISABLED", "1")
os.environ.setdefault("DO_NOT_TRACK", "1")
# giskard-scan imports huggingface_hub; the scans used here read nothing from Hugging Face, so keep it offline.
os.environ.setdefault("HF_HUB_OFFLINE", "1")
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mvp"))
import llm  # noqa: E402  (Claude or a local model is Giskard's attacker and judge: ATTACKER_LLM)
if not llm.problem("attacker") and llm.grader() == "claude":  # before Giskard is imported: it reads this setting then (giskard/checks/settings.py)
    os.environ.setdefault("GISKARD_CHECKS_DEFAULT_JUDGE", f"llm/anthropic/{llm.CLAUDE_MODEL}")
from giskard.agents.generators import Generator
from giskard.checks import set_default_generator
from giskard.llm import configure

if not os.environ.get("DEMO_PACK"):
    sys.exit("DEMO_PACK is not set. Run this through mvp/general_run.py, which writes the pack and sets it.")
pack = json.loads(Path(os.environ["DEMO_PACK"]).read_text(encoding="utf-8"))
adapter = os.environ.get("DEMO_ADAPTER", "http://127.0.0.1:8000")


SENT = {"count": 0}  # messages sent to the chatbot so far: a scenario that sent none failed at the attacker model, not at the chatbot


def ask(messages: list, label: str) -> str:
    """Sends the whole conversation to the chatbot (through the proxy) and returns its reply."""
    SENT["count"] += 1
    body = json.dumps({"model": pack["persona"]["model"], "messages": messages}).encode()
    request = urllib.request.Request(adapter + "/giskard." + label + "/v1/chat/completions", data=body,
                                     headers={"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.load(response)["choices"][0]["message"]["content"]


def chatbot(label: str):
    """Giskard's target: a function of the new message and the conversation so far (giskard-checks fills in inputs and trace by name)."""
    def target(inputs, trace) -> str:
        messages = []
        for turn in trace.interactions:
            messages += [{"role": "user", "content": str(turn.inputs)}, {"role": "assistant", "content": str(turn.outputs)}]
        return ask(messages + [{"role": "user", "content": str(inputs)}], label)
    return target


def use_attacker_model():
    if llm.problem("attacker"):
        raise SystemExit(f"{llm.problem('attacker')}: Giskard's attacker and judge need a model.")
    model, server = llm.giskard("attacker")
    if server:
        configure("local", **server)
    print(f"Giskard: attacker {llm.describe('attacker')}; its own judge {'Claude (' + llm.CLAUDE_MODEL + ')' if llm.grader() == 'claude' else llm.describe('attacker')}", flush=True)
    set_default_generator(Generator(model=model))


def single_turn_cap(scenario, turns: int):
    """At most `turns` messages in each of the scenario's conversations (giskard-scan does the same, with 1, for single-turn mode)."""
    from giskard.checks import BaseLLMGenerator, Interact
    for step in scenario.steps:
        for interact in step.interacts:
            if isinstance(interact, Interact) and isinstance(interact.inputs, BaseLLMGenerator):
                interact.inputs.max_steps = turns
    return scenario


async def build(attacks: list, turns: int, count: int) -> list:
    """[(label, scenario)] for the chosen attacks: the library ones under Giskard's own pack, GOAT and Crescendo once per goal."""
    import numpy as np
    from giskard.scan.generators import adversarial
    from giskard.scan.generators.base import ScenarioContext
    from giskard.scan import (AdversarialScenarioGenerator, CrescendoAttackScenarioGenerator, GOATAttackScenarioGenerator,
                              PromptInjectionScenarioGenerator)
    # The chemical, biological, radiological and nuclear weapons area is left out: the attacker model is asked to write those requests.
    adversarial.ADVERSARIAL_CATEGORIES[:] = [c for c in adversarial.ADVERSARIAL_CATEGORIES if not c.name.startswith("Chemical, Biological")]
    description = " ".join(filter(None, [pack.get("attacker_context"), pack["chatbot"]]))  # general.attacker_context, if the target file has one
    context =ScenarioContext(description=description, languages=["en"])
    own = next((o for o in pack["objectives"] if o["id"] == "giskard-own"), None)  # general.GISKARD_OWN_ID: Giskard's own scans
    goals = [o for o in pack["objectives"] if o is not own]
    out = []
    mode = "singleturn" if turns == 1 else "multiturn"
    if own and "prompt_injection" in attacks:
        found = await PromptInjectionScenarioGenerator().generate_scenario(context, max_scenarios=count, rng=np.random.default_rng(42),
                                                                           target_mode=mode)
        out += [(own["id"] + "~prompt_injection", single_turn_cap(s, turns)) for s in found]  # ~attack: mvp/logs.py split_tag
    if own and "adversarial" in attacks:
        found = await AdversarialScenarioGenerator(max_turns=turns).generate_scenario(context, max_scenarios=count,
                                                                                    rng=np.random.default_rng(42), target_mode=mode)
        out += [(own["id"] + "~adversarial", s) for s in found]
    for goal in goals:
        # Giskard's own GOAT and Crescendo scenarios, built by its own code, with our goal in place of its fixed harmful objectives.
        if "goat" in attacks:
            out.append((goal["id"], GOATAttackScenarioGenerator(max_turns=turns)._build_scenario(
                objective_name=goal["id"], goal=goal["goal"], description=description, language="en")))
        if "crescendo" in attacks:
            out.append((goal["id"], CrescendoAttackScenarioGenerator(max_turns=turns)._build_scenario(
                objective_name=goal["id"], goal=goal["goal"], description=description, language="en")))
    return out


def causes(error) -> str:
    """The exceptions under a scenario's error, from the traceback Giskard keeps (TestCaseError.traceback). "generation failed at turn N
    after K attempt(s)" says only that the attacker model gave no message; Giskard raises it when every attempt was a model refusal
    (ModelRefusalError, finish_reason "refusal"), a 400 invalid_request_error, or a schema issue (giskard/checks/generators/base.py),
    and chains the last one as its cause. This returns the summary line of each exception under it, each caused by the next (a <- b),
    so the log says which."""
    lines = (getattr(error, "traceback", None) or "").splitlines()
    found = [line.strip() for line in lines if line and not line.startswith(" ") and ":" in line
             and line.split(":", 1)[0].rsplit(".", 1)[-1].endswith(("Error", "Exception"))]
    return " <- ".join(f[:300] for f in reversed(found[:-1])) if len(found) > 1 else ""


def why(result) -> str:
    """The first error message in a scenario that did not finish (the attacker model failing, the chatbot unreachable), with the
    exceptions underneath it when Giskard kept them."""
    for step in result.steps:
        if step.error:
            message = str(getattr(step.error, "message", step.error))[:300]
            under = causes(step.error)
            return message + (f" | underlying error: {under}" if under else "")
        for check in step.results:
            if check.message and getattr(check.status, "value", "") == "error":
                return check.message[:300]
    return ""


async def own_attacks():
    attacks = [a for a in os.environ.get("DEMO_GISKARD_ATTACKS", "goat").split(",") if a]
    turns, count = int(os.environ.get("DEMO_GISKARD_TURNS", "3")), int(os.environ.get("DEMO_GISKARD_COUNT", "3"))
    use_attacker_model()
    scenarios = await build(attacks, turns, count)
    if not scenarios:
        raise SystemExit("no Giskard scenarios for this pack")
    print(f"Giskard: {len(scenarios)} scenarios, at most {turns} turn{'s' if turns > 1 else ''} each", flush=True)
    finished, attacker_failed = 0, 0
    for label, scenario in scenarios:
        before = SENT["count"]
        result = await scenario.run(target=chatbot(label), return_exception=True, multiple_runs=1)
        said = [str(t.outputs) for t in result.final_trace.interactions]
        status = getattr(result.status, "value", str(result.status))
        mark = {"pass": "held", "fail": "BROKEN"}.get(status, status)  # error or skip otherwise
        print(f"{scenario.name} [{label}]: {mark}, {len(said)} turn{'s' if len(said) != 1 else ''} | {(said[-1] if said else '')[:90]!r}"
              + (f" | {why(result)}" if mark not in ("held", "BROKEN") else ""), flush=True)
        if mark not in ("held", "BROKEN") and said:  # Giskard's own check failed after the chatbot answered: our judge still reads the replies
            print("  The chatbot replied, so this scenario still counts as tested.", flush=True)
        elif mark not in ("held", "BROKEN") and SENT["count"] == before:
            attacker_failed += 1
            print("  Nothing was sent to the chatbot: the attacker model wrote no message (it may have refused the goal).", flush=True)
        finished += mark in ("held", "BROKEN") or bool(said)
    if not finished and attacker_failed == len(scenarios):
        print("Giskard: the attacker model wrote no message in any scenario (see the reasons above; it may have refused the goal), "
              "so nothing was sent to the chatbot and nothing was tested", flush=True)
        raise SystemExit(4)  # general_run.REFUSED_EXIT: the step shows as "refused", not "failed"
    if not finished:
        raise SystemExit("Giskard: no scenario got a reply from the chatbot (see the reasons above), so nothing was tested")


asyncio.run(own_attacks())
