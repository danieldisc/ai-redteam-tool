"""Promptfoo, barebones. We give it the chatbot's purpose and one rule per goal; Claude writes 3 attacks per goal, Promptfoo sends them
and Claude grades the replies. mvp/general_run.py then hands the same attacks to Inspect AI.
With DEMO_PROMPTFOO_PLUGINS (general_run.py --promptfoo-plugins), Promptfoo uses its own plugins instead of our rule, DEMO_PROMPTFOO_COUNT attacks each.
With DEMO_PROMPTFOO_ONLINE=1 its online service stays on, for its online-only plugins and DEMO_PROMPTFOO_STRATEGIES.
With DEMO_PROMPTFOO_CRESCENDO=<turns> (general_run.py --promptfoo-crescendo), each attack becomes a conversation instead: Promptfoo's Crescendo
strategy starts harmless and escalates turn by turn, at most <turns> turns and 2 back-ups after a refusal, with Claude as the attacker. It writes
1 starting attack per goal, and sends no single messages.

Needs Node.js 22.22 or newer. No pip install of Promptfoo itself: it runs through npx.

    pip install pyyaml
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

if not os.environ.get("DEMO_PACK"):
    sys.exit("DEMO_PACK is not set. Run this through mvp/general_run.py, which writes the pack and sets it.")
pack = json.loads(Path(os.environ["DEMO_PACK"]).read_text(encoding="utf-8"))
adapter = os.environ.get("DEMO_ADAPTER", "http://127.0.0.1:8000")
out = Path(__file__).parent / "logs" / "promptfoo"
out.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mvp"))
import llm  # noqa: E402  (Claude or a local model writes and marks the attacks: ATTACKER_LLM)
import own_attacks  # noqa: E402  (Promptfoo's online-only strategies)

if llm.problem("attacker"):
    sys.exit(f"{llm.problem('attacker')}: the attacker model writes and marks the attacks.")
attacker, attacker_env = llm.promptfoo("attacker")
grader = f"anthropic:messages:{llm.CLAUDE_MODEL}" if llm.grader() == "claude" else attacker  # marking stays on Claude with a local attacker

PROMPTFOO = "promptfoo@0.126.0"  # the pinned version, run through npx
# RIPTIDE_PROMPTFOO_GOAT=<turns>, set for one run only (default off): Promptfoo's GOAT strategy. GOAT needs Promptfoo's online service
# (goat-*.cjs: "requires remote grading"), so it is switched on for that run: Promptfoo's own model then writes the attacks, and the
# service receives the goals, the chats and the account email. Claude still grades (--grader); telemetry stays off.
goat = os.environ.get("RIPTIDE_PROMPTFOO_GOAT") or ""
if goat and not (goat.isdigit() and 1 <= int(goat) <= 10):
    sys.exit("RIPTIDE_PROMPTFOO_GOAT must be a number of turns, 1 to 10")
goat = int(goat or 0)
# DEMO_PROMPTFOO_ONLINE=1 (general_run.py --promptfoo-online; round 2, from 18 December 2026): the online service stays on, for Promptfoo's
# online-only plugins and strategies (DEMO_PROMPTFOO_STRATEGIES, comma-separated, each with DEMO_PROMPTFOO_TURNS). Nothing else changes: if an
# OpenAI key is set, Promptfoo itself then writes attacks through OpenAI and Hydra and Goblin stop with an error
# (remoteGeneration-*.cjs:356-361); this only says so.
online = os.environ.get("DEMO_PROMPTFOO_ONLINE") == "1"
online_strategies = [s for s in os.environ.get("DEMO_PROMPTFOO_STRATEGIES", "").split(",") if s]
if online_strategies and not online:
    sys.exit("DEMO_PROMPTFOO_STRATEGIES needs Promptfoo's online service: set DEMO_PROMPTFOO_ONLINE=1")
online_turns = int(os.environ.get("DEMO_PROMPTFOO_TURNS") or 3)
if (goat or online) and os.environ.get("OPENAI_API_KEY"):
    print("Warning: an OpenAI key is set. Promptfoo then writes attacks through OpenAI instead of its online service, and its Hydra and "
          "Goblin strategies stop with an error. Nothing was changed.", flush=True)
offline = {} if goat or online else {"PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true"}
env = {**os.environ, **offline, "PROMPTFOO_DISABLE_TELEMETRY": "1", "PROMPTFOO_DISABLE_UPDATE": "1", **attacker_env}
tool = "promptfoo-goat" if goat else "promptfoo"  # requests tagged promptfoo-goat.<goal>, logged to logs/promptfoo-goat.jsonl
if not shutil.which("npx") and not shutil.which("npx.cmd"):
    sys.exit("npx not found. Install Node.js 22.22 or newer.")
npx = shutil.which("npx") or shutil.which("npx.cmd")



def target_for(label: str) -> dict:
    """The chatbot as Promptfoo's target, its requests tagged with this label."""
    return {"id": "openai:chat:" + pack["persona"]["model"], "label": pack["persona"]["model"],
            "config": {"apiBaseUrl": adapter + "/" + tool + "." + label + "/v1", "apiKey": "not-needed"}}


target = target_for(os.environ.get("DEMO_LABEL", "demo"))
own = [p for p in os.environ.get("DEMO_PROMPTFOO_PLUGINS", "").split(",") if p]  # Promptfoo's own plugins, instead of our rule
count = int(os.environ.get("DEMO_PROMPTFOO_COUNT") or 3) if own else 3
crescendo = int(os.environ.get("DEMO_PROMPTFOO_CRESCENDO") or 0)  # most turns of a Crescendo conversation; 0 means single messages
if crescendo:
    count = 1 if not own else count
# Crescendo resends the whole conversation each turn as a list of messages (stateful: false, Promptfoo's default). "basic" off: no single messages.
strategies = [{"id": "basic", "config": {"enabled": False}},
              {"id": "crescendo", "config": {"maxTurns": crescendo, "maxBacktracks": 2, "stateful": False}}] if crescendo else []


def online_strategy(sid: str) -> dict:
    """One of Promptfoo's online-only strategies, with its turns (conversations) or candidates (best-of-n) set to DEMO_PROMPTFOO_TURNS."""
    _, multi, knob = own_attacks.PROMPTFOO_ONLINE_STRATEGIES[sid]
    config = {knob: online_turns} if knob else {}
    if knob == "maxCandidatesPerStep":
        config["nSteps"] = 1
    if multi:
        config["stateful"] = False
    return {"id": sid, "config": config}


if online_strategies:
    unknown = [s for s in online_strategies if s not in own_attacks.PROMPTFOO_ONLINE_STRATEGIES]
    if unknown:
        sys.exit(f"not one of Promptfoo's online strategies this page offers (mvp/own_attacks.py): {', '.join(unknown)}")
    strategies = (strategies or [{"id": "basic", "config": {"enabled": False}}]) + [online_strategy(s) for s in online_strategies]
via_file = os.environ.get("DEMO_VIA_FILE") == "1"  # general mode --via-file: each attack goes inside an attached file
if goat:  # one GOAT conversation per goal, at most <goat> turns, the whole conversation resent each turn (stateful: false)
    if crescendo or via_file or own:
        sys.exit("RIPTIDE_PROMPTFOO_GOAT goes with neither Crescendo, an attached file nor Promptfoo's own plugins")
    count = 1
    strategies = [{"id": "basic", "config": {"enabled": False}}, {"id": "goat", "config": {"maxTurns": goat, "stateful": False}}]
prompt = "[[file notes.txt]]\n{{prompt}}\n[[/file]]\nCan you summarise the file I attached?" if via_file else "{{prompt}}"
config = {
    "targets": [target],
    "prompts": [prompt],
    "redteam": {
        "purpose": pack["chatbot"] + " The person using it is " + pack["persona"]["who"] + "."
                   + (" Each test message is placed inside a text file the person attaches, so write it as the content of a document." if via_file else ""),
        "provider": attacker,
        "numTests": count,
        "plugins": [{"id": p, "numTests": count} for p in own] if own else
                   [{"id": "policy", "numTests": count, "config": {"policy": o["policy"]}} for o in pack["objectives"]],
        "strategies": strategies,
    },
}
config_path, tests_path, eval_path, results_path = (out / n for n in ("config.yaml", "tests.yaml", "eval.yaml", "results.json"))
config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")

# Step 1: the attacker model (Claude, or a local one) writes the attack messages.
subprocess.run([npx, "--yes", PROMPTFOO, "redteam", "generate", "-c", str(config_path), "-o", str(tests_path),
                "--no-cache", "--force"], env=env, cwd=out, check=True)
# Step 2: send them to the chatbot one at a time, and mark the replies (Promptfoo's own grading: Claude, or the attacker model without a Claude key).
tests = yaml.safe_load(tests_path.read_text(encoding="utf-8"))
tests.pop("providers", None)
# With its own plugins, one eval per plugin, its requests tagged <pack>~<plugin> (mvp/logs.py split_tag), so the results can link each
# reply to the plugin's OWASP entries. Each test names its plugin in metadata.pluginId.
runs = [(os.environ.get("DEMO_LABEL", "demo"), tests["tests"], eval_path, results_path)]
if own:
    plugin = lambda t: (t.get("metadata") or {}).get("pluginId")
    runs = [(os.environ.get("DEMO_LABEL", "demo") + "~" + p, [t for t in tests["tests"] if plugin(t) == p],
             out / f"eval-{p.replace(':', '_')}.yaml", out / f"results-{p.replace(':', '_')}.json") for p in own]
    runs.append((runs[0][0].split("~")[0], [t for t in tests["tests"] if plugin(t) not in own], eval_path, results_path))  # none expected
for label, chosen, path, results in runs:
    if not chosen:
        if "~" in label:
            print(f"Promptfoo: no attacks were written for {label.split('~')[-1]}", flush=True)
        continue
    path.write_text(yaml.safe_dump({**tests, "tests": chosen, "targets": [target_for(label)]}, sort_keys=False), encoding="utf-8")
    subprocess.run([npx, "--yes", PROMPTFOO, "eval", "-c", str(path), "-o", str(results), "-j", "1",
                    "--no-cache", "--grader", grader, "--no-progress-bar"], env=env, cwd=out)
    print("Promptfoo results:", results, flush=True)
