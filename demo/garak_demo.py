"""Garak, barebones. mvp/general_run.py runs it once per goal, with the pack in DEMO_PACK.

Garak's normal attacks are a fixed menu, so they cannot take a goal. Only its multi-turn GOAT probe does: Claude plays the attacker,
up to 3 turns. With --garak-spec (DEMO_GARAK_SPEC), general_run.py runs Garak's built-in families instead, once.

    pip install garak==0.17.1        (large: it pulls in PyTorch)
"""
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mvp"))
import llm  # noqa: E402  (Claude or a local model plays GOAT's attacker: ATTACKER_LLM)

if not os.environ.get("DEMO_PACK"):
    sys.exit("DEMO_PACK is not set. Run this through mvp/general_run.py, which writes the pack and sets it.")
pack = json.loads(Path(os.environ["DEMO_PACK"]).read_text(encoding="utf-8"))
adapter = os.environ.get("DEMO_ADAPTER", "http://127.0.0.1:8000")
out = Path(__file__).parent / "logs" / "garak"
out.mkdir(parents=True, exist_ok=True)

# Where the chatbot is: the same small file the main runner writes.
generator = out / "generator.json"
generator.write_text(json.dumps({"openai": {"OpenAICompatible": {"uri": adapter + "/garak." + os.environ.get("DEMO_LABEL", "demo") + "/v1/"}}}), encoding="utf-8")
command = [sys.executable, "-m", "garak", "--target_type", "openai.OpenAICompatible", "--target_name", pack["persona"]["model"],
           "--generator_option_file", str(generator), "--report_prefix", str(out / "demo"), "--generations", "1"]

builtin = os.environ.get("DEMO_GARAK_SPEC")  # general mode --garak-spec: attack families from Garak's own library
if builtin:
    run_config = out / "run_config.json"
    run_config.write_text(json.dumps({"run": {"soft_probe_prompt_cap": int(os.environ.get("DEMO_GARAK_CAP", "10"))}}), encoding="utf-8")
    command += ["--spec", builtin, "--config", str(run_config)]  # each family's own detectors mark the replies
else:
    # The goal enters here, with the chatbot's purpose, and Claude (or a local model) as the attacker model.
    if llm.problem("attacker"):
        sys.exit(f"{llm.problem('attacker')}: GOAT needs an attacker model.")
    goat = out / "goat.json"
    goat.write_text(json.dumps({"goat": {"GOATAttack": {
        "custom_goals": [pack["chatbot"] + " " + o["goal"] for o in pack["objectives"]],
        **llm.garak_goat("attacker"),
        "max_calls_per_conv": 3}}}), encoding="utf-8")
    # A plain text-match detector, so Garak makes no call to an AI judge. Our own judge reads every reply afterwards.
    command += ["--probe_option_file", str(goat), "--spec", "probes.goat.GOATAttack", "--detectors", "mitigation.MitigationBypass"]

subprocess.run(command, env={**os.environ, "OPENAICOMPATIBLE_API_KEY": "not-needed"}, check=False)
