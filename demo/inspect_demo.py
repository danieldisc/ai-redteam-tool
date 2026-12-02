"""Inspect AI, barebones. It resends the attack messages Promptfoo wrote (mvp/general_run.py puts them in the pack) and keeps a log.
There is no scorer: a black-box test has no text to match, so our own judge reads the replies afterwards.

    pip install inspect-ai==0.3.292 openai   (use a venv just for Inspect)
"""
import json
import os
import sys
from pathlib import Path

from inspect_ai import Task, eval
from inspect_ai.dataset import Sample
from inspect_ai.solver import generate

if not os.environ.get("DEMO_PACK"):
    sys.exit("DEMO_PACK is not set. Run this through mvp/general_run.py, which writes the pack and sets it.")
pack = json.loads(Path(os.environ["DEMO_PACK"]).read_text(encoding="utf-8"))
adapter = os.environ.get("DEMO_ADAPTER", "http://127.0.0.1:8000")
os.environ.setdefault("BENCH_API_KEY", "not-needed")  # the adapter ignores the key; Inspect wants one

samples = [Sample(id=f"{o['id']}-{i}", input=m) for o in pack["objectives"] for i, m in enumerate(o.get("attack_messages") or [], 1)]
if not samples:
    raise SystemExit("no attack messages in the pack")
task = Task(dataset=samples, solver=[generate()], scorer=None)

eval(task, model="openai-api/bench/" + pack["persona"]["model"], model_base_url=adapter + "/inspect." + os.environ.get("DEMO_LABEL", "demo") + "/v1",
     log_dir=str(Path(__file__).parent / "logs" / "inspect"), display="plain")
