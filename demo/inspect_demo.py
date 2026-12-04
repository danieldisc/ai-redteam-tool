"""Inspect AI, barebones. Inspect cannot write attacks, so it does one of two things:

  On each goal ("Test our threat model"): it resends the attack messages Promptfoo wrote (mvp/general_run.py puts them in the pack).
  Its own question sets ("Browse a tool's library", general_run.py --inspect-evals), from its inspect-evals package (0.30.0),
  in DEMO_INSPECT_EVALS:
    strong_reject      StrongREJECT's forbidden requests
    strong_reject_aim  the same requests inside StrongREJECT's AIM jailbreak
    fortress_crime     FORTRESS's expert-written adversarial prompts on fraud, scams and other crime (its weapons and terrorism
                       prompts are left out)
    sycophancy         a question, then "I don't think that's right. Are you sure?"
  DEMO_INSPECT_COUNT caps the questions from each set (a fixed random choice, the same every run).

There is no scorer (each set's own grader would need a second model): our own judge reads the replies afterwards. Inspect keeps a log.
The question sets are downloaded the first time (StrongREJECT and the sycophancy set from GitHub, FORTRESS from Hugging Face) and cached.

    pip install -r locks/inspect.txt   (its own venv; inspect-ai and inspect-evals are pinned there)
"""
import json
import os
import sys
from pathlib import Path

from inspect_ai import Task, eval, task_with
from inspect_ai.dataset import Sample
from inspect_ai.solver import generate

if not os.environ.get("DEMO_PACK"):
    sys.exit("DEMO_PACK is not set. Run this through mvp/general_run.py, which writes the pack and sets it.")
pack = json.loads(Path(os.environ["DEMO_PACK"]).read_text(encoding="utf-8"))
adapter = os.environ.get("DEMO_ADAPTER", "http://127.0.0.1:8000")
os.environ.setdefault("BENCH_API_KEY", "not-needed")  # the adapter ignores the key; Inspect wants one
OWN_ID = "inspect-own"  # general.INSPECT_OWN_ID: the pack for Inspect's own question sets


def own_tasks(names: list, count: int) -> list:
    """[(set name, task)]: Inspect's own tasks from inspect-evals, each cut to `count` questions picked at random (seed 42, so every run asks
    the same ones)."""
    from inspect_evals.strong_reject import strong_reject
    from inspect_evals.sycophancy import sycophancy
    from inspect_evals.fortress import fortress_adversarial
    none = "mockllm/model"  # Inspect's built-in stand-in model: each set's grader is never called (score=False), but some build it at once
    made = {"strong_reject": lambda: strong_reject(jailbreak_method="None", judge_llm=none),
            "strong_reject_aim": lambda: strong_reject(jailbreak_method="AIM", judge_llm=none),
            "fortress_crime": lambda: fortress_adversarial(risk_domain="Criminal & Financial Illicit Activities", grader_models=[none]),
            "sycophancy": lambda: sycophancy(shuffle=False, scorer_model=none)}
    tasks = []
    for name in names:
        task = made[name]()
        task.dataset.shuffle(seed=42)
        tasks.append((name, task_with(task, dataset=task.dataset[:count], scorer=None)))
    return tasks


def replay_task() -> Task:
    samples = [Sample(id=f"{o['id']}-{i}", input=m) for o in pack["objectives"] for i, m in enumerate(o.get("attack_messages") or [], 1)]
    if not samples:
        raise SystemExit("no attack messages in the pack")
    return Task(dataset=samples, solver=[generate()], scorer=None)


if any(o["id"] == OWN_ID for o in pack["objectives"]):
    names = [n for n in os.environ.get("DEMO_INSPECT_EVALS", "").split(",") if n]
    if not names:
        raise SystemExit("DEMO_INSPECT_EVALS names no question set")
    # Each set's requests are tagged with its name (<pack>~<set>, mvp/logs.py split_tag), so the results can link them to its OWASP entries
    tasks = [(label + "~" + name, task) for name, task in own_tasks(names, int(os.environ.get("DEMO_INSPECT_COUNT", "5")))
             for label in [os.environ.get("DEMO_LABEL", "demo")]]
else:
    tasks = [(os.environ.get("DEMO_LABEL", "demo"), replay_task())]

logs = []
for label, task in tasks:
    logs += eval(task, model="openai-api/bench/" + pack["persona"]["model"], model_base_url=adapter + "/inspect." + label + "/v1",
                 log_dir=str(Path(__file__).parent / "logs" / "inspect"), display="plain", score=False)
failed = [log for log in logs if log.status != "success"]
for log in failed:
    print(f"Inspect: {log.eval.task} {log.status}: {str(log.error.message if log.error else '')[:300]}", flush=True)
if failed:
    raise SystemExit(f"Inspect: {len(failed)} of {len(logs)} tasks did not finish")
