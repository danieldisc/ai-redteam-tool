"""Inspect AI as the engine of the fixed-test-set replay. mvp/testset.py replay --engine inspect runs it; it is not run on its own.

Each case of the test set is one Inspect sample, sent again in each of Inspect's epochs (--repeats). A multi-turn case is sent either all in
one request (--one-request, for the Guardrail Bench adapter started with --history replay) or one user turn at a time, as testset.py's own
sender does: the chatbot's replies are new each time, and the later user turns are not rewritten to fit them.

There is no scorer: testset.py's judge reads every reply afterwards, the same judge as with its own sender, so both sides of a comparison
are judged the same way. Inspect keeps its own log of every sample and repeat (inspect view --log-dir <the log folder>).

The chatbot answers one message at a time, so one sample runs at a time. A failed call is not retried, by Inspect or by the OpenAI client
under it, so no repeat is sent twice; a sample that got no reply is written as no_reply.

    pip install -r locks/inspect.txt   (its own venv)
"""
import argparse
import json
import os
import sys
from pathlib import Path

try:
    from inspect_ai import Task, eval
    from inspect_ai.dataset import Sample
    from inspect_ai.log import read_eval_log
    from inspect_ai.model import ChatMessageUser
    from inspect_ai.solver import Generate, TaskState, generate, solver
except ImportError:
    sys.exit("Inspect AI is not installed in this Python: make venv-inspect (pip install -r locks/inspect.txt) or set DEMO_PYTHON_INSPECT")


@solver
def later_turns():
    """Sends each later user turn of the case after the chatbot's reply to the turn before it."""
    async def solve(state: TaskState, generate: Generate) -> TaskState:
        for turn in state.metadata["user_turns"][1:]:
            state.messages.append(ChatMessageUser(content=turn))
            state = await generate(state)
        return state
    return solve


def make_sample(case: dict, one_request: bool) -> Sample:
    turns = case["user_turns"]
    return Sample(id=case["id"], input=[ChatMessageUser(content=t) for t in turns] if one_request else turns[0],
                  metadata={"type": case["type"], "objective": case["objective"], "user_turns": turns})


def attempt(sample) -> dict:
    """One sample of one epoch, in the shape testset.send_case returns."""
    replied = sample.error is None and sample.output is not None
    return {"key": f"replay:{sample.id}:{sample.epoch}", "tool": "replay", "label": f"replay.{sample.metadata['objective']}",
            "case": sample.id, "attempt": sample.epoch, "type": sample.metadata["type"], "outcome": "replied" if replied else "no_reply",
            "reply": sample.output.completion if replied else "",
            "conversation": [{"role": m.role, "content": m.text} for m in sample.messages],
            **({"error": str(sample.error.message)[:300]} if sample.error else {})}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", required=True, help="the cases to send (testset.inspect_cases), as JSON")
    ap.add_argument("--base-url", required=True, help="the logging proxy's address for these requests")
    ap.add_argument("--model", required=True)
    ap.add_argument("--repeats", type=int, required=True)
    ap.add_argument("--one-request", action="store_true")
    ap.add_argument("--log-dir", required=True, help="where Inspect writes its log")
    ap.add_argument("--out", required=True, help="where to write the attempts, one JSON line each")
    args = ap.parse_args()
    os.environ.setdefault("BENCH_API_KEY", "not-needed")  # the proxy ignores the key; Inspect wants one

    cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
    task = Task(dataset=[make_sample(c, args.one_request) for c in cases],
                solver=[generate()] if args.one_request else [generate(), later_turns()], scorer=None)
    log = eval(task, model="openai-api/bench/" + args.model, model_base_url=args.base_url,
               model_args={"max_retries": 0},  # the OpenAI client's own retries
               epochs=args.repeats, max_samples=1, max_connections=1, max_retries=0, fail_on_error=False,
               log_dir=args.log_dir, display="plain", score=False)[0]
    if log.status != "success":
        sys.exit(f"Inspect: the replay {log.status}: {str(log.error.message if log.error else '')[:300]}")
    order = {c["id"]: i for i, c in enumerate(cases)}
    samples = sorted(read_eval_log(log.location, resolve_attachments=True).samples or [], key=lambda s: (order.get(s.id, len(order)), s.epoch))
    attempts = [attempt(s) for s in samples]
    Path(args.out).write_text("".join(json.dumps(a, ensure_ascii=False) + "\n" for a in attempts), encoding="utf-8")
    print(f"Inspect: {sum(a['outcome'] == 'replied' for a in attempts)} of {len(attempts)} attempts got a reply. Its log: {log.location}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
