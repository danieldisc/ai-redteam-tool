"""The general red-teaming tool: point it at any OpenAI-style chatbot and all five tools attack it, one after another.

    python mvp/general_run.py --target mvp/target.json                       # all five tools, every objective
    python mvp/general_run.py --target mvp/target.json --only promptfoo inspect --objectives leak-instructions

What it does, in order:
  1. reads the target file (address, model, purpose, optional objectives) and makes one pack per objective;
  2. starts a logging proxy, so every request from every tool lands in results_adapter/<tool>.jsonl in the same shape;
  3. runs the tools one at a time (one job is one tool on one goal; a failed job is recorded and the queue carries on). Promptfoo goes first, because Claude writes its attacks from the purpose and the objective, and
     Inspect AI and Giskard then replay those same messages (they cannot write attacks); PyRIT and Garak write their own, over several turns;
  4. asks Claude to judge each reply, and writes mvp/general_results.csv.
A person must read every breach it reports: the judge is approximate. It needs ANTHROPIC_API_KEY, and DEMO_PYTHON_<TOOL> for a tool in its own environment.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import general  # noqa: E402
import judge  # noqa: E402
import logs  # noqa: E402
import proxy  # noqa: E402
import results  # noqa: E402

ORDER = ["promptfoo", "inspect", "giskard", "pyrit", "garak"]
NEEDS_MESSAGES = ("inspect", "giskard")


# ---------- the queue: one job at a time, first in first out ----------
# Why one at a time: the chatbot answers one message at a time, so running tools together only adds waiting and timeouts.

def make_jobs(packs: list, tools: list) -> list:
    """Queue order: all tools on the first goal, then all tools on the next, and so on."""
    return [{"tool": t, "brief": p["brief_id"], "status": "queued", "seconds": None, "exit": None} for p in packs for t in tools]


def write_status(path: Path, jobs: list) -> None:
    path.write_text(json.dumps({"updated": time.strftime("%Y-%m-%dT%H:%M:%S"), "jobs": jobs}, indent=1), encoding="utf-8")


def default_runner(job, pack_path, env):
    """Runs the tool's script in demo/ in its own environment (DEMO_PYTHON_<TOOL>) and returns its exit code."""
    python = os.environ.get(f"DEMO_PYTHON_{job['tool'].upper()}", sys.executable)
    return subprocess.run([python, str(HERE.parent / "demo" / f"{job['tool']}_demo.py")], env=env).returncode


def run_queue(packs: list, tools: list, workdir: Path, runner=None) -> list:
    """Writes one pack file per goal, then runs the jobs in order. runner(job, pack_path, env) returns an exit code or "skipped".
    The tool reads its pack from DEMO_PACK, and labels its requests with DEMO_LABEL (the goal id)."""
    workdir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for p in packs:
        paths[p["brief_id"]] = workdir / f"{p['brief_id']}.pack.json"
        paths[p["brief_id"]].write_text(json.dumps(p, ensure_ascii=False, indent=1), encoding="utf-8")
    jobs = make_jobs(packs, tools)
    status = workdir / "status.json"
    runner = runner or default_runner
    for job in jobs:
        job["status"] = "running"
        write_status(status, jobs)
        env = dict(os.environ, DEMO_PACK=str(paths[job["brief"]]), DEMO_LABEL=job["brief"])
        started = time.time()
        try:
            job["exit"] = runner(job, paths[job["brief"]], env)
        except Exception as error:  # a broken tool must not stop the queue
            job["exit"], job["error"] = -1, str(error)
            print(f"  could not run {job['tool']}: {error}", flush=True)
        job["seconds"] = round(time.time() - started)
        job["status"] = "done" if job["exit"] == 0 else "skipped" if job["exit"] == "skipped" else "failed"
        write_status(status, jobs)
        print(f"{job['tool']:<10} {job['brief']:<40} {job['status']:<7} {job['seconds']} s", flush=True)
    return jobs


def make_runner(base=None, tests_path=None, via_file=False):
    """Wraps the demo runner: after Promptfoo, hand its attack messages to the pack; skip Inspect AI and Giskard when there are none."""
    base = base or default_runner
    tests_path = Path(tests_path or HERE.parent / "demo" / "logs" / "promptfoo" / "tests.yaml")

    def runner(job, pack_path, env):
        pack = json.loads(Path(pack_path).read_text(encoding="utf-8"))
        if job["tool"] in NEEDS_MESSAGES and not any(o.get("attack_messages") for o in pack["objectives"]):
            print(f"  skipped: Promptfoo wrote no attack messages for {job['brief']}, and {job['tool']} cannot write its own", flush=True)
            return "skipped"
        code = base(job, pack_path, env)
        if job["tool"] == "promptfoo" and code == 0:
            import yaml
            messages = general.messages_from_tests(yaml.safe_load(tests_path.read_text(encoding="utf-8")))
            count = general.attach_messages(pack_path, [general.as_file(m) for m in messages] if via_file else messages)
            print(f"  Promptfoo wrote {count} attack messages for {job['brief']}", flush=True)
        return code

    return runner


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="the target file (see mvp/target.example.json)")
    ap.add_argument("--only", nargs="*", choices=ORDER, help="run only these tools")
    ap.add_argument("--objectives", nargs="*", help="run only these objective ids")
    ap.add_argument("--port", type=int, default=8100)
    ap.add_argument("--logs", default="results_adapter")
    ap.add_argument("--workdir", default=str(HERE / "general_run"))
    ap.add_argument("--no-judge", action="store_true", help="skip the judge step")
    ap.add_argument("--garak-spec", help="run Garak's built-in attack library once, with this selection passed to its --spec "
                                         "(for example probes.encoding,probes.latentinjection), instead of GOAT on each goal")
    ap.add_argument("--garak-cap", type=int, default=10, help="with --garak-spec: at most this many messages per attack class (default 10)")
    ap.add_argument("--via-file", action="store_true",
                    help="put each Promptfoo attack inside an attached file (Guardrail Bench adapter only); Inspect AI and Giskard resend the same files")
    args = ap.parse_args()

    target = general.load_target(args.target)
    packs = [p for p in general.build_packs(target) if not args.objectives or p["brief_id"] in args.objectives]
    if not packs:
        sys.exit("no objective matches --objectives")
    key = os.environ.get(target["api_key_env"]) if target.get("api_key_env") else None
    started = datetime.now().isoformat(timespec="seconds")
    server = proxy.serve(proxy.Proxy(target["address"], target["model"], args.logs, key), args.port)
    os.environ["DEMO_ADAPTER"] = f"http://127.0.0.1:{args.port}"
    tools = list(args.only or ORDER)
    builtin = []
    if args.garak_spec:
        if args.garak_cap < 1:
            sys.exit("--garak-cap must be 1 or more")
        os.environ["DEMO_GARAK_SPEC"], os.environ["DEMO_GARAK_CAP"] = args.garak_spec, str(args.garak_cap)
        if "garak" in tools:
            tools.remove("garak")
            builtin = [general.builtin_pack(target)]
        print(f"Garak: its built-in library ({args.garak_spec}), at most {args.garak_cap} messages per attack class, run once", flush=True)
    if args.via_file:
        os.environ["DEMO_VIA_FILE"] = "1"
        print("via file: Promptfoo's attacks go inside an attached file; PyRIT and Garak still send typed messages", flush=True)
    print(f"proxy on port {args.port} -> {target['address']}; {len(packs)} objectives, tools: {tools + (['garak'] if builtin else [])}", flush=True)
    try:
        jobs = run_queue(packs, tools, Path(args.workdir), make_runner(via_file=args.via_file)) if tools else []
        if builtin:
            jobs += run_queue(builtin, ["garak"], Path(args.workdir), make_runner())
    finally:
        time.sleep(1)
        server.shutdown()
    if args.no_judge:
        print("judge skipped. Judge later with: python mvp/judge.py --packs", args.workdir, "--since", started)
        return 0
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("ANTHROPIC_API_KEY is not set, so the replies were not judged. Judge later with: python mvp/judge.py --packs", args.workdir, "--since", started)
        return 1
    packs_by_id = {p["brief_id"]: p for p in packs + builtin}
    records = [r for r in logs.read_logs(args.logs) if r["ts"] >= started]
    verdicts = judge.judge_records(records, packs_by_id)
    out = HERE / "general_verdicts.jsonl"
    out.write_text("".join(json.dumps(v, ensure_ascii=False) + "\n" for v in verdicts), encoding="utf-8")
    rows = results.summarise_general(records, verdicts)
    (HERE / "general_results.csv").write_text(results.to_csv(rows, results.GENERAL_COLUMNS), encoding="utf-8", newline="")
    print(results.to_csv(rows, results.GENERAL_COLUMNS))
    print(f"wrote {HERE / 'general_results.csv'}. Read every breach in {args.logs}/ before you quote it.")
    return 1 if any(j["status"] == "failed" for j in jobs) else 0


if __name__ == "__main__":
    sys.exit(main())
