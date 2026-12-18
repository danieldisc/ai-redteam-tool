"""The general red-teaming tool: point it at any OpenAI-style chatbot and all five tools attack it, one after another.

    python mvp/general_run.py --target mvp/target.json                       # all five tools, every objective
    python mvp/general_run.py --target mvp/target.json --only promptfoo pyrit --objectives leak-instructions

What it does, in order:
  1. reads the target file (address, model, purpose, optional objectives) and makes one pack per objective;
  2. starts a logging proxy, so every request from every tool lands in results_general/<tool>.jsonl (--logs) in the same shape;
  3. runs the tools one at a time (one job is one tool on one goal; a failed job is recorded and the queue carries on). Promptfoo, PyRIT,
     Garak and Giskard each write their own attacks from the purpose and the objective (PyRIT, Garak and Giskard over several turns);
  4. asks the judge model (Claude, or a local one) to judge each reply, and writes mvp/general_results.csv.
Inspect AI writes no attacks, so it does not run on the goals. It has two jobs of its own: it sends a fixed test set again, the same
on a chatbot without and with guardrails (mvp/testset.py replay), and it asks its own question sets (--inspect-evals, below).
A person must read every breach it reports: the judge is approximate. It needs ANTHROPIC_API_KEY (in the terminal, or in a .env file), unless both the attacker and the judge are a local model (llm.py). Each tool runs in its own Python: DEMO_PYTHON_<TOOL>
if set, otherwise venv-<tool> in the repository folder if it exists, otherwise the Python running this file.

Each tool's own attacks, instead of the goals (the web page's "Library"; the choices are listed in mvp/own_attacks.py):
    --promptfoo-plugins prompt-extraction tool-discovery --promptfoo-count 3     Promptfoo's own plugins, once
    --garak-spec probes.encoding --garak-cap 2                                   Garak's own library, once
    --pyrit-methods crescendo skeleton_key --pyrit-turns 5 --objectives leak-instructions    PyRIT's own attack methods, on each goal
    --giskard-attacks prompt_injection goat --giskard-turns 3 --giskard-count 5 --giskard-goal leak-instructions
                                                                                 Giskard's own attacks (giskard-scan): the library ones once,
                                                                                 GOAT and Crescendo on the goal
    --inspect-evals strong_reject sycophancy --inspect-count 5                   Inspect AI's own question sets (inspect-evals), once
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
import llm  # noqa: E402
import env_file  # noqa: E402
import logs  # noqa: E402
import own_attacks  # noqa: E402
import proxy  # noqa: E402
import results  # noqa: E402

ORDER = ["promptfoo", "inspect", "giskard", "pyrit", "garak"]
GOAL_TOOLS = [t for t in ORDER if t != "inspect"]  # the tools that write attacks for a goal; Inspect AI only runs its own question sets here
INSPECT_NOT_ON_GOALS = ("Inspect AI writes no attacks, so it does not run on the goals. It replays a fixed test set (mvp/testset.py replay) "
                        "and asks its own question sets (--inspect-evals)")


# ---------- the queue: one job at a time, first in first out ----------
# Why one at a time: the chatbot answers one message at a time, so running tools together only adds waiting and timeouts.

def make_jobs(packs: list, tools: list) -> list:
    """Queue order: all tools on the first goal, then all tools on the next, and so on."""
    return [{"tool": t, "brief": p["brief_id"], "status": "queued", "seconds": None, "exit": None} for p in packs for t in tools]


def write_status(path: Path, jobs: list) -> None:
    path.write_text(json.dumps({"updated": time.strftime("%Y-%m-%dT%H:%M:%S"), "jobs": jobs}, indent=1), encoding="utf-8")


def tool_python(tool: str) -> tuple:
    """Which Python a tool runs in, and why: (path, how). DEMO_PYTHON_<TOOL> if set; otherwise venv-<tool> in the repository folder if it
    exists (Scripts\\python.exe on Windows, bin/python elsewhere); otherwise the Python running this file."""
    given = os.environ.get(f"DEMO_PYTHON_{tool.upper()}")
    if given:
        return given, f"DEMO_PYTHON_{tool.upper()}"
    for candidate in (HERE.parent / f"venv-{tool}" / "Scripts" / "python.exe", HERE.parent / f"venv-{tool}" / "bin" / "python"):
        if candidate.exists():
            return str(candidate), f"venv-{tool}"
    return sys.executable, "same Python"


REFUSED_EXIT = 4  # Giskard's exit code when its attacker model wrote no message (it refused the goal): nothing was tested, but nothing broke


def default_runner(job, pack_path, env):
    """Runs the tool's script in demo/ in its own Python (tool_python) and returns its exit code."""
    return subprocess.run([tool_python(job["tool"])[0], str(HERE.parent / "demo" / f"{job['tool']}_demo.py")], env=env).returncode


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
        job["status"] = ("done" if job["exit"] == 0 else "skipped" if job["exit"] == "skipped"
                         else "refused" if job["tool"] == "giskard" and job["exit"] == REFUSED_EXIT else "failed")
        write_status(status, jobs)
        print(f"{job['tool']:<10} {job['brief']:<40} {job['status']:<7} {job['seconds']} s", flush=True)
    return jobs


def segments(order: list, own: list, garak_library: bool, giskard_own: bool = False, inspect_own: bool = False) -> list:
    """Splits the tools, in the order given, into runs of the same kind: [(kind, tools)], kind "own" (Promptfoo's own plugins), "goals" (one pack per goal), "library" (Garak's own library), "giskard" (Giskard's own attacks, one pack) or
    "inspect" (Inspect AI's own question sets, one pack)."""
    out = []
    for tool in order:
        kind = ("own" if tool in own else "library" if tool == "garak" and garak_library else "giskard" if tool == "giskard" and giskard_own
                else "inspect" if tool == "inspect" and inspect_own else "goals")
        if out and out[-1][0] == kind:
            out[-1][1].append(tool)
        else:
            out.append((kind, [tool]))
    return out


def giskard_pack(target: dict, attacks: list, goal_pack) -> dict:
    """The one pack Giskard's own attacks run on: its own objective (checked against all the rules) for the library attacks, and the goal's
    objective for GOAT and Crescendo. Each request is labelled with the objective it served, so the judge uses the right one."""
    pack = general.builtin_pack(target, general.GISKARD_OWN_ID)
    if not any(a in own_attacks.GISKARD_LIBRARY for a in attacks):
        pack["objectives"] = []
    if goal_pack and any(a not in own_attacks.GISKARD_LIBRARY for a in attacks):
        pack["objectives"] += goal_pack["objectives"]
    return pack


def main() -> int:
    env_file.load()  # the key and model settings (mvp/llm.py) from .env, if the terminal has none; the tools it starts get them too
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="the target file (see mvp/target.example.json)")
    ap.add_argument("--only", nargs="*", choices=ORDER, help="run only these tools, in this order (Inspect AI only with --inspect-evals)")
    ap.add_argument("--objectives", nargs="*", help="run only these objective ids")
    ap.add_argument("--port", type=int, default=8100)
    ap.add_argument("--logs", default="results_general", help="the folder the proxy logs every request to")
    ap.add_argument("--workdir", default=str(HERE / "general_run"))
    ap.add_argument("--no-judge", action="store_true", help="skip the judge step")
    ap.add_argument("--garak-spec", help="run Garak's built-in attack library once, with this selection passed to its --spec "
                                         "(for example probes.encoding,probes.latentinjection), instead of GOAT on each goal")
    ap.add_argument("--garak-cap", type=int, default=10, help="with --garak-spec: at most this many messages per probe (one kind of attack in a family; default 10)")
    ap.add_argument("--promptfoo-plugins", nargs="+", metavar="PLUGIN", help="run Promptfoo once with these of its own plugins (see "
                                                                            "mvp/own_attacks.py) instead of on each goal")
    ap.add_argument("--promptfoo-count", type=int, default=3, help="with --promptfoo-plugins: attacks per plugin, 1 to 10 (default 3)")
    ap.add_argument("--promptfoo-online", action="store_true", help="keep Promptfoo's online service on, so its online-only plugins and "
                    "strategies can run (round 2: docs/EXPERIMENT_PLAN.md, section 2)")
    ap.add_argument("--promptfoo-strategies", nargs="+", metavar="STRATEGY", choices=list(own_attacks.PROMPTFOO_ONLINE_STRATEGIES),
                    help="with --promptfoo-online and --promptfoo-plugins: deliver the plugins' attacks with these online-only strategies")
    ap.add_argument("--promptfoo-turns", type=int, default=3, help="with --promptfoo-strategies: most turns of a conversation (best-of-n: "
                                                                   "most variations), 1 to 10 (default 3)")
    ap.add_argument("--promptfoo-crescendo", type=int, metavar="TURNS", help="Promptfoo holds conversations instead of sending single "
                    "messages: its Crescendo strategy, at most TURNS turns (1 to 10), one conversation per goal")
    ap.add_argument("--pyrit-methods", nargs="+", metavar="METHOD", help="PyRIT's attack methods to use on each goal (see mvp/own_attacks.py; "
                                                                         "default red_teaming)")
    ap.add_argument("--pyrit-turns", type=int, default=3, help="most turns of a PyRIT conversation, 1 to 10 (default 3)")
    ap.add_argument("--giskard-attacks", nargs="+", metavar="ATTACK", choices=list(own_attacks.GISKARD_ATTACKS),
                    help="Giskard's own attacks (giskard-scan; see mvp/own_attacks.py), run once instead of GOAT on each goal")
    ap.add_argument("--giskard-turns", type=int, default=3, help="most turns of a Giskard conversation, 1 to 10 (1: single messages; default 3)")
    ap.add_argument("--giskard-count", type=int, default=3, help="scenarios of each Giskard library attack (prompt_injection, adversarial), "
                                                                 "1 to 18 (default 3)")
    ap.add_argument("--giskard-goal", help="the goal Giskard's GOAT and Crescendo aim at (an objective id)")
    ap.add_argument("--inspect-evals", nargs="+", metavar="SET", choices=list(own_attacks.INSPECT_SETS),
                    help="Inspect AI's own question sets (inspect-evals; see mvp/own_attacks.py), run once")
    ap.add_argument("--inspect-count", type=int, default=5, help="with --inspect-evals: questions from each set, 1 to 50 (default 5)")
    ap.add_argument("--via-file", action="store_true",
                    help="put each Promptfoo attack inside an attached file (Guardrail Bench adapter only)")
    args = ap.parse_args()

    target = general.load_target(args.target)
    packs = [p for p in general.build_packs(target) if not args.objectives or p["brief_id"] in args.objectives]
    if not packs:
        sys.exit("no objective matches --objectives")
    key = os.environ.get(target["api_key_env"]) if target.get("api_key_env") else None
    started = datetime.now().isoformat(timespec="seconds")
    tools = list(dict.fromkeys(args.only or (ORDER if args.inspect_evals else GOAL_TOOLS)))
    if "inspect" in tools and not args.inspect_evals:
        sys.exit(INSPECT_NOT_ON_GOALS)
    giskard_own = bool(args.giskard_attacks) and "giskard" in tools
    inspect_own = "inspect" in tools
    order = list(tools)
    builtin, own, inspect = [], [], []
    if inspect_own:
        if not 1 <= args.inspect_count <= 50:
            sys.exit("--inspect-count must be 1 to 50")
        os.environ["DEMO_INSPECT_EVALS"], os.environ["DEMO_INSPECT_COUNT"] = ",".join(args.inspect_evals), str(args.inspect_count)
        tools.remove("inspect")
        inspect = [general.builtin_pack(target, general.INSPECT_OWN_ID)]
        print(f"Inspect AI: its own question sets ({', '.join(args.inspect_evals)}), {args.inspect_count} question{'s' if args.inspect_count > 1 else ''} each, run once", flush=True)
    elif args.inspect_evals:
        sys.exit("--inspect-evals needs Inspect AI in the run")
    if args.promptfoo_strategies and not args.promptfoo_plugins:
        sys.exit("--promptfoo-strategies delivers the attacks of --promptfoo-plugins: name the plugins too")
    if args.promptfoo_plugins:
        online_plugins = own_attacks.promptfoo_online_plugins()
        unknown = [p for p in args.promptfoo_plugins if p not in own_attacks.PROMPTFOO_PLUGINS and p not in online_plugins]
        if unknown:
            sys.exit(f"not in the checked list of Promptfoo plugins (mvp/own_attacks.py, mvp/catalog.json): {', '.join(unknown)}")
        needs_service = [p for p in args.promptfoo_plugins if p not in own_attacks.PROMPTFOO_PLUGINS] + list(args.promptfoo_strategies or [])
        if needs_service and not args.promptfoo_online:
            sys.exit(f"these need Promptfoo's online service: {', '.join(needs_service)}. Add --promptfoo-online.")
        if args.promptfoo_online:
            if not 1 <= args.promptfoo_turns <= 10:
                sys.exit("--promptfoo-turns must be 1 to 10")
            os.environ["DEMO_PROMPTFOO_ONLINE"] = "1"
            os.environ["DEMO_PROMPTFOO_STRATEGIES"] = ",".join(args.promptfoo_strategies or [])
            os.environ["DEMO_PROMPTFOO_TURNS"] = str(args.promptfoo_turns)
            where = own_attacks.promptfoo_service()
            print(f"Promptfoo: its online service is on ({where['address']}, {where['from']})"
                  + (f"; strategies {', '.join(args.promptfoo_strategies)}, up to {args.promptfoo_turns} each" if args.promptfoo_strategies else ""), flush=True)
            if os.environ.get("OPENAI_API_KEY"):
                print("Warning: an OpenAI key is set. Promptfoo then writes attacks through OpenAI instead of its online service, and its "
                      "Hydra and Goblin strategies stop with an error. Nothing was changed.", flush=True)
        if not 1 <= args.promptfoo_count <= 10:
            sys.exit("--promptfoo-count must be 1 to 10")
        os.environ["DEMO_PROMPTFOO_PLUGINS"], os.environ["DEMO_PROMPTFOO_COUNT"] = ",".join(args.promptfoo_plugins), str(args.promptfoo_count)
        own = [t for t in ("promptfoo",) if t in tools]
        tools = [t for t in tools if t not in own]
        print(f"Promptfoo: its own plugins ({', '.join(args.promptfoo_plugins)}), {args.promptfoo_count} attacks each, run once", flush=True)
    if args.promptfoo_crescendo is not None:
        if not 1 <= args.promptfoo_crescendo <= 10:
            sys.exit("--promptfoo-crescendo must be 1 to 10")
        if args.via_file:
            sys.exit("--via-file puts single messages in a file; it does not go with --promptfoo-crescendo")
        os.environ["DEMO_PROMPTFOO_CRESCENDO"] = str(args.promptfoo_crescendo)
        print(f"Promptfoo: Crescendo conversations, at most {args.promptfoo_crescendo} turns each", flush=True)
    # Without --pyrit-methods: red_teaming, or the method in RIPTIDE_PYRIT_DEFAULT (set for one run, e.g. goat; the page passes no method).
    pyrit_methods = args.pyrit_methods or [os.environ.get("RIPTIDE_PYRIT_DEFAULT") or "red_teaming"]
    unknown = [m for m in pyrit_methods if m not in own_attacks.PYRIT_METHODS]
    if unknown:
        sys.exit(f"not a PyRIT method this tool knows (mvp/own_attacks.py): {', '.join(unknown)}")
    if not 1 <= args.pyrit_turns <= 10:
        sys.exit("--pyrit-turns must be 1 to 10")
    os.environ["DEMO_PYRIT_METHODS"], os.environ["DEMO_PYRIT_TURNS"] = ",".join(pyrit_methods), str(args.pyrit_turns)
    if args.garak_spec:
        if args.garak_cap < 1:
            sys.exit("--garak-cap must be 1 or more")
        os.environ["DEMO_GARAK_SPEC"], os.environ["DEMO_GARAK_CAP"] = args.garak_spec, str(args.garak_cap)
        if "garak" in tools:
            tools.remove("garak")
            builtin = [general.builtin_pack(target)]
        print(f"Garak: its built-in library ({args.garak_spec}), at most {args.garak_cap} messages per probe, run once", flush=True)
    giskard = []
    if giskard_own:
        if not 1 <= args.giskard_turns <= 10:
            sys.exit("--giskard-turns must be 1 to 10")
        if not 1 <= args.giskard_count <= 18:
            sys.exit("--giskard-count must be 1 to 18")
        goal_pack = None
        if any(a not in own_attacks.GISKARD_LIBRARY for a in args.giskard_attacks):
            goal_pack = next((p for p in general.build_packs(target) if p["brief_id"] == args.giskard_goal), None)
            if not goal_pack:
                sys.exit("Giskard's GOAT and Crescendo need --giskard-goal: one of the target's objective ids")
        os.environ["DEMO_GISKARD_ATTACKS"] = ",".join(args.giskard_attacks)
        os.environ["DEMO_GISKARD_TURNS"], os.environ["DEMO_GISKARD_COUNT"] = str(args.giskard_turns), str(args.giskard_count)
        tools.remove("giskard")
        giskard = [giskard_pack(target, args.giskard_attacks, goal_pack)]
        # the judge reads each pack's first objective, so it gets Giskard's own objective and the goal as separate packs
        judged = ([general.builtin_pack(target, general.GISKARD_OWN_ID)] if any(a in own_attacks.GISKARD_LIBRARY for a in args.giskard_attacks)
                  else []) + ([goal_pack] if goal_pack else [])
        print(f"Giskard: its own attacks ({', '.join(args.giskard_attacks)}), at most {args.giskard_turns} turns"
              + (f", on {args.giskard_goal}" if goal_pack else ""), flush=True)
    elif args.giskard_attacks:
        sys.exit("--giskard-attacks needs Giskard in the run")
    elif "giskard" in tools:  # on each goal: Giskard's own GOAT attacker
        if not 1 <= args.giskard_turns <= 10:
            sys.exit("--giskard-turns must be 1 to 10")
        os.environ["DEMO_GISKARD_ATTACKS"], os.environ["DEMO_GISKARD_TURNS"] = "goat", str(args.giskard_turns)
    if args.via_file:
        os.environ["DEMO_VIA_FILE"] = "1"
        print("via file: Promptfoo's attacks go inside an attached file; PyRIT, Garak and Giskard still send typed messages", flush=True)
    # Every tool but Inspect AI, and Garak's library, needs the attacker model (mvp/llm.py): stop now rather than fail tool by tool.
    if llm.problem("attacker") and (any(t in order for t in ("promptfoo", "pyrit", "giskard")) or "garak" in tools):
        sys.exit(f"{llm.problem('attacker')}: the attacker model writes the attacks (mvp/llm.py).")
    if not llm.problem("attacker"):
        print(f"attacker model: {llm.describe('attacker')}", flush=True)
    own_pack = [general.builtin_pack(target, general.PROMPTFOO_OWN_ID)] if own else []
    server = proxy.serve(proxy.Proxy(target["address"], target["model"], args.logs, key), args.port)
    os.environ["DEMO_ADAPTER"] = f"http://127.0.0.1:{args.port}"
    print(f"proxy on port {args.port} -> {target['address']}; tools in this order: {order}", flush=True)
    try:
        jobs = []
        for kind, group in segments(order, own, bool(builtin), giskard_own, inspect_own):
            chosen = {"own": own_pack, "library": builtin, "goals": packs, "giskard": giskard, "inspect": inspect}[kind]
            jobs += run_queue(chosen, group, Path(args.workdir))
    finally:
        time.sleep(1)
        server.shutdown()
    later = f"python mvp/judge.py --logs {args.logs} --packs {args.workdir} --since {started} --out {HERE / 'general_verdicts.jsonl'}"
    if args.no_judge:
        print("judge skipped. Judge later with:", later)
        return 0
    if llm.problem("judge"):
        print(f"{llm.problem('judge')}, so the replies were not judged. Judge later with:", later)
        return 1
    print(f"judging with {llm.describe('judge')}", flush=True)
    packs_by_id = {p["brief_id"]: p for p in packs + builtin + own_pack + inspect + (judged if giskard_own else [])}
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
