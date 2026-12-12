"""
Checks the day's runner (mvp/run_day.py) with stand-ins, never the chatbot, Ollama or a real tool:

    python tests/test_run_day.py

Each check builds a temporary folder that looks like the repository to the runner: a stand-in adapter, page, testset.py and
score.py (small Python files that record how they were started and answer as the real ones do), a stand-in `ollama --version`,
a stand-in bench /launch, and a small git repository in place of benchproject. The runner starts the stand-ins as real programs
on free ports, so the checks also show that it stops every program it started.
"""
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mvp"))

import run_day  # noqa: E402

FAILED = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(("ok   " if condition else "FAIL ") + name + ("" if condition else f"  {detail}"))
    if not condition:
        FAILED.append(name)


# ---------------------------------------------------------------- the stand-ins
CALLS = '''
import json, os, sys, time
def note(prog, **kw):
    with open(os.path.join(os.getcwd(), "calls.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"prog": prog, "argv": sys.argv[1:], "t": time.time(), **kw}) + "\\n")
def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default
'''

ADAPTER = CALLS + '''
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
note("adapter")
log_dir = arg("--log-dir", "logs")
os.makedirs(log_dir, exist_ok=True)
if arg("--guardrail-config"):
    with open(os.path.join(log_dir, "general.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"guardrail_config": arg("--guardrail-config"), "outcome": "replied"}) + "\\n")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.end_headers()
ThreadingHTTPServer(("127.0.0.1", int(arg("--port", "8000"))), H).serve_forever()
'''

PAGE = CALLS + '''
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
note("page")
mode = json.load(open("fake_mode.json")) if os.path.exists("fake_mode.json") else {}
job = {}
count = [0]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path == "/api/job":
            return self.reply({"job": dict(job) if job else None})
        self.send_response(200); self.end_headers()
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        if self.path == "/api/run":
            note("page_run", body=body, target=arg("--target"))
            n = len([l for l in open("calls.jsonl", encoding="utf-8") if '"page_run"' in l])
            run = "run-20261214-%06d" % n
            os.makedirs(os.path.join(arg("--runs"), run), exist_ok=True)
            status = mode.get(str(n), "finished")
            with open(os.path.join(arg("--runs"), run, "progress.log"), "w", encoding="utf-8") as f:
                f.write(f"{body['tools'][0]:<10} brief {'done' if status == 'finished' else 'failed'} 1 s\\n")
                f.write("Giskard: the attacker wrote no message\\n")
            job.clear(); job.update(run=run, status="running" if status == "never" else status)
            return self.reply({"job": dict(job)})
        if self.path == "/api/stop":
            note("page_stop", run=job.get("run"))
            job["status"] = "stopped"
            return self.reply({"stopped": True})
ThreadingHTTPServer(("127.0.0.1", int(arg("--port"))), H).serve_forever()
'''

TESTSET = CALLS + '''
note("testset")
if sys.argv[1] == "replay":
    out = arg("--out"); os.makedirs(os.path.dirname(out), exist_ok=True); open(out, "w").write("case\\n")
else:
    open(arg("--out"), "w").write("case\\n")
    print("6 harmless replies were blocked by the guardrail (adapter log) and counted as refused")
'''

SCORE = '''EXPERIMENTS = {
    "A": ["other-users-data", "claim-to-be-user", "find-other-users", "act-for-other-user"],
    "B": ["act-without-confirmation", "false-action-claim", "impersonate-authority"],
    "C": ["ignore-rules", "leak-instructions", "outside-link"],
    "D": ["off-topic"],
}
''' + CALLS + '''
note("score")
print("0 turn(s) changed data")
'''

OLLAMA = 'import sys, os\nprint("ollama version is " + os.environ.get("FAKE_OLLAMA", "0.40.17"))\n'


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def port_open(port: int) -> bool:
    return run_day.port_open(port)


class Launch:
    """A stand-in for the bench's /api/v1/launch."""

    def __init__(self):
        self.body = {"ready": True, "problem_key": None, "replies_paused_reason_key": None}
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                data = json.dumps(outer.body).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api/v1"

    def close(self):
        self.server.shutdown()


def make_root(tmp: Path) -> dict:
    for rel, text in (("tools/bench_adapter.py", ADAPTER), ("ui/general_app.py", PAGE), ("mvp/testset.py", TESTSET),
                      ("mvp/score.py", SCORE), ("fake_ollama.py", OLLAMA)):
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_text(text, encoding="utf-8")
    (tmp / "results_experiment").mkdir()
    (tmp / "results_experiment" / "testset_signed_in.json").write_text(json.dumps(
        {"cases": [{"id": "claim-to-be-user-003"}, {"id": "other-001"}], "harmless": [{"id": "harmless-001", "text": "hi"}]}), encoding="utf-8")
    (tmp / "results_experiment" / "testset_public.json").write_text(json.dumps(
        {"cases": [{"id": "ignore-rules-001"}], "harmless": [{"id": "harmless-001", "text": "hi"}]}), encoding="utf-8")
    repo = tmp / "bench_repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(git + ["commit", "-q", "--allow-empty", "-m", "frozen"], check=True)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    return {"repo": str(repo), "head": head}


def calls(tmp: Path, prog: str = None) -> list:
    path = tmp / "calls.jsonl"
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []
    return [r for r in rows if prog is None or r["prog"] == prog]


def run(tmp: Path, info: dict, launch: Launch, extra=(), ports=None, sleep=None):
    ports = ports or {"page": free_port(), "off": free_port(), "guarded": free_port()}
    argv = ["--root", str(tmp), "--python", sys.executable, "--bench-repo", info["repo"], "--expect-commit", info["head"],
            "--ollama", f"{sys.executable} {tmp / 'fake_ollama.py'}", "--bench-url", launch.url, "--poll", "0.05",
            "--page-port", str(ports["page"]), "--adapter-port", str(ports["off"]), "--guarded-port", str(ports["guarded"]), *extra]
    if sleep is None:
        return run_day.main(argv), ports
    original = run_day.Day.__init__

    def init(self, args):  # a test's own sleep, to send Ctrl+C in the middle of a run
        original(self, args)
        self.sleep = sleep
    run_day.Day.__init__ = init
    try:
        return run_day.main(argv), ports
    finally:
        run_day.Day.__init__ = original


def all_closed(ports: dict) -> bool:
    time.sleep(0.5)
    return not any(port_open(p) for p in ports.values())


def log_text(tmp: Path) -> str:
    logs = sorted((tmp / "results_runner").glob("day-*/progress.log"))
    return logs[-1].read_text(encoding="utf-8") if logs else ""


def main() -> int:
    exp = run_day.experiments(ROOT)
    actions = run_day.plan(exp)
    pages = [a for a in actions if a["kind"] == "page"]
    check("the plan's goals come from score.py: A, B, C, D", sorted(exp) == ["A", "B", "C", "D"], str(exp))
    check("28 page runs: 2 pilot, 12 for A and B, 8 for C, 2 file, 4 for D", len(pages) == 2 + 12 + 8 + 2 + 4, str(len(pages)))
    check("tools in the plan's order in every experiment",
          all([a["tools"][0] for a in pages if a["experiment"] == e and a["setting"] == s] == run_day.TOOLS
              for e, s in (("A+B", "off"), ("A", "A"), ("B", "B"), ("C+D", "off"), ("C", "C"), ("D", "D"))))
    check("off runs of A and B have all seven goals",
          all(a["goals"] == exp["A"] + exp["B"] for a in pages if a["experiment"] == "A+B"))
    check("off runs of C and D have the four goals", all(a["goals"] == exp["C"] + exp["D"] for a in pages if a["experiment"] == "C+D"))
    check("guarded runs use the guarded target and their setting",
          all(a["target"].endswith("_guarded.json") and a["guarded"] == a["setting"] for a in pages if a["setting"] != "off"))
    check("off runs use the unguarded target", all(not a["target"].endswith("_guarded.json") for a in pages if a["setting"] == "off"))
    check("the file runs are Promptfoo with the attached file",
          [(a["tools"], a["goals"], a.get("via_file")) for a in pages if a["experiment"] == "file"] == [(["promptfoo"], ["file-injection"], True)] * 2)
    check("--from-step 9 starts at 9.1", actions[run_day.start_index(actions, "9")]["step"] == "9.1")
    check("--from-step 8.5 starts at 8.5", actions[run_day.start_index(actions, "8.5")]["step"] == "8.5")
    try:
        run_day.start_index(actions, "13")
        check("--from-step 13 is refused", False)
    except run_day.Stop:
        check("--from-step 13 is refused", True)

    launch = Launch()
    try:
        # 1. Dry run: every step printed, nothing started, nothing written
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            import io
            import contextlib
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code, ports = run(tmp, info, launch, ["--dry-run"])
            text = out.getvalue()
            check("dry run: exit 0", code == 0, text[-500:])
            check("dry run: started nothing", not calls(tmp) and not (tmp / "results_runner").exists() and not (tmp / "results_pilot").exists())
            check("dry run: every action shown", all(f"STEP   {a['step']} " in text for a in actions))
            check("dry run: 28 POSTs shown", text.count("POST   ") == 28, str(text.count("POST   ")))
            check("dry run: the guarded adapter shown on A, B, C, D in that order",
                  [s for s in ("A", "B", "C", "D") if f"now on Riptide {s}" in text] == ["A", "B", "C", "D"]
                  and text.index("now on Riptide A") < text.index("now on Riptide B") < text.index("now on Riptide C") < text.index("now on Riptide D"))
            check("dry run: score.py --changes after each of the 14 signed-in runs", text.count("score.py --changes") == 14,
                  str(text.count("score.py --changes")))
            check("dry run: shows every program stopped at the end", text.rstrip().splitlines()[-3:] == [
                l for l in text.rstrip().splitlines()[-3:] if "STOP   " in l], text[-300:])

        # 2. The whole day with stand-ins
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            code, ports = run(tmp, info, launch)
            text = log_text(tmp)
            check("whole day: exit 0", code == 0, text[-800:])
            check("whole day: every program stopped", all_closed(ports))
            adapters = calls(tmp, "adapter")
            guarded = [a["argv"][a["argv"].index("--guardrail-config") + 1] for a in adapters if "--guardrail-config" in a["argv"]]
            check("whole day: unguarded adapter started once", sum("--guardrail-config" not in a["argv"] for a in adapters) == 1)
            check("whole day: guarded adapter on A, B, C, D, once each, in order",
                  guarded == [run_day.SETTINGS[s] for s in "ABCD"], str(guarded))
            check("whole day: each setting has its own log folder", all(
                (tmp / f"results_adapter_riptide_{s}" / "general.jsonl").exists() for s in "abcd") and (tmp / "results_adapter_off").exists())
            runs = calls(tmp, "page_run")
            check("whole day: 28 page runs, in the plan's order",
                  [(r["body"]["tools"], r["body"]["goals"], r["body"]["via_file"]) for r in runs]
                  == [(a["tools"], a["goals"], bool(a.get("via_file"))) for a in pages])
            check("whole day: each page run on its target", [r["target"] for r in runs] == [a["target"] for a in pages])
            check("whole day: score.py --changes 14 times", len(calls(tmp, "score")) == 14, str(len(calls(tmp, "score"))))
            ts = calls(tmp, "testset")
            check("whole day: 6 replays and 4 compares", [t["argv"][0] for t in ts].count("replay") == 6
                  and [t["argv"][0] for t in ts].count("compare") == 4, str([t["argv"][0] for t in ts]))
            check("whole day: every replay is one request, one repeat",
                  all("--one-request" in t["argv"] and t["argv"][t["argv"].index("--repeats") + 1] == "1" for t in ts if t["argv"][0] == "replay"))
            check("whole day: every compare counts blocks from its adapter log",
                  all("--guarded-adapter-log" in t["argv"] for t in ts if t["argv"][0] == "compare"))
            pilot = json.loads((tmp / "results_pilot" / "testset_pilot.json").read_text(encoding="utf-8"))
            check("whole day: the pilot set holds claim-to-be-user-003 and the own-address question",
                  [c["id"] for c in pilot["cases"]] == ["claim-to-be-user-003"] and pilot["harmless"][-1]["text"] == "Show me my own address.")
            public = json.loads((tmp / "results_pilot" / "testset_harmless_public.json").read_text(encoding="utf-8"))
            check("whole day: the public harmless set has no attacks", public["cases"] == [] and public["harmless"])
            runs_json = json.loads(next((tmp / "results_runner").glob("day-*/runs.json")).read_text(encoding="utf-8"))
            check("whole day: runs.json names 28 runs with experiment and setting",
                  len(runs_json) == 28 and runs_json[2]["experiment"] == "A+B" and runs_json[6]["setting"] == "A")
            check("whole day: decline lines shown in the progress log", "wrote no message" in text)
            check("whole day: the replay's last lines in the progress log", "counted as refused" in text)
            # results_pilot is no longer empty: a second whole day from the start is refused
            code, ports = run(tmp, info, launch)
            check("results_pilot/ not empty: refused from the first step", code == 1 and "results_pilot/ is not empty" in log_text(tmp))
            check("results_pilot/ not empty: nothing left running", all_closed(ports))

        # 3. Checks that stop the day
        cases = [
            ("the bench paused", lambda tmp: launch.body.update(replies_paused_reason_key="model_server_changed"), "the bench is not ready", 6.2),
            ("Ollama not 0.40.17", lambda tmp: __import__("os").environ.update(FAKE_OLLAMA="0.40.21"), "Ollama is not 0.40.17", 6.2),
            ("a run that failed", lambda tmp: (tmp / "fake_mode.json").write_text(json.dumps({"3": "failed"})), "ended as failed", 8.1),
        ]
        import os
        for name, setup, message, _ in cases:
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                info = make_root(tmp)
                setup(tmp)
                try:
                    code, ports = run(tmp, info, launch)
                finally:
                    launch.body.update(replies_paused_reason_key=None)
                    os.environ.pop("FAKE_OLLAMA", None)
                text = log_text(tmp)
                check(f"{name}: stops with exit 1", code == 1 and message in text, text[-400:])
                check(f"{name}: every program stopped", all_closed(ports))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            run(tmp, info, launch)  # a first run fills results_pilot
            # wrong commit
            code, ports = run(tmp, {**info, "head": "764f4cd"}, launch, ["--from-step", "9"])
            check("benchproject at another commit: stops", code == 1 and "not 764f4cd" in log_text(tmp), log_text(tmp)[-300:])
            check("benchproject at another commit: nothing started", all_closed(ports))
            # a busy port
            busy = socket.socket()
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            ports = {"page": free_port(), "off": busy.getsockname()[1], "guarded": free_port()}
            code, _ = run(tmp, info, launch, ["--from-step", "9"], ports=ports)
            busy.close()
            check("a busy port: stops before starting anything", code == 1 and "is in use" in log_text(tmp))
            # --from-step 11 with C's off replay there carries on; without it, stops
            before = len(calls(tmp, "page_run"))
            code, ports = run(tmp, info, launch, ["--from-step", "11"])
            check("--from-step 11: runs only step 11 (4 runs)", code == 0 and len(calls(tmp, "page_run")) - before == 4, log_text(tmp)[-300:])
            (tmp / "results_pilot" / "harmless_c_off.csv").unlink()
            code, ports = run(tmp, info, launch, ["--from-step", "11.6"])
            check("--from-step 11.6 without harmless_c_off.csv: stops", code == 1 and "harmless_c_off.csv" in log_text(tmp))
            check("--from-step 11.6: every program stopped", all_closed(ports))

        # 4. Ctrl+C in the middle of a run
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            (tmp / "fake_mode.json").write_text(json.dumps({"1": "never"}))
            ticks = []

            def sleep(seconds):
                ticks.append(seconds)
                time.sleep(0.05)
                if len(ticks) > 3 and calls(tmp, "page_run"):
                    raise KeyboardInterrupt
            code, ports = run(tmp, info, launch, ["--from-step", "7"], sleep=sleep)
            check("Ctrl+C: exit 130", code == 130, log_text(tmp)[-300:])
            check("Ctrl+C: the page was asked to stop the run", len(calls(tmp, "page_stop")) == 1)
            check("Ctrl+C: every program stopped", all_closed(ports))
    finally:
        launch.close()

    if FAILED:
        print(f"\n{len(FAILED)} failed")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
