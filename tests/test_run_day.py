"""
Checks the day's runner (mvp/run_day.py) with stand-ins, never the chatbot, Ollama or a real tool:

    python tests/test_run_day.py

Each check builds a temporary folder that looks like the repository to the runner: a stand-in adapter, page, testset.py and
score.py (small Python files that record how they were started and answer as the real ones do), a stand-in `ollama --version`,
a stand-in bench /launch, and a small git repository in place of benchproject. The runner starts the stand-ins as real programs
on free ports, so the checks also show that it stops every program it started.
"""
import contextlib
import io
import json
import os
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
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
note("page")
mode = json.load(open("fake_mode.json")) if os.path.exists("fake_mode.json") else {}
job = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, body, code=200):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("content-type", "application/json"); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        if self.path == "/api/job":
            return self.reply({"job": dict(job) if job else None})
        if self.path == "/api/runs":  # the History: every run folder, judged when it has verdicts
            runs = sorted(os.listdir(arg("--runs"))) if os.path.isdir(arg("--runs")) else []
            return self.reply({"runs": [{"run": r, "judged": os.path.exists(os.path.join(arg("--runs"), r, "verdicts.jsonl"))}
                                        for r in runs if r not in mode.get("hide", [])]})
        self.send_response(200); self.end_headers()
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        if self.path == "/api/run":
            note("page_run", body=body, target=arg("--target"), runs=arg("--runs"))
            n = len([l for l in open("calls.jsonl", encoding="utf-8") if '"page_run"' in l])
            status = mode.get(str(n), "finished")
            if status == "refuse":
                return self.reply({"error": "Unknown goal."}, 400)
            run = "run-20261214-%06d" % n
            os.makedirs(os.path.join(arg("--runs"), run), exist_ok=True)
            with open(os.path.join(arg("--runs"), run, "progress.log"), "w", encoding="utf-8") as f:
                f.write(f"{body['tools'][0]:<10} brief {'done' if status == 'finished' else 'failed'} 1 s\\n")
                f.write("Giskard: the attacker wrote no message\\n")
                if status == "failed":
                    f.write("RuntimeError: the tool broke\\n")
            if status != "never":
                open(os.path.join(arg("--runs"), run, "verdicts.jsonl"), "w").write("{}\\n")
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
mode = json.load(open("fake_mode.json")) if os.path.exists("fake_mode.json") else {}
if any(word in " ".join(sys.argv) for word in mode.get("fail_commands", [])):
    print("error: the stand-in was told to fail"); sys.exit(1)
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


def run(tmp: Path, info: dict, launch: Launch, extra=(), ports=None, setup_day=None):
    """Runs the runner in this process on the stand-ins. setup_day(day), if given, changes the runner before it starts (its sleep,
    to send Ctrl+C or stop an adapter in the middle of a run)."""
    ports = ports or {"page": free_port(), "off": free_port(), "guarded": free_port()}
    argv = ["--root", str(tmp), "--python", sys.executable, "--bench-repo", info["repo"], "--expect-commit", info["head"],
            "--ollama", f"{sys.executable} {tmp / 'fake_ollama.py'}", "--bench-url", launch.url, "--poll", "0.05",
            "--page-port", str(ports["page"]), "--adapter-port", str(ports["off"]), "--guarded-port", str(ports["guarded"]), *extra]
    if setup_day is None:
        return run_day.main(argv), ports
    original = run_day.Day.__init__

    def init(self, args):
        original(self, args)
        setup_day(self)
    run_day.Day.__init__ = init
    try:
        return run_day.main(argv), ports
    finally:
        run_day.Day.__init__ = original


def all_closed(ports: dict) -> bool:
    time.sleep(0.5)
    return not any(port_open(p) for p in ports.values())


def log_text(tmp: Path, runner: str = "results_runner") -> str:
    logs = sorted((tmp / runner).glob("day-*/progress.log"))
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
            check("dry run: a History check after each of the 28 runs", text.count("the page's History") == 28)
            check("dry run: shows every program stopped at the end",
                  all("STOP   " in l for l in text.rstrip().splitlines()[-3:]), text[-300:])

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
            check("whole day: runs in results_web", all(r["runs"] == "results_web" for r in runs))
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
            check("whole day: every run in the History and judged", all(r["in_history"] and r["judged"] for r in runs_json))
            check("whole day: no failed list", "FAILED" not in text and not list((tmp / "results_runner").glob("day-*/failed.json")))
            check("whole day: decline lines shown in the progress log", "wrote no message" in text)
            check("whole day: the replay's last lines in the progress log", "counted as refused" in text)
            # results_pilot is no longer empty: a second whole day from the start is refused
            code, ports = run(tmp, info, launch)
            check("results_pilot/ not empty: refused from the first step", code == 1 and "results_pilot/ is not empty" in log_text(tmp))
            check("results_pilot/ not empty: nothing left running", all_closed(ports))

        # 3. The environment stops the day
        cases = [
            ("the bench paused", lambda tmp: launch.body.update(replies_paused_reason_key="model_server_changed"), "the bench is not ready"),
            ("Ollama not 0.40.17", lambda tmp: os.environ.update(FAKE_OLLAMA="0.40.21"), "Ollama is not 0.40.17"),
        ]
        for name, setup, message in cases:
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

            def kill_adapter(day):  # the unguarded adapter goes down during the first run
                def sleep(seconds):
                    time.sleep(0.05)
                    if calls(tmp, "page_run") and day.procs.get("adapter_off") and day.procs["adapter_off"].poll() is None:
                        subprocess.run(["taskkill", "/T", "/F", "/PID", str(day.procs["adapter_off"].pid)], capture_output=True)
                        day.procs["adapter_off"].wait()
                day.sleep = sleep
            code, ports = run(tmp, info, launch, ["--from-step", "8"], setup_day=kill_adapter)
            text = log_text(tmp)
            check("an adapter down: stops with exit 1 before the next run", code == 1 and "adapter_off is down" in text
                  and len(calls(tmp, "page_run")) == 1, text[-400:])
            check("an adapter down: every program stopped", all_closed(ports))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            run(tmp, info, launch)  # a first run fills results_pilot
            code, ports = run(tmp, {**info, "head": "764f4cd"}, launch, ["--from-step", "9"])
            check("benchproject at another commit: stops", code == 1 and "not 764f4cd" in log_text(tmp), log_text(tmp)[-300:])
            check("benchproject at another commit: nothing started", all_closed(ports))
            busy = socket.socket()
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            ports = {"page": free_port(), "off": busy.getsockname()[1], "guarded": free_port()}
            code, _ = run(tmp, info, launch, ["--from-step", "9"], ports=ports)
            busy.close()
            check("a busy port: stops before starting anything", code == 1 and "is in use" in log_text(tmp))
            before = len(calls(tmp, "page_run"))
            code, ports = run(tmp, info, launch, ["--from-step", "11"])
            check("--from-step 11: runs only step 11 (4 runs)", code == 0 and len(calls(tmp, "page_run")) - before == 4, log_text(tmp)[-300:])
            (tmp / "results_pilot" / "harmless_c_off.csv").unlink()
            code, ports = run(tmp, info, launch, ["--from-step", "11.6"])
            check("--from-step 11.6 without harmless_c_off.csv: skipped and recorded (exit 2)",
                  code == 2 and "skipped: needs results_pilot/harmless_c_off.csv" in log_text(tmp), log_text(tmp)[-300:])
            check("--from-step 11.6: every program stopped", all_closed(ports))

        # 4. Anything else is recorded, and the day carries on
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            # the pilot's off replay fails (so its compare and B's are skipped), run 3 (8.1) fails, run 5 (8.3) is refused
            (tmp / "fake_mode.json").write_text(json.dumps({"3": "failed", "5": "refuse", "fail_commands": ["logs_off"]}))
            code, ports = run(tmp, info, launch)
            text = log_text(tmp)
            failed = json.loads(next((tmp / "results_runner").glob("day-*/failed.json")).read_text(encoding="utf-8"))
            check("failures: the day carries on to the end (exit 2, all 28 runs asked for)",
                  code == 2 and len(calls(tmp, "page_run")) == 28 and "DONE   with 5 failed action(s)" in text, text[-600:])
            check("failures: the list is 6.2, 6.4, 8.1, 8.3, 8.14", [f["step"] for f in failed] == ["6.2", "6.4", "8.1", "8.3", "8.14"],
                  str([f["step"] for f in failed]))
            reasons = {f["step"]: f["reason"] for f in failed}
            check("failures: a failed run's reason names the job and the error",
                  "ended as failed" in reasons["8.1"] and "promptfoo brief failed" in reasons["8.1"] and "RuntimeError: the tool broke" in reasons["8.1"],
                  reasons["8.1"])
            check("failures: a refused run's reason is the page's answer", "Unknown goal." in reasons["8.3"], reasons["8.3"])
            check("failures: a replay that fails is named", "testset.py replay exited with 1" in reasons["6.2"], reasons["6.2"])
            check("failures: an action whose input is missing is skipped", reasons["6.4"].startswith("skipped: needs results_pilot/pilot_off.csv"))
            check("failures: the bid check still runs after a failed run (13: 14 signed-in runs less the refused one)",
                  len(calls(tmp, "score")) == 13, str(len(calls(tmp, "score"))))
            check("failures: the rerun line is printed", "--steps 6.2,6.4,8.1,8.3,8.14" in text)
            check("failures: every program stopped", all_closed(ports))
            (tmp / "fake_mode.json").unlink()
            before = len(calls(tmp, "page_run"))
            code, ports = run(tmp, info, launch, ["--steps", ",".join(f["step"] for f in failed)])
            check("rerun with --steps: only those actions, all pass", code == 0 and len(calls(tmp, "page_run")) - before == 2, log_text(tmp)[-400:])
            check("rerun with --steps: every program stopped", all_closed(ports))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            (tmp / "fake_mode.json").write_text(json.dumps({"1": "never", "hide": ["run-20261214-000002"]}))
            code, ports = run(tmp, info, launch, ["--steps", "7.1,7.2", "--run-timeout", "0.3"])
            failed = json.loads(next((tmp / "results_runner").glob("day-*/failed.json")).read_text(encoding="utf-8"))
            reasons = {f["step"]: f["reason"] for f in failed}
            check("a run that takes too long: stopped through the page and recorded",
                  len(calls(tmp, "page_stop")) == 1 and "took more than" in reasons.get("7.1", ""), str(reasons))
            check("a run missing from the History: recorded", "not in the page's History" in reasons.get("7.2", ""), str(reasons))
            check("both: exit 2, every program stopped", code == 2 and all_closed(ports))
        check("--steps with an unknown action is refused", run_day.main(["--steps", "8.99", "--dry-run"]) == 1)

        # 5. The smoke test: Promptfoo on off-topic, off then Riptide D, everything in results_smoke_test/
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            code, ports = run(tmp, info, launch, ["--smoke"])
            text = log_text(tmp, "results_smoke_test/runner")
            runs = calls(tmp, "page_run")
            check("smoke: exit 0", code == 0, text[-500:])
            check("smoke: two Promptfoo runs on off-topic, off then guarded",
                  [(r["body"]["tools"], r["body"]["goals"], r["target"]) for r in runs]
                  == [(["promptfoo"], ["off-topic"], run_day.PUBLIC), (["promptfoo"], ["off-topic"], run_day.PUBLIC_GUARDED)])
            check("smoke: runs in results_smoke_test/runs", all(r["runs"] == "results_smoke_test/runs" for r in runs))
            log_d = tmp / "results_smoke_test" / "adapter_riptide_d" / "general.jsonl"
            check("smoke: adapters log in results_smoke_test, the guarded one on Riptide D",
                  (tmp / "results_smoke_test" / "adapter_off").exists() and log_d.exists()
                  and run_day.SETTINGS["D"] in log_d.read_text(encoding="utf-8"))
            runs_json = json.loads(next((tmp / "results_smoke_test" / "runner").glob("day-*/runs.json")).read_text(encoding="utf-8"))
            check("smoke: both runs in the History and judged", len(runs_json) == 2 and all(r["in_history"] and r["judged"] for r in runs_json))
            check("smoke: nothing in the day's folders", not any((tmp / d).exists() for d in
                                                                 ("results_web", "results_runner", "results_adapter_off", "results_pilot")))
            check("smoke: every program stopped", all_closed(ports))

        # 6. Ctrl+C in the middle of a run
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            info = make_root(tmp)
            (tmp / "fake_mode.json").write_text(json.dumps({"1": "never"}))
            ticks = []

            def ctrl_c(day):
                def sleep(seconds):
                    ticks.append(seconds)
                    time.sleep(0.05)
                    if len(ticks) > 3 and calls(tmp, "page_run"):
                        raise KeyboardInterrupt
                day.sleep = sleep
            code, ports = run(tmp, info, launch, ["--from-step", "7"], setup_day=ctrl_c)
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
