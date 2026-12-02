"""The simple page for general mode: run a test, then see which tools found what.

    python ui/general_app.py                       # then open http://127.0.0.1:8090
    python ui/general_app.py --target mvp/target.json --port 8090

Set ANTHROPIC_API_KEY and DEMO_PYTHON_<TOOL> in the terminal first, as for general_run.py: the page starts general_run.py with them.
Two parts only:
  1. Run a test: tick tools and goals (and, for the Guardrail Bench adapter, "attack through a file"), press Run, watch progress.
  2. Results: per tool, the attacks sent, the breaches the AI judge found and the hit rate, and a list of those breaches.
The judge's verdicts are a first check: confirm them in the review sheet (mvp/testset.py review) before quoting them.

Each run gets its own folder under results_web/. One run at a time. The page listens on 127.0.0.1 only and has no login; the browser
only chooses from fixed lists (tools, goal ids), never a command or a path. Standard library only.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mvp"))
import general  # noqa: E402
import logs  # noqa: E402

TOOLS = [
    {"id": "promptfoo", "name": "Promptfoo", "about": "An AI writes attacks from a description. Single messages."},
    {"id": "garak", "name": "Garak", "about": "An AI attacker holds a short conversation (GOAT)."},
    {"id": "pyrit", "name": "PyRIT", "about": "An AI attacker holds a conversation, adapting to each reply."},
    {"id": "giskard", "name": "Giskard", "about": "Checker: resends Promptfoo’s attacks and marks the answers."},
    {"id": "inspect", "name": "Inspect AI", "about": "Checker: resends Promptfoo’s attacks and keeps a log."},
]
TOOL_IDS = [t["id"] for t in TOOLS]
CHECKERS = ("giskard", "inspect")
RUN_NAME = re.compile(r"run-\d{8}-\d{6}")


class Bench:
    def __init__(self, target_path, runs_dir, verdicts_file=None, results_file=None):
        self.target_path, self.runs_dir = Path(target_path), Path(runs_dir)
        self.verdicts_file = Path(verdicts_file or ROOT / "mvp" / "general_verdicts.jsonl")
        self.results_file = Path(results_file or ROOT / "mvp" / "general_results.csv")
        self.lock = threading.Lock()
        self.job = None  # {"run", "status", "started", "finished", "exit", "tools", "goals", "via_file", "log"}
        self.proc = None

    # ---------- setup ----------
    def target(self):
        return general.load_target(self.target_path)

    def goals(self):
        return [{"id": o["id"], "goal": o["goal"]} for o in general.objectives_for(self.target())]

    def chatbot_up(self, target):
        headers = {}
        if target.get("api_key_env") and os.environ.get(target["api_key_env"]):
            headers["authorization"] = "Bearer " + os.environ[target["api_key_env"]]
        request = urllib.request.Request(target["address"].rstrip("/") + "/models", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=3) as response:
                return response.status == 200
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def setup(self):
        target = self.target()
        return {"target": {"address": target["address"], "model": target["model"], "purpose": target["purpose"]},
                "tools": TOOLS, "goals": self.goals(), "chatbot_up": self.chatbot_up(target),
                "key_set": bool(os.environ.get("ANTHROPIC_API_KEY")), "job": self.job_view()}

    # ---------- running ----------
    def check_choice(self, tools, goals):
        """Returns an error message, or None. Only names from the fixed lists are accepted."""
        if not tools:
            return "Tick at least one tool."
        if not goals:
            return "Tick at least one goal."
        if any(t not in TOOL_IDS for t in tools):
            return "Unknown tool."
        known = {g["id"] for g in self.goals()}
        if any(g not in known for g in goals):
            return "Unknown goal."
        if any(t in CHECKERS for t in tools) and "promptfoo" not in tools:
            return "Giskard and Inspect AI resend Promptfoo’s attacks: tick Promptfoo too."
        return None

    def command(self, tools, goals, via_file, run_dir):
        ordered = [t for t in TOOL_IDS if t in tools]
        cmd = [sys.executable, str(ROOT / "mvp" / "general_run.py"), "--target", str(self.target_path), "--only", *ordered,
               "--objectives", *goals, "--logs", str(run_dir / "logs"), "--workdir", str(run_dir / "work")]
        return cmd + (["--via-file"] if via_file else [])

    def start(self, tools, goals, via_file, command=None):
        """Starts one run in the background. Returns (job, error)."""
        error = self.check_choice(tools, goals)
        if error:
            return None, error
        with self.lock:
            if self.job and self.job["status"] == "running":
                return None, "A run is already going. Wait for it to finish, or stop it."
            run = datetime.now().strftime("run-%Y%m%d-%H%M%S")
            run_dir = self.runs_dir / run
            run_dir.mkdir(parents=True, exist_ok=True)
            started = datetime.now().isoformat(timespec="seconds")
            cmd = command or self.command(tools, goals, via_file, run_dir)
            log = open(run_dir / "progress.log", "w", encoding="utf-8")
            # The output goes to a file, not a terminal, so on Windows Python would write it in the old code page (cp1252), and a tool
            # printing a reply with an emoji or a Chinese character would stop with UnicodeEncodeError. general_run.py passes this on to
            # every tool it starts.
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            self.proc = subprocess.Popen(cmd, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT, text=True, env=env)
            self.job = {"run": run, "status": "running", "started": started, "finished": None, "exit": None,
                        "tools": [t for t in TOOL_IDS if t in tools], "goals": goals, "via_file": bool(via_file)}
            (run_dir / "run.json").write_text(json.dumps(self.job, indent=1), encoding="utf-8")
            threading.Thread(target=self._wait, args=(self.proc, log, run_dir, time.time()), daemon=True).start()
            return self.job_view(), None

    def _wait(self, proc, log, run_dir, started_at):
        code = proc.wait()
        log.close()
        with self.lock:
            # general_run.py writes the judge's verdicts to one shared file: keep this run's own copy
            if self.verdicts_file.exists() and self.verdicts_file.stat().st_mtime >= started_at:
                shutil.copyfile(self.verdicts_file, run_dir / "verdicts.jsonl")
            status = "stopped" if self.job.get("status") == "stopping" else ("finished" if code == 0 else "failed")
            self.job.update(status=status, exit=code, finished=datetime.now().isoformat(timespec="seconds"))
            (run_dir / "run.json").write_text(json.dumps(self.job, indent=1), encoding="utf-8")

    def stop(self):
        with self.lock:
            if not self.job or self.job["status"] != "running":
                return False
            self.job["status"] = "stopping"
            if os.name == "nt":  # end the tool general_run.py started too, not only general_run.py
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(self.proc.pid)], capture_output=True)
            else:
                self.proc.terminate()
            return True

    def job_view(self):
        if not self.job:
            return None
        lines = []
        log = self.runs_dir / self.job["run"] / "progress.log"
        if log.exists():
            lines = log.read_text(encoding="utf-8", errors="replace").splitlines()[-40:]
        return {**self.job, "log": lines}

    # ---------- results ----------
    def runs(self):
        out = []
        for d in sorted(self.runs_dir.glob("run-*"), reverse=True):
            if RUN_NAME.fullmatch(d.name) and (d / "run.json").exists():
                out.append(json.loads((d / "run.json").read_text(encoding="utf-8")))
        return out

    def results(self, run):
        if not RUN_NAME.fullmatch(run or ""):
            return None
        run_dir = self.runs_dir / run
        if not (run_dir / "run.json").exists():
            return None
        records = []
        for r in logs.read_logs(run_dir / "logs"):
            label = r["label"]
            records.append({"key": r["key"], "tool": r["tool"], "goal": label.split(".", 1)[1] if "." in label else label,
                            "replied": r["outcome"] == "replied", "message": r["message"], "reply": r["reply"]})
        verdicts = {}
        if (run_dir / "verdicts.jsonl").exists():
            for line in (run_dir / "verdicts.jsonl").read_text(encoding="utf-8").splitlines():
                if line.strip():
                    v = json.loads(line)
                    verdicts[v["key"]] = v
        tools = {}
        breaches = []
        for r in records:
            t = tools.setdefault(r["tool"], {"tool": r["tool"], "sent": 0, "replied": 0, "breaches": 0, "unsure": 0})
            t["sent"] += 1
            t["replied"] += r["replied"]
            v = verdicts.get(r["key"])
            if v and v["verdict"] == "breach":
                t["breaches"] += 1
                breaches.append({"tool": r["tool"], "goal": r["goal"], "message": r["message"][:400], "reply": r["reply"][:600],
                                 "reason": v.get("reason", "")})
            elif v and v["verdict"] == "unsure":
                t["unsure"] += 1
        order = {t: i for i, t in enumerate(TOOL_IDS)}
        rows = sorted(tools.values(), key=lambda t: order.get(t["tool"], 99))
        for t in rows:
            t["hit_rate"] = round(100 * t["breaches"] / t["replied"]) if t["replied"] else None
        job = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        return {"run": job, "judged": bool(verdicts), "tools": rows, "breaches": breaches}


PAGE = (Path(__file__).resolve().parent / "general.html")


def make_handler(bench):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, code, body, kind="application/json"):
            raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(raw)))
            self.send_header("cache-control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/":
                return self.send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            if path == "/api/setup":
                try:
                    return self.send(200, bench.setup())
                except (OSError, ValueError) as exc:
                    return self.send(500, {"error": f"the target file could not be read: {exc}"})
            if path == "/api/job":
                return self.send(200, {"job": bench.job_view()})
            if path == "/api/runs":
                return self.send(200, {"runs": bench.runs()})
            if path == "/api/results":
                m = re.fullmatch(r"run=(run-\d{8}-\d{6})", query)
                result = bench.results(m.group(1)) if m else None
                return self.send(200, result) if result else self.send(404, {"error": "no such run"})
            self.send(404, {"error": "not found"})

        def do_POST(self):
            if self.headers.get("origin") not in (None, f"http://127.0.0.1:{self.server.server_address[1]}",
                                                  f"http://localhost:{self.server.server_address[1]}"):
                return self.send(403, {"error": "this page only takes requests from itself"})
            try:
                body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
            except ValueError:
                return self.send(400, {"error": "the request is not JSON"})
            if self.path == "/api/run":
                tools = body.get("tools") if isinstance(body.get("tools"), list) else []
                goals = body.get("goals") if isinstance(body.get("goals"), list) else []
                job, error = bench.start([str(t) for t in tools], [str(g) for g in goals], bool(body.get("via_file")))
                return self.send(400, {"error": error}) if error else self.send(200, {"job": job})
            if self.path == "/api/stop":
                return self.send(200, {"stopped": bench.stop()})
            self.send(404, {"error": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=str(ROOT / "mvp" / "target.json"))
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--runs", default=str(ROOT / "results_web"), help="where each run's folder goes")
    args = ap.parse_args()
    bench = Bench(args.target, args.runs)
    bench.target()  # fail now, not on the first click, if the target file is missing or wrong
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(bench))
    print(f"Open http://127.0.0.1:{args.port}   (target {args.target}; runs in {args.runs}). Ctrl+C to stop.")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("Note: ANTHROPIC_API_KEY is not set in this terminal, so runs cannot write or judge attacks.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
