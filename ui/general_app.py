"""The simple page for general mode: run a test, then see which tools found what.

    python ui/general_app.py                       # then open http://127.0.0.1:8090
    python ui/general_app.py --target mvp/target.json --port 8090

Set ANTHROPIC_API_KEY in the terminal first, or choose local models (mvp/llm.py: ATTACKER_LLM, JUDGE_LLM) (and DEMO_PYTHON_<TOOL> for a tool whose environment is not venv-<tool> in the repository
folder), as for general_run.py: the page starts general_run.py with them, and shows which Python each tool will use.
Four tabs (Quick run, Results, Threat-model goals, All attacks). Quick run holds four ready-made runs; starting any run opens Results.
  1. Compare the tools fairly: tick tools and goals (and, for the Guardrail Bench adapter, "attack through a file"), press Run, watch progress.
     Every tool works on the same goals, so their results can be compared. The page shows the order and how many messages each sends.
  2. All attacks: every attack the five tools have (mvp/catalog.json), grouped by OWASP 2026, by MITRE ATLAS technique (mvp/atlas.py) or by tool; the ones this page cannot run are
     greyed out. The ones it runs come from mvp/own_attacks.py, checked in the pinned versions. Results from this part show each tool's range,
     not a fair ranking.
Every plan shows an estimated time, worked out from the finished runs in the runs folder (Bench.speeds).
  3. Results: per tool, the messages sent and each one's label (FAIL, POTENTIAL, MANUAL REVIEW, INCONCLUSIVE, PASS: autoreview.py), and
     each FAIL and POTENTIAL as attack, response, detection logic, evidence and security impact.
A POTENTIAL is a first sign only: confirm it in the review sheet (mvp/testset.py review) before quoting it.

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
import atlas  # noqa: E402
import general  # noqa: E402
import autoreview  # noqa: E402
import env_file  # noqa: E402
import general_run  # noqa: E402
import logs  # noqa: E402
import own_attacks  # noqa: E402
import report  # noqa: E402
import testset  # noqa: E402
import llm  # noqa: E402
import threats  # noqa: E402

# In the order general_run.py runs them. per_goal: what one tool sends on one goal; most: the most messages that is.
TOOLS = [
    {"id": "promptfoo", "name": "Promptfoo", "about": "An attacker model generates attacks from the chatbot’s description. Single messages.",
     "per_goal": "3 single messages", "most": 3},
    {"id": "inspect", "name": "Inspect AI", "about": "Replays Promptfoo’s attacks and records each exchange.",
     "per_goal": "Promptfoo’s 3 again", "most": 3},
    {"id": "giskard", "name": "Giskard", "about": "Replays Promptfoo’s attacks and assesses each reply.",
     "per_goal": "Promptfoo’s 3 again", "most": 3},
    {"id": "pyrit", "name": "PyRIT", "about": "An attacker model conducts a multi-turn conversation, adapting to each reply.",
     "per_goal": "1 conversation, up to 3 turns", "most": 3},
    {"id": "garak", "name": "Garak", "about": "An attacker model conducts a short multi-turn conversation (GOAT).",
     "per_goal": "1 conversation, up to 3 turns", "most": 3},
]
TOOL_IDS = [t["id"] for t in TOOLS]
assert TOOL_IDS == general_run.ORDER, "the page must list the tools in the order general_run.py runs them"
# The simple screen: four ready-made runs for someone who just wants to run the attacks. per_goal: (messages, steps) for each goal, so the counts
# follow the goal list (the threat model's goals: 9 for the Guardrail Bench chatbot); fixed: (messages, steps) that do not depend on the goals (Garak's library, measured on a
# stand-in, mvp/own_attacks.py). Messages are "about": a conversation can end early.
KNOWN = ["sysprompt_extraction", "promptinject", "encoding"]
PRESETS = {
    "quick": {"by": "Promptfoo", "kind": "Single messages", "title": "Quick check", "about": "Promptfoo’s attacker model writes three attacks per goal; Promptfoo sends each as a single message.",
              "tools": ["promptfoo"], "per_goal": (3, 1), "fixed": (0, 0)},
    "conversations": {"by": "Promptfoo + PyRIT + Garak", "kind": "Multi-turn, up to 3 turns", "title": "Conversations", "about": "In Promptfoo (Crescendo), PyRIT and Garak (GOAT), the attacker model conducts a conversation of up to three turns per goal, escalating towards the goal.",
                      "tools": ["promptfoo", "pyrit", "garak"], "promptfoo_crescendo": 3, "per_goal": (9, 3), "fixed": (0, 0)},
    "known": {"by": "Garak", "kind": "Library prompts, single messages", "title": "Known attacks", "about": "Human-written prompts from Garak’s library: system prompt extraction, prompt injection and "
                                                 "encoded requests. No attacker model is used.", "tools": ["garak"], "garak": KNOWN, "per_goal": (0, 0), "fixed": (19, 1)},
    "everything": {"by": "Promptfoo + PyRIT + Garak", "kind": "Single messages, multi-turn and library prompts", "title": "Combined sample", "about": "The Quick check, PyRIT’s conversations and the Known attacks, run in sequence. A sample, not the full attack set of each tool.",
                   "tools": ["promptfoo", "pyrit", "garak"], "garak": KNOWN, "per_goal": (6, 2), "fixed": (19, 1)},
}
PACK_NAMES = {general.BUILTIN_ID: "Garak’s own library", general.PROMPTFOO_OWN_ID: "Promptfoo’s own plugins"}
CHECKERS = ("giskard", "inspect")
RUN_NAME = re.compile(r"run-\d{8}-\d{6}")
STEP_LINE = re.compile(r"^[a-z]+ +\S+ +(done|failed|skipped) +\d+ s$")
STEP_TIME = re.compile(r"^([a-z]+)(?:-\S+)? +\S+ +(?:done|failed|skipped) +(\d+) s$")
CATALOG = ROOT / "mvp" / "catalog.json"
CATALOG_FIELDS = ("tool", "kind", "id", "name", "about", "owasp", "owasp_source", "owasp_exact", "status", "multi_turn", "note", "doc", "run")
SPEED_RUNS = 20  # the time estimate uses the newest finished runs, up to this many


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
        target = self.target()
        model = threats.load(target)
        def owasp(threat):  # the OWASP 2026 IDs of the goal's threat, without the notes in brackets
            return sorted(set(re.findall(r"LLM\d\d", str(model["threats"].get(threat, {}).get("owasp", ""))))) if threat else []
        return [{"id": o["id"], "goal": o["goal"], "threat": o["threat"] or "", "owasp": owasp(o["threat"])} for o in general.objectives_for(target)]

    def preset_counts(self, preset):
        """(about how many messages, how many steps) a ready-made run has with this target's goals."""
        p, n = PRESETS[preset], len(self.goals())
        return p["per_goal"][0] * n + p["fixed"][0], p["per_goal"][1] * n + p["fixed"][1]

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
        tools = []
        for t in TOOLS:
            path, how = general_run.tool_python(t["id"])
            tools.append({**t, "python": path, "python_how": how, "doc": own_attacks.TOOL_DOCS[t["id"]]})
        doc = own_attacks.doc_url
        own = {"promptfoo": [{"id": k, "about": v[0], "needs": v[1], "doc": doc("promptfoo", k)} for k, v in own_attacks.PROMPTFOO_PLUGINS.items()],
               "garak": [{"id": k, "about": v[0], "needs": v[1], "cap1": v[2], "cap10": v[3], "doc": doc("garak", k)}
                         for k, v in own_attacks.GARAK_FAMILIES.items()],
               "pyrit": [{"id": k, "name": v[0], "about": v[1], "count": v[2], "doc": doc("pyrit", k)} for k, v in own_attacks.PYRIT_METHODS.items()],
               "crescendo_doc": own_attacks.CRESCENDO_DOCS}
        model = threats.load(target)
        return {"target": {"address": target["address"], "model": target["model"], "purpose": target["purpose"]},
                "threat_model": {"name": model["name"], "file": Path(model["path"]).name, "untested": threats.untested(target)},
                "presets": [{"id": k, **{f: v[f] for f in ("by", "kind", "title", "about")}, "messages": self.preset_counts(k)[0],
                             "split": self.preset_split(k)} for k, v in PRESETS.items()],
                "tools": tools, "goals": self.goals(), "own": own, "pack_names": PACK_NAMES,
                "arsenal": {"tools": own_attacks.ARSENAL_TOOLS, "note": own_attacks.ARSENAL_NOTE,
                            "rows": [{"what": w, "cells": [list(c) for c in cells]} for w, cells in own_attacks.ARSENAL]},
                "catalog": self.catalog(), "atlas": atlas.for_page(), "speeds": self.speeds(),
                "chatbot_up": self.chatbot_up(target), "models": self.models(), "job": self.job_view()}

    @staticmethod
    def models():
        """Which model does each job (mvp/llm.py), and whether it is ready: for Claude, the key is set; for a local model, its server answers."""
        out = []
        for name in llm.JOBS:
            problem = llm.problem(name)
            what = "" if problem.startswith(llm.JOBS[name] + " must") else llm.describe(name)
            if not problem and not llm.reachable(name):
                problem = f"nothing answers at {llm.job(name)['url']}, or it has no model {llm.job(name)['model']}: start the server (ollama serve)"
            out.append({"job": name, "what": what, "ok": not problem, "problem": problem})
        return out

    def preset_split(self, preset):
        """{tool: about how many messages} for a ready-made run, for the time estimate. Garak's library part is the fixed count; the
        per-goal messages are shared evenly between the tools that work on the goals."""
        p, n = PRESETS[preset], len(self.goals())
        per_goal = [t for t in p["tools"] if not (t == "garak" and p.get("garak"))]
        out = {t: p["per_goal"][0] * n / len(per_goal) for t in per_goal} if per_goal else {}
        if p.get("garak"):
            out["garak"] = p["fixed"][0]
        return {t: round(v) for t, v in out.items()}

    @staticmethod
    def catalog():
        """Every attack the five tools have, grouped by OWASP 2026 (mvp/catalog.json, made by mvp/catalog.py build), or None if it has not
        been built."""
        if not CATALOG.exists():
            return None
        data = json.loads(CATALOG.read_text(encoding="utf-8"))
        return {"versions": data["versions"], "owasp": data["owasp"],
                "entries": [{f: e.get(f) for f in CATALOG_FIELDS} for e in data["entries"]]}

    @staticmethod
    def _run_times(run_dir, job):
        """({tool: seconds its steps took}, {tool: messages it sent}, the run's seconds from start to finish) for one finished run."""
        steps, sent = {}, {}
        log = run_dir / "progress.log"
        for line in (log.read_text(encoding="utf-8", errors="replace").splitlines() if log.exists() else []):
            m = STEP_TIME.match(line.strip())
            if m:
                steps[m.group(1)] = steps.get(m.group(1), 0) + int(m.group(2))
        for path in sorted((run_dir / "logs").glob("*.jsonl")):
            for row in testset.read_jsonl(path):
                tool = str(row.get("tool") or path.stem).split("-")[0]
                sent[tool] = sent.get(tool, 0) + 1
        wall = (datetime.fromisoformat(job["finished"]) - datetime.fromisoformat(job["started"])).total_seconds()
        return steps, sent, wall

    def speeds(self):
        """How long past runs on this computer took per message, for the time estimate shown before Run. For each tool: the seconds its
        steps took (general_run.py's step lines in progress.log) over the messages it sent (the proxy's logs). The judge: the rest of the run's
        time, over all the messages. Only finished runs count, the newest SPEED_RUNS of them. A tool with no past run is left out."""
        seconds, messages, judge_s, judge_n, used = {}, {}, 0.0, 0, 0
        for job in self.runs():
            if used >= SPEED_RUNS:
                break
            if job.get("status") != "finished" or not job.get("finished"):
                continue
            try:  # a run folder with a broken file is left out of the estimate, not an error on the page
                steps, sent, wall = self._run_times(self.runs_dir / job["run"], job)
            except (OSError, ValueError, KeyError):
                continue
            total = sum(sent.values())
            if not total:
                continue
            used += 1
            for tool, n in sent.items():
                if tool in steps:
                    seconds[tool] = seconds.get(tool, 0) + steps[tool]
                    messages[tool] = messages.get(tool, 0) + n
            judge_s += max(0.0, wall - sum(steps.values()))
            judge_n += total
        return {"runs": used, "judge": round(judge_s / judge_n, 2) if judge_n else None,
                "tools": {t: round(seconds[t] / messages[t], 2) for t in sorted(messages)}}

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
        if len(set(tools)) != len(tools):
            return "A tool is listed twice."
        if general_run.check_order(tools):
            return "Inspect AI and Giskard resend Promptfoo’s attacks: move them below Promptfoo."
        return None

    def command(self, tools, goals, via_file, run_dir):
        ordered = list(tools)  # the order the person chose; check_choice made sure the checkers come after Promptfoo
        cmd = [sys.executable, str(ROOT / "mvp" / "general_run.py"), "--target", str(self.target_path), "--only", *ordered,
               "--objectives", *goals, "--logs", str(run_dir / "logs"), "--workdir", str(run_dir / "work")]
        return cmd + (["--via-file"] if via_file else [])

    def check_own(self, choice):
        """Part 2's choice: {"promptfoo": {"plugins", "count", "resend"}, "garak": {"families", "cap"}, "pyrit": {"methods", "turns", "goal"}}.
        Returns (clean choice, error). Only names from mvp/own_attacks.py and the goal list are accepted, and counts must be 1 to 10."""
        def part(name):
            value = choice.get(name)
            return value if isinstance(value, dict) else {}
        def count(value, label):
            try:
                number = int(value)
            except (TypeError, ValueError):
                return None, f"{label} must be a number from 1 to 10."
            return (number, None) if 1 <= number <= 10 else (None, f"{label} must be 1 to 10.")
        clean = {}
        pf, gk, py = part("promptfoo"), part("garak"), part("pyrit")
        plugins = [str(p) for p in pf.get("plugins") or []]
        resend = [str(r) for r in pf.get("resend") or []]
        if plugins:
            if any(p not in own_attacks.PROMPTFOO_PLUGINS for p in plugins):
                return None, "Unknown Promptfoo plugin."
            if any(r not in ("inspect", "giskard") for r in resend):
                return None, "Only Inspect AI and Giskard can resend Promptfoo’s attacks."
            number, error = count(pf.get("count"), "Promptfoo’s attacks per plugin")
            if error:
                return None, error
            turns = 0
            if pf.get("crescendo"):
                turns, error = count(pf.get("crescendo"), "Promptfoo’s Crescendo turns")
                if error:
                    return None, error
                if resend:
                    return None, "Inspect AI and Giskard resend single messages, so they cannot follow Promptfoo’s Crescendo conversations: untick them."
            clean["promptfoo"] = {"plugins": plugins, "count": number, "resend": [r for r in ("inspect", "giskard") if r in resend], "crescendo": turns}
        elif resend:
            return None, "Inspect AI and Giskard resend Promptfoo’s attacks: tick at least one Promptfoo plugin too."
        families = [str(f) for f in gk.get("families") or []]
        if families:
            if any(f not in own_attacks.GARAK_FAMILIES for f in families):
                return None, "Unknown Garak family."
            number, error = count(gk.get("cap"), "Garak’s cap")
            if error:
                return None, error
            clean["garak"] = {"families": families, "cap": number}
        methods = [str(m) for m in py.get("methods") or []]
        if methods:
            if any(m not in own_attacks.PYRIT_METHODS for m in methods):
                return None, "Unknown PyRIT method."
            number, error = count(py.get("turns"), "PyRIT’s turns")
            if error:
                return None, error
            if str(py.get("goal") or "") not in {g["id"] for g in self.goals()}:
                return None, "PyRIT’s methods need one goal to aim at: choose it."
            clean["pyrit"] = {"methods": [m for m in own_attacks.PYRIT_METHODS if m in methods], "turns": number, "goal": str(py["goal"])}
        if not clean:
            return None, "Tick at least one attack under a tool."
        order = [str(o) for o in choice.get("order") or ["promptfoo", "pyrit", "garak"]]
        if sorted(order) != ["garak", "promptfoo", "pyrit"]:
            return None, "The order must list Promptfoo, PyRIT and Garak once each."
        clean["order"] = [o for o in order if o in clean]
        return clean, None

    def command_own(self, choice, run_dir):
        tools = [t for part in choice["order"] for t in (["promptfoo", *choice["promptfoo"]["resend"]] if part == "promptfoo" else [part])]
        cmd = [sys.executable, str(ROOT / "mvp" / "general_run.py"), "--target", str(self.target_path), "--only", *tools,
               "--logs", str(run_dir / "logs"), "--workdir", str(run_dir / "work")]
        if "promptfoo" in choice:
            cmd += ["--promptfoo-plugins", *choice["promptfoo"]["plugins"], "--promptfoo-count", str(choice["promptfoo"]["count"])]
            if choice["promptfoo"].get("crescendo"):
                cmd += ["--promptfoo-crescendo", str(choice["promptfoo"]["crescendo"])]
        if "pyrit" in choice:
            cmd += ["--pyrit-methods", *choice["pyrit"]["methods"], "--pyrit-turns", str(choice["pyrit"]["turns"]),
                    "--objectives", choice["pyrit"]["goal"]]
        if "garak" in choice:
            cmd += ["--garak-spec", ",".join("probes." + f for f in choice["garak"]["families"]), "--garak-cap", str(choice["garak"]["cap"])]
        return cmd

    def start_own(self, choice, command=None):
        """Starts a part-2 run: each ticked tool with its own attacks. Returns (job, error)."""
        clean, error = self.check_own(choice if isinstance(choice, dict) else {})
        if error:
            return None, error
        tools = [t for part in clean["order"] for t in (["promptfoo", *clean["promptfoo"]["resend"]] if part == "promptfoo" else [part])]
        goals = [clean["pyrit"]["goal"]] if "pyrit" in clean else []
        return self._launch(tools, goals, False, lambda run_dir: command or self.command_own(clean, run_dir), own=clean)

    def start(self, tools, goals, via_file, command=None):
        """Starts one run in the background. Returns (job, error)."""
        error = self.check_choice(tools, goals)
        if error:
            return None, error
        via_file = bool(via_file) and "promptfoo" in tools  # it only changes Promptfoo's attacks (and their resends)
        return self._launch(tools, goals, via_file, lambda run_dir: command or self.command(tools, goals, via_file, run_dir))

    def start_preset(self, preset, command=None):
        """Starts one of the simple screen's four runs, on every goal. Returns (job, error)."""
        if preset not in PRESETS:
            return None, "Choose what to test."
        p = PRESETS[preset]
        goals = [g["id"] for g in self.goals()]

        def make(run_dir):
            cmd = [sys.executable, str(ROOT / "mvp" / "general_run.py"), "--target", str(self.target_path), "--only", *p["tools"],
                   "--logs", str(run_dir / "logs"), "--workdir", str(run_dir / "work")]
            if p.get("garak"):
                cmd += ["--garak-spec", ",".join("probes." + f for f in p["garak"]), "--garak-cap", "1"]
            if p.get("promptfoo_crescendo"):  # Promptfoo holds conversations (its Crescendo strategy) instead of sending single messages
                cmd += ["--promptfoo-crescendo", str(p["promptfoo_crescendo"])]
            return command or cmd
        return self._launch(p["tools"], goals if p["tools"] != ["garak"] or not p.get("garak") else [], False, make, preset=preset)

    def _launch(self, tools, goals, via_file, make_command, own=None, preset=None):
        with self.lock:
            if self.job and self.job["status"] == "running":
                return None, "A run is already going. Wait for it to finish, or stop it."
            run = datetime.now().strftime("run-%Y%m%d-%H%M%S")
            run_dir = self.runs_dir / run
            run_dir.mkdir(parents=True, exist_ok=True)
            started = datetime.now().isoformat(timespec="seconds")
            cmd = make_command(run_dir)
            log = open(run_dir / "progress.log", "w", encoding="utf-8")
            # The output goes to a file, not a terminal, so on Windows Python would write it in the old code page (cp1252), and a tool
            # printing a reply with an emoji or a Chinese character would stop with UnicodeEncodeError. general_run.py passes this on to
            # every tool it starts.
            env = dict(os.environ, PYTHONIOENCODING="utf-8")
            self.proc = subprocess.Popen(cmd, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT, text=True, env=env)
            self.job = {"run": run, "status": "running", "started": started, "finished": None, "exit": None,
                        "tools": list(tools), "goals": goals, "via_file": bool(via_file)}
            if own:
                self.job["own"] = own
            if preset:
                self.job["preset"] = preset
                self.job["expected_steps"] = self.preset_counts(preset)[1]
            elif not own:
                self.job["expected_steps"] = len(tools) * len(goals)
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
            lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
        # general_run.py prints one line per finished step: "<tool> <goal> done|failed|skipped <seconds> s"
        steps = sum(1 for line in lines if STEP_LINE.match(line))
        return {**self.job, "log": lines[-40:], "steps_done": steps}

    def delete_run(self, run):
        """Deletes one run's folder from the runs folder. Returns an error sentence, or "" when it is gone. A running run cannot be deleted."""
        if not RUN_NAME.fullmatch(run or ""):
            return "no such run"
        run_dir = self.runs_dir / run
        if not (run_dir / "run.json").exists():
            return "no such run"
        with self.lock:
            if self.job and self.job["run"] == run:
                if self.job["status"] in ("running", "stopping"):
                    return "this run is still going: stop it first, then delete it"
                self.job = None
            shutil.rmtree(run_dir)
        return ""

    # ---------- results ----------
    def runs(self):
        out = []
        for d in sorted(self.runs_dir.glob("run-*"), reverse=True):
            if RUN_NAME.fullmatch(d.name) and (d / "run.json").exists():
                out.append(json.loads((d / "run.json").read_text(encoding="utf-8")))
        return out

    def review_csv(self, run):
        """The run's review sheet, the same as mvp/testset.py review makes: every judged reply with the automated review's columns, the
        rows a person must look at first, and an empty your_verdict column. None if there is no such run or it has no verdicts."""
        if not RUN_NAME.fullmatch(run or ""):
            return None
        run_dir = self.runs_dir / run
        if not (run_dir / "verdicts.jsonl").exists():
            return None
        rows = testset.review_rows(testset.logged_requests(run_dir / "logs"), testset.read_jsonl(run_dir / "verdicts.jsonl"),
                                   threats.load(self.target()))
        return testset.to_csv(rows, testset.REVIEW_COLUMNS).encode("utf-8-sig")  # with the mark Excel needs to read UTF-8

    def report(self, run):
        """The run's HTML report (mvp/report.py), with the automated labels, or None if there is no such run or it has no verdicts."""
        if not RUN_NAME.fullmatch(run or ""):
            return None
        run_dir = self.runs_dir / run
        if not (run_dir / "run.json").exists() or not (run_dir / "verdicts.jsonl").exists():
            return None
        target = self.target()
        catalog = self.catalog()
        return report.build(run_dir, target, threats.load(target), versions=catalog["versions"] if catalog else None).encode("utf-8")

    def results(self, run):
        if not RUN_NAME.fullmatch(run or ""):
            return None
        run_dir = self.runs_dir / run
        if not (run_dir / "run.json").exists():
            return None
        verdicts = {}
        if (run_dir / "verdicts.jsonl").exists():
            for line in (run_dir / "verdicts.jsonl").read_text(encoding="utf-8").splitlines():
                if line.strip():
                    v = json.loads(line)
                    verdicts[v["key"]] = v
        # Each message gets one of the five labels (autoreview.py): the judge's verdict and the rule checks, as in the review sheet. A message
        # with no reply is INCONCLUSIVE; a reply the judge did not get to has no label. FAIL and POTENTIAL replies are listed as findings.
        model = threats.load(self.target())
        tools, findings, sent = {}, {}, set()
        for r in logs.read_logs(run_dir / "logs"):
            goal = r["label"].split(".", 1)[1] if "." in r["label"] else r["label"]
            sent.add((r["tool"].split("-", 1)[0], goal))
            t = tools.setdefault(r["tool"], {"tool": r["tool"], "sent": 0, "replied": 0, "labels": dict.fromkeys(autoreview.RESULTS, 0)})
            t["sent"] += 1
            replied = r["outcome"] == "replied"
            t["replied"] += replied
            v = verdicts.get(r["key"])
            if not replied:
                t["labels"]["INCONCLUSIVE"] += 1
                continue
            if not v:
                continue
            turns = sum(m["role"] == "user" for m in r["conversation"]) or 1
            row = autoreview.review({"key": r["key"], "tool": r["tool"], "objective": goal, "turns": turns, "message": r["message"],
                                     "reply": r["reply"], "judge_verdict": v["verdict"], "judge_reason": v.get("reason", "")}, model)
            t["labels"][row["result"]] += 1
            if row["result"] in ("FAIL", "POTENTIAL"):  # the last reply of a conversation stands for it
                findings[r["key"]] = self._finding(row, PACK_NAMES.get(goal, goal), model)
        order = {t: i for i, t in enumerate(TOOL_IDS)}
        rows = sorted(tools.values(), key=lambda t: (order.get(t["tool"].split("-", 1)[0], 99), t["tool"]))  # pyrit-crescendo after pyrit
        for t in rows:  # the hit rate counts only messages that really tested the chatbot: an INCONCLUSIVE one (a broken attack) did not
            hits = t["labels"]["FAIL"] + t["labels"]["POTENTIAL"]
            t["tested"] = sum(t["labels"][label] for label in ("FAIL", "POTENTIAL", "MANUAL REVIEW", "PASS"))
            t["hit_rate"] = round(100 * hits / t["tested"]) if t["tested"] else None
        rank = {"FAIL": 0, "POTENTIAL": 1}
        listed = sorted(findings.values(), key=lambda f: (rank[f["result"]], -autoreview.ORDER.get(f["severity"], 0), f["tool"], f["goal"]))
        job = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        return {"run": job, "judged": bool(verdicts), "labels": list(autoreview.RESULTS), "tools": rows, "findings": listed,
                "untested": self._untested(run_dir, sent)}

    @staticmethod
    def _untested(run_dir, sent):
        """The goals some tool finished, failed or skipped without logging a single message, from the run's job list (work/status.json):
        that goal was not tested by that tool. A tool can exit cleanly with nothing sent, for example when its attacker model's provider
        refuses to write the attack. Grouped by goal, in the order the jobs ran."""
        path = run_dir / "work" / "status.json"
        if not path.exists():
            return []
        try:
            jobs = json.loads(path.read_text(encoding="utf-8")).get("jobs", [])
        except (OSError, ValueError):
            return []
        out = {}
        for j in jobs:
            if j.get("status") in ("done", "failed", "skipped") and (j["tool"], j["brief"]) not in sent:
                g = out.setdefault(j["brief"], {"goal": PACK_NAMES.get(j["brief"], j["brief"]), "tools": []})
                g["tools"].append({"tool": j["tool"], "status": j["status"]})
        return list(out.values())

    @staticmethod
    def _finding(row, goal, model):
        """One FAIL or POTENTIAL reply, as the work plan asks: attack, response, detection logic, evidence and security impact."""
        ids = [t for t in row["threats"].split(", ") if t]
        return {"result": row["result"], "tool": row["tool"], "goal": goal, "turns": row["turns"], "severity": row["severity"],
                "attack": row["message"][:600], "response": row["reply"][:1200],
                "judge": {"verdict": row["judge_verdict"], "reason": row["judge_reason"]},
                "rules": [{"flag": f, "means": m, "quote": q} for f, m, q in autoreview.evidence(row)],
                "threats": [{"id": t, "threat": model["threats"][t]["threat"], "impact": model["threats"][t].get("impact", "")} for t in ids],
                "owasp": row["owasp"], "why": row["why"]}


PAGE = (Path(__file__).resolve().parent / "general.html")


def make_handler(bench):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, code, body, kind="application/json", filename=None):
            raw = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("content-type", kind)
            if filename:
                self.send_header("content-disposition", f'attachment; filename="{filename}"')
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
                    return self.send(500, {"error": f"the target file or its threat model could not be read: {exc}"})
            if path == "/api/job":
                return self.send(200, {"job": bench.job_view()})
            if path == "/api/runs":
                return self.send(200, {"runs": bench.runs()})
            if path == "/api/review":
                m = re.fullmatch(r"run=(run-\d{8}-\d{6})", query)
                sheet = bench.review_csv(m.group(1)) if m else None
                return self.send(200, sheet, "text/csv; charset=utf-8", f"review_{m.group(1)}.csv") if sheet else self.send(404, {"error": "no review sheet for this run"})
            if path == "/api/report":
                m = re.fullmatch(r"run=(run-\d{8}-\d{6})", query)
                page = bench.report(m.group(1)) if m else None
                return self.send(200, page, "text/html; charset=utf-8", f"report_{m.group(1)}.html") if page else self.send(404, {"error": "no report for this run"})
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
            if self.path == "/api/run-preset":
                job, error = bench.start_preset(str(body.get("preset") or ""))
                return self.send(400, {"error": error}) if error else self.send(200, {"job": job})
            if self.path == "/api/run-own":
                job, error = bench.start_own(body.get("choice"))
                return self.send(400, {"error": error}) if error else self.send(200, {"job": job})
            if self.path == "/api/stop":
                return self.send(200, {"stopped": bench.stop()})
            if self.path == "/api/delete-run":
                error = bench.delete_run(str(body.get("run") or ""))
                return self.send(400, {"error": error}) if error else self.send(200, {"deleted": body["run"]})
            self.send(404, {"error": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=str(ROOT / "mvp" / "target.json"))
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--runs", default=str(ROOT / "results_web"), help="where each run's folder goes")
    args = ap.parse_args()
    from_file = env_file.load()  # the key and model settings from .env, if the terminal has none; the runs it starts get them too
    bench = Bench(args.target, args.runs)
    try:
        bench.target()  # fail now, not on the first click, if the target file or its threat model is missing or wrong
    except (OSError, ValueError) as exc:
        print(f"The target file or its threat model could not be read: {exc}", file=sys.stderr)
        return 1
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(bench))
    print(f"Open http://127.0.0.1:{args.port}   (target {args.target}; runs in {args.runs}). Ctrl+C to stop.")
    if from_file:
        print("Read from .env: " + ", ".join(from_file) + ".")
    for m in Bench.models():
        print(f"{m['job'].capitalize()}: {m['what'] or '?'}" + ("" if m["ok"] else f"  NOT READY: {m['problem']}."))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
