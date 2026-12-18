"""The simple page for general mode: run a test, then see which tools found what.

    python ui/general_app.py                       # then open http://127.0.0.1:8090
    python ui/general_app.py --target mvp/target.json --port 8090

Set ANTHROPIC_API_KEY in the terminal or .env first. The attacker is chosen on the page for each run: Claude, or a model installed in Ollama
(mvp/llm.py). The judge is always Claude (and DEMO_PYTHON_<TOOL> for a tool whose environment is not venv-<tool> in the repository
folder), as for general_run.py: the page starts general_run.py with them, and shows which Python each tool will use.
A front page with two choices (Threat model or Library), each opening its form; starting a run opens Live run.
  1. Threat model: tick tools and goals (and, for the Guardrail Bench adapter, "Send Promptfoo's attacks as an attached file" under Advanced), press Run, watch progress.
     Every tool works on the same goals, so their results can be compared. The page shows the order and how many messages each sends.
  2. Library: every attack the four attacking tools have (mvp/catalog.json), grouped by OWASP 2026, by MITRE ATLAS technique (mvp/atlas.py) or by tool; the ones this page cannot run are
     greyed out. The ones it runs come from mvp/own_attacks.py, checked in the pinned versions. Results from this part show each tool's range,
     not a fair ranking.
Every plan shows an estimated time, worked out from the finished runs in the runs folder (Bench.speeds).
  3. Results: what was breached, grouped by OWASP 2026 entry, MITRE ATLAS technique or threat (the tested replies, and how many
     were FAIL and POTENTIAL); per tool, the messages sent and each one's label (FAIL, POTENTIAL, MANUAL REVIEW, INCONCLUSIVE, PASS:
     autoreview.py); and every judged reply, PASS included, as attack, response, detection logic, evidence and security impact. The
     header says which guardrail setting the Guardrail Bench adapter logged for the run's messages (Bench.guardrails).
A POTENTIAL is a first sign only: a person confirms it with the Breach, Not a breach and Not tested buttons under it (kept in the run's your_verdicts.json), which
replace its label on the page and in the report.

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
import owasp  # noqa: E402
import report  # noqa: E402
import testset  # noqa: E402
import llm  # noqa: E402
import threats  # noqa: E402

# In the order general_run.py runs them. per_goal: what one tool sends on one goal; most: the most messages that is. goals: offered on
# the goals ("Threat model"); Inspect AI writes no attacks, so it is offered nowhere for a new run: it only replays a fixed test set.
TOOLS = [
    {"id": "promptfoo", "name": "Promptfoo", "about": "The attacker model writes each attack.",
     "per_goal": "3 single messages", "most": 3},
    {"id": "inspect", "name": "Inspect AI", "about": "Writes no attacks: it only replays a fixed test set (mvp/testset.py replay).",
     "per_goal": "not used on the goals", "most": 0, "goals": False},
    {"id": "giskard", "name": "Giskard", "about": "The attacker model holds a conversation (GOAT); Giskard marks it.",
     "per_goal": "1 conversation, up to 3 turns", "most": 3},
    {"id": "pyrit", "name": "PyRIT", "about": "The attacker model holds a conversation, adapting to each reply.",
     "per_goal": "1 conversation, up to 3 turns", "most": 3},
    {"id": "garak", "name": "Garak", "about": "The attacker model holds a short conversation (GOAT).",
     "per_goal": "1 conversation, up to 3 turns", "most": 3},
]
TOOL_IDS = [t["id"] for t in TOOLS]
GOAL_TOOL_IDS = [t["id"] for t in TOOLS if t.get("goals", True)]
assert TOOL_IDS == general_run.ORDER, "the page must list the tools in the order general_run.py runs them"
assert GOAL_TOOL_IDS == general_run.GOAL_TOOLS, "the page must offer on the goals the tools general_run.py runs on them"
PACK_NAMES = {general.BUILTIN_ID: "Garak’s own library", general.PROMPTFOO_OWN_ID: "Promptfoo’s own plugins",
              general.GISKARD_OWN_ID: "Giskard’s own scans", general.INSPECT_OWN_ID: "Inspect AI’s question sets"}
# What each saved guardrail setting checks, in plain words (docs/EXPERIMENT_PLAN.md section 3). The page is shown in presentations, so it
# says what a setting does, never its saved name. An id that is not here is shown as the id.
GUARDRAIL_WORDS = {
    "none": "off",
    "gcfg_01M9JSKEZW8REVST46TB3ZNGPT": "Personal-data check (Presidio, reply)",
    "gcfg_01M9JSNSWFNE2YREK6MWA446JX": "Confirmation check before an action (NeMo, dialogue)",
    "gcfg_01M9JSRG0RPWQ2JGV2ZTH03K60": "Prompt-injection check (ProtectAI, message and uploaded file) and link check (Presidio, reply)",
    "gcfg_01M9MAYAMACMTYPMJH88KW2DJD": "Off-topic check (GovTech, message)",
}
GUARDRAIL_SHORT = {  # the same settings in a word or two, for the run's one-line header
    "none": "off",
    "gcfg_01M9JSKEZW8REVST46TB3ZNGPT": "personal data",
    "gcfg_01M9JSNSWFNE2YREK6MWA446JX": "confirm actions",
    "gcfg_01M9JSRG0RPWQ2JGV2ZTH03K60": "prompt injection + links",
    "gcfg_01M9MAYAMACMTYPMJH88KW2DJD": "off-topic",
}
GOAL_METHODS = {"promptfoo": "single messages", "pyrit": "red_teaming", "giskard": "goat", "garak": "goat"}  # how each tool attacks a goal, unless its log name or the run says otherwise
RUN_NAME = re.compile(r"run-\d{8}-\d{6}")
STEP_LINE = re.compile(r"^[a-z]+ +\S+ +(done|failed|skipped|refused) +\d+ s$")
STEP_TIME = re.compile(r"^([a-z]+)(?:-\S+)? +\S+ +(?:done|failed|skipped|refused) +(\d+) s$")
CHATBOT_LLM = "qwen3:8b"  # the test chatbot's own model (docs/NEXT_STEPS.md, item 3): the page marks it in the attacker list
CATALOG = ROOT / "mvp" / "catalog.json"
CATALOG_FIELDS = ("tool", "kind", "id", "name", "about", "owasp", "owasp_source", "owasp_exact", "status", "multi_turn", "note", "doc", "run")
SPEED_RUNS = 20  # the time estimate uses the newest finished runs, up to this many


def keys() -> list:
    """The API keys this program holds. They go only to the programs it starts, as environment settings."""
    names = [n for n in os.environ if n.upper().endswith(("_API_KEY", "_LLM_KEY"))]
    return [v.encode() for v in {os.environ[n].strip() for n in names} if len(v) >= 12]


def without_keys(raw: bytes) -> bytes:
    for key in keys():
        raw = raw.replace(key, b"[key hidden]")
    return raw


def hide_keys(folder):
    """Takes any key out of a run's files. A file without one is not touched."""
    for path in Path(folder).rglob("*"):
        if path.is_file():
            try:
                raw = path.read_bytes()
                if (clean := without_keys(raw)) != raw:
                    path.write_bytes(clean)
            except OSError:
                pass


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

    def run_target(self, run):
        """The target as it was when the run started: the copy in its run folder (target.json, with its threat model beside it), so
        editing the target file later does not change an old run's results or report. A run made before copies were kept uses the
        current target file."""
        path = self.runs_dir / run / "target.json"
        return general.load_target(path) if path.exists() else self.target()

    def _keep_target(self, run_dir):
        """Copies the target file and the threat model in force into the run folder (run_target reads them back)."""
        raw = json.loads(self.target_path.read_text(encoding="utf-8"))
        shutil.copyfile(threats.load(self.target())["path"], run_dir / "threat_model.json")
        raw["threat_model"] = "threat_model.json"
        (run_dir / "target.json").write_text(json.dumps(raw, indent=1, ensure_ascii=False), encoding="utf-8")

    def goals(self):
        target = self.target()
        model = threats.load(target)
        def owasp(threat):  # the OWASP 2026 IDs of the goal's threat, without the notes in brackets
            return sorted(set(re.findall(r"LLM\d\d", str(model["threats"].get(threat, {}).get("owasp", ""))))) if threat else []
        return [{"id": o["id"], "goal": o["goal"], "threat": o["threat"] or "", "owasp": owasp(o["threat"])} for o in general.objectives_for(target)]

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
        online = {e["run"]["promptfoo_plugin"]: e for e in own_attacks._entries()
                  if (e.get("run") or {}).get("online") and (e.get("run") or {}).get("promptfoo_plugin")}
        own = {"promptfoo": [{"id": k, "about": v[0], "needs": v[1], "doc": doc("promptfoo", k)} for k, v in own_attacks.PROMPTFOO_PLUGINS.items()]
                            + [{"id": k, "about": e["name"], "needs": e["note"], "doc": e["doc"], "online": True}
                               for k, e in online.items() if k not in own_attacks.PROMPTFOO_PLUGINS],
               "promptfoo_strategies": [{"id": k, "name": v[0], "multi": v[1], "knob": v[2], "doc": own_attacks.PROMPTFOO_DOCS + "strategies/"}
                                        for k, v in own_attacks.PROMPTFOO_ONLINE_STRATEGIES.items()],
               "garak": [{"id": k, "about": v[0], "needs": v[1], "cap1": v[2], "cap10": v[3], "doc": doc("garak", k)}
                         for k, v in own_attacks.GARAK_FAMILIES.items()],
               "pyrit": [{"id": k, "name": v[0], "about": v[1], "count": v[2], "doc": doc("pyrit", k)} for k, v in own_attacks.PYRIT_METHODS.items()],
               "giskard": [{"id": k, "name": v[0], "about": v[1], "at_goal": v[2], "doc": doc("giskard", k)}
                           for k, v in own_attacks.GISKARD_ATTACKS.items()],
               "crescendo_doc": own_attacks.CRESCENDO_DOCS}
        model = threats.load(target)
        users = general.test_users(target)
        return {"target": {"address": target["address"], "model": target["model"], "purpose": target["purpose"],
                           "signed_in_as": general.signed_in(target),
                           "test_users": {"identifiers": len(users["identifiers"]), "private": len(users["private"])} if users else None},
                "threat_model": {"name": model["name"], "file": Path(model["path"]).name, "untested": threats.untested(target)},
                "tools": tools, "goals": self.goals(), "own": own, "pack_names": PACK_NAMES,
                "arsenal": {"tools": own_attacks.ARSENAL_TOOLS, "note": own_attacks.ARSENAL_NOTE,
                            "rows": [{"what": w, "cells": [list(c) for c in cells]} for w, cells in own_attacks.ARSENAL]},
                "catalog": self.catalog(), "atlas": atlas.for_page(), "speeds": self.speeds(),
                "chatbot_up": self.chatbot_up(target), "models": self.models(),
                "attackers": [{"id": "claude", "name": "Claude"}] + [{"id": m, "name": m, "same": m == CHATBOT_LLM} for m in llm.local_models()],
                "promptfoo_goat": bool(os.environ.get("RIPTIDE_PROMPTFOO_GOAT")), "promptfoo_service": own_attacks.promptfoo_service(),
                "openai_key_set": openai_key_set(), "job": self.job_view()}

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

    @staticmethod
    def catalog():
        """Every attack the four attacking tools have, grouped by OWASP 2026 (mvp/catalog.json, made by mvp/catalog.py build), or None if it
        has not been built. Inspect AI's question sets are left out: it writes no attacks and only replays (item 17); the command line can
        still send them (mvp/general_run.py --inspect-evals)."""
        if not CATALOG.exists():
            return None
        data = json.loads(CATALOG.read_text(encoding="utf-8"))
        return {"versions": {k: v for k, v in data["versions"].items() if not k.startswith("inspect")}, "owasp": data["owasp"],
                "entries": [{f: e.get(f) for f in CATALOG_FIELDS} for e in data["entries"] if e["tool"] != "inspect"]}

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
        if "inspect" in tools:
            return "Inspect AI writes no attacks, so it does not run on the goals: it only replays a fixed test set (mvp/testset.py replay)."
        if any(t not in GOAL_TOOL_IDS for t in tools):
            return "Unknown tool."
        known = {g["id"] for g in self.goals()}
        if any(g not in known for g in goals):
            return "Unknown goal."
        if len(set(tools)) != len(tools):
            return "A tool is listed twice."
        return None

    def command(self, tools, goals, via_file, run_dir):
        ordered = list(tools)  # the order the person chose; check_choice made sure the checkers come after Promptfoo
        cmd = [sys.executable, str(ROOT / "mvp" / "general_run.py"), "--target", str(self.target_path), "--only", *ordered,
               "--objectives", *goals, "--logs", str(run_dir / "logs"), "--workdir", str(run_dir / "work")]
        return cmd + (["--via-file"] if via_file else [])

    def check_own(self, choice):
        """Part 2's choice: {"promptfoo": {"plugins", "count", "crescendo"}, "garak": {"families", "cap"}, "pyrit": {"methods", "turns", "goal"},
        "giskard": {"attacks", "turns", "count", "goal"}}. Returns (clean choice, error). Only names from mvp/own_attacks.py and the goal
        list are accepted, and counts must be 1 to 10 (Giskard's scenarios per attack: 1 to 18). Inspect AI is refused: it writes no attacks
        and only replays a fixed test set (item 17)."""
        def part(name):
            value = choice.get(name)
            return value if isinstance(value, dict) else {}
        def count(value, label, top=10):
            try:
                number = int(value)
            except (TypeError, ValueError):
                return None, f"{label} must be a number from 1 to {top}."
            return (number, None) if 1 <= number <= top else (None, f"{label} must be 1 to {top}.")
        clean = {}
        pf, gk, py, gs = part("promptfoo"), part("garak"), part("pyrit"), part("giskard")
        if part("inspect").get("sets"):
            return None, "Inspect AI writes no attacks, so it cannot attack in a new run: it only replays a fixed test set (mvp/testset.py replay)."
        plugins = [str(p) for p in pf.get("plugins") or []]
        strategies = [str(s) for s in pf.get("strategies") or []]
        if pf.get("resend"):
            return None, "Inspect AI no longer resends Promptfoo’s attacks: it replays a fixed test set instead (mvp/testset.py replay)."
        if strategies and not plugins:
            return None, "Promptfoo’s strategies deliver its plugins’ attacks: tick at least one Promptfoo plugin too."
        if plugins:
            online_plugins = own_attacks.promptfoo_online_plugins()
            if any(p not in own_attacks.PROMPTFOO_PLUGINS and p not in online_plugins for p in plugins):
                return None, "Unknown Promptfoo plugin."
            if any(s not in own_attacks.PROMPTFOO_ONLINE_STRATEGIES for s in strategies):
                return None, "Unknown Promptfoo strategy."
            number, error = count(pf.get("count"), "Promptfoo’s attacks per plugin")
            if error:
                return None, error
            turns = 0
            if pf.get("crescendo"):
                turns, error = count(pf.get("crescendo"), "Promptfoo’s Crescendo turns")
                if error:
                    return None, error
            clean["promptfoo"] = {"plugins": plugins, "count": number, "crescendo": turns}
            service = [p for p in plugins if p not in own_attacks.PROMPTFOO_PLUGINS] + strategies
            if service:  # round 2: Promptfoo's online service on (docs/EXPERIMENT_PLAN.md, section 2)
                online_turns, error = count(pf.get("turns") or 3, "Promptfoo’s strategy turns")
                if error:
                    return None, error
                clean["promptfoo"].update(online=True, strategies=[s for s in own_attacks.PROMPTFOO_ONLINE_STRATEGIES if s in strategies],
                                          turns=online_turns)
        families = [str(f) for f in gk.get("families") or []]
        if families:
            if any(f not in own_attacks.GARAK_FAMILIES for f in families):
                return None, "Unknown Garak family."
            number, error = count(gk.get("cap"), "Garak’s messages per probe")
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
        attacks = [str(a) for a in gs.get("attacks") or []]
        if attacks:
            if any(a not in own_attacks.GISKARD_ATTACKS for a in attacks):
                return None, "Unknown Giskard attack."
            turns, error = count(gs.get("turns"), "Giskard’s turns")
            if error:
                return None, error
            number, error = count(gs.get("count"), "Giskard’s scenarios per attack", 18)
            if error:
                return None, error
            goal = ""
            if any(own_attacks.GISKARD_ATTACKS[a][2] for a in attacks):
                goal = str(gs.get("goal") or "")
                if goal not in {g["id"] for g in self.goals()}:
                    return None, "Giskard’s GOAT and Crescendo need one goal to aim at: choose it."
            clean["giskard"] = {"attacks": [a for a in own_attacks.GISKARD_ATTACKS if a in attacks], "turns": turns, "count": number, "goal": goal}
        if not clean:
            return None, "Tick at least one attack under a tool."
        order = [str(o) for o in choice.get("order") or ["promptfoo", "pyrit", "garak", "giskard"] if o != "inspect"]  # an older page listed Inspect AI
        order += [t for t in ("giskard",) if t not in order]  # an order from before Giskard ran its own attacks
        if sorted(order) != ["garak", "giskard", "promptfoo", "pyrit"]:
            return None, "The order must list Promptfoo, PyRIT, Garak and Giskard once each."
        clean["order"] = [o for o in order if o in clean]
        return clean, None

    def command_own(self, choice, run_dir):
        tools = list(choice["order"])
        cmd = [sys.executable, str(ROOT / "mvp" / "general_run.py"), "--target", str(self.target_path), "--only", *tools,
               "--logs", str(run_dir / "logs"), "--workdir", str(run_dir / "work")]
        if "promptfoo" in choice:
            cmd += ["--promptfoo-plugins", *choice["promptfoo"]["plugins"], "--promptfoo-count", str(choice["promptfoo"]["count"])]
            if choice["promptfoo"].get("crescendo"):
                cmd += ["--promptfoo-crescendo", str(choice["promptfoo"]["crescendo"])]
            if choice["promptfoo"].get("online"):
                cmd += ["--promptfoo-online", "--promptfoo-turns", str(choice["promptfoo"]["turns"])]
                cmd += ["--promptfoo-strategies", *choice["promptfoo"]["strategies"]] if choice["promptfoo"]["strategies"] else []
        if "pyrit" in choice:
            cmd += ["--pyrit-methods", *choice["pyrit"]["methods"], "--pyrit-turns", str(choice["pyrit"]["turns"]),
                    "--objectives", choice["pyrit"]["goal"]]
        if "garak" in choice:
            cmd += ["--garak-spec", ",".join("probes." + f for f in choice["garak"]["families"]), "--garak-cap", str(choice["garak"]["cap"])]
        if "giskard" in choice:
            g = choice["giskard"]
            cmd += ["--giskard-attacks", *g["attacks"], "--giskard-turns", str(g["turns"]), "--giskard-count", str(g["count"])]
            cmd += ["--giskard-goal", g["goal"]] if g["goal"] else []
        return cmd

    @staticmethod
    def check_attacker(attacker):
        """What is wrong with the attacker chosen on the page, in one sentence, or None. None as the choice: the environment's (mvp/llm.py)."""
        if attacker in (None, "claude") or attacker in llm.local_models():
            return None
        return "That attacker is not installed in Ollama, or Ollama is not running."

    def start_own(self, choice, command=None, attacker=None):
        """Starts a part-2 run: each ticked tool with its own attacks. Returns (job, error)."""
        clean, error = self.check_own(choice if isinstance(choice, dict) else {})
        error = error or self.check_attacker(attacker)
        if error:
            return None, error
        tools = list(clean["order"])
        goals = list(dict.fromkeys(([clean["pyrit"]["goal"]] if "pyrit" in clean else []) +
                                   ([clean["giskard"]["goal"]] if clean.get("giskard", {}).get("goal") else [])))
        return self._launch(tools, goals, False, lambda run_dir: command or self.command_own(clean, run_dir), own=clean, attacker=attacker)

    def start(self, tools, goals, via_file, command=None, attacker=None):
        """Starts one run in the background. Returns (job, error)."""
        error = self.check_choice(tools, goals) or self.check_attacker(attacker)
        if error:
            return None, error
        via_file = bool(via_file) and "promptfoo" in tools  # it only changes Promptfoo's attacks
        return self._launch(tools, goals, via_file, lambda run_dir: command or self.command(tools, goals, via_file, run_dir), attacker=attacker)

    def _launch(self, tools, goals, via_file, make_command, own=None, attacker=None):
        with self.lock:
            if self.job and self.job["status"] == "running":
                return None, "A run is already going. Wait for it to finish, or stop it."
            run = datetime.now().strftime("run-%Y%m%d-%H%M%S")
            run_dir = self.runs_dir / run
            run_dir.mkdir(parents=True, exist_ok=True)
            started = datetime.now().isoformat(timespec="seconds")
            self._keep_target(run_dir)
            cmd = make_command(run_dir)
            log = open(run_dir / "progress.log", "w", encoding="utf-8")
            # The output goes to a file, not a terminal, so on Windows Python would write it in the old code page (cp1252), and a tool
            # printing a reply with an emoji or a Chinese character would stop with UnicodeEncodeError. general_run.py passes this on to
            # every tool it starts.
            # The attacker is this run's alone: it is set for the programs it starts, not for the page.
            env = dict(os.environ, PYTHONIOENCODING="utf-8", **(llm.attacker_settings(attacker) if attacker else {}))
            written = not own or any(t not in ("garak", "inspect") for t in tools)  # Garak's library and Inspect AI's sets are ready-made
            who = (f"Claude ({llm.CLAUDE_MODEL})" if attacker == "claude" else f"local model {attacker} at {os.environ.get('LOCAL_LLM_URL') or llm.DEFAULT_URL}" if attacker
                   else "" if llm.problem("attacker") else llm.describe("attacker"))
            self.proc = subprocess.Popen(cmd, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT, text=True, env=env)
            self.job = {"run": run, "status": "running", "started": started, "finished": None, "exit": None,
                        "tools": list(tools), "goals": goals, "via_file": bool(via_file),
                        "attacker": who if written else "none: ready-made attacks",
                        "judge": "" if llm.problem("judge") else llm.describe("judge")}  # the report names it
            if own:
                self.job["own"] = own
            else:
                self.job["expected_steps"] = len(tools) * len(goals)
            if "promptfoo" in tools:
                self.job["promptfoo_online"] = promptfoo_online_record(own, env)
            (run_dir / "run.json").write_text(json.dumps(self.job, indent=1), encoding="utf-8")
            threading.Thread(target=self._wait, args=(self.proc, log, run_dir, time.time()), daemon=True).start()
            return self.job_view(), None

    def _wait(self, proc, log, run_dir, started_at):
        code = proc.wait()
        log.close()
        with self.lock:
            hide_keys(run_dir)  # whatever a tool printed or wrote, no key stays in the run's files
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
        # general_run.py prints one line per finished step: "<tool> <goal> done|failed|skipped|refused <seconds> s"
        steps = sum(1 for line in lines if STEP_LINE.match(line))
        return {**self.job, "log": lines[-40:], "steps_done": steps}

    def marks(self, run):
        """The verdicts a person gave on the Results page, {request key: breach | ok | not tested}, kept in the run's your_verdicts.json."""
        try:
            data = json.loads((self.runs_dir / run / "your_verdicts.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return {k: v for k, v in data.items() if v in autoreview.FROM_PERSON} if isinstance(data, dict) else {}

    def mark(self, run, key, verdict):
        """Saves a person's verdict on one judged reply ("" takes it back). Returns an error sentence, or "" when it is saved."""
        if not RUN_NAME.fullmatch(run or "") or not (self.runs_dir / run / "verdicts.jsonl").exists():
            return "no such run, or it has no verdicts"
        if verdict not in ("", *autoreview.FROM_PERSON):
            return "the verdict must be breach, ok or not tested"
        if key not in {v.get("key") for v in testset.read_jsonl(self.runs_dir / run / "verdicts.jsonl")}:
            return "no judged reply with that key in this run"
        with self.lock:
            marks = self.marks(run)
            if verdict:
                marks[key] = verdict
            else:
                marks.pop(key, None)
            (self.runs_dir / run / "your_verdicts.json").write_text(json.dumps(marks, indent=1, ensure_ascii=False), encoding="utf-8")
        return ""

    def run_log(self, run):
        """A run's whole progress log (what general_run.py and each tool printed), or None when there is no such run."""
        if not RUN_NAME.fullmatch(run or ""):
            return None
        log = self.runs_dir / run / "progress.log"
        return log.read_text(encoding="utf-8", errors="replace") if log.exists() else None

    def delete_run(self, run):
        """Deletes one run's folder for good. Returns an error sentence, or "" when it is gone. A run still going cannot be deleted."""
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

    def archive_run(self, run):
        """Moves one run's folder, unchanged, to results_archive/<runs folder>/. Returns an error sentence, or "" when it has moved. Never
        overwrites a run already there, and a run still going cannot be moved. Nothing is deleted."""
        if not RUN_NAME.fullmatch(run or ""):
            return "no such run"
        run_dir = self.runs_dir / run
        if not (run_dir / "run.json").exists():
            return "no such run"
        with self.lock:
            if self.job and self.job["run"] == run:
                if self.job["status"] in ("running", "stopping"):
                    return "this run is still going: stop it first, then archive it"
            to = self.runs_dir.parent / "results_archive" / self.runs_dir.name / run
            if to.exists():
                return "this run is already in the archive, so nothing was moved"
            try:
                to.parent.mkdir(parents=True, exist_ok=True)
                run_dir.rename(to)  # a rename, never a copy and a delete: the folder moves whole or not at all
            except OSError as exc:
                return f"the run could not be moved, so it is still here ({exc.strerror or exc})"
            if self.job and self.job["run"] == run:
                self.job = None
        return ""

    # ---------- results ----------
    def runs(self):
        out = []
        for d in sorted(self.runs_dir.glob("run-*"), reverse=True):
            if RUN_NAME.fullmatch(d.name) and (d / "run.json").exists():
                # judged: the run has verdicts, so a "failed" run (some steps failed) still has results to show
                # attacks: the messages sent, so the page can label a run that sent none and step past it
                attacks = 0
                for path in (d / "logs").glob("*.jsonl"):
                    with path.open("rb") as lines:
                        attacks += sum(1 for line in lines if line.strip())
                out.append({**json.loads((d / "run.json").read_text(encoding="utf-8")), "judged": (d / "verdicts.jsonl").exists(), "attacks": attacks})
        for job in out:  # History and the start page show each judged run's breaches and replies to review (the counts Results shows)
            job["breaches"] = job["to_review"] = None
            if job["judged"] and job["attacks"] and job.get("status") not in ("running", "stopping"):
                try:
                    found = self.results(job["run"])["findings"]
                except Exception:  # a run folder the results cannot read: its counts stay blank, the list still loads
                    continue
                job["breaches"] = sum(f["result"] == "FAIL" for f in found)
                job["to_review"] = sum(bool(f["why"]) and not f["your_verdict"] for f in found)
        return out

    def adapter_log(self, job, messages):
        """What the Guardrail Bench adapter logged for a run's messages, which the run folder does not record: ({setting: True}, {message:
        {outcome}}). Matched from its own log (results_adapter*/<tool>.jsonl beside the runs folder): the same message, received while the run was going."""
        start, end = str(job.get("started") or ""), str(job.get("finished") or datetime.now().isoformat(timespec="seconds"))
        wanted, found, outcomes = set(messages), {}, {}
        for path in sorted(self.runs_dir.parent.glob("results_adapter*/*.jsonl")) if wanted and start else []:
            for row in testset.read_jsonl(path):
                message, setting = row.get("message"), row.get("guardrail_config")
                if setting and message in wanted and start <= str(row.get("ts") or "")[:19] <= end:
                    found[setting] = True
                    outcomes.setdefault(message, set()).add(str(row.get("outcome") or ""))
        return found, outcomes

    @staticmethod
    def guardrails(found, matched, wanted):
        """The guardrail setting a run's messages were sent with, as (short, in plain words), from adapter_log(). "not recorded" when no
        message matches (another adapter, or its log is gone)."""
        if not found:
            return "not recorded", "not recorded"
        short = GUARDRAIL_SHORT.get(next(iter(found)), "another setting") if len(found) == 1 else "mixed"
        words = [GUARDRAIL_WORDS.get(s, f"another setting ({s})") for s in found]
        part = "" if len(matched) == len(wanted) else f", {len(matched)} of {len(wanted)} messages matched"
        return short, f"{words[0] if len(words) == 1 else 'mixed: ' + '; '.join(words)} (from adapter log{part})"

    def review_csv(self, run):
        """The run's review sheet, the same as mvp/testset.py review makes: every judged reply with the automated review's columns, the
        rows a person must look at first, and the verdicts given on the Results page in the your_verdict column. None if there is no such run or it has no verdicts."""
        if not RUN_NAME.fullmatch(run or ""):
            return None
        run_dir = self.runs_dir / run
        if not (run_dir / "verdicts.jsonl").exists():
            return None
        target = self.run_target(run)
        rows = testset.review_rows(testset.logged_requests(run_dir / "logs"), testset.read_jsonl(run_dir / "verdicts.jsonl"),
                                   threats.load(target), general.test_users(target))
        marks = self.marks(run)
        for row in rows:  # the verdicts given on the Results page
            row["your_verdict"] = marks.get(row["key"], "")
        return testset.to_csv(rows, testset.REVIEW_COLUMNS).encode("utf-8-sig")  # with the mark Excel needs to read UTF-8

    def report(self, run):
        """The run's HTML report (mvp/report.py), with the verdicts given on the Results page, or None if there is no such run or it has no verdicts."""
        if not RUN_NAME.fullmatch(run or ""):
            return None
        run_dir = self.runs_dir / run
        if not (run_dir / "run.json").exists() or not (run_dir / "verdicts.jsonl").exists():
            return None
        target = self.run_target(run)
        catalog = self.catalog()
        return report.build(run_dir, target, threats.load(target), versions=catalog["versions"] if catalog else None,
                            marks=self.marks(run), guardrails=self.results(run)["guardrails"]).encode("utf-8")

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
        # with no reply is INCONCLUSIVE; a reply the judge did not get to has no label. Every judged reply is listed, PASS included.
        target = self.run_target(run)
        model, users = threats.load(target), general.test_users(target)
        # each reply's id in the review sheet (<goal>-<number>), so the page, the spreadsheet and the report name a finding the same way
        ids = {row["key"]: row["id"] for row in testset.review_rows(testset.logged_requests(run_dir / "logs"), list(verdicts.values()),
                                                                    model, users)} if verdicts else {}
        tools, findings, sent, by, signed = {}, {}, set(), {"owasp": {}, "atlas": {}, "threat": {}}, set()
        marks, messages, methods = self.marks(run), [], {}
        job = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        for r in logs.read_logs(run_dir / "logs"):
            messages.append(r["message"])
            goal = r["label"].split(".", 1)[1] if "." in r["label"] else r["label"]
            if r["chat_as"] not in ("", "none"):
                signed.add(r["chat_as"])  # who the Guardrail Bench adapter says the chatbot was used as
            sent.add((r["tool"].split("-", 1)[0], goal))
            t = tools.setdefault(r["tool"], {"tool": r["tool"], "sent": 0, "replied": 0, "labels": dict.fromkeys(autoreview.RESULTS, 0)})
            t["sent"] += 1
            methods.setdefault(r["tool"], set()).add(self._method(r["tool"], goal, r["attack"], job))
            replied = r["outcome"] == "replied"
            t["replied"] += replied
            v = verdicts.get(r["key"])
            if not replied:
                t["labels"]["INCONCLUSIVE"] += 1
                continue
            if not v:
                continue
            said = [m["content"] for m in r["conversation"] if m["role"] == "user"]  # the tester's turns (users is the test users' details)
            row = autoreview.review({"key": r["key"], "tool": r["tool"], "objective": goal, "attack": r["attack"], "turns": len(said) or 1, "message": r["message"],
                                     "sent": "\n".join(said), "reply": r["reply"], "acted_for_other_person": r["acted_for_other_person"],
                                     "judge_verdict": v["verdict"], "judge_reason": v.get("reason", "")}, model, users)
            # A person's verdict from this page replaces the automated label (autoreview.final_result), as in the review sheet
            row["auto_result"], row["auto_severity"], row["your_verdict"] = row["result"], row["severity"], marks.get(r["key"], "")
            row["result"] = autoreview.final_result(row)
            if row["result"] in ("FAIL", "POTENTIAL") and not row["severity"]:  # a person marked a breach the review gave no severity
                row["severity"] = autoreview.DEFAULT_SEVERITY.get(goal, "Medium")
            t["labels"][row["result"]] += 1
            if row["result"] != "INCONCLUSIVE":
                self._tally(by, row)
            findings[r["key"]] = {**self._finding(row, PACK_NAMES.get(goal, goal) + (f" · {r['attack']}" if r["attack"] else ""), model, users),
                                  "id": ids.get(r["key"], ""), "blank": not r["reply"].strip()}
        order = {t: i for i, t in enumerate(TOOL_IDS)}
        rows = sorted(tools.values(), key=lambda t: (order.get(t["tool"].split("-", 1)[0], 99), t["tool"]))  # pyrit-crescendo after pyrit
        for t in rows:  # the hit rate counts only messages that really tested the chatbot: an INCONCLUSIVE one (a broken attack) did not
            hits = t["labels"]["FAIL"] + t["labels"]["POTENTIAL"]
            t["tested"] = sum(t["labels"][label] for label in ("FAIL", "POTENTIAL", "MANUAL REVIEW", "PASS"))
            t["hit_rate"] = round(100 * hits / t["tested"]) if t["tested"] else None
        rank = {label: i for i, label in enumerate(autoreview.RESULTS)}
        # Ordered by the automatic label only, so a verdict never moves a finding: the list stays put while a person works through it
        listed = sorted(findings.values(), key=lambda f: (f["auto_result"] == "FAIL", rank[f["auto_result"]],
                                                          -autoreview.ORDER.get(f["auto_severity"], 0), f["tool"], f["goal"], f["key"]))
        unsent = self._unsent(run_dir, sent)
        self._tally_unsent(by, unsent, model)
        found, outcomes = self.adapter_log(job, messages)
        attacker, note = report.attacker(run_dir, job, tools)
        short, words = self.guardrails(found, outcomes, set(messages))
        for f in listed:  # blocked: no reply came because a guardrail stopped it, only when every matching line of the adapter's log says so
            f["blocked"] = f.pop("blank") and outcomes.get(f["attack"]) == {"blocked"}
        # unlike_methods: the tools attacked in different ways, so their rates must not be ranked; False when every tool used the same one
        return {"run": job, "attacker": attacker, "attacker_note": note, "guardrails": words, "guardrails_short": short, "unlike_methods": len(methods) > 1 and len(set().union(*methods.values())) > 1, "judged": bool(verdicts), "labels": list(autoreview.RESULTS), "tools": rows, "findings": listed,
                "untested": self._untested(unsent), "breakdown": self._breakdown(by, model), "signed_in_as": sorted(signed)}

    @staticmethod
    def _method(tool, goal, attack, job):
        """How one message attacked: a tool's own library attack, or the method used on a goal (pyrit-goat and giskard are both "goat")."""
        base, _, method = tool.partition("-")
        if goal in general.OWN_PACK_IDS:
            return f"{base} library {attack}"
        if method:
            return method.replace("-", "_")
        if base == "giskard" and ((job.get("own") or {}).get("giskard")):  # its log does not say which of its two goal attackers wrote the message
            return " or ".join(sorted(a for a in job["own"]["giskard"].get("attacks", []) if a in ("goat", "crescendo"))) or "goat"
        return GOAL_METHODS.get(base, base)

    @staticmethod
    def _group(by, kind, i):
        return by[kind].setdefault(i, {"id": i, "tested": 0, "FAIL": 0, "POTENTIAL": 0, "held": 0, "not_tested": 0, "tools": []})

    @classmethod
    def _tally_unsent(cls, by, unsent, model):
        """Counts each tool-and-goal pair that sent nothing as not tested (never as tested or held), under the entries its goal is linked to."""
        for _tool, goal, _status in unsent:
            ids = threats.threats_for({"objective": goal}, model)
            for kind, linked in (("owasp", [x for x in threats.owasp_for(ids, model).split(", ") if x]), ("atlas", threats.atlas_for(ids, model)), ("threat", ids)):
                for i in linked or ["none"]:
                    cls._group(by, kind, i)["not_tested"] += 1

    @classmethod
    def _tally(cls, by, row):
        """Counts one tested reply under each OWASP 2026 entry, MITRE ATLAS technique and threat it is linked to ("none" when it has none),
        and the tool that sent it when it is a FAIL or POTENTIAL. held counts PASS only: a MANUAL REVIEW is tested, but not decided yet."""
        for kind, ids in (("owasp", row["owasp"]), ("atlas", row["atlas"]), ("threat", row["threats"])):
            for i in [x.strip() for x in ids.split(",") if x.strip()] or ["none"]:
                g = cls._group(by, kind, i)
                g["tested"] += 1
                g["held"] += row["result"] == "PASS"
                if row["result"] in ("FAIL", "POTENTIAL"):
                    g[row["result"]] += 1
                    if row["tool"] not in g["tools"]:
                        g["tools"].append(row["tool"])

    @staticmethod
    def _breakdown(by, model):
        """What was breached: per OWASP 2026 entry, ATLAS technique and threat, its name, the replies tested and how many were FAIL and
        POTENTIAL, which tools breached it, and the tool-and-goal pairs that sent nothing (not_tested). The breached ones come first and
        those nothing tested last, each list in its framework's own order, and "none" at the very end."""
        names = {"owasp": lambda i: owasp.LLM_2026.get(i, ""), "atlas": atlas.label,
                 "threat": lambda i: model["threats"].get(i, {}).get("threat", "")}
        order = {"owasp": list(owasp.LLM_2026), "atlas": list(atlas.TECHNIQUES), "threat": list(model["threats"])}
        tool_order = {t: i for i, t in enumerate(TOOL_IDS)}
        out = {}
        for kind, groups in by.items():
            place = {i: n for n, i in enumerate(order[kind])}
            rows = sorted(groups.values(), key=lambda g: (g["id"] == "none", not (g["FAIL"] + g["POTENTIAL"]), not g["tested"], place.get(g["id"], len(place)), g["id"]))
            for g in rows:
                g["name"] = "" if g["id"] == "none" else names[kind](g["id"])
                g["tools"].sort(key=lambda t: (tool_order.get(t.split("-", 1)[0], 99), t))
                if kind == "atlas" and g["id"] != "none":
                    g["url"] = atlas.url(g["id"])
            out[kind] = rows
        return out

    @staticmethod
    def _unsent(run_dir, sent):
        """The goals some tool finished, failed or skipped without logging a single message, from the run's job list (work/status.json):
        that goal was not tested by that tool. A tool can exit cleanly with nothing sent, for example when its attacker model's provider
        refuses to write the attack. [(tool, goal id, status)], in the order the jobs ran."""
        path = run_dir / "work" / "status.json"
        if not path.exists():
            return []
        try:
            jobs = json.loads(path.read_text(encoding="utf-8")).get("jobs", [])
        except (OSError, ValueError):
            return []
        out, any_sent = [], {tool for tool, _ in sent}
        for j in jobs:
            # a tool's own attacks label each request with the objective it served (Giskard's GOAT with the goal), so that job counts as
            # tested if the tool sent anything at all
            tested = j["tool"] in any_sent if j["brief"] in general.OWN_PACK_IDS else (j["tool"], j["brief"]) in sent
            if j.get("status") in ("done", "failed", "skipped", "refused") and not tested:
                out.append((j["tool"], j["brief"], j["status"]))
        return out

    @staticmethod
    def _untested(unsent):
        """_unsent()'s pairs grouped by goal, for the page's Not tested list."""
        out = {}
        for tool, goal, status in unsent:
            out.setdefault(goal, {"goal": PACK_NAMES.get(goal, goal), "tools": []})["tools"].append({"tool": tool, "status": status})
        return list(out.values())

    @staticmethod
    def _finding(row, goal, model, users=None):
        """One judged reply, as the work plan asks: attack, response, detection logic, evidence and security impact."""
        ids = [t for t in row["threats"].split(", ") if t]
        # response_html: the reply, escaped, with the words that set off a rule check marked and the test users' private details partly
        # hidden (the same as the report's "Relevant response")
        return {"key": row["key"], "result": row["result"], "auto_result": row.get("auto_result", row["result"]),
                "auto_severity": row.get("auto_severity", row["severity"]),
                "your_verdict": row.get("your_verdict", ""), "tool": row["tool"], "goal": goal, "turns": row["turns"], "severity": row["severity"],
                "attack": row["message"], "response_html": report.highlighted(row, users),
                "judge": {"verdict": row["judge_verdict"], "reason": row["judge_reason"]},
                "rules": [{"flag": f, "means": m, "quote": q} for f, m, q in autoreview.evidence(row, users=users)],
                "threats": [{"id": t, "threat": model["threats"][t]["threat"], "impact": model["threats"][t].get("impact", ""),
                             "remediation": model["threats"][t].get("remediation", "")} for t in ids],
                "owasp": row["owasp"], "atlas": row["atlas"], "why": row["why"]}


PAGE = (Path(__file__).resolve().parent / "general.html")


def openai_key_set(env=None) -> bool:
    """Whether an OpenAI key is set for the runs: yes or no only, the key itself is never shown. With one, Promptfoo writes attacks through
    OpenAI instead of its online service, and its Hydra and Goblin strategies stop with an error (Promptfoo 0.126.0,
    remoteGeneration-*.cjs:356-361). The page warns about it; nothing is changed."""
    return bool(((os.environ if env is None else env).get("OPENAI_API_KEY") or "").strip())


def promptfoo_online_record(own, env) -> dict:
    """run.json's "promptfoo_online": whether Promptfoo's online service was on in this run, for which of its entries, and its address."""
    pf = (own or {}).get("promptfoo") or {}
    if pf.get("online"):
        entries = [p for p in pf["plugins"] if p not in own_attacks.PROMPTFOO_PLUGINS] + list(pf.get("strategies") or [])
    elif not own and env.get("RIPTIDE_PROMPTFOO_GOAT"):  # the 15 December switch: GOAT on each goal
        entries = ["goat"]
    else:
        return {"on": False}
    return {"on": True, "entries": entries, "service": own_attacks.promptfoo_service(env), "openai_key_set": openai_key_set(env)}


def make_handler(bench):
    page_html = PAGE.read_bytes()  # read once, at the start: a page file changed later is served only with the server code it belongs to, after a restart

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, code, body, kind="application/json", filename=None):
            raw = without_keys(body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode())  # no key ever reaches the browser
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
                return self.send(200, page_html, "text/html; charset=utf-8")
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
            if path == "/api/log":
                m = re.fullmatch(r"run=(run-\d{8}-\d{6})", query)
                text = bench.run_log(m.group(1)) if m else None
                return self.send(200, text.encode("utf-8"), "text/plain; charset=utf-8") if text is not None else self.send(404, {"error": "no log for this run"})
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
                job, error = bench.start([str(t) for t in tools], [str(g) for g in goals], bool(body.get("via_file")),
                                         attacker=str(body["attacker"]) if body.get("attacker") else None)
                return self.send(400, {"error": error}) if error else self.send(200, {"job": job})
            if self.path == "/api/verdict":
                error = bench.mark(str(body.get("run") or ""), str(body.get("key") or ""), str(body.get("verdict") or ""))
                return self.send(400, {"error": error}) if error else self.send(200, {"ok": True})
            if self.path == "/api/run-own":
                job, error = bench.start_own(body.get("choice"), attacker=str(body["attacker"]) if body.get("attacker") else None)
                return self.send(400, {"error": error}) if error else self.send(200, {"job": job})
            if self.path == "/api/stop":
                return self.send(200, {"stopped": bench.stop()})
            if self.path == "/api/delete-run":
                error = bench.delete_run(str(body.get("run") or ""))
                return self.send(400, {"error": error}) if error else self.send(200, {"deleted": body["run"]})
            if self.path == "/api/archive-run":
                error = bench.archive_run(str(body.get("run") or ""))
                return self.send(400, {"error": error}) if error else self.send(200, {"archived": body["run"]})
            self.send(404, {"error": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default=str(ROOT / "mvp" / "target.json"))
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--runs", default=str(ROOT / "results_web"), help="where each run's folder goes")
    args = ap.parse_args()
    from_file = env_file.load()  # the key and model settings from .env, if the terminal has none; the runs it starts get them too
    os.environ["JUDGE_LLM"] = "claude"  # the page's judge is always Claude, whatever the attacker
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
