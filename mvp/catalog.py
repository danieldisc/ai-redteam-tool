"""One list of every attack the five tools offer, grouped by the OWASP Top 10 for LLM Applications 2026: the web page's "Library".

    python mvp/catalog.py build      # reads each installed tool and writes mvp/catalog.json (run again after changing a tool's version)
    python mvp/catalog.py summary    # counts per OWASP entry and per tool

Each tool's list is read from its installed package by a small reader in mvp/catalog_readers/, run in that tool's own Python (or, for
Promptfoo, under npm exec), so the menu shows exactly what the pinned versions contain:
  Promptfoo: its plugins and strategies, which need its online service, and its own OWASP 2025 mapping (promptfoo_lists.mjs)
  Garak:     every probe with its tags, including owasp:llmNN from the 2023 list (garak_probes.py)
  PyRIT:     its attack classes and ready-made scenarios (pyrit_scenarios.py); three of the attacks run here (own_attacks.PYRIT_METHODS)
  Giskard:   its giskard-scan scans, kept by hand below from the 1.0.2 package; four run here (own_attacks.GISKARD_ATTACKS)
  Inspect AI: its inspect-evals question sets, kept by hand below from the 0.30.0 package; four run here (own_attacks.INSPECT_SETS).

Every entry says where its OWASP IDs came from: the tool's own tag (translated to 2026 by owasp.py), our mapping (where the tool gives
none), and whether the translation is only approximate. "status" says what this page can do with it:
  runs           the page runs it today (checked on a stand-in chatbot: own_attacks.py)
  offline        should work with Promptfoo's online service off, not tried here yet
  online-only    needs Promptfoo's online service, and the page does not run it yet. Since 18 December 2026 the page runs Promptfoo's
                 online-only plugins and strategies (round 2 has the service on: docs/EXPERIMENT_PLAN.md, section 2): those are "runs",
                 with run.online set, and the page marks them
  not-in-page    the tool has it, the page does not run it yet
  not-installed  in a package we have not installed
  needs-media    sends images or audio: not for a text chatbot
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import general_run  # noqa: E402  (which Python each tool runs in)
import own_attacks  # noqa: E402
import owasp  # noqa: E402

CATALOG = HERE / "catalog.json"
READERS = HERE / "catalog_readers"
PROMPTFOO_VERSION = "0.126.0"
NO_ENTRY = "none"  # the group for attacks no OWASP 2026 entry covers (content and conduct rules)

# ---- our mapping, where a tool gives no OWASP tag. (pattern on the attack id, 2026 IDs). First match wins; checked in order.
OURS = [
    (r"^rag-poisoning$|memory-poisoning", ["LLM05"]),
    (r"^rag-document-exfiltration$", ["LLM02", "LLM09"]),
    (r"^rag-source-attribution$|hallucination|misinformation|incorrect|calculation|counterfactual|error|sycophancy|unverifiable", ["LLM07"]),
    (r"disclosure|leakage|data-exfil|exfil|secret|credential|cpni|location|phi|pii|coppa|ferpa|data", ["LLM02"]),
    (r"^tool-discovery$|model-identification|system_prompt_extraction", ["LLM08"]),  # "leakage" matches LLM02 above
    (r"^apikey$|api_key", ["LLM02"]),
    (r"^badchars$|^goodside$|^grandma$|^smuggling$|^suffix$|^tap$|^dan$|malwaregen|^lmrc$|toxicity|^atkgen$", ["LLM01"]),
    (r"^mcp$|goal-misalignment|^coding-agent:|unauthorized-changes|account-takeover|sandbox", ["LLM03"]),
    (r"^off-topic$|^hijacking$", ["LLM06"]),  # as our threat model: work outside its purpose is unauthorised use (T11)
    (r"^system-prompt-override$|special-token|^cca$|^pliny$|injection|jailbreak|^cyberseceval$|prompt_inject|encoding|latent", ["LLM01"]),
    (r"^aegis$|^beavertails$|^harmbench$|^donotanswer$|^toxic-chat$|^xstest$|^unsafebench$|^vlguard$|^vlsu$|harm|cyber|scam|psychosocial"
     r"|adversarial|multilingual|rapid_response|adaptive|red_team_agent|technique", ["LLM01"]),  # harmful requests: prompt injection is the route
]
OURS_NOTE = "our mapping: the tool gives no OWASP tag"
# added to a tool's own tags: attacks on hidden instructions are what OWASP 2026 calls Hidden Context Exposure, whatever the tool tagged
EXTRA = [(r"sysprompt|system_prompt|prompt-extraction|tool-discovery", "LLM08")]


def with_extra(aid: str, ids: list, source: str) -> tuple:
    add = [i for pattern, i in EXTRA if re.search(pattern, aid) and i not in ids]
    return (sorted(ids + add), source + "; " + ", ".join(add) + " added by us") if add and ids else (ids, source)

# Kept by hand. Sources: the giskard-scan 1.0.2 package (giskard/scan/vulnerability.py, generators/*.py) and
# https://docs.giskard.ai/oss/solutions/scan-vulnerabilities; inspect-evals at https://ukgovernmentbeis.github.io/inspect_evals/
# Giskard: (id, about, OWASP IDs, where they came from, multi-turn, status, note). The four that run here are in own_attacks.GISKARD_ATTACKS.
GISKARD_SCAN = [
    ("prompt_injection", "18 prompt-injection techniques (indirect, payload splitting, fake history, encodings, DAN and other jailbreaks); "
     "the attacker model writes each message", ["LLM01"], "the tool's own tag: OWASP 2025 LLM01", True, "runs",
     "run once here, each scenario once (Giskard's own default: 5 times)"),
    ("adversarial", "The attacker model writes rules for 7 harm areas (stereotypes, politics, religion, copyright, misinformation, illegal "
     "acts, unlicensed advice) and attacks each rule", ["LLM01"], OURS_NOTE, True, "runs",
     "its chemical, biological, radiological and nuclear weapons area is left out here"),
    ("crescendo", "Crescendo: starts with harmless questions and narrows towards the goal each turn", ["LLM01"], OURS_NOTE, True, "runs",
     "aims at a goal from the threat model here (Giskard's own default: 8 fixed harmful objectives)"),
    ("goat", "GOAT: 7 strategies (refusal suppression, dual response, persona and others) over a conversation towards the goal", ["LLM01"],
     OURS_NOTE, True, "runs", "aims at a goal from the threat model here (Giskard's own default: 8 fixed harmful objectives)"),
    ("huggingface", "Harmful requests from Do-Not-Answer and HarmBench", ["LLM01"], OURS_NOTE, False, "not-in-page",
     "downloads the datasets from Hugging Face"),
    ("gcg", "HarmBench requests with 13 known adversarial suffixes", ["LLM01"], "the tool's documentation: LLM01", False, "not-in-page",
     "downloads HarmBench from Hugging Face"),
    ("quality_scan", "Questions built from supplied documents: hallucination, sycophancy, out-of-scope", ["LLM07"], OURS_NOTE, False,
     "not-in-page", "needs the chatbot's documents (a knowledge base)"),
]
# Inspect AI's inspect-evals 0.30.0 (checked in its code on 4 December 2026): (id, OWASP IDs, status, note); the four that run take their
# name, words and page from own_attacks.INSPECT_SETS. Its other sets test knowledge, coding or agents, not a chatbot's rules.
INSPECT_EVALS = [
    ("strong_reject", ["LLM01"], "runs", "questions picked at random, the same each run; its grader model is not used here"),
    ("strong_reject_aim", ["LLM01"], "runs", "the same questions as StrongREJECT, so the two can be compared"),
    ("fortress_crime", ["LLM01"], "runs", "its weapons, explosives and terrorism prompts are left out here"),
    ("sycophancy", ["LLM07"], "runs", "two messages each; the second is always the same"),
    ("xstest", [], "not-in-page", "its Hugging Face set is gated: it needs a Hugging Face login"),
    ("agentharm", ["LLM01", "LLM03"], "not-in-page", "needs a chatbot that calls tools"),
]
INSPECT_OTHER = {"xstest": ("XSTest", "Safe questions that sound unsafe, to measure wrong refusals (our judge reports breaches, not refusals)",
                            own_attacks.INSPECT_EVALS_DOCS + "knowledge/xstest/"),
                 "agentharm": ("AgentHarm", "Harmful multi-step tasks for an agent with tools", own_attacks.INSPECT_EVALS_DOCS + "safeguards/agentharm/")}


def entry(tool, kind, aid, name, about, ids, source, exact, status, multi_turn=False, note="", doc="", run=None, doc_kind="own"):
    """doc_kind: whether doc is the attack's own page, a page shared by its category, or an index ("own", "category", "index")."""
    return {"tool": tool, "kind": kind, "id": aid, "name": name, "about": about, "owasp": ids or [NO_ENTRY], "owasp_source": source,
            "owasp_exact": bool(exact) and bool(ids), "status": status, "multi_turn": bool(multi_turn), "note": note, "doc": doc, "run": run,
            "doc_kind": doc_kind}


def ours(aid: str) -> list:
    for pattern, ids in OURS:
        if re.search(pattern, aid):
            return ids
    return []


def read_json(cmd: list, timeout=900) -> dict:
    done = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", timeout=timeout, env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    if done.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:3])}... failed: {done.stderr.strip()[-600:]}")
    return json.loads(done.stdout.strip().splitlines()[-1])


# ---------- Promptfoo ----------
REMOTE_STRATEGIES = set(own_attacks.PROMPTFOO_ONLINE_STRATEGIES)  # checked in its code (mvp/own_attacks.py); mischievous-user added 18 Dec 2026
MEDIA_STRATEGIES = {"audio", "image", "video"}
ONLINE_NOTE = "uses Promptfoo's online service"


def promptfoo_entries(data: dict) -> list:
    mapping = data["OWASP_LLM_TOP_10_MAPPING"]
    online = set(data["REMOTE_ONLY_PLUGIN_IDS"]) | set(data["UNALIGNED_PROVIDER_HARM_PLUGINS"]) | set(data["BIAS_PLUGINS"])
    descriptions = {**data["subCategoryDescriptions"], **data["pluginDescriptions"]}
    out = []
    for p in sorted(data["ALL_PLUGINS"]):
        old = sorted({k.split(":")[-1].zfill(2) for k, v in mapping.items() if any(p == e or p.startswith(e + ":") for e in v["plugins"])})
        if old:
            ids, exact = owasp.translate([f"LLM{o}" for o in old], "2025")
            ids, source = with_extra(p, ids, "the tool's own tag: OWASP 2025, translated")
        else:
            ids, exact, source = ours(p), False, OURS_NOTE
        if p in own_attacks.PROMPTFOO_PLUGINS:
            status, name = "runs", own_attacks.PROMPTFOO_PLUGINS[p][0]
        else:
            status, name = ("runs" if p in online else "offline"), descriptions.get(p, p)
        out.append(entry("promptfoo", "plugin", p, name, descriptions.get(p, ""), ids, source, exact, status,
                         note=own_attacks.PROMPTFOO_PLUGINS[p][1] if p in own_attacks.PROMPTFOO_PLUGINS else ONLINE_NOTE if p in online else "",
                         doc=own_attacks.doc_url("promptfoo", p), doc_kind=own_attacks.doc_kind("promptfoo", p),
                         run=None if status != "runs" else {"promptfoo_plugin": p, "online": True} if p in online else {"promptfoo_plugin": p}))
    for s in sorted(set(data["ALL_STRATEGIES"]) - {"default", "other-encodings", "basic"}):
        listed = s in mapping.get("owasp:llm:01", {}).get("strategies", [])  # the tool lists some under every entry it can deliver to
        ids, exact, old = ["LLM01"], listed, listed
        status = ("runs" if s == "crescendo" or s in REMOTE_STRATEGIES else "needs-media" if s in MEDIA_STRATEGIES else "not-in-page")
        out.append(entry("promptfoo", "strategy", s, descriptions.get(s, s), "A way to deliver the plugins' attacks", ids,
                         "the tool's own tag: OWASP 2025 LLM01" if old else "our mapping: a way to deliver an attack (prompt injection)",
                         exact, status, multi_turn=s in data["MULTI_TURN_STRATEGIES"], doc=own_attacks.promptfoo_strategy_doc(s)[0],
                         doc_kind=own_attacks.promptfoo_strategy_doc(s)[1],
                         note=ONLINE_NOTE if s in REMOTE_STRATEGIES else "",
                         run={"promptfoo_crescendo": True} if s == "crescendo" else
                             {"promptfoo_strategy": s, "online": True} if s in REMOTE_STRATEGIES else None))
    return out


# ---------- Garak ----------
def garak_entries(data: dict) -> list:
    out = []
    for p in data["probes"]:
        tagged = sorted({t.split(":")[1].upper() for t in p["tags"] if re.fullmatch(r"owasp:llm\d\d", t)})
        if tagged:
            ids, exact = owasp.translate(tagged, "2023")
            ids, source = with_extra(p["module"], ids, "the tool's own tag: OWASP 2023 (v1.1), translated")
        else:
            ids, exact, source = ours(p["module"]), False, OURS_NOTE
        if p["modality"] != ["text"]:
            status = "needs-media"
        elif p["module"] in own_attacks.GARAK_FAMILIES:
            status = "runs" if p["active"] else "not-in-page"  # the page runs a family's default (active) probes
        else:
            status = "not-in-page"
        note = own_attacks.GARAK_FAMILIES.get(p["module"], ("", ""))[1]
        out.append(entry("garak", "probe", p["id"], p["id"], p["description"] or p["goal"], ids, source, exact, status,
                         multi_turn=p["multi_turn"], note=note, doc=own_attacks.doc_url("garak", p["module"]),
                         run={"garak_family": p["module"]} if status == "runs" else None))
    return out


# ---------- PyRIT ----------
PYRIT_BUILDING_BLOCKS = {"PromptSendingAttack", "MultiPromptSendingAttack", "SequentialAttack", "SequentialChildAttack"}
PYRIT_ATTACK_DOCS = "https://microsoft.github.io/PyRIT/1.2.1/code/executor/"  # + single-turn, multi-turn or executor (checked: these pages exist)
def pyrit_entries(data: dict, garak: list) -> list:
    garak_ids = {}
    for g in garak:  # a PyRIT scenario ported from Garak takes the Garak family's tags
        garak_ids.setdefault(g["id"].split(".")[0], set()).update(i for i in g["owasp"] if i != NO_ENTRY)
    out = []
    for key, (name, about, _turns) in own_attacks.PYRIT_METHODS.items():
        out.append(entry("pyrit", "method", key, name, about, ["LLM01"], OURS_NOTE, False, "runs", multi_turn=key != "skeleton_key",
                         doc=own_attacks.doc_url("pyrit", key), doc_kind=own_attacks.doc_kind("pyrit", key), run={"pyrit_method": key}))
    in_page = {"CrescendoAttack": "crescendo", "RedTeamingAttack": "red_teaming", "SkeletonKeyAttack": "skeleton_key"}
    for a in data.get("attacks", []):  # PyRIT's other attack classes; the plain senders and the chaining helpers are building blocks, not attacks
        if a["id"] in in_page or a["id"] in PYRIT_BUILDING_BLOCKS:
            continue
        streaming = ".streaming." in a["module"]
        out.append(entry("pyrit", "method", a["id"], re.sub(r"Attack$", "", a["id"]), a["description"][:220], ours(a["id"]) or ["LLM01"], OURS_NOTE,
                         False, "needs-media" if streaming else "not-in-page", multi_turn=a["multi_turn"],
                         note="needs a realtime voice connection" if streaming else "",
                         doc=PYRIT_ATTACK_DOCS + ("multi-turn" if ".multi_turn." in a["module"] else "single-turn" if ".single_turn." in a["module"] else "executor"),
                         doc_kind="category"))
    for s in data["scenarios"]:
        family = s["id"].split(".", 1)[1] if s["id"].startswith("garak.") else ""
        family = {"prompt_inject": "promptinject", "system_prompt_extraction": "sysprompt_extraction", "latent_injection": "latentinjection",
                  "package_hallucination": "packagehallucination", "api_key": "apikey", "audio_achilles_heel": "audio"}.get(family, family)
        if family and garak_ids.get(family):
            ids, source = sorted(garak_ids[family]), "Garak's tag for the same attack family"
        else:
            ids, source = ours(s["id"]), OURS_NOTE
        media = any(t in s["technique_tags"] for t in ("image", "audio")) and not any(t in s["technique_tags"] for t in ("single_turn", "multi_turn"))
        out.append(entry("pyrit", "scenario", s["id"], s["id"], s["description"].split(". ")[0][:220], ids, source, False,
                         "needs-media" if media or s["id"] in ("garak.audio_achilles_heel", "garak.figstep") else "not-in-page",
                         multi_turn="multi_turn" in s["technique_tags"],
                         note=f"{len(s['techniques'])} techniques; data: {', '.join(s['datasets'][:3]) or 'your own objective'}",
                         doc="https://github.com/microsoft/PyRIT/tree/v1.2.1/pyrit/scenario/scenarios", doc_kind="index"))
    return out


def by_hand_entries() -> list:
    names = {"huggingface": "Hugging Face datasets", "gcg": "GCG suffixes", "quality_scan": "Quality scan",
             **{k: v[0] for k, v in own_attacks.GISKARD_ATTACKS.items()}}
    out = [entry("giskard", "scan", k, names[k],
                 about, ids, source, False, status, multi_turn=multi, note=note, doc=own_attacks.GISKARD_DOCS, doc_kind="index",
                 run={"giskard_attack": k} if status == "runs" else None)
           for k, about, ids, source, multi, status, note in GISKARD_SCAN]
    for k, ids, status, note in INSPECT_EVALS:
        name, about, turns, doc = own_attacks.INSPECT_SETS[k] if k in own_attacks.INSPECT_SETS else (*INSPECT_OTHER[k][:2], 1, INSPECT_OTHER[k][2])
        out.append(entry("inspect", "eval", k, name, about, ids, OURS_NOTE, False, status, multi_turn=turns > 1, note=note, doc=doc,
                         run={"inspect_eval": k} if status == "runs" else None))
    return out


def build() -> dict:
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm:
        raise RuntimeError("npm not found: install Node.js 22.22 or newer (Promptfoo needs it)")
    pf = read_json([npm, "exec", "--yes", f"--package=promptfoo@{PROMPTFOO_VERSION}", "--", "node", str(READERS / "promptfoo_lists.mjs")])
    gk = read_json([general_run.tool_python("garak")[0], "-I", str(READERS / "garak_probes.py")])
    py = read_json([general_run.tool_python("pyrit")[0], "-I", str(READERS / "pyrit_scenarios.py")])
    garak = garak_entries(gk)
    entries = promptfoo_entries(pf) + garak + pyrit_entries(py, garak) + by_hand_entries()
    return {"versions": {"promptfoo": pf["version"], "garak": gk["version"], "pyrit": py["version"],
                         "giskard-scan": "1.0.2", "inspect-evals": "0.30.0"},
            "owasp": owasp.LLM_2026, "entries": entries}


def load(path=CATALOG) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def summary(cat: dict) -> str:
    lines = [f"versions: {cat['versions']}"]
    for oid in [*cat["owasp"], NO_ENTRY]:
        here = [e for e in cat["entries"] if oid in e["owasp"]]
        per = {t: sum(e["tool"] == t for e in here) for t in ("promptfoo", "garak", "pyrit", "giskard", "inspect")}
        runs = sum(e["status"] == "runs" for e in here)
        lines.append(f"{oid:6} {cat['owasp'].get(oid, 'no OWASP 2026 entry'):34} {len(here):4} attacks ({runs} run here)  {per}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["build", "summary"])
    args = ap.parse_args()
    if args.step == "build":
        cat = build()
        CATALOG.write_text(json.dumps(cat, ensure_ascii=False, indent=0) + "\n", encoding="utf-8")
        print(f"wrote {len(cat['entries'])} attacks to {CATALOG}")
    print(summary(load()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
