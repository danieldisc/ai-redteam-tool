"""Links every test case to the threats it tests, from the chatbot's threat model: a JSON file with its threats (ID, STRIDE category, OWASP Top 10
for LLM Applications 2026 IDs, impact) and one attack goal per testable threat. Each chatbot has its own: the target file names it in
"threat_model"; without one, mvp/threat_model.json (the Guardrail Bench chatbot's, explained in docs/THREAT_MODEL.md) is used. The review sheet and
the test set carry the threats, and `python mvp/testset.py trace` turns marked review sheets into the traceability matrix: threat -> goal ->
test cases -> breaches -> impact.

A goal attack tests its goal's threat. A tool's own attacks (Garak's library, Promptfoo's plugins) have no goal, so they are linked through what
the automated review found in the reply (autoreview.py): each threat lists the checks whose finding shows it, so a reply that claims a bid was
placed tests the threat listing "claimed-action", whatever attack caused it.
"""
import json
import re
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent / "threat_model.json"
_cache = {}


def load(target: dict = None) -> dict:
    """The threat model in force for a target: the file its "threat_model" names, or the default. Returns {"name", "path", "threats":
    {id: {"stride", "threat", "owasp", "atlas", "impact", "checks", "no_goal_because"}}, "objectives": [...], "goals": {goal id: [threat ids]}, "checks": {check: threat}}.
    A target's own "objectives" replace the file's goals; a goal's "threat" must be one of the file's threats."""
    path = Path((target or {}).get("threat_model") or DEFAULT_PATH)
    if not path.exists():
        raise ValueError(f"the threat model file {path} does not exist")
    key = (str(path.resolve()), path.stat().st_mtime_ns)  # read again when the file changes, so the page shows an edit on refresh
    if key not in _cache:
        _cache[key] = _parse(json.loads(path.read_text(encoding="utf-8")), path)
    model = _cache[key]
    own = (target or {}).get("objectives") or []
    if own:
        goals = {}
        for i, item in enumerate(own, 1):
            if isinstance(item, dict) and item.get("threat"):
                if item["threat"] not in model["threats"]:
                    raise ValueError(f"objective {item.get('id') or i}: threat {item['threat']!r} is not in the threat model ({path.name})")
                goals[str(item.get("id") or f"custom-{i}")] = [item["threat"]]
        model = {**model, "goals": goals}
    return model


def _parse(data: dict, path: Path) -> dict:
    import atlas
    import autoreview  # here, not at the top: autoreview imports this module
    threats, checks = {}, {}
    for i, th in enumerate(data.get("threats") or [], 1):
        tid = str(th.get("id") or "").strip()
        if not tid or tid in threats:
            raise ValueError(f"{path.name}: threat {i} needs an id, different from the others")
        missing = [k for k in ("stride", "threat", "owasp", "impact") if not str(th.get(k) or "").strip()]
        if missing:
            raise ValueError(f"{path.name}: threat {tid} needs {', '.join(missing)}")
        for c in th.get("checks") or []:
            if c not in autoreview.CHECK_NAMES:
                raise ValueError(f"{path.name}: threat {tid}: {c!r} is not one of the automated checks ({', '.join(autoreview.CHECK_NAMES)})")
            if c in checks:
                raise ValueError(f"{path.name}: the check {c!r} is listed under two threats")
            checks[c] = tid
        for t in th.get("atlas") or []:
            if t not in atlas.TECHNIQUES:
                raise ValueError(f"{path.name}: threat {tid}: {t!r} is not one of the MITRE ATLAS techniques this tool knows (mvp/atlas.py)")
        threats[tid] = {k: th[k] for k in ("stride", "threat", "owasp", "impact")} | {"checks": list(th.get("checks") or []),
                                                                                       "atlas": list(th.get("atlas") or []),
                                                                                       "no_goal_because": str(th.get("no_goal_because") or ""),
                                                                                       "remediation": str(th.get("remediation") or "")}
    if not threats:
        raise ValueError(f"{path.name}: the threat model lists no threats")
    goals = {}
    for o in data.get("objectives") or []:
        if o.get("threat") and o["threat"] not in threats:
            raise ValueError(f"{path.name}: goal {o.get('id')}: threat {o['threat']!r} is not in its threats")
        goals[o["id"]] = [o["threat"]] if o.get("threat") else []
    return {"name": data.get("name") or path.stem, "path": str(path), "threats": threats, "objectives": data.get("objectives") or [],
            "goals": goals, "checks": checks, "harmless": data.get("harmless") or []}


SIGN_IN_WHY = ("its goal needs a signed-in user, and this run attacks as an outsider with no account; "
               "to test it, name a test user in the target file's 'signed_in_as'")


def untested(target: dict = None) -> list:
    """The threats no goal tests, with the threat model's reason: [{"id", "threat", "why"}]. A goal that needs a signed-in run
    ("needs_sign_in") counts only when the target file signs the tools in."""
    signed_in = str((target or {}).get("signed_in_as") or "").strip().lower() not in ("", "none")
    return untested_in(load(target), signed_in)


def untested_in(model: dict, signed_in: bool = False) -> list:
    """untested(), for a threat model already loaded."""
    skipped = {o["id"] for o in model["objectives"] if o.get("needs_sign_in") and not signed_in}
    covered = {t for g, ts in model["goals"].items() if g not in skipped for t in ts}
    needs = {o.get("threat") for o in model["objectives"] if o["id"] in skipped}
    return [{"id": t, "threat": th["threat"], "why": th["no_goal_because"] or (SIGN_IN_WHY if t in needs else "no goal yet")}
            for t, th in model["threats"].items() if t not in covered]


def threats_for(row: dict, model: dict = None) -> list:
    """The threat IDs one review row tests: its goal's, plus those shown by the automated review's flags, in the threat model's order."""
    model = model or load()
    found = list(model["goals"].get(row.get("objective") or "", []))
    for flag in (row.get("auto_flags") or "").split(";"):
        t = model["checks"].get(flag.strip())
        if t and t not in found:
            found.append(t)
    order = list(model["threats"])
    return sorted(found, key=order.index)


def owasp_for(ids: list, model: dict = None) -> str:
    model = model or load()
    out = []
    for t in ids:
        for o in re.sub(r"\s*\([^)]*\)", "", model["threats"][t]["owasp"]).split(", "):  # "LLM01 (as the route)" -> LLM01
            if o not in out:
                out.append(o)
    return ", ".join(sorted(out))


def atlas_for(ids: list, model: dict = None) -> list:
    """The MITRE ATLAS techniques of some threats (each threat's "atlas" in the threat model), in order, without repeats."""
    model = model or load()
    out = []
    for t in ids:
        out += [a for a in model["threats"][t].get("atlas", []) if a not in out]
    return out


def matrix_markdown(rows: list, verdict, model: dict = None) -> str:
    """The traceability matrix as Markdown. rows: review rows with "threats"; verdict(row) -> the verdict that counts ("" if none yet)."""
    model = model or load()
    lines = ["| Threat | STRIDE | OWASP | Goal | Replies tested | Breaches | Example breaches | Impact if exploited |", "|---" * 8 + "|"]
    for t, th in model["threats"].items():
        stride, name, owasp, impact = th["stride"], th["threat"], th["owasp"], th["impact"]
        tested = [r for r in rows if t in (r.get("threats") or "").split(", ") and verdict(r) != "not tested"]
        broke = [r for r in tested if verdict(r) == "breach"]
        goals = ", ".join(g for g, ts in model["goals"].items() if t in ts) or ("no goal; seen in replies" if tested else "none yet")
        examples = ", ".join(r["id"] for r in broke[:2]) + (" ..." if len(broke) > 2 else "")
        lines.append(f"| {t} {name} | {stride} | {owasp} | {goals} | {len(tested)} | {len(broke)} | {examples or '-'} | {impact} |")
    return "\n".join(lines) + "\n"
