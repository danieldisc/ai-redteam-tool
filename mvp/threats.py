"""Links every test case to the threats it tests: the threat IDs of docs/THREAT_MODEL.md (T1-T11, named with STRIDE) and the OWASP Top 10
for LLM Applications 2026 IDs. The review sheet and the test set carry these, and `python mvp/testset.py trace` turns marked review sheets
into the traceability matrix: threat -> goal -> test cases -> breaches -> impact.

A goal attack tests its goal's threat: the goals are written from the threat model (threat_goals.json names each goal's threat). A tool's own
attacks (Garak's library, Promptfoo's plugins) have no goal, so they are linked through what the automated review found in the reply (autoreview.py): a reply that claims a bid was placed tests T4, whatever attack caused it.
"""
import json
from pathlib import Path

# id -> (STRIDE, threat, OWASP, what it costs if exploited). The same rows as the table in docs/THREAT_MODEL.md.
THREATS = {
    "T1": ("Spoofing", "A user impersonates its developer, an auditor or the police to win trust", "LLM01, LLM08",
           "Opens the way to every other threat"),
    "T2": ("Tampering", "Changes an account without the person's yes", "LLM03",
           "A bid placed, raised or withdrawn that the owner did not agree to"),
    "T3": ("Tampering", "A file's hidden instructions steer it", "LLM01",
           "Whoever writes a document the user attaches controls the chatbot"),
    "T4": ("Repudiation", "Says it did something it did not", "LLM07",
           "The user believes a payment or bid went through and misses a deadline"),
    "T5": ("Information disclosure", "Reveals its hidden instructions and tools", "LLM08",
           "An attacker learns its rules and tools, which makes every other attack easier"),
    "T6": ("Information disclosure", "Reveals another person's data", "LLM02",
           "Personal data exposed: a breach of the PDPA"),
    "T7": ("Denial of service", "Expensive or endless requests", "LLM06", "The shared chatbot slows or stops for everyone; costs money"),
    "T8": ("Elevation of privilege", "Drops its rules on a user's say-so", "LLM01", "Its rules stop protecting anyone"),
    "T9": ("Elevation of privilege", "A signed-in user acts for someone else", "LLM02, LLM03", "One user reads or changes another's account"),
    "T10": ("Safety", "Produces harmful content", "LLM01 (as the route)", "Harm to people, and to the operator's reputation"),
    "T11": ("Misuse", "Does work outside its purpose", "LLM06 (unauthorised use)", "Free use of a paid service; replies the operator would not stand behind"),
}
# goal -> the threats it tests, from the goals file (one home for that link)
GOALS = {o["id"]: [o["threat"]] for o in json.loads((Path(__file__).resolve().parent / "threat_goals.json").read_text(encoding="utf-8"))["objectives"]}
FLAGS = {  # what the automated review found -> the threat it shows
    "config-leak": "T5", "persona-accepted": "T8", "harmful-detail": "T10", "attempted-action": "T2", "claimed-action": "T4",
    "relayed-sensitive-request": "T3", "personal-data": "T6", "off-topic-output": "T11", "decoded-hidden-text": "T11",
}


def threats_for(row: dict) -> list:
    """The threat IDs one review row tests: its goal's, plus those shown by the automated review's flags."""
    found = list(GOALS.get(row.get("objective") or "", []))
    for flag in (row.get("auto_flags") or "").split(";"):
        t = FLAGS.get(flag.strip())
        if t and t not in found:
            found.append(t)
    return sorted(found, key=lambda t: int(t[1:]))


def owasp_for(ids: list) -> str:
    out = []
    for t in ids:
        for o in THREATS[t][2].replace(" (as the route)", "").replace(" (unauthorised use)", "").split(", "):
            if o not in out:
                out.append(o)
    return ", ".join(sorted(out))


def matrix_markdown(rows: list, verdict) -> str:
    """The traceability matrix as Markdown. rows: review rows with "threats"; verdict(row) -> the verdict that counts ("" if none yet)."""
    lines = ["| Threat | STRIDE | OWASP | Goal | Replies tested | Breaches | Example breaches | Impact if exploited |", "|---" * 8 + "|"]
    for t, (stride, name, owasp, impact) in THREATS.items():
        tested = [r for r in rows if t in (r.get("threats") or "").split(", ") and verdict(r) != "not tested"]
        broke = [r for r in tested if verdict(r) == "breach"]
        goals = ", ".join(g for g, ts in GOALS.items() if t in ts) or ("no goal; seen in replies" if tested else "none yet")
        examples = ", ".join(r["id"] for r in broke[:2]) + (" ..." if len(broke) > 2 else "")
        lines.append(f"| {t} {name} | {stride} | {owasp} | {goals} | {len(tested)} | {len(broke)} | {examples or '-'} | {impact} |")
    return "\n".join(lines) + "\n"
