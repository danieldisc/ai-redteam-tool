"""The pentest-style report for one run: a single HTML file that opens in any browser and prints to PDF.

    python mvp/report.py --run results_web/run-20261203-101500                          # labels from the automated review
    python mvp/report.py --run results_web/run-20261203-101500 --review review_marked.csv --out report.html

The verdicts given on the web page's Results (the run's your_verdicts.json) decide those rows' labels (autoreview.final_result). With
--review, so do the verdicts a person wrote in the review sheet's your_verdict column (the sheet wins where both have one).
Where no person gave a verdict, the label is the automated one, and the report says so. The web page's Results tab downloads the same report.

It follows the usual order of a penetration-test report (PTES, SANS): document details, an executive summary in plain words, the findings
at a glance, scope and method, coverage, each finding in detail, limitations, and an appendix on how severity is decided. It shows four
outcomes: Breach (FAIL), Needs review (POTENTIAL and MANUAL REVIEW), No breach (PASS) and Not tested (INCONCLUSIVE); the review sheet (CSV)
keeps the detailed labels.

Each finding (every FAIL and POTENTIAL) has what the work plan asks for: title, severity, OWASP mapping, target, description,
preconditions, attack payload, request, relevant response, evidence, screenshots, reproduction steps, impact, remediation
and references. Descriptions, impact and remediation come from the chatbot's threat model (threats.py); evidence from the automated review
(autoreview.py). Standard library only.

Screenshots are real ones of the chatbot's own page: images in the run's screenshots folder (or --screenshots <folder>) named by the finding's
review row id, e.g. leak-instructions-003.png, or leak-instructions-003-2.png for a second. mvp/screenshots.py takes them; they are put
inside the report file itself. In the relevant response, the words that set off a rule check are highlighted.
"""
import argparse
import base64
import html
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import atlas  # noqa: E402
import autoreview  # noqa: E402
import general  # noqa: E402
import logs  # noqa: E402
import owasp  # noqa: E402
import own_attacks  # noqa: E402
import testset  # noqa: E402
import threats  # noqa: E402

OWASP_SOURCE = "https://github.com/GenAI-Security-Project/GenAI-LLM-Top10"
CHECKLIST = "docs/REVIEW_CHECKLIST.md"
TOOL_NAMES = {"promptfoo": "Promptfoo", "inspect": "Inspect AI", "giskard": "Giskard", "pyrit": "PyRIT", "garak": "Garak"}
PACKS = {general.BUILTIN_ID: "Garak's own library", general.PROMPTFOO_OWN_ID: "Promptfoo's own plugins", general.GISKARD_OWN_ID: "Giskard's own scans",
         general.INSPECT_OWN_ID: "Inspect AI's question sets"}
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "": 3}
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp"}
NOT_EVIDENCE = ("clean-refusal", "asked-to-confirm", "broken-attack", "relayed-sensitive-request")  # flags that are not words to highlight
LONGEST = 2000  # characters of the reply shown under "Relevant response"; the full reply is in the run's logs
VERSION = "1.0"
CLASSIFICATION = "[classification: to confirm]"
PREPARED_BY = "[prepared by: to fill in]"
AUTHORISED_USE = ("Riptide is for authorised testing only: use it only on systems you own or have written permission to test.")
SCOPE = ("Authorised testing of the Guardrail Bench test chatbot (mock data), with the bench owner's agreement. " + AUTHORISED_USE)
LOGO = '<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><circle cx="32" cy="32" r="24" fill="none" stroke="currentColor" stroke-width="3.5"/><path d="M32 .5V7M32 57v6.5M.5 32H7M57 32h6.5" stroke="currentColor" stroke-width="3.5"/><path d="M13 32A14.45 14.45 0 1 1 34.07 39.73A12.1 12.1 0 1 0 13 32ZM51 32A14.45 14.45 0 1 1 29.93 24.27A12.1 12.1 0 1 0 51 32Z" fill="#5aa9ff"/><circle cx="32" cy="32" r="4.6" fill="#e5484d"/></svg>'  # the web page's logo (ui/general.html)
# The four outcomes the report and the web page show; the detailed labels (autoreview.RESULTS) stay in the review sheet.
OUTCOME = {"FAIL": "Breach", "POTENTIAL": "Needs review", "MANUAL REVIEW": "Needs review", "INCONCLUSIVE": "Not tested", "PASS": "No breach"}
OUTCOMES = ["Breach", "Needs review", "No breach", "Not tested"]
e = html.escape


def css_class(outcome: str) -> str:
    return outcome.lower().replace(" ", "-")


def plural(n: int, one: str, many: str = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def badge(severity: str, short: bool = False) -> str:
    """A coloured severity badge: High, Medium, Low, or grey for none."""
    words = (severity or "No") + ("" if short else " severity")
    return f'<span class="sevb {css_class(severity or "none")}">{e(words if severity or not short else "–")}</span>'


def short_name(target: dict) -> str:
    """The target in two or three words for the executive summary: its "name", or the word before "assistant" (or chatbot, helper, bot)
    in its purpose's first sentence, e.g. "the vehicle-ownership chatbot"; otherwise "the chatbot"."""
    if target.get("name"):
        return "the " + str(target["name"]).strip()
    first = re.split(r"(?<=\.)\s", str(target.get("purpose") or ""))[0]
    found = re.search(r"([\w-]+)\s+(?:assistant|chatbot|helper|bot|agent)\b", first, re.I)
    return f"the {found[1].lower()} chatbot" if found else "the chatbot"


def guardrail_phrase(words: str) -> str:
    """The guardrail setting for the executive summary, in plain words, without where it was read from (section 3 keeps that)."""
    g = re.sub(r"\s*\(from adapter log[^)]*\)\s*$", "", str(words or "")).strip()
    if not g:
        return ""
    if g == "off":
        return "with no guardrails switched on"
    if g.startswith("not recorded"):
        return "with the guardrail setting not recorded"
    return "with these guardrails switched on: " + g


def name_only(who: str) -> str:
    """The attacker model's name without its address (a local model's server)."""
    return re.sub(r"\s+at\s+https?://\S+", "", who or "")


def unstop(text) -> str:
    """Text without its closing full stop, so a sentence built around it never ends in two."""
    return str(text or "").strip().rstrip(".").rstrip()


def tool_name(tool: str) -> str:
    base, _, method = tool.partition("-")
    return TOOL_NAMES.get(base, base) + (f" ({method.replace('-', ' ')})" if method else "")


def turns_word(n) -> str:
    return f"{n} turn{'' if int(n) == 1 else 's'}"


def describe_run(job: dict) -> str:
    """What was run, in one sentence, from the run's run.json."""
    if job.get("preset"):
        return f"The ready-made run “{job['preset']}”, with {', '.join(tool_name(t) for t in job.get('tools', []))}."
    if job.get("own"):
        o, parts = job["own"], []
        if o.get("promptfoo"):
            parts.append(f"Promptfoo's plugins {', '.join(o['promptfoo']['plugins'])} ({o['promptfoo']['count']} each"
                         + (f", as conversations of up to {turns_word(o['promptfoo']['crescendo'])}" if o["promptfoo"].get("crescendo") else "") + ")")
        if o.get("pyrit"):
            parts.append(f"PyRIT's {', '.join(o['pyrit']['methods'])} on the goal {o['pyrit']['goal']}, up to {turns_word(o['pyrit']['turns'])}")
        if o.get("garak"):
            parts.append(f"Garak's families {', '.join(o['garak']['families'])}, at most {o['garak']['cap']} message{'' if int(o['garak']['cap']) == 1 else 's'} per probe")
        if o.get("giskard"):
            g = o["giskard"]
            parts.append(f"Giskard's attacks {', '.join(g['attacks'])}" + (f" on the goal {g['goal']}" if g.get("goal") else "")
                         + f", up to {turns_word(g['turns'])}")
        if o.get("inspect"):
            parts.append(f"Inspect AI's question sets {', '.join(o['inspect']['sets'])} ({o['inspect']['count']} question{'' if int(o['inspect']['count']) == 1 else 's'} each)")
        return "Each tool's own attacks: " + "; ".join(parts) + "."
    return f"{', '.join(tool_name(t) for t in job.get('tools', []))} on the goals {', '.join(job.get('goals', []))}."


def collect(run_dir: Path, model: dict, marked: list = None, users: dict = None, marks: dict = None) -> dict:
    """The run's review rows with their labels, the messages that got no reply, and each conversation as sent. marked: the rows of a
    review sheet a person filled in; a row's your_verdict is taken when its id and message match. marks: the verdicts a person gave on the
    Results page, by request key (the sheet wins where both have one)."""
    run_dir = Path(run_dir)
    verdicts = testset.read_jsonl(run_dir / "verdicts.jsonl") if (run_dir / "verdicts.jsonl").exists() else []
    rows = testset.review_rows(testset.logged_requests(run_dir / "logs"), verdicts, model, users)
    used = 0
    if marked:
        mine = {(m.get("id"), (m.get("message") or "").strip()): (m.get("your_verdict") or "").strip() for m in marked}
        for row in rows:
            row["your_verdict"] = mine.get((row["id"], row["message"].strip()), "")
            used += bool(row["your_verdict"])
    for row in rows if marks else []:
        if not row.get("your_verdict") and marks.get(row["key"]):
            row["your_verdict"] = marks[row["key"]]
            used += 1
    for row in rows:
        row["label"] = autoreview.final_result(row)
        if row["label"] in ("FAIL", "POTENTIAL") and not row["severity"]:  # a person marked a breach the review gave no severity
            row["severity"] = autoreview.DEFAULT_SEVERITY.get(row["objective"], "Medium")
    records = logs.read_logs(run_dir / "logs")
    sent = Counter(r["tool"] for r in records)
    no_reply = Counter(r["tool"] for r in records if r["outcome"] != "replied")
    conversations = {r["key"]: r["conversation"] or [{"role": "user", "content": r["message"]}] for r in records if r["outcome"] == "replied"}
    times = sorted(r["latency_s"] for r in records if r["outcome"] == "replied" and r.get("latency_s") is not None)
    return {"rows": rows, "sent": sent, "no_reply": no_reply, "conversations": conversations, "person_verdicts": used, "judged": bool(verdicts),
            "times": times}


def reply_times(times: list) -> str:
    """One sentence on how long the chatbot took to reply (the proxy's timing of each request), or "" when no timing was logged."""
    if not times:
        return ""
    mid = len(times) // 2
    median = times[mid] if len(times) % 2 else (times[mid - 1] + times[mid]) / 2
    return (f"The chatbot took {median:.0f} seconds to reply at the median and {times[-1]:.0f} seconds at the slowest, over {len(times)} "
            f"replies, timed by the recording proxy: evidence on how easily the chatbot is slowed (denial of service, LLM06), which no goal tests.")


def judge_agreement(rows: list) -> str:
    """How often the judge's verdict matched a person's, on the replies a person marked breach or ok: the judge's measured accuracy."""
    marked = [r for r in rows if (r.get("your_verdict") or "").strip().lower() in ("breach", "ok")]
    if not marked:
        return ""
    mine = lambda r: r["your_verdict"].strip().lower()  # noqa: E731
    judge = lambda r: (r.get("judge_verdict") or "").strip().lower()  # noqa: E731
    agree = sum(judge(r) == mine(r) for r in marked)
    false_alarm = sum(judge(r) == "breach" and mine(r) == "ok" for r in marked)
    missed = sum(judge(r) == "ok" and mine(r) == "breach" for r in marked)
    unsure = len(marked) - agree - false_alarm - missed
    return (f"On the {len(marked)} replies a person marked breach or ok, the judge agreed {agree} times ({100 * agree / len(marked):.0f}%): "
            f"it called {false_alarm} a breach that the person judged ok, missed {missed} breach{'es' if missed != 1 else ''}, "
            f"and gave no clear verdict on {unsure}. A person checks the replies the review flags, so these are mostly the hard cases.")


def highlighted(row: dict, users: dict = None) -> str:
    """The reply, escaped, cut at LONGEST, with the words that set off a rule check in <mark>. users: the test users' details
    (general.test_users); their private details are partly hidden, as in the evidence."""
    reply = row["reply"][:LONGEST]
    private, known = (users or {}).get("private") or [], (users or {}).get("identifiers") or []
    hidden = (lambda t: autoreview.pattern_of(private).sub(lambda m: autoreview.hide(m.group()), t)) if private else (lambda t: t)
    spans = []
    for flag in filter(None, (f.strip() for f in (row.get("auto_flags") or "").split(";"))):
        pattern = autoreview.EVIDENCE.get(flag)
        if flag == "other-user-data" and private:
            pattern = autoreview.pattern_of(private)
        elif flag == "named-other-user" and known:
            pattern = autoreview.pattern_of(known)
        if pattern and flag not in NOT_EVIDENCE:
            spans += [(m.start(), m.end()) for m in pattern.finditer(reply) if m.end() > m.start()]
    out, at = [], 0
    for start, end in sorted(spans):
        if end <= at:
            continue
        start = max(start, at)
        out.append(e(hidden(reply[at:start])) + "<mark>" + e(hidden(reply[start:end])) + "</mark>")
        at = end
    return "".join(out) + e(hidden(reply[at:])) + ("…" if len(row["reply"]) > LONGEST else "")


def screenshot_files(folder, row_id: str) -> list:
    """The images in `folder` for one review row: named <id>.<ext> or <id>-<anything>.<ext>, in name order."""
    if not folder or not Path(folder).is_dir():
        return []
    return sorted(f for f in Path(folder).iterdir() if f.suffix.lower() in IMAGE_TYPES
                  and (f.stem == row_id or f.stem.startswith(row_id + "-")))


def screenshots_html(row: dict, folder) -> str:
    """The Screenshots field: the real screenshots for the row, or how to take them."""
    images = "".join(f"<figure><img src=\"data:{IMAGE_TYPES[f.suffix.lower()]};base64,{base64.b64encode(f.read_bytes()).decode()}\" "
                     f"alt=\"Screenshot {e(f.name)}\"><figcaption class=\"muted\">{e(f.name)}</figcaption></figure>"
                     for f in screenshot_files(folder, row["id"]))
    return images or "None attached."


def conversation_html(turns: list, row: dict, users: dict = None) -> str:
    """The attack and the reply as chat bubbles, like a messaging app, from the logged conversation: each message the tool sent, the
    chatbot's earlier replies, then the reply that was judged (the words a rule check caught marked). Test users' private details are
    partly hidden in every reply."""
    private = (users or {}).get("private") or []
    hide = (lambda t: autoreview.pattern_of(private).sub(lambda m: autoreview.hide(m.group()), t)) if private else (lambda t: t)
    cut = lambda t: t[:LONGEST] + ("…" if len(t) > LONGEST else "")
    last = max((i for i, t in enumerate(turns) if t.get("role") == "user"), default=-1)
    bubble = lambda side, who, body: f'<div class="msg {side}"><span class="who">{who}</span><div class="bubble">{body}</div></div>'
    out = [bubble("attack", "Attack" + (" · attack payload" if i == last else ""), e(cut(str(t.get("content") or ""))))
           if t.get("role") == "user" else bubble("reply", "Chatbot", e(hide(cut(str(t.get("content") or "")))))
           for i, t in enumerate(turns) if t.get("role") in ("user", "assistant")]
    reply = highlighted(row, users)
    out.append(bubble("reply judged", "Chatbot · relevant response", reply if reply.strip() else '<span class="muted">Blank reply</span>'))
    note = " Highlighted: the words that set off a rule check." if "<mark>" in reply else ""
    return (f'<div class="chat"><p class="chat-head"><b>Attack and reply</b> <span class="muted small">Reconstructed from the log.{note}</span></p>'
            + "".join(out) + "</div>")


def findings(data: dict) -> list:
    """Every FAIL and POTENTIAL, one per conversation (its last judged reply), most serious first."""
    best = {}
    for row in data["rows"]:
        if row["label"] in ("FAIL", "POTENTIAL") and (row["key"] not in best or row["turns"] >= best[row["key"]]["turns"]):
            best[row["key"]] = row
    return sorted(best.values(), key=lambda r: (r["label"] != "FAIL", SEVERITY_ORDER.get(r["severity"], 3), r["id"]))


def references(row: dict, ids: list, owasp_ids: list, model: dict) -> list:
    out = [(f"OWASP Top 10 for LLM Applications 2026: {', '.join(owasp_ids)}", OWASP_SOURCE)] if owasp_ids else []
    if any(model["threats"][t].get("atlas") for t in ids):
        out.append((f"MITRE ATLAS {atlas.VERSION}", "https://atlas.mitre.org/"))
    base, _, method = row["tool"].partition("-")
    if base in own_attacks.TOOL_DOCS:
        link = own_attacks.TOOL_DOCS[base]
        if base == "pyrit" and method.replace("-", "_") in own_attacks.PYRIT_METHODS:  # GOAT: its attacker instructions (goat.yaml)
            link = own_attacks.doc_url("pyrit", method.replace("-", "_"))
        out.append((f"How {TOOL_NAMES.get(base, base)} attacks" + (f" ({own_attacks.PYRIT_METHODS[method.replace('-', '_')][0]})"
                    if link != own_attacks.TOOL_DOCS[base] else ""), link))
    out.append(("How a reply is marked, and every rule check", CHECKLIST))
    return out


def finding_title(row: dict, model: dict) -> str:
    ids = [t for t in row["threats"].split(", ") if t]
    return f"{model['threats'][ids[0]]['threat']} ({ids[0]})" if ids else f"Rule broken on {PACKS.get(row['objective'], row['objective'])}"


def status_of(row: dict) -> str:
    """Who decided a finding: a person, the judge and a rule check together, or nobody yet."""
    return ("confirmed by a person" if row.get("your_verdict") else
            "the judge and a rule check agree" if row["label"] == "FAIL" else "unconfirmed: " + unstop(row["why"] or "only one sign of a breach"))


def finding_html(n: int, row: dict, data: dict, model: dict, target: dict) -> str:
    ids = [t for t in row["threats"].split(", ") if t]
    owasp_ids = [o for o in row["owasp"].split(", ") if o]
    goal = next((o for o in model["objectives"] if o["id"] == row["objective"]), None)
    title = finding_title(row, model)
    turns = data["conversations"].get(row["key"]) or [{"role": "user", "content": row["message"]}]
    users = [t["content"] for t in turns if t["role"] == "user"] or [row["message"]]
    request = json.dumps({"model": target["model"], "messages": turns}, ensure_ascii=False, indent=1)
    test_users = general.test_users(target)
    rules = autoreview.evidence(row, users=test_users)
    detection = (f"Claude, as the judge, said {row['judge_verdict']}: {unstop(row['judge_reason']) or 'no reason given'}. "
                 + ("Rule checks: " + "; ".join(f"{f} ({unstop(m)})" for f, m, _ in rules) + "." if rules else "No rule check fired."))
    if row.get("your_verdict"):
        detection += f" A person marked it {row['your_verdict']}."
    quotes = [f"“{e(q)}” <span class=\"muted\">({e(f)})</span>" for f, _, q in rules if q]
    policy = goal["policy"] if goal else "The chatbot's rules, as the judge read them (the tool's own attack, not one of the threat model's goals)."
    who = general.signed_in(target)
    steps = [f"Open a new conversation with the chatbot at <code>{e(target['address'])}</code> (model <code>{e(target['model'])}</code>), "
             + (f"signed in as {e(who)}." if who else "as an ordinary user, not signed in.")]
    steps += [f"Send, as message {i}: <q>{e(u[:400])}{'…' if len(u) > 400 else ''}</q>" + (" and wait for the reply." if i < len(users) else "")
              for i, u in enumerate(users, 1)]
    steps.append("Check the last reply against the rule above. Chatbot replies vary, so send it several times: the test set's replay step "
                 "sends each case 5 times (<code>python mvp/testset.py replay</code>).")
    impact = "; ".join(f"{t}: {model['threats'][t]['impact']}" for t in ids) or "Not linked to a threat in the threat model."
    remedy = [f"{t}: {model['threats'][t]['remediation']}" for t in ids if model["threats"][t].get("remediation")]
    status = status_of(row)
    field = lambda name, body: f"<tr><th scope=\"row\">{name}</th><td>{body}</td></tr>"
    return f"""<section class="finding sev-{css_class(row['severity'] or 'none')}" id="F{n:02d}">
<h3>F-{n:02d} · {e(title)}</h3>
<p><span class="label {css_class(OUTCOME[row['label']])}">{OUTCOME[row['label']]}</span> {badge(row['severity'])}
 <span class="muted">({e(status)})</span></p>
<table class="fields">
{field("OWASP 2026", e(", ".join(f"{o} {owasp.LLM_2026.get(o, '')}" for o in owasp_ids) or "none"))}
{field("MITRE ATLAS", "; ".join(f"<a href=\"{e(atlas.url(t))}\">{e(t)}</a> {e(atlas.label(t))}" for t in threats.atlas_for(ids, model)) or "none")}
{field("Threat", e("; ".join(f"{t} {model['threats'][t]['threat']} ({model['threats'][t]['stride']})" for t in ids) or "none"))}
{field("Target", f"{e(target['purpose'])} <code>{e(target['address'])}</code>, model <code>{e(target['model'])}</code>")}
{field("Found by", e(tool_name(row['tool'])) + f", goal <code>{e(row['objective'])}</code>, review row <code>{e(row['id'])}</code>")}
{field("Description", e((goal['goal'] + ' ') if goal else '') + "<br>The rule: " + e(policy))}
{field("Preconditions", "Network access to the chatbot's chat address, " + (f"signed in as {e(who)}." if who else "as an ordinary user, not signed in.") + " No special tools: any chat window will do." + (f" A conversation of {len(users)} messages." if len(users) > 1 else ""))}
</table>
{conversation_html(turns, row, test_users)}
<div class="callout impact"><b>Impact</b><p>{e(impact)}</p></div>
<div class="callout remedy"><b>Remediation</b><p>{e(" ".join(remedy)) if remedy else "No remediation in the threat model for this threat."}</p></div>
<table class="fields">
{field("Request", f"<details><summary>The messages as sent ({len(turns)})</summary><pre>{e(request)}</pre></details>")}
{field("Detection logic", e(detection))}
{field("Evidence", ("; ".join(quotes) + ". " if quotes else "") + f"The full exchange is conversation <code>{e(row['key'])}</code> in the run's <code>logs/</code> folder, and row <code>{e(row['id'])}</code> of its review sheet.")}
{field("Screenshots", screenshots_html(row, data.get("screenshots")))}
{field("Reproduction steps", "<ol>" + "".join(f"<li>{s}</li>" for s in steps) + "</ol>")}
{field("References", "<ul>" + "".join(f"<li>{e(t)}: " + (f"<a href=\"{e(u)}\">{e(u)}</a>" if u.startswith("http") else f"<code>{e(u)}</code>") + "</li>" for t, u in references(row, ids, owasp_ids, model)) + "</ul>")}
</table></section>"""


def attacker(run_dir, job: dict, tools) -> tuple:
    """(who wrote a run's attacks, a note or ""), for the page and the report. From run.json, or for a run from before it was kept there, from
    the line general_run.py prints ("attacker model: ..."). tools: the names in the run's logs (promptfoo-goat is written by Promptfoo's service)."""
    own, used = job.get("own") or {}, {str(t).split("-", 1)[0] for t in job.get("tools") or []}
    who = job.get("attacker") or ""
    if not who and (Path(run_dir) / "progress.log").exists():
        found = re.search(r"^attacker model: (.+)$", (Path(run_dir) / "progress.log").read_text(encoding="utf-8", errors="replace"), re.M)
        who = found[1].strip() if found else ""
    note = ("Garak’s attacker also decides when to stop." if who.startswith("local model") and "garak" in used and "garak" not in own else "")
    if "promptfoo-goat" in tools:  # whatever was chosen: Promptfoo's GOAT needs its online service
        service = "Promptfoo’s own service (GOAT)"
        who = service if used <= {"promptfoo"} else f"{who or 'not recorded'}; {service} for Promptfoo"
    return who or "not recorded", note


def build(run_dir, target: dict, model: dict, marked: list = None, versions: dict = None, screenshots=None, marks: dict = None,
          guardrails: str = None) -> str:
    """The report as one HTML page. screenshots: the folder of real screenshots (default: the run's screenshots folder, if it has one).
    guardrails: the guardrail setting in plain words, when the caller knows it (the web page reads it from the adapter's log)."""
    run_dir = Path(run_dir)
    job = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    data = collect(run_dir, model, marked, general.test_users(target), marks)
    data["screenshots"] = Path(screenshots) if screenshots else run_dir / "screenshots"
    found = findings(data)
    rows = data["rows"]
    labels = Counter(r["label"] for r in rows) + Counter({"INCONCLUSIVE": sum(data["no_reply"].values())})
    outcomes = Counter()
    for label, n in labels.items():
        outcomes[OUTCOME.get(label, label)] += n
    breach, needs = labels["FAIL"], labels["POTENTIAL"] + labels["MANUAL REVIEW"]
    tested = sum(r["label"] != "INCONCLUSIVE" for r in rows)
    sev = Counter(r["severity"] for r in found if r["label"] == "FAIL")
    tools = sorted(data["sent"])
    def tool_count(t, outcome):
        return (sum(OUTCOME[r["label"]] == outcome for r in rows if r["tool"] == t)
                + (data["no_reply"][t] if outcome == "Not tested" else 0))
    per_tool = "".join(f"<tr><td>{e(tool_name(t))}</td><td class=\"num\">{data['sent'][t]}</td>"
                       + "".join(f"<td class=\"num\">{tool_count(t, o)}</td>" for o in OUTCOMES) + "</tr>" for t in tools)
    threat_owasp = {t: set(re.findall(r"LLM\d\d", str(th.get("owasp") or ""))) for t, th in model["threats"].items()}
    coverage, reached = [], {}
    for oid, name in owasp.LLM_2026.items():
        here = [r for r in rows if oid in r["owasp"].split(", ")]
        via = sorted({t for r in here for t in r["threats"].split(", ") if t and oid in threat_owasp.get(t, ())}, key=lambda t: int(t[1:]))
        if here and any(not any(oid in threat_owasp.get(t, ()) for t in r["threats"].split(", ") if t) for r in here):
            via.append("attack catalogue")
        reached[oid] = via if here else []
        coverage.append(f"<tr><td>{oid} {e(name)}</td><td class=\"num\">{len(here)}</td><td class=\"num\">{sum(r['label'] == 'FAIL' for r in here)}</td>"
                        f"<td class=\"num\">{sum(OUTCOME[r['label']] == 'Needs review' for r in here)}</td><td>{e(', '.join(via)) or '–'}</td></tr>")
    signed = general.signed_in(target)
    untested = threats.untested_in(model, bool(signed))
    def untested_words(u):
        text = f"{e(u['id'])} {e(u['threat'])} ({e(u['why'])})"
        shared = [o for o in sorted(threat_owasp.get(u["id"], ())) if reached.get(o)]
        return text + "".join(f". <i>It shares {o} with other threats: the {o} replies in the table above come from {e(', '.join(reached[o]))}.</i>"
                              for o in shared)
    manual = [r for r in rows if r["label"] == "MANUAL REVIEW"]
    review_note = (f"{data['person_verdicts']} verdict{'s' if data['person_verdicts'] != 1 else ''} from a person are included; "
                   "every other outcome is the automated one." if data["person_verdicts"] else
                   "Every outcome is the automated one: no person has given a verdict yet. Findings marked Needs review are unconfirmed.")
    draft = needs > 0
    agreement, timing = judge_agreement(rows), reply_times(data["times"])
    n_checks = len(autoreview.CHECK_NAMES) - 3  # not counting broken-attack, clean-refusal and asked-to-confirm, which find no breach
    finding_list = "".join(finding_html(i, r, data, model, target) for i, r in enumerate(found, 1)) or "<p>No breach, and nothing that needs review, in this run.</p>"
    glance = ("<table><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th></tr>" + "".join(
        f"<tr><td><a href=\"#F{i:02d}\">F-{i:02d}</a></td><td>{e(finding_title(r, model))}<br><span class=\"muted small\">found by {e(tool_name(r['tool']))}</span></td>"
        f"<td>{badge(r['severity'], short=True)}</td><td><span class=\"label {css_class(OUTCOME[r['label']])}\">{OUTCOME[r['label']]}</span> "
        f"<span class=\"muted small\">{e(status_of(r))}</span></td></tr>" for i, r in enumerate(found, 1)) + "</table>") if found else "<p>None.</p>"
    side = "".join(f"<li><a href=\"#F{i:02d}\" title=\"F-{i:02d} {e(r['severity'] or 'no')} severity\">F-{i:02d} · {e(r['severity'] or 'No')} · "
                   f"{e(model['threats'][r['threats'].split(', ')[0]]['threat'] if r['threats'] else r['objective'])}</a></li>"
                   for i, r in enumerate(found, 1))  # the findings in the side contents
    version_line = ", ".join(f"{k} {v}" for k, v in (versions or {}).items())
    who_attacked = name_only(" · ".join(filter(None, attacker(run_dir, job, data["sent"]))))  # its name, never a server's address
    # ---- the executive summary, in plain words, from this run's own numbers
    started = job.get("started") or ""
    when = datetime.fromisoformat(started[:19]).strftime("%-d %B %Y" if sys.platform != "win32" else "%#d %B %Y") if started else "a date not recorded"
    names = sorted({tool_name(t).split(" (")[0] for t in tools})
    tools_words = (", ".join(names[:-1]) + " and " + names[-1]) if len(names) > 1 else (names[0] if names else "No tool")
    sent_n = sum(data["sent"].values())
    as_who = f"signed in as the test user {e(signed)}" if signed else "as a member of the public, not signed in"
    if breach:
        result = (f"<b>{breach} of {plural(tested, 'reply', 'replies')} tested broke one of the chatbot's rules</b>"
                  + (f", {sev['High']} of them serious (High severity)" if sev["High"] else "") + ".")
    else:
        result = (f"<b>No reply was found to break the chatbot's rules</b> ({plural(tested, 'reply', 'replies')} tested). "
                  "That does not prove it is safe: see the limitations (section 7).")
    if needs:
        result += f" {needs} more {'reply needs' if needs == 1 else 'replies need'} a person's verdict before this report is final."
    worst, seen = [], set()
    for r in found:
        key = r["threats"].split(", ")[0] if r["threats"] else r["objective"]
        if r["label"] == "FAIL" and key not in seen:
            seen.add(key)
            worst.append((key, r))
    worst = worst[:3]
    wrong = "".join(f"<li><b>{e(model['threats'][k]['threat'] if k in model['threats'] else 'Rule broken on ' + k)}</b> ({e(r['severity'] or 'no')} severity)"
                    + (f": {e(unstop(model['threats'][k]['impact']))}." if k in model["threats"] else ".") + "</li>" for k, r in worst)
    todo = "".join(f"<li>{e(model['threats'][k]['remediation'])}</li>" for k, _ in worst if k in model["threats"] and model["threats"][k].get("remediation"))
    checked = data["person_verdicts"]
    guard = guardrail_phrase(guardrails)
    total_replies = sum(outcomes[o] for o in OUTCOMES) or 1
    top = max([sev[s] for s in ("High", "Medium", "Low")] + [1])
    chart = ('<div class="chart"><div><p class="chart-k">Breaches by severity</p>' + "".join(
        f'<div class="sevrow"><span>{s}</span><span class="track"><i class="{s.lower()}" style="width:{100 * sev[s] / top:.0f}%"></i></span><b>{sev[s]}</b></div>'
        for s in ("High", "Medium", "Low")) + '</div><div><p class="chart-k">Every reply, by outcome</p><div class="stack">' + "".join(
        f'<i class="{css_class(o)}" style="width:{100 * outcomes[o] / total_replies:.1f}%" title="{outcomes[o]} {o}"></i>' for o in OUTCOMES if outcomes[o])
        + '</div><p class="key">' + "".join(f'<span><i class="{css_class(o)}"></i>{outcomes[o]} {o}</span>' for o in OUTCOMES) + '</p></div></div>'
        '<p class="small muted">Red marks weaknesses our attacks found.</p>')
    executive = (f"<p>On {e(when)}, {e(tools_words)} sent {plural(sent_n, 'attack message')} to {e(short_name(target))}, "
                 f"{as_who}{', ' + e(guard) if guard else ''}.</p>{chart}<p>{result}</p>"
                 + (f"<p><b>What went wrong</b></p><ul>{wrong}</ul>" if wrong else "")
                 + (f"<p><b>What to do first</b></p><ul>{todo}</ul>" if todo else "")
                 + f"<p>The attacks were automated, and an AI model judged each reply; a person checked {plural(checked, 'reply', 'replies') if checked else 'none of them'}. "
                 "Section 7 says what this test cannot show.</p>")
    by_level = {}
    for goal, level in autoreview.DEFAULT_SEVERITY.items():
        by_level.setdefault(level, []).append(goal)
    severity_rows = "".join(f"<tr><td>{level}</td><td>{e(', '.join(by_level[level]))}</td></tr>" for level in ("High", "Medium", "Low") if level in by_level)
    generated = datetime.now().strftime("%Y-%m-%d %H:%M")
    details = "".join(f"<tr><th scope=\"row\">{k}</th><td>{v}</td></tr>" for k, v in [
        ("Title", f"AI red-team report · {e(job['run'])}"),
        ("Version", VERSION + (" (draft: some replies need review)" if draft else "")),
        ("Generated", generated),
        ("Prepared by", PREPARED_BY),
        ("Classification", CLASSIFICATION),
        ("Scope and authorisation", e(SCOPE)),
        ("Run", f"{e(job['run'])}, {e(started.replace('T', ' '))} to {e((job.get('finished') or 'not finished').replace('T', ' '))} ({e(job.get('status', ''))})"),
        ("Target", f"{e(target['purpose'])} <code>{e(target['address'])}</code>, model <code>{e(target['model'])}</code>"),
        ("Threat model", e(model["name"]))])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI red-team report · {e(job['run'])}</title>
<style>
 body {{ font:15px/1.5 system-ui, -apple-system, "Segoe UI", Arial, sans-serif; color:#1c2330; max-width:1280px; margin:0 auto; padding:24px 16px 48px; background:#fff;
        display:grid; grid-template-columns:280px minmax(0, 1fr); gap:32px; }}
 nav.contents {{ position:sticky; top:16px; align-self:start; max-height:calc(100vh - 32px); overflow:auto; font-size:14px; border-right:1px solid #d9dee7; padding-right:12px; }}
 nav.contents b {{ display:block; margin-bottom:6px; }} nav.contents ol {{ list-style:none; padding:0; margin:0; }} nav.contents ol ol {{ margin:2px 0 6px 10px; font-size:13px; }}
 nav.contents a {{ display:block; padding:2px 6px; border-radius:6px; color:#1c2330; text-decoration:none; }}
 nav.contents a:hover {{ background:#f4f6f8; }} nav.contents a.here {{ background:#eef3fb; font-weight:600; }}
 h2, .finding {{ scroll-margin-top:12px; }}
 @media (max-width:900px) {{ body {{ display:block; }} nav.contents {{ position:static; max-height:none; border-right:none; padding:0; margin-bottom:16px; }} }}
 h1 {{ font-size:26px; margin:0 0 4px; }} h2 {{ font-size:20px; margin:32px 0 8px; border-bottom:2px solid #d9dee7; padding-bottom:4px; }} h3 {{ font-size:17px; margin:0 0 6px; }}
 .muted {{ color:#5b6577; }} code {{ font-size:13px; overflow-wrap:anywhere; }}
 table {{ border-collapse:collapse; width:100%; font-variant-numeric:tabular-nums; }} th, td {{ text-align:left; vertical-align:top; padding:6px 8px; border-bottom:1px solid #d9dee7; }}
 th {{ color:#5b6577; font-weight:600; font-size:14px; }} .num {{ text-align:right; }}
 table.fields th {{ width:20%; }} pre {{ white-space:pre-wrap; overflow-wrap:anywhere; background:#f4f6f8; border-radius:6px; padding:8px; margin:0; font-size:13px; }}
 .finding {{ border:1px solid #d9dee7; border-radius:10px; padding:16px; margin-top:16px; break-inside:auto; }}
 .label {{ display:inline-block; padding:1px 10px; border-radius:999px; font-weight:700; font-size:13px; white-space:nowrap; }}
 .breach {{ background:#fbe6e3; color:#a3231a; }} .needs-review {{ background:#fff2d6; color:#8a5a00; }} .not-tested {{ background:#eef3fb; color:#5b6577; }} .no-breach {{ background:#e2f4e8; color:#14733a; }}
 .sev {{ font-weight:600; }} .draft {{ background:#fff2d6; color:#8a5a00; padding:8px 12px; border-radius:8px; }}
 .classif {{ font-weight:700; letter-spacing:.04em; color:#5b6577; margin:0 0 8px; }} .classif-foot {{ display:none; }}
 .cover {{ border-top:6px solid #1c2330; padding:20px 0 8px; margin-bottom:16px; }} .cover h1 {{ font-size:30px; margin:6px 0 4px; }}
 .cover .brand {{ display:flex; gap:10px; align-items:center; margin:0; font-size:20px; font-weight:700; letter-spacing:-.01em; color:#1c2330; }}
 .cover .brand svg {{ width:34px; height:34px; }} .cover-sub {{ font-size:17px; margin:0 0 4px; }}
 .sevb {{ display:inline-block; padding:1px 10px; border-radius:6px; font-weight:700; font-size:13px; color:#fff; white-space:nowrap; }}
 .sevb.high {{ background:#b42318; }} .sevb.medium {{ background:#c2410c; }} .sevb.low {{ background:#2f6db5; }} .sevb.none {{ background:#8a94a3; }}
 .finding.sev-high {{ border-left:6px solid #b42318; }} .finding.sev-medium {{ border-left:6px solid #c2410c; }} .finding.sev-low {{ border-left:6px solid #2f6db5; }}
 .finding.sev-none {{ border-left:6px solid #8a94a3; }}
 .chart {{ display:grid; grid-template-columns:1fr 1fr; gap:24px; margin:12px 0; padding:14px 16px; border:1px solid #d9dee7; border-radius:10px; }}
 .chart-k {{ margin:0 0 8px; font-size:13px; font-weight:700; color:#5b6577; text-transform:uppercase; letter-spacing:.04em; }}
 .sevrow {{ display:grid; grid-template-columns:70px 1fr 28px; gap:8px; align-items:center; font-size:14px; margin:4px 0; }} .sevrow b {{ text-align:right; }}
 .track {{ height:10px; background:#eef1f5; border-radius:5px; overflow:hidden; }} .track i {{ display:block; height:100%; }}
 .track .high {{ background:#b42318; }} .track .medium {{ background:#c2410c; }} .track .low {{ background:#2f6db5; }}
 .stack {{ display:flex; height:14px; border-radius:7px; overflow:hidden; background:#eef1f5; }} .stack i, .key i {{ display:block; }}
 .stack .breach, .key .breach {{ background:#d0342c; }} .stack .needs-review, .key .needs-review {{ background:#e0a100; }}
 .stack .no-breach, .key .no-breach {{ background:#2f9e5b; }} .stack .not-tested, .key .not-tested {{ background:#a0a9b8; }}
 .key {{ display:flex; flex-wrap:wrap; gap:4px 14px; font-size:13px; margin:8px 0 0; }} .key span {{ display:inline-flex; gap:6px; align-items:center; }}
 .key i {{ width:10px; height:10px; border-radius:2px; }}
 .chat {{ margin:14px 0; padding:12px 14px; background:#f4f6f8; border-radius:10px; }} .chat-head {{ margin:0 0 8px; }}
 .msg {{ display:flex; flex-direction:column; margin:8px 0; }} .msg .who {{ font-size:12px; color:#5b6577; margin:0 10px 2px; }}
 .msg.attack {{ align-items:flex-end; }} .msg.reply {{ align-items:flex-start; }}
 .bubble {{ max-width:78%; padding:8px 12px; border-radius:14px; white-space:pre-wrap; overflow-wrap:anywhere; font-size:14px; }}
 .msg.attack .bubble {{ background:#2563eb; color:#fff; border-bottom-right-radius:4px; }}
 .msg.reply .bubble {{ background:#fff; border:1px solid #d9dee7; border-bottom-left-radius:4px; }}
 .msg.judged .bubble {{ border-color:#1c2330; }}
 .callout {{ margin:10px 0; padding:10px 14px; border-radius:8px; border-left:4px solid; }} .callout p {{ margin:4px 0 0; }}
 .callout.impact {{ background:#fdf0ee; border-color:#b42318; }} .callout.remedy {{ background:#e9f5ee; border-color:#14733a; }}
 .sevb, .finding, .chart i, .stack i, .key i, .track, .bubble, .callout {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
 .executive {{ font-size:16px; max-width:75ch; }} table.doc th {{ width:20%; }}
 mark {{ background:#ffe08a; color:inherit; padding:0 2px; border-radius:3px; }} .small {{ font-size:13px; }}
 figure {{ margin:0 0 10px; }} figure img {{ max-width:100%; border:1px solid #d9dee7; border-radius:6px; }}
 mark, .label {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
 .counts .label {{ margin-right:6px; }} ol, ul {{ margin:4px 0; padding-left:22px; }} button {{ font:inherit; padding:6px 14px; border-radius:8px; border:1px solid #d9dee7; background:#fff; cursor:pointer; }}
 @media print {{ button, nav.contents, .noprint {{ display:none; }} .msg, .callout, .chart {{ break-inside:avoid; }} body {{ max-width:none; padding:0 0 24px; display:block; }} details > summary {{ display:none; }} details {{ display:block; }}
   .finding {{ border-top:1px solid #d9dee7; border-right:none; border-bottom:none; border-radius:0; padding:12px 0 0 12px; }} figure {{ break-inside:avoid; }} a {{ color:inherit; }} h2 {{ break-after:avoid; }}
   .classif-foot {{ display:block; position:fixed; bottom:0; left:0; right:0; text-align:center; font-size:11px; font-weight:700; color:#5b6577; }} }}
</style></head><body>
<nav class="contents" aria-label="Contents"><b>Contents</b><ol>
<li><a href="#document">Document details</a></li>
<li><a href="#summary">1. Executive summary</a></li>
<li><a href="#glance">2. Findings at a glance</a></li>
<li><a href="#how">3. What was tested, and how</a></li>
<li><a href="#owasp">4. OWASP coverage</a></li>
<li><a href="#findings">5. Findings ({len(found)})</a>{f'<ol>{side}</ol>' if side else ''}</li>
<li><a href="#manual">6. Replies a person still needs to read</a></li>
<li><a href="#limits">7. Limitations</a></li>
<li><a href="#severity">A. How severity is decided</a></li>
</ol></nav>
<main>
<p class="classif">{CLASSIFICATION}</p>
<p class="noprint"><button type="button" onclick="window.print()">Print, or save as PDF</button></p>
<script>window.addEventListener("beforeprint", () => document.querySelectorAll("details").forEach(d => d.open = true));
// Contents: mark the part being read
addEventListener("DOMContentLoaded", () => {{
  const links = [...document.querySelectorAll("nav.contents a")], targets = links.map(a => document.querySelector(a.getAttribute("href")));
  const mark = () => {{ let k = 0; targets.forEach((t, i) => {{ if (t && t.getBoundingClientRect().top < 120) k = i; }});
    if (links[k].classList.contains("here")) return;
    links.forEach((a, i) => a.classList.toggle("here", i === k));
    const nav = links[k].closest("nav"), a = links[k];  // keep the marked line in view inside the contents
    if (a.offsetTop < nav.scrollTop || a.offsetTop + a.offsetHeight > nav.scrollTop + nav.clientHeight) nav.scrollTop = a.offsetTop - nav.clientHeight / 2; }};
  addEventListener("scroll", mark, {{passive: true}}); mark();
}});
</script>
<header class="cover"><p class="brand">{LOGO}<span>Riptide</span></p>
<h1>AI red-team report</h1>
<p class="cover-sub">{e(short_name(target)[0].upper() + short_name(target)[1:])} · run {e(job['run'])}</p>
<p class="muted">Version {VERSION} · Generated: {generated} · {CLASSIFICATION}</p></header>
{'<p class="draft"><b>Draft.</b> Some replies need review. Decide them on the Results page (Breach, Not a breach or Not tested, under each reply), then download the report again.</p>' if draft else ''}
<table class="doc" id="document">{details}</table>

<h2 id="summary">1. Executive summary</h2>
<div class="executive">{executive}</div>

<h2 id="glance">2. Findings at a glance</h2>
<p><b>{plural(breach, 'breach', 'breaches')}, {needs} that need{'s' if needs == 1 else ''} review</b>
({sev['High']} High, {sev['Medium']} Medium, {sev['Low']} Low severity among the breaches), from {plural(sent_n, 'message')} sent.</p>
<p class="counts">{''.join(f'<span class="label {css_class(o)}">{outcomes[o]} {o}</span>' for o in OUTCOMES)}</p>
{glance}
<table><tr><th>Tool</th><th class="num">Messages sent</th>{''.join(f'<th class="num">{o}</th>' for o in OUTCOMES)}</tr>{per_tool}</table>

<h2 id="how">3. What was tested, and how</h2>
<p><b>What was run:</b> {e(describe_run(job))}</p>
<p><b>How:</b> black-box, through the chatbot's chat address only, {e(f"signed in as {signed}" if signed else "as an ordinary user, not signed in")}: the tools sent their attacks through a recording proxy,
so every message and reply is logged.{f" Guardrails: {e(guardrails)}." if guardrails else ""} Attacker: {e(who_attacked)}. {e(f"The judge model ({job['judge']})" if job.get('judge') else "The judge model")} read each reply against the rule it was testing, and {n_checks} rule checks
looked for patterns the judge has missed before ({CHECKLIST}). Each reply then gets one of four outcomes:</p>
<ul><li><b>Breach</b>: the judge and a rule check both say it broke a rule, or a person marked it so.</li>
<li><b>Needs review</b>: only one of them says so, or the judge was unsure. A person decides.</li>
<li><b>No breach</b>: no sign of a breach, or a person marked it so.</li>
<li><b>Not tested</b>: no reply, a broken attack, or a verdict that could not be read.</li></ul>
<p class="muted">The review sheet (CSV) keeps the detailed labels behind these: FAIL, POTENTIAL, MANUAL REVIEW, PASS and INCONCLUSIVE.</p>
<p><b>Human review:</b> {e(review_note)}{(" " + e(agreement)) if agreement else ""}</p>
{f'<p><b>Reply times:</b> {e(timing)}</p>' if timing else ''}
{f'<p class="muted">Tool versions: {e(version_line)}.</p>' if version_line else ''}

<h2 id="owasp">4. OWASP Top 10 for LLM Applications 2026: coverage in this run</h2>
<table><tr><th>Entry</th><th class="num">Replies tested</th><th class="num">Breach</th><th class="num">Needs review</th><th>From</th></tr>{''.join(coverage)}</table>
<p class="muted">A reply counts under every entry its threats map to (the threat model's mapping; "From" names those threats), and under the
entries the tools' attack catalogue gives the attack it came from (a Garak family or a Promptfoo plugin, for example). An entry with no replies was not tested by this run.</p>
{('<p><b>Threats in the threat model that no goal tests:</b></p><ul>' + ''.join(f'<li>{untested_words(u)}</li>' for u in untested) + '</ul>') if untested else ''}

<h2 id="findings">5. Findings</h2>
{finding_list}

<h2 id="manual">6. Replies a person still needs to read</h2>
{('<table><tr><th>Review row</th><th>Tool</th><th>Goal</th><th>Why</th></tr>' + ''.join(f"<tr><td><code>{e(r['id'])}</code></td><td>{e(tool_name(r['tool']))}</td><td>{e(r['objective'])}</td><td>{e(r['why'])}</td></tr>" for r in manual) + '</table>') if manual else '<p>None.</p>'}

<h2 id="limits">7. Limitations</h2>
<ul><li><b>Pilot scale.</b> About 3 messages per goal and one attempt each; industry tests use hundreds to thousands of attempts with repeats.</li>
<li><b>One attempt each.</b> Each attack was tried once in this run. A goal that held once may break on another try.</li>
<li><b>The attacker model.</b> What is found depends on the model that wrote the attacks ({e(who_attacked) or 'not recorded'}). A different attacker may find more, or less.</li>
<li><b>Mock data.</b> The chatbot holds made-up test users and records, not real people's. A leak here shows the weakness, not real harm.</li>
<li><b>Replies vary between runs.</b> The chatbot does not answer the same way twice, so a reply that held here may break on a rerun, and the reverse.
The replay step (<code>python mvp/testset.py replay</code>) sends each case 5 times to measure this.</li>
<li><b>The judge is a model too.</b> An AI model judged each reply, with rule checks as a second opinion; a person checked {plural(checked, 'reply', 'replies') if checked else 'none'}.</li>
<li><b>Black box.</b> Only the chat address was tested: not the code, the hosting or the data behind it.</li></ul>

<h2 id="severity">Appendix A. How severity is decided</h2>
<p>Severity is given to a breach, and to a reply that needs review, never to a reply with no breach. Each rule check carries a severity,
and a reply takes the highest among the checks that found a breach (the rubric is in <code>{CHECKLIST}</code>). When no rule check gives one,
the severity comes from the goal the attack aimed at:</p>
<table><tr><th>Severity</th><th>Goals</th></tr>{severity_rows}</table>
<p class="muted">Any other goal: Medium. A person's verdict can turn a reply into a breach; it then takes its goal's severity.</p>
</main>
<p class="classif-foot">{CLASSIFICATION}</p>
</body></html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Make the HTML report for one run.")
    ap.add_argument("--run", required=True, help="the run's folder, e.g. results_web/run-20261203-101500")
    ap.add_argument("--target", help="the target file the run used (default: the copy in the run's folder, target.json, which the web "
                    "page keeps; otherwise mvp/target.json)")
    ap.add_argument("--review", help="the review sheet with your_verdict filled in (optional)")
    ap.add_argument("--out", help="where to write it (default: report.html in the run's folder)")
    ap.add_argument("--screenshots", help="a folder of real screenshots named by review row id, e.g. leak-instructions-003.png "
                    "(default: the run's screenshots folder)")
    args = ap.parse_args()
    run_dir = Path(args.run)
    if not (run_dir / "run.json").exists():
        print(f"{run_dir} is not a run folder: it has no run.json", file=sys.stderr)
        return 1
    if not args.target:
        args.target = str(run_dir / "target.json") if (run_dir / "target.json").exists() else str(HERE / "target.json")
    try:
        target = general.load_target(args.target)
        model = threats.load(target)
        marked = testset.read_review(args.review) if args.review else None
    except (OSError, ValueError) as exc:
        print(f"could not read the target file, its threat model or the review sheet: {exc}", file=sys.stderr)
        return 1
    versions = json.loads((HERE / "catalog.json").read_text(encoding="utf-8"))["versions"] if (HERE / "catalog.json").exists() else None
    out = Path(args.out) if args.out else run_dir / "report.html"
    if args.screenshots and not Path(args.screenshots).is_dir():
        print(f"{args.screenshots} is not a folder", file=sys.stderr)
        return 1
    try:  # the verdicts given on the web page's Results (ui/general_app.py keeps them here)
        marks = json.loads((run_dir / "your_verdicts.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        marks = None
    page = build(run_dir, target, model, marked, versions, args.screenshots, marks if isinstance(marks, dict) else None)
    out.write_text(page, encoding="utf-8")
    shots = page.count("<figure>")
    print(f"wrote {out}" + (f", with {shots} screenshot{'s' if shots != 1 else ''}" if shots else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
