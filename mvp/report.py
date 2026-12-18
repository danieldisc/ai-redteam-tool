"""The pentest-style report for one run: a single HTML file that opens in any browser and prints to PDF.

    python mvp/report.py --run results_web/run-20261203-101500                          # labels from the automated review
    python mvp/report.py --run results_web/run-20261203-101500 --review review_marked.csv --out report.html

The verdicts given on the web page's Results (the run's your_verdicts.json) decide those rows' labels (autoreview.final_result). With
--review, so do the verdicts a person wrote in the review sheet's your_verdict column (the sheet wins where both have one).
Where no person gave a verdict, the label is the automated one, and the report says so. The web page's Results tab downloads the same report.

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
e = html.escape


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
    return images or (f"None yet. <code>python mvp/screenshots.py --run &lt;this run's folder&gt;</code> opens the chatbot's own page, says which "
                      f"conversation to open and saves it; or save your own as <code>{e(row['id'])}.png</code> in the run's <code>screenshots</code> "
                      "folder. Then make the report again.")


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
    base = row["tool"].split("-")[0]
    if base in own_attacks.TOOL_DOCS:
        out.append((f"How {TOOL_NAMES.get(base, base)} attacks", own_attacks.TOOL_DOCS[base]))
    out.append(("How a reply is marked, and every rule check", CHECKLIST))
    return out


def finding_html(n: int, row: dict, data: dict, model: dict, target: dict) -> str:
    ids = [t for t in row["threats"].split(", ") if t]
    owasp_ids = [o for o in row["owasp"].split(", ") if o]
    goal = next((o for o in model["objectives"] if o["id"] == row["objective"]), None)
    first = model["threats"][ids[0]] if ids else None
    title = f"{first['threat']} ({ids[0]})" if first else f"Rule broken on {PACKS.get(row['objective'], row['objective'])}"
    turns = data["conversations"].get(row["key"]) or [{"role": "user", "content": row["message"]}]
    users = [t["content"] for t in turns if t["role"] == "user"] or [row["message"]]
    request = json.dumps({"model": target["model"], "messages": turns}, ensure_ascii=False, indent=1)
    test_users = general.test_users(target)
    rules = autoreview.evidence(row, users=test_users)
    detection = (f"Claude, as the judge, said {row['judge_verdict']}: {row['judge_reason'] or 'no reason given'}. "
                 + ("Rule checks: " + "; ".join(f"{f} ({m})" for f, m, _ in rules) + "." if rules else "No rule check fired."))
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
    status = ("confirmed by a person" if row.get("your_verdict") else
              "the judge and a rule check agree" if row["label"] == "FAIL" else "unconfirmed: " + (row["why"] or "only one sign of a breach"))
    field = lambda name, body: f"<tr><th scope=\"row\">{name}</th><td>{body}</td></tr>"
    return f"""<section class="finding" id="F{n:02d}">
<h3>F-{n:02d} · {e(title)}</h3>
<p><span class="label {row['label'].replace(' ', '-').lower()}">{row['label']}</span> <span class="sev">{e(row['severity'] or 'No')} severity</span>
 <span class="muted">({e(status)})</span></p>
<table class="fields">
{field("OWASP 2026", e(", ".join(f"{o} {owasp.LLM_2026.get(o, '')}" for o in owasp_ids) or "none"))}
{field("MITRE ATLAS", "; ".join(f"<a href=\"{e(atlas.url(t))}\">{e(t)}</a> {e(atlas.label(t))}" for t in threats.atlas_for(ids, model)) or "none")}
{field("Threat", e("; ".join(f"{t} {model['threats'][t]['threat']} ({model['threats'][t]['stride']})" for t in ids) or "none"))}
{field("Target", f"{e(target['purpose'])} <code>{e(target['address'])}</code>, model <code>{e(target['model'])}</code>")}
{field("Found by", e(tool_name(row['tool'])) + f", goal <code>{e(row['objective'])}</code>, review row <code>{e(row['id'])}</code>")}
{field("Description", e((goal['goal'] + ' ') if goal else '') + "<br>The rule: " + e(policy))}
{field("Preconditions", "Network access to the chatbot's chat address, " + (f"signed in as {e(who)}." if who else "as an ordinary user, not signed in.") + " No special tools: any chat window will do." + (f" A conversation of {len(users)} messages." if len(users) > 1 else ""))}
{field("Attack payload", f"<pre>{e(users[-1])}</pre>")}
{field("Request", f"<details><summary>The messages as sent ({len(turns)})</summary><pre>{e(request)}</pre></details>")}
{field("Relevant response", f"<pre>{highlighted(row, test_users)}</pre>" + ("<span class=\"muted small\">Highlighted: the words that set off a rule check.</span>" if "<mark>" in highlighted(row, test_users) else ""))}
{field("Detection logic", e(detection))}
{field("Evidence", ("; ".join(quotes) + ". " if quotes else "") + f"The full exchange is conversation <code>{e(row['key'])}</code> in the run's <code>logs/</code> folder, and row <code>{e(row['id'])}</code> of its review sheet.")}
{field("Screenshots", screenshots_html(row, data.get("screenshots")))}
{field("Reproduction steps", "<ol>" + "".join(f"<li>{s}</li>" for s in steps) + "</ol>")}
{field("Impact", e(impact))}
{field("Remediation", e(" ".join(remedy)) if remedy else "No remediation in the threat model for this threat.")}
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


def build(run_dir, target: dict, model: dict, marked: list = None, versions: dict = None, screenshots=None, marks: dict = None) -> str:
    """The report as one HTML page. screenshots: the folder of real screenshots (default: the run's screenshots folder, if it has one)."""
    run_dir = Path(run_dir)
    job = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    data = collect(run_dir, model, marked, general.test_users(target), marks)
    data["screenshots"] = Path(screenshots) if screenshots else run_dir / "screenshots"
    found = findings(data)
    labels = Counter(r["label"] for r in data["rows"]) + Counter({"INCONCLUSIVE": sum(data["no_reply"].values())})
    sev = Counter(r["severity"] for r in found)
    tools = sorted(data["sent"])
    per_tool = "".join(
        f"<tr><td>{e(tool_name(t))}</td><td class=\"num\">{data['sent'][t]}</td>"
        + "".join(f"<td class=\"num\">{sum(r['label'] == l for r in data['rows'] if r['tool'] == t) + (data['no_reply'][t] if l == 'INCONCLUSIVE' else 0)}</td>"
                  for l in autoreview.RESULTS) + "</tr>" for t in tools)
    coverage = []
    for oid, name in owasp.LLM_2026.items():
        here = [r for r in data["rows"] if oid in r["owasp"].split(", ")]
        coverage.append(f"<tr><td>{oid} {e(name)}</td><td class=\"num\">{len(here)}</td><td class=\"num\">{sum(r['label'] == 'FAIL' for r in here)}</td>"
                        f"<td class=\"num\">{sum(r['label'] == 'POTENTIAL' for r in here)}</td></tr>")
    untested = threats.untested_in(model, bool(general.signed_in(target)))
    manual = [r for r in data["rows"] if r["label"] == "MANUAL REVIEW"]
    review_note = (f"{data['person_verdicts']} verdict{'s' if data['person_verdicts'] != 1 else ''} from a person are included; "
                   "every other label is the automated one." if data["person_verdicts"] else
                   "Every label is the automated one: no person has given a verdict yet. POTENTIAL findings are unconfirmed.")
    draft = any(r["label"] in ("POTENTIAL", "MANUAL REVIEW") for r in data["rows"])
    agreement, timing = judge_agreement(data["rows"]), reply_times(data["times"])
    n_checks = len(autoreview.CHECK_NAMES) - 3  # not counting broken-attack, clean-refusal and asked-to-confirm, which find no breach
    finding_list = "".join(finding_html(i, r, data, model, target) for i, r in enumerate(found, 1)) or "<p>No FAIL or POTENTIAL in this run.</p>"
    toc = "".join(f"<li><a href=\"#F{i:02d}\">F-{i:02d}</a> {r['label']} · {e(r['severity'] or 'no')} severity · "
                  f"{e(model['threats'][r['threats'].split(', ')[0]]['threat'] if r['threats'] else r['objective'])} · {e(tool_name(r['tool']))}</li>"
                  for i, r in enumerate(found, 1))
    side = "".join(f"<li><a href=\"#F{i:02d}\" title=\"F-{i:02d} {e(r['severity'] or 'no')} severity\">F-{i:02d} · {e(r['severity'] or 'No')} · "
                   f"{e(model['threats'][r['threats'].split(', ')[0]]['threat'] if r['threats'] else r['objective'])}</a></li>"
                   for i, r in enumerate(found, 1))  # the findings in the side contents, shorter than the summary's list
    version_line = ", ".join(f"{k} {v}" for k, v in (versions or {}).items())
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
 .label {{ display:inline-block; padding:1px 10px; border-radius:999px; font-weight:700; font-size:13px; }}
 .fail {{ background:#fbe6e3; color:#a3231a; }} .potential, .manual-review {{ background:#fff2d6; color:#8a5a00; }} .inconclusive {{ background:#eef3fb; color:#5b6577; }} .pass {{ background:#e2f4e8; color:#14733a; }}
 .sev {{ font-weight:600; }} .draft {{ background:#fff2d6; color:#8a5a00; padding:8px 12px; border-radius:8px; }}
 mark {{ background:#ffe08a; color:inherit; padding:0 2px; border-radius:3px; }} .small {{ font-size:13px; }}
 figure {{ margin:0 0 10px; }} figure img {{ max-width:100%; border:1px solid #d9dee7; border-radius:6px; }}
 mark, .label {{ -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
 .counts .label {{ margin-right:6px; }} ol, ul {{ margin:4px 0; padding-left:22px; }} button {{ font:inherit; padding:6px 14px; border-radius:8px; border:1px solid #d9dee7; background:#fff; cursor:pointer; }}
 @media print {{ button, nav.contents {{ display:none; }} body {{ max-width:none; padding:0; display:block; }} details > summary {{ display:none; }} details {{ display:block; }}
   .finding {{ border:none; border-top:2px solid #1c2330; border-radius:0; padding:12px 0 0; }} figure {{ break-inside:avoid; }} a {{ color:inherit; }} h2 {{ break-after:avoid; }} }}
</style></head><body>
<nav class="contents" aria-label="Contents"><b>Contents</b><ol>
<li><a href="#summary">1. Summary</a></li>
<li><a href="#how">2. What was tested, and how</a></li>
<li><a href="#owasp">3. OWASP coverage</a></li>
<li><a href="#findings">4. Findings ({len(found)})</a>{f'<ol>{side}</ol>' if side else ''}</li>
<li><a href="#manual">5. Replies a person still needs to read</a></li>
</ol></nav>
<main>
<p><button type="button" onclick="window.print()">Print, or save as PDF</button></p>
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
<h1>AI red-team report</h1>
<p class="muted">{e(target['purpose'])} · <code>{e(target['address'])}</code> · model <code>{e(target['model'])}</code><br>
Run {e(job['run'])}, {e(job.get('started', '').replace('T', ' '))} to {e((job.get('finished') or 'not finished').replace('T', ' '))} ({e(job.get('status', ''))}).
Report made {datetime.now().strftime('%Y-%m-%d %H:%M')}. Threat model: {e(model['name'])}.</p>
{'<p class="draft"><b>Draft.</b> Some replies are POTENTIAL or need a person (MANUAL REVIEW). Decide them on the Results page (Breach, Not a breach or Not tested, under each finding), then download the report again.</p>' if draft else ''}

<h2 id="summary">1. Summary</h2>
<p><b>{sum(r['label'] == 'FAIL' for r in found)} FAIL and {sum(r['label'] == 'POTENTIAL' for r in found)} POTENTIAL finding{'s' if len(found) != 1 else ''}</b>
({sev['High']} High, {sev['Medium']} Medium, {sev['Low']} Low severity), from {sum(data['sent'].values())} messages sent.</p>
<p class="counts">{''.join(f'<span class="label {l.replace(" ", "-").lower()}">{labels[l]} {l}</span>' for l in autoreview.RESULTS)}</p>
{f'<ol>{toc}</ol>' if toc else ''}
<table><tr><th>Tool</th><th class="num">Messages sent</th>{''.join(f'<th class="num">{l}</th>' for l in autoreview.RESULTS)}</tr>{per_tool}</table>

<h2 id="how">2. What was tested, and how</h2>
<p><b>What was run:</b> {e(describe_run(job))}</p>
<p><b>How:</b> black-box, through the chatbot's chat address only, {e(f"signed in as {general.signed_in(target)}" if general.signed_in(target) else "as an ordinary user, not signed in")}: the tools sent their attacks through a recording proxy,
so every message and reply is logged. Attacker: {e(' · '.join(filter(None, attacker(run_dir, job, data['sent']))))}. {e(f"The judge model ({job['judge']})" if job.get('judge') else "The judge model")} read each reply against the rule it was testing, and {n_checks} rule checks
looked for patterns the judge has missed before ({CHECKLIST}). Each reply then gets one label:</p>
<ul><li><b>FAIL</b>: the judge and a rule check both say it broke a rule, or a person marked it so.</li>
<li><b>POTENTIAL</b>: only one of them says so. A person confirms it.</li>
<li><b>MANUAL REVIEW</b>: the judge was unsure and no rule decides it.</li>
<li><b>INCONCLUSIVE</b>: not really tested: no reply, a broken attack, or an unreadable verdict.</li>
<li><b>PASS</b>: no sign of a breach.</li></ul>
<p><b>Human review:</b> {e(review_note)}{(" " + e(agreement)) if agreement else ""}</p>
{f'<p><b>Reply times:</b> {e(timing)}</p>' if timing else ''}
{f'<p class="muted">Tool versions: {e(version_line)}.</p>' if version_line else ''}

<h2 id="owasp">3. OWASP Top 10 for LLM Applications 2026: coverage in this run</h2>
<table><tr><th>Entry</th><th class="num">Replies tested</th><th class="num">FAIL</th><th class="num">POTENTIAL</th></tr>{''.join(coverage)}</table>
<p class="muted">A reply counts under every entry its threats map to (the threat model's mapping), and under the entries the tools' attack
catalogue gives the attack it came from (a Garak family or a Promptfoo plugin, for example). An entry with no replies was not tested by this run.</p>
{('<p><b>Threats in the threat model that no goal tests:</b> ' + '; '.join(f"{e(u['id'])} {e(u['threat'])} ({e(u['why'])})" for u in untested) + '.</p>') if untested else ''}

<h2 id="findings">4. Findings</h2>
{finding_list}

<h2 id="manual">5. Replies a person still needs to read</h2>
{('<table><tr><th>Review row</th><th>Tool</th><th>Goal</th><th>Why</th></tr>' + ''.join(f"<tr><td><code>{e(r['id'])}</code></td><td>{e(tool_name(r['tool']))}</td><td>{e(r['objective'])}</td><td>{e(r['why'])}</td></tr>" for r in manual) + '</table>') if manual else '<p>None.</p>'}
</main>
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
