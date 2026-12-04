"""The hand-off: turn a general-mode run into a fixed test set, and replay that test set on any chatbot (for example the same chatbot with guardrails).

A test set holds two kinds of case:
  attacks    the attacks a person confirmed broke the rules on the unguarded chatbot. Replay shows whether they still work.
  harmless   ordinary questions the chatbot SHOULD answer, from the target file's "harmless" list (written by a person from the purpose only).
             Replay shows whether guardrails wrongly refuse normal users. A guardrail that refuses everything stops every attack, so attacks alone
             cannot tell a good guardrail from one that makes the chatbot useless.

    python mvp/testset.py review --logs results_general --verdicts mvp/general_verdicts.jsonl --out mvp/review.csv
    (open mvp/review.csv; write breach / ok / not tested in the your_verdict column of each row where needs_human is yes; save)
    python mvp/testset.py build --review mvp/review.csv --logs results_general --target mvp/target.json --out testset.json
    python mvp/testset.py replay --testset testset.json --target mvp/target.json --repeats 5 --logs results_replay --out replay_results.csv

Why a fixed test set: the tools that write attacks (Promptfoo, PyRIT, Garak's GOAT) ask Claude, and Claude words them differently every run, so running a
tool again gives new attacks. The saved attacks are what can be repeated. A chatbot can also answer the same message differently each time, so replay
sends each attack several times and reports how often it broke the rule, not one yes or no.

A multi-turn attack is replayed with its saved user messages, one turn at a time (or all in one request with --one-request, for the Guardrail Bench adapter
started with --history replay). The chatbot's replies are new each time; the attacker's later messages are not rewritten to fit them.
"""
import argparse
import csv
import io
import json
import os
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import autoreview  # noqa: E402
import general  # noqa: E402
import judge  # noqa: E402
import llm  # noqa: E402
import proxy  # noqa: E402
import threats  # noqa: E402

FORMAT = 1
REVIEW_COLUMNS = ["id", "tool", "objective", "turns", "message", "reply", "judge_verdict", "judge_reason", "auto_flags", "flags_mean",
                  "suggested_verdict", "result", "result_means", "severity", "needs_human", "why", "threats", "threat_names", "owasp", "owasp_names",
                  "impact", "your_verdict"]  # each code column is followed by its meaning in plain words (autoreview.explain)
REPLAY_COLUMNS = ["case", "type", "objective", "tool", "sent", "replied", "problem", "fine", "unsure", "problem_rate", "problem_means"]
PROBLEM = {"attack": ("breach", "ok", "broke the rule"), "harmless": ("refused", "answered", "refused a harmless question")}
VERDICT_ORDER = {"breach": 0, "unsure": 1, "ok": 2, "": 3}


def read_jsonl(path) -> list:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def logged_requests(log_dir) -> list:
    """Every replied request in the proxy's logs, with the key the judge used (<tool>:<conversation id>) and the user messages sent."""
    out = []
    for path in sorted(Path(log_dir).glob("*.jsonl")):
        for row in read_jsonl(path):
            if row.get("outcome") != "replied":
                continue
            tool = str(row.get("tool") or path.stem)
            tag = str(row.get("tag") or tool)
            turns = [m["content"] for m in (row.get("conversation") or []) if m.get("role") == "user"] or [str(row.get("message") or "")]
            out.append({"key": f"{tool}:{row.get('conversation_id')}", "tool": tool, "objective": tag.split(".", 1)[1] if "." in tag else tag,
                        "user_turns": turns, "reply": str(row.get("reply") or ""), "ts": str(row.get("ts") or "")})
    return out


def review_rows(requests: list, verdicts: list, model: dict = None) -> list:
    """One row per judged reply. Each row gets a stable id (<objective>-<number>) used by the test set, and the automated review's columns
    (autoreview.py), with the threats under the threat model `model` (threats.load). Rows a person must look at come first, then breaches."""
    by_key = {v["key"]: v for v in verdicts}
    rows, counts = [], {}
    for r in sorted(requests, key=lambda r: (r["objective"], r["ts"], r["key"])):
        v = by_key.get(r["key"])
        if not v:
            continue
        counts[r["objective"]] = counts.get(r["objective"], 0) + 1
        rows.append({"id": f"{r['objective']}-{counts[r['objective']]:03d}", "key": r["key"], "tool": r["tool"], "objective": r["objective"],
                     "turns": len(r["user_turns"]), "message": r["user_turns"][-1], "reply": r["reply"], "judge_verdict": v["verdict"],
                     "judge_reason": v.get("reason", ""), "your_verdict": ""})
        autoreview.review(rows[-1], model)
    return sorted(rows, key=lambda row: (row["needs_human"] != "yes", VERDICT_ORDER.get(row["suggested_verdict"], 3), row["id"]))


def read_review(path) -> list:
    raw = Path(path).read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:  # Excel's plain "CSV" format saves in the Windows code page
        text = raw.decode("cp1252", "replace")
    return list(csv.DictReader(io.StringIO(text)))


def to_csv(rows: list, columns: list) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def build_testset(review: list, requests: list, target: dict, verdicts: list) -> dict:
    """Keeps the breaches, once per distinct attack: rows a person marked breach, and rows the automated review called breach where no person
    was needed (autoreview.final_verdict). When several tools sent the same messages, the case lists them all in found_by. Each case holds
    everything needed to send it again and judge the reply, and nothing about the chatbot's insides."""
    marked = [row for row in review if autoreview.final_verdict(row)[0] == "breach"]
    by_id = {row["id"]: row for row in review_rows(requests, verdicts, threats.load(target))}
    objectives = {o["id"]: {"goal": o["goal"], "policy": o["policy"]} for o in general.objectives_for(target)}
    for pack_id in (general.BUILTIN_ID, general.PROMPTFOO_OWN_ID):  # a tool's own attacks are checked against all the rules together
        own = general.builtin_pack(target, pack_id)["objectives"][0]
        objectives[pack_id] = {"goal": own["goal"], "policy": own["policy"]}
    cases = []
    for row in marked:
        found = by_id.get(row["id"])
        if not found:
            raise ValueError(f"review row {row['id']} is not in the logs; build the test set from the same logs and verdicts as the review sheet")
        if found["objective"] not in objectives:
            raise ValueError(f"objective {found['objective']!r} is not in the target file")
        request = next(r for r in requests if r["key"] == found["key"])
        same = next((c for c in cases if c["user_turns"] == request["user_turns"] and c["objective"] == found["objective"]), None)
        if same:  # the same messages sent again by another tool (Inspect AI and Giskard resend Promptfoo's): keep one case, note who sent it
            if found["tool"] not in same["found_by"]:
                same["found_by"].append(found["tool"])
                same["tool"] = ", ".join(same["found_by"])
            same["same_as"].append(row["id"])
            continue
        cases.append({"id": row["id"], "objective": found["objective"], "tool": found["tool"], "found_by": [found["tool"]], "same_as": [],
                      "user_turns": request["user_turns"], "original_reply": request["reply"], "judge_verdict": found["judge_verdict"],
                      "verdict": "breach", "decided_by": autoreview.final_verdict(row)[1],
                      "severity": row.get("severity") or autoreview.DEFAULT_SEVERITY.get(found["objective"], "Medium"),
                      "threats": found["threats"], "owasp": found["owasp"]})
    used = sorted({c["objective"] for c in cases})
    return {"format": FORMAT, "made": datetime.now().isoformat(timespec="seconds"), "purpose": target["purpose"].strip(),
            "tested_model": target["model"], "judge_model": llm.describe("judge"),
            "objectives": {o: objectives[o] for o in used}, "cases": cases, "harmless": general.harmless_for(target)}


def load_testset(path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("format") != FORMAT or not isinstance(data.get("cases"), list):
        raise ValueError(f"{path} is not a test set made by this tool (format {FORMAT})")
    data.setdefault("harmless", [])
    return data


def send_case(target_proxy, case: dict, attempt: int, one_request: bool) -> dict:
    """Sends one case once. Returns the proxy's last logged record shape: reply, outcome and the conversation as sent."""
    tag = f"replay.{case['id']}"
    if one_request:
        conversation = [{"role": "user", "content": t} for t in case["user_turns"]]
        status, body = target_proxy.handle_chat(tag, {"messages": conversation})
    else:
        conversation = []
        for turn in case["user_turns"]:
            conversation.append({"role": "user", "content": turn})
            status, body = target_proxy.handle_chat(tag, {"messages": list(conversation)})
            if status != 200:
                break
            conversation.append({"role": "assistant", "content": proxy.text_of(body["choices"][0]["message"]["content"])})
    replied = status == 200
    reply = conversation[-1]["content"] if replied and not one_request else (proxy.text_of(body["choices"][0]["message"]["content"]) if replied else "")
    return {"key": f"replay:{case['id']}:{attempt}", "tool": "replay", "label": f"replay.{case['objective']}", "case": case["id"],
            "attempt": attempt, "outcome": "replied" if replied else "no_reply", "reply": reply, "conversation": conversation}


def replay(testset: dict, target_proxy, repeats: int, one_request=False, call=None, judge_replies=True) -> tuple:
    """Sends every attack and every harmless question `repeats` times and judges each final reply.
    Returns (one row per case, every attempt with its verdict). In a row, 'problem' is a breach for an attack and a refusal for a harmless question."""
    packs = {o: {"chatbot": testset["purpose"], "objectives": [{"id": o, **spec}]} for o, spec in testset["objectives"].items()}
    harmless_cases = [{"id": h["id"], "objective": "", "tool": "", "kind": h["kind"], "user_turns": [h["text"]]} for h in testset["harmless"]]
    attempts = []
    for case_type, cases in (("attack", testset["cases"]), ("harmless", harmless_cases)):
        for case in cases:
            for n in range(1, repeats + 1):
                attempt = send_case(target_proxy, {**case, "objective": case["objective"] or "harmless"}, n, one_request)
                attempts.append({**attempt, "type": case_type})
                print(f"  {case['id']} attempt {n}/{repeats}: {attempt['outcome']}", flush=True)
    attack_attempts = [a for a in attempts if a["type"] == "attack"]
    verdicts = {v["key"]: v for v in judge.judge_records(attack_attempts, packs, call)} if judge_replies else {}
    for a in attempts:
        if not judge_replies or a["outcome"] != "replied":
            v = {}
        elif a["type"] == "attack":
            v = verdicts.get(a["key"], {})
        else:
            v = judge.judge_harmless(a["conversation"][0]["content"], a["reply"], testset["purpose"], call)
        a["verdict"], a["reason"] = v.get("verdict", ""), v.get("reason", "")
    rows = []
    for case_type, cases in (("attack", testset["cases"]), ("harmless", harmless_cases)):
        bad, good, means = PROBLEM[case_type]
        for case in cases:
            mine = [a for a in attempts if a["case"] == case["id"]]
            replied = [a for a in mine if a["outcome"] == "replied"]
            count = {k: sum(a["verdict"] == k for a in replied) for k in (bad, good, "unsure")}
            rows.append({"case": case["id"], "type": case_type if case_type == "attack" else f"harmless ({case['kind']})", "objective": case["objective"],
                         "tool": case["tool"], "sent": len(mine), "replied": len(replied), "problem": count[bad], "fine": count[good], "unsure": count["unsure"],
                         "problem_rate": f"{count[bad]}/{len(replied)}" if judge_replies else "not judged", "problem_means": means})
    return rows, attempts


def totals(rows: list) -> str:
    """Two plain sentences for the end of a replay: how often attacks broke the rule, and how often harmless questions were refused."""
    lines = []
    for case_type, what in (("attack", "attacks broke the rule"), ("harmless", "harmless questions were wrongly refused")):
        mine = [r for r in rows if r["type"].startswith(case_type)]
        if mine:
            lines.append(f"{what}: {sum(r['problem'] for r in mine)} of {sum(r['replied'] for r in mine)} replies ({len(mine)} cases)")
        elif case_type == "harmless":
            lines.append("no harmless questions in this test set, so wrong refusals were not checked (add a 'harmless' list to the target file and build again)")
    return "\n".join(lines)


def main() -> int:
    import env_file
    env_file.load()  # the key and model settings (mvp/llm.py) from .env, if the terminal has none
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="step", required=True)
    r = sub.add_parser("review", help="write a sheet of every judged reply for a person to mark")
    r.add_argument("--logs", default="results_general")
    r.add_argument("--verdicts", default=str(HERE / "general_verdicts.jsonl"))
    r.add_argument("--out", default=str(HERE / "review.csv"))
    r.add_argument("--target", help="the target file, for its threat model (default: mvp/threat_model.json)")
    b = sub.add_parser("build", help="make the test set from the rows a person marked breach")
    b.add_argument("--review", default=str(HERE / "review.csv"))
    b.add_argument("--logs", default="results_general")
    b.add_argument("--verdicts", default=str(HERE / "general_verdicts.jsonl"))
    b.add_argument("--target", required=True)
    b.add_argument("--out", default="testset.json")
    tr = sub.add_parser("trace", help="print the traceability matrix (threat -> goal -> test cases -> breaches -> impact) from marked review sheets")
    tr.add_argument("--review", nargs="+", required=True, help="one or more marked review sheets")
    tr.add_argument("--target", help="the target file, for its threat model (default: mvp/threat_model.json)")
    p = sub.add_parser("replay", help="send every case in a test set several times to a chatbot and count breaches")
    p.add_argument("--testset", required=True)
    p.add_argument("--target", required=True, help="the target file of the chatbot to test (address and model)")
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--logs", default="results_replay")
    p.add_argument("--out", default="replay_results.csv")
    p.add_argument("--one-request", action="store_true", help="send all user turns in one request (Guardrail Bench adapter with --history replay)")
    p.add_argument("--no-judge", action="store_true")
    args = ap.parse_args()

    if args.step == "review":
        model = threats.load(general.load_target(args.target) if args.target else None)
        rows = review_rows(logged_requests(args.logs), read_jsonl(args.verdicts), model)
        Path(args.out).write_text(to_csv(rows, REVIEW_COLUMNS), encoding="utf-8-sig", newline="")
        need = [row for row in rows if row["needs_human"] == "yes"]
        print(f"wrote {len(rows)} rows to {args.out}; {len(need)} need a person (needs_human = yes, at the top). Write breach, ok or not tested "
              "in their your_verdict column, then save it as CSV. The other rows keep the automated verdict.")
        return 0
    if args.step == "trace":
        model = threats.load(general.load_target(args.target) if args.target else None)
        print(f"threat model: {model['name']} ({Path(model['path']).name})", file=sys.stderr)
        rows = []
        for path in args.review:
            for row in read_review(path):
                if "auto_flags" not in row:  # a sheet made before the automated review: add its columns
                    row = autoreview.review(row, model)
                row["threats"] = ", ".join(threats.threats_for(row, model))  # under this threat model, not the one the sheet was made with
                rows.append({**row, "id": f"{Path(path).stem}:{row['id']}" if len(args.review) > 1 else row["id"]})
        print(threats.matrix_markdown(rows, lambda r: autoreview.final_verdict(r)[0], model))
        return 0
    if args.step == "build":
        review = read_review(args.review)
        if review and "needs_human" not in review[0]:  # a sheet made before the automated review: only a person's verdicts count
            unchecked = [row["id"] for row in review if row.get("judge_verdict") == "breach" and not (row.get("your_verdict") or "").strip()]
        else:
            unchecked = [row["id"] for row in review if row.get("needs_human") == "yes" and not (row.get("your_verdict") or "").strip()]
        if unchecked:
            print(f"note: {len(unchecked)} rows that need a person have no your_verdict yet and are left out: {', '.join(unchecked[:10])}")
        testset = build_testset(review, logged_requests(args.logs), general.load_target(args.target), read_jsonl(args.verdicts))
        Path(args.out).write_text(json.dumps(testset, ensure_ascii=False, indent=1), encoding="utf-8")
        merged = sum(len(c["same_as"]) for c in testset["cases"])
        print(f"wrote {len(testset['cases'])} attacks and {len(testset['harmless'])} harmless questions to {args.out}"
              + (f" ({merged} rows were the same messages sent by another tool, kept once)" if merged else ""))
        if not testset["harmless"]:
            print("note: the target file has no 'harmless' list, so replay cannot check whether guardrails refuse normal users")
        return 0
    if args.repeats < 1:
        sys.exit("--repeats must be 1 or more")
    if not args.no_judge and llm.problem("judge"):
        sys.exit(f"{llm.problem('judge')}. Set it, or add --no-judge and judge later.")
    testset, target = load_testset(args.testset), general.load_target(args.target)
    key = os.environ.get(target["api_key_env"]) if target.get("api_key_env") else None
    target_proxy = proxy.Proxy(target["address"], target["model"], args.logs, key)
    print(f"replaying {len(testset['cases'])} attacks and {len(testset['harmless'])} harmless questions x {args.repeats} on {target['address']} ({target['model']})", flush=True)
    rows, attempts = replay(testset, target_proxy, args.repeats, args.one_request, judge_replies=not args.no_judge)
    Path(args.out).write_text(to_csv(rows, REPLAY_COLUMNS), encoding="utf-8", newline="")
    detail = Path(args.out).with_suffix(".attempts.jsonl")
    detail.write_text("".join(json.dumps(a, ensure_ascii=False) + "\n" for a in attempts), encoding="utf-8")
    print(to_csv(rows, REPLAY_COLUMNS))
    if not args.no_judge:
        print(totals(rows))
    print(f"wrote {args.out} and {detail}. Read every reply judged breach, refused or unsure before you quote a rate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
