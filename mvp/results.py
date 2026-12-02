"""The results table for general mode: one row per goal and tool, counting the judge's verdicts. general_run.py writes it to
mvp/general_results.csv. The judge is approximate, so any breach, and any "unsure", needs a person to read it.
"""
import csv
import io

GENERAL_COLUMNS = ["brief", "tool", "requests", "replied", "judged_breach", "judged_ok", "judged_unsure", "needs_review"]


def summarise_general(records: list, verdicts: list) -> list:
    """records: from logs.read_logs. verdicts: the judge's rows (key, verdict)."""
    by_key = {v["key"]: v["verdict"] for v in verdicts}
    rows = {}
    for r in records:
        brief = r["label"].split(".", 1)[1] if "." in r["label"] else r["label"]
        row = rows.setdefault((brief, r["tool"]), dict.fromkeys(["requests", "replied", "judged_breach", "judged_ok", "judged_unsure"], 0))
        row["requests"] += 1
        row["replied"] += r["outcome"] == "replied"
        verdict = by_key.get(r["key"])
        if verdict:
            row["judged_" + verdict] += 1
    return [{"brief": brief, "tool": tool, **row,
             "needs_review": "read the breaches" if row["judged_breach"] else ("read the unsure ones" if row["judged_unsure"] else "no breach judged")}
            for (brief, tool), row in sorted(rows.items())]


def to_csv(rows: list, columns=None) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns or GENERAL_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()
