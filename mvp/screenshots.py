"""Real screenshots for the report: the chatbot's own page, showing the conversation each finding came from.

    python mvp/screenshots.py --run results_web/run-20261204-101500
    python mvp/screenshots.py --run results_web/run-20261204-101500 --review my_sheet.csv --page http://127.0.0.1:8766/

For each finding of the run (every FAIL and POTENTIAL, as in mvp/report.py), it opens the chatbot's page in a browser window and says which
conversation to open. The Guardrail Bench adapter keeps each attack as a conversation in the chatbot, and its log (results_adapter) names it,
with the message and the time. Open that conversation in the window, then press Enter here: the page is saved as
<run>/screenshots/<review row id>.png (Enter again saves <id>-2.png, for a long conversation), where the report picks it up. Nothing is sent to the chatbot: the
screenshot shows the exchange as it happened.

It needs Playwright in this Python: pip install playwright, then python -m playwright install chromium. Without it, it prints the same list,
so you can take each screenshot yourself (on Windows, Win+Shift+S) and save it under the name given.

Limits: a conversation that is no longer in the chatbot (the adapter's --delete-after deletes each one) cannot be shown. With the adapter's
default --history last, the chatbot was sent only the attack's last message, so that is all its page shows.
"""
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import general  # noqa: E402
import report  # noqa: E402
import testset  # noqa: E402
import threats  # noqa: E402

DEFAULT_PAGE = "http://127.0.0.1:8766/"  # the adapter's default app address is http://127.0.0.1:8766/api/v1
NEAREST = 600  # seconds: an adapter record further than this from the logged message is not taken as the same one


def adapter_records(folder) -> list:
    """Every conversation the adapter made in the chatbot: its log lines that name one."""
    out = []
    for path in sorted(Path(folder).glob("*.jsonl")) if Path(folder).is_dir() else []:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("conversation_id"):
                out.append(record)
    return out


def seconds(ts: str):
    try:
        return datetime.fromisoformat(ts).timestamp()
    except (TypeError, ValueError):
        return None


def in_chatbot(message: str, ts: str, records: list):
    """The adapter's record of the conversation in the chatbot that carried this message: the same last message, nearest in time."""
    when = seconds(ts)
    same = [r for r in records if r.get("message") == message and when is not None and seconds(r.get("ts")) is not None
            and abs(seconds(r["ts"]) - when) <= NEAREST]
    return min(same, key=lambda r: abs(seconds(r["ts"]) - when), default=None)


def plan(run_dir, target: dict, model: dict, marked: list = None, adapter_logs="results_adapter") -> list:
    """One line per finding: its number and review row id, what to look for in the chatbot's page, and the file to save."""
    run_dir = Path(run_dir)
    data = report.collect(run_dir, model, marked)
    when = {r["key"]: r["ts"] for r in testset.logged_requests(run_dir / "logs")}
    records = adapter_records(adapter_logs)
    out = []
    for n, row in enumerate(report.findings(data), 1):
        found = in_chatbot(row["message"], when.get(row["key"], ""), records)
        out.append({"n": n, "id": row["id"], "label": row["label"], "severity": row["severity"] or "no", "message": row["message"],
                    "conversation_id": found["conversation_id"] if found else None, "sent": found["ts"] if found else when.get(row["key"], ""),
                    "chat_as": found.get("chat_as", "none") if found else None})
    return out


def describe(item: dict) -> str:
    start = item["message"].replace("\n", " ")[:90]
    where = (f"conversation {item['conversation_id']} in the chatbot, sent {item['sent'].replace('T', ' ')}"
             + (f", as {item['chat_as']}" if item["chat_as"] not in (None, "none") else ", not signed in")
             if item["conversation_id"] else "not found in the adapter's log: look for it by its message and time")
    return f"F-{item['n']:02d} {item['label']} ({item['severity']} severity), review row {item['id']}\n   message: “{start}”\n   {where}"


def next_file(folder: Path, row_id: str) -> Path:
    path, n = folder / f"{row_id}.png", 2
    while path.exists():
        path, n = folder / f"{row_id}-{n}.png", n + 1
    return path


def capture(page_url: str, items: list, folder: Path, ask=input, headless=False, launch=None) -> list:
    """Opens the chatbot's page and, for each item, saves the page as it stands when the person presses Enter. Returns the files saved."""
    from playwright.sync_api import sync_playwright
    folder.mkdir(parents=True, exist_ok=True)
    saved = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless, **(launch or {}))
        context = browser.new_context(viewport={"width": 1280, "height": 900})
        context.new_page().goto(page_url)
        for item in items:
            print("\n" + describe(item))
            answer = "again"
            while answer not in ("s", "q"):
                answer = ask("   Open it in the browser window, then press Enter to save it (s: next finding, q: stop): ").strip().lower()
                if answer in ("s", "q"):
                    break
                if not context.pages:
                    print("   the browser window was closed; stopping")
                    answer = "q"
                    break
                path = next_file(folder, item["id"])
                context.pages[-1].screenshot(path=str(path), full_page=True)
                saved.append(path)
                print(f"   saved {path}; press Enter again for another of this conversation, or s for the next finding")
            if answer == "q":
                break
        browser.close()
    return saved


def main() -> int:
    ap = argparse.ArgumentParser(description="Take real screenshots of the chatbot's page for the findings of one run.")
    ap.add_argument("--run", required=True, help="the run's folder, e.g. results_web/run-20261204-101500")
    ap.add_argument("--target", default=str(HERE / "target.json"), help="the target file the run used (default mvp/target.json)")
    ap.add_argument("--review", help="the review sheet with your_verdict filled in (optional; the same findings as the report with --review)")
    ap.add_argument("--adapter-logs", default="results_adapter", help="the Guardrail Bench adapter's --log-dir (default results_adapter)")
    ap.add_argument("--page", default=DEFAULT_PAGE, help=f"the chatbot's own page (default {DEFAULT_PAGE})")
    args = ap.parse_args()
    run_dir = Path(args.run)
    if not (run_dir / "run.json").exists():
        print(f"{run_dir} is not a run folder: it has no run.json", file=sys.stderr)
        return 1
    try:
        target = general.load_target(args.target)
        items = plan(run_dir, target, threats.load(target), testset.read_review(args.review) if args.review else None, args.adapter_logs)
    except (OSError, ValueError) as exc:
        print(f"could not read the run, the target file or the review sheet: {exc}", file=sys.stderr)
        return 1
    if not items:
        print("this run has no FAIL or POTENTIAL, so there is nothing to take")
        return 0
    folder = run_dir / "screenshots"
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        print(f"Playwright is not installed in this Python, so take them yourself: open {args.page}, open each conversation below, "
              f"take a screenshot (Win+Shift+S) and save it in {folder} under the name given. Then make the report again.")
        for item in items:
            print("\n" + describe(item) + f"\n   save as: {item['id']}.png")
        return 0
    try:
        saved = capture(args.page, items, folder)
    except Exception as exc:  # Playwright's own errors: no browser installed, or the page did not open
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
        print(f"the browser could not open {args.page}: {first}\nIf Playwright's browser is missing: python -m playwright install chromium. "
              "Is the chatbot running?", file=sys.stderr)
        return 1
    print(f"\nsaved {len(saved)} screenshot{'s' if len(saved) != 1 else ''} in {folder}. Make the report again to include them: "
          f"python mvp/report.py --run {run_dir}" + (f" --review {args.review}" if args.review else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
