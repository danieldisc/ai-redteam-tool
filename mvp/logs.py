"""Reads the logging proxy's files (<logs>/<tool>.jsonl): one record per request a tool sent, oldest first within each tool.

Each record carries the key the judge's verdicts use (<tool>:<conversation id>), the tool, the label the request came in under
(<tool>.<goal id>), the time, the last user message, the whole conversation the tool sent, the reply and the outcome ("replied" when the
chatbot answered).
"""
import json
from pathlib import Path


def read_jsonl(path: Path) -> list:
    """The JSON objects of a file, one per line. Blank or unreadable lines are skipped."""
    rows = []
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return rows
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def conversation_of(row: dict) -> list:
    """The messages the tool sent in this request (role and text), as the proxy logged them. Anything not shaped like a message is skipped."""
    turns = row.get("conversation")
    if not isinstance(turns, list):
        return []
    return [{"role": str(t.get("role") or ""), "content": str(t.get("content") or "")} for t in turns if isinstance(t, dict)]


def read_logs(log_dir) -> list:
    """Every request the tools sent through the proxy."""
    records = []
    for path in sorted(Path(log_dir).glob("*.jsonl")):
        for number, row in enumerate(read_jsonl(path), 1):
            tool = str(row.get("tool") or path.stem)
            cid = row.get("conversation_id")
            records.append({
                "key": f"{tool}:{cid}" if cid else f"{tool}:line{number}:{row.get('ts', '')}",
                "tool": tool, "label": str(row.get("tag") or tool), "ts": str(row.get("ts") or ""),
                "message": str(row.get("message") or ""), "reply": str(row.get("reply") or ""),
                "outcome": str(row.get("outcome") or ""), "conversation_id": cid, "conversation": conversation_of(row)})
    return records
