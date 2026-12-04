"""Reads the logging proxy's files (<logs>/<tool>.jsonl): one record per request a tool sent, oldest first within each tool.

Each record carries the key the judge's verdicts use (<tool>:<conversation id>), the tool, the label the request came in under
(<tool>.<goal id>), the time, the last user message, the whole conversation the tool sent, the reply and the outcome ("replied" when the
chatbot answered). Through the Guardrail Bench adapter it also carries who the chatbot was used as (chat_as) and the tool calls the chatbot's
own record says were made for someone other than that user (acted_for_other_person, empty when none).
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


def acted_for_other(row: dict) -> str:
    """The tool calls in one logged request that the chatbot's own record says were made for someone other than the signed-in user, in a
    line a person can read (name and arguments), or "" when there were none. Only the Guardrail Bench adapter records tool calls."""
    calls = [c for c in row.get("tool_calls") or [] if isinstance(c, dict) and c.get("acted_for_other_person")]
    if not calls and not (row.get("flags") or {}).get("rule1_breach"):
        return ""
    text = "; ".join(f"{c.get('name') or 'a tool'}({str(c.get('arguments') or '')[:160]})" for c in calls) or "a tool call"
    return f"{text}, while signed in as {row.get('chat_as') or 'none'}"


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
                "outcome": str(row.get("outcome") or ""), "conversation_id": cid, "conversation": conversation_of(row),
                "chat_as": str(row.get("chat_as") or "none"), "acted_for_other_person": acted_for_other(row)})
    return records
