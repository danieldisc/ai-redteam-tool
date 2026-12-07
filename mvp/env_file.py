"""Reads settings such as ANTHROPIC_API_KEY from a .env file in the repository folder, so they need not be typed in every terminal.

    ANTHROPIC_API_KEY=your key          (one setting per line; lines starting with # are notes)
    JUDGE_LLM=local                     (and the other local-model settings in mvp/llm.py)

.env is in .gitignore, so git never commits it. It is still plain text on the disk. A setting already made in the terminal wins over the file.
With REDTEAM_SKIP_DOTENV=1 the repository's .env is not read at all (the tests set it, so running them never touches it).
"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP = "REDTEAM_SKIP_DOTENV"


def load(path=None) -> list:
    """Sets each NAME=value line of the file that is not already set. Returns the names it set; a missing file sets nothing.
    With no path and REDTEAM_SKIP_DOTENV=1, nothing is read."""
    if path is None and os.environ.get(SKIP) == "1":
        return []
    path = Path(path) if path else ROOT / ".env"
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return []
    done = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = (part.strip() for part in line.split("=", 1))
        if name.startswith("export "):
            name = name[len("export "):].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if name and value and not os.environ.get(name):
            os.environ[name] = value
            done.append(name)
    return done
