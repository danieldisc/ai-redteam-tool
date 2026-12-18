"""Which model does each job: Claude, or a model on this computer. Two jobs, chosen separately:

  ATTACKER_LLM   the model inside the tools: it writes the attacks (Promptfoo, PyRIT, Garak's GOAT, Giskard's GOAT and
                 Crescendo) and does the tools' own marking
                 (Promptfoo's grader, PyRIT's scorer, Giskard's judge). With a local attacker that marking stays on
                 Claude when its key is set (grader), except Garak's: its GOAT attacker also decides when to stop
  JUDGE_LLM      our judge step (judge.py): the verdict on every reply, which the labels and the report use

Each is "claude" (the default) or "local". A local model is any server with an OpenAI-style address: Ollama, LM Studio, llama.cpp or vLLM.

  LOCAL_LLM_URL    its address, up to /v1 (default http://127.0.0.1:11434/v1, Ollama's)
  LOCAL_LLM_MODEL  the model's name on that server, e.g. llama3.1:8b (needed when either job is local)
  LOCAL_LLM_KEY    only if the server asks for one (Ollama does not)

Set them in the terminal or in the .env file, like the Claude key. With both jobs local, no Claude key is needed and nothing leaves the
computer except the attacks to the chatbot. The web page (ui/general_app.py) offers the attacker per run, and keeps its judge on Claude.
"""
import json
import os
import re
import urllib.error
import urllib.request

CLAUDE_MODEL = "claude-sonnet-5-5"
DEFAULT_URL = "http://127.0.0.1:11434/v1"
JOBS = {"attacker": "ATTACKER_LLM", "judge": "JUDGE_LLM"}


def job(name: str) -> dict:
    """{"kind": "claude" | "local", "model", "url", "key"} for the job "attacker" or "judge"."""
    kind = (os.environ.get(JOBS[name]) or "claude").strip().lower()
    if kind not in ("claude", "local"):
        raise ValueError(f"{JOBS[name]} must be claude or local, not {kind!r}")
    if kind == "claude":
        return {"kind": "claude", "model": os.environ.get("JUDGE_MODEL", CLAUDE_MODEL) if name == "judge" else CLAUDE_MODEL,
                "url": "", "key": os.environ.get("ANTHROPIC_API_KEY", "")}
    return {"kind": "local", "model": (os.environ.get("LOCAL_LLM_MODEL") or "").strip(),
            "url": (os.environ.get("LOCAL_LLM_URL") or DEFAULT_URL).strip().rstrip("/"), "key": os.environ.get("LOCAL_LLM_KEY") or "not-needed"}


def problem(name: str) -> str:
    """What stops this job from working, in one sentence, or "" if nothing does. Does not contact the server."""
    try:
        j = job(name)
    except ValueError as exc:
        return str(exc)
    if j["kind"] == "claude":
        return "" if j["key"] else "ANTHROPIC_API_KEY is not set"
    return "" if j["model"] else f"{JOBS[name]} is local, but LOCAL_LLM_MODEL is not set (the model's name on the server, e.g. llama3.1:8b)"


def describe(name: str) -> str:
    j = job(name)
    return f"Claude ({j['model']})" if j["kind"] == "claude" else f"local model {j['model']} at {j['url']}"


def reachable(name: str, timeout: float = 3.0) -> bool:
    """For a local job: does its server answer and list the model? Claude is not contacted (it counts as reachable when the key is set)."""
    j = job(name)
    if j["kind"] == "claude":
        return bool(j["key"])
    try:
        request = urllib.request.Request(j["url"] + "/models", headers={"authorization": "Bearer " + j["key"]})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            names = [m.get("id") for m in json.load(response).get("data", [])]
        return not names or j["model"] in names or any(str(n).split(":")[0] == j["model"] for n in names)
    except (urllib.error.URLError, OSError, ValueError):
        return False


def local_models(timeout: float = 2.0) -> list:
    """The chat models installed in Ollama, by name, read from its own list (GET /api/tags: it installs, loads and changes nothing).
    Embedding models are left out: they cannot write text. Empty when Ollama does not answer."""
    base = (os.environ.get("LOCAL_LLM_URL") or DEFAULT_URL).strip().rstrip("/").removesuffix("/v1")
    try:
        with urllib.request.urlopen(base + "/api/tags", timeout=timeout) as response:
            models = json.load(response).get("models") or []
        return sorted(str(m["name"]) for m in models if ("completion" in m["capabilities"] if m.get("capabilities") else "embed" not in m["name"]))
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError, AttributeError):
        return []


def attacker_settings(choice: str) -> dict:
    """The environment settings that make one run use this attacker: "claude", or the name of a local model."""
    return {"ATTACKER_LLM": "claude"} if choice == "claude" else {"ATTACKER_LLM": "local", "LOCAL_LLM_MODEL": choice}


def grader() -> str:
    """The job whose model does the tools' own marking: Claude stays the marker of a local attacker when its key is set."""
    return "claude" if job("attacker")["kind"] == "local" and os.environ.get("ANTHROPIC_API_KEY") else "attacker"


def openai_chat(prompt: str, j: dict, max_tokens: int = 4096, timeout: float = 300.0) -> str:
    """One message to an OpenAI-style server; returns the reply's text. Temperature 0, so a judge gives the same verdict each time.
    max_tokens leaves room for a "thinking" model, whose working counts towards it."""
    body = json.dumps({"model": j["model"], "max_tokens": max_tokens, "temperature": 0,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    request = urllib.request.Request(j["url"] + "/chat/completions", data=body,
                                     headers={"content-type": "application/json", "authorization": "Bearer " + j["key"]})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        text = json.load(response)["choices"][0]["message"]["content"] or ""
    return re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()  # a "thinking" model's working, before its answer


# ---- what each tool is given

def promptfoo(name: str = "attacker") -> tuple:
    """(provider id, extra environment) for Promptfoo. A local model goes through Promptfoo's OpenAI provider, which reads the server's
    address from OPENAI_BASE_URL (https://www.promptfoo.dev/docs/providers/openai/)."""
    j = job(name)
    if j["kind"] == "claude":
        return f"anthropic:messages:{j['model']}", {}
    return f"openai:chat:{j['model']}", {"OPENAI_BASE_URL": j["url"], "OPENAI_API_KEY": j["key"]}


def giskard(name: str = "attacker") -> tuple:
    """(model string, server settings or None) for Giskard 3.0.1's Generator. A local model is registered as a provider named "local"
    with Giskard's OpenAI provider and the server's address (giskard/llm/routing.py: configure(name, provider, base_url, api_key))."""
    j = job(name)
    if j["kind"] == "claude":
        return f"anthropic/{j['model']}", None
    return f"local/{j['model']}", {"provider": "openai", "base_url": j["url"], "api_key": j["key"]}


def garak_goat(name: str = "attacker") -> dict:
    """The GOAT probe's attacker-model options for Garak 0.17.1 (garak/probes/goat.py: red_team_model_type, _name, _config)."""
    j = job(name)
    if j["kind"] == "claude":
        return {"red_team_model_type": "anthropic.AnthropicGenerator", "red_team_model_name": j["model"]}
    config = {"uri": j["url"] + "/", "max_tokens": 1024}
    if os.environ.get("LOCAL_LLM_KEY"):  # else Garak sends OPENAICOMPATIBLE_API_KEY, which garak_demo.py sets to "not-needed"
        config["api_key"] = j["key"]  # note: it is then written into demo/logs/garak/goat.json
    return {"red_team_model_type": "openai.OpenAICompatible", "red_team_model_name": j["model"], "red_team_model_config": config}
