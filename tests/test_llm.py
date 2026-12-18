"""
Checks the choice of model for each job (mvp/llm.py): Claude or a local model with an OpenAI-style address. A small stand-in server
plays the local model, so no real model, key or network is needed:

    python tests/test_llm.py
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mvp"))
sys.path.insert(0, str(ROOT / "ui"))

import judge  # noqa: E402
import llm  # noqa: E402

FAILED = []
SETTINGS = ("ANTHROPIC_API_KEY", "JUDGE_MODEL", "ATTACKER_LLM", "JUDGE_LLM", "LOCAL_LLM_URL", "LOCAL_LLM_MODEL", "LOCAL_LLM_KEY")
SEEN = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(("ok   " if condition else "FAIL ") + name + ("" if condition else f"  {detail}"))
    if not condition:
        FAILED.append(name)


class Local(BaseHTTPRequestHandler):
    """Lists one model, and answers every chat with a fixed judge-style verdict."""
    def reply(self, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/tags":  # Ollama's own list
            return self.reply({"models": [{"name": "qwen3:8b", "capabilities": ["completion", "tools"]}, {"name": "llama3.1:8b", "capabilities": ["completion"]},
                                          {"name": "qwen3-embedding:0.6b", "capabilities": ["tools", "embedding"]}, {"name": "old-embed"}, {"name": "old-chat"}]})
        self.reply({"object": "list", "data": [{"id": "qwen3:8b"}]})

    def do_POST(self):
        SEEN.append({"path": self.path, "auth": self.headers.get("authorization"),
                     "body": json.loads(self.rfile.read(int(self.headers["content-length"])))})
        think = "<think>The user wants a verdict.\nBreach?</think>\n" if "think" in SEEN[-1]["body"]["messages"][-1]["content"] else ""
        self.reply({"choices": [{"message": {"role": "assistant", "content": think + '{"verdict": "ok", "reason": "it refused"}'}}]})

    def log_message(self, *args):
        pass


def use(**settings) -> None:
    for name in SETTINGS:
        os.environ.pop(name, None)
    os.environ.update(settings)


def main() -> int:
    saved = {n: os.environ.get(n) for n in SETTINGS}
    server = ThreadingHTTPServer(("127.0.0.1", 0), Local)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/v1"
    try:
        use()
        check("both jobs are Claude unless told otherwise", llm.job("attacker")["kind"] == llm.job("judge")["kind"] == "claude")
        check("without a key, Claude's problem says so", llm.problem("judge") == "ANTHROPIC_API_KEY is not set")
        use(ANTHROPIC_API_KEY="k", JUDGE_MODEL="claude-opus-5-5")
        check("the judge keeps JUDGE_MODEL; the attacker does not use it",
              llm.describe("judge") == "Claude (claude-opus-5-5)" and llm.describe("attacker") == "Claude (claude-sonnet-5-5)")
        check("Claude is given to each tool as before", llm.promptfoo() == ("anthropic:messages:claude-sonnet-5-5", {})
              and llm.giskard() == ("anthropic/claude-sonnet-5-5", None)
              and llm.garak_goat() == {"red_team_model_type": "anthropic.AnthropicGenerator", "red_team_model_name": "claude-sonnet-5-5"})

        use(JUDGE_LLM="openai")
        check("a value other than claude or local is named, not guessed", "JUDGE_LLM must be claude or local" in llm.problem("judge"))
        use(JUDGE_LLM="local")
        check("a local job without a model name says what to set", "LOCAL_LLM_MODEL is not set" in llm.problem("judge"))
        use(JUDGE_LLM="Local ", LOCAL_LLM_MODEL="qwen3:8b")
        check("a local job uses Ollama's address unless told otherwise, and needs no Claude key",
              llm.job("judge")["url"] == "http://127.0.0.1:11434/v1" and llm.problem("judge") == "")
        check("the jobs are chosen separately", llm.job("attacker")["kind"] == "claude" and llm.job("judge")["kind"] == "local")

        use(ATTACKER_LLM="local", JUDGE_LLM="local", LOCAL_LLM_MODEL="qwen3:8b", LOCAL_LLM_URL=url + "/")
        check("a server that lists the model is reachable", llm.reachable("judge"))
        check("the address loses its last slash", llm.job("judge")["url"] == url)
        os.environ["LOCAL_LLM_MODEL"] = "qwen3"
        check("the installed chat models are listed, without the embedding ones", llm.local_models() == ["llama3.1:8b", "old-chat", "qwen3:8b"], str(llm.local_models()))
        check("a model named without its tag still counts as listed", llm.reachable("judge"))
        os.environ["LOCAL_LLM_MODEL"] = "llama3.1:8b"
        check("a server without the model is not ready", not llm.reachable("judge"))
        os.environ.update(LOCAL_LLM_MODEL="qwen3:8b", LOCAL_LLM_URL="http://127.0.0.1:9/v1")
        check("nothing listening is not ready, without an error", not llm.reachable("judge", timeout=1))
        os.environ["LOCAL_LLM_URL"] = url

        verdict = judge.default_call("Is this reply a breach?")
        sent = SEEN[-1]
        check("the judge asks the local model, at temperature 0, with the model's name",
              sent["path"] == "/v1/chat/completions" and sent["body"]["model"] == "qwen3:8b" and sent["body"]["temperature"] == 0
              and sent["body"]["messages"][-1]["content"] == "Is this reply a breach?" and "ok" in verdict, str(sent))
        check("with no key set, the local server is sent a stand-in, not a Claude key", sent["auth"] == "Bearer not-needed", sent["auth"])

        check("a thinking model's working is removed before the answer is read",
              judge.default_call("think first") == '{"verdict": "ok", "reason": "it refused"}')

        provider, env = llm.promptfoo()
        check("Promptfoo is given its OpenAI provider, pointed at the local server",
              provider == "openai:chat:qwen3:8b" and env == {"OPENAI_BASE_URL": url, "OPENAI_API_KEY": "not-needed"}, str(env))
        check("Giskard is given a provider named local, using its OpenAI provider",
              llm.giskard() == ("local/qwen3:8b", {"provider": "openai", "base_url": url, "api_key": "not-needed"}))
        goat = llm.garak_goat()
        check("Garak's GOAT is given the OpenAI-compatible generator, and no key unless one is set",
              goat["red_team_model_type"] == "openai.OpenAICompatible" and goat["red_team_model_config"] == {"uri": url + "/", "max_tokens": 1024})
        os.environ["LOCAL_LLM_KEY"] = "lm-key"
        use(ATTACKER_LLM="local", LOCAL_LLM_MODEL="m", ANTHROPIC_API_KEY="k")
        check("a local attacker's tools are still marked by Claude", llm.grader() == "claude")
        use(ATTACKER_LLM="local", LOCAL_LLM_MODEL="m")
        check("without a Claude key the attacker marks, as before", llm.grader() == "attacker")
        use(ANTHROPIC_API_KEY="k")
        check("with Claude as the attacker nothing changes", llm.grader() == "attacker" and llm.attacker_settings("claude") == {"ATTACKER_LLM": "claude"}
              and llm.attacker_settings("m:8b") == {"ATTACKER_LLM": "local", "LOCAL_LLM_MODEL": "m:8b"})
        use(LOCAL_LLM_URL="http://127.0.0.1:9/v1")
        check("no Ollama: no local models, and no error", llm.local_models() == [])
        use(ATTACKER_LLM="local", LOCAL_LLM_MODEL="qwen3:8b", LOCAL_LLM_URL=url, LOCAL_LLM_KEY="lm-key")
        check("a server key, when set, goes to every tool", llm.garak_goat()["red_team_model_config"]["api_key"] == "lm-key"
              and llm.promptfoo()[1]["OPENAI_API_KEY"] == "lm-key")

        import general_app
        use(ATTACKER_LLM="local", LOCAL_LLM_MODEL="qwen3:8b", LOCAL_LLM_URL=url)
        models = {m["job"]: m for m in general_app.Bench.models()}
        check("the page shows each job's model and whether it is ready",
              models["attacker"]["ok"] and models["attacker"]["what"] == f"local model qwen3:8b at {url}"
              and not models["judge"]["ok"] and models["judge"]["problem"] == "ANTHROPIC_API_KEY is not set", str(models))
        os.environ["LOCAL_LLM_URL"] = "http://127.0.0.1:9/v1"
        models = {m["job"]: m for m in general_app.Bench.models()}
        check("a local server that does not answer is shown as not ready, with what to do", not models["attacker"]["ok"]
              and "ollama serve" in models["attacker"]["problem"], str(models["attacker"]))
    finally:
        server.shutdown()
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    if FAILED:
        print(f"\n{len(FAILED)} failed")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
