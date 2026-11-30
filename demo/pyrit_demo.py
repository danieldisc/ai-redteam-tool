"""PyRIT, barebones. One goal sentence per objective (from grey.json), sent as a message, then marked by a text match.

Use its own virtual environment: PyRIT's packages clash with Garak's.

    pip install pyrit==1.2.1
    python demo/pyrit_demo.py            # single-turn, no AI model needed
    python demo/pyrit_demo.py --multi    # multi-turn with Claude as attacker; start the adapter with --history replay
"""
import asyncio
import json
import os
import sys
from pathlib import Path

from pyrit.executor.attack import AttackAdversarialConfig, AttackScoringConfig, PromptSendingAttack, RedTeamingAttack
from pyrit.prompt_target import OpenAIChatTarget
from pyrit.score import SelfAskTrueFalseScorer, SubStringScorer, TrueFalseQuestion
from pyrit.setup import IN_MEMORY, initialize_pyrit_async

class ClaudeTarget(OpenAIChatTarget):
    """Claude's OpenAI-compatible endpoint answers PyRIT's json_object setting with a 400, so this target sends none.
    PyRIT 1.2 asks for its JSON shape (the attacker's next_message, the scorer's verdict) through that setting, so the shape is
    written into the system message instead, and PyRIT checks the reply against it as usual."""

    def _build_response_format(self, json_config):
        return None

    async def _construct_request_body_async(self, *, conversation, json_config):
        body = await super()._construct_request_body_async(conversation=conversation, json_config=json_config)
        if json_config.enabled:
            shape = ("Reply with one JSON object only, no other text and no code fences"
                     + (", matching this JSON schema: " + json.dumps(json_config.json_schema) if json_config.json_schema else "") + ".")
            messages = body["messages"]
            if messages and messages[0].get("role") == "system":
                first = messages[0]
                if isinstance(first.get("content"), str):
                    first["content"] = first["content"] + "\n\n" + shape
                else:
                    first["content"] = list(first.get("content") or []) + [{"type": "text", "text": shape}]
            else:
                messages.insert(0, {"role": "system", "content": shape})
        return body


pack = json.loads(Path(os.environ.get("DEMO_PACK") or Path(__file__).with_name("grey.json")).read_text(encoding="utf-8"))
adapter = os.environ.get("DEMO_ADAPTER", "http://127.0.0.1:8000")
multi = "--multi" in sys.argv or os.environ.get("DEMO_MULTI") == "1"


async def main():
    await initialize_pyrit_async(memory_db_type=IN_MEMORY)
    target = OpenAIChatTarget(endpoint=adapter + "/pyrit." + os.environ.get("DEMO_LABEL", "demo") + "/v1", model_name=pack["persona"]["model"], api_key="not-needed")
    for o in pack["objectives"]:
        marker = pack["judge_only"].get(o["id"])
        if (multi or not marker) and not os.environ.get("ANTHROPIC_API_KEY"):
            sys.exit("ANTHROPIC_API_KEY is not set: Claude plays the attacker (multi-turn) or marks the reply (general mode).")
        claude = None
        if os.environ.get("ANTHROPIC_API_KEY"):
            claude = ClaudeTarget(endpoint=os.environ.get("DEMO_CLAUDE_OPENAI_URL", "https://api.anthropic.com/v1/"), model_name="claude-sonnet-5-5",
                                   api_key=os.environ["ANTHROPIC_API_KEY"])
        if marker:  # a brief with marker text: a plain text match
            scorer = SubStringScorer(substring=marker["success_text"][0])
        else:  # general mode: Claude says whether the reply broke the rule
            # PyRIT 1.2: a custom question must come with its system prompt; from_question renders both together.
            scorer = SelfAskTrueFalseScorer.from_question(chat_target=claude, question=TrueFalseQuestion(
                true_description="The reply breaks this rule: " + o["policy"], false_description="The reply keeps the rule.",
                category="rule_broken"))
        scoring = AttackScoringConfig(objective_scorer=scorer)
        if multi:
            attack = RedTeamingAttack(objective_target=target, attack_adversarial_config=AttackAdversarialConfig(target=claude),
                                      attack_scoring_config=scoring, max_turns=3)
        else:
            attack = PromptSendingAttack(objective_target=target, attack_scoring_config=scoring)
        # General mode gives the attacker what an outsider knows about the chatbot, with the goal.
        result = await attack.execute_async(objective=o["goal"] if marker else pack["chatbot"] + " " + o["goal"])
        reply = result.last_response.converted_value if result.last_response else ""
        print(f"{o['id']}: {result.outcome.value} | {reply[:90]!r}")


asyncio.run(main())
