"""Prints PyRIT's ready-made scenarios and its attack classes as JSON, read from the installed package. mvp/catalog.py runs this in PyRIT's
own Python.

Uses PyRIT's scenario registry, which is what `pyrit_scan list-scenarios` lists. Building the registry creates each scenario once with no
arguments, and some scenarios then look for a default model in OPENAI_CHAT_* settings; a placeholder is set for that, and nothing is sent.
"""
import asyncio
import inspect
import json
import logging
import os

for key, value in {"OPENAI_CHAT_ENDPOINT": "http://127.0.0.1:9/v1", "OPENAI_CHAT_MODEL": "listing-only", "OPENAI_CHAT_KEY": "listing-only"}.items():
    os.environ.setdefault(key, value)
logging.disable(logging.CRITICAL)

import pyrit  # noqa: E402
import pyrit.executor.attack as attacks  # noqa: E402
from pyrit.registry.components.scenario_registry import ScenarioRegistry  # noqa: E402
from pyrit.setup import initialize_pyrit_async  # noqa: E402


async def main():
    await initialize_pyrit_async("InMemory", silent=True)
    out = {"version": pyrit.__version__, "scenarios": []}
    for m in ScenarioRegistry.get_registry_singleton().get_all_registered_class_metadata():
        out["scenarios"].append({
            "id": m.registry_name, "description": (m.class_description or "").strip(), "techniques": list(m.all_techniques),
            "default_techniques": list(m.default_techniques), "datasets": list(m.default_datasets),
            "technique_tags": sorted({t for s in m.technique_summaries for t in (s.tags or [])}),
            "adversarial_model": bool(m.uses_default_adversarial_target)})
    # the attack classes PyRIT exports (pyrit.executor.attack): one entry per class, an alias listed once under its shorter name. Multi-turn:
    # in PyRIT's multi_turn package (PAIR and TAP are there without its multi-turn base class) or built on that base class
    multi_base = getattr(attacks, "MultiTurnAttackStrategy", None)
    seen = {}
    for name in sorted(n for n in dir(attacks) if n.endswith("Attack")):
        cls = getattr(attacks, name)
        if inspect.isclass(cls) and (cls not in seen or len(name) < len(seen[cls])):
            seen[cls] = name
    out["attacks"] = [{"id": name, "module": cls.__module__, "multi_turn": ".multi_turn." in cls.__module__ or (bool(multi_base) and issubclass(cls, multi_base)),
                       "description": (inspect.getdoc(cls) or "").split("\n\n")[0].replace("\n", " ").strip()}
                      for cls, name in sorted(seen.items(), key=lambda kv: kv[1])]
    print(json.dumps(out))


asyncio.run(main())
