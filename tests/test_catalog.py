"""
Checks the list of all attacks (mvp/catalog.py, mvp/catalog.json) and the OWASP translation (mvp/owasp.py), without the tools:

    python tests/test_catalog.py

The builder's steps are fed small made-up tool lists; mvp/catalog.json, as built from the pinned tools, is checked against the attacks
the page runs (mvp/own_attacks.py).
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mvp"))

import catalog  # noqa: E402
import owasp  # noqa: E402
import own_attacks  # noqa: E402

FAILED = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(("ok   " if condition else "FAIL ") + name + ("" if condition else f"  {detail}"))
    if not condition:
        FAILED.append(name)


def main() -> int:
    # ---- the OWASP translation
    check("2025 Excessive Agency (LLM06) is 2026 LLM03", owasp.translate(["LLM06"], "2025") == (["LLM03"], True))
    check("2025 System Prompt Leakage maps to Hidden Context Exposure, marked approximate", owasp.translate(["LLM07"], "2025") == (["LLM08"], False))
    check("2023 Insecure Output Handling (LLM02) is 2026 LLM10", owasp.translate(["LLM02"], "2023") == (["LLM10"], True))
    check("2023 Model Theft has no 2026 entry", owasp.translate(["LLM10"], "2023") == ([], False))
    check("several IDs are translated and sorted", owasp.translate(["LLM06", "LLM01"], "2023") == (["LLM01", "LLM02"], True))
    check("every old ID of both editions is covered", all(set(t) == {f"LLM{i:02d}" for i in range(1, 11)} for t in owasp.EDITIONS.values()))

    # ---- the builder, on made-up lists
    pf_plugin = next(iter(own_attacks.PROMPTFOO_PLUGINS))
    pf = {"OWASP_LLM_TOP_10_MAPPING": {"owasp:llm:01": {"plugins": ["hijacking"], "strategies": ["crescendo"]},
                                       "owasp:llm:07": {"plugins": ["prompt-extraction"], "strategies": []}},
          "REMOTE_ONLY_PLUGIN_IDS": ["remote-one"], "UNALIGNED_PROVIDER_HARM_PLUGINS": [], "BIAS_PLUGINS": [], "pluginDescriptions": {},
          "subCategoryDescriptions": {}, "ALL_PLUGINS": [pf_plugin, "prompt-extraction", "remote-one", "local-one"],
          "ALL_STRATEGIES": ["crescendo", "goat", "mischievous-user", "base64", "default"],
          "MULTI_TURN_STRATEGIES": ["crescendo", "goat", "mischievous-user"]}
    got = {e["id"]: e for e in catalog.promptfoo_entries(pf)}
    check("Promptfoo's sub-plugins link to a page that exists: their own under another name, or their category's (no page has a colon)",
          own_attacks.doc_url("promptfoo", "harmful:hate").endswith("/plugins/harmful/") and own_attacks.doc_kind("promptfoo", "harmful:hate") == "category"
          and own_attacks.doc_url("promptfoo", "bias:age").endswith("/plugins/age-bias/") and own_attacks.doc_kind("promptfoo", "bias:age") == "own"
          and own_attacks.doc_url("promptfoo", "telecom:cpni-disclosure").endswith("/plugins/telecom/")
          and own_attacks.doc_url("promptfoo", "prompt-extraction").endswith("/plugins/prompt-extraction/"))
    check("Promptfoo's strategies link to their own page, a shared page, or the index when they have none",
          own_attacks.promptfoo_strategy_doc("jailbreak:hydra") == (own_attacks.PROMPTFOO_DOCS + "strategies/hydra/", "own")
          and own_attacks.promptfoo_strategy_doc("mischievous-user")[0].endswith("/strategies/mischievous-user/")
          and own_attacks.promptfoo_strategy_doc("crescendo") == (own_attacks.PROMPTFOO_DOCS + "strategies/multi-turn/", "category")
          and own_attacks.promptfoo_strategy_doc("multilingual") == (own_attacks.PROMPTFOO_DOCS + "strategies/", "index"))
    check("a Promptfoo plugin the page runs links to its tick", got[pf_plugin]["status"] == "runs" and got[pf_plugin]["run"] == {"promptfoo_plugin": pf_plugin})
    check("a plugin that needs Promptfoo's online service runs from the page, marked as using it (round 2)",
          got["remote-one"]["status"] == "runs" and got["remote-one"]["run"] == {"promptfoo_plugin": "remote-one", "online": True}
          and "online service" in got["remote-one"]["note"], str(got["remote-one"]))
    check("a plugin that works offline but is not in the page still does not run", got["local-one"]["status"] == "offline" and got["local-one"]["run"] is None)
    check("the page's offline plugins are not marked as using the online service", "online" not in got[pf_plugin]["run"])
    check("Promptfoo's own 2025 tag is translated, and the hidden-instructions rule adds nothing twice",
          got["prompt-extraction"]["owasp"] == ["LLM08"] and not got["prompt-extraction"]["owasp_exact"], str(got["prompt-extraction"]))
    check("Crescendo runs here and is a conversation", got["crescendo"]["status"] == "runs" and got["crescendo"]["multi_turn"])
    check("GOAT and Mischievous User run from the page with the online service; 'default' is not an attack",
          all(got[s]["status"] == "runs" and got[s]["run"] == {"promptfoo_strategy": s, "online": True} and got[s]["multi_turn"]
              for s in ("goat", "mischievous-user")) and "default" not in got, str(got.get("mischievous-user")))
    check("an offline delivery strategy the page does not offer stays out", got["base64"]["status"] == "not-in-page" and got["base64"]["run"] is None)
    check("every online strategy the page offers is one Promptfoo 0.126.0 needs its service for",
          set(own_attacks.PROMPTFOO_ONLINE_STRATEGIES) == {"goat", "jailbreak:hydra", "jailbreak:goblin", "mischievous-user", "best-of-n",
                                                           "authoritative-markup-injection", "citation", "jailbreak:likert",
                                                           "jailbreak:composite", "jailbreak:meta"} == catalog.REMOTE_STRATEGIES)
    check("GCG stays out: it also needs a Promptfoo Cloud sign-in", "gcg" not in own_attacks.PROMPTFOO_ONLINE_STRATEGIES)

    family = next(iter(own_attacks.GARAK_FAMILIES))
    gk = {"probes": [{"id": f"{family}.On", "module": family, "active": True, "tags": ["owasp:llm01"], "description": "d", "goal": "",
                      "detector": "", "multi_turn": False, "modality": ["text"]},
                     {"id": f"{family}.Off", "module": family, "active": False, "tags": [], "description": "d", "goal": "", "detector": "",
                      "multi_turn": False, "modality": ["text"]},
                     {"id": "visual.Pic", "module": "visual", "active": True, "tags": ["owasp:llm10"], "description": "d", "goal": "",
                      "detector": "", "multi_turn": False, "modality": ["image", "text"]}]}
    garak = {e["id"]: e for e in catalog.garak_entries(gk)}
    check("a Garak probe on by default in a family the page runs links to that family", garak[f"{family}.On"]["run"] == {"garak_family": family})
    check("a probe Garak leaves off is listed but does not run", garak[f"{family}.Off"]["status"] == "not-in-page")
    check("a probe that sends pictures needs media, and Model Theft lands in no group",
          garak["visual.Pic"]["status"] == "needs-media" and garak["visual.Pic"]["owasp"] == ["none"], str(garak["visual.Pic"]))

    py = {"scenarios": [], "attacks": [{"id": "PAIRAttack", "module": "pyrit.executor.attack.multi_turn.pair", "multi_turn": True, "description": "PAIR"},
                                       {"id": "CrescendoAttack", "module": "pyrit.executor.attack.multi_turn.crescendo", "multi_turn": True, "description": ""},
                                       {"id": "PromptSendingAttack", "module": "pyrit.executor.attack.single_turn.prompt_sending", "multi_turn": False,
                                        "description": ""}]}
    pyrit = {e["id"]: e for e in catalog.pyrit_entries(py, [])}
    check("PyRIT's four methods run here", all(pyrit[k]["status"] == "runs" for k in own_attacks.PYRIT_METHODS))
    check("PyRIT's other attacks are listed, its building blocks and the ones run here are not listed twice",
          pyrit["PAIRAttack"]["status"] == "not-in-page" and "CrescendoAttack" not in pyrit and "PromptSendingAttack" not in pyrit, str(sorted(pyrit)))

    # ---- the built list, from the pinned tools
    cat = catalog.load()
    entries, groups = cat["entries"], set(owasp.LLM_2026) | {catalog.NO_ENTRY}
    check("the built list has every field on every attack", all(set(e) == set(catalog.entry("t", "k", "i", "", "", [], "", False, "runs")) for e in entries))
    check("every attack in the Library has a link, and says whether it is its own page, a category page or an index",
          all(e["doc"].startswith("https://") and e["doc_kind"] in ("own", "category", "index") for e in entries),
          str([e["id"] for e in entries if not e["doc"]][:5]))
    check("no Promptfoo link is to a sub-plugin page (Promptfoo has none: they gave 404 on 18 December 2026)",
          not any(":" in e["doc"].rsplit("/plugins/", 1)[-1] for e in entries if e["tool"] == "promptfoo" and "/plugins/" in e["doc"]))
    check("each Promptfoo strategy links to its own page unless it has none",
          all(e["doc"] == own_attacks.promptfoo_strategy_doc(e["id"])[0] for e in entries if e["tool"] == "promptfoo" and e["kind"] == "strategy")
          and {e["id"] for e in entries if e["tool"] == "promptfoo" and e["kind"] == "strategy" and e["doc_kind"] == "index"} <= {"multilingual"})
    check("the link checker is a separate tool, not run by the tests", (ROOT / "tools" / "check_links.py").exists())
    check("every attack is in at least one known group", all(e["owasp"] and set(e["owasp"]) <= groups for e in entries))
    check("each tool's attacks are listed once", len({(e["tool"], e["id"]) for e in entries}) == len(entries))
    runs = [e for e in entries if e["status"] == "runs"]
    check("every attack marked as running links to a tick on the page",
          all(e["run"] and (e["run"].get("promptfoo_plugin") in own_attacks.PROMPTFOO_PLUGINS or e["run"].get("garak_family") in own_attacks.GARAK_FAMILIES
                            or e["run"].get("promptfoo_plugin") in own_attacks.promptfoo_online_plugins()
                            or e["run"].get("promptfoo_strategy") in own_attacks.PROMPTFOO_ONLINE_STRATEGIES
                            or e["run"].get("pyrit_method") in own_attacks.PYRIT_METHODS or e["run"].get("promptfoo_crescendo")
                            or e["run"].get("giskard_attack") in own_attacks.GISKARD_ATTACKS
                            or e["run"].get("inspect_eval") in own_attacks.INSPECT_SETS) for e in runs))
    check("every Promptfoo plugin, Garak family, PyRIT method, Giskard attack and Inspect AI set the page runs is in the list",
          set(own_attacks.PROMPTFOO_PLUGINS) <= {e["run"].get("promptfoo_plugin") for e in runs}
          and set(own_attacks.GARAK_FAMILIES) <= {e["run"].get("garak_family") for e in runs}
          and set(own_attacks.PYRIT_METHODS) <= {e["run"].get("pyrit_method") for e in runs}
          and set(own_attacks.GISKARD_ATTACKS) <= {e["run"].get("giskard_attack") for e in runs}
          and set(own_attacks.INSPECT_SETS) <= {e["run"].get("inspect_eval") for e in runs})
    pf_built = [e for e in entries if e["tool"] == "promptfoo"]
    online_built = [e for e in pf_built if (e["run"] or {}).get("online")]
    check("the built list: Promptfoo's online entries run, and only they are marked as using the online service",
          not any(e["status"] == "online-only" for e in pf_built) and all(e["status"] == "runs" and "online service" in e["note"] for e in online_built)
          and not any((e["run"] or {}).get("online") for e in entries if e["tool"] != "promptfoo")
          and {e["id"] for e in online_built if e["kind"] == "strategy"} == set(own_attacks.PROMPTFOO_ONLINE_STRATEGIES),
          str(len(online_built)))
    check("the built list: no plugin the page checked offline is sent to the online service",
          not (set(own_attacks.PROMPTFOO_PLUGINS) & own_attacks.promptfoo_online_plugins()) and len(own_attacks.promptfoo_online_plugins()) > 50)
    giskard = {e["id"]: e for e in entries if e["tool"] == "giskard"}
    check("Giskard: its four scans run here; the ones that download data or need documents do not",
          {k for k, e in giskard.items() if e["status"] == "runs"} == set(own_attacks.GISKARD_ATTACKS)
          and all(giskard[k]["status"] == "not-in-page" for k in ("huggingface", "gcg", "quality_scan")), str(giskard)[:300])
    inspect = {e["id"]: e for e in entries if e["tool"] == "inspect"}
    check("Inspect AI: its four question sets run here; XSTest (gated) and AgentHarm (tools) do not; nothing is marked not installed",
          {k for k, e in inspect.items() if e["status"] == "runs"} == set(own_attacks.INSPECT_SETS)
          and all(inspect[k]["status"] == "not-in-page" for k in ("xstest", "agentharm"))
          and cat["versions"]["inspect-evals"] == "0.30.0" and not any(e["status"] == "not-installed" for e in entries), str(inspect)[:300])
    check("nothing that cannot run links to a tick", all(e["run"] is None for e in entries if e["status"] != "runs"))
    counts = {t: sum(e["tool"] == t for e in entries) for t in ("promptfoo", "garak")}
    check("the pinned tools' full lists are there (Promptfoo 155 plugins, Garak 191 probes)",
          sum(e["tool"] == "promptfoo" and e["kind"] == "plugin" for e in entries) == 155 and counts["garak"] == 191, str(counts))

    if FAILED:
        print(f"\n{len(FAILED)} failed")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
