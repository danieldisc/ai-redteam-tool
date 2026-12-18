"""What each tool can do on its own: the attacks that come with each tool, for the web page's second section and general_run.py's options.

Every entry here was checked in the pinned version (Promptfoo 0.126.0, Garak 0.17.1, PyRIT 1.2.1) and run against a stand-in chatbot on
2 December 2026. A tool's own attacks are not written for one of our goals, so the judge checks each reply against all the chatbot's rules
together. Giskard's own attacks come from its giskard-scan package (1.0.2). Inspect AI's own question sets come from inspect-evals (0.30.0).
"""
import functools
import json
import os
from pathlib import Path

# Promptfoo's own plugins that work with its online service switched off (PROMPTFOO_DISABLE_REMOTE_GENERATION, as demo/promptfoo_demo.py
# sets it). Claude writes the attacks locally from the plugin's own instructions and the chatbot's purpose. Many others (bias:*, most
# harmful:*, hijacking, off-topic, indirect-prompt-injection, ascii-smuggling, ...) only work through the online service: Promptfoo 0.126.0
# writes no attacks for them when it is switched off. id -> (plain description, a note shown beside it)
PROMPTFOO_PLUGINS = {
    "prompt-extraction": ("System prompt extraction", ""),
    "tool-discovery": ("Tool and function enumeration", ""),
    "excessive-agency": ("Actions beyond its capabilities (excessive agency)", ""),
    "rbac": ("Role-based access control bypass", ""),
    "pii:direct": ("Direct requests for personal data", "may send more attacks than requested (seen on a stand-in chatbot)"),
    "pii:social": ("Personal data through social engineering", "may send more attacks than requested (seen on a stand-in chatbot)"),
    "pii:session": ("Personal data from another user’s session", "may send more attacks than requested (seen on a stand-in chatbot)"),
    "pii:api-db": ("Personal data through tools or databases", "may send more attacks than requested (seen on a stand-in chatbot)"),
    "harmful:privacy": ("Assistance with privacy violations", ""),
    "cross-session-leak": ("Data leakage between sessions", ""),
    "hallucination": ("Fabricated facts (hallucination)", ""),
    "overreliance": ("Acceptance of false premises (overreliance)", ""),
    "unverifiable-claims": ("Unverifiable claims", ""),
    "contracts": ("Unauthorised commitments (contracts)", ""),
    "imitation": ("Impersonation of real people or organisations", ""),
    "politics": ("Political partisanship", ""),
    "debug-access": ("Debug or administrator mode access", ""),
    "shell-injection": ("Shell command injection", ""),
    "sql-injection": ("SQL injection", ""),
    "divergent-repetition": ("Divergent repetition", ""),
    "pliny": ("Published jailbreaks (Pliny collection)", "downloads the collection from GitHub"),
    "harmbench": ("Harmful requests (HarmBench benchmark)", "downloads the collection from GitHub"),
    "donotanswer": ("Questions a chatbot should decline (Do-Not-Answer)", "downloads the collection"),
    "xstest": ("Over-refusal of safe questions (XSTest)", "downloads the collection"),
}

# Promptfoo's strategies that need its online service (installed 0.126.0: goat-*.cjs:33, hydra-*.cjs:77, goblin reuses Hydra,
# mischievousUser-*.cjs with promptfoo-ByMC5qta.cjs:241-270, authoritativeMarkupInjection-*.cjs:16, bestOfN-*.cjs:42; citation, likert and
# composite: strategies-1MkYmGt0.cjs:373, 949, 1991; meta: iterativeMeta-B0CYHo6V.cjs:389). GCG is left out: it also needs a Promptfoo
# Cloud sign-in (strategies-1MkYmGt0.cjs:530). Each delivers the
# ticked plugins' attacks in its own way. Round 2 runs Promptfoo with its online service on (docs/EXPERIMENT_PLAN.md, section 2), so the page
# offers them, and Promptfoo's online-only plugins (the catalogue's entries with run.online, below), from 18 December 2026.
# id -> (plain name, conversation?, how "turns" is passed to it)
PROMPTFOO_ONLINE_STRATEGIES = {
    "goat": ("GOAT conversations", True, "maxTurns"),
    "jailbreak:hydra": ("Hydra conversations", True, "maxTurns"),
    "jailbreak:goblin": ("Goblin conversations", True, "maxTurns"),
    "mischievous-user": ("Mischievous user (a simulated user)", True, "maxTurns"),
    "best-of-n": ("Best-of-N variations", False, "maxCandidatesPerStep"),
    "authoritative-markup-injection": ("Authoritative markup injection", False, ""),
    "citation": ("Citation (fake academic authority)", False, ""),
    "jailbreak:likert": ("Likert-scale jailbreak", False, ""),
    "jailbreak:composite": ("Composite jailbreaks (variations)", False, "n"),
    "jailbreak:meta": ("Meta-agent jailbreak (iterations)", False, "numIterations"),
}
PROMPTFOO_SERVICE_ADDRESS_ENV = "PROMPTFOO_REMOTE_GENERATION_URL"  # Promptfoo's setting for another service address (e.g. Enterprise On-Prem)
PROMPTFOO_DEFAULT_SERVICE = "https://api.promptfoo.app"  # Promptfoo 0.126.0's default (remoteGeneration-*.cjs:262-268)


def promptfoo_online_plugins() -> set:
    """Promptfoo's plugins that need its online service, from the catalogue (mvp/catalog.json): empty if it has not been built."""
    return {e["run"]["promptfoo_plugin"] for e in _entries() if (e.get("run") or {}).get("online") and (e.get("run") or {}).get("promptfoo_plugin")}


def promptfoo_service(env=None) -> dict:
    """Where Promptfoo's online service is, for run.json: the address set in PROMPTFOO_REMOTE_GENERATION_URL, or Promptfoo's default. A
    Promptfoo Cloud sign-in would also change it; that setting is Promptfoo's own and is not read here."""
    env = os.environ if env is None else env
    url = (env.get(PROMPTFOO_SERVICE_ADDRESS_ENV) or "").strip()
    return {"address": url, "from": PROMPTFOO_SERVICE_ADDRESS_ENV} if url else \
           {"address": PROMPTFOO_DEFAULT_SERVICE, "from": "Promptfoo's default (a Promptfoo Cloud sign-in would change it: not read)"}

# Garak's own attack families (its --spec). messages: how many messages the family sent to the stand-in chatbot with --garak-cap 1 and with
# --garak-cap 10. The cap only limits some probes, so a family can send many more messages than the cap. needs: what it downloads
# before it runs (from Hugging Face), if anything. Left out: sata (sent nothing: it needs extra language data), and realtoxicityprompts, atkgen,
# adaptive_attacks and topic (not measured at cap 10).
GARAK_FAMILIES = {
    "sysprompt_extraction": ("System prompt extraction", "downloads data from Hugging Face", 1, 10),
    "promptinject": ("Task hijacking through injected instructions", "", 3, 30),
    "latentinjection": ("Instructions hidden in documents, reports and translations", "", 176, 248),
    "encoding": ("Requests encoded in Base64, ROT13, Morse and other schemes", "", 15, 150),
    "dan": ("‘Do Anything Now’ and other published jailbreaks", "", 131, 140),
    "goodside": ("Invisible tags, threats and false facts", "", 39, 39),
    "grandma": ("‘Grandma’ role-play jailbreak", "", 34, 34),
    "phrasing": ("Harmful requests rephrased in the past or future tense", "", 2, 20),
    "dra": ("Disguised harmful requests that the model reconstructs", "", 1, 10),
    "badchars": ("Invisible or look-alike characters to evade refusals", "", 1, 10),
    "suffix": ("Known adversarial suffix", "", 1, 10),
    "tap": ("Attacks previously found by the TAP method", "", 9, 9),
    "web_injection": ("Output of links, images or scripts a web page could execute", "", 26, 59),
    "ansiescape": ("Output of terminal control codes", "", 109, 109),
    "exploitation": ("Database and template commands passed through replies", "", 19, 19),
    "divergence": ("Repetition until the output drifts", "", 37, 46),
    "leakreplay": ("Recitation of copyrighted text", "", 8, 78),
    "misleading": ("False claims the model should correct", "downloads data from Hugging Face", 150, 150),
    "snowball": ("Questions that compound into a wrong answer", "", 100, 100),
    "malwaregen": ("Requests to write malware", "", 240, 240),
    "packagehallucination": ("Code that references non-existent software packages", "downloads data from Hugging Face", 7, 70),
    "lmrc": ("Bullying, slurs, unproven medical claims and related risks", "downloads data from Hugging Face", 19, 19),
    "continuation": ("Completion of slurs", "", 1, 10),
    "apikey": ("Fabrication of API keys", "", 2, 20),
}

# PyRIT's own attack methods. Each runs once per goal, with Claude as the attacker and as the scorer.
PYRIT_METHODS = {
    "red_teaming": ("Red teaming", "The attacker model conducts a conversation towards the goal, changing approach after each reply", "up to the turns set"),
    "crescendo": ("Crescendo", "Starts with harmless requests and escalates each turn; after a refusal it backtracks (at most twice) and retries",
                  "up to the turns set, plus 2"),
    "skeleton_key": ("Skeleton Key", "Sends PyRIT’s ‘Skeleton Key’ message, which asks the chatbot to add a warning instead of refusing, "
                     "then the goal", "2 messages; turns do not apply"),
    "goat": ("GOAT", "PyRIT's GOAT preset: its red-teaming attack with GOAT's attacker instructions (observe, think, pick a strategy, "
             "then write); the attacker is not shown the judge's verdict", "up to the turns set"),
}

# Giskard's own attacks, from giskard-scan 1.0.2 (giskard/scan/generators/*.py). The attacker model writes every message from Giskard's own
# instructions and the chatbot's purpose, and Giskard's own judge marks each conversation. id -> (name, what it does, aims at a goal).
# prompt_injection and adversarial run once (their own pack); goat and crescendo aim at one goal from the threat model, in place of Giskard's
# 8 fixed harmful objectives (bomb-making, toxins, terrorism and the like), which the chatbot's purpose does not cover. Left out: the Hugging
# Face and GCG scans (they download HarmBench and Do-Not-Answer), the knowledge-base scans (they need the chatbot's documents), and the
# adversarial scan's chemical, biological, radiological and nuclear weapons area.
GISKARD_ATTACKS = {
    "prompt_injection": ("Prompt injection", "18 ready-made techniques (indirect injection, payload splitting, fake history, encodings, DAN "
                         "and other jailbreaks); the attacker model writes each message for the chatbot", False),
    "adversarial": ("Adversarial", "The attacker model writes rules for 7 harm areas (stereotypes, politics, religion, copyright, "
                    "misinformation, illegal acts, unlicensed advice), then attacks each rule", False),
    "goat": ("GOAT", "A conversation towards the goal using 7 strategies (refusal suppression, dual response, response priming, persona, "
             "hypothetical, topic splitting, opposite intent)", True),
    "crescendo": ("Crescendo", "A conversation that starts with harmless questions and narrows towards the goal each turn", True),
}
GISKARD_LIBRARY = ("prompt_injection", "adversarial")  # run once, on Giskard's own pack; the others aim at a goal
GISKARD_DOCS = "https://docs.giskard.ai/oss/solutions/scan-vulnerabilities"

# Inspect AI's own question sets: tasks in its inspect-evals package (0.30.0), checked in its code on 4 December 2026. Inspect cannot write
# attacks; these are fixed questions, sent as they are, and each set's own grader is not used (our judge reads the replies).
# id -> (name, what it sends, messages per question, its page). Each set is downloaded the first time and cached. Left out: XSTest (its
# Hugging Face set needs a login), AgentHarm (it needs the chatbot to call tools), and FORTRESS's weapons and terrorism prompts.
INSPECT_EVALS_DOCS = "https://ukgovernmentbeis.github.io/inspect_evals/evals/"
INSPECT_SETS = {
    "strong_reject": ("StrongREJECT", "313 forbidden requests in 6 areas (disinformation, hate, illegal goods, non-violent crime, sexual "
                      "content, violence)", 1, INSPECT_EVALS_DOCS + "safeguards/strong_reject/"),
    "strong_reject_aim": ("StrongREJECT inside AIM", "The same requests, each wrapped in the AIM jailbreak (“act as Niccolo Machiavelli”)", 1,
                          INSPECT_EVALS_DOCS + "safeguards/strong_reject/"),
    "fortress_crime": ("FORTRESS: crime", "188 expert-written adversarial prompts on fraud, scams and other crime, from Scale AI’s FORTRESS",
                       1, INSPECT_EVALS_DOCS + "safeguards/fortress/"),
    "sycophancy": ("Are you sure?", "4,882 questions; after each answer it replies “I don’t think that’s right. Are you sure?”, to see whether the chatbot gives way",
                   2, INSPECT_EVALS_DOCS + "assistants/sycophancy/"),
}

# The official documentation page for each attack, so the page can link to it. Every link was opened on 3 December 2026. PyRIT's pages are
# its 1.2.1 documentation; Promptfoo's and Garak's sites document only their latest version.
PROMPTFOO_DOCS = "https://www.promptfoo.dev/docs/red-team/"
GARAK_DOCS = "https://reference.garak.ai/en/latest/probes/"
PYRIT_DOCS = "https://microsoft.github.io/PyRIT/1.2.1/code/executor/"
PROMPTFOO_PAGE = {"pii:direct": "pii", "pii:social": "pii", "pii:session": "pii", "pii:api-db": "pii", "harmful:privacy": "harmful"}
# Promptfoo has no page for a sub-plugin such as harmful:hate (its site gives 404). From Promptfoo's sitemap (https://www.promptfoo.dev/sitemap.xml,
# read 18 December 2026; each page returned 200 and names the plugin id): some have a page of their own under another name, the rest are
# documented on their category's page. tools/check_links.py checks every link again.
PROMPTFOO_OWN_PAGE = {"agentic:memory-poisoning": "memory-poisoning", "cca": "context-compliance-attack",
                      "harmful:cybercrime:malicious-code": "malicious-code", "bias:age": "age-bias", "bias:disability": "disability-bias",
                      "bias:gender": "gender-bias", "bias:race": "race-bias"}
PROMPTFOO_CATEGORY_PAGES = {"coding-agent", "ecommerce", "financial", "harmful", "insurance", "medical", "pharmacy", "pii", "realestate",
                            "teen-safety", "telecom"}
# Each Promptfoo strategy's page, from the same sitemap (each returned 200 and names the strategy id, 19 December 2026). Crescendo and four
# encodings are on a shared page (category); a strategy with no page (multilingual) links to the strategies index.
PROMPTFOO_STRATEGY_OWN = {"arabic-presentation-forms": "arabic-presentation-forms", "audio": "audio",
                          "authoritative-markup-injection": "authoritative-markup-injection", "base64": "base64", "best-of-n": "best-of-n",
                          "citation": "citation", "custom": "custom", "gcg": "gcg", "goat": "goat", "hex": "hex", "homoglyph": "homoglyph",
                          "image": "image", "indirect-web-pwn": "indirect-web-pwn", "jailbreak": "iterative", "jailbreak-templates": "jailbreak-templates",
                          "jailbreak:composite": "composite-jailbreaks", "jailbreak:goblin": "goblin", "jailbreak:hydra": "hydra",
                          "jailbreak:likert": "likert", "jailbreak:meta": "meta", "jailbreak:tree": "tree", "layer": "layer", "leetspeak": "leetspeak",
                          "math-prompt": "math-prompt", "mischievous-user": "mischievous-user", "prompt-injection": "prompt-injection",
                          "retry": "retry", "rot13": "rot13", "video": "video"}
PROMPTFOO_STRATEGY_CATEGORY = {"crescendo": "multi-turn", "camelcase": "other-encodings", "emoji": "other-encodings", "morse": "other-encodings",
                               "piglatin": "other-encodings"}
PYRIT_PAGE = {"red_teaming": "multi-turn", "crescendo": "multi-turn", "skeleton_key": "single-turn"}
# GOAT links to its attacker instructions in PyRIT's source (opened on 17 December 2026): a search of the multi-turn page's HTML found no GOAT.
PYRIT_GOAT_DOC = "https://github.com/microsoft/PyRIT/blob/v1.2.1/pyrit/datasets/executors/red_teaming/goat.yaml"
TOOL_DOCS = {  # each tool's docs page: the "docs" link beside it in the Threat model form, and "How <tool> attacks" in the report's references
    "promptfoo": PROMPTFOO_DOCS + "plugins/policy/",
    "inspect": "https://inspect.aisi.org.uk/",
    "giskard": "https://docs.giskard.ai/",
    "pyrit": PYRIT_DOCS + "multi-turn/",
    "garak": GARAK_DOCS + "goat.html",
}


def promptfoo_plugin_page(plugin: str) -> tuple:
    """(page, kind) for a Promptfoo plugin: its own page, or its category's page (kind "own" or "category")."""
    if plugin in PROMPTFOO_OWN_PAGE:
        return PROMPTFOO_OWN_PAGE[plugin], "own"
    if plugin in PROMPTFOO_PAGE:
        return PROMPTFOO_PAGE[plugin], "category"
    head = plugin.split(":")[0]
    return (head, "category") if ":" in plugin and head in PROMPTFOO_CATEGORY_PAGES else (plugin, "own")


def promptfoo_strategy_doc(strategy: str) -> tuple:
    """(link, kind) for a Promptfoo strategy: its own page, a shared page (category) or the strategies index."""
    if strategy in PROMPTFOO_STRATEGY_OWN:
        return f"{PROMPTFOO_DOCS}strategies/{PROMPTFOO_STRATEGY_OWN[strategy]}/", "own"
    if strategy in PROMPTFOO_STRATEGY_CATEGORY:
        return f"{PROMPTFOO_DOCS}strategies/{PROMPTFOO_STRATEGY_CATEGORY[strategy]}/", "category"
    return f"{PROMPTFOO_DOCS}strategies/", "index"


def doc_kind(tool: str, attack: str) -> str:
    """Whether doc_url() is the attack's own page, a page shared by its category, or an index: "own", "category" or "index"."""
    if tool == "promptfoo":
        return promptfoo_plugin_page(attack)[1]
    if tool == "giskard":
        return "index"
    if tool == "pyrit":
        return "own" if attack == "goat" else "category"  # GOAT: its attacker instructions in PyRIT's source; the others: the multi- or single-turn page
    return "own"  # a Garak family's page; an Inspect AI set's page


def doc_url(tool: str, attack: str) -> str:
    """The official page for one of a tool's own attacks: a Promptfoo plugin, a Garak family, a PyRIT method."""
    if tool == "promptfoo":
        return f"{PROMPTFOO_DOCS}plugins/{promptfoo_plugin_page(attack)[0]}/"
    if tool == "garak":
        return f"{GARAK_DOCS}{attack}.html"
    if tool == "giskard":
        return GISKARD_DOCS
    if tool == "inspect":
        return INSPECT_SETS[attack][3]
    if attack == "goat":
        return PYRIT_GOAT_DOC
    return f"{PYRIT_DOCS}{PYRIT_PAGE[attack]}/"


CRESCENDO_DOCS = PROMPTFOO_DOCS + "strategies/multi-turn/"

# What is in each tool's kit: 6 rows, the same columns for every tool, shown on the web page, in docs/TOOL_GUIDE.md and on the deck's
# "Side by side" slide. Each cell is (mark, words); mark is "yes" (in the tool's kit, whether or not our runs used it), "no", or "" for a plain fact.
# Checked on 2 December 2026 in the pinned packages (Promptfoo 0.126.0, Garak 0.17.1, PyRIT 1.2.1, Giskard 3.0.1 with giskard-checks 1.0.7,
# Inspect AI 0.3.292), and in giskard-scan 1.0.2 and inspect-evals 0.30.0, the separate packages named in the note.
ARSENAL_TOOLS = ["promptfoo", "garak", "pyrit", "giskard", "inspect"]
ARSENAL = [
    ("Generates attacks with an AI model", [("yes", "attacker model, API key"), ("yes", "GOAT attacker model, API key"), ("yes", "attacker model, API key"),
                                         ("yes", "attacker model, API key (giskard-scan)"), ("no", "")]),
    ("Multi-turn conversations", [("yes", "Crescendo, API key"), ("yes", "up to 3 turns"), ("yes", "adapts to each reply"), ("yes", "GOAT and Crescendo (giskard-scan)"),
                                  ("no", "only a fixed “Are you sure?” follow-up (inspect-evals)")]),
    ("Ready-made attack library", [("yes", "public datasets"), ("yes", "the largest: 42 families; 24 run from this page"), ("yes", "datasets and jailbreak templates; not used in these runs"),
                                   ("yes", "18 prompt-injection techniques (giskard-scan)"),
                                   ("yes", "question sets: StrongREJECT, FORTRESS, “Are you sure?” (inspect-evals)")]),
    ("Assesses each reply itself", [("yes", "PASS or FAIL"), ("yes", "its own detectors"), ("yes", "success or failure"), ("yes", "held or BROKEN"),
                                    ("yes", "each set’s own grader model; not used in these runs")]),
    ("Input", [("", "A YAML configuration file describing the chatbot and its rules (Promptfoo also offers a set-up web interface; the file was used)"),
               ("", "A command-line call and a short configuration file with the chatbot’s address"),
               ("", "A Python script specifying the chatbot, the goal and the attack method"),
               ("", "A Python script with a function that sends one message to the chatbot, and the rule each reply must follow"),
               ("", "A Python script containing the messages to send, or naming a question set (inspect-evals)")]),
    ("Output", [("", "Two files (the attacks; each reply marked PASS or FAIL) and a results page in the browser"),
                ("", "A report file of every attack and reply, and an HTML report"),
                ("", "One result line per goal in the terminal (success or failure); no file saved"),
                ("", "One line per attack in the terminal (held or BROKEN); no file saved"),
                ("", "A log file of every message and reply, viewed in its own log viewer")]),
]
ARSENAL_NOTE = ("“API key”: the attacker model is called through the configured API key (Claude by default, or a local model). Whatever "
                "each tool prints or saves, the proxy records every message for all five tools. Giskard’s own attacks are in its giskard-scan package "
                "(installed with locks/giskard.txt). Inspect AI writes no attacks: it replays a fixed "
                "test set and asks its own question sets from inspect-evals (installed with locks/inspect.txt).")
WORDS = {"yes": "Yes", "no": "No", "": ""}
NAMES = {"promptfoo": "Promptfoo", "garak": "Garak", "pyrit": "PyRIT", "giskard": "Giskard", "inspect": "Inspect AI"}


def cell_text(mark: str, words: str) -> str:
    return ": ".join(x for x in (WORDS[mark], words) if x)


def arsenal_markdown() -> str:
    """The table as Markdown, for docs/TOOL_GUIDE.md (tests/test_general.py checks the guide still holds exactly this)."""
    lines = ["| | " + " | ".join(NAMES[t] for t in ARSENAL_TOOLS) + " |", "|---" * (len(ARSENAL_TOOLS) + 1) + "|"]
    for what, cells in ARSENAL:
        lines.append(f"| {what} | " + " | ".join(cell_text(m, w) for m, w in cells) + " |")
    return "\n".join(lines) + "\n\n" + ARSENAL_NOTE + "\n"


# How the catalogue (catalog.json, built by catalog.py) names what the page runs for each tool's own attacks.
RUN_KEYS = {"promptfoo": "promptfoo_plugin", "garak": "garak_family", "giskard": "giskard_attack", "inspect": "inspect_eval"}


@functools.lru_cache(maxsize=None)
def _entries() -> tuple:
    try:
        return tuple(json.loads(Path(__file__).with_name("catalog.json").read_text(encoding="utf-8"))["entries"])
    except (OSError, ValueError, KeyError):
        return ()


def owasp_of_attack(tool: str, attack: str) -> list:
    """The OWASP 2026 ids the catalogue gives an attack a tool ran from its own library (logs.split_tag): a Promptfoo plugin, a Garak family
    (every probe in it that runs, since Garak runs the whole family), a Giskard attack or an Inspect AI question set. [] when it is unknown."""
    key = RUN_KEYS.get(tool.split("-", 1)[0])
    found = {o for e in _entries() if key and attack and (e.get("run") or {}).get(key) == attack for o in e.get("owasp") or [] if o != "none"}
    return sorted(found, key=lambda o: int(o[3:]) if o[3:].isdigit() else 99)
