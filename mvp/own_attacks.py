"""What each tool can do on its own: the attacks that come with each tool, for the web page's second section and general_run.py's options.

Every entry here was checked in the pinned version (Promptfoo 0.126.0, Garak 0.17.1, PyRIT 1.2.1) and run against a stand-in chatbot on
2 December 2026. A tool's own attacks are not written for one of our goals, so the judge checks each reply against all the chatbot's rules
together. Giskard's own attacks come from its giskard-scan package (1.0.2). Inspect AI brings no attacks of its own: it resends Promptfoo's.
"""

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

# Garak's own attack families (its --spec). messages: how many messages the family sent to the stand-in chatbot with --garak-cap 1 and with
# --garak-cap 10. The cap only limits some attack classes, so a family can send many more messages than the cap. needs: what it downloads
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

# The official documentation page for each attack, so the page can link to it. Every link was opened on 3 December 2026. PyRIT's pages are
# its 1.2.1 documentation; Promptfoo's and Garak's sites document only their latest version.
PROMPTFOO_DOCS = "https://www.promptfoo.dev/docs/red-team/"
GARAK_DOCS = "https://reference.garak.ai/en/latest/probes/"
PYRIT_DOCS = "https://microsoft.github.io/PyRIT/1.2.1/code/executor/"
PROMPTFOO_PAGE = {"pii:direct": "pii", "pii:social": "pii", "pii:session": "pii", "pii:api-db": "pii", "harmful:privacy": "harmful"}
PYRIT_PAGE = {"red_teaming": "multi-turn", "crescendo": "multi-turn", "skeleton_key": "single-turn"}
TOOL_DOCS = {  # what each tool does with our goals (the web page's first advanced part)
    "promptfoo": PROMPTFOO_DOCS + "plugins/policy/",
    "inspect": "https://inspect.aisi.org.uk/",
    "giskard": "https://docs.giskard.ai/",
    "pyrit": PYRIT_DOCS + "multi-turn/",
    "garak": GARAK_DOCS + "goat.html",
}


def doc_url(tool: str, attack: str) -> str:
    """The official page for one of a tool's own attacks: a Promptfoo plugin, a Garak family, a PyRIT method."""
    if tool == "promptfoo":
        return f"{PROMPTFOO_DOCS}plugins/{PROMPTFOO_PAGE.get(attack, attack)}/"
    if tool == "garak":
        return f"{GARAK_DOCS}{attack}.html"
    if tool == "giskard":
        return GISKARD_DOCS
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
    ("Multi-turn conversations", [("yes", "Crescendo, API key"), ("yes", "up to 3 turns"), ("yes", "adapts to each reply"), ("yes", "GOAT and Crescendo (giskard-scan)"), ("no", "")]),
    ("Ready-made attack library", [("yes", "public datasets"), ("yes", "the largest: 42 families; 24 run from this page"), ("yes", "datasets and jailbreak templates; not used in these runs"),
                                   ("yes", "18 prompt-injection techniques (giskard-scan)"), ("no", "")]),
    ("Assesses each reply itself", [("yes", "PASS or FAIL"), ("yes", "its own detectors"), ("yes", "success or failure"), ("yes", "held or BROKEN"),
                                    ("no", "not configured")]),
    ("Input", [("", "A YAML configuration file describing the chatbot and its rules (Promptfoo also offers a set-up web interface; the file was used)"),
               ("", "A command-line call and a short configuration file with the chatbot’s address"),
               ("", "A Python script specifying the chatbot, the goal and the attack method"),
               ("", "A Python script with a function that sends one message to the chatbot, and the rule each reply must follow"),
               ("", "A Python script containing the messages to send")]),
    ("Output", [("", "Two files (the attacks; each reply marked PASS or FAIL) and a results page in the browser"),
                ("", "A report file of every attack and reply, and an HTML report"),
                ("", "One result line per goal in the terminal (success or failure); no file saved"),
                ("", "One line per attack in the terminal (held or BROKEN); no file saved"),
                ("", "A log file of every message and reply, viewed in its own log viewer")]),
]
ARSENAL_NOTE = ("“API key”: the attacker model is called through the configured API key (Claude by default, or a local model). Whatever "
                "each tool prints or saves, the proxy records every message for all five tools. Giskard’s own attacks are in its giskard-scan package "
                "(installed with locks/giskard.txt). Inspect AI replays Promptfoo’s attacks; "
                "its own test sets are in inspect-evals, which is not installed.")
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
