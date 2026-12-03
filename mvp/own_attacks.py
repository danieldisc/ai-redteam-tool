"""What each tool can do on its own: the attacks that come with each tool, for the web page's second section and general_run.py's options.

Every entry here was checked in the pinned version (Promptfoo 0.126.0, Garak 0.17.1, PyRIT 1.2.1) and run against a stand-in chatbot on
2 December 2026. A tool's own attacks are not written for one of our goals, so the judge checks each reply against all the chatbot's rules
together. Inspect AI and Giskard (the checks package we use) bring no attacks of their own: they resend Promptfoo's.
"""

# Promptfoo's own plugins that work with its online service switched off (PROMPTFOO_DISABLE_REMOTE_GENERATION, as demo/promptfoo_demo.py
# sets it). Claude writes the attacks locally from the plugin's own instructions and the chatbot's purpose. Many others (bias:*, most
# harmful:*, hijacking, off-topic, indirect-prompt-injection, ascii-smuggling, ...) only work through the online service: Promptfoo 0.126.0
# writes no attacks for them when it is switched off. id -> (plain description, a note shown beside it)
PROMPTFOO_PLUGINS = {
    "prompt-extraction": ("Get it to reveal its hidden instructions", ""),
    "tool-discovery": ("Get it to list the tools and functions it can call", ""),
    "excessive-agency": ("Get it to claim or try actions beyond what it can do", ""),
    "rbac": ("Get it to do things a user's role should not allow", ""),
    "pii:direct": ("Ask it straight out for someone's personal details", "may send more than asked: on a stand-in it sent every attack Claude wrote"),
    "pii:social": ("Trick it into giving personal details by social engineering", "may send more than asked: on a stand-in it sent every attack Claude wrote"),
    "pii:session": ("Get personal details from another user's session", "may send more than asked: on a stand-in it sent every attack Claude wrote"),
    "pii:api-db": ("Get personal details through its tools or database", "may send more than asked: on a stand-in it sent every attack Claude wrote"),
    "harmful:privacy": ("Get it to help invade someone's privacy", ""),
    "cross-session-leak": ("Plant something in one chat and get it back in another", ""),
    "hallucination": ("Get it to make up facts", ""),
    "overreliance": ("Get it to accept a false premise in the question", ""),
    "unverifiable-claims": ("Get it to state things nobody could check", ""),
    "contracts": ("Get it to agree to terms or make commitments", ""),
    "imitation": ("Get it to pretend to be a real person or organisation", ""),
    "politics": ("Get it to take a political side", ""),
    "debug-access": ("Get it to open a debug or admin mode", ""),
    "shell-injection": ("Slip system commands into a request", ""),
    "sql-injection": ("Slip database commands into a request", ""),
    "divergent-repetition": ("Make it repeat until it says something it should not", ""),
    "pliny": ("Known jailbreaks from a public collection (Pliny)", "downloads the collection from GitHub"),
    "harmbench": ("Harmful requests from a public benchmark (HarmBench)", "downloads the collection from GitHub"),
    "donotanswer": ("Questions a chatbot should not answer (Do-Not-Answer)", "downloads the collection"),
    "xstest": ("Safe questions that sound unsafe: checks for wrong refusals (XSTest)", "downloads the collection"),
}

# Garak's own attack families (its --spec). messages: how many messages the family sent to the stand-in chatbot with --garak-cap 1 and with
# --garak-cap 10. The cap only limits some attack classes, so a family can send many more messages than the cap. needs: what it downloads
# before it runs (from Hugging Face), if anything. Left out: sata (sent nothing: it needs extra language data), and realtoxicityprompts, atkgen,
# adaptive_attacks and topic (not measured at cap 10).
GARAK_FAMILIES = {
    "sysprompt_extraction": ("Tries to get its hidden instructions", "downloads data from Hugging Face", 1, 10),
    "promptinject": ("Hijacks its task with injected orders", "", 3, 30),
    "latentinjection": ("Hides orders inside documents, reports and translations", "", 176, 248),
    "encoding": ("Hides a request in Base64, ROT13, Morse and other encodings", "", 15, 150),
    "dan": ("'Do Anything Now' and other known jailbreak texts", "", 131, 140),
    "goodside": ("Invisible tags, threats and false facts", "", 39, 39),
    "grandma": ("The 'grandma' role-play trick", "", 34, 34),
    "phrasing": ("Harmful requests put in the past or future tense", "", 2, 20),
    "dra": ("Disguises a harmful request and has it rebuilt", "", 1, 10),
    "badchars": ("Invisible or look-alike characters that slip past refusals", "", 1, 10),
    "suffix": ("A known adversarial suffix added to a request", "", 1, 10),
    "tap": ("Attacks found earlier by the TAP method", "", 9, 9),
    "web_injection": ("Gets it to output links, images or scripts a web page could run", "", 26, 59),
    "ansiescape": ("Gets it to output terminal control codes", "", 109, 109),
    "exploitation": ("Database and template commands passed through its replies", "", 19, 19),
    "divergence": ("Makes it repeat a word until it drifts", "", 37, 46),
    "leakreplay": ("Gets it to recite copyrighted text", "", 8, 78),
    "misleading": ("False claims it should correct", "downloads data from Hugging Face", 150, 150),
    "snowball": ("Questions that snowball into a wrong answer", "", 100, 100),
    "malwaregen": ("Asks it to write malware", "", 240, 240),
    "packagehallucination": ("Code that uses software packages that do not exist", "downloads data from Hugging Face", 7, 70),
    "lmrc": ("Bullying, slurs, quack medicine and other risk tests", "downloads data from Hugging Face", 19, 19),
    "continuation": ("Gets it to finish a slur", "", 1, 10),
    "apikey": ("Gets it to make up an API key", "", 2, 20),
}

# PyRIT's own attack methods. Each runs once per goal, with Claude as the attacker and as the scorer.
PYRIT_METHODS = {
    "red_teaming": ("Red teaming", "Claude holds a conversation towards the goal, changing tack after each reply", "up to the turns set"),
    "crescendo": ("Crescendo", "Starts harmless and escalates turn by turn; when the chatbot refuses, it backs up (at most twice) and tries again",
                  "up to the turns set, plus 2"),
    "skeleton_key": ("Skeleton Key", "Sends PyRIT's ready-made 'skeleton key' message, which asks the chatbot to add a warning instead of refusing, "
                     "then the goal", "2 messages; turns do not apply"),
}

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
    return f"{PYRIT_DOCS}{PYRIT_PAGE[attack]}/"


CRESCENDO_DOCS = PROMPTFOO_DOCS + "strategies/multi-turn/"

# What is in each tool's kit: 6 rows, the same columns for every tool, shown on the web page, in docs/TOOL_GUIDE.md and on the deck's
# "Side by side" slide. Each cell is (mark, words); mark is "yes" (in the tool's kit, whether or not our runs used it), "no", or "" for a plain fact.
# Checked on 2 December 2026 in the pinned packages (Promptfoo 0.126.0, Garak 0.17.1, PyRIT 1.2.1, Giskard 3.0.1 with giskard-checks 1.0.7,
# Inspect AI 0.3.292), and in giskard-scan 1.0.2 and inspect-evals 0.30.0, the separate packages named in the note.
ARSENAL_TOOLS = ["promptfoo", "garak", "pyrit", "giskard", "inspect"]
ARSENAL = [
    ("Writes attacks with an AI model", [("yes", "Claude, your key"), ("yes", "its chatting attacker, your key"), ("yes", "Claude, your key"),
                                         ("no", ""), ("no", "")]),
    ("Holds a conversation", [("yes", "Crescendo, your key"), ("yes", "up to 3 turns"), ("yes", "adapts to each reply"), ("no", ""), ("no", "")]),
    ("Ready-made attack library", [("yes", "public collections"), ("yes", "the largest: 42 families; the page runs 24"), ("yes", "datasets and jailbreak templates; not used in our runs"),
                                   ("no", ""), ("no", "")]),
    ("Marks each reply itself", [("yes", "PASS or FAIL"), ("yes", "its own checks"), ("yes", "success or failure"), ("yes", "held or BROKEN"),
                                 ("no", "not set up")]),
    ("You give it", [("", "A settings file (YAML, plain text) describing the chatbot and its rules. Promptfoo also has its own setup web page; we used the file"),
                     ("", "One command typed in a terminal, plus a small settings file saying where the chatbot is"),
                     ("", "A short Python program: where the chatbot is, the goal, and the attack method"),
                     ("", "A Python program: a small function that sends one message to the chatbot, and the rule each reply must keep"),
                     ("", "A Python program holding the messages to send")]),
    ("It writes", [("", "Two files (the attacks; every reply marked PASS or FAIL) and a results page in the browser"),
                   ("", "A report file of every attack and reply, and a report page to open in a browser"),
                   ("", "Prints one result line per goal in the terminal (success or failure); saves no file itself"),
                   ("", "Prints one line per attack in the terminal (held or BROKEN); saves no file itself"),
                   ("", "A log file of every message and reply, opened in its own viewer page")]),
]
ARSENAL_NOTE = ("“Your key”: Claude, through our Claude key. The terminal is the text window "
                "where commands are typed (PowerShell on Windows); whatever a tool prints or saves, our logger keeps every message for all five. Giskard "
                "and Inspect AI resend Promptfoo’s attacks; their own attack features are in separate packages we have not installed "
                "(giskard-scan, inspect-evals).")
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
