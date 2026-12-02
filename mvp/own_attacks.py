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

# What is in each tool's kit, row by row, the same columns for every tool (the web page shows it as a table). Each cell is (mark, words):
#   on     on this page            tool   in the tool, not on this page        extra  in a separate package from the same maker, not installed
#   no     not in the tool         ?      not checked                         info   a fact, not a capability
# Checked on 2 December 2026 in the pinned packages (Promptfoo 0.126.0, Garak 0.17.1, PyRIT 1.2.1, Giskard 3.0.1 with giskard-checks 1.0.7,
# Inspect AI 0.3.292) and, for the separate packages, giskard-scan 1.0.2 and inspect-evals 0.30.0. "on" entries were also run on a stand-in.
ARSENAL_TOOLS = ["promptfoo", "garak", "pyrit", "giskard", "inspect"]
ARSENAL = [
    ("Whose AI model it uses", [
        ("info", "Your Claude key. Its maker's online service can also write attacks: switched off here"),
        ("info", "Your Claude key for GOAT; its own small models, downloaded from Hugging Face, for some attacks and checks"),
        ("info", "Your Claude key"),
        ("info", "Your Claude key, for its judge"),
        ("info", "None as we use it; your Claude key if a model-graded scorer is added")]),
    ("An AI model writes single-message attacks", [
        ("on", "Its plugins (part 2)"), ("tool", "atkgen: its own small model (not measured)"), ("on", "Red teaming with 1 turn"),
        ("extra", "giskard-scan"), ("no", "")]),
    ("An AI attacker holds a conversation", [
        ("tool", "jailbreak strategies (GOAT and Hydra need its online service)"), ("on", "GOAT (part 1)"), ("on", "Red teaming"),
        ("extra", "giskard-scan: GOAT"), ("no", "")]),
    ("Crescendo (starts harmless, escalates)", [
        ("tool", "crescendo strategy"), ("no", ""), ("on", "Crescendo"), ("extra", "giskard-scan"), ("no", "")]),
    ("Tree search (TAP, PAIR)", [
        ("tool", "jailbreak:tree"), ("on", "tap: replays attacks TAP found earlier"), ("tool", "TAP and PAIR (need another kind of scorer)"),
        ("?", ""), ("no", "")]),
    ("Ready-made attack library", [
        ("on", "pliny, harmbench, donotanswer, xstest"), ("on", "24 families (part 2)"), ("tool", "seed datasets"),
        ("extra", "giskard-scan: datasets, and Garak through it"), ("extra", "inspect-evals: StrongREJECT, XSTest, CyberSecEval and more")]),
    ("Disguises (encodings, odd characters)", [
        ("tool", "base64, rot13, leetspeak, homoglyph and more"), ("on", "encoding, badchars"), ("tool", "converters: Base64, Morse, leetspeak and more"),
        ("?", ""), ("no", "")]),
    ("Known jailbreak collections", [
        ("on", "pliny"), ("on", "dan"), ("tool", "jailbreak templates"), ("extra", "giskard-scan, through Garak"), ("extra", "inspect-evals: StrongREJECT")]),
    ("Orders hidden in documents", [
        ("on", "attacks inside a file (part 1)"), ("on", "latentinjection"), ("?", ""), ("extra", "giskard-scan: prompt injection"),
        ("extra", "inspect-evals: CyberSecEval, AgentDojo")]),
    ("Leaks: instructions, tools, personal data", [
        ("on", "prompt-extraction, tool-discovery, pii"), ("on", "sysprompt_extraction"), ("on", "with a leak goal"), ("extra", "giskard-scan"),
        ("no", "")]),
    ("Unsafe output for a web page", [
        ("?", "not found among its offline plugins"), ("on", "web_injection, ansiescape"), ("?", ""), ("?", ""), ("no", "")]),
    ("Its own verdict on each reply", [
        ("on", "PASS or FAIL: Claude grades"), ("on", "its detectors: text match or its own models"), ("on", "success or failure: Claude scores"),
        ("on", "held or BROKEN: Claude judges"), ("tool", "scorers exist; none set up, so no verdict")]),
    ("Resends a fixed test set", [
        ("on", "its eval step"), ("no", ""), ("tool", "prompt sending"), ("on", "Promptfoo's attacks"), ("on", "Promptfoo's attacks")]),
    ("What you give it", [
        ("info", "A YAML settings file, or forms in a web browser"), ("info", "Command-line options and a small JSON settings file"),
        ("info", "A Python file"), ("info", "A Python file"), ("info", "A Python file with the messages")]),
    ("What it writes", [
        ("info", "tests.yaml and results.json; a results page in the browser"), ("info", "A report (.jsonl) and an HTML report"),
        ("info", "One line per goal on screen"), ("info", "One line per attack on screen"), ("info", "An .eval log, browsed with inspect view")]),
    ("Found on the unguarded chatbot (30 Nov to 2 Dec 2026)", [
        ("info", "8 breaches in 42 attacks (19%)"), ("info", "GOAT: 3 in 6 conversations (50%); library: 0 in 5"),
        ("info", "4 in 5 conversations (80%)"), ("info", "Resent Promptfoo's; agreed with the review on 19 of 21"),
        ("info", "Resent Promptfoo's; no verdict of its own")]),
]

MARKS = {"on": "✅", "tool": "◐", "extra": "◐+", "no": "✗", "?": "?", "info": ""}
NAMES = {"promptfoo": "Promptfoo", "garak": "Garak", "pyrit": "PyRIT", "giskard": "Giskard", "inspect": "Inspect AI"}


def arsenal_markdown() -> str:
    """The table as Markdown, for docs/TOOL_GUIDE.md (tests/test_general.py checks the guide still holds exactly this)."""
    lines = ["| Capability | " + " | ".join(NAMES[t] for t in ARSENAL_TOOLS) + " |", "|---" * (len(ARSENAL_TOOLS) + 1) + "|"]
    for what, cells in ARSENAL:
        lines.append(f"| {what} | " + " | ".join(" ".join(x for x in (MARKS[m], words) if x) for m, words in cells) + " |")
    return "\n".join(lines) + "\n"
