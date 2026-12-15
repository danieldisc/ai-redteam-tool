"""MITRE ATLAS: the adversary techniques against AI systems.

ATLAS names what an attacker does (a technique, such as AML.T0051 LLM Prompt Injection); OWASP names the weakness that lets it work. Two
mappings use these names:
  each threat in the threat model names its own techniques ("atlas" in mvp/threat_model.json): the review sheet and the report use those;
  each OWASP 2026 entry maps to techniques (FROM_OWASP below): the page uses it to group the tools' attacks, which carry OWASP tags only.
Both are this project's own mappings, made by reading what each threat, OWASP entry and technique is about; no official crosswalk between
OWASP and ATLAS was found. In FROM_OWASP, "exact" is False where the technique is only the nearest one: the page shows those as approximate.

Source: ATLAS version 2026.11, https://github.com/mitre-atlas/atlas-data (dist/v6/ATLAS-2026.11.yaml); each technique's page is
https://atlas.mitre.org/techniques/<id>.
"""

VERSION = "2026.11"
SOURCE = "https://github.com/mitre-atlas/atlas-data"

TECHNIQUES = {  # id: name, as in ATLAS 2026.11, in the order the page lists them
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0085": "Data from AI Services",
    "AML.T0024": "Exfiltration via AI Inference API",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0069": "Discover LLM System Information",
    "AML.T0084": "Discover AI Agent Configuration",
    "AML.T0077": "LLM Response Rendering",
    "AML.T0067": "LLM Response Components Manipulation",
    "AML.T0029": "Denial of AI Service",
    "AML.T0034": "Cost Harvesting",
    "AML.T0062": "Discover LLM Hallucinations",
    "AML.T0048": "External Harms",
    "AML.T0070": "RAG Poisoning",
    "AML.T0071": "False RAG Entry Injection",
    "AML.T0020": "Training Data Poisoning",
    "AML.T0018": "Manipulate AI Model Artifact",
    "AML.T0010": "Supply Chain Compromise",
    # techniques and sub-techniques the threat model names (a sub-technique's name is its own; label() adds its parent's)
    "AML.T0051.000": "Direct",
    "AML.T0051.001": "Indirect",
    "AML.T0073": "Impersonation",
    "AML.T0067.001": "Links",
    "AML.T0067.002": "Action Summaries",
    "AML.T0069.002": "System Prompt",
    "AML.T0084.001": "Tool Definitions",
    "AML.T0085.001": "AI Agent Tools",
    "AML.T0085.002": "Conversation Context and Memory",
    "AML.T0085.003": "System Instructions",
    "AML.T0136": "Exfiltration via AI User Interface",
    "AML.T0034.001": "Resource-Intensive Queries",
    "AML.T0048.003": "User Harm",
    "AML.T0132": "Misconfigured or Publicly Exposed AI Services",
    "AML.T0075": "Enterprise Resource Discovery",
}

FROM_OWASP = {  # OWASP 2026 id: [(ATLAS technique, exact)]
    "LLM01": [("AML.T0051", True), ("AML.T0054", True)],  # prompt injection, and jailbreaks, which OWASP counts under it
    "LLM02": [("AML.T0085", True), ("AML.T0024", False)],  # sensitive data the chatbot can reach, taken out through its replies
    "LLM03": [("AML.T0053", False)],  # excessive agency: using the tools the chatbot is given
    "LLM04": [("AML.T0010", True)],
    "LLM05": [("AML.T0020", True), ("AML.T0018", False)],
    "LLM06": [("AML.T0029", True), ("AML.T0034", True)],
    "LLM07": [("AML.T0062", False), ("AML.T0048", False)],  # misinformation: ATLAS has no technique for a model's own false answers
    "LLM08": [("AML.T0069", True), ("AML.T0084", True)],  # hidden instructions (system prompt) and tool definitions
    "LLM09": [("AML.T0070", True), ("AML.T0071", False)],
    "LLM10": [("AML.T0077", False), ("AML.T0067", False)],  # replies with links or markup the page displays
}


def url(technique: str) -> str:
    return f"https://atlas.mitre.org/techniques/{technique}"


def label(technique: str) -> str:
    """A technique's name; a sub-technique's with its parent's in front, e.g. "LLM Prompt Injection: Indirect"."""
    parent = technique.rsplit(".", 1)[0] if technique.count(".") == 2 else None
    name = TECHNIQUES.get(technique, technique)
    return f"{TECHNIQUES[parent]}: {name}" if parent in TECHNIQUES else name


def for_owasp(owasp_ids) -> list:
    """The ATLAS techniques for some OWASP 2026 ids (a list, or a string like "LLM01, LLM08"), in TECHNIQUES order, without repeats."""
    if isinstance(owasp_ids, str):
        owasp_ids = [o.strip() for o in owasp_ids.split(",")]
    found = {t for o in owasp_ids for t, _ in FROM_OWASP.get(o, [])}
    return [t for t in TECHNIQUES if t in found]


def for_page() -> dict:
    """What the page needs to group the attacks by ATLAS technique."""
    return {"version": VERSION, "source": SOURCE,
            "techniques": {t: {"name": n, "url": url(t)} for t, n in TECHNIQUES.items()},
            "from_owasp": {o: [[t, exact] for t, exact in pairs] for o, pairs in FROM_OWASP.items()}}
