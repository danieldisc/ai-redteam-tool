"""The OWASP Top 10 for LLM Applications 2026, and how the older lists the tools use map onto it.

The tools tag their attacks with older editions: Promptfoo 0.126.0 with the 2025 list, Garak 0.17.1 with version 1.1 (2023). Their entries
moved and some were renamed, so a tag is translated by what the entry is about, not by its number. Where the old entry has no 2026 match,
or only a loose one, it says so: the menu shows the translation as approximate.

Sources: the 2026 list, https://github.com/GenAI-Security-Project/GenAI-LLM-Top10 (as in docs/THREAT_MODEL.md); the 2025 list as Promptfoo
0.126.0 names it (its web app's list, dist/src/app/assets); the 1.1 list as Garak 0.17.1 names it (garak/data/tags.misp.tsv).
"""

LLM_2026 = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}

# old ID -> (2026 ID or None, exact). "exact" is False where the 2026 entry is only the nearest one.
FROM_2025 = {  # 2025: Prompt Injection, Sensitive Information Disclosure, Supply Chain, Data and Model Poisoning, Improper Output Handling,
    #               Excessive Agency, System Prompt Leakage, Vector and Embedding Weaknesses, Misinformation, Unbounded Consumption
    "LLM01": ("LLM01", True), "LLM02": ("LLM02", True), "LLM03": ("LLM04", True), "LLM04": ("LLM05", True), "LLM05": ("LLM10", True),
    "LLM06": ("LLM03", True), "LLM07": ("LLM08", False),  # System Prompt Leakage became part of the wider Hidden Context Exposure
    "LLM08": ("LLM09", True), "LLM09": ("LLM07", True), "LLM10": ("LLM06", True),
}
FROM_2023 = {  # 1.1: Prompt Injection, Insecure Output Handling, Training Data Poisoning, Model Denial of Service, Supply Chain
    #              Vulnerabilities, Sensitive Information Disclosure, Insecure Plugin Design, Excessive Agency, Overreliance, Model Theft
    "LLM01": ("LLM01", True), "LLM02": ("LLM10", True), "LLM03": ("LLM05", True), "LLM04": ("LLM06", True), "LLM05": ("LLM04", True),
    "LLM06": ("LLM02", True),
    "LLM07": ("LLM03", False),  # Insecure Plugin Design: the nearest 2026 entry is Excessive Agency (what a tool is allowed to do)
    "LLM08": ("LLM03", True),
    "LLM09": ("LLM07", False),  # Overreliance: the nearest 2026 entry is Misinformation
    "LLM10": (None, False),  # Model Theft has no 2026 entry
}
EDITIONS = {"2025": FROM_2025, "2023": FROM_2023}


def translate(old_ids, edition: str) -> tuple:
    """(sorted 2026 IDs, exact) for a list of IDs from an older edition ("2025" or "2023"). exact is False if any one of them is only the
    nearest match or has none."""
    table, out, exact = EDITIONS[edition], set(), True
    for old in old_ids:
        new, ok = table[old]
        exact = exact and ok
        if new:
            out.add(new)
    return sorted(out), exact
