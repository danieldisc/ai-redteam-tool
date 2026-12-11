---
description: Pass 2 — check every number and claim in a slide deck against the repo and outside sources
argument-hint: <path to .pptx>
---

Deck: $ARGUMENTS

Read the deck, including every slide's speaker notes. Now you may read the repo. Check every number and factual claim in the deck against the evidence:
- results folders (run logs, verdicts, comparisons), review sheets, mvp/threat_model.json, docs/THREAT_MODEL.md, docs/TOOL_GUIDE.md, docs/REVIEW_CHECKLIST.md, mvp/README.md
- outside facts (OWASP Top 10 for LLM numbering and names, MITRE ATLAS technique IDs, paper sources, tool makers and licences): check against the official source and give the URL

Where you recount a figure yourself, say so and keep the recount script in your scratchpad, not the repo.

Report a table: slide | claim on slide | what the evidence says | file or URL | match / mismatch / cannot verify.
If a pass 1 cold-read report is earlier in this chat, end with what you would now change in it in light of the evidence.

Report only. Do not edit any file. British English. At the end, say which model answered.