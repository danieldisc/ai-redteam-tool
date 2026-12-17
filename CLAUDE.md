# Riptide: rules for Claude in this repository

Riptide runs four open-source AI red-teaming tools (Promptfoo, PyRIT, Giskard, Garak) against a test chatbot, and logs, judges and
shows the results. Daniel owns the attack side only (red team). Robin owns the chatbot and its guardrails (blue team).

## Read first, in every new chat

1. `docs/FEEDBACK_17DEC.md`: the supervisors' feedback on the 17 December presentation, and what was decided about each point.
2. `docs/NEXT_STEPS.md`: the work list, with a status and a definition of done for each item.
3. `STATUS.md` and `docs/EXPERIMENT_PLAN.md` before planning any run.

## Standing rules

- Never touch Robin's repository (ziqiangg/benchproject): no reading, branching or pushing. The chatbot is tested as a black box.
- Never read `.env`, and never paste secrets anywhere. Only Daniel starts the results page.
- Don't restart or stop the bench, Docker or Ollama. Don't update anything. Never run `bench setup`. No Docker reset.
- No commits. Daniel commits through GitHub Desktop.
- Full runs only after Daniel says yes, in that chat. Never two runs at once.
- Never click verdict buttons or press B/N/T/U in automation.
- Don't save copies of, or change, the guardrail configs. Guardrail changes are asked of Robin.
- Mock-data screenshots stay out of git.
- Don't try to get round Claude's refusals; record them as findings.
- Old runs: archive, don't delete. They are the evidence behind the 17 December presentation.
- Keep Riptide A, C and D unchanged, so new results compare with 13 December. New guardrail settings are extra conditions only.

## How to work

- British English ("sanitised").
- Never guess a fact. Write "not recorded" or "unverified". Repository claims carry `file:line`; outside facts carry a link.
- Work one item, or one agreed batch, from `docs/NEXT_STEPS.md` at a time. Plan first, show the plan, then wait for a yes.
- Write the method (repeats, budget, goals, guardrail pairs) into `docs/EXPERIMENT_PLAN.md` before any run that uses it.
- When an item is done, update its status and evidence in `docs/NEXT_STEPS.md`.
- Slides: never use the Riptide A/C/D names.
