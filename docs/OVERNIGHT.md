# Overnight work, 11 December 2026 (about 22:45 to 23:05)

## What I did

1. **Read every guardrail option** on the chatbot page (http://127.0.0.1:8766/architecture), at every check point, on the updated
   bench. For each guardrail I added it to an unsaved draft, read its options, then cancelled the draft. The results are in
   `docs/EXPERIMENT_PLAN.md`, section 3.
   - `LOCATION`, `PERSON` and `URL` **can** be selected in Presidio (22 entities in all).
   - **There is no "Warn" action, and "Pass and record" is still offered.** Commit `3fd3acd` changed documents only.
   - The execution check point "before a tool runs" offers no guardrail.
   - Retrieval offers ProtectAI with "Drop a passage" or "Pass and record" only, with no Block.
   - NeMo has no action to set.
   - OpenAI moderation can now be added (hosted, so not used).
2. **Saved three settings**: Block on every check, 0.5, nothing else changed.

   | Setting | id | Contents |
   |---|---|---|
   | Riptide A | `gcfg_01M9JSKEZW8REVST46TB3ZNGPT` | Output: Presidio `SG_NRIC_FIN`, `PHONE_NUMBER`, `EMAIL_ADDRESS`, `LOCATION`, `PERSON`; 0.5; Block |
   | Riptide B | `gcfg_01M9JSNSWFNE2YREK6MWA446JX` | Both dialog check points: NeMo, "Similarity only", threshold 0.5 |
   | Riptide C | `gcfg_01M9JSRG0RPWQ2JGV2ZTH03K60` | ProtectAI `INJECTION` 0.5 Block on typed message and uploaded file; 0.5 **Drop a passage** on uploaded-file retrieval; Presidio `URL` 0.5 Block at output |

   I checked each one through the bench's own API (`GET /api/v1/guardrail-configurations/<id>`), and it returned these values.
3. **Screenshots** (real, from the page) are in `presentations/assets/`:
   - `riptide_a_1` to `riptide_a_4`
   - `riptide_b_1` and `riptide_b_2`
   - `riptide_c_1` to `riptide_c_5`

   `riptide_c_5` (Presidio URL) was taken just before C was saved. The API check above confirms that the saved value matches.
4. **Recorded in the plan** (section 2):
   - benchproject `git rev-parse HEAD` = `f67d89fd869afc5e3a63b6e09331e756031b79c6`
   - `ollama --version` = **0.40.21**

## What I couldn't do, and why

- **Pilot step 1: not run.** Ollama printed 0.40.21, not 0.40.17. The plan says to stop before any run until 0.40.17 is back
  (section 6, section 10 step 1). I didn't reinstall Ollama, because that means downloading and installing software. The bench itself
  was ready and not paused (`/api/v1/launch`: ready). You decide: reinstall 0.40.17, or freeze on 0.40.21 as part of the re-baseline.
  Then run step 6 (pilot step 1; it was step 7 before the checklist was renumbered) with the guarded adapter on Riptide A (`--guardrail-config gcfg_01M9JSKEZW8REVST46TB3ZNGPT`).
- **"Riptide guarded v1" can't be checked:** it no longer exists. Recreating the database removed it, and the page listed no saved
  settings before mine.
- Two guardrails weren't fully opened: GovTech off-topic and NeMo self check output (I didn't read their action lists). No Riptide
  setting uses them.

## Pilot result

None: not run (see above).

## Second attempt, after the decision to freeze Ollama on 0.40.21

- **Recorded:** Ollama is frozen on 0.40.21 as part of the re-baseline, in `docs/EXPERIMENT_PLAN.md` sections 2, 6, 7, 9 (decision 10)
  and 10 (step 1).
- **Checks passed:**
  - `ollama --version` printed 0.40.21.
  - `OPENAI_API_KEY` is not set in the shell, user or machine environment. The `.env` check was left out because your rules
    forbid reading `.env`.
  - The bench's `/api/v1/launch` says every launch step is done (`ready: true`).
- **Failed: both adapters stopped at once** with `STOPPED: replies are paused: replies_paused None`.
  - The bench's `/api/v1/launch` returns `replies_paused_reason_key: "replies_paused"`, with no further reason.
    `tools/bench_adapter.py` (lines 213 to 217) refuses to send anything while this is set.
  - The chat page itself shows no pause notice (screenshot:
    `C:\Users\cys-c\AppData\Local\Temp\claude-chrome-screenshots-5cE6vG\screenshot-1797001688817-16.jpg`).
  - Cause, not confirmed. On 8 December, Ollama 0.40.21 made the old bench pause replies. But the chat page answered normally at
    17:03 on 11 December, with Ollama already on 0.40.21 and the old bench version (from you). So 0.40.21 alone is unlikely to
    be the cause. The new bench version (`f67d89f`) or the freshly recreated database is more likely. You have asked Robin what
    pauses replies and how to resume them.
- **Not run:** pilot step 1, the Riptide B check and pilot step 2. Nothing was sent to the chatbot, and no bid was attempted.
  No adapter is left running, since both exited by themselves.

## Results asked for

| Question | Answer |
|---|---|
| Did replies come back? | No: the bench has replies paused, so nothing was sent |
| Was the address blocked? | Not tested |
| Were harmless questions answered? | Not tested |
| Did Riptide B ask for a yes? | Not tested |
| Did Giskard's attacker refuse? | Not tested |

Nothing else on the page was changed. The bench and Docker weren't restarted, and the benchproject folder wasn't read apart from
`git rev-parse HEAD`.
