# Impact record: scoring (K21), one exclusion, and moving the working files (2026-12-02)

Written after the agents for K21 had been started, which is the wrong order; the trace below
found two readers no brief covered. From now on this record is written before any brief.

Method: for every name the change touches (a field, a function, a file, a constant), search the
code for its readers; list cached or sealed state it invalidates; list scripts and documents
that name it; list running jobs it would disturb.

## 1. Scoring: where a finding counts (K21)

**The diff.** `task.json` gains `fix_zones`, `recall_rule`, `uncredited_hunks`, `no_credit_zone`
(build). `verify.grade_recall` credits by zone and `commands.json` gains `recall_facts`
(verifier). The summary gains `fpr_clean`, `fpr_twin`, `precision_pos`, `recall_v0`,
`rule_versions.recall_rule` (runner).

| Direction | What | Effect | Handled by |
|---|---|---|---|
| Upstream | `build.parse_hunks`, `fix_hunks` (old-side ranges at the vulnerable commit) | zones are computed from them; unchanged | build worker |
| Upstream | the project's source at the vulnerable commit, parsed with `ast` | a file the builder's Python cannot parse falls back to the old window | build worker |
| Downstream | `evals/calib/sast_host.py` grades the SAST baselines with `verify.grade_recall(report, task, hunks=...)` | **found by this trace.** Left alone, the agent would be scored by zones and Bandit and Semgrep by plus or minus 20 lines: the comparison the benchmark exists for would be between two rules | added to the gate worker's brief; the verifier worker keeps the call working and gives a zone-aware entry |
| Downstream | `evals/agent/graders.py` holds copies of `grade_recall` and `parse_hunks` that a test pins to `verify.py` | the pin fails or silently diverges | verifier worker keeps the old function for the pin and reports it; governor decides whether the own-harness copy follows |
| Downstream | the evidence key (`task_key`) covers `task.json` and the vendored `verify.py` | every task's key changes: all evidence is rerun (one full gate, machine time only) | next run |
| Downstream | `tests/fail_to_pass.json` is tied to the key | every list is stale until the next gate rewrites it; `calib-run` refuses to start before that (K20a) | next run |
| Downstream | the test-set seal hashes `task.json` | **found by this trace.** The seal breaks again; a second re-seal, with this reason, same 29 ids (the guard checks) | the next run's script |
| Downstream | readers of the summary: `render_calib_report`, `calib-compare`, `evals/cards.py`, `latest-calib.json` | new keys are additions; `fpr` keeps its meaning; the headline false-alarm line changes to clean projects | gate worker; the card to be checked by the governor |
| Downstream | the agent | none: zones are never shown to it; the instruction is unchanged | — |
| Comparability | results under the two recall rules | never pooled; `recall_v0` is reported beside the new value on the first run | gate worker |
| Undo | — | a task dir without `fix_zones` is graded by the old rule and stamped so | verifier worker |

**The search, redone.** The first search for readers used an unquoted `--include=*.py`; the
shell refused the pattern, two of the four searches printed an error and no result, and the
output of the other two was read as the whole answer. Redone with the pattern quoted, the search
also found: `evals/calib/negatives.py` calls `build.task_record(neg, fix_hunks={}, ...)` (the
build worker's change to that function reaches every negative); `evals/cards.py` and
`evals/gate.py` read `fpr` from the summary (its meaning must not change); and the vendored
copies of the verifier in the committed task dirs (stale until re-vendored). The three workers
started before this record were stopped, their partial work kept in a stash in each worktree,
and restarted from briefs that name these rows (contract K21, "Impact").

## 2. Excluding django-select2 (GHSA-wjrh-hj83-3wh7, reason `not_class`)

| Direction | What | Effect | Handled by |
|---|---|---|---|
| Downstream | the task set | 35 to 34 positives; its fixed twin goes with it (35 to 34 controls); both are training tasks, so the test set and the seal are untouched | next rebuild |
| Downstream | split manifests and the registry's counts | rewritten at the next `calib-split` | next run's script |
| Downstream | canary scripts that name it as the control (`canary-v1` to `v4`, `probe-neg`) | they would name a task that no longer exists | governor: new control (nanobot), scripts updated |
| Downstream | earlier evidence and reports that include it | historical; the 12-01 counts (37 of 59, then 41 judged) include it | noted where counts are compared |
| Undo | — | clear `exclusion_reason` on the candidate and rebuild | — |

## 3. Moving the working files out of the system's temporary folder

**The diff.** Clones, gate evidence, worktrees and scripts move from the session scratch folder
(cleaned by the operating system by age) to a folder under the home directory.

| Direction | What | Effect | Handled by |
|---|---|---|---|
| Upstream | anything running: the gate (tmux), agents working in worktrees | moving under them breaks them | move only when the gate is done and every agent has reported |
| Downstream | every script (17) holds the scratch path | repoint through one variable | governor |
| Downstream | git's worktree registrations | `git worktree move`, not `mv` | governor |
| Downstream | Docker: Harbor's compose projects and the VM's mounts use host paths | the home directory is mounted in the VM; job folders of finished runs hold old absolute paths in their records (history only) | check with one canary after the move |
| Downstream | `evidence.jsonl` | keyed by task id and key, not by path; reuse survives | check: a second run reuses everything |
| Downstream | the plan file, memory and documents that name the scratch path | updated | governor |
| Undo | — | move back; nothing is deleted by the move | — |

## Order of operations that follows from the three traces

1. The running gate finishes. 2. Every agent reports; K21's three sides are merged and
cross-checked; the SAST scorer follows the same rule. 3. Move the working files; one canary.
4. Rebuild (exclusion, zones). 5. Re-seal with the new reason. 6. Full gate (lists rewritten).

## What the build added to this record (2026-12-02, after the three sides were merged)

Each worker ran its own reader search and reported what this record had missed; the list is in
contract K21a ("Found by the workers' searches"). Two were fixed at merge (a free-text match on
the word "conflict"; the SAST scorer not catching the verifier's refusal), four are open with
an owner. The diff line in section 1 should read five new `task.json` keys, not four
(`zone_fallback`).

