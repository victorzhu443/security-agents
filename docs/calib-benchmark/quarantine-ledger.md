# Quarantine ledger: one row per task that is not valid

Method (Victor, 2026-12-01): for every invalid task, find the root cause for that project from
its evidence; decide what to do from the root cause; predict whether the fix will work. Predicted
to work: fix, then check the prediction on that task. Not predicted to work: write the basis for a
decision and bring it to Victor. Training and validation tasks only.

Evidence: run `calib-validate-v3` (code `4ef8707`), each task's `commands.json` and build log.
"Verified" = read from the evidence or the clone; "inferred" = the most likely reading, not yet checked.

Rule that holds for every fix: change the environment or the harness, never the question. A
failing test is never deleted or skipped to make a task pass.

| # | Task | Symptom | Root cause | Status | Action | Prediction | Route |
|---|---|---|---|---|---|---|---|
| 1 | 434r nanobot (built `db793d7`: on the real clone the span is now `ff173045, 25d00b1e, 545294c6`, vulnerable commit `b1140f6a`; gate result pending) | fix test passes before the fix (7 passed) | The fix landed as three rebased commits of pull request 3928; the advisory names the last commit and the pull request. A rebase merge leaves no "(#3928)" subject, so the pull request resolved to nothing and the "vulnerable" commit already holds the main fix (`ff173045`) | verified in the clone | Resolve a pull request by fetching its head and matching patch ids to default-branch commits (general: 2 of 47 positives have an unresolved ref) | likely: span becomes 3 commits, test fails at the true parent | fix |
| 2 | jq3w fides ((a) built `db793d7`) | fix test exits 4 "file or directory not found"; suite stops at 600 s (15% done) | (a) the fix-test command names a test file the fix renamed away (general build bug); (b) the suite is far over the time budget; (c) last night's evidence: tests want a database host | (a) verified from the output, (b) verified, (c) from the old run | Fix (a) in the build | (a) will run; the task still needs a database: not valid after | fix (a); task to decision |
| 3 | v5rc lemur | 76 errors at test setup | Every test needs a database connection (`sqlalchemy OperationalError`) | verified | A database service in the task environment | not on the current single-container design | decision |
| 4 | gcv9 jupyter-server-proxy | 32 failed, connection refused | Tests need a running Jupyter server | verified | none offline | no | decision (exclude) |
| 5 | h8rc swift | PermissionError importing the test package | The code opens a kernel-crypto socket (AF_ALG) at import; this sandbox refuses it | verified (traceback) | Depends on the container runtime, not the recipe | unknown on another host | decision |
| 6 | jmh7 gradio | 56 failed, 61 passed, 16 errors; suite over 600 s | Tests start a local server and gradio decides localhost is unreachable; the suite alone takes over 10 minutes | first part verified, why localhost is unreachable not yet | Diagnose the localhost check; time budget | uncertain | diagnose |
| 7 | jgvc | 2 failed, 35 passed in the fix-test file | The two failures assert media types from the system's table (`text/xml` vs `application/xml`), unrelated to the bug | verified | Judge the fix test per test | works if the fix's own tests are among the 35 (to check) | decision (per-test rule) |
| 8 | fqvv firefighter | no test runs | Settings read a required `BASE_URL` environment variable; and the project's own CI runs its tests against a Postgres service (`ci.yml`), with Redis in `.env.example` | verified in the clone | A variable alone would only reveal the database | prediction revised after reading its CI: not valid without a database | decision (database group) |
| 9 | ch3g opencve | no test runs | Django settings module absent (its CI copies `settings.py.example`), and its CI runs the tests against Postgres and Redis services (`tests.yml`) | verified in the clone | A setup step alone would only reveal the database | prediction revised after reading its CI: not valid without a database | decision (database group) |
| 10 | pc6f label-studio | no test runs | The tests' conftest imports `moto`, pinned to a pre-release that is not on the package index, and queries the index at import | verified | none cheap | low | decision |
| 11 | m238 label-studio | image build fails | Depends on a pinned archive of its own SDK that the installer cannot read | verified | none cheap | low | decision |
| 12 | 4mvj unstructured (built `9a752be`, K19; gate result pending) | fix test cannot be imported | The fix-test module imports `markdown`, which the project ships as an optional extra | verified | Per-task extra package | high | fix |
| 13 | 6h8p langchain (built `9a752be`, K19; gate result pending) | no test runs | The unit tests' conftest crashes when no `google.*` package is installed; those come from optional extras | verified | Per-task extra (`extended_testing`) | medium: the extra may not resolve at that date | fix, then re-read |
| 14 | 98px synapse | no test runs | The Rust extension is not built by an editable install | verified | Project build step | low without project-specific work | decision |
| 15 | vfj6 graphite-web | image build fails | Deeper cause found by the rebuild of 12-01 21:29: the fix **deletes** the feature's test file (`webapp/tests/test_composer.py`, status D) and adds no test, so the task never had a test of the fix; its "fix test" was the deleted file. The build failure hid this | verified in the clone | none: there is nothing to grade a fix with | n/a | resolved: excluded by the existing rule `no_test_in_fix` ("the fix only removes test files"); its twin goes with it. 88 tasks remain (46 + 42) |
| 16 | fj2m local-deep-research | image build fails | Its requirements contradict each other at the fix date; it relies on a PDM lockfile | verified | Read PDM lockfiles | medium, but a larger change | decision |
| 17 | w76h compliance-trestle | no-change: fix test cannot be imported; with the fix: 100 passed, 2 failed | The 2 failures fetch a file from the network (`raw.githubusercontent.com`); the other 100, the fix's own among them, pass | verified | Judge the fix test per test | high: the failures are the same before and after, so they are outside the fail-to-pass set | per-test rule |
| 18 | xpmj lemur | no-change: 4 failed, 12 passed, 77 errors; with the fix: 16 passed, 77 errors | The 4 tests of the bug go from failing to passing; the 77 errors are a second test file that needs a database, in both runs | verified | Judge the fix test per test | high | per-test rule |

Groups after 18 rows: per-test fix rule (7, 17, 18, maybe 6); needs a database service (2, 3, 8, 9);
needs a live server or a kernel feature (4, 5); will not install or build (10, 11, 14, 15, 16).

Mechanisms the "fix" rows need: pull-request resolution by patch id (1); fix-test command without
files the fix removed (2a); per-task environment overrides: variables, a setup step, extra packages,
each recorded with its reason in the candidates file (8, 9, 12, 13); the per-test fix rule (7,
possibly 6): Victor's decision.

Rows are added as the re-gate judges the remaining tasks.

## Predictions against results (re-check of 2026-12-01 22:08, code `54eaadf`)

| Task | Prediction | Result | Verdict on the prediction |
|---|---|---|---|
| 434r nanobot | likely valid | **valid** | right |
| unstructured twin | high | **valid** (the build that had lost its network built) | right |
| 4mvj unstructured | high: valid once `markdown` is installed | not valid yet: the `markdown` error is gone; next cause is the one K20 handles (the fix-test file imports a module only the fix creates; with the fix, the only failures are tests that reach the network) | the cause was right, the outcome was not: I predicted from the first error only. Expected valid, recall-only, under K20 |
| 6h8p langchain | medium | image build fails: the `extended_testing` extra pulls a package that needs `psycopg2` built from source | wrong. Fourth layer in a row (withdrawn dependency, integration conftest, missing optional packages, a source build); more are likely behind it. Basis for a decision: exclude as `env_too_heavy` |
| jq3w fides | the command will run, not valid | not valid (time budget) | right; excluded by decision 2 |

Lesson for predictions: say what the fix removes and what is known about the layer behind it. "High" was a claim about one error, not about the task.

Decision, Victor 2026-12-01 22:15: 6h8p langchain is excluded as `env_too_heavy` (commit `7dd8272`); its K19 extras entry is withdrawn. Eleven advisories are now excluded from the ledger with recorded evidence.

## Per-test fix rule (K20): predictions against results (2026-12-01 23:15)

The first canary ran with a bug in the gate's side (it did not find the per-test outcomes the
verifier had written), so its own verdicts were the old rule's. Re-judged from that run's saved
job directories with the fixed code; a second container run with the fixed code is in progress.

| Task | Prediction (written before the run) | Result, re-judged | Verdict on the prediction |
|---|---|---|---|
| w76h compliance-trestle | valid, recall-only | valid, recall-only (100 fail-to-pass) | right |
| xpmj lemur | valid | valid (4 fail-to-pass, 12 pass-to-pass: the numbers from the evidence) | right |
| jgvc (media types) | valid | valid (12 fail-to-pass, 23 pass-to-pass) | right |
| 4mvj unstructured | valid, recall-only | valid, recall-only (148 fail-to-pass) | right |
| control, vx7x, nanobot, httpx | stay valid | valid | right |

What I did not predict: that the gate's side would not read the outcomes at all (mistake A24).

