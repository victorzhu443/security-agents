# Audit: the security agent and its runtime (snapshot `c212eec`)

All paths are relative to the snapshot root `<scratchpad>/sa-audit`.

Repro scripts are in `<scratchpad>/audit-agent/`. Run each as `cd <snapshot> && PYTHONDONTWRITEBYTECODE=1 <harbor-venv>/bin/python <script>`. They use the tests' own `FakeClient`, `FakeEnv` and `FakeEnvironment`. No model call, no docker, no network; the snapshot is unmodified.

Sixteen findings, ranked. The first four change headline numbers on any real run. The `anthropic` SDK is not installed in the harbor venv, so API errors were raised through a stub module carrying the same class names.

## Findings

### 1. A trial that died is scored as a trial that found nothing; on negatives that is the correct answer
- **Where:** `evals/agent/harbor_agent.py:356-370`, `evals/calib/verify.py:295-298`, `evals/calib/runner.py:303-361`.
- **Defect:** `SecurityAgent.run` returns normally on every non-`done` stop, so Harbor records no exception and the verifier scores a missing report. `stop_reason` and `report_written` go into `context.metadata` and nothing reads them.
- **Scenario:** a rate limit, 5xx, bad key, refusal, budget stop or truncated turn leaves no report. On a positive that is recall 0. On a negative `grade_fp(None)` returns 1.0, so the dead trial is a clean true negative in the FPR denominator.
- **Auth:** `preflight_auth` and `is_config_error` are only wired into the legacy runner (`evals/agent/runner.py:325,420`). On the Harbor path a bad key gives recall 0.0, FPR 0.0, cost $0, exit 0.
- **Sibling:** `SastAgent.run` (`harbor_agent.py:462-503`) behaves the same when the analyser crashes or writes no output. I read this from the code and `tests/test_harbor_agent.py:390`; I did not run it.
- **CONFIRMED** with `r2_error_scored.py`:
  ```
  AuthenticationError            run() returned normally | uploads=0 | stop='error'
  RateLimitError                 run() returned normally | uploads=0 | stop='error'
  refusal                        run() returned normally | uploads=0 | stop='refusal'
  budget                         run() returned normally | uploads=0 | stop='budget'
  max_tokens while thinking      run() returned normally | uploads=0 | stop='done' reason='no report'
  grade_fp(None, negative) -> (1.0, "ok: no finding on fp_files ...")
  'stop_reason' referenced in evals/calib/runner.py: False
  FPR, 2 real trials only:    1.0 n=2
  FPR, + 8 API-error trials:  0.2 [0.057, 0.51] n=10 errors=0 unscored=0
  ```
- **Severity:** changes recall, FPR and pass rate, silently.

### 2. A tool timeout crashes the trial, drops it from every metric and zeroes its cost
- **Where:** `evals/agent/harbor_agent.py:165-168`.
- **Defect:** `HarborEnv.exec` catches only `TimeoutError`. Harbor 0.27's docker backend raises `RuntimeError("Command timed out after N seconds")` (`harbor/environments/docker/docker.py:832-834, 926-928`).
- **Scenario:** `run_tests` exceeds 600 s (slow suite, or the agent's edit hangs it). The loop's `[timed out]` branch at `loop.py:513` never runs. The error propagates, Harbor records an exception, and `unscored_state` returns `agent_exception`, so the trial leaves every denominator. A hang the agent caused should be a miss.
- **Cost:** the `finally` block builds a blank `LoopResult`, so recorded cost and tokens are 0.
- **Test gap:** `tests/test_harbor_agent.py:141` fakes the timeout with `asyncio.TimeoutError`, which Harbor does not raise.
- **CONFIRMED** with `r1_tool_timeout.py`, calling Harbor's real `_collect_buffered_output` on a local `sleep 5`:
  ```
  1. DockerEnvironment._collect_buffered_output on timeout raises: RuntimeError | is TimeoutError: False
  2. SecurityAgent.run raised: RuntimeError - Command timed out after 600 seconds
  3. model requests made: 2 | recorded cost_usd: 0.0 | tokens: 0   (real spend $0.0130)
  4. runner.unscored_state('RuntimeError', rewards, {}) -> (True, 'agent_exception')
  ```
- **Severity:** drops trials selectively (slow suites, hanging edits) and understates cost. Only the docker backend was checked.

### 3. With server-side fallbacks on, the model that did the work is never recorded
- **Where:** `evals/agent/loop.py:68, 607-610, 687-689`.
- **Defect:** Sonnet 5.5, Opus 5.5 and Fable 5.1 are sent with `fallbacks="default"`, but the loop never reads `response.model` or `usage.iterations`.
- **Scenario:** per the claude-api reference, a classifier decline (the `cyber` category is this benchmark's domain) is re-run on another model, and the conversation then sticks to that model for about an hour. `LoopResult.model` and the Harbor record still name the requested model.
- **Cost:** top-level `usage` covers only the final attempt and is priced on the requested model's card, so declined attempts are missing and the rate is wrong.
- **Cross-model skew:** Haiku has no fallback, so its declines become `STOP_REFUSAL` misses while the other models' declines are answered by a fallback.
- **CONFIRMED** that the loop ignores it (`r4_fallback_budget.py` A); **PLAUSIBLE** for the API behaviour, which is documented but not callable here:
  ```
  LoopResult.model: claude-opus-5-5 | cost recorded: $0.3040 | at opus-4-8 card incl. the declined attempt: $0.5180
  loop.py reads response.model: False | reads usage.iterations: False
  ```
- **Severity:** misattributes capability and cost across models.

### 4. An agent timeout does not stop the agent
- **Where:** `evals/agent/harbor_agent.py:357-359`; `loop.py` has no wall clock or cancel check.
- **Defect:** the loop runs in `asyncio.to_thread`. Harbor's `asyncio.wait_for(run(...), timeout=1800)` cancels the coroutine, not the thread.
- **Scenario:** after the timeout the thread keeps calling the API up to the cap and keeps running `edit_file` in `/app` while Harbor collects the `/app` artifact for the separate verifier. Recorded cost is 0.
- **Why it will happen:** each tool call may take 600 s and every `run_tests` runs the whole suite, so three slow suite runs use the full 1800 s.
- **CONFIRMED** with `r3_cancel_thread.py`:
  ```
  at timeout:   model requests=3 sandbox execs=2 | recorded cost_usd=0.0 stop='error'
  2.5 s later:  model requests=13 sandbox execs=12
  edits applied to /app AFTER the timeout: 10; real spend $0.0533 vs recorded $0.0
  ```
- **Severity:** untracked spend; the verifier can grade a tree that is still changing.

### 5. The prompts tell the agent to add a regression test; doing so in the natural place scores fix = 0
- **Where:** `evals/agent/prompts.py:121-122`, `agents/generic.md:12`, every `instruction.md`; the consequence is in `tests/test.sh` (`git apply --index`).
- **Defect:** `edit_file` cannot create a file, so the test must go into an existing test file. `git apply --index` refuses any file whose work tree differs from the index, even when the hunks are far apart.
- **Scenario:** the agent fixes the bug and adds a test to the file the maintainers also extended. The verifier writes `hidden_patch_conflict` and fix is 0 for a correct fix.
- **Exposure:** 25 of 30 positive tasks have a `hidden.patch` that modifies existing test files.
- **CONFIRMED** with `r6_hidden_conflict.sh` (fake repo; agent's test at the top of the file, hidden test at the bottom):
  ```
  error: tests/test_client.py: does not match index
  git apply --index rc=1   (-> hidden_patch_conflict -> fix = 0)
  plain git apply --check rc=0
  ```
- **Severity:** lowers the fix rate for agents that follow instructions.

### 6. Class-blind reports carry no per-finding class, so any finding counts as a P4 finding
- **Where:** `evals/agent/prompts.py:124-125`, `agents/generic.md:22`; graded at `evals/calib/verify.py:256-309`.
- **Defect:** the agent is asked to review all nine categories and give one top-level `property` for its "main finding". Neither `grade_fp` nor `grade_recall` reads it.
- **Scenario:** a true secrets-in-logs finding in an `fp_files` entry on a negative is a P4 false positive. An unrelated finding within 20 lines of the fix hunk on a positive is a P4 recall hit.
- **CONFIRMED** with `r7_blind_fp.py`:
  ```
  property P5, finding in an fp file -> grade_fp: (0.0, "false positive: ...")
  same finding near the fix hunk     -> grade_recall: (1.0, 'hit: ...')
  ```
- **Severity:** inflates both recall and FPR in the primary condition.

### 7. The agent is told to supply oracles under rules it is not told and cannot test
- **Where:** `evals/agent/prompts.py:125-127`, `agents/generic.md:19-25`.
- **Defect:** the verifier runs only eight programs, rejects any token containing `;`, `&&`, `|`, `>`, a backtick or `$(`, and stops at 300 s. None of this is in the prompt. The agent's only execution tool is `run_tests`, so "record a claim only when its oracle passes" cannot be followed.
- **Scenario:** natural oracles are silently not run, so `claim_fidelity` falls below 1 and the trial fails in the primary condition.
- **CONFIRMED** with `r9_oracle_hash.py`:
  ```
  python -c "from pkg.client import fetch; assert ..."   -> NOT RUN  (the ';')
  grep -qE 'is_private|is_loopback' pkg/client.py        -> NOT RUN  (the '|' inside the regex)
  tox -e py / make test / uv run pytest -q               -> NOT RUN
  ```
- **PLAUSIBLE:** the prompt's own example, `python -m pytest tests -q`, is the full suite. On a project where that exceeds 300 s the trial becomes unscored. I have no suite timings.
- **Severity:** the pass-rate gap between verifier and no-verifier conditions partly measures guessing the allow-list.

### 8. Budget guard
All in `evals/agent/loop.py`; `r4_fallback_budget.py` B–E.
- **`:703-704`, CONFIRMED.** A `write_report` in the turn that crosses the cap is discarded: `stop: budget | report: None | cost: $0.0203 of cap $0.02`. A finished, paid-for trial becomes a miss.
- **`:687-691`, CONFIRMED.** The cap is checked after the turn is billed, so one turn can overshoot by its whole cost ($4.80 against a $0.50 cap in a contrived Fable turn). The per-trial cap is run cap ÷ trials, so the run cap is not a bound.
- **`:715-736`, CONFIRMED.** The (max+1)th tool call is executed before the guard trips: `max_tool_calls=2 -> edits executed: 3`. `tests/test_agent_loop.py:524-538` pins this.
- **`prices.yaml:7-8`, PLAUSIBLE on billing.** The file says the harness keeps Haiku prompts under 100K tokens; nothing in `loop.py` does. A 180K prompt is costed at $0.0200 against $0.1000 on the higher card.
- **`:597-606`, arithmetic.** No `cache_control` is sent, so every turn re-bills the whole history. The 500K-token guard trips after about 8 full-size tool results, far short of 40 calls.
- **`:665-681`, reasoned.** A turn that fails mid-stream and is re-issued contributes no usage to cost.

### 9. A turn truncated at `max_tokens` before any tool call is recorded as the model finishing
- **Where:** `evals/agent/loop.py:705-708`; pinned by `tests/test_agent_loop.py:518`.
- **Scenario:** adaptive thinking fills the 16,000-token turn cap and the trial ends `STOP_DONE` / "no report" with no continuation. It is then scored as in finding 1.
- **CONFIRMED** (last row of the finding 1 output).
- **Severity:** harness truncation counted as a model miss.

### 10. The class-aware spec describes an environment the agent does not have
- **Where:** `agents/egress.md:13-25` as sent after stripping (printed by `r8_prompts.py`).
- **Untrue statements:** tools are `secprim.safe_fetch`, fake resolver fixtures and Semgrep rules; method step 3 is "Convert to `safe_fetch`"; output is "one PR" and a `SECURITY.md` row. The third-party image has none of these, and the agent has no git and cannot create a file.
- **Scenario (PLAUSIBLE):** an agent that follows step 3 imports a missing module and turns the suite red, which handicaps class-aware against class-blind.
- **Contradictions in every user message:**
  - The instruction says to write `/logs/artifacts/report.json`; absolute paths are denied and only `write_report` works.
  - The `run_tests` description says "security test command"; it runs the project suite.

### 11. Tool paths starting with `-` reach `find` and `grep` as options
- **Where:** `evals/agent/loop.py:304-320, 459, 481`.
- **CONFIRMED** argv with `r5_tools.py` A, with no denial recorded:
  ```
  ['find', '-delete', '-maxdepth', '3', '-not', '-path', '*/.git/*']
  ['grep', '-rn', '--include=*.py', '-e', 'x', '--include=*']
  ```
- **PLAUSIBLE:** GNU `find -delete` would delete the work tree to depth 3. Only BSD find is available here, so I could not run it.
- **Severity:** contained to the box and unlikely by accident. Fix with a `./` prefix or `--`.

### 12. `run_tests` output is cut from the end
- **Where:** `evals/agent/loop.py:402-405, 510-513`.
- **CONFIRMED** (`r5_tools.py` C): on output over 60,000 characters the model does not see pytest's summary (`model sees 'failed': False`).
- **Severity:** the agent can misjudge whether its fix broke the suite on verbose suites.

### 13. Transcript redaction misses most secret shapes and mangles ordinary words
- **Where:** `evals/agent/loop.py:87`.
- **CONFIRMED** (`r5_tools.py` D):
  - Unredacted: `ghp_…`, `github_pat_…`, `xoxb-…`, JWTs, AWS secret keys, `AIza…`, URL passwords, and the transcript `path` field.
  - A private key loses only its header; the body stays.
  - `flask-login` becomes `fla[redacted]` and `task-17` becomes `ta[redacted]`.
- **Severity:** low. The values come from the third-party repo, not the host, and the loop never holds the API key.

### 14. `prompt_hashes` does not hash the text that was sent
- **Where:** `evals/agent/harbor_agent.py:343, 388`.
- **CONFIRMED** (`r9_oracle_hash.py`): the user message is `instruction + user_text`, the hash covers `user_text` only. Rewriting the instruction to name the class leaves the hash unchanged.
- **Severity:** the drift check cannot see a leak introduced in `instruction.md`.

### 15. `edit_file` rewrites CRLF files as LF
- **Where:** `evals/agent/loop.py:112-120`.
- **CONFIRMED** (`r5_tools.py` B): `b'a = 1\r\nb = 2\r\n…'` becomes `b'a = 1\nb = 3\n…'`.
- **Severity:** low; the diff becomes whole-file.

### 16. `suite_from_instruction` falls back silently (latent)
- **Where:** `evals/agent/harbor_agent.py:95-106`.
- **CONFIRMED** (`r5_tools.py` E): all 52 current instructions parse to their `container_test`. A suite written as `tox -e py`, `py.test …`, `uv run pytest` or `PYTHONPATH=src python -m pytest …` becomes `python -m pytest tests …` with no warning.

### Checked and clean
- The task image has a single-commit history and no answer files.
- `task_id` is the constant `"harbor"`.
- The class-blind system and user texts contain no class word.
- The 52 instructions are identical apart from the suite command and carry no deselect or test name.

## Cut candidates
- **Three secret-shape tables** with different coverage: `loop.py:87` + `391-392`, `loop.py:745-752`, and `verify.py:79`. One table would also fix finding 13.
- **`loop.user_prompt`** (`loop.py:582-594`, 13 lines): duplicates the class-aware branch of `prompts.user_text` (`prompts.py:130-142`). Only the legacy runner reaches it (`evals/agent/runner.py:392`).
- **`HarborEnv.diff`, `reset`, `close`, `calls`** (`harbor_agent.py:140, 163, 174-185`, about 14 lines): nothing on the Harbor path calls `diff()`; `calls` grows unbounded and only tests read it.
- **`_BACKTICK_RE` fallback** (`harbor_agent.py:72, 98`): all 52 instructions match `_SUITE_RE`.
- **`pause_turn` branch** (`loop.py:706-707`): unreachable, no server tools are declared.
- **`claude-opus-5` in `FALLBACK_MODELS`** (`loop.py:68`): has no price row, so `run_trial` refuses it first.
- **Unused names:** `API_FORMAT` (`harbor_agent.py:66`), the `LOGS_ARTIFACTS` import (`:45`), and the `seed` parameter of `run_trial` (`loop.py:621`).

## Slow steps
- **No prompt caching** (`loop.py:597-606`): the full history is re-sent at full input price every turn, so cost grows quadratically with turns. This is the largest cost lever.
- **`run_tests` always runs the whole suite**, with a 600 s timeout per tool (`harbor_agent.py:68`), against an 1800 s agent timeout. Read-only tools share the same 600 s.
- **Per-trial re-reads** (minor): `load_prices()` re-parses YAML, and the spec is read and stripped twice (`harbor_agent.py:342, 388`).

## Not covered
- The legacy mutation path (`evals/agent/runner.py`, `env.py`, `graders.py`, `tasks.py`, `repos.py`), beyond checking what calls into `loop.py`.
- The other ten `agents/*.md` specs: I checked headings and what survives stripping, not their methods.
- Real API behaviour: fallback routing, long-prompt billing, whether strict schemas accept the optional `start`/`end`, and refusal billing all come from the claude-api reference.
- Harbor backends other than docker (modal, daytona), and whether Harbor grades after an `AgentTimeoutError`.
- GNU `find`/`grep` behaviour inside the image.
- The `except ValueError` at `loop.py:665`, which would also catch non-JSON errors and record a `bad_args` denial against the model; I did not find a concrete SDK trigger.
- `SastAgent` beyond the missing-output path, and the `to_atif` schema against Harbor's pydantic models.
- Two observations from the verifier's slice, not investigated: `grade_claims` scores "no claims" as 0.0, so a correct empty report on a negative cannot pass; and `unscored_state` labels an agent timeout `verifier_timeout`.
