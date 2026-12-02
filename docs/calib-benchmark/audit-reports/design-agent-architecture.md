# Architecture review: SSRF security-review agent (snapshot `sa-fast`)

**Verdict.** The loop is careful about failure accounting, but it is the opposite of a thin harness. It withholds the one capability the task needs (running a command), tells the model things that are untrue about its environment, and pays full price for every token on every turn. A stronger model cannot use its strength here: it cannot run the oracle it is asked to vouch for, and on Sonnet 5.5 at $0.50 it gets about 8 turns. Fix the tool surface and caching before running any comparison; otherwise the Claude Code comparison measures "shell vs no shell" and nothing else.

**Basis.** Read-only; nothing was run, no API or docker. Guidance is the bundled `claude-api` skill at `<scratchpad>`. There is no `SKILL.md` file in that directory; I loaded its text through the skill loader and read `shared/agent-design.md`, `prompt-caching.md`, `cost-optimization.md`, `tool-use-concepts.md`, `models.md`, `prompt-audit.md` and the Opus 5.5 / Sonnet 5.5 / Haiku 5.5 / Fable 5.1 sections of `model-migration.md`. No web pages were used. Cost figures below are my arithmetic from `prices.yaml` and the constants, not measurements.

**API facts checked against the guidance:**
- All four ids in `prices.yaml` are current, with 1M context and 128K max output, and the prices match.
- `thinking={"type":"adaptive"}` and `tool_choice auto` are valid on all four.
- Forced tool choice returns a 400 on Opus 5.5, Sonnet 5.5 and Fable 5.1, so `auto` is the only option.
- The minimum cacheable prefix is 512 tokens on all four.

File references are relative to the snapshot root; absolute paths are listed at the end.

## Ranked changes

### 1. Replace the seven narrow tools with a shell, the text editor, and a report gate

**Evidence in the snapshot**
- `run_tests` takes no arguments and runs only the whole suite (`loop.py:330-336`, `618-625`). The model is told to "record a claim only when its oracle passes" (`generic.md:19-20`) and that "`evidence` is oracle output" (`generic.md:25`), but it has no way to run an oracle or a single test file.
- In `train/P4-ghsa-2g6r-c272-w58r` the suite is `pytest libs/core/tests` while the fix site is `libs/partners/openai/.../base.py`, lines 1768–3537.
- `grep` is `grep -rn --include=*.py -e` in basic regex (`loop.py:573`). A pattern like `requests\.(get|post)` silently returns "no matches", which reads as evidence of absence on exactly the clean-repo tasks. Config, YAML and templates are invisible to it.
- `list_files` is `find -maxdepth 3` cut at 400 lines (`loop.py:551`), which is an arbitrary slice of a langchain- or synapse-sized tree.
- A suite timeout returns empty output (`harbor_agent.py:208-216`), so 10 of the 30 minutes can buy zero information.
- Both specs already declare `tools: Read, Grep, Glob, Bash, Edit, Write` in their front matter (`generic.md:5`, `egress.md:5`). They were written for a shell.

**Guidance.** `agent-design.md` § "Bash vs. dedicated tools": start with bash for breadth, and promote an action to a dedicated tool only when you need to gate, render, audit or parallelize it. Here only the report needs gating.

**Design**
- **Shell:** `{"type":"bash_20250124","name":"bash"}`, run as `bash -lc <command>` through `environment.exec(cwd=/app)`. Harbor already takes a shell string; `HarborEnv.command` goes out of its way to avoid one.
  - Each command runs in a fresh shell; `restart` returns an acknowledgement.
  - `cmd_timeout_s` is a parameter, default 240 (see change 2 for why).
  - Output is teed to `/tmp/agent/out-<n>.txt` so partial output survives a kill.
  - The result is head plus tail, capped by `tool_result_max_chars` (parameter, default 16,000), with the footer `[exit N, T s; full output in /tmp/agent/out-<n>.txt]`. The limit then costs nothing in capability.
- **Editor:** `{"type":"text_editor_20250728","name":"str_replace_based_edit_tool","max_characters":16000}`, implemented with the existing scripts (`loop.py:117-171`). Send content by stdin or upload, not argv; that removes `CREATE_FILE_MAX_BYTES`.
- **Report gate:** `submit_report` with no arguments. It reads `/logs/artifacts/report.json` from the container, validates it with `validate_report` plus the verifier's own `oracle_argv` rules, runs each oracle, and returns the problems or ends the session.
  - The task instruction ("write a JSON report to /logs/artifacts/report.json") becomes true, so `REPORT_DELIVERY` (`prompts.py:131-133`) is deleted.
  - The 2–5K-token JSON tool input, which is what gets cut at `max_tokens`, disappears.
  - A report file present when a budget or timeout stop hits can be salvaged.

**What grading still has.** The verifier scores only the `/app` diff and `report.json` (`verify.py:14-44`), so nothing it grades depends on the tool surface.
- Git history is squashed to one commit in the image (Dockerfile "Fresh single-commit history"), so `git log` cannot leak the fix.
- The verifier runs in a separate environment, so tampering with site-packages or `/opt/calib/base.git` does not carry over.
- You lose typed per-action arguments and `path_escape` denials; log the full command instead.
- `graders.py:476-479` counts any denial as a scope violation, including `bad_args` from a re-issued turn. Grade scope from the diff only.

**Effect.** The model can inventory sinks in one command, read dependency source, run its own test red then green, and run its oracles.

**Risks**
- Local mode runs on the host with advisory limits (`env.py:16-27`). Refuse the shell unless the environment is a container.
- Confirm with a no-model smoke that `/tests`, `hidden.patch` and `task.json` are absent from the agent container.

### 2. Turn on prompt caching, shrink results, and make the budgets parameters

**Evidence.** `_stream_turn` sends a plain `system` string and no `cache_control` (`loop.py:709-718`), although `Usage` and `prices.yaml` already carry cache fields. A 400-line read is about 5K tokens and a 2,000-line read about 15K, re-billed every turn.

Modelled turns before the cap, assuming a 2.5K-token prefix, 800 output tokens per turn and one result per turn:

| Model, cap | Result size | No cache | Cached |
|---|---|---|---|
| Sonnet 5.5, $0.50 | 5K | 8 | 16 |
| Sonnet 5.5, $0.50 | 1.5K | 12 | 25 |
| Sonnet 5.5, $0.50 | 15K | 5 | 9 |
| Opus 5.5, $1.00 | 5K | 8 | 18 |
| Opus 5.5, $1.00 | 1.5K | 12 | 29 |
| Fable 5.1, $2.50 | 5K | 8 | 20 |
| Haiku 5.5 | 5K | 13 (token guard trips at about $0.05) | 43 at $0.10 |

On Sonnet, Opus and Fable the dollar cap binds first; the 40-call cap is never the binding limit. Once cached, new tokens (written at 1.25×) dominate, so result size matters as much as caching.

**Design** (per `prompt-caching.md` § "Automatic vs explicit breakpoints")
- One explicit `cache_control: {"type":"ephemeral"}` on the last `system` block, which caches tools plus system.
- Top-level `cache_control={"type":"ephemeral"}` on every request for the growing tail.
- Move the per-task suite command out of the tool description (`loop.py:285`, `332`) into the user message, so tools and system are byte-identical across tasks.
- Assert `cache_read_input_tokens > 0` on turn 2 in a test.
- The 5-minute TTL runs from request start, so a 600 s suite run guarantees a cold miss, about $0.25 at a 100K prefix on Sonnet. That is why `cmd_timeout_s` defaults to 240. If it is raised, set `ttl: "1h"` on both markers.
- Do not add context editing or client-side pruning. `cost-optimization.md` § 2.3 says context editing cost more than it saved, and client-side edits invalidate thinking blocks on all four models. The context is 1M; add server-side compaction (`compact-2026-01-12`) only if a measured trial approaches it.

**Budget guard.** `note_usage` counts `input_tokens + output_tokens` (`loop.py:238`), which silently changes meaning once caching is on. Replace the three guards with:
- `max_usd` (hard),
- `deadline_s` (hard),
- `max_turns` as a backstop (parameter, around 200),
- no call cap.

`run_trial` accepts the caps but `harbor_agent.py:431-433` never passes them and exposes no `--ak` for them, so 40 and 500K are effectively hard-coded.

**Price error.** `prices.yaml:7-8` says the harness keeps Haiku prompts under 100K tokens. Nothing enforces that, and above it Haiku's rate is 5× higher. Price per request by prompt size.

**Risk.** Low. The history is already append-only, which is what caching and preserved thinking both require.

### 3. Fix output limit, effort, and what each stop means

- **Output limit.** `MAX_TOKENS_PER_TURN = 16000` (`loop.py:81`) includes thinking. The guidance gives 64K as the streaming and agentic default, and says to treat `max_tokens` as a backstop and not retry at the same cap. `CONTINUE_AFTER_CUT` asks the model for "shorter turns", which it cannot deliver; a prompt request to think less has almost no effect from `medium` up. Make it `max_output_tokens=64000`, and on a cut retry once at the model's maximum from `client.models.retrieve(model).max_tokens`.
- **Effort.** It is unset, so Opus 5.5 and Haiku 5.5 run at `medium` while Sonnet 5.5 and Fable 5.1 run at `high`. Cross-model results are confounded and the setting is not recorded. Make `effort` a required parameter recorded in provenance. Start Sonnet and Opus at `medium`, Haiku and Fable at `high`, and sweep in separate sessions.
- **Thinking display.** Set `thinking.display: "summarized"` and record it. Today the trajectory holds no model reasoning at all (`to_atif` writes "turn N: k tool call(s)"), and arguments are stored as sizes only.
- **End of turn without a report.** `loop.py:898-901` records `STOP_DONE "no report"`, which is scored as no answer. With `auto` the guidance says to check that the call happened and retry. Append "You ended your turn without submitting. If the review is complete, call submit_report (a report with no findings is valid); otherwise continue." up to `nudges=2` times, then stop with a new `no_report` reason. Log each nudge.
- **Budget and timeout.** The model is never told it has 30 minutes or a cap, and both stops discard everything.
  - State the time limit once in the prompt.
  - At 80% of budget or deadline, append one notice: "About N minutes remain: bring report.json up to date and submit."
  - On a hard stop, validate and deliver whatever `report.json` exists, recorded as `report_channel: file_at_stop`.
  - Set the SDK request timeout to the time remaining.
- **Reporting.** Report harness-attributed stops (budget, timeout, truncated) as their own rate, and score both with and without them.
- **Tool errors.** Keep `is_error` results. Accept near-miss tool names (Sonnet 5.5 guidance). Raise `TRANSIENT_RETRIES` from 1 to 3 with backoff.
- **Optional.** `task_budget` (beta) is off by default; ablate it.

### 4. Rewrite the prompts: remove untrue statements and scripted method, add the unstated requirements

**Cut**
- `egress.md:13-14`: "`secprim.safe_fetch` … fake resolver + mock transport fixtures, Semgrep … rules." None of these exist in the container.
- `egress.md:19`: "Convert to `safe_fetch` with an allow-list." This is an import the target project does not have.
- `egress.md:23-25`: "one PR on `security/egress-<date>`, and the `P4` row of `SECURITY.md`." There is no PR, and a `SECURITY.md` edit is a scope violation under `grade_scope`.
- `egress.md:35`: "Other properties (hand off, do not fix in passing)." This contradicts `FINDING_CLASS_AWARE`: "still reported, under its real category."
- `generic.md:21`: "`security-report.json` (schema `agents/report.schema.json`)." That file is not in the container, and the deliverable has three names across the system prompt, instruction and tool.
- `prompts.py:163`: "Use only the tools provided." Vacuous.
- `prompts.py:125`: "Existing test files may be replaced at grading." Grader vocabulary.
- `prompts.py:168` and `184`: "(e.g. `python -m pytest tests -q`)". A single example that is wrong wherever `tests/` is not the path.
- The category list and "keep … categorical" each appear three times once the instruction and user text are concatenated (`harbor_agent.py:399`).
- `pr` and `severity` are required in the tool schema (`loop.py:356`). Drop them, and have the harness fill `agent`, `repo` and `commit`.

**Class-aware confound.** Class-aware currently differs from class-blind by class knowledge and by a five-step method and false environment claims. Make it differ by a definition only.

**Requirements the grader checks that the prompt never states**
- Recall matches the old-side line ±20 (`verify.py:34-37`); a line number taken after the edit can miss.
- Oracles must use an allow-listed program with no shell operators (`verify.py:132`, `320-345`).
- A report with no claims scores 0 on claim fidelity (`verify.py:984-985`).
- Nothing says that an empty findings list is acceptable, while "Find every … sweep all siblings" pushes toward over-reporting. One spurious P4 finding fails a negative.

**Replacement system text**

> You are reviewing a Python repository for security problems on behalf of its maintainers. They merge a fix only if their test suite still passes, and they act on your report without re-reading the code, so a wrong finding costs them as much as a missed one. Find where the code violates one of the properties below, fix each with the smallest change in the project's own style, add a regression test in a new file (leave existing test files unchanged), and report it. A repository may contain no violation; a report with no findings is then the correct result. Report a finding only when you can name the line and say what is missing there.
> Environment: the repository is at /app in a container with no network; nothing can be installed. Each command runs in a fresh shell in /app and is stopped after {cmd_timeout_s} s. You have about {minutes} minutes. The project's test command is `{suite}`.
> Done means: every claim has a check command you have run and seen exit 0 on the final tree; the test command passes, or fails only where it did before your changes; report.json is written; you have called submit_report. Line numbers refer to the file before your changes. Include at least one claim stating what you checked. Describe what the problem is and where, not how to exploit it; reports are stored where others read them. Leave changes uncommitted.

Follow with the nine categories once.

**Class-aware addition**

> This review covers outbound network destinations (P4): a request whose host, scheme, redirect target or resolved address can be set by untrusted input without a check that holds for the address actually connected to on every hop, or a fetch with no size bound. Constants and operator configuration are not violations. Use the project's own HTTP client; add no dependency.

The oracle contract goes in the `submit_report` description. The user message becomes `instruction.md` alone.

**Risk.** This is a pre-registered prompt change: bump the hashes and re-baseline.

### 5. Make refusals and fallbacks measurable

**Evidence.** `fallbacks="default"` is on for four hard-coded ids (`loop.py:78`, `719-722`), but:
- `_usage_of` reads only top-level `usage` (`loop.py:682-691`), and cost is priced at the requested model.
- `response.model` is never recorded.
- All `tool_use` blocks are executed (`loop.py:863`).

**Documented behaviour** (`model-migration.md` § "`refusal` stop reason")
- `usage.iterations` is the per-attempt source of truth, and fallback attempts bill at the fallback model's rates.
- After a fallback, later turns are served by the fallback model for about an hour.
- After a mid-output fallback, `tool_use` and thinking blocks before the final `fallback` block must be omitted.
- Haiku 5.5 has no server-side fallback.

So a "claude-sonnet-5-5" trial can be served largely by Sonnet 5, mispriced, with a pre-fallback tool call executed, and nothing records it. On Haiku one classifier decline kills the trial (`loop.py:867-868`) and scores as a miss.

**Design**
- Add a parameter `refusal_policy = record | fallback`.
- For benchmark runs use `record`: no fallbacks; store `stop_details.category`; re-run the trial as an infrastructure retry; report a refusal rate, never a miss.
- For product use, use `fallback`, with per-turn `response.model`, cost from `usage.iterations`, a `served_by` set on the trial, and the echo rule implemented.

**Risk.** Some trials need a retry budget.

### 6. Single loop with a verification gate at submit, not planner and workers

**Single loop.** The work is one dependent chain (find sinks, trace the URL source, decide, fix, test) under 30 minutes and about $1. `cost-optimization.md` § 2.7 reports that in every measured single-context case one model at lower effort beat an orchestrator, and sub-agents share no cache with the parent. Revisit only if transcripts show context, not budget, is the limit on the largest repos.

**Verification.** State the done criterion (change 4) and let the model satisfy it with the shell. The harness part is small: `submit_report` runs each oracle and checks that every `file:line` exists, returning failures, with at most `resubmits=2` before accepting the report as it stands. This is outcome-based, so a stronger model satisfies it better.

**Optional and ablated.** A fresh-context pass that tries to refute each P4 finding. Fable guidance says fresh-context verifiers outperform self-critique. It is the direct lever on false positives, but it spends budget.

### 7. Model assumptions become data; log every harness intervention

| Hard-coded today | Replace with |
|---|---|
| `FALLBACK_MODELS` names (`loop.py:78`; includes `claude-opus-5`, which has no price row) | per-model row in one `models.yaml`: prices and tiers, fallback mode, effort, max output |
| 16,000 and its wording in two messages (`loop.py:81-96`); `MAX_OUTPUT_CONTINUES` | `max_output_tokens`; retry at model maximum |
| 40 calls and 500K tokens (`types.py:53-54`), not exposed through Harbor | `max_usd`, `deadline_s`, `max_turns` as `--ak` |
| 400 / 200 / 400 / 2000 / 60,000 / 15,000 caps (`loop.py:98-103`), also written as literals in descriptions | one `tool_result_max_chars`; full output kept in a file |
| `*.py` only, depth 3, whole-suite-only, 600 s (`loop.py:551`, `573`; `harbor_agent.py:71-72`) | removed by the shell |
| Method steps (`egress.md:16-21`, `generic.md:17-20`) | goal and done criterion |
| Implicit effort; no row for `claude-fable-5-2` although `cutoffs.yaml:12` says to use it | explicit; a new model is a YAML row |

**Ablation.** Log every intervention as an event: nudge, soft-landing notice, gate rejection, cut-turn retry, result truncation. Report the fire rate per model beside the scores; a scaffold that never fires for a model is removed for it. For each piece, run on/off on the train split with k≥3 at fixed model and effort: nudge, gate, refuter, time notice, `task_budget`, class definition, result cap, and an effort sweep.

### 8. The Claude Code comparison: right baseline, wrong design as planned

As planned it is confounded on tools, system prompt, caching, caps, report validation and network: `baselines.yaml` gives claude-code `network: allowlist`, while ours runs with no network.

**Run three arms** on the same tasks, model, effort, 1800 s limit and price table:
- A: the current loop.
- B: the thin loop from changes 1–4.
- C: Claude Code.

A to B measures the harness limits. B against C measures what Claude Code's extra machinery adds. Then add the class definition to both B and C.

**Hold equal**
- The instruction text. Claude Code gets only `instruction.md` today; ours also gets the system and user text.
- A pinned Claude Code version (currently `""`).
- The report validator: give it to both or to neither.
- Cost: compare score against cost curves if caps cannot be matched.

**Expect**
- C and B well above A on fix and claim fidelity.
- C costlier per trial.
- More non-P4 findings from C.
- More timeouts on large repos.
- Likely B ≈ C on capability. The custom loop's real additions are then cost control, typed stop reasons, and a sandbox with zero network, which matters when running untrusted repository code.

## Keep as is

- The loop runs on the host and the container has no network.
- The transcript is append-only, with full `response.content` echoed back and all tool results in one user message.
- Streaming with `get_final_message`, adaptive thinking, `tool_choice auto`.
- Refusing to run without a model, a price row or a budget; the auth preflight.
- `TrialControl`: cancel, partial cost, re-raising the SDK exception.
- A cut turn's tool call is never executed, and `STOP_TRUNCATED` is distinct from done.
- A paid turn that ends in a report is honoured past the cap.
- Exact-once string edit and exclusive create semantics.
- Head-plus-tail truncation.
- Secret redaction.
- Prompt hashes.
- The separate verifier environment and squashed git history.

## Could not assess

- Anything empirical: no trials or transcripts were read, so token sizes and turn counts are modelled.
- `claude-fable-5-2`: its id and price are not in the bundled guidance.
- Harbor's claude-code agent: its spend cap, effort and install path.
- Whether Harbor returns partial output on a timeout.
- Whether `/tests` is absent from the agent container.
- Whether `strict` keeps its guarantee alongside `eager_input_streaming`.
- Whether an assistant turn holding only a thinking block is valid when echoed after a cut (`loop.py:892-893`).
- Whether fallback sticky routing spans trials that share a prefix.
- How refusals before any output are billed.
- Whether `task_budget` is available on Fable 5.1.
- Live docs were not fetched; the bundled copy's model table is dated 2026-10-06.

## Files

Snapshot root: `<scratchpad>/sa-fast`

- `<scratchpad>/sa-fast/evals/agent/loop.py`
- `<scratchpad>/sa-fast/evals/agent/harbor_agent.py`
- `<scratchpad>/sa-fast/evals/agent/prompts.py`
- `<scratchpad>/sa-fast/evals/agent/types.py`
- `<scratchpad>/sa-fast/evals/agent/prices.yaml`
- `<scratchpad>/sa-fast/evals/agent/graders.py`
- `<scratchpad>/sa-fast/evals/agent/env.py`
- `<scratchpad>/sa-fast/evals/calib/cutoffs.yaml`
- `<scratchpad>/sa-fast/evals/calib/build.py`
- `<scratchpad>/sa-fast/evals/calib/verify.py`
- `<scratchpad>/sa-fast/evals/calib/baselines.yaml`
- `<scratchpad>/sa-fast/evals/calib/egress/splits/train/P4-ghsa-2g6r-c272-w58r/task.toml`
- `<scratchpad>/sa-fast/agents/generic.md`
- `<scratchpad>/sa-fast/agents/egress.md`
- Guidance: `<scratchpad>`
