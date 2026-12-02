# Audit brief: security-agents calibration pipeline (read-only)

## What this code is

`security-agents` builds a benchmark that measures whether an AI agent can find and fix one
vulnerability class (P4: egress / SSRF, CWE-918) in third-party Python repositories. The pipeline:

1. `calib-ingest`: public advisories (OSV) become candidate records (`evals/calib/egress/candidates.jsonl`).
2. Selection (`evals/calib/candidates/egress.yaml`), then `calib-build`: per advisory, clone the
   project, resolve the vulnerable and fixed commits, write a Harbor task dir (Dockerfile,
   `solution/reference.patch`, `tests/hidden.patch`, verifier files) and a record in `tasks.jsonl`.
3. `calib-negatives`: negative controls (the same project at the fixed commit; clean projects).
4. `calib-validate`: the validity gate. Two Harbor jobs per task: `nop` (no change; the hidden
   test must fail and the suite pass) and `oracle` (reference fix applied; both must pass).
5. `calib-split`: train / validation / sealed test. Then paid agent runs, graded by the verifier
   (`evals/calib/verify.py`, vendored into every task) for recall, false positives, fix, claim
   fidelity and scope safety.

A defect here doesn't crash. It produces a wrong benchmark number, or a task that measures
nothing. Those are the defects to find.

## Where and how

- Read-only snapshot: `<scratchpad>/sa-audit`
  (commit `c212eec`). **Do not edit, create or delete any file inside it. No git command that
  changes state.**
- Python: `<scratchpad>/harbor-venv/bin/python`.
  Run from the snapshot root so `import evals` resolves to it. Always pass
  `-p no:cacheprovider` to pytest and set `PYTHONDONTWRITEBYTECODE=1`.
- Scratch files (repro scripts, fake repos) go only in the scratch directory named in your task.
- Contracts between modules: `evals/calib/CONTRACTS.md`. Design: `PLAN.md`, `EVALS-PLAN.md`.
- Generated task dirs: `evals/calib/egress/tasks/<id>/`. They are outputs, useful as real
  examples of what the code writes.

## Hard limits

- **No docker or colima command of any kind.** A long run is using the Docker VM.
- No network (no clone, fetch, pip, curl). No installs. No model or API calls.
- Never execute code from a third-party repository. Build small fake git repos in your scratch
  directory when you need one.

## What to report

Correctness defects only. No style, naming or formatting notes. For each finding:

- `file:line`
- the defect, in one sentence
- a concrete failure scenario: which input or state gives which wrong output
- **CONFIRMED** when you reproduced it (give the snippet you ran and its output), or
  **PLAUSIBLE** when you only reasoned it through. Reproduce whenever a function can be called
  directly. A finding you couldn't reproduce after trying is still worth reporting, marked as such.
- severity: does it change a benchmark number, drop or corrupt a task, leak the answer to the
  agent, or only fail loudly?

Rank most severe first. Then two short lists:

- **Cut candidates:** code in your slice that looks unnecessary (unused paths, duplicated logic,
  options nothing sets), with line counts and what depends on it.
- **Slow steps:** anything in your slice that does repeated or avoidable work.

State plainly what you didn't cover.

## Already known and fixed at this commit (don't re-report)

- `parse_job` reads Harbor 0.27's per-trial `result.json` files.
- The gate's task list comes from `tasks.jsonl`; an empty list is refused, never "all".
- `--canary` passes only on an allowlist of task reasons (`TASK_REASONS`).
- The gate reads the verifier's `unscored:<reason>` mark.
- `solve.sh` skips `git apply` for an empty reference patch.
- Build tools (setuptools, wheel) get a floor date under old `--exclude-newer` pins.
- `test/requirements.txt` and `tests/requirements.txt` are installed.
- Clean negatives can deselect tests measured to need the network (`suite_deselect`).
- Command evidence keeps the first failure block (`verify.output_excerpt`).
- A fix spanning several commits uses the default-branch commits, earliest parent to latest.
- The task memory cap is 4096 MB.
