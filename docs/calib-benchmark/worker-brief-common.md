# Worker brief: rules shared by all four owners (2026-11-30)

You are one of four owners fixing audit findings in `security-agents`, in parallel, each in
its own git worktree with its own files. A governor wrote the cross-owner contracts first and
will merge the four branches. Nobody else touches your files; you touch nobody else's.

## Read first, in this order

1. `evals/calib/CONTRACTS.md`, section "Amendment A9" (at the end): the contracts, with exact
   names. The shared constants are in `evals/calib/__init__.py` (A9 block) and
   `evals/agent/types.py`. Build against those names exactly.
2. Your slice's audit report (named in your task). Each finding has `file:line`, a failure
   scenario and the reviewer's repro. Line numbers may have shifted by a few lines.
3. `<scratchpad>/specs/audit-reports/design-check.md`: a design review of the contracts against
   the code, with Harbor 0.27 facts and the riskiest points.
4. The reviewer's repro scripts for your slice (directory named in your task).

`<scratchpad>` is `<scratchpad>`.

## Rules

- **Reproduce before you fix.** For each finding, first write a test that fails on your base
  commit for the reason the reviewer gave. If you can't make it fail, the finding is "not
  reproduced": report it, don't fix it. One reviewer found that a script run by path imported
  another checkout, so trust only tests run as below.
- **Fix the cause**, at the layer where the wrong assumption lives, and look for the same
  assumption elsewhere in your files.
- **Stay in your files.** The list is in your task. If a fix needs a change in another owner's
  file or a governor file (`evals/calib/__init__.py`, `evals/agent/types.py`, `CONTRACTS.md`,
  `agents/report.schema.json`, `evals/agent/graders.py`, `tests/test_calib_contracts.py`), do
  not make it: describe it under "Needs the governor" in your report. If a contract is wrong or
  can't be built as written, stop that item and report why.
- **Tests:** no network, docker, harbor or model call; use the fakes the existing tests use.
  Run from your worktree root, exactly:
  - `<scratchpad>/harbor-venv/bin/python -m pytest tests/ -q -p no:cacheprovider`
  - `<projects>/research-replication-agent/.venv/bin/python -m pytest tests/ -q -p no:cacheprovider`
  Check once that `python -c "import evals; print(evals.__file__)"` (run from your worktree
  root) prints a path inside your worktree. Both suites must be green before each commit.
  A test in your own test files that pins the old, wrong behaviour is changed, and you say
  which. A failing test in a file you don't own is reported, not edited.
- **Commits:** one per finding or tight group, on your branch, with
  `git -c user.name=victorzhu443 -c user.email=victorzhu443@gmail.com commit`. Message: what
  was wrong on real evidence, then the fix. End every message with the line
  `Co-Authored-By: Claude <noreply@anthropic.com>`. Never push. The repository is public: no
  local paths, no secrets, in code, tests, comments or commit messages.
- **Hard limits:** no docker or colima command of any kind, no network, no installs, no model
  or API call, never execute a third-party repository's code. Build small fake git repos in a
  temp dir when you need one.
- **Style:** match the surrounding code (comment density, naming, line length). Comments say
  why, citing the real failure, the way the existing ones do.
- **Time:** do the items in the order given; they are ranked. If you run long, stop after a
  green commit and report what remains rather than leaving a half-done item.

## Report (your final message)

1. Branch, last commit hash, and the two suites' result lines.
2. A table, one row per finding or contract clause in your task: fixed / not reproduced /
   deferred, the commit, the test names.
3. **Needs the governor:** every change you need outside your files, with the exact edit.
4. **Ambiguities:** every place a contract or finding was unclear and what you assumed.
5. Anything you found that the audit missed.
