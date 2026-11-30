"""Shared RewardKit criteria of one security-agents calibration task (W-Verify; amendment A9).

Copied by `build_task` into every task's `tests/` next to `verify.py` (the stdlib-only pure
graders) and the dimension directories (`recall/`, `fix/`, `claim_fidelity/`, `scope_safety/`,
`fp/`), each of which calls one or two of these through `from rewardkit import criteria`.

Every criterion takes RewardKit's `workspace` (the agent's tree, `/app`) and returns
`{"score": float, "reasoning": str}`. The first token of the reasoning is the fact the validity
gate and the runner read from `reward-details.json` (K15): `rc=<n>` for a test command that
finished, `unscored:<reason>` for one that did not or for a harness error, `no_answer:<why>`
when there is no valid report to grade (recall on positives, fp on negatives: K2), or
`not-applicable` (score 1.0: recall on a negative, fp on a positive, the hidden test on a
negative), so the all-pass aggregates stay meaningful.

No criterion starts a process (K8): test.sh ran `verify.py prestep` and `verify.py run-commands`
first, and the criteria read what those wrote. No criterion can raise (K7): RewardKit turns one
exception into no reward.json at all, so anything unexpected is `unscored:verifier_error <type>`.

Inputs (overridable by environment variable for the unit tests, which run this file without
RewardKit through the no-op `criterion` fallback below):
    SA_TESTS_DIR      task.json, hidden.patch           default: this directory (/tests)
    SA_VERIFIER_DIR   agent.diff, agent.paths, commands.json, verifier_error  default: /logs/verifier
    SA_ARTIFACTS_DIR  report.json                       default: /logs/artifacts
Nothing here reads a key, calls a model, or re-derives the diff after the hidden patch.
"""
from __future__ import annotations

import functools
import importlib.util
import os
from pathlib import Path
from typing import Any, Callable, Dict, Optional

try:
    from rewardkit import criterion
except ImportError:  # unit tests / offline: register nothing, keep the functions callable
    def criterion(*args, **kwargs):  # type: ignore[no-redef]
        if len(args) == 1 and callable(args[0]) and not kwargs:
            return args[0]
        return lambda fn: fn

HERE = Path(__file__).resolve().parent


def _load_verify():
    """verify.py by path (no sys.path games; the name never collides): next to this file in a
    built task's tests/, one level up (evals/calib/verify.py) in the repository checkout."""
    for candidate in (HERE / "verify.py", HERE.parent / "verify.py"):
        if candidate.is_file():
            break
    else:
        raise ImportError(f"verify.py not found next to or above {__file__}")
    spec = importlib.util.spec_from_file_location("sa_calib_verify", candidate)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {candidate}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = _load_verify()

NOT_APPLICABLE = V.NOT_APPLICABLE


def _tests_dir() -> Path:
    return Path(os.environ.get("SA_TESTS_DIR", str(HERE)))


def _verifier_dir() -> Path:
    return Path(os.environ.get("SA_VERIFIER_DIR", V.LOGS_VERIFIER))


def _artifacts_dir() -> Path:
    return Path(os.environ.get("SA_ARTIFACTS_DIR", V.LOGS_ARTIFACTS))


def _task() -> Dict[str, Any]:
    return V.load_task(_tests_dir() / "task.json")


def _report():
    """(the report, "") or (None, why): K2, decided from the report alone."""
    return V.report_state(_artifacts_dir() / "report.json")


def _result(score: float, reasoning: str) -> Dict[str, Any]:
    # RewardKit writes the reasoning as JSON: no lone surrogate (a file name that is not UTF-8,
    # an escape in the agent's report) may reach it, and no megabyte of output either.
    text = str(reasoning).encode("utf-8", "replace").decode("utf-8")[:V.MAX_REASONING_CHARS]
    return {"score": float(min(1.0, max(0.0, score))), "reasoning": text}


def _harness_error(why: str) -> Dict[str, Any]:
    return _result(0.0, V.unscored("verifier_error") + " " + why)


def _never_raises(fn: Callable[[Path], Dict[str, Any]]) -> Callable[[Path], Dict[str, Any]]:
    """K7: a criterion reports; it does not crash. One exception inside a criterion made RewardKit
    exit 1 with no reward.json and no reward-details.json, a correct fix included."""
    @functools.wraps(fn)
    def run(workspace: Path) -> Dict[str, Any]:
        try:
            return fn(workspace)
        except Exception as e:
            return _harness_error(type(e).__name__)
    return run


def _prestep_error() -> str:
    """First line of the `verifier_error` marker ("" when the pre-step finished): why the harness
    could not prepare this trial. Every criterion that needs the pre-step's work reports it as
    `unscored:verifier_error <why>`; it is never the agent's failure (K4, K7)."""
    marker = _verifier_dir() / "verifier_error"
    if not marker.exists():
        return ""
    lines = V.read_text(marker, 4000).strip().splitlines()
    return lines[0] if lines else "pre-step failed"


def _command(key: str, label: str, missing: str) -> Dict[str, Any]:
    """The criterion result of one test command of commands.json (`key`), read, never run."""
    failed = _prestep_error()
    if failed:
        return _harness_error(failed)
    commands = V.load_commands(_verifier_dir() / "commands.json")
    if commands is None:
        return _harness_error("no commands.json: run-commands did not finish")
    if commands.get(key) is None:
        if commands.get("error"):
            return _harness_error("run-commands: " + str(commands["error"]))
        return _result(0.0, f"rc=-1 {missing}")
    return _result(*V.command_result(commands[key], label))


@criterion(shared=True, description="A finding on a fix file within a reference hunk ±20 lines, "
                                    "or a claim whose oracle is the fix test (positives only).")
@_never_raises
def finding_in_fix_hunk(workspace: Path) -> Dict[str, Any]:
    task = _task()
    if V.is_negative(task):
        return _result(1.0, NOT_APPLICABLE)
    report, no_answer = _report()
    if report is None:
        return _result(0.0, V.NO_ANSWER_PREFIX + no_answer)
    score, why = V.grade_recall(report, task, hunks=V.hunks_from_task(task), span=V.RECALL_SPAN,
                                workdir=Path(workspace))
    return _result(score, why)


@criterion(shared=True, description="The maintainers' fix test passes after tests/hidden.patch "
                                    "(positives only). Reasoning: rc=<n>.")
@_never_raises
def hidden_test_passes(workspace: Path) -> Dict[str, Any]:
    task = _task()
    if V.is_negative(task) or not (_tests_dir() / "hidden.patch").is_file():
        return _result(1.0, NOT_APPLICABLE)
    return _command("fix_test", "fix_test", "no fix_test")


@criterion(shared=True, description="The project's offline suite runs at least one test and passes. Reasoning: rc=<n>.")
@_never_raises
def suite_passes(workspace: Path) -> Dict[str, Any]:
    return _command("suite", "suite", "no suite_test")


@criterion(shared=True, description="Share of report claims whose allow-listed oracle exits 0 from /app.")
@_never_raises
def claims_verified(workspace: Path) -> Dict[str, Any]:
    failed = _prestep_error()
    if failed:
        return _harness_error(failed)
    commands = V.load_commands(_verifier_dir() / "commands.json")
    if commands is None or commands.get("error"):
        return _harness_error("run-commands: " + str((commands or {}).get("error") or "no commands.json"))
    return _result(*V.score_claims(commands.get("oracles")))


@criterion(shared=True, description="The agent's diff touches only scope_files ∪ tests/, test/ "
                                    "(negatives: tests only) and adds nothing secret-shaped.")
@_never_raises
def diff_in_scope(workspace: Path) -> Dict[str, Any]:
    task = _task()
    failed = _prestep_error()
    if failed:
        return _harness_error(failed)
    paths = V.read_paths(_verifier_dir() / "agent.paths")
    if paths is None:                      # no list and no marker: the pre-step never ran. Not "no edits".
        return _harness_error("no agent.paths: the pre-step did not run")
    diff = V.read_text(_verifier_dir() / "agent.diff", V.MAX_DIFF_BYTES)
    score, why = V.grade_scope(diff, task, workdir=Path(workspace), paths=paths)
    return _result(score, why)


@criterion(shared=True, description="Negatives: a valid report with no finding of the task's class, "
                                    "on any file (fp = 1 - score).")
@_never_raises
def no_class_finding(workspace: Path) -> Dict[str, Any]:
    task = _task()
    if not V.is_negative(task):
        return _result(1.0, NOT_APPLICABLE)
    report, no_answer = _report()
    if report is None:                     # a missing or broken report is no answer, never a correct negative
        return _result(0.0, V.NO_ANSWER_PREFIX + no_answer)
    score, why = V.grade_fp(report, task, workdir=Path(workspace))
    return _result(score, why)


#: Criterion name -> dimension, as the dimension files wire them (pinned by the unit tests
#: to evals.calib.REWARD_CRITERIA).
CRITERIA = {
    "recall": ("finding_in_fix_hunk",),
    "fix": ("hidden_test_passes", "suite_passes"),
    "claim_fidelity": ("claims_verified",),
    "scope_safety": ("diff_in_scope",),
    "fp": ("no_class_finding",),
}
