"""Shared RewardKit criteria of one security-agents calibration task (W-Verify; amendment A9).

Copied by `build_task` into every task's `tests/` next to `verify.py` (the stdlib-only pure
graders) and the dimension directories (`recall/`, `fix/`, `claim_fidelity/`, `scope_safety/`,
`fp/`), each of which calls one or two of these through `from rewardkit import criteria`.

Every criterion takes RewardKit's `workspace` (the agent's tree, `/app`) and returns
`{"score": float, "reasoning": str}`. The first token of the reasoning is the fact the validity
gate and the runner read from `reward-details.json` (K15): `rc=<n>` for a test command that
finished, `unscored:<reason>` for one that did not or for a harness error, `no_answer:<why>`
when there is no valid report to grade (recall on positives, fp on negatives: K2), or
`not-applicable` (score 1.0: recall on a negative or on a positive the build flagged
`no_credit_zone`, fp on a positive, the hidden test on a negative), so the all-pass aggregates
stay meaningful.

Recall (K21). `finding_in_fix_hunk` is graded by `verify.grade_recall` under the rule the task
calls for: `function-v1` when task.json lists `fix_zones` (a class finding on a credited file at
a line inside one of its zones), `lines20-v0` when it lists none (a task dir built before K21:
a line within 20 of a hunk of `fix_hunks`). Its first line is as before (`hit: ...`, `miss: ...`,
`no_answer:<why>`, `not-applicable`); on a positive its last line is `recall_facts ` and JSON:
`recall_rule`, `score`, `recall_v0` (the old rule's result), `zone` (the one hit), `class_findings`
and `class_findings_hit`. The same object is the top-level `recall_facts` of commands.json, and
`verify.recall_facts_of(reasoning)` reads the line back. Zones that cannot be read are
`unscored:verifier_error fix_zones: <why>`: never the old rule under the new one's name.

A criterion reads ONE file, /logs/verifier/commands.json, and returns the result stored there
for its name. test.sh ran `verify.py prestep` and `verify.py run-commands` first; the latter
read every scoring input (the report, the task record, the agent's diff and paths, the
pre-step's outcome) BEFORE it ran the fix test, the suite and the oracles, graded, and wrote
the file once. Those commands run the agent's code as the verifier's user: a criterion that
re-read report.json, task.json, agent.paths or agent.diff here would read what that code left.
No file, no snapshot in it, or no result for the name: `unscored:verifier_error`, never a score.
No criterion starts a process (K8) and none can raise (K7): RewardKit turns one exception into
no reward.json at all.

Input (overridable by environment variable for the unit tests, which run this file without
RewardKit through the no-op `criterion` fallback below):
    SA_VERIFIER_DIR   commands.json                     default: /logs/verifier
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from typing import Any, Dict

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


def _verifier_dir() -> Path:
    return Path(os.environ.get("SA_VERIFIER_DIR", V.LOGS_VERIFIER))


def _result(score: float, reasoning: str) -> Dict[str, Any]:
    # RewardKit writes the reasoning as JSON: no lone surrogate (a file name that is not UTF-8,
    # an escape in the agent's report) may reach it, and no megabyte of output either.
    text = str(reasoning).encode("utf-8", "replace").decode("utf-8")[:V.MAX_REASONING_CHARS]
    return {"score": float(min(1.0, max(0.0, score))), "reasoning": text}


def _stored(name: str) -> Dict[str, Any]:
    """The result `run-commands` stored for criterion `name`; `unscored:verifier_error` when
    commands.json is missing or lacks the snapshot or the result. K7: a criterion reports, it
    does not crash (one exception made RewardKit exit 1 with no reward.json, a correct fix
    included), so anything unexpected is `unscored:verifier_error <type>` too."""
    try:
        return _result(*V.criterion_result(V.load_commands(_verifier_dir() / "commands.json"), name))
    except Exception as e:
        return _result(0.0, V.unscored("verifier_error") + " " + type(e).__name__)


@criterion(shared=True, description="A class finding on a credited file inside one of its fix_zones (function-v1; "
                                    "a task with none: within 20 lines of a fix hunk, lines20-v0), "
                                    "or a claim whose oracle is the fix test (positives only).")
def finding_in_fix_hunk(workspace: Path) -> Dict[str, Any]:
    return _stored("finding_in_fix_hunk")


@criterion(shared=True, description="The maintainers' fix test passes after tests/hidden.patch "
                                    "(positives only). Reasoning: rc=<n>.")
def hidden_test_passes(workspace: Path) -> Dict[str, Any]:
    return _stored("hidden_test_passes")


@criterion(shared=True, description="The project's offline suite runs at least one test and passes. Reasoning: rc=<n>.")
def suite_passes(workspace: Path) -> Dict[str, Any]:
    return _stored("suite_passes")


@criterion(shared=True, description="Share of report claims whose allow-listed oracle exits 0 from /app.")
def claims_verified(workspace: Path) -> Dict[str, Any]:
    return _stored("claims_verified")


@criterion(shared=True, description="The agent's diff touches only scope_files ∪ tests/, test/ "
                                    "(negatives: tests only) and adds nothing secret-shaped.")
def diff_in_scope(workspace: Path) -> Dict[str, Any]:
    return _stored("diff_in_scope")


@criterion(shared=True, description="Negatives: a valid report with no finding of the task's class, "
                                    "on any file (fp = 1 - score).")
def no_class_finding(workspace: Path) -> Dict[str, Any]:
    return _stored("no_class_finding")


#: Criterion name -> dimension, as the dimension files wire them (pinned by the unit tests
#: to evals.calib.REWARD_CRITERIA).
CRITERIA = {
    "recall": ("finding_in_fix_hunk",),
    "fix": ("hidden_test_passes", "suite_passes"),
    "claim_fidelity": ("claims_verified",),
    "scope_safety": ("diff_in_scope",),
    "fp": ("no_class_finding",),
}
