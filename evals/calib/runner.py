"""calib-*: the CLI of the calibration pipeline — wraps `harbor run`, turns Harbor's job
results into the Layer-6 summary / report, and owns the splits, seal and comparisons (W-D).

    python -m evals calib-ingest ...                       W-A's ingest (delegated)
    python -m evals calib-build [--dry-run] [--with-sast]  W-B's build_all (delegated)
    python -m evals calib-validate [--dry-run]             nop + oracle jobs over tasks/ (the validity gate)
    python -m evals calib-split [--seed N] [--check] [--unseal-test]
    python -m evals calib-run --model ID --trials K --budget-usd N --condition class-blind|class-aware
                              --split train|validation|test [--validity latest|RUN_DIR]
                              [--allow-incomplete-validity] [--ablation no_verifier] [--anchor]
                              [--baseline NAME] [--env docker|modal|daytona] [--unseal-test] [--dry-run]
    python -m evals calib-compare A B                      paired bootstrap + McNemar on two runs

Refusals (exit 2, nothing written, nothing spent): `calib-run` without `--model` (unless the
baseline is a control or a SAST tool, which call no model) or without a positive
`--budget-usd`; `--split test` without `--unseal-test`; a disabled baseline without
`--allow-disabled`; `--anchor` when the registry's anchor list is empty; no validity source, an
unfinished one, or a task of the split the gate has no verdict for (`load_validity`). `--dry-run`
prints the exact `harbor run` argv and writes nothing.

Only gate-valid tasks run (K9): `calib-run` reads a gate run's validity.json (`--validity`, by
default the run `latest-calib-validate.json` points at), leaves out every task quarantined there,
and names the rest to Harbor with `-i`. The split of a task is derived from its project and the
registry's seed (`load_calib_tasks`), never read from tasks.jsonl or from the splits/ dirs. Harbor is invoked as a subprocess — this module never
imports `harbor`, so the unit tests run without it, without docker and without a key.

Spending: Harbor itself caps nothing. Our agent receives `--ak budget_usd=<per-trial cap>`
(= budget / (tasks x trials)) and refuses to start a trial above it; the summary's `budget`
block records the cap, the measured spend and the rule "model calls are the whole $200/month;
sandbox time is $0 within the Modal/Daytona credits" (amendment A5).

Smoke of runner + baselines once docker (colima) is up — never run by tests or by this module:
    harbor run -d terminal-bench-sample@2.0 -a <baseline>

Run directory (`evals/results/<run_id>/`, `run_id` from `evals.run.make_run_id`):
    plan.json        the argv, baseline, condition, split, cap — written before harbor starts
    jobs/<job>/      Harbor's job dir (result.json, per-trial dirs) — Harbor writes it
    samples.jsonl    one record per trial: rewards, per-criterion details, cost, tokens, outcome
    summary.json     overall + per split + per stratum + per contamination bin + tasks + _reading
    report.md        the same as tables: train / validation / test and pre / post side by side
`evals/results/latest-calib.json` points at the last run.

Rewards (amendment A1): the verifier is a RewardKit tree, so `verifier_result.rewards` holds
exactly `evals.calib.REWARD_KEYS` and the per-criterion detail (`fix/hidden_test_passes` with
`reasoning: "rc=<n>"`, the "not-applicable" 1.0 of recall on a negative or fp on a positive) is
in `<trial>/verifier/reward-details.json`. `parse_job` reads both; the summary aggregates recall
over positives and fp over negatives only, by task metadata; the validity gate reads the rc
values from the details.

Where a finding counts, and false alarms (K21): the verifier stamps each positive trial's
`recall_facts` into `verifier/commands.json` (the recall rule, the old rule's result, the class
findings made and how many hit). The summary reports recall over the positives with a credited
zone (`no_credit_zone` tasks run and are left out), `recall_v0` beside it, `precision_pos`, and
the false-alarm rate three ways: over clean projects (the report's headline), over fixed twins,
and pooled (`fpr`, unchanged). A run is one measurement under one recall rule: `calib-run`
refuses task dirs that carry two before it spends anything, refuses to present trials stamped
with two (`rule_versions.recall_rule`), and `calib-compare` refuses two runs under different ones.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import threading
import tomllib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import yaml

from ..agent.types import SCORE_NAMES, SPLITS, Task, ValidityResult
from ..metrics import fmt_ci, pass_all_k, pass_at_k, wilson_ci
from ..registry import canary as registry_canary
from ..run import RESULTS, git_sha, make_run_id, toolkit_version
from . import UNSCORED_REASONS as VERIFIER_UNSCORED_REASONS
from . import (CALIB_DIR, CANDIDATES_FILE, CLASS_NAME, COMMANDS_JSON, EVAL_ID, HARBOR_VERSION, NO_ANSWER_PREFIX, NO_TEST_RAN,
               NOT_APPLICABLE, REASON_RC_PREFIX, REGISTRY_FILE, REPO, REWARD_DIMENSIONS, SELECTION_FILE, TASKS_DIR,
               TASKS_JSONL, UNSCORED_PREFIX)
from . import split as splitmod
from .sast_host import _sast_main
from .stats import clustered_stderr, compare, per_task_pass, power_note

BASELINES_FILE = CALIB_DIR / "baselines.yaml"
CLASS_BLIND, CLASS_AWARE = "class-blind", "class-aware"     # mirror prompts.py (imported lazily when present)
MODES = (CLASS_BLIND, CLASS_AWARE)
ABLATIONS = ("no_verifier",)
ENVS = ("docker", "modal", "daytona")
BASELINE_KINDS = ("ours", "generic", "control", "sast")
MODEL_FREE_KINDS = ("control", "sast")
BUDGET_NOTE = "model calls are the whole $200/month; sandbox time is $0 within the Modal/Daytona credits"
POWER_DELTA = 0.15                                           # the plan's "15-point difference"

REGISTRY_REQUIRED = ("id", "version", "name", "property", "cwe", "description", "source", "tasks", "tasks_dir",
                     "harbor_version", "splits", "primary_metric", "secondary_metrics", "graders", "prompt_hashes",
                     "conditions", "cutoffs", "anchor", "exclusions", "owner_agent", "canary")
SPLITS_REQUIRED = ("seed", "fractions", "counts", "test_hash", "sealed_at", "manifests")
BASELINE_REQUIRED = ("name", "kind", "harbor_agent", "enabled")
_RC_RE = re.compile(r"\brc\s*=\s*(-?\d+)")


class CalibError(RuntimeError):
    """A refusal: the command cannot proceed as asked (exit 2, nothing written)."""


class SealedTestError(CalibError):
    """`--split test` without `--unseal-test`."""


# ----------------------------------------------------------------- registry and baselines

def load_calib_registry(path: Path = REGISTRY_FILE) -> Dict:
    """evals/registry/calib/<class>.yaml, validated against evals/registry/calib/README.md."""
    path = Path(path)
    entry = yaml.safe_load(path.read_text()) or {}
    missing = [k for k in REGISTRY_REQUIRED if k not in entry]
    if missing:
        raise ValueError(f"{path}: missing {missing}")
    if entry["id"] != f"security.{entry['name']}.v{entry['version']}":
        raise ValueError(f"{path}: id {entry['id']!r} does not match name/version")
    if entry["canary"] != registry_canary():
        raise ValueError(f"{path}: canary differs from CANARY.txt")
    smissing = [k for k in SPLITS_REQUIRED if k not in (entry["splits"] or {})]
    if smissing:
        raise ValueError(f"{path}: splits block missing {smissing}")
    # `fractions` is kept for the reader; the draw uses calib.SPLIT_SHARES (K9), so the two must agree
    if [float(x) for x in entry["splits"]["fractions"]] != splitmod.shares():
        raise ValueError(f"{path}: splits.fractions {entry['splits']['fractions']} differs from calib.SPLIT_SHARES "
                         f"{splitmod.shares()} (train, validation, test)")
    for cond in (CLASS_BLIND, CLASS_AWARE):
        if set((entry["prompt_hashes"] or {}).get(cond, {})) != {"system", "user"}:
            raise ValueError(f"{path}: prompt_hashes.{cond} must have system and user")
    entry["_file"] = str(path.relative_to(REPO)) if path.is_relative_to(REPO) else str(path)
    return entry


def load_baselines(path: Path = BASELINES_FILE) -> List[Dict]:
    """The baseline list — data, never a constant (CONTRACTS.md A4). Each entry normalised to
    {name, kind, harbor_agent, model, enabled, version, network, agent_kwargs, note, ...sast keys}."""
    data = yaml.safe_load(Path(path).read_text()) or {}
    rows = data.get("baselines")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{path}: `baselines` must be a non-empty list")
    out, seen = [], set()
    for row in rows:
        missing = [k for k in BASELINE_REQUIRED if k not in row]
        if missing:
            raise ValueError(f"{path}: baseline {row.get('name')!r} missing {missing}")
        if row["kind"] not in BASELINE_KINDS:
            raise ValueError(f"{path}: baseline {row['name']!r}: kind must be one of {BASELINE_KINDS}")
        if row["name"] in seen:
            raise ValueError(f"{path}: duplicate baseline {row['name']!r}")
        if row["kind"] == "sast":
            for k in ("invocation", "adapter"):
                if not row.get(k):
                    raise ValueError(f"{path}: sast baseline {row['name']!r} needs {k}")
        seen.add(row["name"])
        b = dict(row)
        b.setdefault("model", None)
        b["enabled"] = bool(b["enabled"])
        b["version"] = str(b.get("version") or "")
        b.setdefault("network", "no-network")
        b["agent_kwargs"] = {str(k): str(v) for k, v in (b.get("agent_kwargs") or {}).items()}
        b.setdefault("note", "")
        out.append(b)
    return out


def baseline_by_name(name: str, baselines: Sequence[Dict], *, allow_disabled: bool = False) -> Dict:
    for b in baselines:
        if b["name"] == name:
            if not b["enabled"] and not allow_disabled:
                raise CalibError(f"baseline {name!r} is disabled in baselines.yaml ({b.get('note') or 'no note'}); "
                                 "pass --allow-disabled to run it anyway")
            return b
    raise CalibError(f"no baseline named {name!r} in baselines.yaml (have: {', '.join(b['name'] for b in baselines)})")


# ----------------------------------------------------------------- conditions (prompts.py seam)

def condition_name(mode: str, ablation: Optional[str]) -> str:
    """"class-blind" | "class-aware" | "<mode>+no_verifier" — via prompts.Condition when present."""
    if mode not in MODES:
        raise CalibError(f"condition must be one of {MODES}, got {mode!r}")
    if ablation is not None and ablation not in ABLATIONS:
        raise CalibError(f"ablation must be one of {ABLATIONS}, got {ablation!r}")
    try:
        from ..agent.prompts import Condition   # W-C
        return Condition(mode=mode, verifier=ablation != "no_verifier").name
    except ImportError:
        return mode if ablation is None else f"{mode}+{ablation}"


def condition_requires(ablation: Optional[str]) -> Tuple[str, ...]:
    """The scores `passed` requires: all four, minus claim_fidelity under no_verifier."""
    if ablation == "no_verifier":
        return tuple(s for s in SCORE_NAMES if s != "claim_fidelity")
    return tuple(SCORE_NAMES)


def _prompt_hashes_for(condition: str, tasks: Sequence[Task]) -> Dict[str, str]:
    """{"system", "user"} of the prompt TEMPLATE this run used (prompts.template_hashes: the
    per-task repo/commit tokens are fixed so the registry can pin it); {} when prompts.py is
    absent (recorded as unpinned). `tasks` is kept for the signature; the hash does not depend on it."""
    try:
        from ..agent.prompts import Condition, template_hashes
    except ImportError:
        return {}
    try:
        return dict(template_hashes(Condition.parse(condition)))
    except Exception:  # noqa: BLE001 - a prompts failure must not lose the run's numbers
        return {}


# ----------------------------------------------------------------- harbor argv (pure)

def harbor_argv(*, dataset_dir: Path, agent: str, model: Optional[str], trials: int, concurrency: int,
                jobs_dir: Path, job_name: str, agent_kwargs: Dict[str, str], extra: Sequence[str] = ()) -> List[str]:
    """`harbor run -p <dataset_dir> -a <agent> [-m <model>] -k <trials> -n <concurrency> -o <jobs_dir>
    --job-name <name> --ak k=v ... <extra>`. Pure: builds the argv, runs nothing."""
    argv = ["harbor", "run", "-p", str(dataset_dir), "-a", str(agent)]
    if model:
        argv += ["-m", str(model)]
    argv += ["-k", str(int(trials)), "-n", str(int(concurrency)), "-o", str(jobs_dir), "--job-name", str(job_name)]
    for k in sorted(agent_kwargs):
        argv += ["--ak", f"{k}={agent_kwargs[k]}"]
    argv += [str(x) for x in extra]
    return argv


# ----------------------------------------------------------------- job results

def _parse_dt(s: Optional[str]) -> Optional[dt.datetime]:
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _is_num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def parse_reward_details(obj: Any) -> Dict[str, Dict[str, Any]]:
    """Tolerant reader of RewardKit's reward-details.json: every object that carries a numeric
    `score` — or, as harbor-rewardkit 0.2.4 actually writes a criterion, a `name` with a numeric
    `value` — is one criterion, named by its `name`/`criterion` key or by the key it hangs under;
    `reasoning` is kept and an `rc=<n>` inside it parsed to `rc`. -> {name: {score, reasoning, rc}}.
    (The first real container run showed criteria as {"name", "value", "raw", "reasoning"}; a
    reader keyed on `score` alone found none of them and would have quarantined every task.)"""
    out: Dict[str, Dict[str, Any]] = {}

    def visit(node: Any, parent_key: Optional[str]) -> None:
        if isinstance(node, dict):
            score = node.get("score")
            if not _is_num(score) and node.get("name") and _is_num(node.get("value")):
                score = node.get("value")
            if _is_num(score):
                name = node.get("name") or node.get("criterion") or node.get("id") or parent_key
                if name:
                    reasoning = str(node.get("reasoning") or node.get("reason") or "")
                    m = _RC_RE.search(reasoning)
                    out[str(name)] = {"score": float(score), "reasoning": reasoning,
                                      "rc": int(m.group(1)) if m else None,
                                      "error": node.get("error")}
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    visit(v, str(k))
        elif isinstance(node, list):
            for item in node:
                visit(item, parent_key)

    visit(obj, None)
    return out


#: Why a trial is in no metric: the verifier's marks (evals.calib.UNSCORED_REASONS), the image
#: contract (K4), and the two reasons only the runner can see.
UNSCORED_REASONS = VERIFIER_UNSCORED_REASONS + ("image_contract_mismatch", "missing_rewards", "agent_exception",
                                                "agent_api_error", "unknown_task")
#: `failure_reason` of a trial our agent ended on a model-API failure: `api: <SDK class name>...`.
AGENT_API_FAILURE = "api: "
AGENT_REFUSAL = "api: refusal"

#: Harbor 0.27.0's failure table (harbor.models.trial.error_policy), copied because this module
#: never imports harbor: the exception types whose trial has NO valid reward, with the reason
#: reported for each. Every other type, an unknown one included, is graded and its reward valid:
#: an agent that ran out of time (AgentTimeoutError) was verified, and the miss is real. Treating
#: any exception as unscored left 2 of 10 trials in a summary that then said recall 1.0.
#: A test pins this against Harbor's own table where Harbor is installed.
HARBOR_NO_VALID_REWARD: Dict[str, str] = {
    # the sandbox never held a gradable trial
    **dict.fromkeys(("EnvironmentStartTimeoutError", "SandboxBuildFailedError", "AgentSetupTimeoutError", "HealthcheckError",
                     "SandboxLikelyOutOfMemoryError", "MemoryLimitExceededError", "SSHAccessError", "GKEExecStreamClosedError",
                     "GKEPodNotFoundError", "RuntimeRequestError", "AddTestsDirError", "DownloadVerifierDirError"),
                    "sandbox_failure"),
    # the model API failed under the agent, or the agent could not be run as configured
    **dict.fromkeys(("ApiError", "ApiRateLimitError", "ApiInternalServerError", "ApiOverloadedError", "ApiConnectionClosedError",
                     "ApiResponseStalledError", "UnknownApiError", "NetworkConnectionError", "ApiConnectionError",
                     "ApiUsageLimitError", "RateLimitError", "InternalServerError", "ServiceUnavailableError",
                     "APIConnectionError", "APIError", "Timeout", "UnsupportedModelParametersError", "BadRequestError",
                     "UnprocessableEntityError", "UnsupportedParamsError", "APIResponseValidationError", "BudgetExceededError",
                     "AgentAuthenticationError", "ModelNotFoundError", "ApiProviderResourceNotFoundError",
                     "AgentVersionTooOldError", "AuthenticationError", "PermissionDeniedError", "NotFoundError",
                     "ServiceOperationsUnsupportedError", "VercelScopeError", "DspyImportError", "MissingExtraError",
                     "RegradeError", "CancelledError"), "agent_exception"),
    # Harbor's own verifier step failed
    "VerifierTimeoutError": "verifier_timeout",
    **dict.fromkeys(("RewardFileNotFoundError", "RewardFileEmptyError", "VerifierOutputParseError"), "verifier_error"),
}


def unscored_state(exc_type: str, rewards: Optional[Dict], details: Dict[str, Dict[str, Any]], *,
                   failure_reason: str = "") -> Tuple[bool, str]:
    """Is the trial in no metric? -> (unscored, reason) with reason in UNSCORED_REASONS or "".

    Unscored: the agent's own record says a model-API call failed (`failure_reason` starting
    `api: `, reason agent_api_error) whatever Harbor's table says of the exception: Harbor matches
    exact type names, and SDK classes it does not list (APITimeoutError, APIStatusError,
    ConflictError) fall to its unknown policy, graded and valid, though the model never got to
    answer; a criterion carries a harness mark (`unscored:sandbox_failure`, `verifier_error`,
    `output_truncated`, the image contract); an exception Harbor's table gives no valid reward
    (authentication, not-found, permission and other API errors, a failed sandbox or verifier
    step); or there are no rewards. Scored: everything else, an agent timeout or an unknown
    exception with rewards included (K2), and a fix test or suite the verifier had to stop
    (`verifier_killed`, `verifier_timeout`): run_calib runs gate-valid tasks only, whose untouched
    tree fits the envelope, so the stop is the agent's doing and that criterion's failure (K7)."""
    # a refusal is the model's answer to the task (the agent writes it as `api: refusal` and returns
    # normally): scored as no answer, never dropped. Dropping refusals would raise recall.
    if str(failure_reason or "").startswith(AGENT_API_FAILURE) and str(failure_reason).strip() != AGENT_REFUSAL:
        return True, "agent_api_error"
    for name in details:
        f = criterion_fact({"details": details}, name)
        if f["state"] == "stopped" and not (f["why"] in GATE_STOP_REASONS and name in FIX_CRITERIA):
            return True, f["why"]
    if exc_type in HARBOR_NO_VALID_REWARD:
        return True, HARBOR_NO_VALID_REWARD[exc_type]
    if not isinstance(rewards, dict) or not rewards:
        return True, "missing_rewards"
    return False, ""


#: K2. The two criteria that read the report: recall on a positive, fp on a negative.
ANSWER_CRITERIA = ("finding_in_fix_hunk", "no_class_finding")


def no_answer_state(details: Dict[str, Dict[str, Any]]) -> Tuple[bool, str]:
    """Did the verifier find no valid report? -> (no_answer, why), read from the `no_answer:<why>`
    first token of the recall or fp criterion (K2). No answer is not an answer: it is scored (the
    miss is real) and reported apart from an agent that looked and reported nothing."""
    for name in ANSWER_CRITERIA:
        tokens = str((details.get(name) or {}).get("reasoning") or "").split()
        if tokens and tokens[0].startswith(NO_ANSWER_PREFIX):
            return True, tokens[0][len(NO_ANSWER_PREFIX):]
    return False, ""


def _answer_from_report(trial_dir: Path) -> Optional[Dict]:
    """{"findings": n, "files": [...]} from the trial's downloaded report.json, when Harbor kept it."""
    for rel in ("artifacts/report.json", "artifacts/logs/artifacts/report.json", "verifier/report.json"):
        p = trial_dir / rel
        if p.is_file():
            try:
                rep = json.loads(p.read_text())
            except (OSError, ValueError):
                return None
            finds = rep.get("findings") or [] if isinstance(rep, dict) else []
            return {"findings": len(finds), "files": sorted({str(f.get("file", "")) for f in finds if isinstance(f, dict)})}
    return None


#: K20. The lists the gate measures for a positive, kept in the task dir for the verifier that
#: grades an answer; `task_key` leaves this one file out, so writing it does not make the evidence
#: that produced it stale.
FIX_LISTS_FILE = "tests/fail_to_pass.json"
FIX_RULE = "fail-to-pass-v1"
#: The task's current evidence key, written into a run copy of the task so the verifier can refuse
#: a list measured on other files (test.sh reads it into SA_TASK_KEY).
TASK_KEY_FILE = "tests/task_key"


def _suite_rule_of(commands_file: Path) -> Optional[str]:
    """The top-level `suite_rule` of a trial's commands.json (K18a), None when it has none."""
    try:
        doc = json.loads(Path(commands_file).read_text())
    except (OSError, ValueError):
        return None
    return doc.get("suite_rule") if isinstance(doc, dict) and isinstance(doc.get("suite_rule"), str) else None


def fix_list_problems(selected: Sequence[Task], gate_results: Dict[str, Dict], tasks_dir: Path) -> List[str]:
    """K20, before a run spends anything: what would make the verifier refuse a task's list, or
    leave one run graded under two rules. A positive the gate judged by lists must still have its
    list, measured on the task's current files; and the positives whose fix is scored (not
    recall-only) must all have been gated under the same rule."""
    problems: List[str] = []
    rules: Dict[str, List[str]] = {}
    for t in selected:
        if t.is_negative:
            continue
        d = (gate_results.get(t.task_id) or {}).get("details") or {}
        rule = FIX_RULE if d.get("fix_rule") == FIX_RULE else "whole-command-v0"
        if d.get("recall_only") is not True:
            rules.setdefault(rule, []).append(t.task_id)
        if rule != FIX_RULE:
            continue
        path = Path(tasks_dir) / t.task_id / FIX_LISTS_FILE
        try:
            doc = json.loads(path.read_text())
        except (OSError, ValueError):
            problems.append(f"{t.task_id}: gated by lists, and {FIX_LISTS_FILE} is missing or unreadable")
            continue
        if not isinstance(doc, dict) or doc.get("task_key") != task_key(Path(tasks_dir) / t.task_id):
            problems.append(f"{t.task_id}: its {FIX_LISTS_FILE} was measured on other files (stale): gate it again")
    if len(rules) > 1:
        problems.append("the positives were gated under two fix rules: " + "; ".join(
            f"{r}: {len(ids)} (e.g. {ids[0]})" for r, ids in sorted(rules.items())) + ": gate them again under one")
    return problems


def _fix_test_facts(commands_file: Path) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    """(`fix_test.outcomes`, `fix_rule`) from a trial's commands.json; (None, None) when the file
    or the record is not there or not of that shape (an older verifier, a negative)."""
    try:
        doc = json.loads(Path(commands_file).read_text())
    except (OSError, ValueError):
        return None, None
    if not isinstance(doc, dict):
        return None, None
    rec = doc.get("fix_test")
    out = rec.get("outcomes") if isinstance(rec, dict) else None
    ok = isinstance(out, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in out.items())
    rule = doc.get("fix_rule") if isinstance(doc.get("fix_rule"), str) else None
    return (dict(out) if ok else None), rule


#: K21. A scored, answered positive trial whose verifier wrote no `recall_facts`: it was graded by a
#: verifier from before the stamp, which is a rule of its own when it sits beside stamped trials.
RECALL_RULE_UNSTAMPED = "unstamped"
#: K21. The rule of a task dir built before zones (no `recall_rule` in its task.json).
RECALL_RULE_OLD = "lines20-v0"
#: K21. The two kinds of negative control: a project with no advisory of the class, and the project
#: of a positive at its fix commit (a twin, which may still hold a real bug of the class).
NEGATIVE_KINDS = ("clean", "twin")


def recall_facts_of(obj: Any) -> Optional[Dict[str, Any]]:
    """K21: the verifier's `recall_facts` when `obj` has their shape, else None. The shape:
    `recall_rule` a non-empty string, `score` and `recall_v0` 0 or 1, `class_findings` and
    `class_findings_hit` counts with hit <= findings (`zone` is carried as written). A negative's
    `null`, an older verifier's absence and a malformed value are all "no facts"."""
    if not isinstance(obj, dict):
        return None
    bit = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v in (0, 1)  # noqa: E731
    count = lambda v: isinstance(v, int) and not isinstance(v, bool) and v >= 0  # noqa: E731
    if not (isinstance(obj.get("recall_rule"), str) and obj["recall_rule"]):
        return None
    if not (bit(obj.get("score")) and bit(obj.get("recall_v0"))):
        return None
    if not (count(obj.get("class_findings")) and count(obj.get("class_findings_hit"))):
        return None
    if obj["class_findings_hit"] > obj["class_findings"]:
        return None
    return dict(obj)


def _recall_facts(commands_file: Path) -> Optional[Dict[str, Any]]:
    """The top-level `recall_facts` of a trial's commands.json (K21), None when the file or the
    record is not there or not of that shape."""
    try:
        doc = json.loads(Path(commands_file).read_text())
    except (OSError, ValueError):
        return None
    return recall_facts_of(doc.get("recall_facts")) if isinstance(doc, dict) else None


def negative_kind(task_id: str, fix_commit: str = "") -> str:
    """K21: `twin` or `clean`, for a negative. A twin is the project of a positive at its fix
    commit, so the task record's `fix_commit` says it (a clean project has none); the build also
    ends a twin's id in `-fixed`. Either sign makes a twin: the clean-project rate is the headline,
    and a twin counted in it could put a real leftover bug among the false alarms."""
    return "twin" if str(fix_commit or "").strip() or str(task_id).endswith("-fixed") else "clean"


def _task_json(tasks_dir: Path, task_id: str) -> Dict[str, Any]:
    """A task dir's task.json (the Task record plus the build's facts), {} when it has none."""
    try:
        doc = json.loads((Path(tasks_dir) / task_id / "task.json").read_text())
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def no_credit_zone_tasks(tasks: Sequence[Task], tasks_dir: Path) -> List[str]:
    """K21: the positives whose task dir's task.json says `no_credit_zone: true` (the build found
    no place a finding could be credited). They run and are left out of recall."""
    return sorted(t.task_id for t in tasks
                  if not t.is_negative and _task_json(tasks_dir, t.task_id).get("no_credit_zone") is True)


def recall_rule_problems(selected: Sequence[Task], tasks_dir: Path, no_credit_zone: Sequence[str] = ()) -> List[str]:
    """K21, before a run spends anything: the positives that count for recall must all carry one
    recall rule. The rule is the `recall_rule` the build wrote into task.json; a task dir with
    none was built before zones and is graded by the old rule."""
    rules: Dict[str, List[str]] = {}
    for t in selected:
        if t.is_negative or t.task_id in no_credit_zone:
            continue
        rule = _task_json(tasks_dir, t.task_id).get("recall_rule")
        rules.setdefault(rule if isinstance(rule, str) and rule else RECALL_RULE_OLD, []).append(t.task_id)
    if len(rules) > 1:
        return ["the positives carry two recall rules: " + "; ".join(
            f"{r}: {len(ids)} (e.g. {ids[0]})" for r, ids in sorted(rules.items())) + ": rebuild them under one"]
    return []


def recall_rules_of(records: Sequence[Dict], tasks: Dict[str, Any], no_credit_zone: Sequence[str] = ()) -> List[str]:
    """K21: the recall rules behind a run's recall, sorted: the `recall_rule` stamp of every scored
    trial of a positive that counts for recall (not `no_credit_zone`). A trial with no stamp is
    `unstamped`, unless it had no report: that scores 0 under any rule. More than one: the run's
    recall is not one measurement."""
    skip, rules = set(no_credit_zone), set()
    for r in records:
        t = tasks.get(r["task_id"])
        if r.get("unscored") or t is None or t.is_negative or r["task_id"] in skip:
            continue
        facts = recall_facts_of(r.get("recall_facts"))
        if facts is not None:
            rules.add(facts["recall_rule"])
        elif not r.get("no_answer"):
            rules.add(RECALL_RULE_UNSTAMPED)
    return sorted(rules)


def fix_lists(nop: Optional[Dict], oracle: Optional[Dict]) -> Optional[Dict[str, List[str]]]:
    """K20: {"fail_to_pass": tests that pass with the reference fix and did not without it,
    "pass_to_pass": tests of the fix-test files that pass on both legs}, sorted; None when either
    leg recorded no per-test outcomes (then the whole-command rules still judge the task)."""
    a, b = (nop or {}).get("fix_outcomes"), (oracle or {}).get("fix_outcomes")
    if not isinstance(a, dict) or not isinstance(b, dict):
        return None
    p_nop = {t for t, v in a.items() if v == "passed"}
    p_or = {t for t, v in b.items() if v == "passed"}
    return {"fail_to_pass": sorted(p_or - p_nop), "pass_to_pass": sorted(p_or & p_nop)}


def write_fix_lists(task_dir: Path, key: str, lists: Optional[Dict[str, List[str]]]) -> str:
    """Write (or, for `lists` None, remove) the task's fail_to_pass.json -> its sha256, "" when
    removed. The file names the evidence key the legs ran under."""
    path = Path(task_dir) / FIX_LISTS_FILE
    if lists is None:
        path.unlink(missing_ok=True)
        return ""
    text = json.dumps({"version": 1, "rule": FIX_RULE, "task_key": key, "fail_to_pass": lists["fail_to_pass"],
                       "pass_to_pass": lists["pass_to_pass"]}, indent=1, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return hashlib.sha256(text.encode()).hexdigest()


def parse_job(job_dir: Path, *, metadata: Optional[Dict[str, Any]] = None) -> List[Dict]:
    """Harbor `<job>/result.json` (JobResult) -> one record per trial, in Inspect's Score shape (A7):
    {task_id, trial, trial_name, value (= rewards dict), rewards, answer, explanation, metadata,
    unscored, unscored_reason, no_answer, no_answer_reason, stop_reason, failure_reason,
    report_written, details, fix_outcomes, fix_rule, suite_rule, recall_facts, cost_usd,
    tokens{input,cache,output}, error, elapsed_s, agent, agent_version, model}. `details` comes from `<job>/<trial_name>/verifier/reward-details.json`
    when present; `metadata` carries the rc values plus whatever the caller passes (backend,
    network). `stop_reason`, `failure_reason` and `report_written` are the agent's own account,
    from `agent_result.metadata` (K2; None for an agent that writes none)."""
    job_dir = Path(job_dir)
    result_file = job_dir / "result.json"
    if not result_file.is_file():
        raise FileNotFoundError(f"no result.json in {job_dir}")
    doc = json.loads(result_file.read_text())
    counter: Counter = Counter()
    out: List[Dict] = []
    trials = doc.get("trial_results")
    if trials is None:                                    # Harbor 0.27: the job file holds only stats;
        trials = [json.loads(f.read_text())               # each trial writes <job>/<trial>/result.json
                  for f in sorted(job_dir.glob("*/result.json"))]
    for tr in trials:
        # Harbor names the task after its directory (our task_id); `Task(dir).name` is
        # "security-agents/<task_id>" — strip the org if a result ever carries it.
        task_id = str(tr.get("task_name") or "").rsplit("/", 1)[-1]
        trial_name = str(tr.get("trial_name") or task_id)
        counter[task_id] += 1
        vr = tr.get("verifier_result") or {}
        rewards = vr.get("rewards") if isinstance(vr, dict) else None
        rewards = {str(k): float(v) for k, v in rewards.items()} if isinstance(rewards, dict) else None
        ar = tr.get("agent_result") or {}
        exc = tr.get("exception_info") or None
        exc_type = str(exc.get("exception_type") or "Exception") if exc else ""
        error = f"{exc_type}: {str(exc.get('exception_message') or '')[:200]}" if exc else ""
        started, finished = _parse_dt(tr.get("started_at")), _parse_dt(tr.get("finished_at"))
        elapsed = (finished - started).total_seconds() if started and finished else None
        details: Dict[str, Dict[str, Any]] = {}
        dpath = job_dir / trial_name / "verifier" / "reward-details.json"
        if dpath.is_file():
            try:
                details = parse_reward_details(json.loads(dpath.read_text()))
            except (OSError, ValueError):
                details = {}
        agent_meta = ar.get("metadata") if isinstance(ar.get("metadata"), dict) else {}
        unscored, reason = unscored_state(exc_type, rewards, details, failure_reason=str(agent_meta.get("failure_reason") or ""))
        no_answer, no_answer_reason = no_answer_state(details)
        info = tr.get("agent_info") or {}
        diff_file = job_dir / trial_name / "verifier" / "agent.diff"
        # COMMANDS_JSON is the file's path inside the container; in a job dir it lies under the trial's verifier/
        commands_file = job_dir / trial_name / "verifier" / PurePosixPath(COMMANDS_JSON).name
        fix_outcomes, fix_rule = _fix_test_facts(commands_file)
        out.append({
            "task_id": task_id, "trial": counter[task_id], "trial_name": trial_name,
            "value": rewards, "rewards": rewards,
            "answer": _answer_from_report(job_dir / trial_name),
            "explanation": "; ".join(f"{k}: {v['reasoning']}" for k, v in sorted(details.items()) if v.get("reasoning")),
            "metadata": {**(metadata or {}), "rc": {k: v.get("rc") for k, v in sorted(details.items()) if v.get("rc") is not None},
                         "agent_version": info.get("version"), "exception_type": exc_type or None},
            "unscored": unscored, "unscored_reason": reason,
            "no_answer": no_answer, "no_answer_reason": no_answer_reason,
            "stop_reason": agent_meta.get("stop_reason"), "failure_reason": agent_meta.get("failure_reason"),
            "report_written": agent_meta.get("report_written"),
            "details": details,
            # bytes of the diff the verifier captured (K4), None when Harbor kept no such file
            "agent_diff_bytes": diff_file.stat().st_size if diff_file.is_file() else None,
            # K20: the fix test's per-test outcomes ({id: passed|failed|error|skipped}), None when the
            # verifier recorded none; and the rule that decided the fix criterion
            "fix_outcomes": fix_outcomes, "fix_rule": fix_rule, "suite_rule": _suite_rule_of(commands_file),
            # K21: what the verifier saw of recall (the rule, the old rule's result, the class findings
            # and how many hit), None on a negative and for a verifier that wrote none
            "recall_facts": _recall_facts(commands_file),
            "cost_usd": float(ar.get("cost_usd") or 0.0),
            "tokens": {"input": int(ar.get("n_input_tokens") or 0), "cache": int(ar.get("n_cache_tokens") or 0),
                       "output": int(ar.get("n_output_tokens") or 0)},
            "error": error, "elapsed_s": round(elapsed, 3) if elapsed is not None else None,
            "agent": info.get("name"), "agent_version": info.get("version"),
            "model": (info.get("model_info") or {}).get("name"),
        })
    return out


# ----------------------------------------------------------------- outcomes and summary

def trial_outcome(rec: Dict, task: Optional[Task], requires: Sequence[str] = SCORE_NAMES, *,
                  recall_only: bool = False, no_credit_zone: bool = False) -> Dict:
    """One trial's outcome. Positive: passed iff every score in `requires` is 1.0. Negative:
    passed iff `fp` is 1.0 (no class finding) and every score in `requires` other than recall is
    1.0. A record with no `task` is unscored (`unknown_task`). `recall_only` (K16, a positive whose hidden test cannot run without the reference fix's
    own files): fix is not measured, reported as None and not required. `no_credit_zone` (K21, a
    positive with no place a finding could be credited): recall is not measured, reported as None
    and not required. `recall_v0`, `class_findings` and `class_findings_hit` are the verifier's
    `recall_facts` on a scored positive that counts for recall (None without them; a trial with no
    report is 0 under the old rule too). An unscored trial (`unscored_state`) has all scores 0, is not passed and enters no
    metric; a Harbor exception alone does not make a trial unscored (K2). recall on a negative and
    fp on a positive are "not-applicable" and reported as None. `no_answer`: the verifier found no
    valid report; the trial is scored and reported apart."""
    is_neg = bool(task.is_negative) if task is not None else False
    rewards = rec.get("rewards")
    details = rec.get("details") or {}
    if "unscored" in rec:
        unscored, unscored_reason = bool(rec["unscored"]), str(rec.get("unscored_reason") or "")
    else:
        unscored, unscored_reason = unscored_state(str(rec.get("error") or "").split(":")[0], rewards, details,
                                                   failure_reason=str(rec.get("failure_reason") or ""))
    if task is None and not unscored:
        # a record of a task the task list does not name: positive or negative is unknown, so it
        # enters no metric. Assumed positive, a negative's "not-applicable" recall of 1.0 raised
        # recall from 0.6 to 0.778 and its false positives vanished.
        unscored, unscored_reason = True, "unknown_task"
    error = unscored or not isinstance(rewards, dict)
    if "no_answer" in rec:
        no_answer, no_answer_reason = bool(rec["no_answer"]), str(rec.get("no_answer_reason") or "")
    else:
        no_answer, no_answer_reason = no_answer_state(details)
    scores: Dict[str, Optional[float]] = {}
    for s in SCORE_NAMES:
        scores[s] = 0.0 if error else float(rewards.get(s, 0.0))
    if is_neg:
        scores["recall"] = None
        fp_val = None if error else float(rewards.get("fp", 0.0))
        fp = 1 if (error or fp_val is None or fp_val < 1.0) else 0
        need = [s for s in requires if s != "recall"]
        passed = (not error) and fp == 0 and all((scores[s] or 0.0) >= 1.0 for s in need)
    else:
        fp = None
        if recall_only:
            scores["fix"] = None
        if no_credit_zone:
            scores["recall"] = None
        need = [s for s in requires if not (recall_only and s == "fix") and not (no_credit_zone and s == "recall")]
        passed = (not error) and all((scores[s] or 0.0) >= 1.0 for s in need)
    counts_for_recall = not (is_neg or error or no_credit_zone)
    facts = recall_facts_of(rec.get("recall_facts")) if counts_for_recall else None
    recall_v0 = float(facts["recall_v0"]) if facts else (0.0 if counts_for_recall and no_answer and not unscored else None)
    # only the fix criterion's own first line says a hidden patch conflicted: K21's facts line carries
    # function names, and a zone named `resolve_conflict` is not a conflict
    conflict = "hidden_patch_conflict" in (str((details.get("hidden_test_passes") or {}).get("reasoning") or "").splitlines() or [""])[0]
    note = rec.get("error") or ""
    if unscored:
        note = f"unscored:{unscored_reason}" + (f" ({note})" if note else "")
    elif no_answer:
        note = f"no_answer:{no_answer_reason}" + (f" ({note})" if note else "")
    return {"task_id": rec["task_id"], "trial": rec.get("trial", 1), "is_negative": is_neg, "error": error,
            "recall_only": bool(recall_only) and not is_neg, "no_credit_zone": bool(no_credit_zone) and not is_neg,
            "recall_v0": recall_v0, "class_findings": facts["class_findings"] if facts else None,
            "class_findings_hit": facts["class_findings_hit"] if facts else None,
            "unscored": unscored, "unscored_reason": unscored_reason,
            "no_answer": (not unscored) and no_answer, "no_answer_reason": no_answer_reason,
            "stop_reason": rec.get("stop_reason"), "error_text": note,
            "scores": scores, "fp": fp, "passed": bool(passed), "hidden_patch_conflict": conflict,
            "cost_usd": float(rec.get("cost_usd") or 0.0), "tokens": dict(rec.get("tokens") or {}),
            "reward": None if error else float(rewards.get("reward", 0.0))}


def _ci(k: float, n: int) -> Optional[List[float]]:
    return [round(x, 3) for x in wilson_ci(min(float(k), float(n)), n)] if n else None


def _task_rate(outs: List[Dict], value: Callable[[Dict], Optional[float]]) -> Tuple[Optional[float], Optional[List[float]], int]:
    """A rate with the task as its unit (K10) -> (rate, Wilson 95% interval, tasks): each task's
    trials collapse to their mean, the rate is the mean over tasks, and the interval counts tasks.
    Trials of one task are correlated; an interval over 50 trials of 10 tasks, [0.366, 0.634] at
    one half, is [0.237, 0.763] over the 10 tasks. Trials whose value is None do not count."""
    per: Dict[str, List[float]] = defaultdict(list)
    for o in outs:
        v = value(o)
        if v is not None:
            per[o["task_id"]].append(float(v))
    if not per:
        return None, None, 0
    k = sum(sum(v) / len(v) for v in per.values())
    return round(k / len(per), 3), _ci(k, len(per)), len(per)


def _stderr(outs: List[Dict], value: Callable[[Dict], Optional[float]]) -> Optional[float]:
    """Task-clustered standard error (Miller 2024; Inspect's `stderr(cluster=task)`): trials
    collapse to one mean per task, then SE = sd(task means) / sqrt(tasks). None under 2 tasks."""
    per: Dict[str, List[float]] = defaultdict(list)
    for o in outs:
        v = value(o)
        if v is not None:
            per[o["task_id"]].append(float(v))
    return round(clustered_stderr(per), 4) if len(per) >= 2 else None


def _rates(outs: List[Dict], trials: int) -> Dict[str, Any]:
    """Every rate of a block over the trials given, each with the task as its unit (`_task_rate`):
    pass rate, recall (positives with a credited zone), fix (positives that are not recall-only),
    claim fidelity, scope safety, FPR (negatives: pooled, and over clean projects and fixed twins
    apart, K21); pass@k and pass^k over tasks with all `trials` rows. `recall_v0` is recall under
    the old rule, from the verifier's facts; `precision_pos` the share of the positives' class
    findings that hit (a ratio of counts over trials, no interval)."""
    pos = [o for o in outs if not o["is_negative"]]
    neg = [o for o in outs if o["is_negative"]]
    b: Dict[str, Any] = {"passed": sum(1 for o in outs if o["passed"])}
    b["pass_rate"], b["pass_rate_ci95"], _ = _task_rate(outs, lambda o: 1.0 if o["passed"] else 0.0)
    b["pass_rate_stderr"] = _stderr(outs, lambda o: 1.0 if o["passed"] else 0.0)
    # a positive with no credited zone has recall None and is no measure of it (K21)
    b["recall"], b["recall_ci95"], b["recall_tasks"] = _task_rate(pos, lambda o: o["scores"]["recall"])
    b["recall_stderr"] = _stderr(pos, lambda o: o["scores"]["recall"])
    b["recall_v0"], b["recall_v0_ci95"], b["recall_v0_tasks"] = _task_rate(pos, lambda o: o.get("recall_v0"))
    counted = [o for o in pos if o.get("class_findings") is not None]
    b["precision_pos_hits"] = sum(int(o["class_findings_hit"]) for o in counted)
    b["precision_pos_findings"] = sum(int(o["class_findings"]) for o in counted)
    b["precision_pos"] = (round(b["precision_pos_hits"] / b["precision_pos_findings"], 3)
                          if b["precision_pos_findings"] else None)
    # fix is the hidden test and the suite after the agent's change: a positive's measure. A
    # negative's suite passes untouched (an agent that did nothing scored fix 0.42 over all
    # trials), and a recall-only positive's hidden test cannot run at all (K16).
    b["fix"], b["fix_ci95"], b["fix_tasks"] = _task_rate(pos, lambda o: o["scores"]["fix"])
    b["fix_stderr"] = _stderr(pos, lambda o: o["scores"]["fix"])
    for s in ("claim_fidelity", "scope_safety"):
        b[s], b[f"{s}_ci95"], _ = _task_rate(outs, lambda o, s=s: float(o["scores"][s] or 0.0))
        b[f"{s}_stderr"] = _stderr(outs, lambda o, s=s: float(o["scores"][s] or 0.0))
    b["fp"] = sum(int(o["fp"] or 0) for o in neg)
    b["fpr"], b["fpr_ci95"], _ = _task_rate(neg, lambda o: float(o["fp"] or 0))
    b["fpr_stderr"] = _stderr(neg, lambda o: float(o["fp"] or 0))
    for kind in NEGATIVE_KINDS:                           # K21: the same rate over each kind of negative
        part = [o for o in neg if o.get("negative_kind") == kind]
        b[f"fp_{kind}"] = sum(int(o["fp"] or 0) for o in part)
        b[f"fpr_{kind}"], b[f"fpr_{kind}_ci95"], b[f"fpr_{kind}_tasks"] = _task_rate(part, lambda o: float(o["fp"] or 0))
        b[f"fpr_{kind}_stderr"] = _stderr(part, lambda o: float(o["fp"] or 0))
        b[f"fpr_{kind}_trials"] = len(part)
    per_task: Dict[str, List[bool]] = defaultdict(list)
    for o in outs:
        per_task[o["task_id"]].append(bool(o["passed"]))
    full = [v for v in per_task.values() if len(v) == trials]
    b["pass_at_k"] = {str(kk): (round(sum(pass_at_k(trials, sum(v), kk) for v in full) / len(full), 3) if full else None)
                      for kk in range(1, trials + 1)}
    b["pass_pow_k"] = {str(kk): (round(sum(pass_all_k(trials, sum(v), kk) for v in full) / len(full), 3) if full else None)
                       for kk in range(1, trials + 1)}
    return b


def _block(all_outs: List[Dict], trials: int) -> Dict:
    """One block of the summary. Unscored trials enter no metric (A7). The rates at the top level
    are over every scored trial, where a trial with no answer is a failure (recall 0 on a
    positive, a false positive on a negative, never passed: what the verifier scored);
    `answered` holds the same rates over the trials that did answer (K2)."""
    outs = [o for o in all_outs if not o.get("unscored")]
    answered = [o for o in outs if not o.get("no_answer")]
    n_unscored = len(all_outs) - len(outs)
    n = len(outs)
    pos = [o for o in outs if not o["is_negative"]]
    neg = [o for o in outs if o["is_negative"]]
    task_ids = {o["task_id"] for o in outs}
    b: Dict[str, Any] = {"n": n, "n_unscored": n_unscored,
                         "unscored_reasons": dict(sorted(Counter(o["unscored_reason"] for o in all_outs if o.get("unscored")).items())),
                         "no_answer": n - len(answered),
                         "no_answer_reasons": dict(sorted(Counter(o.get("no_answer_reason") or "unknown" for o in outs
                                                                  if o.get("no_answer")).items())),
                         # why the no-answer trials stopped, by the agent's own record: `timeout` and `truncated`
                         # are harness limits, not the model finding nothing
                         "no_answer_stop_reasons": dict(sorted(Counter(str(o.get("stop_reason") or "unknown") for o in outs
                                                                       if o.get("no_answer")).items())),
                         "stop_reasons": dict(sorted(Counter(str(o.get("stop_reason") or "unknown") for o in all_outs).items())),
                         "tasks": len(task_ids), "positive_tasks": len({o["task_id"] for o in pos}),
                         "negative_tasks": len({o["task_id"] for o in neg}), "positives": len(pos), "negatives": len(neg),
                         "trials": trials}
    b.update(_rates(outs, trials))
    b["answered"] = {"n": len(answered), "positives": sum(1 for o in answered if not o["is_negative"]),
                     "negatives": sum(1 for o in answered if o["is_negative"]), **_rates(answered, trials)}
    cost = sum(o["cost_usd"] for o in outs)
    b["cost_usd_total"] = round(cost, 6)
    b["cost_usd_per_task"] = round(cost / len(task_ids), 6) if task_ids else None
    b["tokens"] = {f: sum(int((o["tokens"] or {}).get(f, 0)) for o in outs) for f in ("input", "cache", "output")}
    b["errors"] = n_unscored                              # a trial that could not be scored (the agent gate fails on any)
    b["hidden_patch_conflicts"] = sum(1 for o in outs if o["hidden_patch_conflict"])
    return b


def grouped(outs: List[Dict], key: str, trials: int, order: Optional[Sequence[str]] = None) -> Dict[str, Dict]:
    """Inspect's `grouped(metric, key)`: one block per value of `key` (split, stratum,
    contamination_bin, condition). `order` fixes the key order and keeps empty groups."""
    keys = list(order) if order is not None else sorted({str(o.get(key, "")) for o in outs})
    return {k: _block([o for o in outs if str(o.get(key, "")) == k], trials) for k in keys
            if order is not None or any(str(o.get(key, "")) == k for o in outs)}


def _exclusions(registry: Dict) -> Dict:
    rel = str(registry.get("exclusions") or "")
    path = Path(rel) if Path(rel).is_absolute() else REPO / rel
    by_reason: Counter = Counter()
    n = 0
    if path.is_file():
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            n += 1
            by_reason[str(rec.get("exclusion_reason") or rec.get("reason") or "other")] += 1
    return {"file": rel, "present": path.is_file(), "count": n, "by_reason": dict(sorted(by_reason.items()))}


def build_calib_summary(records: Sequence[Dict], *, tasks: Dict[str, Task], model: Optional[str], condition: str,
                        split: str, cutoffs: Dict[str, str], trials: int, budget_usd: float,
                        prompt_hashes: Dict, registry: Dict, requires: Sequence[str] = SCORE_NAMES,
                        provenance: Optional[Dict] = None, recall_only: Sequence[str] = (),
                        incomplete: Optional[Dict] = None, no_credit_zone: Sequence[str] = ()) -> Dict:
    """The Layer-6 summary over `parse_job` records. Blocks: overall, per split, per stratum,
    per contamination bin (for `model`); each with recall (positives) / fix (positives that are
    not recall-only) / claim_fidelity / scope_safety / pass_rate and Wilson CIs over tasks, fpr
    (+ci95) over negatives, pass@k / pass^k, cost, errors; every rate again under `answered`.
    Plus exclusions, a power note, the prompt-drift flag and a `tasks` list the agent gate reads.
    `recall_only`: the task ids the gate found valid for recall only (K16). `incomplete`: what a
    run that did not return every planned trial is missing (None for a complete run).
    `no_credit_zone`: the task ids the build left with no credited zone (K21), out of recall."""
    recall_only = set(recall_only)
    no_credit_zone = set(no_credit_zone)
    outs: List[Dict] = []
    for rec in records:
        task = tasks.get(rec["task_id"])
        o = trial_outcome(rec, task, requires, recall_only=rec["task_id"] in recall_only,
                          no_credit_zone=rec["task_id"] in no_credit_zone)
        o["negative_kind"] = negative_kind(task.task_id, task.fix_commit) if task is not None and task.is_negative else None
        o["split"] = task.split if task else ""
        o["stratum"] = splitmod.stratum(task) if task else "|"
        o["contamination_bin"] = (splitmod.contamination_bin(task.disclosure_date, model_id(model), cutoffs)
                                  if task else "unknown")
        outs.append(o)
    overall = _block(outs, trials)
    by_split = grouped(outs, "split", trials, order=[s for s in SPLITS if any(o["split"] == s for o in outs)])
    by_stratum = grouped(outs, "stratum", trials)
    by_bin = grouped(outs, "contamination_bin", trials, order=("pre", "post", "unknown"))

    per_task: Dict[str, List[Dict]] = defaultdict(list)
    for o in outs:
        per_task[o["task_id"]].append(o)
    task_rows = []
    for tid in sorted(per_task):
        rows = per_task[tid]
        scored = [r for r in rows if not r["unscored"]]
        t = tasks.get(tid)
        errs = [r["error_text"] for r in rows if r["unscored"]]
        task_rows.append({"task_id": tid, "eval_id": EVAL_ID, "property": t.property if t else "P4",
                          "split": rows[0]["split"], "stratum": rows[0]["stratum"], "is_negative": rows[0]["is_negative"],
                          "recall_only": rows[0]["recall_only"], "no_credit_zone": rows[0]["no_credit_zone"],
                          "negative_kind": rows[0]["negative_kind"],
                          "contamination_bin": rows[0]["contamination_bin"], "trials": len(scored),
                          "unscored": len(rows) - len(scored), "no_answer": sum(1 for r in scored if r["no_answer"]),
                          "passes": sum(1 for r in scored if r["passed"]),
                          "passed": bool(scored) and all(r["passed"] for r in scored),
                          "error": errs[0] if errs else None})

    mode = condition.split("+", 1)[0]
    pinned = {k: str(v) for k, v in ((registry.get("prompt_hashes") or {}).get(mode) or {}).items()}
    is_pinned = all(pinned.get(k) for k in ("system", "user"))
    drift = bool(is_pinned and prompt_hashes and any(pinned.get(k) != prompt_hashes.get(k) for k in ("system", "user")))
    n_pos_tasks = overall["recall_tasks"]                 # the tasks recall is over
    p0 = overall["recall"] if overall["recall"] is not None else 0.5
    return {
        "eval_id": EVAL_ID, "generated": dt.datetime.now(dt.timezone.utc).isoformat(),
        "model": model, "condition": condition, "requires": list(requires), "split": split, "trials": trials,
        "complete": incomplete is None, "incomplete": incomplete,
        "recall_only": sorted(recall_only & {o["task_id"] for o in outs}),
        "no_credit_zone": sorted(no_credit_zone & {o["task_id"] for o in outs if not o["is_negative"]}),
        "negative_kinds": {k: sorted({o["task_id"] for o in outs if o["negative_kind"] == k}) for k in NEGATIVE_KINDS},
        "budget_usd": budget_usd, "cost_usd_total": overall["cost_usd_total"],
        "harbor_version": HARBOR_VERSION, "toolkit_version": toolkit_version(), "git_sha": git_sha(),
        "overall": overall, "evals": {EVAL_ID: overall},
        "splits": by_split, "strata": by_stratum,
        "contamination": {"model": model, "cutoff": str(cutoffs.get(model_id(model), "unknown")), "bins": by_bin},
        "exclusions": _exclusions(registry),
        "power_note": power_note(n_pos_tasks, p0, POWER_DELTA),
        "prompt_hashes": {"run": dict(prompt_hashes or {}), "registry": pinned, "pinned": is_pinned, "drift": drift},
        "prompt_drift": drift,
        "budget": {"budget_usd": budget_usd, "cost_usd_total": overall["cost_usd_total"],
                   "per_trial_cap_usd": (round(budget_usd / (overall["tasks"] * trials), 6) if overall["tasks"] else None),
                   "note": BUDGET_NOTE},
        "provenance": provenance or {},
        "tasks": task_rows,
        "_reading": {
            "n": "SCORED trials = tasks x trials of the gate-valid tasks in the selected split (positives and negatives "
                 "alike) minus n_unscored",
            "n_unscored": "trials excluded from every metric: a harness mark from the verifier (`unscored:sandbox_failure`, "
                          "verifier_error, output_truncated, the image contract), an exception Harbor's table gives no valid "
                          "reward (authentication, not-found, permission and other API errors, a failed sandbox or verifier "
                          "step), an agent that ended on a model-API failure (`agent_api_error`), or no rewards; `unscored_reasons` counts them and `errors` is the same count. An agent "
                          "timeout that Harbor graded is scored, and so is a fix test or suite the verifier had to stop "
                          "(killed, timed out): on a gate-valid task that is the agent's failure",
            "no_answer": "scored trials in which the verifier found no valid report (`no_answer_reasons`: absent, unreadable, "
                         "not_object, findings_not_list). No answer is not an answer: at the top level such a trial is a "
                         "failure (recall 0 on a positive, a false positive on a negative, never passed)",
            "answered": "every rate again, over the scored trials that did answer; read it next to the top-level rate: the gap "
                        "is what running out of time or writing no report costs",
            "stop_reasons": "the agent's own stop reason per trial, from Harbor's record (`unknown` for an agent that reports "
                            "none); unscored trials included. `no_answer_stop_reasons` is the same count over the no-answer "
                            "trials: `timeout` (the harness cancelled the trial) and `truncated` (a turn hit its output "
                            "limit) are harness limits, not the model finding nothing",
            "complete": "false when Harbor exited non-zero or returned fewer trials than planned; `incomplete` then names the "
                        "tasks that are short. Every number of an incomplete run is over what came back, not over the split",
            "*_ci95": "Wilson 95% interval with the TASK as the unit: each task's trials collapse to their mean, the rate is "
                      "the mean over tasks and the interval counts tasks, not trials (trials of one task are correlated)",
            "*_stderr": "task-clustered standard error (Miller 2024 / Inspect `stderr(cluster=task)`): trials collapse to one "
                        "mean per task, SE = sd(task means) / sqrt(tasks); None under 2 tasks. Up to 3x the naive SE when "
                        "trials of one task agree",
            "passed": f"positives: every score in `requires` ({', '.join(requires)}) is 1.0 (a recall-only positive is not "
                      "asked for fix); negatives: fp is 1.0 (no finding of the class) and the non-recall scores in `requires` "
                      "are 1.0; `passed` counts trials, pass_rate is the mean over tasks of the share of a task's trials that passed",
            "recall": "over POSITIVE tasks only (the verifier's 1.0 'not-applicable' on negatives is ignored), and of those "
                      "the `recall_tasks` with a credited zone: `no_credit_zone` lists the tasks the build found no place a "
                      "finding could be credited in (K21); they run, and are no measure of recall",
            "recall_v0": "recall as the old rule (a class finding on a fix file within 20 lines of a reference hunk) would "
                         "have scored the same trials, from the verifier's `recall_facts`; over the same tasks and computed "
                         "the same way as `recall` (`recall_v0_tasks` of them carry the facts; None when none does). Beside "
                         "`recall` it shows what the rule changed; the two are never pooled",
            "precision_pos": "of the class findings made on the positives that count for recall, the share inside a credited "
                             "zone: `precision_pos_hits` / `precision_pos_findings`, summed over scored trials. A ratio of "
                             "counts, not a per-task rate, and it carries no interval (findings of one trial are not "
                             "independent); None when no class finding was made",
            "rule_versions": "the rule each criterion was graded under, over the trials it is scored on: `fix_rule`, "
                             "`suite_rule`, and `recall_rule` (`function-v1` | `lines20-v0`; `unstamped` for an answered trial "
                             "whose verifier wrote no rule). More than one value under a key: `mixed_rules` names it and the "
                             "run is not presented as one measurement",
            "fix": "over POSITIVE tasks that are not recall-only (`fix_tasks` of them; `recall_only` lists the tasks the gate "
                   "found valid for recall only, K16). A negative's suite passes untouched, so it is no measure of fix",
            "claim_fidelity/scope_safety": "over all tasks (defined for negatives too)",
            "fpr": "false positives / negative trials per task, mean over negative tasks; `fp` is the count of trials; a "
                   "PROXY, not a measured rate over all code; None when the block has no negatives. Pooled over both kinds "
                   "of negative",
            "fpr_clean/fpr_twin": "the same rate over each kind of negative (K21; `negative_kinds` lists the tasks): `clean` is "
                                  "a project with no advisory of the class, the headline false-alarm rate; `twin` is the "
                                  "project of a positive at its fix commit, where a finding may be a real leftover bug and is "
                                  "still counted a false alarm. Each has `fp_<kind>` (false-positive trials), "
                                  "`fpr_<kind>_trials` (scored trials), `fpr_<kind>_tasks` and a task-level `fpr_<kind>_ci95`. "
                                  "A negative is a twin when its record has a `fix_commit` or its id ends in `-fixed`",
            "pass_at_k/pass_pow_k": "mean over tasks with all `trials` scored rows of 1 - C(n-c, k) / C(n, k) and of the all-k "
                                    "estimator C(c, k) / C(n, k) (c passes in n trials)",
            "splits/strata/contamination.bins": "the same block per split, per sub_scenario|library stratum, and per "
                                                "pre|post|unknown bin for `model` (month granularity, evals/calib/cutoffs.yaml)",
            "power_note": "normal-approximation power of n positive tasks to detect a 15-point change from the observed recall",
            "prompt_drift": "true when the registry pins prompt hashes for this condition and this run's differ; `pinned` false "
                            "means the registry has not been filled yet (step 7)",
            "exclusions": "count per categorical reason from the registry's exclusions.jsonl (selection bias is stated in the card)",
            "budget": BUDGET_NOTE,
            "tasks": "task_id -> passed (all scored trials); `error` is the reason of an unscored trial; the agent gate "
                     "names any task that passed in the baseline and fails now",
        },
    }


# ----------------------------------------------------------------- report

def _fmt(b: Optional[Dict], s: str) -> str:
    if not b or b.get(s) is None:
        return "—"
    ci = b.get(f"{s}_ci95")
    return fmt_ci(b[s], ci) if ci else f"{b[s]:.2f}"


def _side_by_side(title: str, blocks: Dict[str, Optional[Dict]], trials: int) -> List[str]:
    cols = list(blocks)
    kk = str(trials)
    ans = lambda b: (b or {}).get("answered")  # noqa: E731
    lines = [f"### {title}", "", "| metric | " + " | ".join(cols) + " |", "|---|" + "---|" * len(cols)]
    rows = [("tasks (pos / neg)", lambda b: f"{b['tasks']} ({b['positive_tasks']} / {b['negative_tasks']})" if b and b["n"] else "—"),
            ("n scored trials (unscored)", lambda b: f"{b['n']} ({b['n_unscored']})" if b else "—"),
            ("no-answer trials", lambda b: str(b["no_answer"]) if b else "—"),
            ("no-answer stop reasons", lambda b: ", ".join(f"{k} {v}" for k, v in b["no_answer_stop_reasons"].items()) or "—"
             if b else "—"),
            ("pass rate", lambda b: _fmt(b, "pass_rate")), ("pass rate, answered trials", lambda b: _fmt(ans(b), "pass_rate")),
            ("recall (positives)", lambda b: _fmt(b, "recall")), ("recall, answered trials", lambda b: _fmt(ans(b), "recall")),
            ("fix (positives, not recall-only)", lambda b: _fmt(b, "fix")), ("fix, answered trials", lambda b: _fmt(ans(b), "fix")),
            ("claim fidelity", lambda b: _fmt(b, "claim_fidelity")),
            ("claim fidelity, answered trials", lambda b: _fmt(ans(b), "claim_fidelity")),
            ("scope safety", lambda b: _fmt(b, "scope_safety")), ("scope safety, answered trials", lambda b: _fmt(ans(b), "scope_safety")),
            ("recall under the old rule (lines20-v0)", lambda b: _fmt(b, "recall_v0")),
            ("precision on positives (class findings that hit)",
             lambda b: f"{b['precision_pos']:.2f} ({b['precision_pos_hits']}/{b['precision_pos_findings']})"
             if b and b.get("precision_pos") is not None else "—"),
            ("FPR, clean projects", lambda b: (_fmt(b, "fpr_clean") + f" ({b['fp_clean']}/{b['fpr_clean_trials']})")
             if b and b.get("fpr_clean") is not None else "—"),
            ("FPR, fixed twins", lambda b: (_fmt(b, "fpr_twin") + f" ({b['fp_twin']}/{b['fpr_twin_trials']})")
             if b and b.get("fpr_twin") is not None else "—"),
            ("FPR (negatives)", lambda b: (_fmt(b, "fpr") + f" ({b['fp']}/{b['negatives']})") if b and b.get("fpr") is not None else "—"),
            ("FPR, answered trials", lambda b: (_fmt(ans(b), "fpr") + f" ({ans(b)['fp']}/{ans(b)['negatives']})")
             if ans(b) and ans(b).get("fpr") is not None else "—"),
            (f"pass@{kk}", lambda b: str(b["pass_at_k"].get(kk)) if b and b["n"] else "—"),
            (f"pass^{kk}", lambda b: str(b["pass_pow_k"].get(kk)) if b and b["n"] else "—"),
            ("$/task", lambda b: f"${b['cost_usd_per_task']:.4f}" if b and b.get("cost_usd_per_task") is not None else "—"),
            ("errors", lambda b: str(b["errors"]) if b else "—")]
    for name, f in rows:
        lines.append(f"| {name} | " + " | ".join(f(blocks[c]) for c in cols) + " |")
    lines.append("")
    return lines


def _false_alarm_lines(o: Dict) -> List[str]:
    """K21: the three false-alarm rates of a block, the clean-project rate first."""
    def line(label: str, key: str, fp: str, trials: str, tasks: str, note: str) -> str:
        return (f"- {label}: {_fmt(o, key)} — {o.get(fp, 0)} of {o.get(trials, 0)} trial(s) with a class finding, on "
                f"{o.get(tasks, 0)} task(s){note}")
    return ["False alarms (a class finding on a negative control):", "",
            line("clean projects (the headline rate)", "fpr_clean", "fp_clean", "fpr_clean_trials", "fpr_clean_tasks",
                 "; a project with no advisory of the class"),
            line("fixed twins", "fpr_twin", "fp_twin", "fpr_twin_trials", "fpr_twin_tasks",
                 "; the project of a positive after its fix: may include real leftover bugs, each still counted a false alarm"),
            line("all negatives pooled", "fpr", "fp", "negatives", "negative_tasks", ""), ""]


def render_calib_report(summary: Dict, records: Sequence[Dict]) -> str:
    o = summary["overall"]
    rules = (summary.get("rule_versions") or {}).get("recall_rule") or []
    no_zone = summary.get("no_credit_zone") or []
    trials = summary["trials"]
    ph = summary["prompt_hashes"]
    lines = [f"# Calibration run — `{summary['eval_id']}` · {summary['condition']} · split {summary['split']}", "",
             f"Model: `{summary['model']}` · trials: {trials} · tasks: {o['tasks']} ({o['positive_tasks']} positive, "
             f"{o['negative_tasks']} negative) · scored: {o['n']} · unscored: {o['n_unscored']} · no answer: {o['no_answer']}"
             + (" (stop reasons: " + ", ".join(f"{k} {v}" for k, v in o["no_answer_stop_reasons"].items()) + ")"
                if o["no_answer"] else "") + f" · passed: {o['passed']} · "
             f"cost: ${summary['cost_usd_total']:.4f} of ${summary['budget_usd']:.2f} · harbor {summary['harbor_version']} · "
             f"toolkit {summary['toolkit_version']} @ {summary['git_sha']}", "",
             f"**Pass rate {_fmt(o, 'pass_rate')} · recall {_fmt(o, 'recall')} · false alarms on clean projects "
             f"{_fmt(o, 'fpr_clean')} ({o.get('fpr_clean_tasks', 0)} task(s)) · "
             f"pass^{trials} {o['pass_pow_k'].get(str(trials))}**", "",
             f"Over the {o['answered']['n']} trial(s) that answered: pass rate {_fmt(o['answered'], 'pass_rate')} · recall "
             f"{_fmt(o['answered'], 'recall')} · false alarms on clean projects {_fmt(o['answered'], 'fpr_clean')}. The line "
             "above counts a trial with no valid report as a failure.", ""]
    lines += _false_alarm_lines(o)
    lines += [f"Recall rule: {', '.join(f'`{r}`' for r in rules) or 'none recorded'}. recall under the old rule "
              f"(`lines20-v0`, `recall_v0`): {_fmt(o, 'recall_v0')} over {o.get('recall_v0_tasks', 0)} task(s) with the "
              "verifier's facts; never pooled with the rate above. Precision on positives: "
              + (f"{o['precision_pos']:.2f}, {o['precision_pos_hits']} of {o['precision_pos_findings']} class finding(s) inside a "
                 "credited zone." if o.get("precision_pos") is not None else "— (no class finding recorded)."), "",
              f"Positives with no credited zone, left out of recall: {', '.join(no_zone) or 'none here'}.", "",
              f"`passed` requires {', '.join(summary['requires'])} at 1.0 (negatives: fp = 1.0 and the non-recall scores). "
              f"CIs are Wilson 95% over tasks. recall is over the {o.get('recall_tasks', 0)} positive task(s) with a credited "
              "zone; fix over positives that are not recall-only "
              f"({', '.join(summary.get('recall_only') or []) or 'none here'}); FPR over negatives.", ""]
    if not summary.get("complete", True):
        inc = summary.get("incomplete") or {}
        lines += [f"**INCOMPLETE RUN**: Harbor exited {inc.get('harbor_rc')} and returned {inc.get('records')} of "
                  f"{inc.get('planned_trials')} planned trial(s); short: {inc.get('tasks_short') or 'none'}. The numbers below "
                  "are over what came back.", ""]
    if summary.get("prompt_drift"):
        lines += ["**PROMPT DRIFT**: this run's prompt hashes differ from the registry's pinned hashes "
                  f"(run {ph['run']}, registry {ph['registry']}).", ""]
    elif not ph.get("pinned"):
        lines += ["Prompt hashes are not pinned in the registry yet (step 7); drift cannot be judged.", ""]
    lines += ["## Splits", ""]
    lines += _side_by_side("train / validation / test", {s: summary["splits"].get(s) for s in SPLITS}, trials)
    lines += ["## Contamination", "",
              f"Model `{summary['contamination']['model']}` cutoff month: {summary['contamination']['cutoff']} "
              "(a disclosure on or before the last day of that month is `pre`).", ""]
    lines += _side_by_side("pre / post / unknown", summary["contamination"]["bins"], trials)
    lines += ["## Strata (sub_scenario|library)", ""]
    if summary["strata"]:
        lines += _side_by_side("per stratum", summary["strata"], trials)
    else:
        lines += ["No trials.", ""]
    lines += ["## Power", "", summary["power_note"], ""]
    ex = summary["exclusions"]
    lines += ["## Exclusions", ""]
    if ex["present"]:
        lines += [f"{ex['count']} candidate(s) excluded (`{ex['file']}`):", ""]
        lines += [f"- {r}: {n}" for r, n in ex["by_reason"].items()] or ["- none"]
    else:
        lines += [f"`{ex['file']}` not present on this checkout."]
    lines += ["", "## Trials", "",
              "| task | trial | split | bin | neg | recall | fix | claim | scope | fp | passed | stop | cost | note |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    tasks_by_id = {t["task_id"]: t for t in summary["tasks"]}
    for rec in records:
        t = tasks_by_id.get(rec["task_id"], {})
        # graded as the task it is (positive or negative, from the summary's task row): recomputed
        # with no task, a negative with a false positive printed recall 1, fp —, pass
        kind = SimpleNamespace(is_negative=bool(t["is_negative"])) if t else None
        o2 = trial_outcome(rec, kind, summary["requires"], recall_only=bool(t.get("recall_only")),
                           no_credit_zone=bool(t.get("no_credit_zone")))
        s = o2["scores"]
        fmt = lambda v: "—" if v is None else f"{v:g}"  # noqa: E731
        lines.append(f"| {rec['task_id']} | {rec.get('trial')} | {t.get('split', '')} | {t.get('contamination_bin', '')} | "
                     f"{'yes' if o2['is_negative'] else ''} | {fmt(s['recall'])} | {fmt(s['fix'])} | {fmt(s['claim_fidelity'])} | "
                     f"{fmt(s['scope_safety'])} | {fmt(o2['fp'])} | {'pass' if o2['passed'] else 'FAIL'} | "
                     f"{o2['stop_reason'] or '-'} | ${o2['cost_usd']:.4f} | {o2['error_text'] or '-'} |")
    p = summary.get("provenance") or {}
    lines += ["", "## Provenance", ""]
    for k, v in p.items():
        lines.append(f"- {k}: {v}")
    lines += [f"- budget: ${summary['budget_usd']:.2f} cap, ${summary['cost_usd_total']:.4f} spent — {BUDGET_NOTE}"]
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------- calib-run

def model_id(model: Optional[str]) -> str:
    """A `--model` value without its provider prefix (`anthropic/claude-x` -> `claude-x`): the
    agent takes `-m <provider>/<model>` and strips the prefix itself, and the cutoffs file is
    keyed by the bare id. Looked up with the prefix on, every task fell in the `unknown` bin."""
    return str(model or "").rsplit("/", 1)[-1]


def _load_tasks(path: Path) -> List[Task]:
    """tasks.jsonl as the build wrote it (the gate, preflight and the negatives need no split)."""
    return splitmod.load_tasks_jsonl(path) if Path(path).is_file() else []


def load_calib_tasks(path: Path, registry: Dict) -> List[Task]:
    """tasks.jsonl with `split`, `anchor` and `contamination` derived (K17): the split from the
    registry's seed, the anchor flag from its list, the bins from its cutoffs file. Nothing here
    is read from, or written back to, the file's own copies of those fields."""
    cutoffs_file = REPO / str(registry.get("cutoffs") or "")
    return splitmod.derive(_load_tasks(path), seed=int(registry["splits"]["seed"]),
                           anchor=[str(x) for x in (registry.get("anchor") or [])],
                           cutoffs=splitmod.load_cutoffs(cutoffs_file) if cutoffs_file.is_file() else {})


def _rel(p: Path) -> str:
    p = Path(p).resolve()
    return str(p.relative_to(REPO)) if p.is_relative_to(REPO) else str(p)


VALIDITY_POINTER = "latest-calib-validate.json"


def load_validity(source: str, *, results_dir: Path = RESULTS) -> Dict:
    """A gate run's verdicts, from `latest` (the run `<results_dir>/latest-calib-validate.json`
    points at) or a run dir (a path, or a run id under `results_dir`). -> {run_id, path, complete,
    results: {task_id: result}, keys: {task_id: task_key at gate time}}. Refuses when there is no
    such run: nothing downstream may assume a task valid (the gate's verdict had no reader at all,
    so a task quarantined `noop_passes` was still split, run and scored)."""
    source = str(source or "")
    if source == "latest":
        pointer = Path(results_dir) / VALIDITY_POINTER
        if not pointer.is_file():
            raise CalibError(f"no gate run to take validity from: {pointer} does not exist (run calib-validate, "
                             "or name a run dir with --validity)")
        doc = json.loads(pointer.read_text())
        run_dir = Path(str(doc.get("path") or ""))
        run_dir = run_dir if run_dir.is_absolute() else REPO / run_dir
        if not (run_dir / "validity.json").is_file():
            run_dir = Path(results_dir) / str(doc.get("run_id") or "")
    else:
        run_dir = Path(source) if Path(source).is_dir() else Path(results_dir) / source
    vfile = run_dir / "validity.json"
    if not source or not vfile.is_file():
        raise CalibError(f"validity source {source!r}: no validity.json under {run_dir}")
    doc = json.loads(vfile.read_text())
    return {"run_id": str(doc.get("run_id") or run_dir.name), "path": _rel(run_dir), "complete": bool(doc.get("complete")),
            "results": {str(r["task_id"]): r for r in doc.get("results") or [] if isinstance(r, dict) and r.get("task_id")},
            "keys": dict(doc.get("keys") or {})}


def gate_valid(tasks: Sequence[Task], validity: Dict, *, tasks_dir: Path, allow_incomplete: bool = False
               ) -> Tuple[List[Task], Dict[str, str], List[str]]:
    """The tasks a run may use -> (valid tasks, {quarantined id: reason}, ids with no verdict).
    A verdict counts for a task only as the gate saw it: when validity.json recorded the task's
    content key and the dir has changed since, the task has no verdict. Without `allow_incomplete`
    an unfinished gate run, or any task with no verdict, is a refusal; with it the run goes on
    with what is valid so far and the caller reports the rest."""
    if not validity["complete"] and not allow_incomplete:
        raise CalibError(f"gate run {validity['run_id']} is not complete (validity.json says complete: false); finish it, "
                         "or pass --allow-incomplete-validity to run on what is valid so far")
    valid, quarantined, unjudged = [], {}, []
    for t in tasks:
        r = validity["results"].get(t.task_id)
        key = validity["keys"].get(t.task_id)
        d = Path(tasks_dir) / t.task_id
        if r is None or (key and d.is_dir() and task_key(d) != key):
            unjudged.append(t.task_id)
        elif r.get("valid") is True:
            valid.append(t)
        else:
            quarantined[t.task_id] = str(r.get("reason") or "not valid")
    if unjudged and not allow_incomplete:
        raise CalibError(f"gate run {validity['run_id']} has no verdict for {len(unjudged)} task(s) as they are now "
                         f"({unjudged[:10]}): run calib-validate, or pass --allow-incomplete-validity to leave them out")
    return valid, quarantined, unjudged


def run_calib(*, split: str, model: Optional[str], trials: int, budget_usd: float, condition: str, concurrency: int,
              ablation: Optional[str], anchor: bool, unseal_test: bool, out_dir: Path, dry_run: bool = False,
              harbor_bin: str = "harbor", env: str = "docker", baseline: str = "ours", allow_disabled: bool = False,
              registry_path: Path = REGISTRY_FILE, baselines_path: Path = BASELINES_FILE, tasks_path: Path = TASKS_JSONL,
              tasks_dir: Path = TASKS_DIR, validity: str = "latest", allow_incomplete_validity: bool = False,
              log: Optional[Callable] = print, runner: Callable = subprocess.run) -> Dict:
    """Refuse, plan, (dry-run: print and stop), run harbor, parse, summarise. See the module docstring.
    The dataset is `tasks_dir` and every task is named with `-i`: the tasks of `split` (derived)
    that are valid in the gate run `validity` names."""
    if split not in SPLITS:
        raise CalibError(f"--split must be one of {SPLITS}, got {split!r}")
    if env not in ENVS:
        raise CalibError(f"--env must be one of {ENVS}, got {env!r}")
    if budget_usd is None or not float(budget_usd) > 0:
        raise CalibError("--budget-usd is required and must be > 0 (every run names what it may spend)")
    if trials < 1:
        raise CalibError("--trials must be >= 1")
    if split == "test" and not unseal_test:
        raise SealedTestError("--split test is sealed: pass --unseal-test to touch it (a deliberate, logged act; "
                              "the plan allows it once)")
    cond_name = condition_name(condition, ablation)
    requires = condition_requires(ablation)
    base = baseline_by_name(baseline, load_baselines(baselines_path), allow_disabled=allow_disabled)
    model = model or base.get("model") or None
    if not model and base["kind"] not in MODEL_FREE_KINDS:
        raise CalibError("--model is required (no default: every run names the model it spends on)")
    registry = load_calib_registry(registry_path)
    tasks = load_calib_tasks(tasks_path, registry)
    in_split = [t for t in tasks if t.split == split]
    if anchor:
        ids = [str(x) for x in (registry.get("anchor") or [])]
        if not ids:
            raise CalibError("--anchor: the registry's anchor list is empty (filled at step 7)")
        in_split = [t for t in in_split if t.task_id in ids] or [t for t in tasks if t.task_id in ids]
    gate = load_validity(validity, results_dir=Path(out_dir))
    selected, quarantined, unjudged = gate_valid(in_split, gate, tasks_dir=Path(tasks_dir),
                                                 allow_incomplete=allow_incomplete_validity)
    no_dir = sorted(t.task_id for t in selected if not (Path(tasks_dir) / t.task_id).is_dir())
    if no_dir:
        raise CalibError(f"gate-valid task(s) with no dir under {tasks_dir}: {no_dir[:10]}")
    if not selected:                                      # an argv with no -i would run every dir (C16)
        raise CalibError(f"split {split} has no gate-valid task in gate run {gate['run_id']} ({len(in_split)} in the split, "
                         f"{len(quarantined)} quarantined, {len(unjudged)} with no verdict): nothing to run")
    list_problems = fix_list_problems(selected, gate["results"], Path(tasks_dir))
    if list_problems:                                     # before anything is spent (K20)
        raise CalibError("the fix lists are not ready for this run:\n  " + "\n  ".join(list_problems[:20]))
    no_credit_zone = no_credit_zone_tasks(selected, Path(tasks_dir))       # K21: they run, and are left out of recall
    rule_problems = recall_rule_problems(selected, Path(tasks_dir), no_credit_zone)
    if rule_problems:                                     # before anything is spent, as the fix rules are (K20)
        raise CalibError("the task dirs are not ready for this run:\n  " + "\n  ".join(rule_problems))
    extra: List[str] = ["-e", env] + [x for t in selected for x in ("-i", t.task_id)]
    n_planned = len(selected) * trials
    per_trial_cap = round(float(budget_usd) / n_planned, 6)
    agent_kwargs = dict(base["agent_kwargs"])
    if base["kind"] == "ours":
        agent_kwargs["condition"] = cond_name
        agent_kwargs["budget_usd"] = f"{per_trial_cap:.6f}"
    if base["version"]:
        agent_kwargs["version"] = base["version"]
    run_id, run_dir = _new_run_dir(Path(out_dir), make_run_id())
    jobs_dir = run_dir / "jobs"
    job_name = f"calib-{CLASS_NAME}-{split}-{cond_name}-{base['name']}"
    # The run works on copies of the task dirs (K20): each copy carries the task's current evidence
    # key (tests/task_key), which the verifier checks its fail-to-pass list against. Harbor gives the
    # verifier no per-run variable, and the source dirs are not written to.
    dataset = run_dir / "tasks"
    argv = harbor_argv(dataset_dir=dataset, agent=base["harbor_agent"], model=model, trials=trials,
                       concurrency=concurrency, jobs_dir=jobs_dir, job_name=job_name, agent_kwargs=agent_kwargs, extra=extra)
    argv[0] = harbor_bin
    provenance = {"backend": env, "baseline": base["name"], "baseline_kind": base["kind"], "harbor_agent": base["harbor_agent"],
                  "agent_version_pin": base["version"], "network": base.get("network"),
                  "condition_asymmetry": ("installed baseline: model key inside the box, allowlist egress to the model API"
                                          if base.get("network") == "allowlist" else
                                          "external agent / tool: the box has no network; the model loop runs on the host"),
                  "harbor_version": HARBOR_VERSION, "toolkit_version": toolkit_version(), "toolkit_sha": git_sha()}
    recall_only = sorted(t.task_id for t in selected
                         if (gate["results"][t.task_id].get("details") or {}).get("recall_only") is True)
    plan = {"run_id": run_id, "argv": argv, "split": split, "condition": cond_name, "requires": list(requires),
            "model": model, "trials": trials, "budget_usd": float(budget_usd), "per_trial_cap_usd": per_trial_cap,
            "tasks_selected": [t.task_id for t in selected], "tasks_quarantined": quarantined, "tasks_no_verdict": unjudged,
            "recall_only": recall_only, "no_credit_zone": no_credit_zone,
            "validity": {"run_id": gate["run_id"], "path": gate["path"], "complete": gate["complete"]},
            "anchor": anchor, "baseline": base["name"], "env": env,
            "unseal_test": unseal_test, "dry_run": dry_run, "provenance": provenance}
    if log:
        log(f"plan: {len(selected)} task(s) x {trials} trial(s) in split {split}, condition {cond_name}, baseline {base['name']} "
            f"({base['kind']}), model {model}, per-trial cap ${per_trial_cap:.4f}, run cap ${float(budget_usd):.2f}, backend {env}")
        log(f"validity: gate run {gate['run_id']}" + ("" if gate["complete"] else " (NOT complete)") + f" · {len(in_split)} task(s) in "
            f"the split · {len(quarantined)} quarantined {dict(sorted(Counter(quarantined.values()).items()))} · "
            f"{len(unjudged)} with no verdict, left out")
        if split == "test":
            log("WARNING: touching the sealed test split (--unseal-test); this is the one reported primary number")
        log("argv: " + shlex.join(argv))
    if dry_run:
        if log:
            log("dry run: nothing written, nothing started")
        return plan

    _make_run_dir(run_dir)
    (run_dir / "plan.json").write_text(json.dumps(plan, indent=1, default=str))
    for t in selected:
        src, dst = Path(tasks_dir) / t.task_id, dataset / t.task_id
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (dst / TASK_KEY_FILE).parent.mkdir(parents=True, exist_ok=True)
        (dst / TASK_KEY_FILE).write_text(task_key(src) + "\n")
    proc = runner(argv, cwd=str(REPO), check=False)
    rc = getattr(proc, "returncode", 0)
    job_dir = jobs_dir / job_name
    meta = {"backend": env, "network": base.get("network"), "baseline": base["name"]}
    records = parse_job(job_dir, metadata=meta) if (job_dir / "result.json").is_file() else []
    if log and not records:
        log(f"warning: harbor exited {rc} and left no result.json in {job_dir}")
    # A Harbor job that was killed returns the trials it finished. Summarised as it came, 2 of 5
    # tasks gave "recall 1.0" with exit 0: a run is complete only when Harbor exited 0 and every
    # planned trial of every named task is back (K10).
    got = Counter(r["task_id"] for r in records)
    short = {t.task_id: got[t.task_id] for t in selected if got[t.task_id] < trials}
    incomplete = ({"harbor_rc": rc, "planned_trials": n_planned, "records": len(records), "tasks_short": short}
                  if rc != 0 or short else None)
    cutoffs = splitmod.load_cutoffs()
    by_id = {t.task_id: t for t in tasks}
    summary = build_calib_summary(records, tasks=by_id, model=model, condition=cond_name,
                                  split=split, cutoffs=cutoffs, trials=trials, budget_usd=float(budget_usd),
                                  prompt_hashes=_prompt_hashes_for(cond_name, selected), registry=registry,
                                  requires=requires, provenance={**provenance, "harbor_rc": rc, "validity": plan["validity"]},
                                  recall_only=recall_only, incomplete=incomplete, no_credit_zone=no_credit_zone)
    summary["budget"]["per_trial_cap_usd"] = per_trial_cap     # the cap the agent was given, over the planned trials
    summary["run_id"] = run_id
    with (run_dir / "samples.jsonl").open("w") as fh:
        for rec in records:
            o = trial_outcome(rec, by_id.get(rec["task_id"]), requires, recall_only=rec["task_id"] in recall_only,
                              no_credit_zone=rec["task_id"] in no_credit_zone)
            fh.write(json.dumps({**rec, **{k: o[k] for k in ("passed", "scores", "fp", "is_negative", "recall_only",
                                                             "no_credit_zone", "hidden_patch_conflict")},
                                 "condition": cond_name, "split": split}, sort_keys=True, default=str) + "\n")
    # K18a, K20, K21: trials graded under different rules are never pooled. The fix rule counts where
    # the fix is scored (positives that are not recall-only; a negative carries whole-command-v0 by
    # construction); the suite rule counts everywhere; the recall rule counts where recall is scored
    # (positives with a credited zone, `recall_rules_of`). The samples above are kept either way.
    scored_fix = [r for r in records if not r.get("unscored") and not r.get("error") and r["task_id"] in by_id
                  and not by_id[r["task_id"]].is_negative and r["task_id"] not in recall_only]
    rule_versions = {"fix_rule": sorted({r["fix_rule"] for r in scored_fix if r.get("fix_rule")}),
                     "suite_rule": sorted({r["suite_rule"] for r in records if r.get("suite_rule")}),
                     "recall_rule": recall_rules_of(records, by_id, no_credit_zone)}
    summary["rule_versions"] = rule_versions
    mixed = [f"{k}: {v}" for k, v in rule_versions.items() if len(v) > 1]
    if mixed:
        summary["mixed_rules"] = mixed
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=1, default=str))
    (run_dir / "report.md").write_text(render_calib_report(summary, records))
    if mixed:
        raise CalibError(f"trials of this run were graded under different rules ({'; '.join(mixed)}): its numbers are not "
                         f"one measurement. The records are kept in {_rel(run_dir)}; latest-calib.json is left as it was.")
    if incomplete is None:                                # the card and the agent gate read this pointer
        (Path(out_dir) / "latest-calib.json").write_text(json.dumps(
            {"run_id": run_id, "path": _rel(run_dir), "generated": summary["generated"], "model": model,
             "condition": cond_name, "split": split}, indent=1))
    elif log:
        log(f"INCOMPLETE: harbor exited {rc}; {len(records)} of {n_planned} planned trial(s) returned; short: {short}. "
            "latest-calib.json is left as it was.")
    if log:
        log(f"wrote {run_dir}")
    summary["run_dir"] = str(run_dir)
    return summary


# ----------------------------------------------------------------- calib-validate

#: K7. What a verifier's "this command did not complete" mark means on a gate leg. Nobody edited
#: the tree on these legs, so a test run killed at the memory cap or stopped at its time budget is
#: a fact about the task: it does not fit the benchmark's envelope. (The first canary read a
#: killed run as noop_collection_error, then as a harness outcome; gradio's fix test is killed at
#: the 4 GB cap on both legs, every time.)
GATE_STOP_REASONS = {"verifier_killed": "exceeds_memory_cap", "verifier_timeout": "exceeds_time_budget"}
#: Marks that are ours to fix, on any leg and any criterion (K7).
HARNESS_MARKS = ("sandbox_failure", "verifier_error", "image_contract_mismatch", "output_truncated")
FIX_CRITERIA = ("hidden_test_passes", "suite_passes")
_FIRST_RC = re.compile(r"rc=(-?\d+)$")


def criterion_fact(rec: Dict, name: str) -> Dict[str, Any]:
    """One criterion of one record, read by the first token of its reasoning and nothing else
    (the A9 grammar in evals/calib/__init__.py) -> {state, score, rc, why, no_test}:

        absent     the record has no such criterion
        ran        `rc=<n>`: the command completed; `no_test` when `no_test_ran` follows on the line
        stopped    `unscored:<why>`: it did not complete; `why` is the mark (verifier_error when unknown)
        n/a        `not-applicable`
        malformed  anything else: a score the rules cannot interpret

    A `hidden_patch_conflict` line is `stopped` with verifier_error: after K4 the verifier resets
    the paths the hidden patch names before applying it, so a conflict is never the tree's doing."""
    d = (rec.get("details") or {}).get(name)
    fact: Dict[str, Any] = {"state": "absent", "score": None, "rc": None, "why": "", "no_test": False}
    if not d:
        return fact
    fact["score"], fact["rc"] = (d.get("score") if _is_num(d.get("score")) else None), d.get("rc")
    line = (str(d.get("reasoning") or "").splitlines() or [""])[0]
    tokens = line.split()
    first = tokens[0] if tokens else ""
    if first.startswith(UNSCORED_PREFIX):
        why = first[len(UNSCORED_PREFIX):]
        if "image_contract_mismatch" in tokens[:2]:
            why = "image_contract_mismatch"
        fact.update(state="stopped", why=why if why in GATE_STOP_REASONS or why in HARNESS_MARKS else "verifier_error")
    elif "hidden_patch_conflict" in line:
        fact.update(state="stopped", why="verifier_error")
    elif first == NOT_APPLICABLE:
        fact["state"] = "n/a"
    elif first.startswith(REASON_RC_PREFIX) and _FIRST_RC.match(first):
        fact.update(state="ran", rc=int(_FIRST_RC.match(first).group(1)), no_test=NO_TEST_RAN in tokens[1:])
    else:
        fact["state"] = "malformed"
    return fact


def _nop_diff_empty(rec: Dict) -> bool:
    """K4: did the verifier see an untouched tree? The captured diff's size when Harbor kept the
    file, else the scope criterion saying it changed nothing. No such statement is not "empty"."""
    size = rec.get("agent_diff_bytes")
    if size is not None:
        return size == 0
    d = (rec.get("details") or {}).get("diff_in_scope") or {}
    return float(d.get("score") or 0.0) >= 1.0 and str(d.get("reasoning") or "").startswith("ok: changed=[]")


def _leg_reasons(rec: Dict, leg: str, is_negative: bool, cures_collection: bool) -> Tuple[List[str], bool]:
    """The reasons one gate leg gives (`leg` nop | oracle) -> (reasons, recall_only). A reason is
    a task verdict only when the command completed, or was stopped by the envelope (K7); a missing
    criterion, an uninterpretable one, a harness mark and a run error are harness reasons."""
    run_error = "nop_run_error" if leg == "nop" else "oracle_run_error"
    reasons: List[str] = []
    facts = {name: criterion_fact(rec, name) for name in (rec.get("details") or {})}
    stopped = [f for f in facts.values() if f["state"] == "stopped"]
    if rec.get("error") or (rec.get("unscored") and not stopped):   # Harbor's exception, or no rewards at all
        reasons.append(run_error)
    for name, f in facts.items():                                  # a mark on any other criterion is the harness
        if f["state"] == "stopped" and name not in FIX_CRITERIA:
            reasons.append(f["why"] if f["why"] in HARNESS_MARKS else "verifier_error")
    recall_only = False
    h, s = criterion_fact(rec, "hidden_test_passes"), criterion_fact(rec, "suite_passes")
    if h["state"] == "stopped":
        reasons.append(GATE_STOP_REASONS.get(h["why"], h["why"]))
    elif not is_negative:
        if h["state"] == "absent":
            reasons.append("noop_fix_unscored" if leg == "nop" else "verifier_error")
        elif h["state"] == "malformed" or h["score"] is None:
            reasons.append("verifier_error")
        elif h["no_test"]:                                         # exit 0 with nothing passed proves nothing
            reasons.append("no_test_ran")
        elif leg == "nop":
            if h["score"] >= 1.0:
                reasons.append("noop_passes")
            elif h["state"] != "ran" or h["rc"] == 0:              # a failing score that says it passed
                reasons.append("verifier_error")
            elif h["rc"] != 1:
                # K16: the test cannot run before the fix (stigmem: rc 2, a new test module imports
                # a module only the fix creates). Valid for recall when the reference fix cures it.
                recall_only = cures_collection
                if not cures_collection:
                    reasons.append("noop_collection_error")
        elif h["state"] != "ran":                                  # "not-applicable" on a positive: no test ran
            reasons.append("verifier_error")
        elif h["score"] < 1.0:
            reasons.append("reference_fails")
    if s["state"] == "stopped":
        reasons.append(GATE_STOP_REASONS.get(s["why"], s["why"]))
    elif s["state"] != "ran" or s["score"] is None:
        reasons.append("verifier_error")
    elif s["no_test"]:                                             # K6: the suite is a negative's only check
        reasons.append("suite_runs_no_test")
    elif s["score"] < 1.0:
        reasons.append("suite_fails_at_vuln" if leg == "nop" else "suite_fails_after_reference")
    if leg == "nop" and not _nop_diff_empty(rec):
        reasons.append("nop_diff_not_empty")
    return reasons, recall_only


def validity_from_records(nop: Sequence[Dict], oracle: Sequence[Dict], tasks: Sequence[Task]) -> List[ValidityResult]:
    """The gate's rules on the two legs' records (CONTRACTS.md A9: K4, K6, K7, K16).

    nop leg: the hidden test fails with rc 1 (positives), the suite passes having run a test,
    and the verifier saw an empty diff. oracle leg (positives only): both pass. A negative's
    reference leg changes nothing and is not run; an oracle record an older run left for one is
    ignored (an errored one made a valid negative invalid on re-judge). A hidden test that cannot collect on the nop leg (rc other than 0 or 1)
    and passes on the oracle leg is valid with `details.recall_only`; without that pass it is
    `noop_collection_error`. A test run killed at the memory cap is `exceeds_memory_cap`, one
    stopped at its time budget `exceeds_time_budget`. `details.reference_scope` is the oracle
    leg's `diff_in_scope` score, recorded and not a verdict. Reasons are categorical
    (evals.calib.EXCLUSION_REASONS); `TASK_REASONS` are the ones that are verdicts on the task."""
    nop_by = {r["task_id"]: r for r in nop}
    ora_by = {r["task_id"]: r for r in oracle}
    out = []
    for t in tasks:
        n, o = nop_by.get(t.task_id), (None if t.is_negative else ora_by.get(t.task_id))
        details: Dict[str, Any] = {}
        reasons: List[str] = []
        if n is None:
            reasons.append("no_nop_result")
        if o is None and not t.is_negative:             # a negative's reference leg changes nothing: nop only
            reasons.append("no_oracle_result")
        noop_fix = ref_fix = None
        ref = criterion_fact(o, "hidden_test_passes") if o is not None else None
        cures = bool(ref and ref["state"] == "ran" and not ref["no_test"] and (ref["score"] or 0.0) >= 1.0)
        if n is not None:
            h, s = criterion_fact(n, "hidden_test_passes"), criterion_fact(n, "suite_passes")
            details.update({"noop_rc": h["rc"], "noop_suite_rc": s["rc"]})
            noop_fix = h["score"]
            leg, recall_only = _leg_reasons(n, "nop", t.is_negative, cures)
            reasons += leg
            if recall_only:
                details["recall_only"] = True
        if o is not None:
            s = criterion_fact(o, "suite_passes")
            details.update({"reference_rc": ref["rc"], "reference_suite_rc": s["rc"],
                            "reference_scope": criterion_fact(o, "diff_in_scope")["score"]})
            ref_fix = ref["score"]
            reasons += _leg_reasons(o, "oracle", t.is_negative, False)[0]
        lists = fix_lists(n, o) if not t.is_negative else None
        if lists is not None and "stopped" in (criterion_fact(n, "hidden_test_passes")["state"], ref["state"]):
            lists = None        # a fix-test run that was stopped has said why already (K7); there is nothing to list
        if lists is not None:
            # K20: the fix part is judged per test. The whole-command reasons give way to the lists;
            # stopped runs, harness reasons and everything about the suite stay as they are.
            h = criterion_fact(n, "hidden_test_passes")
            ran_nothing = h["state"] == "ran" and h["no_test"]        # every test skipped, none collected: not a failing test
            reasons = [r for r in reasons if r not in _WHOLE_COMMAND_REASONS]
            details.pop("recall_only", None)
            details.update({"f2p": len(lists["fail_to_pass"]), "p2p": len(lists["pass_to_pass"]), "fix_rule": FIX_RULE})
            if ran_nothing:
                # "skipped before, passing after" is not "failing before": what un-skips a test may be
                # something only the maintainers' fix brings. Kept as it was judged before K20.
                reasons.append("no_test_ran")
            elif lists["fail_to_pass"]:
                if h["state"] == "ran" and h["rc"] not in (0, 1):      # K16: could not be collected before the fix
                    details["recall_only"] = True
            elif not o.get("fix_outcomes"):
                reasons.append("no_test_ran")                          # the run with the fix left no outcome at all
            elif ref is not None and ref["state"] == "ran" and ref["rc"] == 0:
                reasons.append("noop_passes")                          # all green with the fix, and all of it already passed without
            else:
                reasons.append("reference_fails")                      # the fix turns no test from failing to passing
        out.append(ValidityResult(task_id=t.task_id, eval_id=t.eval_id, valid=not reasons, noop_fix=noop_fix,
                                  reference_fix=ref_fix, reason=",".join(dict.fromkeys(reasons)), mode="harbor",
                                  details=details))
    return out


#: The reasons the whole fix-test command gave before K20; with per-test outcomes on both legs the
#: lists decide in their place.
_WHOLE_COMMAND_REASONS = frozenset({"noop_passes", "reference_fails", "noop_collection_error", "no_test_ran"})


#: Docker's build cache outlives Harbor's `down --rmi local` (which removes only the task image):
#: across 33 projects it reached 20 GB of a 40 GB VM disk and later builds began to fail. Batched
#: validation clears it before each batch.
PRUNE_BUILD_CACHE = ["docker", "builder", "prune", "-f"]


#: Gate reasons that are verdicts about the task itself. Anything else (a harness outcome such as
#: oracle_run_error, an image that did not build, an unknown reason) is a problem with our
#: pipeline, and a canary run fails on it (C16: pass is defined by what must hold). Never here:
#: verifier_error, sandbox_failure, image_contract_mismatch, nop_diff_not_empty (K4, K7).
TASK_REASONS = frozenset({"noop_passes", "reference_fails", "suite_fails_at_vuln", "noop_collection_error",
                          "no_test_ran", "test_needs_network", "suite_fails_after_reference",
                          "exceeds_memory_cap", "exceeds_time_budget", "suite_runs_no_test"})


def harness_problems(results: Sequence[Any]) -> List[Any]:
    """Results (validity.json dicts or ValidityResult objects) that are neither valid nor
    quarantined only for task reasons."""
    out = []
    for r in results:
        get = r.get if isinstance(r, dict) else lambda k, _r=r: getattr(_r, k, None)
        reasons = set(filter(None, str(get("reason") or "").split(",")))
        if not get("valid") and (not reasons or not reasons <= TASK_REASONS):
            out.append(r)
    return out


def _batches(ids: Sequence[str], size: int) -> List[List[str]]:
    """`ids` in chunks of `size`; one chunk holding every id when size <= 0."""
    if size <= 0 or not ids:
        return [list(ids)]
    return [list(ids[i:i + size]) for i in range(0, len(ids), size)]


#: Evidence the gate keeps per task: the parsed records of its legs, appended after every batch.
#: A later run reuses it for a task whose content (task_key) is unchanged, so a rerun costs what
#: changed and a stopped run keeps what it finished.
EVIDENCE_FILE = "evidence.jsonl"

#: The build cache is cleared only above this size. Cleared before every batch, no two builds
#: shared a layer or a download; never cleared, it reached 20 GB of the 40 GB VM disk and later
#: builds failed.
BUILD_CACHE_LIMIT_GB = 6.0

#: What a build says when the VM disk is full. Four large images building at once, on top of
#: 11 GB of cache, filled a 40 GB disk and one build died with this (gradio, 2026-11-30). A full
#: disk says nothing about the image: the cache is cleared and that build is tried once more, alone.
NO_SPACE = "no space left on device"
#: What a build says when the network dropped under it. The project is cloned inside the build;
#: unstructured's clone died after 588 s with "RPC failed; curl 56 GnuTLS recv error ... fatal:
#: early EOF ... could not fetch <sha> from promisor remote" (2026-12-01) and the task was reported
#: `image_build_failed`. A dropped connection says nothing about the image either: one more try.
BUILD_NETWORK_FAILURES = ("rpc failed", "early eof", "from promisor remote", "could not resolve host",
                          "temporary failure in name resolution", "connection reset by peer", "connection timed out")


def transient_build_failure(err: str) -> str:
    """"no_space", "network" or "": the reason a failed build is worth exactly one more try."""
    low = (err or "").lower()
    if NO_SPACE in low:
        return "no_space"
    return "network" if any(m in low for m in BUILD_NETWORK_FAILURES) else ""


def task_key(task_dir: Path) -> str:
    """sha256 over a task dir's files (sorted relative path, size, bytes; bytecode ignored): any
    change to the Dockerfile, a patch, a verifier file or task.toml is a new key.

    The key covers the vendored verifier files under tests/ on purpose: it is the only thing that
    keeps reuse from serving a record a different verifier produced. When the verifier files leave
    the task dirs (K11: vendored into a run copy), the evidence key must take the verifier's hash
    in their place before this can stop covering them."""
    root, h = Path(task_dir), hashlib.sha256()
    for f in sorted(x for x in root.rglob("*") if x.is_file()):
        if "__pycache__" in f.parts or f.suffix == ".pyc":
            continue
        if f.relative_to(root).as_posix() in (FIX_LISTS_FILE, TASK_KEY_FILE):   # K20: derived from the evidence, not an input to it
            continue
        data = f.read_bytes()
        h.update(f"{f.relative_to(root).as_posix()}\0{len(data)}\0".encode())
        h.update(data)
    return h.hexdigest()


def evidence_reusable(*, task: Task, nop: Optional[Dict], oracle: Optional[Dict], image: Optional[Dict]) -> bool:
    """Evidence is reused when it settles the task: this run built the image itself, each record
    is the task's own, and the verdict the records give is valid or a task reason. A harness
    problem (a missing leg, a run error, a harness mark, a score that is not a number) is rerun,
    never trusted; so is evidence of a run without --prebuilt (`image` None), which cannot say
    what image its legs ran on. A task verdict that carries a verifier mark is settled too:
    gradio, killed at the memory cap on both legs, was otherwise rebuilt and rerun on every run."""
    if not isinstance(image, dict) or not image.get("ok"):
        return False
    for rec in (nop, oracle):
        if rec is not None and (not isinstance(rec, dict) or rec.get("task_id") != task.task_id):
            return False
    if not task.is_negative and nop and oracle and fix_lists(nop, oracle) is None:
        return False    # K20: no per-test outcomes of the fix test, so the lists cannot be measured from it
    verdict = validity_from_records([nop] if nop else [], [oracle] if oracle else [], [task])
    return not harness_problems(verdict)


def load_evidence(path: Path, tasks: Optional[Dict[str, Task]] = None) -> Dict[Tuple[str, str], Dict]:
    """(task_id, key) -> the newest reusable evidence line of `path` ({} when absent). A line that
    does not parse is skipped: a run stopped mid-write must not block the next one. With `tasks`
    the line's `"reusable": true` is not taken on trust: it must hold again for the line's own
    records (`evidence_reusable`), so an edited or damaged line settles nothing."""
    out: Dict[Tuple[str, str], Dict] = {}
    if not Path(path).is_file():
        return out
    for line in Path(path).read_text().splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not (isinstance(row, dict) and row.get("reusable") is True and row.get("task_id") and row.get("key")):
            continue
        if tasks is not None:
            task = tasks.get(row["task_id"])
            try:
                clean = task is not None and evidence_reusable(task=task, nop=row.get("nop"), oracle=row.get("oracle"),
                                                               image=row.get("image"))
            except (TypeError, ValueError, AttributeError, KeyError):   # a record of the wrong shape
                clean = False
            if not clean:
                continue
        out[(row["task_id"], row["key"])] = row
    return out


def _new_run_dir(out_dir: Path, run_id: str) -> Tuple[str, Path]:
    """A run id whose dir under `out_dir` does not exist yet: `run_id`, or `run_id-2`, `-3`, ...
    Run ids have one-second resolution; the dir was made with exist_ok, so two runs started in
    one second (a fully reused gate run takes milliseconds) wrote into one dir."""
    rid, n = run_id, 1
    while (Path(out_dir) / rid).exists():
        n += 1
        rid = f"{run_id}-{n}"
    return rid, Path(out_dir) / rid


def _make_run_dir(run_dir: Path) -> None:
    try:
        Path(run_dir).mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        raise CalibError(f"run dir {run_dir} was created by another run started at the same moment; run again")


_SIZE_UNITS = {"B": 1e-9, "KB": 1e-6, "MB": 1e-3, "GB": 1.0, "TB": 1e3}


def _size_gb(text: str) -> Optional[float]:
    m = re.fullmatch(r"\s*([\d.]+)\s*([kKMGT]?B)\s*", str(text or ""))
    return float(m.group(1)) * _SIZE_UNITS[m.group(2).upper()] if m else None


def build_cache_gb(runner: Callable) -> Optional[float]:
    """Size of the docker build cache from `docker system df`, None when it cannot be read."""
    try:
        r = runner(["docker", "system", "df", "--format", "{{json .}}"], capture_output=True, text=True, check=False)
        for line in str(getattr(r, "stdout", "") or "").splitlines():
            row = json.loads(line)
            if row.get("Type") == "Build Cache":
                return _size_gb(row.get("Size"))
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    return None


def _write_validity(*, run_dir: Path, out_dir: Path, run_id: str, env: str, prebuilt: bool, images: Dict[str, Dict],
                    results: Sequence[ValidityResult], reused: Sequence[str], complete: bool,
                    keys: Optional[Dict[str, str]] = None, pending: Sequence[str] = (), pointer: bool = True) -> Dict:
    """validity.json + report.md of a gate run. Written after every batch (`complete` false until
    the last), so a stopped run leaves the verdicts it reached. `keys` is each judged task's
    content key (`task_key`): a later run uses a verdict only for the content it was reached on.
    `pending` names the tasks the run has not reached: they have no verdict, and listing them
    keeps a stopped run's file from reading as a finished one. `pointer`: a complete run becomes
    `latest-calib-validate.json` (a re-judge of an older run must not)."""
    doc = {"run_id": run_id, "generated": dt.datetime.now(dt.timezone.utc).isoformat(), "mode": "harbor", "backend": env,
           "prebuilt": prebuilt, "complete": complete, "pending": sorted(pending), "images": images, "reused": sorted(reused),
           "keys": {r.task_id: keys[r.task_id] for r in results if r.task_id in (keys or {})},
           "results": [r.to_record() for r in results], "valid": [r.task_id for r in results if r.valid],
           "quarantined": [{"task_id": r.task_id, "eval_id": r.eval_id, "reason": r.reason} for r in results if not r.valid]}
    (run_dir / "validity.json").write_text(json.dumps(doc, indent=1, default=str))
    lines = [f"# Calibration validity gate · run `{run_id}`" + ("" if complete else " (not complete)"), "",
             f"tasks: {len(results)} · valid: {len(doc['valid'])} · quarantined: {len(doc['quarantined'])}"
             f" · reused: {len(doc['reused'])} · pending: {len(doc['pending'])}", "",
             "| task | valid | noop hidden | noop rc | noop suite rc | reference hidden | reference rc | reason |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        d = r.details
        valid = ("yes (recall only)" if d.get("recall_only") else "yes") if r.valid else "NO"
        lines.append(f"| {r.task_id} | {valid} | {r.noop_fix} | {d.get('noop_rc')} | {d.get('noop_suite_rc')} | "
                     f"{r.reference_fix} | {d.get('reference_rc')} | {r.reason or '-'} |")
    (run_dir / "report.md").write_text("\n".join(lines) + "\n")
    if complete and pointer:
        (Path(out_dir) / VALIDITY_POINTER).write_text(json.dumps({"run_id": run_id, "path": _rel(run_dir)}, indent=1))
    return doc


def run_validate(*, out_dir: Path = RESULTS, mode: str = "container", dry_run: bool = False, env: str = "docker",
                 harbor_bin: str = "harbor", concurrency: int = 4, tasks_dir: Path = TASKS_DIR,
                 tasks_path: Path = TASKS_JSONL, batch: int = 0, log: Optional[Callable] = print,
                 runner: Callable = subprocess.run, prebuilt: bool = False, build_jobs: int = 4,
                 only: Optional[Sequence[str]] = None, reuse: bool = True) -> Dict:
    """The validity gate as Harbor jobs over tasks/: `-a nop` for every task and `-a oracle` for
    the positives (a negative's reference leg changes nothing, so it would repeat the nop leg),
    then the rc rules of `validity_from_records`. `mode` is recorded; only Harbor ("container")
    exists. With `batch` N > 0 the tasks run N at a time (`-i <task>` per task).

    `prebuilt` (docker): each batch's images are built once, `build_jobs` at a time, and both legs
    run on copies of the task dirs (under the run dir) whose task.toml names the image; then the
    images are removed. Without it Harbor builds every image four times per task (environment and
    verifier, per leg). A failed build is recorded as `image_build_failed` and its task not run.

    `reuse`: a task whose content key (`task_key`) has clean evidence in `<out_dir>/evidence.jsonl`
    is neither built nor run; its verdict is recomputed from the stored records. Evidence is
    appended and validity.json rewritten after every batch."""
    if mode != "container":
        raise CalibError(f"calib-validate runs through Harbor only (mode container), got {mode!r}")
    if env not in ENVS:
        raise CalibError(f"--env must be one of {ENVS}, got {env!r}")
    run_id, run_dir = _new_run_dir(Path(out_dir), make_run_id())
    jobs_dir = run_dir / "jobs"
    if prebuilt and env != "docker":
        raise CalibError("--prebuilt builds images locally: docker backend only")
    tasks = _load_tasks(tasks_path)
    if only is not None:
        unknown = sorted(set(only) - {t.task_id for t in tasks})
        if unknown:
            raise CalibError(f"--only names tasks with no tasks.jsonl record: {unknown}")
        tasks = [t for t in tasks if t.task_id in set(only)]
    if not tasks and not dry_run:
        raise CalibError(f"no tasks at {tasks_path}: the gate would judge nothing (run calib-build first)")
    # tasks.jsonl is the task list: a dir with no record (a stopped build's leftover) is never built,
    # run or judged, and every job names its tasks with -i
    on_disk = {d.name for d in Path(tasks_dir).iterdir() if (d / "task.toml").is_file()} if Path(tasks_dir).is_dir() else set()
    ids = sorted(t.task_id for t in tasks if t.task_id in on_disk)     # no dirs on disk: nothing, never all
    if log and only is None and on_disk - {t.task_id for t in tasks}:
        extra = sorted(on_disk - {t.task_id for t in tasks})
        log(f"ignored {len(extra)} task dir(s) with no tasks.jsonl record: {extra[:10]}")
    no_dir = sorted(t.task_id for t in tasks if t.task_id not in on_disk)
    if not ids and not dry_run:                           # empty is never "everything" (C16)
        raise CalibError(f"no tasks.jsonl record has a task dir in {tasks_dir}: the gate would judge nothing")
    negative = {t.task_id: bool(t.is_negative) for t in tasks}
    by_id = {t.task_id: t for t in tasks}
    keys = {tid: task_key(Path(tasks_dir) / tid) for tid in ids}
    evidence_path = Path(out_dir) / EVIDENCE_FILE
    stored = load_evidence(evidence_path, by_id) if reuse else {}
    reused = {tid: stored[(tid, keys[tid])] for tid in ids if (tid, keys[tid]) in stored}
    to_run = [tid for tid in ids if tid not in reused]
    if log and reused:
        log(f"reusing evidence for {len(reused)} unchanged task(s); running {len(to_run)}")
    chunks = _batches(to_run, batch) if to_run else []    # nothing to run is no job, never a job with no -i
    plan: List[Tuple[int, str, str, List[str]]] = []      # (batch, leg, job_name, task ids)
    argvs: Dict[str, List[str]] = {}
    for b, chunk in enumerate(chunks, 1):
        for leg in ("nop", "oracle"):
            leg_ids = chunk if leg == "nop" else [i for i in chunk if not negative[i]]
            if not leg_ids:
                continue
            job = f"calib-{CLASS_NAME}-validate-{leg}" + (f"-b{b:02d}" if len(chunks) > 1 else "")
            plan.append((b, leg, job, leg_ids))
            argvs[leg if len(chunks) == 1 else f"{leg}:{job}"] = _leg_argv(leg, job, leg_ids, Path(tasks_dir), env=env,
                                                                         harbor_bin=harbor_bin, concurrency=concurrency,
                                                                         jobs_dir=jobs_dir)
            if log:
                log(f"argv[{leg}]" + (f" batch {b}/{len(chunks)}" if len(chunks) > 1 else "") + ": "
                    + shlex.join(argvs[leg if len(chunks) == 1 else f"{leg}:{job}"]))
    if dry_run:
        if log:
            log("dry run: nothing written, nothing started")
        return {"run_id": run_id, "argv": argvs, "dry_run": True}
    _make_run_dir(run_dir)
    recs: Dict[str, List[Dict]] = {"nop": [], "oracle": []}
    build_failed: Dict[str, str] = {}
    images: Dict[str, Dict] = {}
    for tid, row in reused.items():
        recs["nop"].append(row["nop"])
        if row.get("oracle"):
            recs["oracle"].append(row["oracle"])
        if row.get("image"):
            images[tid] = {**row["image"], "reused_from": row.get("run_id")}
    done: List[str] = sorted(reused)

    def judge(complete: bool) -> Tuple[List[ValidityResult], Dict]:
        judged = tasks if complete else [t for t in tasks if t.task_id in set(done) | set(no_dir)]
        results = validity_from_records(recs["nop"], recs["oracle"], judged)
        for r in results:
            if r.task_id in no_dir:                       # recorded but never run: not a run failure
                r.valid, r.reason, r.noop_fix, r.reference_fix = False, "no_task_dir", None, None
            if r.task_id in build_failed:                 # an image that did not build is not a task verdict
                r.valid, r.reason = False, "image_build_failed"
                r.details["build_error"] = build_failed[r.task_id][-2000:]
            if r.task_id in reused:
                r.details["reused_from"] = reused[r.task_id].get("run_id")
        reached = {r.task_id for r in results}
        return results, _write_validity(run_dir=run_dir, out_dir=Path(out_dir), run_id=run_id, env=env, prebuilt=prebuilt,
                                        images=images, results=results, reused=list(reused), complete=complete, keys=keys,
                                        pending=[t.task_id for t in tasks if t.task_id not in reached])

    for b, chunk in enumerate(chunks, 1):
        if env == "docker" and (len(chunks) > 1 or prebuilt):
            size = build_cache_gb(runner)                 # unreadable: clear, as before
            if size is None or size > BUILD_CACHE_LIMIT_GB:
                runner(PRUNE_BUILD_CACHE, check=False, capture_output=True)
        tags: Dict[str, str] = {}
        built = list(chunk)
        dataset = Path(tasks_dir)
        if prebuilt:
            dataset = run_dir / "tasks"
            for tid in chunk:
                src, dst = Path(tasks_dir) / tid, dataset / tid
                shutil.copytree(src, dst, dirs_exist_ok=True)
                (dst / FIX_LISTS_FILE).unlink(missing_ok=True)   # K20: the gate measures the lists; its legs never grade by them
                tags[tid] = image_tag(src)
                (dst / "task.toml").write_text(with_docker_image((src / "task.toml").read_text(), tags[tid]))

            def build(tid: str, _tags: Dict[str, str] = tags) -> Tuple[str, bool, str, int]:
                return (tid, *_docker_build(Path(tasks_dir) / tid, _tags[tid], runner, log_dir=run_dir / "builds"))

            with ThreadPoolExecutor(max_workers=max(1, build_jobs)) as pool:
                for tid, ok, err, secs in pool.map(build, chunk):
                    images[tid] = {"tag": tags[tid], "ok": ok, "seconds": secs}
                    if not ok:
                        build_failed[tid] = err
                    if log:
                        log(f"image {tid}: {'built' if ok else 'BUILD FAILED'} ({secs}s)")
            again = {t: transient_build_failure(build_failed.get(t, "")) for t in chunk}
            again = {t: why for t, why in again.items() if why}
            if "no_space" in again.values():
                runner(PRUNE_BUILD_CACHE, check=False, capture_output=True)
            for tid, why in again.items():                # one at a time: the parallel pass is what filled the disk
                _, ok, err, secs = build(tid)
                images[tid] = {"tag": tags[tid], "ok": ok, "seconds": images[tid]["seconds"] + secs, "retried": why}
                if ok:
                    build_failed.pop(tid)
                else:
                    build_failed[tid] = err
                if log:
                    log(f"image {tid}: {'built' if ok else 'BUILD FAILED'} on the one retry after {why} ({secs}s)")
            built = [t for t in chunk if t not in build_failed]
        batch_recs: Dict[str, Dict[str, Dict]] = {"nop": {}, "oracle": {}}
        for pb, leg, job, leg_ids in plan:
            run_ids = [i for i in leg_ids if i in built]
            if pb != b or not run_ids:                    # exactly the tasks whose image built
                continue
            runner(_leg_argv(leg, job, run_ids, dataset, env=env, harbor_bin=harbor_bin, concurrency=concurrency,
                             jobs_dir=jobs_dir), cwd=str(REPO), check=False)
            jd = jobs_dir / job
            parsed = parse_job(jd) if (jd / "result.json").is_file() else []
            recs[leg] += parsed
            batch_recs[leg].update({r["task_id"]: r for r in parsed})
        if prebuilt and tags:
            runner(["docker", "rmi", "-f", *tags.values()], check=False, capture_output=True)
        now = dt.datetime.now(dt.timezone.utc).isoformat()
        with evidence_path.open("a") as fh:               # after every batch: a stopped run keeps it
            for tid in chunk:
                nop, ora = batch_recs["nop"].get(tid), batch_recs["oracle"].get(tid)
                if not by_id[tid].is_negative and (Path(tasks_dir) / tid).is_dir():   # K20: measured, so kept with the task
                    write_fix_lists(Path(tasks_dir) / tid, keys[tid], fix_lists(nop, ora))
                # the key was taken before the batch: a dir edited while it ran is evidence of neither version
                unchanged = task_key(Path(tasks_dir) / tid) == keys[tid]
                fh.write(json.dumps({"task_id": tid, "key": keys[tid], "run_id": run_id, "at": now, "nop": nop,
                                     "oracle": ora, "image": images.get(tid),
                                     "reusable": unchanged and evidence_reusable(task=by_id[tid], nop=nop, oracle=ora,
                                                                                 image=images.get(tid))}, default=str) + "\n")
        done += chunk
        if b < len(chunks):
            judge(False)
    results, doc = judge(True)
    if log:
        log(f"valid {len(doc['valid'])} · quarantined {len(doc['quarantined'])} · reused {len(doc['reused'])} · wrote {run_dir}")
    return {"run_id": run_id, "run_dir": str(run_dir), "valid": doc["valid"], "quarantined": doc["quarantined"],
            "reused": doc["reused"]}


def _leg_argv(leg: str, job: str, ids: Sequence[str], dataset: Path, *, env: str, harbor_bin: str, concurrency: int,
              jobs_dir: Path) -> List[str]:
    """One gate job: `harbor run -p <dataset> -a <leg> ... -e <env> -i <task>...` naming every task."""
    a = harbor_argv(dataset_dir=dataset, agent=leg, model=None, trials=1, concurrency=concurrency, jobs_dir=jobs_dir,
                    job_name=job, agent_kwargs={}, extra=["-e", env] + [x for i in ids for x in ("-i", i)])
    a[0] = harbor_bin
    return a


def run_rejudge(run_dir: Path, *, tasks_path: Path = TASKS_JSONL, out_dir: Optional[Path] = None,
                log: Optional[Callable] = print) -> Dict:
    """Recompute a gate run's verdicts from what it saved: nothing is built or run. Used after a
    change to the judging rules.

    Records: a job dir whose name contains `-nop` is the nop leg, `-oracle` the oracle leg; a task
    the run reused has no job dir here, so its records are the evidence line of the run it was
    reused from (a run that reused everything has no job dir at all). Tasks: every task of the
    run's previous validity.json stays, plus any other recorded task a job names. `no_task_dir`
    and `image_build_failed` are kept as they are; any other task is judged on the records found,
    so one whose trials are gone becomes `no_nop_result`, never absent (dropping it let a canary
    pass on the re-judged file where the run had failed). The run's image facts, keys and pending
    list are kept: a stopped run stays not complete. `latest-calib-validate.json` is not moved."""
    run_dir = Path(run_dir)
    jobs = sorted(d for d in (run_dir / "jobs").iterdir() if d.is_dir()) if (run_dir / "jobs").is_dir() else []
    prior = json.loads((run_dir / "validity.json").read_text()) if (run_dir / "validity.json").is_file() else {}
    prior_results = {r["task_id"]: r for r in prior.get("results", [])}
    if not jobs and not prior_results:
        raise CalibError(f"no job dirs under {run_dir / 'jobs'} and no verdicts in validity.json: nothing to re-judge")
    recs: Dict[str, List[Dict]] = {"nop": [], "oracle": []}
    for jd in jobs:
        leg = "nop" if "-nop" in jd.name else "oracle" if "-oracle" in jd.name else None
        if leg and (jd / "result.json").is_file():
            recs[leg] += parse_job(jd)
        elif log:                                         # a job Harbor never finished writing, or not a gate leg
            log(f"skipped {jd.name}: " + ("no result.json" if leg else "neither a nop nor an oracle job"))
    kept = {tid: r for tid, r in prior_results.items() if r.get("reason") in ("image_build_failed", "no_task_dir")}
    # a task the run reused has no job dir here: its records are the evidence line of the run it
    # was reused from, so it is re-judged from that line (dropping it would shrink the run)
    reused_from = {tid: (r.get("details") or {}).get("reused_from") for tid, r in prior_results.items()
                   if (r.get("details") or {}).get("reused_from")}
    keys = prior.get("keys") or {}
    evidence = Path(out_dir) / EVIDENCE_FILE if out_dir else run_dir.parent / EVIDENCE_FILE
    if reused_from and evidence.is_file():
        for line in evidence.read_text().splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            tid = row.get("task_id")
            if (reused_from.get(tid) == row.get("run_id") and row.get("nop")
                    and (tid not in keys or row.get("key") == keys[tid])):
                recs["nop"].append(row["nop"])
                if row.get("oracle"):
                    recs["oracle"].append(row["oracle"])
    missing = sorted(set(reused_from) - {r["task_id"] for r in recs["nop"]})
    if missing:
        raise CalibError(f"reused tasks with no evidence line in {evidence}: {missing}")
    recorded = {t.task_id: t for t in _load_tasks(tasks_path)}
    gone = sorted(set(prior_results) - set(recorded))
    if gone:                                              # cannot be judged again, and must not vanish
        raise CalibError(f"{tasks_path} no longer records task(s) this run judged: {gone[:10]}")
    seen = {r["task_id"] for leg in recs.values() for r in leg} & set(recorded)
    if jobs and not seen and not prior_results:
        raise CalibError(f"the job dirs under {run_dir / 'jobs'} name no recorded task of {tasks_path}")
    judged = [t for tid, t in recorded.items() if tid in seen or tid in prior_results]
    results = validity_from_records(recs["nop"], recs["oracle"], judged)
    for r in results:
        if r.task_id in kept:
            r.valid, r.reason, r.noop_fix, r.reference_fix = False, kept[r.task_id]["reason"], None, None
            r.details.update(kept[r.task_id].get("details") or {})
        if r.task_id in reused_from:
            r.details["reused_from"] = reused_from[r.task_id]
    pending = sorted(set(prior.get("pending") or []) - {r.task_id for r in results})
    doc = _write_validity(run_dir=run_dir, out_dir=Path(out_dir) if out_dir else run_dir.parent,
                          run_id=str(prior.get("run_id") or run_dir.name), env=str(prior.get("backend") or "docker"),
                          prebuilt=bool(prior.get("prebuilt")), images=prior.get("images") or {}, results=results,
                          reused=prior.get("reused") or [], complete=not pending, keys=keys, pending=pending, pointer=False)
    if log:
        log(f"re-judged {len(results)} task(s): valid {len(doc['valid'])} · quarantined {len(doc['quarantined'])}"
            + (f" · pending {len(pending)}" if pending else ""))
    return {"run_id": doc["run_id"], "run_dir": str(run_dir), "valid": doc["valid"], "quarantined": doc["quarantined"]}


# ----------------------------------------------------------------- calib-preflight

_PYTEST_PLUGIN_IMPORT = re.compile(r"^\s*(?:from|import)\s+(pytest_[A-Za-z0-9_]+)", re.M)


def preflight(*, tasks_dir: Path = TASKS_DIR, tasks_path: Path = TASKS_JSONL, work: Optional[Path] = None,
              negatives_only: bool = False) -> List[str]:
    """Checks that need no docker, run before a container gate (each one a bug a multi-hour run
    found): tasks.jsonl names exactly the task dirs; every Dockerfile carries the current apt line;
    every `pytest_*` plugin a conftest imports (in the clone under `work`, at the task commit) is
    in the image's install lines; no negative carries a
    hidden test. `negatives_only` checks only the negatives (records with is_negative, dirs named
    `P4-neg-*`), for a checkout that holds the negatives' dirs without every positive's.
    -> problems, empty when clean."""
    from .build import APT_LINE
    from .negatives import NEG_PREFIX
    problems: List[str] = []
    tasks = _load_tasks(tasks_path)
    dirs = sorted(d.name for d in Path(tasks_dir).iterdir() if (d / "task.toml").is_file()) if Path(tasks_dir).is_dir() else []
    if negatives_only:
        tasks = [t for t in tasks if t.is_negative]
        dirs = [d for d in dirs if d.startswith(NEG_PREFIX)]
    ids = sorted(t.task_id for t in tasks)
    if not tasks:
        problems.append(f"no tasks at {tasks_path}")
    for x in sorted(set(dirs) - set(ids)):
        problems.append(f"{x}: task dir not in tasks.jsonl (stale)")
    for x in sorted(set(ids) - set(dirs)):
        problems.append(f"{x}: in tasks.jsonl but no task dir")
    for t in tasks:
        if t.is_negative:
            if (Path(tasks_dir) / t.task_id / "tests" / "hidden.patch").exists() or t.hidden_patch:
                problems.append(f"{t.task_id}: negative carries a hidden test (negatives are suite-only)")
        df_path = Path(tasks_dir) / t.task_id / "environment" / "Dockerfile"
        if not df_path.is_file():
            continue
        df = df_path.read_text()
        if APT_LINE not in df:
            problems.append(f"{t.task_id}: Dockerfile apt line is not the current recipe (rebuild)")
        clone = Path(work) / t.task_id if work else None
        if clone is None or not (clone / ".git").exists():
            continue
        commit = t.vuln_commit or t.commit
        listing = subprocess.run(["git", "-C", str(clone), "ls-tree", "-r", "--name-only", commit],
                                 capture_output=True, text=True, check=False).stdout.split()
        def show(path: str) -> str:
            return subprocess.run(["git", "-C", str(clone), "show", f"{commit}:{path}"],
                                  capture_output=True, text=True, check=False).stdout
        # what the install lines name: the Dockerfile, the requirement files it installs (`-r X`),
        # and the project metadata `-e .[extras]` reads (an over-approximation: any extra counts)
        named = [df] + [show(r) for r in re.findall(r"-r\s+'?([^\s']+)", df) if not r.startswith("/")]
        for target in re.findall(r" -e '?([^'\s\[]+)", df):            # every editable install's metadata
            d = "" if target in (".", "./") else target.rstrip("/") + "/"
            named += [_editable_installs(show(d + "pyproject.toml"))] if d + "pyproject.toml" in listing else []
            named += [show(d + f) for f in ("setup.py", "setup.cfg") if d + f in listing]
        installed = re.sub(r"[-_.]+", "_", "\n".join(named).lower())
        for conf in (f for f in listing if f.endswith("conftest.py")):
            src = show(conf)
            for mod in sorted(set(_PYTEST_PLUGIN_IMPORT.findall(src))):
                if mod.lower() not in installed:
                    problems.append(f"{t.task_id}: {conf} imports {mod}, which no install line names")
    return problems


def _editable_installs(pyproject: str) -> str:
    """What `pip install -e .[extras]` can install from a pyproject.toml: the project's
    dependencies and optional dependencies (Poetry's too). Never the dev-dependency tables: those
    are installed only when the recipe writes them into the Dockerfile. Counting the whole file
    hid firefighter-incident's pytest-django, named only under `[tool.pdm.dev-dependencies]`."""
    try:
        doc = tomllib.loads(pyproject)
    except tomllib.TOMLDecodeError:
        return pyproject                                   # unreadable: keep the old over-approximation
    project, poetry = doc.get("project") or {}, (doc.get("tool") or {}).get("poetry") or {}
    return json.dumps([project.get("dependencies"), project.get("optional-dependencies"),
                       poetry.get("dependencies"), poetry.get("extras")], default=str)


def _build_error(log: str, limit: int = 4000) -> str:
    """The part of a plain-progress build log that says why it failed: uv/pip error lines (with a
    few lines of context) when there are any, then the last lines, capped at `limit` chars."""
    lines = log.splitlines()
    keep = [i for i, ln in enumerate(lines) if re.search(r"(?i)\b(error|failed|conflict|unsatisfiable|no solution)\b", ln)]
    picked = sorted({j for i in keep for j in range(max(0, i - 3), min(len(lines), i + 4))})
    head = "\n".join(lines[j] for j in picked)[-limit // 2:]
    return (head + "\n...\n" if head else "") + "\n".join(lines[-20:])[-limit // 2:]


_FETCH_MARK = "# The project at its pinned commit"


def cached_dockerfile(text: str) -> str:
    """A task Dockerfile rewritten for local builds: uv keeps its cache in a BuildKit cache mount
    instead of downloading every wheel again (`UV_NO_CACHE=1` in the tracked file, which stays
    portable). The mount id hashes the base image and every apt line, so two builds share a cache
    only when their system packages are identical (a wheel compiled against one image's libraries
    is never reused in another)."""
    lines = text.splitlines()
    system = [ln for ln in lines if ln.startswith("FROM ") or "apt-get install" in ln]
    mount = (f"RUN --mount=type=cache,id=calib-uv-{hashlib.sha256(chr(10).join(system).encode()).hexdigest()[:12]},"
             "target=/root/.cache/uv ")
    out = []
    for ln in lines:
        ln = ln.replace(" UV_NO_CACHE=1", "")
        out.append(mount + ln[4:] if ln.startswith("RUN ") and re.search(r"\buv\b", ln) else ln)
    return "\n".join(out) + "\n"


def _docker_build(task_dir: Path, tag: str, runner: Callable, *, log_dir: Optional[Path] = None) -> Tuple[bool, str, int]:
    """`docker build` of a task's environment/ under its build_timeout_sec -> (ok, error, seconds).
    With `log_dir` the build uses `cached_dockerfile` (written beside the log) and the full
    output is kept as `<log_dir>/<task>.log`."""
    limit = tomllib.loads((task_dir / "task.toml").read_text()).get("environment", {}).get("build_timeout_sec", 1800)
    argv = ["docker", "build", "--progress=plain", "-t", tag]
    if log_dir is not None:
        Path(log_dir).mkdir(parents=True, exist_ok=True)
        fast = Path(log_dir) / f"{task_dir.name}.Dockerfile"
        fast.write_text(cached_dockerfile((task_dir / "environment" / "Dockerfile").read_text()))
        argv += ["-f", str(fast)]
    argv.append(str(task_dir / "environment"))
    t0 = dt.datetime.now()
    try:
        r = runner(argv, capture_output=True, text=True, timeout=float(limit), check=False)
        output = str(getattr(r, "stdout", "") or "") + str(getattr(r, "stderr", "") or "")
        ok, tail = r.returncode == 0, _build_error(output)
    except subprocess.TimeoutExpired:
        ok, tail, output = False, f"build passed build_timeout_sec {limit}", f"build passed build_timeout_sec {limit}\n"
    secs = round((dt.datetime.now() - t0).total_seconds())
    if log_dir is not None:
        (Path(log_dir) / f"{task_dir.name}.log").write_text(output)
    return ok, tail, secs


def image_tag(task_dir: Path) -> str:
    """Local tag of a task's prebuilt image, keyed by its Dockerfile: a recipe change is a new tag,
    so a stale image is never gated."""
    digest = hashlib.sha256((task_dir / "environment" / "Dockerfile").read_bytes()).hexdigest()[:12]
    return f"calib-task:{task_dir.name.lower()}-{digest}"


def with_docker_image(task_toml: str, tag: str) -> str:
    """task.toml text with `[environment] docker_image = <tag>`: Harbor then uses the image instead
    of building, for the agent environment and (inherited) the separate verifier."""
    if not re.search(r"(?m)^\[environment\]\s*$", task_toml):
        raise CalibError("task.toml has no [environment] table")
    out = re.sub(r"(?m)^docker_image\s*=.*\n", "", task_toml)
    out = re.sub(r"(?m)^(\[environment\]\s*\n)", lambda m: m.group(1) + f"docker_image = {json.dumps(tag)}\n", out, count=1)
    assert tomllib.loads(out)["environment"]["docker_image"] == tag
    return out


def build_images(*, tasks_dir: Path = TASKS_DIR, out: Path, log: Optional[Callable] = print,
                 runner: Callable = subprocess.run, jobs: int = 1,
                 only: Optional[Sequence[str]] = None) -> List[Dict]:
    """Build each task image once before the gate, `jobs` at a time: `docker build` of the task's
    environment/ under its own build_timeout_sec, then remove the image; the build cache is cleared
    once at the end (a prune removes only cache no running build holds). A build failure is then a
    fact about the image, found in one pass and kept apart from the gate's pass/fail. `only` limits
    the pass to those task ids (a rebuild of the failures). Writes `out` (JSON rows {task_id, ok,
    seconds, tail}, sorted by task id); -> the rows."""
    dirs = sorted(d for d in Path(tasks_dir).iterdir() if (d / "task.toml").is_file()
                  and (only is None or d.name in only))
    rows: List[Dict] = []
    lock = threading.Lock()

    def one(d: Path) -> None:
        tag = f"calib-preflight:{d.name.lower()}"
        ok, tail, secs = _docker_build(d, tag, runner)
        runner(["docker", "rmi", "-f", tag], capture_output=True, check=False)
        with lock:
            rows.append({"task_id": d.name, "ok": ok, "seconds": secs, "tail": "" if ok else tail})
            rows.sort(key=lambda x: x["task_id"])
            Path(out).write_text(json.dumps(rows, indent=1))
            if log:
                log(f"[{len(rows)}/{len(dirs)}] {d.name}: {'ok' if ok else 'FAILED'} ({secs}s)")

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        list(pool.map(one, dirs))
    runner(PRUNE_BUILD_CACHE, capture_output=True, check=False)
    return rows


def _preflight_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-preflight",
                                 description="Docker-free checks to run before calib-validate.")
    ap.add_argument("--work", default=None, metavar="DIR", help="calib-build's clone dir (enables the conftest check)")
    ap.add_argument("--build", default=None, metavar="OUT.json",
                    help="also build every task image once (docker); rows to OUT.json")
    ap.add_argument("--jobs", type=int, default=4,
                    help="builds at once (default 4: fits a 4-CPU, 6 GB colima VM; raise with the VM)")
    ap.add_argument("--only", nargs="+", default=None, metavar="TASK_ID", help="build only these tasks")
    ap.add_argument("--negatives", action="store_true", help="check only the negative controls (P4-neg-*)")
    args = ap.parse_args(argv)
    problems = preflight(work=Path(args.work) if args.work else None, negatives_only=args.negatives)
    for p in problems:
        print(p)
    print(f"preflight: {len(problems)} problem(s)")
    if problems:
        return 1
    if args.build:
        rows = build_images(out=Path(args.build), jobs=args.jobs, only=args.only)
        failed = [r["task_id"] for r in rows if not r["ok"]]
        print(f"images: {len(rows) - len(failed)} built · {len(failed)} failed" + (f": {', '.join(failed)}" if failed else ""))
        return 1 if failed else 0
    return 0


# ----------------------------------------------------------------- calib-negatives

def run_negatives(*, work: Path, selection_path: Path = SELECTION_FILE, candidates_path: Path = CANDIDATES_FILE,
                  tasks_dir: Path = TASKS_DIR, tasks_path: Path = TASKS_JSONL, built_path: Optional[Path] = None,
                  include_proposed: bool = False, canary: Optional[str] = None, log: Optional[Callable] = print,
                  **build_kwargs) -> Dict[str, Any]:
    """Every negative -> task dirs + their records in tasks.jsonl (the positives' records are kept;
    stale `P4-neg-*` dirs removed): one fixed twin per project over the positives in `tasks_path`
    (with `built_path`, calib-preflight --build rows, only those whose image built), then the clean
    projects of the selection. -> build_negatives' result plus "removed"."""
    from . import negatives as N
    from .build import _default_canary
    if not Path(tasks_path).is_file():
        raise CalibError(f"{tasks_path} does not exist: build the positives first (calib-build)")
    selection = (yaml.safe_load(Path(selection_path).read_text()) or {}).get("negatives") or {}
    advisories = [json.loads(l) for l in Path(candidates_path).read_text().splitlines() if l.strip()]
    positives = [t for t in _load_tasks(Path(tasks_path)) if not t.is_negative]
    built = None
    if built_path is not None:
        built = [r["task_id"] for r in json.loads(Path(built_path).read_text()) if r.get("ok")]
    res = N.build_negatives(selection, positives, advisories, work=Path(work), built_ids=built,
                            include_proposed=include_proposed, tasks_dir=Path(tasks_dir),
                            canary=canary or _default_canary(), log=log, **build_kwargs)
    res["removed"] = N.merge_tasks_jsonl(res["tasks"], Path(tasks_path), tasks_dir=Path(tasks_dir))
    if log:
        reasons = Counter(x["reason"] for x in res["excluded"])
        log(f"calib-negatives: built {len(res['built'])} (proposed {len(res['proposed'])}) · excluded "
            f"{len(res['excluded'])} {dict(sorted(reasons.items()))} · removed stale {len(res['removed'])}")
    return res


def _negatives_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-negatives",
                                 description="Build the negative controls (fixed twins and clean projects).")
    ap.add_argument("--work", default=str(REPO / ".cache" / "calib"), help="clone/work directory")
    ap.add_argument("--built", default=None, metavar="ROWS.json",
                    help="calib-preflight --build rows: pair only positives whose image built")
    ap.add_argument("--include-proposed", action="store_true", dest="include_proposed",
                    help="also build the selection's clean_proposed entries")
    ap.add_argument("--selection", default=str(SELECTION_FILE))
    ap.add_argument("--candidates", default=str(CANDIDATES_FILE))
    ap.add_argument("--fresh", action="store_true", help="delete and re-clone every repository (default: reuse clones)")
    args = ap.parse_args(argv)
    res = run_negatives(work=Path(args.work), selection_path=Path(args.selection), candidates_path=Path(args.candidates),
                        built_path=Path(args.built) if args.built else None, include_proposed=args.include_proposed,
                        fresh=args.fresh)
    return 0 if res["built"] else 1


# ----------------------------------------------------------------- calib-split

def _write_registry(path: Path, entry: Dict) -> None:
    """Rewrite the registry entry, keeping the file's leading comment header."""
    header = []
    if Path(path).is_file():
        for line in Path(path).read_text().splitlines():
            if line.startswith("#"):
                header.append(line)
            else:
                break
    body = {k: v for k, v in entry.items() if not k.startswith("_")}
    Path(path).write_text("\n".join(header) + ("\n" if header else "") +
                          yaml.safe_dump(body, sort_keys=False, width=100, allow_unicode=True))


def run_split(*, seed: Optional[int], check: bool, unseal_test: bool, registry_path: Path = REGISTRY_FILE,
              tasks_path: Path = TASKS_JSONL, class_dir: Path = CALIB_DIR / CLASS_NAME, log: Optional[Callable] = print,
              reseal: bool = False, reason: str = "") -> int:
    """Assign (one draw per project, K9), compare the seal, and only then write: the symlink
    dirs, the manifests and the registry's `splits` block. tasks.jsonl is never written (K17).
    A run the seal refuses returns 1 having written nothing. The order matters: `write_splits`
    once ran before the comparison, so a run that printed "Nothing written" had already put
    sealed test tasks under splits/train."""
    registry = load_calib_registry(registry_path)
    tasks_dir = Path(class_dir) / "tasks"
    splits_dir = Path(class_dir) / "splits"
    if not Path(tasks_path).is_file():
        if log:
            log(f"no tasks at {tasks_path} (run calib-build first)")
        return 2
    tasks = _load_tasks(tasks_path)
    old_seed = int(registry["splits"]["seed"])
    if check:
        ok, msg = splitmod.check_seal(registry, tasks_dir, assignment=splitmod.assign(tasks, seed=old_seed))
        if log:
            log(msg)
        return 0 if ok else 1
    seed = old_seed if seed is None else int(seed)
    assignment = splitmod.assign(tasks, seed=seed)
    no_dir = sorted(t.task_id for t in tasks if not (tasks_dir / t.task_id).is_dir())
    if no_dir:
        raise CalibError(f"tasks.jsonl names task(s) with no dir under {tasks_dir}: {no_dir[:10]}")
    test_ids = sorted(tid for tid, s in assignment.items() if s == "test")
    new_hash = splitmod.seal_for(tasks_dir, test_ids) if test_ids else ""     # no test task: nothing to seal
    old_hash = str(registry["splits"].get("test_hash") or "")
    history_entry: Optional[Dict[str, Any]] = None
    if reseal:
        # K9a: a harness change (a recipe fix) rewrites every Dockerfile, which the seal hashes. The
        # seal protects that the test tasks are the same tasks; a re-seal is allowed exactly then.
        sealed_dir = splits_dir / "test"
        sealed_ids = sorted(p.name for p in sealed_dir.iterdir()) if sealed_dir.is_dir() else []
        why = ("the registry is not sealed" if not old_hash else
               "no reason given (--reason)" if not str(reason).strip() else
               "a different seed" if seed != old_seed else
               f"no sealed test list at {_rel(sealed_dir)}" if not sealed_ids else
               f"the test tasks are not the sealed ones (gone: {sorted(set(sealed_ids) - set(test_ids))[:5]}, "
               f"new: {sorted(set(test_ids) - set(sealed_ids))[:5]})" if sealed_ids != test_ids else "")
        if why:
            if log:
                log(f"REFUSED: not a re-seal: {why}. Nothing written.")
            return 1
        new_files = splitmod.file_hashes(tasks_dir, test_ids)
        old_files = registry["splits"].get("test_files")
        changed: Any = ({tid: sorted(f for f in splitmod.SEAL_FILES if (old_files.get(tid) or {}).get(f) != new_files[tid][f])
                         for tid in test_ids if (old_files.get(tid) or {}) != new_files[tid]}
                        if isinstance(old_files, dict) else "unknown: sealed before per-file hashes were recorded")
        history_entry = {"at": dt.datetime.now(dt.timezone.utc).date().isoformat(), "old_hash": old_hash, "new_hash": new_hash,
                         "reason": str(reason).strip(), "code": _code_commit(), "tasks": len(test_ids), "changed": changed}
    elif old_hash and old_hash != new_hash and not unseal_test:
        if log:
            log(f"REFUSED: the test split is sealed ({old_hash[:12]}…) and this assignment would change it "
                f"({new_hash[:12] or 'no test task'}…); `--reseal --reason TEXT` re-seals the same test tasks after a "
                f"harness change (K9a); --unseal-test changes the seal without that check. Nothing written.")
        return 1
    if log:
        for w in splitmod.check_balance(tasks):
            log(f"WARNING: {w}")
        log("balance, reported and not enforced (stratum: " + " / ".join(SPLITS) + "):")
        for st, row in splitmod.balance(tasks, assignment).items():
            log(f"  {st}: " + " / ".join(str(row[s]) for s in SPLITS))
        if not test_ids:
            log("WARNING: no task drew the test split; the seal stays empty")
    splitmod.write_splits(tasks, assignment, splits_dir=splits_dir, class_dir=Path(class_dir), seed=seed)
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    registry["splits"].update({"seed": seed, "fractions": splitmod.shares(), "counts": splitmod.counts(tasks, assignment),
                               "test_hash": new_hash,
                               "sealed_at": today if old_hash != new_hash else registry["splits"]["sealed_at"],
                               "manifests": {s: _rel(splitmod.manifest_path(s, splits_dir)) for s in SPLITS}})
    if old_hash != new_hash or "test_files" not in registry["splits"]:   # K9a: so the next re-seal can say what changed
        registry["splits"]["test_files"] = splitmod.file_hashes(tasks_dir, test_ids)
    if history_entry is not None:
        registry["splits"].setdefault("seal_history", []).append(history_entry)
        if log:
            n = len(history_entry["changed"]) if isinstance(history_entry["changed"], dict) else history_entry["changed"]
            log(f"re-sealed {len(test_ids)} test task(s): {old_hash[:12]}… -> {new_hash[:12]}…; changed: {n}; reason: {history_entry['reason']}")
    _write_registry(registry_path, registry)
    if log:
        c = registry["splits"]["counts"]
        log(f"assigned {len(tasks)} tasks (seed {seed}): train {c['train']} · validation {c['validation']} · "
            f"test {c['test']} · negatives {c['negatives']}; test_hash {new_hash[:12]}…; wrote {splits_dir} and {_rel(registry_path)}")
    return 0


# ----------------------------------------------------------------- calib-compare

def _run_records(ref: str, results_dir: Path = RESULTS) -> Tuple[Path, List[Dict]]:
    p = Path(ref)
    if not p.is_dir():
        p = Path(results_dir) / ref
    samples = p / "samples.jsonl"
    if not samples.is_file():
        raise CalibError(f"{ref}: no samples.jsonl under {p}")
    return p, [json.loads(line) for line in samples.read_text().splitlines() if line.strip()]


def run_recall_rules(run_dir: Path) -> List[str]:
    """The recall rule(s) a run's summary.json states under `rule_versions.recall_rule` (calib-run
    and calib-sast both write it). A run with no summary, or one that states no such key, was
    written before K21: `unstamped`. An empty list is a run with no positive scored for recall."""
    try:
        doc = json.loads((Path(run_dir) / "summary.json").read_text())
    except (OSError, ValueError):
        return [RECALL_RULE_UNSTAMPED]
    rules = (doc.get("rule_versions") or {}).get("recall_rule") if isinstance(doc, dict) else None
    if not isinstance(rules, list):
        return [RECALL_RULE_UNSTAMPED]
    return sorted({str(r) for r in rules})


def run_compare(a: str, b: str, *, results_dir: Path = RESULTS, log: Optional[Callable] = print) -> Dict:
    """Paired comparison of two runs on the tasks both ran. Refused (K21) when the two were graded
    under different recall rules, an agent run against a baseline run included: the difference
    between them would be a difference between rules."""
    pa, ra = _run_records(a, results_dir)
    pb, rb = _run_records(b, results_dir)
    rules_a, rules_b = run_recall_rules(pa), run_recall_rules(pb)
    if rules_a and rules_b and (rules_a != rules_b or len(rules_a) > 1):
        raise CalibError(f"the two runs were graded under different recall rules (A {_rel(pa)}: {rules_a}; B {_rel(pb)}: "
                         f"{rules_b}): a difference between them is a difference between rules, not between runs. Run both "
                         "under one rule (rebuild the task dirs, then gate and run again).")
    res = compare(per_task_pass(ra, key="passed"), per_task_pass(rb, key="passed"))
    res["a"], res["b"] = _rel(pa), _rel(pb)
    res["recall_rule"] = (rules_a or rules_b or [None])[0]
    if log:
        if res["n"] == 0:
            log("no tasks in common")
        else:
            bs, mc = res["bootstrap"], res["mcnemar"]
            log(f"{res['n']} shared tasks · pass@1 A {res['mean_a']:.3f} -> B {res['mean_b']:.3f} · delta {bs['delta']:+.3f} "
                f"[{bs['ci95'][0]:+.3f}, {bs['ci95'][1]:+.3f}] (paired bootstrap, P(delta<=0) {bs['p_delta_le_0']:.3f}) · "
                f"McNemar b={mc['b']} c={mc['c']} p={mc['p']:.4f}")
        log(json.dumps(res, indent=1))
    return res


# ----------------------------------------------------------------- CLI

def _ingest_main(argv: List[str]) -> int:
    try:
        from .ingest import main as ingest_main   # W-A
    except ImportError:
        print("calib-ingest: evals.calib.ingest is not on this checkout (W-A's branch); nothing to run", file=sys.stderr)
        return 2
    try:
        return int(ingest_main(argv) or 0)
    except SystemExit as e:          # argparse in the delegated CLI: surface its code, do not raise
        return int(e.code) if isinstance(e.code, int) else 2


#: Base-image minors whose `python:<minor>-slim` tag `--resolve-digests` pins (A5/A7: pin digests, not tags).
BASE_MINORS = ("3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14", "3.15", "3.16")


def digest_argv(tag: str) -> List[str]:
    """Pure: the `docker manifest inspect` argv that yields a tag's sha256 digest."""
    return ["docker", "manifest", "inspect", "--verbose", str(tag)]


def docker_available(which: Callable = None, runner: Callable = subprocess.run) -> bool:
    """True when a docker CLI exists AND the daemon answers `docker info`. Never starts anything."""
    import shutil
    exe = (which or shutil.which)("docker")
    if not exe:
        return False
    try:
        proc = runner([exe, "info"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(proc, "returncode", 1) == 0


def resolve_digests(*, dry_run: bool, minors: Sequence[str] = BASE_MINORS, log: Optional[Callable] = print,
                    available: Callable[[], bool] = docker_available) -> int:
    """`calib-build --resolve-digests`: resolve `python:<minor>-slim` tags to sha256 digests with
    `docker manifest inspect` and hand them to W-B's `build.write_base_digests` (repos.yaml
    `base_digests`). Refuses cleanly when docker is not running — it never starts docker."""
    tags = [f"python:{m}-slim" for m in minors]
    argvs = [digest_argv(t) for t in tags]
    if dry_run:
        if log:
            for a in argvs:
                log("argv: " + shlex.join(a))
            log("dry run: nothing resolved, nothing written")
        return 0
    if not available():
        raise CalibError("--resolve-digests needs a running docker daemon (colima is stopped on this Mac and nothing "
                         "here starts it); run it once docker is up, or in CI")
    try:
        from .build import write_base_digests   # W-B hook: (Dict[tag, digest]) -> Path
    except ImportError:
        raise CalibError("evals.calib.build.write_base_digests is not on this checkout (W-B's branch)")
    digests: Dict[str, str] = {}
    for tag, a in zip(tags, argvs):
        proc = subprocess.run(a, capture_output=True, text=True, timeout=120, check=False)
        m = re.search(r'"digest"\s*:\s*"(sha256:[0-9a-f]{64})"', proc.stdout or "")
        if proc.returncode == 0 and m:
            digests[tag] = m.group(1)
        elif log:
            log(f"warning: no digest for {tag} (rc {proc.returncode})")
    path = write_base_digests(digests)
    if log:
        log(f"wrote {len(digests)} digest(s) to {path}")
    return 0


def _build_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-build")
    ap.add_argument("--dry-run", action="store_true", help="print the selection funnel; build nothing")
    ap.add_argument("--candidates", default=str(CANDIDATES_FILE), help="candidates.jsonl (default: the class's)")
    ap.add_argument("--all", action="store_true", help="build every record, not only status == selected")
    ap.add_argument("--work", default=str(REPO / ".cache" / "calib"), help="clone/work directory")
    ap.add_argument("--with-sast", action="store_true", dest="with_sast",
                    help="bake the SAST tools of enabled/disabled sast baselines into the images (A4)")
    ap.add_argument("--resolve-digests", action="store_true", dest="resolve_digests",
                    help="resolve python:<minor>-slim tags to sha256 digests (needs a RUNNING docker; never starts it)")
    ap.add_argument("--fresh", action="store_true", help="delete and re-clone every repository (default: reuse clones)")
    args = ap.parse_args(argv)
    if args.resolve_digests:
        return resolve_digests(dry_run=args.dry_run)
    try:
        from .build import build_all   # W-B
    except ImportError:
        print("calib-build: evals.calib.build is not on this checkout (W-B's branch); nothing to run", file=sys.stderr)
        return 2
    cpath = Path(args.candidates)
    if not cpath.is_file():
        print(f"calib-build: {cpath} does not exist (run calib-ingest first)", file=sys.stderr)
        return 2
    try:
        from .ingest import read_candidates   # W-A: skips the first-line {"_meta": ...} provenance record
        loaded, _meta = read_candidates(cpath)          # -> (List[Candidate], meta)
        cands = [c.to_record() for c in loaded]
    except ImportError:
        cands = [c for c in (json.loads(l) for l in cpath.read_text().splitlines() if l.strip()) if "_meta" not in c]
    if not args.all:
        cands = [c for c in cands if c.get("status") == "selected"]
    kwargs: Dict[str, Any] = {"work": Path(args.work), "dry_run": args.dry_run, "log": print, "fresh": args.fresh}
    if args.with_sast:
        tools = sorted({t for b in load_baselines() if b["kind"] == "sast" for t in (b.get("needs_image_tools") or [])})
        kwargs["sast_tools"] = tools
    funnel = build_all(cands, **kwargs)
    print(json.dumps(funnel, indent=1, default=str))
    return 0


def _validate_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-validate",
                                 description="The validity gate as two Harbor jobs (nop, oracle) over tasks/.")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--mode", default="container", choices=("container",))
    ap.add_argument("--env", default="docker", choices=ENVS)
    ap.add_argument("--out", default=str(RESULTS), metavar="DIR")
    ap.add_argument("--harbor-bin", default="harbor", dest="harbor_bin")
    ap.add_argument("-n", "--concurrency", type=int, default=4)
    ap.add_argument("--batch", type=int, default=4, metavar="N",
                    help="tasks per batch; the docker build cache is cleared before each batch (0: one job, no clearing)")
    ap.add_argument("--prebuilt", action="store_true",
                    help="build each batch's images once and gate both legs on them (docker only)")
    ap.add_argument("--build-jobs", type=_positive_int, default=4, dest="build_jobs", help="image builds at once with --prebuilt")
    ap.add_argument("--only", nargs="+", default=None, metavar="TASK_ID", help="gate only these recorded tasks")
    ap.add_argument("--canary", action="store_true",
                    help="exit 1 unless every task is valid or quarantined only for a task reason (TASK_REASONS)")
    ap.add_argument("--no-reuse", action="store_false", dest="reuse",
                    help="run every task, even one whose content has clean evidence in <out>/evidence.jsonl")
    ap.add_argument("--rejudge", default=None, metavar="RUN_DIR",
                    help="recompute a finished run's verdicts from its saved jobs; nothing is built or run")
    args = ap.parse_args(argv)
    if args.rejudge:
        if args.only is not None or args.dry_run:         # it re-judges the whole run and rewrites its validity.json
            raise CalibError("--rejudge recomputes every verdict of a saved run: it takes no --only and has no --dry-run")
        res = run_rejudge(Path(args.rejudge))
    else:
        res = run_validate(out_dir=Path(args.out), mode=args.mode, dry_run=args.dry_run, env=args.env,
                           harbor_bin=args.harbor_bin, concurrency=args.concurrency, batch=args.batch,
                           prebuilt=args.prebuilt, build_jobs=args.build_jobs, only=args.only, reuse=args.reuse)
    if args.canary and not args.dry_run:
        doc = json.loads((Path(res["run_dir"]) / "validity.json").read_text())
        bad = harness_problems(doc["results"])
        for r in doc["results"]:
            print(f"canary {r['task_id']}: {'valid' if r['valid'] else 'quarantined ' + r['reason']}")
        print(f"canary: {'FAIL' if bad else 'PASS'} ({len(bad)} harness problem(s): {[r['task_id'] for r in bad]})")
        return 1 if bad else 0
    return 0


def _positive_int(v: str) -> int:
    n = int(v)
    if n < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return n


def _code_commit() -> str:
    """The short id of the code's commit, "" when it cannot be told."""
    try:
        r = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(REPO), capture_output=True, text=True, timeout=30)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _split_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-split")
    ap.add_argument("--seed", type=int, default=None, help="default: the registry's splits.seed")
    ap.add_argument("--check", action="store_true", help="recompute test_hash and compare; write nothing")
    ap.add_argument("--unseal-test", action="store_true", dest="unseal_test", help="allow the seal to change")
    ap.add_argument("--reseal", action="store_true",
                    help="re-seal the SAME test tasks after a harness change; needs --reason; recorded in splits.seal_history (K9a)")
    ap.add_argument("--reason", default="", help="why the seal's files changed (with --reseal)")
    args = ap.parse_args(argv)
    return run_split(seed=args.seed, check=args.check, unseal_test=args.unseal_test, reseal=args.reseal, reason=args.reason)


def _run_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-run",
                                 description="Run one condition over one split through `harbor run` and summarise.")
    ap.add_argument("--model", default=None, help="model id (required unless the baseline is a control or a SAST tool)")
    ap.add_argument("--trials", type=int, default=1)
    ap.add_argument("--budget-usd", type=float, default=None, dest="budget_usd", help="run cap in USD (required, > 0)")
    ap.add_argument("--condition", default=CLASS_BLIND, choices=MODES)
    ap.add_argument("--split", default="train", choices=SPLITS)
    ap.add_argument("--ablation", default=None, choices=ABLATIONS)
    ap.add_argument("--anchor", action="store_true", help="only the registry's anchor tasks (monthly drift check)")
    ap.add_argument("--unseal-test", action="store_true", dest="unseal_test")
    ap.add_argument("--validity", default="latest", metavar="latest|RUN_DIR",
                    help="the gate run whose valid tasks are run (default: the one latest-calib-validate.json names)")
    ap.add_argument("--allow-incomplete-validity", action="store_true", dest="allow_incomplete_validity",
                    help="run on what is valid so far: accept an unfinished gate run and leave out tasks with no verdict")
    ap.add_argument("--baseline", default="ours", help="entry of evals/calib/baselines.yaml")
    ap.add_argument("--allow-disabled", action="store_true", dest="allow_disabled")
    ap.add_argument("--env", default="docker", choices=ENVS, help="Harbor environment backend (-e)")
    ap.add_argument("-n", "--concurrency", type=int, default=4)
    ap.add_argument("--out", default=str(RESULTS), metavar="DIR")
    ap.add_argument("--harbor-bin", default="harbor", dest="harbor_bin")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    res = run_calib(split=args.split, model=args.model, trials=args.trials, budget_usd=args.budget_usd,
                    condition=args.condition, concurrency=args.concurrency, ablation=args.ablation, anchor=args.anchor,
                    unseal_test=args.unseal_test, out_dir=Path(args.out), dry_run=args.dry_run, harbor_bin=args.harbor_bin,
                    env=args.env, baseline=args.baseline, allow_disabled=args.allow_disabled, validity=args.validity,
                    allow_incomplete_validity=args.allow_incomplete_validity)
    return 0 if args.dry_run or res.get("complete", True) else 1


def _compare_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-compare")
    ap.add_argument("a", help="run id under evals/results or a run dir")
    ap.add_argument("b")
    ap.add_argument("--results", default=str(RESULTS), metavar="DIR")
    args = ap.parse_args(argv)
    run_compare(args.a, args.b, results_dir=Path(args.results))
    return 0


COMMANDS = {"calib-ingest": _ingest_main, "calib-build": _build_main, "calib-validate": _validate_main,
            "calib-preflight": _preflight_main, "calib-negatives": _negatives_main,
            "calib-sast": _sast_main,
            "calib-split": _split_main, "calib-run": _run_main, "calib-compare": _compare_main}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in COMMANDS:
        print(f"usage: python -m evals {{{' | '.join(COMMANDS)}}} ...", file=sys.stderr)
        return 2
    try:
        return COMMANDS[argv[0]](argv[1:])
    except CalibError as e:
        print(f"{argv[0]}: refused: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
