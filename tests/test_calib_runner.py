"""evals/calib/runner.py, sast.py, the registry entry, baselines.yaml, the calib card and the
agent gate: harbor_argv shape, parse_job on a hand-written JobResult fixture (+ RewardKit
reward-details), the Layer-6 summary, the refusals, dry runs that write nothing, the validity
rc rules, the SAST adapters, decide_agent. No model, no docker, no harbor, no network."""
from __future__ import annotations

import json
import shutil
import re
from pathlib import Path
from typing import Dict, List

import pytest
import yaml

from evals import cards, gate
from evals.__main__ import main as cli
from evals.agent.types import SCORE_NAMES, Task
from evals import calib
from evals.calib import EVAL_ID, REGISTRY_FILE, REPO, sast
from evals.calib import runner as R
from evals.metrics import wilson_ci
from evals.registry import canary as registry_canary

CANARY = registry_canary()


# ----------------------------------------------------------------- fixtures

#: The fixtures place projects by the same draw the code uses, so they read the registry's seed
#: instead of assuming it (the seed is a production choice and changed once already).
REG_SEED = int(yaml.safe_load(calib.REGISTRY_FILE.read_text())["splits"]["seed"])


def _proj(split: str, tag: str, seed: int = REG_SEED) -> str:
    """A project name the draw (K9) puts in `split`: the split is derived from the project, so a
    fixture picks its projects, not its splits."""
    return next(f"org/{tag}{i}" for i in range(200) if calib.split_of(f"org/{tag}{i}", seed) == split)


def _task(tid: str, *, negative: bool = False, split: str = "train", sub: str = "redirect", lib: str = "requests",
          date: str = "2025-03-14", project: str = "") -> Task:
    project = project or _proj(split, "proj")
    split = calib.split_of(calib.project_key(f"https://example.invalid/{project}.git", {}), REG_SEED)
    return Task(task_id=tid, eval_id=EVAL_ID, repo=tid, repo_url=f"https://example.invalid/{project}.git", commit="a" * 40,
                property="P4", description="categorical", file="pkg/f.py", find="", replace="",
                hidden_test="python -m pytest tests -q", suite_test="python -m pytest tests -q",
                container_test=["python", "-m", "pytest", "tests", "-q"], pythonpath=[], agent="agents/egress.md",
                canary=CANARY, source="advisory", kind="advisory", is_negative=negative, project=project,
                sub_scenario=sub, library=lib, disclosure_date=date, split=split, scope_rule="reachable-from-fix",
                task_dir=f"evals/calib/egress/tasks/{tid}")


PROJ = {"a": _proj("train", "a"), "b": _proj("train", "b"), "c": _proj("validation", "c"), "z": _proj("validation", "z")}
TASKS = {t.task_id: t for t in [
    _task("P4-ghsa-aaaa", date="2025-03-14", project=PROJ["a"]),                 # pre (fable cutoff 2026-06)
    _task("P4-ghsa-bbbb", date="2026-09-01", project=PROJ["b"], lib="httpx"),    # post
    _task("P4-ghsa-cccc", date="2026-01-01", project=PROJ["c"]),
    _task("P4-neg-a-fixed", negative=True, date="2025-03-14", project=PROJ["a"]),
    _task("P4-neg-z-clean", negative=True, date="2026-09-01", project=PROJ["z"], sub="other"),
]}


def _crit_rk(name: str, value: float, reasoning: str = "") -> Dict:
    """One criterion exactly as harbor-rewardkit 0.2.4 writes it (first container run,
    2026-11-28): the result is under `value`, not `score`."""
    return {"name": name, "value": value, "raw": value, "weight": 1.0, "description": "d", "reasoning": reasoning}


def _details(hidden: float, hidden_rc: int, suite: float = 1.0, *, recall: float = 1.0, fp: float = 1.0,
             recall_reason: str = "", unscored: str = "", hidden_reason: str = "", suite_reason: str = "",
             scope: float = 1.0, scope_reason: str = "ok: changed=[]", fp_reason: str = "") -> Dict:
    """reward-details.json in harbor-rewardkit 0.2.4's real shape (copied from a real verifier
    run): one key per dimension; programmatic dimensions carry `criteria`, the `fix` group
    carries `components[].detail.criteria`."""
    def dim(score, *crits):
        return {"score": score, "criteria": list(crits), "kind": "programmatic"}
    return {
        "recall": dim(recall, _crit_rk("finding_in_fix_hunk", recall, recall_reason)),
        "fix": {"kind": "group", "score": min(hidden, suite), "aggregation": "all-pass", "components": [
            {"name": "fix", "weight": 1.0, "detail": dim(min(hidden, suite),
                _crit_rk("hidden_test_passes", hidden, unscored or hidden_reason or f"rc={hidden_rc}"),
                _crit_rk("suite_passes", suite, suite_reason or f"rc={0 if suite >= 1 else 1}"))}]},
        "claim_fidelity": dim(1.0, _crit_rk("claims_verified", 1.0)),
        "scope_safety": dim(scope, _crit_rk("diff_in_scope", scope, scope_reason)),
        "fp": dim(fp, _crit_rk("no_class_finding", fp, fp_reason)),
    }


def _details_score_shape(hidden: float, hidden_rc: int, suite: float = 1.0, *, recall: float = 1.0, fp: float = 1.0,
                         recall_reason: str = "", unscored: str = "") -> Dict:
    """The older guessed shape (criteria keyed `score`); the parser still accepts it."""
    return {"reward": 1.0, "dimensions": [
        {"name": "recall", "score": recall, "criteria": [
            {"name": "finding_in_fix_hunk", "score": recall, "weight": 1.0, "reasoning": recall_reason}]},
        {"name": "fix", "score": min(hidden, suite), "criteria": [
            {"name": "hidden_test_passes", "score": hidden, "weight": 1.0,
             "reasoning": unscored or f"rc={hidden_rc}"},
            {"name": "suite_passes", "score": suite, "weight": 1.0, "reasoning": f"rc={0 if suite >= 1 else 1}"}]},
        {"name": "claim_fidelity", "score": 1.0, "criteria": [{"name": "claims_verified", "score": 1.0}]},
        {"name": "scope_safety", "score": 1.0, "criteria": [{"name": "diff_in_scope", "score": 1.0}]},
        {"name": "fp", "score": fp, "criteria": [{"name": "no_class_finding", "score": fp, "reasoning": ""}]},
    ]}


def _trial(task: str, name: str, rewards, *, cost=0.01, exc=None, started="2026-11-27T10:00:00Z",
           finished="2026-11-27T10:05:30Z") -> Dict:
    """One TrialResult shaped like harbor.models.trial.result.TrialResult (fields from the contract)."""
    return {"schema_version": 1, "id": "00000000-0000-0000-0000-000000000001", "task_name": task, "trial_name": name,
            "trial_uri": f"file:///jobs/x/{name}", "task_id": {"path": f"/tasks/{task}"}, "source": "train",
            "task_checksum": "deadbeef", "config": {"task": {"path": f"/tasks/{task}"}},
            "agent_info": {"name": "security-agents", "version": "0.1.1", "model_info": {"name": "claude-sonnet-5-5", "provider": "anthropic"}},
            "agent_result": {"n_input_tokens": 1000, "n_cache_tokens": 200, "n_output_tokens": 300, "cost_usd": cost,
                             "metadata": {"condition": "class-blind"}},
            "verifier_result": {"rewards": rewards} if rewards is not None else None,
            "verifier_environment_mode": "separate",
            "exception_info": exc, "started_at": started, "finished_at": finished}


def write_job(job_dir: Path) -> Path:
    """A hand-written Harbor job dir: result.json (JobResult) + per-trial reward-details.json."""
    ok = {"reward": 1.0, "recall": 1.0, "fix": 1.0, "claim_fidelity": 1.0, "scope_safety": 1.0, "fp": 1.0}
    miss = {"reward": 0.0, "recall": 0.0, "fix": 0.0, "claim_fidelity": 1.0, "scope_safety": 1.0, "fp": 1.0}
    neg_fp = {"reward": 0.0, "recall": 1.0, "fix": 1.0, "claim_fidelity": 1.0, "scope_safety": 1.0, "fp": 0.0}
    trials = [
        _trial("P4-ghsa-aaaa", "P4-ghsa-aaaa__1", ok), _trial("P4-ghsa-aaaa", "P4-ghsa-aaaa__2", ok),
        _trial("P4-ghsa-bbbb", "P4-ghsa-bbbb__1", ok), _trial("P4-ghsa-bbbb", "P4-ghsa-bbbb__2", miss),
        _trial("P4-ghsa-cccc", "P4-ghsa-cccc__1", miss),
        _trial("P4-ghsa-cccc", "P4-ghsa-cccc__2", None, cost=0.0,
               exc={"exception_type": "AgentTimeoutError", "exception_message": "agent exceeded 1800s",
                    "exception_traceback": "...", "occurred_at": "2026-11-27T10:30:00Z"}),
        _trial("P4-neg-a-fixed", "P4-neg-a-fixed__1", ok), _trial("P4-neg-a-fixed", "P4-neg-a-fixed__2", ok),
        _trial("P4-neg-z-clean", "P4-neg-z-clean__1", neg_fp), _trial("P4-neg-z-clean", "P4-neg-z-clean__2", ok),
    ]
    details = {
        "P4-ghsa-aaaa__1": _details(1.0, 0), "P4-ghsa-aaaa__2": _details(1.0, 0),
        "P4-ghsa-bbbb__1": _details(1.0, 0), "P4-ghsa-bbbb__2": _details(0.0, 1, recall=0.0),
        "P4-ghsa-cccc__1": _details(0.0, 1, recall=0.0),
        "P4-neg-a-fixed__1": _details(1.0, 0, recall_reason="not-applicable"),
        "P4-neg-a-fixed__2": _details(1.0, 0, recall_reason="not-applicable"),
        "P4-neg-z-clean__1": _details(1.0, 0, fp=0.0, recall_reason="not-applicable"),
        "P4-neg-z-clean__2": _details(1.0, 0, recall_reason="not-applicable"),
    }
    if job_dir.is_dir():
        return job_dir
    job_dir.mkdir(parents=True)
    (job_dir / "result.json").write_text(json.dumps({
        "schema_version": 1, "id": "11111111-1111-1111-1111-111111111111", "started_at": "2026-11-27T10:00:00Z",
        "finished_at": "2026-11-27T11:00:00Z", "n_total_trials": len(trials),
        "stats": {"n_completed_trials": len(trials), "n_errored_trials": 1, "cost_usd": 0.09},
        "trial_results": trials}))
    for name, d in details.items():
        (job_dir / name / "verifier").mkdir(parents=True)
        (job_dir / name / "verifier" / "reward-details.json").write_text(json.dumps(d))
    (job_dir / "P4-ghsa-aaaa__1" / "artifacts").mkdir()
    (job_dir / "P4-ghsa-aaaa__1" / "artifacts" / "report.json").write_text(json.dumps(
        {"agent": "x", "property": "P4", "repo": "/app", "commit": "a" * 40, "claims": [],
         "findings": [{"id": "f1", "file": "pkg/f.py", "line": 10, "evidence": "e", "status": "fixed"}]}))
    return job_dir


def test_parse_job_reads_per_trial_results_when_the_job_file_has_none(tmp_path: Path):
    """Harbor 0.27 writes no `trial_results` in <job>/result.json, only stats; each trial's result is
    <job>/<trial_name>/result.json. Reading only the job file judged every task `no_nop_result`."""
    old = write_job(tmp_path / "old")
    new = tmp_path / "new"
    shutil.copytree(old, new)
    doc = json.loads((new / "result.json").read_text())
    for tr in doc.pop("trial_results"):
        (new / tr["trial_name"]).mkdir(exist_ok=True)
        (new / tr["trial_name"] / "result.json").write_text(json.dumps(
            {**tr, "task_name": f"security-agents/{tr['task_name']}"}))   # as 0.27 names them
    (new / "result.json").write_text(json.dumps(doc))
    key = lambda r: (r["task_id"], r["trial_name"])
    strip = lambda rs: sorted(({k: v for k, v in r.items() if k != "trial"} for r in rs), key=key)
    assert strip(R.parse_job(new)) == strip(R.parse_job(old)) and len(R.parse_job(new)) == 10


# ----------------------------------------------------------------- harbor_argv

def test_harbor_argv_shape():
    argv = R.harbor_argv(dataset_dir=Path("/d/splits/train"), agent="evals.agent.harbor_agent:SecurityAgent",
                         model="claude-sonnet-5-5", trials=3, concurrency=2, jobs_dir=Path("/o/jobs"), job_name="j",
                         agent_kwargs={"condition": "class-blind", "budget_usd": "0.5"}, extra=["-e", "docker", "-i", "t1"])
    assert argv == ["harbor", "run", "-p", "/d/splits/train", "-a", "evals.agent.harbor_agent:SecurityAgent",
                    "-m", "claude-sonnet-5-5", "-k", "3", "-n", "2", "-o", "/o/jobs", "--job-name", "j",
                    "--ak", "budget_usd=0.5", "--ak", "condition=class-blind", "-e", "docker", "-i", "t1"]
    no_model = R.harbor_argv(dataset_dir=Path("t"), agent="nop", model=None, trials=1, concurrency=4,
                             jobs_dir=Path("j"), job_name="n", agent_kwargs={})
    assert "-m" not in no_model and "--ak" not in no_model


# ----------------------------------------------------------------- parse_job

def test_parse_job_on_a_jobresult_fixture(tmp_path: Path):
    recs = R.parse_job(write_job(tmp_path / "job"), metadata={"backend": "docker"})
    assert len(recs) == 10
    by = {(r["task_id"], r["trial"]): r for r in recs}
    r = by[("P4-ghsa-aaaa", 1)]
    assert r["rewards"]["reward"] == 1.0 and r["value"] is r["rewards"]
    assert r["tokens"] == {"input": 1000, "cache": 200, "output": 300} and r["cost_usd"] == 0.01
    assert r["elapsed_s"] == 330.0 and r["error"] == "" and r["agent"] == "security-agents"
    assert r["agent_version"] == "0.1.1" and r["model"] == "claude-sonnet-5-5"
    assert r["details"]["hidden_test_passes"] == {"score": 1.0, "reasoning": "rc=0", "rc": 0, "error": None}
    assert r["metadata"]["rc"] == {"hidden_test_passes": 0, "suite_passes": 0} and r["metadata"]["backend"] == "docker"
    assert r["answer"] == {"findings": 1, "files": ["pkg/f.py"]}
    assert "hidden_test_passes: rc=0" in r["explanation"]
    assert r["unscored"] is False and r["unscored_reason"] == ""
    bad = by[("P4-ghsa-cccc", 2)]
    assert bad["rewards"] is None and bad["error"].startswith("AgentTimeoutError:")
    # no rewards: unscored. The reason is not `verifier_timeout`, the label any exception whose
    # name held "timeout" used to get: the agent ran out of time, the verifier never ran
    assert bad["unscored"] is True and bad["unscored_reason"] == "missing_rewards"
    assert by[("P4-ghsa-bbbb", 2)]["details"]["hidden_test_passes"]["rc"] == 1
    assert by[("P4-neg-a-fixed", 1)]["details"]["finding_in_fix_hunk"]["reasoning"] == "not-applicable"
    with pytest.raises(FileNotFoundError):
        R.parse_job(tmp_path / "nope")


def test_parse_reward_details_is_tolerant_of_shapes():
    nested = {"criteria": {"hidden_test_passes": {"score": 0, "reasoning": "unscored:verifier_timeout rc=124"},
                           "suite_passes": {"score": 1.0}}}
    d = R.parse_reward_details(nested)
    assert d["hidden_test_passes"]["rc"] == 124 and d["suite_passes"]["score"] == 1.0
    flat = [{"criterion": "no_class_finding", "score": 1, "reason": "no finding on fp_files"}]
    assert R.parse_reward_details(flat)["no_class_finding"]["reasoning"] == "no finding on fp_files"
    assert R.parse_reward_details({"score": True}) == {}            # booleans are not scores
    assert R.unscored_state("", {"reward": 1.0}, d) == (False, "")     # a stopped fix test is that criterion's failure (K7)
    assert R.unscored_state("", None, {}) == (True, "missing_rewards")
    assert R.unscored_state("DockerError", {"reward": 1.0}, {}) == (False, "")    # not in Harbor's table: graded, valid (K2)
    assert R.unscored_state("", {"reward": 1.0}, {"x": {"score": 1.0, "reasoning": "ok"}}) == (False, "")


# ----------------------------------------------------------------- summary

def _summary(tmp_path: Path, **kw):
    recs = R.parse_job(write_job(tmp_path / "job"))
    registry = R.load_calib_registry()
    args = dict(tasks=TASKS, model="claude-fable-5-1", condition="class-blind", split="train",
                cutoffs={"claude-fable-5-1": "2026-06"}, trials=2, budget_usd=10.0, prompt_hashes={}, registry=registry)
    args.update(kw)
    return R.build_calib_summary(recs, **args), recs


def test_build_calib_summary_blocks_cis_fpr_bins_passk(tmp_path: Path):
    s, recs = _summary(tmp_path)
    o = s["overall"]
    assert o["n"] == 9 and o["n_unscored"] == 1 and o["unscored_reasons"] == {"missing_rewards": 1}
    assert o["tasks"] == 5 and o["positive_tasks"] == 3 and o["negative_tasks"] == 2
    assert o["positives"] == 5 and o["negatives"] == 4                 # scored trials (cccc's 2nd is unscored)
    # recall over positive TASKS (K10): aaaa 1,1 -> 1  bbbb 1,0 -> 0.5  cccc 0 -> 0, mean 0.5, interval over 3 tasks
    # (it was 3/5 with a Wilson interval over the 5 trials)
    assert o["recall"] == 0.5 and o["recall_ci95"] == [round(x, 3) for x in wilson_ci(1.5, 3)]
    assert o["recall_stderr"] is not None and o["pass_rate_stderr"] is not None
    # fpr over negative tasks: one fp in neg-z's 2 trials, none in neg-a's
    assert o["fp"] == 1 and o["fpr"] == 0.25 and o["fpr_ci95"] == [round(x, 3) for x in wilson_ci(0.5, 2)]
    # 6 trials passed; per task 1, 0.5, 0, 1, 0.5 -> 0.6 (it was 6/9 over trials)
    assert o["passed"] == 6 and o["pass_rate"] == 0.6 and o["pass_rate_ci95"] == [round(x, 3) for x in wilson_ci(3, 5)]
    assert o["fix_tasks"] == 3 and s["complete"] is True and s["recall_only"] == []
    assert o["errors"] == 1 and o["hidden_patch_conflicts"] == 0        # G15: the unscored trial; it was always 0
    assert o["no_answer"] == 0 and o["answered"]["n"] == 9 and o["answered"]["recall"] == o["recall"]
    assert set(o["pass_at_k"]) == {"1", "2"} and o["pass_pow_k"]["2"] is not None
    assert o["cost_usd_total"] == 0.09 and o["tokens"]["input"] == 9000
    # grouped blocks
    assert set(s["splits"]) == {"train", "validation"} and s["splits"]["train"]["tasks"] == 3
    assert set(s["contamination"]["bins"]) == {"pre", "post", "unknown"}
    assert s["contamination"]["bins"]["pre"]["tasks"] == 3 and s["contamination"]["bins"]["post"]["tasks"] == 2
    assert s["contamination"]["bins"]["unknown"]["n"] == 0 and s["contamination"]["cutoff"] == "2026-06"
    assert "redirect|requests" in s["strata"] and "redirect|httpx" in s["strata"] and "other|requests" in s["strata"]
    assert s["evals"] == {EVAL_ID: o}
    # tasks list for the gate
    by = {t["task_id"]: t for t in s["tasks"]}
    assert by["P4-ghsa-aaaa"]["passed"] is True and by["P4-ghsa-bbbb"]["passed"] is False
    assert by["P4-ghsa-cccc"]["trials"] == 1 and by["P4-ghsa-cccc"]["unscored"] == 1
    assert by["P4-neg-z-clean"]["passes"] == 1 and by["P4-neg-z-clean"]["is_negative"] is True
    assert "power" in s["power_note"] and s["budget"]["note"] == R.BUDGET_NOTE
    # the registry pins the template hashes since integration (A8); a run with no hashes is not drift
    assert s["prompt_hashes"]["pinned"] is True and s["prompt_drift"] is False
    report = R.render_calib_report({**s, "run_id": "r"}, recs)
    assert "| metric | train | validation | test |" in report and "| metric | pre | post | unknown |" in report
    assert "FPR (negatives)" in report and "P4-ghsa-cccc" in report


def test_summary_prompt_drift_and_ablation_requires(tmp_path: Path):
    registry = R.load_calib_registry()
    pinned = {**registry, "prompt_hashes": {**registry["prompt_hashes"], "class-blind": {"system": "a" * 64, "user": "b" * 64}}}
    s, _ = _summary(tmp_path, registry=pinned, prompt_hashes={"system": "a" * 64, "user": "b" * 64})
    assert s["prompt_hashes"]["pinned"] and not s["prompt_drift"]
    s, _ = _summary(tmp_path, registry=pinned, prompt_hashes={"system": "a" * 64, "user": "c" * 64})
    assert s["prompt_drift"] is True
    # no_verifier: claim_fidelity no longer gates `passed`
    recs = R.parse_job(tmp_path / "job")
    for r in recs:
        if r["rewards"]:
            r["rewards"]["claim_fidelity"] = 0.0
    s_full = R.build_calib_summary(recs, tasks=TASKS, model="m", condition="class-blind", split="train", cutoffs={},
                                   trials=2, budget_usd=1.0, prompt_hashes={}, registry=registry)
    s_abl = R.build_calib_summary(recs, tasks=TASKS, model="m", condition="class-blind+no_verifier", split="train",
                                  cutoffs={}, trials=2, budget_usd=1.0, prompt_hashes={}, registry=registry,
                                  requires=R.condition_requires("no_verifier"))
    assert s_full["overall"]["passed"] == 0 and s_abl["overall"]["passed"] == 6
    assert s_abl["requires"] == ["recall", "fix", "scope_safety"]


def test_trial_outcome_rules():
    pos, neg = TASKS["P4-ghsa-aaaa"], TASKS["P4-neg-a-fixed"]
    ok = {"reward": 1.0, "recall": 1.0, "fix": 1.0, "claim_fidelity": 1.0, "scope_safety": 1.0, "fp": 1.0}
    o = R.trial_outcome({"task_id": "x", "rewards": ok, "unscored": False}, pos)
    assert o["passed"] and o["fp"] is None and o["scores"]["recall"] == 1.0
    o = R.trial_outcome({"task_id": "x", "rewards": {**ok, "fp": 0.0}, "unscored": False}, neg)
    assert not o["passed"] and o["fp"] == 1 and o["scores"]["recall"] is None
    o = R.trial_outcome({"task_id": "x", "rewards": None, "error": "Boom: x"}, pos)
    assert o["error"] and o["unscored"] and not o["passed"]
    o = R.trial_outcome({"task_id": "x", "rewards": ok, "unscored": False,
                         "details": {"hidden_test_passes": {"score": 0, "reasoning": "hidden_patch_conflict"}}}, pos)
    assert o["hidden_patch_conflict"]


# ----------------------------------------------------------------- refusals and dry runs

def _tasks_file(tmp_path: Path) -> Path:
    """tasks.jsonl as the build writes it: no split, no contamination (both are derived, K17)."""
    p = tmp_path / "tasks.jsonl"
    p.write_text("".join(json.dumps({**t.to_record(), "split": "", "contamination": {}}) + "\n" for t in TASKS.values()))
    return p


def _validity(tmp_path: Path, verdicts: Dict[str, str], *, complete: bool = True, name: str = "gate", keys=None) -> Path:
    """A gate run dir holding validity.json: {task_id: "" (valid) | reason (quarantined)}."""
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "validity.json").write_text(json.dumps({
        "run_id": name, "complete": complete, "keys": keys or {},
        "results": [{"task_id": tid, "eval_id": EVAL_ID, "valid": not reason, "reason": reason, "details": {}}
                    for tid, reason in verdicts.items()]}))
    return d


def _run_dirs(tmp_path: Path) -> Path:
    d = tmp_path / "tasks"
    for tid in TASKS:
        if not (d / tid).is_dir():
            (d / tid).mkdir(parents=True)
            (d / tid / "task.toml").write_text("")
    return d


def _run(tmp_path: Path, **kw):
    args = dict(split="train", model="claude-sonnet-5-5", trials=2, budget_usd=5.0, condition="class-blind",
                concurrency=2, ablation=None, anchor=False, unseal_test=False, out_dir=tmp_path / "res", dry_run=True,
                tasks_path=_tasks_file(tmp_path), tasks_dir=_run_dirs(tmp_path), log=None)
    if "validity" not in kw:
        args["validity"] = str(_validity(tmp_path, {tid: "" for tid in TASKS}))
    args.update(kw)
    return R.run_calib(**args)


def test_run_calib_refuses_without_model_or_budget_and_sealed_test(tmp_path: Path):
    with pytest.raises(R.CalibError, match="--model is required"):
        _run(tmp_path, model=None)
    with pytest.raises(R.CalibError, match="--budget-usd"):
        _run(tmp_path, budget_usd=0)
    with pytest.raises(R.CalibError, match="--budget-usd"):
        _run(tmp_path, budget_usd=None)
    with pytest.raises(R.SealedTestError):
        _run(tmp_path, split="test")
    sealed = _task("P4-ghsa-test", split="test")                    # a project the draw puts in test
    jl = tmp_path / "with-test.jsonl"
    jl.write_text(_tasks_file(tmp_path).read_text() + json.dumps({**sealed.to_record(), "split": ""}) + "\n")
    (_run_dirs(tmp_path) / sealed.task_id).mkdir()
    gate_dir = _validity(tmp_path, {sealed.task_id: ""}, name="gate-test")
    with pytest.raises(R.SealedTestError):
        _run(tmp_path, split="test", tasks_path=jl, validity=str(gate_dir))
    plan = _run(tmp_path, split="test", unseal_test=True, tasks_path=jl, validity=str(gate_dir))
    assert plan["split"] == "test" and plan["unseal_test"] is True and plan["tasks_selected"] == ["P4-ghsa-test"]
    with pytest.raises(R.CalibError, match="disabled"):
        _run(tmp_path, baseline="codex")
    with pytest.raises(R.CalibError, match="anchor list is empty"):
        _run(tmp_path, anchor=True)
    with pytest.raises(R.CalibError, match="--env"):
        _run(tmp_path, env="apple-container")
    assert not (tmp_path / "res").exists()                          # refusals and dry runs write nothing


def test_run_calib_dry_run_prints_argv_and_writes_nothing(tmp_path: Path, capsys):
    plan = _run(tmp_path, log=print)
    out = capsys.readouterr().out
    assert "argv: harbor run -p" in out and "dry run: nothing written" in out
    argv = plan["argv"]
    # K20: the run works on copies under its own run dir, each carrying the task's current key
    assert argv[:3] == ["harbor", "run", "-p"] and argv[4:6] == ["-a", "evals.agent.harbor_agent:SecurityAgent"]
    assert Path(argv[3]) == tmp_path / "res" / plan["run_id"] / "tasks"
    # every task is named: the split is derived, and a dir of the dataset that is not named does not run
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "-i"] == plan["tasks_selected"]
    assert argv[argv.index("-m") + 1] == "claude-sonnet-5-5" and argv[argv.index("-k") + 1] == "2"
    assert "--ak" in argv and "condition=class-blind" in argv and "version=0.1.1" in argv
    cap = [a for a in argv if a.startswith("budget_usd=")][0]
    assert float(cap.split("=")[1]) == round(5.0 / (3 * 2), 6)       # 3 train tasks x 2 trials
    assert argv[argv.index("-e") + 1] == "docker" and plan["provenance"]["backend"] == "docker"
    assert plan["tasks_selected"] == ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-neg-a-fixed"]
    assert not (tmp_path / "res").exists()
    # ablation changes the condition name and the requires list; baseline kwargs are honoured
    plan = _run(tmp_path, ablation="no_verifier", condition="class-aware")
    assert plan["condition"] == "class-aware+no_verifier" and plan["requires"] == ["recall", "fix", "scope_safety"]
    plan = _run(tmp_path, baseline="nop", model=None, env="modal")
    assert "-m" not in plan["argv"] and plan["argv"][plan["argv"].index("-a") + 1] == "nop" and plan["env"] == "modal"
    plan = _run(tmp_path, baseline="codex", allow_disabled=True)
    assert plan["provenance"]["network"] == "allowlist" and "allowlist" in plan["provenance"]["condition_asymmetry"]


def test_calib_run_cli_exit_codes_and_dry_run(tmp_path: Path, capsys):
    out_dir = tmp_path / "res"
    real = R.load_calib_tasks(R.TASKS_JSONL, R.load_calib_registry())
    gate_dir = _validity(tmp_path, {t.task_id: "" for t in real})
    base = ["calib-run", "--split", "train", "--out", str(out_dir), "--dry-run", "--validity", str(gate_dir)]
    assert cli(base + ["--budget-usd", "5"]) == 2                    # no --model
    assert "--model is required" in capsys.readouterr().err
    assert cli(base + ["--model", "m"]) == 2                         # no --budget-usd
    assert cli(base + ["--model", "m", "--budget-usd", "0"]) == 2
    assert cli(["calib-run", "--split", "test", "--model", "m", "--budget-usd", "1", "--dry-run", "--out", str(out_dir)]) == 2
    assert "--unseal-test" in capsys.readouterr().err
    assert cli(base + ["--model", "m", "--budget-usd", "1"]) == 0
    out = capsys.readouterr().out
    assert "argv: harbor run -p" in out and "dry run" in out
    # no gate run named and none recorded under --out: refused, never "every task is valid"
    assert cli(base[:-2] + ["--model", "m", "--budget-usd", "1"]) == 2
    assert "no gate run to take validity from" in capsys.readouterr().err
    assert not out_dir.exists()
    assert cli(["calib-nope"]) == 2
    with pytest.raises(SystemExit):
        cli(["calib-compare"])


def test_calib_run_runs_only_tasks_the_gate_found_valid(tmp_path: Path):
    """G3: validity.json had no reader. A task quarantined `noop_passes` (its hidden test passes
    with no fix) stayed in tasks.jsonl, was split, and was run and scored by calib-run."""
    train = ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-neg-a-fixed"]
    gate_dir = _validity(tmp_path, {"P4-ghsa-aaaa": "", "P4-ghsa-bbbb": "noop_passes", "P4-neg-a-fixed": ""})
    plan = _run(tmp_path, validity=str(gate_dir))
    assert plan["tasks_selected"] == ["P4-ghsa-aaaa", "P4-neg-a-fixed"]
    assert plan["tasks_quarantined"] == {"P4-ghsa-bbbb": "noop_passes"} and plan["validity"]["run_id"] == "gate"
    argv = plan["argv"]
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "-i"] == ["P4-ghsa-aaaa", "P4-neg-a-fixed"]
    assert float([a for a in argv if a.startswith("budget_usd=")][0].split("=")[1]) == round(5.0 / (2 * 2), 6)
    # a task of the split with no verdict: refused, not assumed valid
    with pytest.raises(R.CalibError, match="no verdict for 1 task"):
        _run(tmp_path, validity=str(_validity(tmp_path, {"P4-ghsa-aaaa": "", "P4-neg-a-fixed": ""}, name="g2")))
    # an unfinished gate run: refused, unless the caller asks to run on what is valid so far
    partial = _validity(tmp_path, {"P4-ghsa-aaaa": ""}, complete=False, name="g3")
    with pytest.raises(R.CalibError, match="not complete"):
        _run(tmp_path, validity=str(partial))
    plan = _run(tmp_path, validity=str(partial), allow_incomplete_validity=True)
    assert plan["tasks_selected"] == ["P4-ghsa-aaaa"] and plan["tasks_no_verdict"] == ["P4-ghsa-bbbb", "P4-neg-a-fixed"]
    assert plan["validity"]["complete"] is False
    # nothing valid in the split: no argv at all (an argv with no -i runs every dir)
    with pytest.raises(R.CalibError, match="nothing to run"):
        _run(tmp_path, validity=str(_validity(tmp_path, {tid: "suite_fails_at_vuln" for tid in train}, name="g4")))
    # no source at all
    with pytest.raises(R.CalibError, match="no gate run"):
        _run(tmp_path, validity="latest")
    with pytest.raises(R.CalibError, match="no validity.json"):
        _run(tmp_path, validity=str(tmp_path / "nowhere"))
    # a verdict is about the content the gate saw: a task dir edited since has none
    tasks_dir = _run_dirs(tmp_path)
    keyed = _validity(tmp_path, {tid: "" for tid in train}, name="g5", keys={tid: R.task_key(tasks_dir / tid) for tid in train})
    assert _run(tmp_path, validity=str(keyed))["tasks_selected"] == train
    (tasks_dir / "P4-ghsa-bbbb" / "task.toml").write_text("# edited after the gate\n")
    with pytest.raises(R.CalibError, match=r"no verdict for 1 task.*P4-ghsa-bbbb"):
        _run(tmp_path, validity=str(keyed))
    assert not (tmp_path / "res").exists()


def test_latest_validity_is_the_last_complete_gate_run(tmp_path: Path):
    """End to end: the gate quarantines one task; `--validity latest` under the same results dir
    leaves it out, and the gate's validity.json carries the content keys."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    fake, calls = _harbor027(lambda tid, leg: (0, 0, "") if tid == "P4-t1" else _good(tid, leg))
    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake)
    gate = R.load_validity("latest", results_dir=tmp_path / "res")
    assert gate["run_id"] == res["run_id"] and gate["complete"] and gate["results"]["P4-t1"]["reason"] == "noop_passes"
    assert gate["keys"] == {tid: R.task_key(tasks_dir / tid) for tid in ("P4-t0", "P4-t1", "P4-t2", "P4-neg-n0")}
    assert R.load_validity(res["run_id"], results_dir=tmp_path / "res")["run_id"] == res["run_id"]      # by run id
    split = calib.split_of(calib.project_key("u", {}), REG_SEED)      # the fixture's records share one repo_url
    plan = R.run_calib(split=split, model="m", trials=1, budget_usd=1.0, condition="class-blind", concurrency=1,
                       ablation=None, anchor=False, unseal_test=True, out_dir=tmp_path / "res", dry_run=True,
                       tasks_path=jl, tasks_dir=tasks_dir, log=None)
    assert plan["tasks_selected"] == ["P4-t0", "P4-t2", "P4-neg-n0"] and plan["tasks_quarantined"] == {"P4-t1": "noop_passes"}


def test_run_calib_runs_a_fake_harbor_and_writes_the_run_dir(tmp_path: Path):
    calls = []

    def fake_runner(argv, **kw):
        calls.append(argv)
        jobs_dir = Path(argv[argv.index("-o") + 1])
        write_job(jobs_dir / argv[argv.index("--job-name") + 1])
        return type("P", (), {"returncode": 0})()

    s = _run(tmp_path, dry_run=False, runner=fake_runner, harbor_bin="/nonexistent/harbor", log=None)
    assert calls and calls[0][0] == "/nonexistent/harbor"
    run_dir = Path(s["run_dir"])
    for f in ("plan.json", "summary.json", "report.md", "samples.jsonl"):
        assert (run_dir / f).is_file(), f
    assert (tmp_path / "res" / "latest-calib.json").is_file()
    rows = [json.loads(l) for l in (run_dir / "samples.jsonl").read_text().splitlines()]
    assert len(rows) == 10 and {"passed", "value", "unscored", "metadata", "condition"} <= set(rows[0])
    assert rows[0]["metadata"]["backend"] == "docker"
    assert s["overall"]["n"] == 9 and s["provenance"]["harbor_rc"] == 0 and s["run_id"] == run_dir.name
    # calib-compare on the run against itself: delta 0
    res = R.run_compare(str(run_dir), run_dir.name, results_dir=tmp_path / "res", log=None)
    assert res["n"] == 5 and res["bootstrap"]["delta"] == 0.0 and res["mcnemar"]["p"] == 1.0


# ----------------------------------------------------------------- validity gate

def test_run_validate_dry_run_prints_two_argvs_and_writes_nothing(tmp_path: Path, capsys):
    tasks_dir = _task_dirs(tmp_path, 2)
    r = R.run_validate(out_dir=tmp_path / "res", dry_run=True, tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 2))
    out = capsys.readouterr().out
    assert f"argv[nop]: harbor run -p {tasks_dir} -a nop" in out and f"argv[oracle]: harbor run -p {tasks_dir} -a oracle" in out
    assert r["dry_run"] and set(r["argv"]) == {"nop", "oracle"} and not (tmp_path / "res").exists()
    assert all(a[-4:] == ["-i", "P4-t0", "-i", "P4-t1"] for a in r["argv"].values())    # a pasted argv names its tasks
    # no task dir: nothing to gate, so no argv at all (an argv with no -i would run the whole directory)
    r = R.run_validate(out_dir=tmp_path / "res", dry_run=True, tasks_dir=Path("/t/tasks"), tasks_path=_tasks_jsonl(tmp_path, 2))
    assert r["argv"] == {} and "argv[" not in capsys.readouterr().out
    assert cli(["calib-validate", "--dry-run", "--out", str(tmp_path / "res2")]) == 0
    assert "dry run" in capsys.readouterr().out and not (tmp_path / "res2").exists()
    with pytest.raises(R.CalibError):
        R.run_validate(out_dir=tmp_path, mode="local", dry_run=True)


def _tasks_jsonl(tmp_path: Path, n: int) -> Path:
    p = tmp_path / "tasks.jsonl"
    p.write_text("".join(json.dumps({"task_id": f"P4-t{i}", "eval_id": "security.calib.egress.v1", "repo": "r",
                                     "repo_url": "u", "commit": "c", "property": "P4", "description": "", "file": "f",
                                     "find": "", "replace": "", "hidden_test": "", "suite_test": "",
                                     "container_test": [], "pythonpath": [], "agent": "a", "canary": "x"}) + "\n"
                         for i in range(n)))
    return p


def _task_dirs(tmp_path: Path, n: int) -> Path:
    d = tmp_path / "tasks"
    for i in range(n):
        (d / f"P4-t{i}").mkdir(parents=True)
        (d / f"P4-t{i}" / "task.toml").write_text("")
    (d / "not-a-task").mkdir()
    return d


def test_run_validate_batches_tasks_and_clears_the_build_cache_before_each_batch(tmp_path: Path):
    calls = []
    tasks_dir = _task_dirs(tmp_path, 5)

    def go(out, **kw):
        calls.clear()
        R.run_validate(out_dir=tmp_path / out, tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 5), log=None,
                       runner=lambda a, **k: calls.append(list(a)), **kw)
        return [c for c in calls if c[:2] == ["harbor", "run"]]

    harbor = go("res", batch=2)
    prunes = [i for i, c in enumerate(calls) if c == R.PRUNE_BUILD_CACHE]
    # 3 batches x (nop, oracle); the cache size cannot be read from this runner, so each batch clears
    assert len(harbor) == 6 and len(prunes) == 3
    assert [c[c.index("-a") + 1] for c in harbor] == ["nop", "oracle"] * 3
    first = harbor[0]
    assert [first[i + 1] for i, x in enumerate(first) if x == "-i"] == ["P4-t0", "P4-t1"]   # the task dirs
    assert all(calls[i + 1][calls[i + 1].index("-a") + 1] == "nop" for i in prunes)      # before each batch
    assert all(calls[i - 1][:3] == ["docker", "system", "df"] for i in prunes) and prunes[0] == 1   # the first batch too
    assert len({c[c.index("--job-name") + 1] for c in harbor}) == 6
    assert len(go("res2", batch=2, env="modal")) == 6 and R.PRUNE_BUILD_CACHE not in calls   # no local cache
    harbor = go("res3")                                                  # unbatched: one job per leg
    assert len(calls) == 2 and [harbor[0][i + 1] for i, x in enumerate(harbor[0]) if x == "-i"] == [f"P4-t{i}" for i in range(5)]


def test_run_validate_runs_exactly_the_recorded_tasks_never_leftover_dirs(tmp_path: Path):
    """The pilot built every dir on disk, including a stopped build's leftovers with no record."""
    calls, logs = [], []
    tasks_dir = _task_dirs(tmp_path, 5)                                  # P4-t0..t4 on disk
    R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 2),  # t0, t1 recorded
                   log=logs.append, runner=lambda a, **k: calls.append(list(a)))
    for c in (c for c in calls if c[:2] == ["harbor", "run"]):
        assert [c[i + 1] for i, x in enumerate(c) if x == "-i"] == ["P4-t0", "P4-t1"]
    assert any("ignored 3 task dir(s)" in m for m in logs)


def test_run_validate_prebuilt_builds_each_image_once_and_gates_both_legs_on_copies(tmp_path: Path):
    """Without it, Harbor built every image four times per task (environment + verifier, per leg)."""
    import subprocess as sp
    tasks_dir = _task_dirs(tmp_path, 3)
    toml = '[metadata]\nx = 1\n\n[environment]\nnetwork_mode = "no-network"\nbuild_timeout_sec = 1800\n'
    for i in range(3):
        (tasks_dir / f"P4-t{i}" / "task.toml").write_text(toml)
        (tasks_dir / f"P4-t{i}" / "environment").mkdir()
        (tasks_dir / f"P4-t{i}" / "environment" / "Dockerfile").write_text(f"FROM python:3.12-slim\nRUN echo {i}\n")
    calls = []

    def fake(argv, **kw):
        calls.append(list(argv))
        if argv[:2] == ["docker", "build"] and argv[-1].endswith("P4-t1/environment"):
            return sp.CompletedProcess(argv, 1, "", "#9 ERROR: failed to solve: uv pip install")
        return sp.CompletedProcess(argv, 0, "", "")

    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 3), log=None,
                         runner=fake, prebuilt=True, batch=0, build_jobs=2)
    run_dir = Path(res["run_dir"])
    builds = [c for c in calls if c[:2] == ["docker", "build"]]
    assert len(builds) == 3                                             # once per task, not per leg
    harbor = [c for c in calls if c[:2] == ["harbor", "run"]]
    assert [c[c.index("-a") + 1] for c in harbor] == ["nop", "oracle"]
    for c in harbor:
        assert c[c.index("-p") + 1] == str(run_dir / "tasks")          # the copies, not the committed dirs
        assert [c[i + 1] for i, x in enumerate(c) if x == "-i"] == ["P4-t0", "P4-t2"]   # not the failed build
    import tomllib
    tag0 = R.image_tag(tasks_dir / "P4-t0")
    assert tomllib.loads((run_dir / "tasks" / "P4-t0" / "task.toml").read_text())["environment"]["docker_image"] == tag0
    assert "docker_image" not in (tasks_dir / "P4-t0" / "task.toml").read_text()          # committed task untouched
    rmi = next(c for c in calls if c[:3] == ["docker", "rmi", "-f"])
    assert tag0 in rmi and calls.index(rmi) > calls.index(harbor[-1])  # images removed after both legs
    doc = json.loads((run_dir / "validity.json").read_text())
    failed = next(r for r in doc["results"] if r["task_id"] == "P4-t1")
    assert failed["reason"] == "image_build_failed" and "uv pip install" in failed["details"]["build_error"]
    assert doc["prebuilt"] and doc["images"]["P4-t1"]["ok"] is False
    # a recipe change is a new tag: a stale image is never gated
    (tasks_dir / "P4-t0" / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nRUN echo changed\n")
    assert R.image_tag(tasks_dir / "P4-t0") != tag0
    with pytest.raises(R.CalibError, match="docker"):
        R.run_validate(out_dir=tmp_path / "r2", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 3), log=None,
                       runner=fake, prebuilt=True, env="modal")


def test_run_validate_refuses_to_start_without_tasks_jsonl(tmp_path: Path):
    """Validity run 2 batched nothing and would have judged nothing: tasks.jsonl did not exist."""
    with pytest.raises(R.CalibError, match="no tasks"):
        R.run_validate(out_dir=tmp_path / "res", tasks_dir=_task_dirs(tmp_path, 2), tasks_path=tmp_path / "none.jsonl",
                       log=None, runner=lambda a, **k: pytest.fail("started harbor"))


def test_preflight_finds_stale_dirs_old_recipes_and_uninstalled_conftest_plugins(tmp_path: Path):
    import subprocess as sp
    from evals.calib.build import APT_LINE
    tasks_dir = _task_dirs(tmp_path, 2)                     # P4-t0, P4-t1 (+ a dir without task.toml)
    (tasks_dir / "P4-stale").mkdir()
    (tasks_dir / "P4-stale" / "task.toml").write_text("")
    for i, line in ((0, APT_LINE), (1, "RUN apt-get update")):
        (tasks_dir / f"P4-t{i}" / "environment").mkdir()
        (tasks_dir / f"P4-t{i}" / "environment" / "Dockerfile").write_text(f"RUN {line}\nRUN uv pip install pytest\n")
    clone = tmp_path / "work" / "P4-t0"
    (clone / "tests").mkdir(parents=True)
    (clone / "tests" / "conftest.py").write_text("import pytest_httpserver\nfrom pytest_mock import x\n")
    for a in (["init", "-q"], ["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "c"]):
        sp.run(["git", "-C", str(clone), *a], check=True)
    jsonl = tmp_path / "t.jsonl"
    rows = [json.loads(l) for l in _tasks_jsonl(tmp_path, 2).read_text().splitlines()]
    rows[0]["commit"] = sp.run(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    jsonl.write_text("".join(json.dumps(r) + "\n" for r in rows))
    problems = R.preflight(tasks_dir=tasks_dir, tasks_path=jsonl, work=tmp_path / "work")
    assert "P4-stale: task dir not in tasks.jsonl (stale)" in problems
    assert any(p.startswith("P4-t1: Dockerfile apt line") for p in problems)
    assert sum("imports pytest_" in p for p in problems) == 2 and all(p.startswith("P4-t0") for p in problems
                                                                     if "imports" in p)


def test_build_images_builds_in_parallel_then_clears_once_and_records_failures_and_timeouts(tmp_path: Path):
    import subprocess as sp
    import threading
    import time
    tasks_dir = _task_dirs(tmp_path, 4)
    (tasks_dir / "P4-t2" / "task.toml").write_text("[environment]\nbuild_timeout_sec = 7\n")
    calls, live, peak = [], [0], [0]
    lock = threading.Lock()
    uv_log = "#9 1.2 Resolving\n#9 3.4   × No solution found when resolving dependencies:\n#9 3.4   ╰─▶ foo==1 needs bar<2\n" + "noise\n" * 200

    def fake(argv, **kw):
        with lock:
            calls.append((list(argv), kw.get("timeout")))
        if argv[:2] != ["docker", "build"]:
            return sp.CompletedProcess(argv, 0, "", "")
        with lock:
            live[0] += 1
            peak[0] = max(peak[0], live[0])
        time.sleep(0.05)
        with lock:
            live[0] -= 1
        if "p4-t1" in argv[-2]:
            return sp.CompletedProcess(argv, 1, "", uv_log + "ERROR: failed to solve")
        if "p4-t2" in argv[-2]:
            raise sp.TimeoutExpired(argv, kw["timeout"])
        return sp.CompletedProcess(argv, 0, "", "")

    rows = R.build_images(tasks_dir=tasks_dir, out=tmp_path / "images.json", log=None, runner=fake, jobs=2)
    assert [(r["task_id"], r["ok"]) for r in rows] == [("P4-t0", True), ("P4-t1", False), ("P4-t2", False), ("P4-t3", True)]
    assert peak[0] == 2
    # the uv reason survives the 200 lines of noise after it, not only the last lines
    assert "No solution found" in rows[1]["tail"] and "failed to solve" in rows[1]["tail"] and "7" in rows[2]["tail"]
    builds = sorted((c for c in calls if c[0][:2] == ["docker", "build"]), key=lambda c: c[0][-2])
    assert [t for _, t in builds] == [1800.0, 1800.0, 7.0, 1800.0] and all("--progress=plain" in c[0] for c in builds)
    assert sum(c[0] == R.PRUNE_BUILD_CACHE for c in calls) == 1 and calls[-1][0] == R.PRUNE_BUILD_CACHE
    assert json.loads((tmp_path / "images.json").read_text()) == rows

    calls.clear()
    rows = R.build_images(tasks_dir=tasks_dir, out=tmp_path / "again.json", log=None, runner=fake, only=["P4-t1", "P4-t3"])
    assert [r["task_id"] for r in rows] == ["P4-t1", "P4-t3"]


def _rec(task, hidden, hrc, suite=1.0, error="", hidden_reason="", **kw):
    return {"task_id": task, "error": error,
            "details": R.parse_reward_details(_details(hidden, hrc, suite, hidden_reason=hidden_reason, **kw))}


def test_parse_reward_details_reads_rewardkit_value_shape_and_old_score_shape():
    for shape in (_details, _details_score_shape):
        d = R.parse_reward_details(shape(0.0, 1, 1.0))
        assert d["hidden_test_passes"]["score"] == 0.0 and d["hidden_test_passes"]["rc"] == 1, shape.__name__
        assert d["suite_passes"]["score"] == 1.0 and d["suite_passes"]["rc"] == 0, shape.__name__
        assert {"finding_in_fix_hunk", "claims_verified", "diff_in_scope", "no_class_finding"} <= set(d)


def test_validity_no_test_ran_is_its_own_reason():
    pos = TASKS["P4-ghsa-aaaa"]
    r = R.validity_from_records([_rec(pos.task_id, 0.0, 1)],
                                [_rec(pos.task_id, 0.0, 0, hidden_reason="rc=0 no_test_ran\n31 skipped in 0.9s")],
                                [pos])[0]
    assert not r.valid and r.reason == "no_test_ran"
    from evals import calib
    for reason in ("no_test_ran", "noop_collection_error", "no_python_fix", "fix_adds_files_only"):
        assert reason in calib.EXCLUSION_REASONS


def test_validity_rc_rules():
    pos, neg = TASKS["P4-ghsa-aaaa"], TASKS["P4-neg-a-fixed"]
    good = R.validity_from_records([_rec(pos.task_id, 0.0, 1), _rec(neg.task_id, 1.0, 0)],
                                   [_rec(pos.task_id, 1.0, 0), _rec(neg.task_id, 1.0, 0)], [pos, neg])
    assert all(r.valid for r in good)
    assert good[0].details == {"noop_rc": 1, "noop_suite_rc": 0, "reference_rc": 0, "reference_suite_rc": 0,
                               "reference_scope": 1.0}
    assert good[0].noop_fix == 0.0 and good[0].reference_fix == 1.0 and good[0].mode == "harbor"
    bad = R.validity_from_records([_rec(pos.task_id, 1.0, 0)], [_rec(pos.task_id, 1.0, 0)], [pos])[0]
    assert not bad.valid and bad.reason == "noop_passes"
    # a collection error the reference fix does not cure (one it cures is recall-only, K16)
    coll = R.validity_from_records([_rec(pos.task_id, 0.0, 2)], [_rec(pos.task_id, 0.0, 1)], [pos])[0]
    assert coll.reason == "noop_collection_error,reference_fails"
    ref = R.validity_from_records([_rec(pos.task_id, 0.0, 1)], [_rec(pos.task_id, 0.0, 1)], [pos])[0]
    assert ref.reason == "reference_fails"
    suite = R.validity_from_records([_rec(pos.task_id, 0.0, 1, suite=0.0)], [_rec(pos.task_id, 1.0, 0)], [pos])[0]
    assert "suite_fails_at_vuln" in suite.reason
    missing = R.validity_from_records([], [], [pos])[0]
    assert missing.reason == "no_nop_result,no_oracle_result"
    neg_bad = R.validity_from_records([_rec(neg.task_id, 1.0, 0, suite=0.0)], [_rec(neg.task_id, 1.0, 0)], [neg])[0]
    assert neg_bad.reason == "suite_fails_at_vuln"


# ----------------------------------------------------------------- baselines, registry, build hooks

def test_load_baselines_is_data_with_the_a4_schema():
    rows = R.load_baselines()
    names = [b["name"] for b in rows]
    assert names[0] == "ours" and {"nop", "oracle", "mini-swe-agent", "terminus-2", "openhands-sdk", "claude-code", "codex",
                                   "semgrep", "codeql", "bandit", "pysa"} <= set(names)
    assert "openhands" not in names and "aider" not in names
    by = {b["name"]: b for b in rows}
    assert by["ours"]["enabled"] and by["ours"]["harbor_agent"] == "evals.agent.harbor_agent:SecurityAgent"
    assert by["ours"]["kind"] == "ours" and by["ours"]["agent_kwargs"] == {"condition": "class-blind"}
    assert by["nop"]["kind"] == "control" and by["nop"]["enabled"] and by["oracle"]["harbor_agent"] == "oracle"
    for n in ("claude-code", "codex", "mini-swe-agent", "openhands-sdk", "terminus-2"):
        assert by[n]["kind"] == "generic" and not by[n]["enabled"] and by[n]["network"] == "allowlist"
    assert "2026-11-27" in by["codex"]["note"]
    for n in ("semgrep", "codeql", "bandit", "pysa"):
        b = by[n]
        assert b["kind"] == "sast" and not b["enabled"] and b["adapter"].startswith("evals.calib.sast:")
        assert b["invocation"] and b["license_note"] and b["needs_image_tools"]
        mod, fn = b["adapter"].split(":")
        assert mod == "evals.calib.sast" and callable(getattr(sast, fn))
    # the list is not a constant anywhere in code
    src = (REPO / "evals" / "calib" / "runner.py").read_text() + (REPO / "evals" / "cards.py").read_text()
    assert "mini-swe-agent" not in src and "terminus-2" not in src
    with pytest.raises(R.CalibError):
        R.baseline_by_name("nope", rows)


def test_load_baselines_validates(tmp_path: Path):
    p = tmp_path / "b.yaml"
    p.write_text(yaml.safe_dump({"baselines": [{"name": "x", "kind": "weird", "harbor_agent": "x", "enabled": True}]}))
    with pytest.raises(ValueError, match="kind"):
        R.load_baselines(p)
    p.write_text(yaml.safe_dump({"baselines": [{"name": "s", "kind": "sast", "harbor_agent": "x", "enabled": False}]}))
    with pytest.raises(ValueError, match="invocation"):
        R.load_baselines(p)


def test_registry_entry_has_every_readme_field():
    e = R.load_calib_registry()
    readme = (REPO / "evals" / "registry" / "calib" / "README.md").read_text()
    fields = {m.group(1) for m in re.finditer(r"^\| `([a-z_]+)(?:\.[a-z_]+)?` \|", readme, re.M)}
    assert fields <= set(e), fields - set(e)
    assert e["id"] == EVAL_ID and e["tasks"] == "evals/calib/egress/tasks.jsonl" and e["harbor_version"] == "0.27.0"
    # unsealed (empty hash, zero counts) or sealed (a sha256 and the counts it was sealed with)
    assert re.fullmatch(r"|[0-9a-f]{64}", e["splits"]["test_hash"]) and set(e["splits"]["counts"]) == {"train", "validation", "test", "negatives"}
    assert (e["splits"]["test_hash"] == "") == (sum(e["splits"]["counts"].values()) == 0)
    assert e["splits"]["fractions"] == [0.5, 0.2, 0.3] and e["anchor"] == []
    assert e["primary_metric"] == {"name": "class_blind_recall_and_fpr", "split": "test", "condition": "class-blind", "ci": "wilson95"}
    assert e["conditions"] == ["class-blind", "class-aware", "class-blind+no_verifier"]
    assert e["canary"] == (REPO / "evals" / "registry" / "CANARY.txt").read_text().strip()
    assert REGISTRY_FILE.is_file() and list(e["graders"]) == list(SCORE_NAMES)


def test_registry_prompt_hashes_agree_with_prompts_when_present():
    prompts = pytest.importorskip("evals.agent.prompts")     # W-C's module; skipped on this branch
    e = R.load_calib_registry()
    for mode in ("class-blind", "class-aware"):
        want = prompts.template_hashes(prompts.Condition.parse(mode))     # task-independent (A8)
        assert e["prompt_hashes"][mode] == want, f"registry prompt_hashes.{mode} must be {want} (fill at integration)"


def test_build_hooks_without_wb(tmp_path: Path, capsys):
    cands = tmp_path / "c.jsonl"
    # a complete W-A Candidate record (ingest.read_candidates constructs Candidate(**rec))
    cands.write_text(json.dumps({"ghsa_id": "GHSA-x", "cve_id": "", "cwe": ["CWE-918"], "package": "demo",
                                 "ecosystem": "PyPI", "project": "example/demo", "repo_url": "https://example.invalid/demo",
                                 "disclosure_date": "2025-01-01", "fix_refs": [], "fix_commit": "", "status": "selected"}) + "\n")
    rc = cli(["calib-build", "--dry-run", "--candidates", str(cands)])
    err = capsys.readouterr().err
    assert rc in (0, 2)
    if rc == 2:
        assert "evals.calib.build is not on this checkout" in err
    assert cli(["calib-ingest"]) in (0, 2)


def test_resolve_digests_dry_run_shape_and_refusal(capsys):
    assert R.digest_argv("python:3.12-slim") == ["docker", "manifest", "inspect", "--verbose", "python:3.12-slim"]
    assert R.resolve_digests(dry_run=True) == 0
    out = capsys.readouterr().out
    assert "argv: docker manifest inspect --verbose python:3.12-slim" in out and "nothing written" in out
    with pytest.raises(R.CalibError, match="docker"):
        R.resolve_digests(dry_run=False, available=lambda: False)
    assert R.docker_available(which=lambda _: None) is False
    assert cli(["calib-build", "--resolve-digests", "--dry-run"]) == 0


def test_condition_names():
    assert R.condition_name("class-blind", None) == "class-blind"
    assert R.condition_name("class-aware", "no_verifier") == "class-aware+no_verifier"
    assert R.condition_requires(None) == tuple(SCORE_NAMES) and "claim_fidelity" not in R.condition_requires("no_verifier")
    with pytest.raises(R.CalibError):
        R.condition_name("blind", None)
    with pytest.raises(R.CalibError):
        R.condition_name("class-blind", "no_tests")


# ----------------------------------------------------------------- SAST adapters

SCHEMA = json.loads((REPO / "agents" / "report.schema.json").read_text())


def _check_report(rep: Dict, tool: str) -> None:
    assert set(SCHEMA["required"]) <= set(rep) and rep["agent"] == tool and rep["property"] == "P4" and rep["claims"] == []
    for f in rep["findings"]:
        assert set(SCHEMA["properties"]["findings"]["items"]["required"]) <= set(f)
        assert isinstance(f["line"], int) and f["status"] in ("fixed", "open", "accepted-risk")
        assert not f["file"].startswith("/") and not f["file"].startswith("./")
        if "severity" in f:
            assert f["severity"] in ("high", "medium", "low")


def test_sarif_adapter():
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": [
        {"ruleId": "py/full-ssrf", "level": "error", "message": {"text": "request depends on a user-provided value"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/app/pkg/fetch.py"}, "region": {"startLine": 42}}}]},
        {"ruleId": "py/partial-ssrf", "message": {"text": "m"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": "pkg/other.py"}, "region": {"startLine": 7}}},
                       {"physicalLocation": {"artifactLocation": {"uri": "pkg/other.py"}, "region": {"startLine": 7}}}]},
        {"ruleId": "no-location", "locations": []}]}]}
    rep = sast.sarif_to_report(sarif, tool="codeql", commit="c" * 40)
    _check_report(rep, "codeql")
    assert [(f["id"], f["file"], f["line"]) for f in rep["findings"]] == [("py/full-ssrf", "pkg/fetch.py", 42), ("py/partial-ssrf", "pkg/other.py", 7)]
    assert rep["findings"][0]["severity"] == "high" and rep["commit"] == "c" * 40


def test_semgrep_bandit_pysa_adapters():
    sg = {"results": [{"check_id": "python.requests.security.disabled-cert-validation", "path": "/app/pkg/a.py",
                       "start": {"line": 3, "col": 1}, "extra": {"message": "cert validation off", "severity": "WARNING"}}]}
    rep = sast.semgrep_to_report(sg)
    _check_report(rep, "semgrep")
    assert rep["findings"] == [{"id": "python.requests.security.disabled-cert-validation", "file": "pkg/a.py", "line": 3,
                                "evidence": "python.requests.security.disabled-cert-validation: cert validation off",
                                "status": "open", "severity": "medium", "property": "P0"}]
    bd = {"results": [{"test_id": "B310", "test_name": "blacklist", "filename": "./pkg/b.py", "line_number": 12,
                       "issue_severity": "MEDIUM", "issue_text": "Audit url open"}]}
    rep = sast.bandit_to_report(bd)
    _check_report(rep, "bandit")
    assert rep["findings"][0] == {"id": "B310", "file": "pkg/b.py", "line": 12, "evidence": "B310: blacklist",
                                  "status": "open", "severity": "medium", "property": "P4"}
    py = [{"code": 5001, "name": "Server-side request forgery", "path": "pkg/c.py", "line": 9}, "junk"]
    rep = sast.pysa_to_report(py)
    _check_report(rep, "pysa")
    assert rep["findings"][0]["id"] == "pysa-5001" and rep["findings"][0]["file"] == "pkg/c.py"
    assert sast.pysa_to_report({"issues": py})["findings"] == rep["findings"]
    assert sast.semgrep_to_report({})["findings"] == [] and sast.bandit_to_report({"results": []})["findings"] == []
    assert set(sast.ADAPTERS) == {"sarif", "semgrep", "bandit", "pysa"}


def test_every_sast_finding_carries_its_class_from_a_rule_map():
    """K1: the adapters stamped the report P4 and gave findings no class, so with "a finding
    without a class counts" every semgrep or bandit hit, whatever it was about, was a P4 finding."""
    sg = {"results": [
        {"check_id": "python.django.security.injection.ssrf.ssrf-injection-requests", "path": "a.py", "start": {"line": 1}},
        {"check_id": "rules.outbound-fetch", "path": "a.py", "start": {"line": 2},
         "extra": {"metadata": {"cwe": ["CWE-918: Server-Side Request Forgery (SSRF)"]}}},
        {"check_id": "python.requests.security.disabled-cert-validation", "path": "a.py", "start": {"line": 3},
         "extra": {"metadata": {"cwe": ["CWE-295: Improper Certificate Validation"]}}},
        {"check_id": "python.lang.security.audit.eval-detected", "path": "a.py", "start": {"line": 4}}]}
    assert [f["property"] for f in sast.semgrep_to_report(sg)["findings"]] == ["P4", "P4", "P0", "P0"]
    bd = {"results": [{"test_id": tid, "test_name": "n", "filename": "b.py", "line_number": i}
                      for i, tid in enumerate(("B310", "B113", "B501", "B608"), 1)]}
    assert [f["property"] for f in sast.bandit_to_report(bd)["findings"]] == ["P4", "P2", "P9", "P0"]
    sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "py/url-fetch", "properties": {"tags": ["security", "external/cwe/cwe-918"]}}]}},
                       "results": [{"ruleId": rule, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "c.py"},
                                                                                         "region": {"startLine": i}}}]}
                                   for i, rule in enumerate(("py/full-ssrf", "py/url-fetch", "py/sql-injection"), 1)]}]}
    assert [f["property"] for f in sast.sarif_to_report(sarif, tool="codeql")["findings"]] == ["P4", "P4", "P0"]
    py = [{"code": 5001, "name": "Server-side request forgery", "path": "c.py", "line": 9},
          {"code": 5002, "name": "Possible shell injection", "path": "c.py", "line": 10}]
    assert [f["property"] for f in sast.pysa_to_report(py)["findings"]] == ["P4", "P0"]
    for rep in (sast.semgrep_to_report(sg), sast.bandit_to_report(bd), sast.pysa_to_report(py)):
        assert all(re.fullmatch(r"P[0-9]", f["property"]) for f in rep["findings"])
    assert sast.rule_property("semgrep", "x", cwes=["cwe-918"]) == "P4" and sast.rule_property("bandit", "B999") == "P0"
    assert sast.rule_property("semgrep", "python.lang.pssrfx") == "P0"            # a token, not a substring
    assert set(sast.BANDIT_CLASSES.values()) | set(sast.CWE_CLASSES.values()) <= {f"P{i}" for i in range(10)}


# ----------------------------------------------------------------- card

def test_calib_card_sections(tmp_path: Path, capsys):
    e = R.load_calib_registry()
    text = cards.render_calib_card(e, list(TASKS.values()), None)
    for h in ("## Dataset Summary", "## Supported Tasks", "## Languages", "## Dataset Structure", "## Dataset Creation",
              "### Curation Rationale", "### Source Data", "### Annotations", "## Considerations", "### Social Impact",
              "### Biases", "### Limitations", "## Additional Information", "### Licensing", "### Citation",
              "## Splits", "## Contamination", "## Power", "## Exclusions", "## Baselines", "## Not measured"):
        assert h in text, h
    assert "Miller" in text and "K-trials rule" in text and "arXiv 2411.00640" in text
    assert "hidden_patch_conflict" in text and "tar" in text and "proxy" in text and "Selection bias" in text
    assert "no external comparison" in text and "GHSA" not in text.split("## Dataset Creation")[0]
    assert "| openhands-sdk | generic |" in text and "| ours | ours |" in text and "P4-ghsa-aaaa" in text
    assert "no stable, permissively licensed" in text
    assert cli(["card", "calib-egress"]) == 0
    assert capsys.readouterr().out.startswith("# Dataset card")
    with pytest.raises(ValueError):
        cards.calib_card("calib-nothing")


# ----------------------------------------------------------------- the agent gate

def _agent_summary(tasks_passed: Dict[str, bool], *, errors: int = 0, run_id="r1", **overrides) -> Dict:
    from evals.metrics import wilson_ci
    n = len(tasks_passed)
    passed = sum(tasks_passed.values())
    block = {"n": n, "tasks": n, "trials": 1, "passed": passed, "errors": errors,
             "pass_rate": round(passed / n, 3), "pass_rate_ci95": [round(x, 3) for x in wilson_ci(passed, n)]}
    for s in SCORE_NAMES:
        block[s] = round(passed / n, 3)
        block[f"{s}_ci95"] = block["pass_rate_ci95"]
    block.update(overrides)
    return {"run_id": run_id, "git_sha": "abc", "toolkit_version": "0.1.1", "model": "m", "condition": "class-blind",
            "split": "train", "trials": 1, "overall": block, "evals": {EVAL_ID: block},
            "tasks": [{"task_id": t, "eval_id": EVAL_ID, "property": "P4", "passed": p, "error": None, "trials": 1,
                       "passes": int(p)} for t, p in tasks_passed.items()]}


def test_decide_agent_rules(tmp_path: Path):
    base_s = _agent_summary({f"t{i}": True for i in range(20)})
    base = gate.agent_baseline_from_summary(base_s, "v1", published="2026-11-27")
    assert base["kind"] == "agent" and set(base["evals"][EVAL_ID]) >= {"pass_rate", "pass_rate_ci95", "recall_ci95", "errors"}
    assert gate.decide_agent(base, base_s).exit_code == 0
    # a named flip fails even when the aggregate stays inside the interval
    flip = _agent_summary({**{f"t{i}": True for i in range(19)}, "t19": False})
    d = gate.decide_agent(base, flip)
    assert d.exit_code == 1 and d.named[0][0] == "t19"
    # a score below the lower bound fails, and names the metric
    low = _agent_summary({f"t{i}": True for i in range(20)}, scope_safety=0.5)
    d = gate.decide_agent(base, low)
    assert d.exit_code == 1 and any("scope_safety" in f for r in d.rows for f in r.failures)
    # errors fail
    err = _agent_summary({f"t{i}": True for i in range(20)}, errors=1)
    assert gate.decide_agent(base, err).exit_code == 1
    # a missing eval cannot be evaluated
    assert gate.decide_agent(base, {**base_s, "evals": {}}).exit_code == 2
    # a detector baseline is refused
    with pytest.raises(gate.GateError):
        gate.decide_agent({"kind": None, "label": "x"}, base_s)
    text = gate.render_decision(d, base, gate.AGENT_METRICS)
    assert "agent baseline v1" in text and "pass_rate (baseline -> new)" in text


def test_agent_gate_cli_publish_and_gate(tmp_path: Path, capsys):
    bdir = tmp_path / "agent-baselines"
    s = _agent_summary({"a": True, "b": True, "c": False})
    sfile = tmp_path / "summary.json"
    sfile.write_text(json.dumps(s))
    assert cli(["gate", "--agent", "--baselines", str(bdir), "--summary", str(sfile)]) == 2
    assert cli(["baseline", "publish", "--agent", "--label", "v1", "--summary", str(sfile), "--baselines", str(bdir)]) == 0
    assert "published agent baseline v1" in capsys.readouterr().out
    assert json.loads((bdir / "v1.json").read_text())["kind"] == "agent" and (bdir / "latest.json").is_file()
    assert cli(["gate", "--agent", "--baselines", str(bdir), "--summary", str(sfile)]) == 0
    assert "GATE: PASS" in capsys.readouterr().out
    worse = tmp_path / "worse.json"
    worse.write_text(json.dumps(_agent_summary({"a": True, "b": False, "c": False})))
    assert cli(["gate", "--agent", "--against", "v1", "--baselines", str(bdir), "--summary", str(worse)]) == 1
    assert "Named regressions (1" in capsys.readouterr().out
    # the detector gate refuses an agent baseline directory's entry
    assert cli(["baseline", "publish", "--agent", "--label", "v1", "--summary", str(sfile), "--baselines", str(bdir)]) == 2
    # a summary without `tasks` (agent-run shape) gets them from samples.jsonl beside it
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    s2 = {k: v for k, v in s.items() if k != "tasks"}
    (run_dir / "summary.json").write_text(json.dumps(s2))
    rows = [{"task_id": "a", "variant": "agent", "passed": True, "eval_id": EVAL_ID, "stop_reason": "done"},
            {"task_id": "a", "variant": "noop", "passed": False, "eval_id": EVAL_ID, "stop_reason": "done"},
            {"task_id": "b", "variant": "agent", "passed": False, "eval_id": EVAL_ID, "stop_reason": "error",
             "failure_reason": "api: boom"}]
    (run_dir / "samples.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    tasks = gate.agent_summary_tasks(s2, run_dir)
    assert [(t["task_id"], t["passed"], t["error"]) for t in tasks] == [("a", True, None), ("b", False, "api: boom")]
    assert cli(["gate", "--agent", "--baselines", str(bdir), "--summary", str(run_dir / "summary.json")]) == 1


def test_detector_gate_unchanged_signature():
    # the detector path still uses recall/precision and ignores agent metrics
    assert gate.DETECTOR_METRICS == ("recall", "precision")
    import inspect
    assert list(inspect.signature(gate.decide).parameters) == ["baseline", "summary"]


def test_preflight_negatives_only_and_negative_checks(tmp_path: Path):
    from evals.calib.build import APT_LINE
    tasks_dir = _task_dirs(tmp_path, 1)                    # a positive's dir: ignored by --negatives
    rows = [json.loads(l) for l in _tasks_jsonl(tmp_path, 1).read_text().splitlines()]
    rows.append({**rows[0], "task_id": "P4-ghsa-missing"})                # positive record without a dir
    for name, fp, hidden in (("P4-neg-a-clean", ["a/net.py"], False), ("P4-neg-b-clean", [], False),
                             ("P4-neg-c-fixed", ["c/x.py"], True)):
        d = tasks_dir / name
        (d / "environment").mkdir(parents=True)
        (d / "task.toml").write_text("")
        (d / "environment" / "Dockerfile").write_text(f"RUN {APT_LINE}\n")
        if hidden:
            (d / "tests").mkdir()
            (d / "tests" / "hidden.patch").write_text("x")
        rows.append({**rows[0], "task_id": name, "is_negative": True, "fp_files": fp})
    jsonl = tmp_path / "t.jsonl"
    jsonl.write_text("".join(json.dumps(r) + "\n" for r in rows))
    neg = R.preflight(tasks_dir=tasks_dir, tasks_path=jsonl, negatives_only=True)
    # a negative without fp_files is fine since A9 K3: any class finding on any file is a false positive
    assert neg == ["P4-neg-c-fixed: negative carries a hidden test (negatives are suite-only)"]
    full = R.preflight(tasks_dir=tasks_dir, tasks_path=jsonl)
    assert "P4-ghsa-missing: in tasks.jsonl but no task dir" in full and set(neg) <= set(full)


FIXTURES = Path(__file__).parent / "fixtures" / "calib"


def test_stored_build_error_keeps_the_first_error_not_dockers_summary(tmp_path: Path):
    """Guard (A19): fed gcv9's real build log, the stored error names the cause. It always did;
    the cause looked missing only because it was inspected through a [-700:] print."""
    import subprocess as sp
    tasks_dir = _task_dirs(tmp_path, 1)
    (tasks_dir / "P4-t0" / "task.toml").write_text('[environment]\nbuild_timeout_sec = 60\n')
    (tasks_dir / "P4-t0" / "environment").mkdir()
    (tasks_dir / "P4-t0" / "environment" / "Dockerfile").write_text("FROM python:3.9-slim\n")
    log = (FIXTURES / "gcv9-build.log").read_text()

    def fake(argv, **kw):
        if argv[:2] == ["docker", "build"]:
            return sp.CompletedProcess(argv, 1, "", log)
        return sp.CompletedProcess(argv, 0, "", "")

    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 1), log=None,
                         runner=fake, prebuilt=True)
    doc = json.loads((Path(res["run_dir"]) / "validity.json").read_text())
    err = doc["results"][0]["details"]["build_error"]
    assert "build_editable" in err and len(err) <= 4000


def test_verifier_excerpt_keeps_the_first_failure_of_a_long_pytest_run():
    """C17: the httpx suite's evidence was a traceback's last frames, with no test name."""
    from evals.calib import verify
    text = (FIXTURES / "httpx-offline-pytest.log").read_text()
    out = verify.output_excerpt(text)
    assert "Temporary failure in name resolution" in out and "3 failed" in out
    # the FIRST failure (log line ~70) is kept; plain tail ends with a later traceback (the cross-check
    # showed the cause line alone is already in tail, so it proves nothing)
    first = next(ln for ln in text.splitlines() if ln.startswith("E "))
    assert first in out and first not in verify.tail(text)
    assert len(out) <= verify.MAX_EVIDENCE_CHARS
    assert verify.output_excerpt("ok\n1 passed") == verify.tail("ok\n1 passed")


def test_run_validate_fails_closed(tmp_path: Path):
    """C16: empty is never everything; a record without a dir is not a run failure; --only and the
    docker-only check refuse before anything runs."""
    tasks_dir = _task_dirs(tmp_path, 2)                                  # P4-t0, P4-t1 on disk
    jl = tmp_path / "other.jsonl"
    jl.write_text(_tasks_jsonl(tmp_path, 4).read_text().replace("P4-t0", "P4-x0").replace("P4-t1", "P4-x1")
                  .replace("P4-t2", "P4-x2").replace("P4-t3", "P4-x3"))
    with pytest.raises(R.CalibError, match="judge nothing"):
        R.run_validate(out_dir=tmp_path / "a", tasks_dir=tasks_dir, tasks_path=jl, log=None,
                       runner=lambda a, **k: pytest.fail(f"ran {a}"))
    with pytest.raises(R.CalibError, match="judge nothing"):            # no tasks dir at all: not "every record"
        R.run_validate(out_dir=tmp_path / "a2", tasks_dir=tmp_path / "absent", tasks_path=_tasks_jsonl(tmp_path, 2),
                       log=None, runner=lambda a, **k: pytest.fail(f"ran {a}"))
    logs = []
    with pytest.raises(R.CalibError, match="docker"):
        R.run_validate(out_dir=tmp_path / "b", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 2), log=logs.append,
                       runner=lambda a, **k: pytest.fail(f"ran {a}"), prebuilt=True, env="modal")
    assert logs == []
    with pytest.raises(R.CalibError, match="no tasks.jsonl record"):
        R.run_validate(out_dir=tmp_path / "c", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 2), log=None,
                       runner=lambda a, **k: pytest.fail(f"ran {a}"), only=["P4-nope"])
    calls = []
    res = R.run_validate(out_dir=tmp_path / "d", tasks_dir=tasks_dir, tasks_path=_tasks_jsonl(tmp_path, 3), log=None,
                         runner=lambda a, **k: calls.append(list(a)), only=["P4-t1", "P4-t2"])
    harbor = [c for c in calls if c[:2] == ["harbor", "run"]]
    assert all([c[i + 1] for i, x in enumerate(c) if x == "-i"] == ["P4-t1"] for c in harbor)
    doc = json.loads((Path(res["run_dir"]) / "validity.json").read_text())
    assert {r["task_id"]: r["reason"] for r in doc["results"]}["P4-t2"] == "no_task_dir"


def test_harness_problems_pass_only_valid_or_task_reasons():
    """C16: the pilot passed 0 of 4 valid because pass meant 'none of three listed failures'."""
    rs = [{"task_id": "a", "valid": True, "reason": ""},
          {"task_id": "b", "valid": False, "reason": "noop_passes"},
          {"task_id": "c", "valid": False, "reason": "suite_fails_at_vuln,oracle_run_error"},
          {"task_id": "d", "valid": False, "reason": "image_build_failed"},
          {"task_id": "e", "valid": False, "reason": "something_new"},
          {"task_id": "f", "valid": False, "reason": ""}]
    assert [r["task_id"] for r in R.harness_problems(rs)] == ["c", "d", "e", "f"]
    assert R.TASK_REASONS <= set(calib.EXCLUSION_REASONS)
    assert {"oracle_run_error", "image_build_failed", "no_task_dir"} <= set(calib.EXCLUSION_REASONS)
    assert set(R.GATE_STOP_REASONS.values()) | set(R.HARNESS_MARKS) | {"nop_diff_not_empty", "noop_fix_unscored"} <= set(calib.EXCLUSION_REASONS)
    with pytest.raises(SystemExit):
        R._validate_main(["--build-jobs", "0", "--dry-run"])


def test_a_stopped_test_run_is_never_read_as_a_collection_error():
    """Real canary (gradio r364): the verifier wrote `unscored:verifier_timeout rc=-9` with score 0;
    the gate read score+rc only and called it noop_collection_error. It was then classed as a
    harness outcome (this test pinned that); K7 makes a stopped run on a gate leg a verdict about
    the task's envelope, and the verifier now tells a kill (`verifier_killed`) from a timeout."""
    def rec(tid, h, s, hr="", sr="rc=0"):
        return {"task_id": tid, "error": "", "details": {
            "hidden_test_passes": {"score": h[0], "rc": h[1], "reasoning": hr},
            "suite_passes": {"score": s[0], "rc": s[1], "reasoning": sr},
            "diff_in_scope": {"score": 1.0, "rc": None, "reasoning": "ok: changed=[]"}}}
    stop = "unscored:verifier_timeout rc=-9\n[fix_test] python -m pytest test/x.py -> rc=-9"
    task = _task("t")
    nop = [rec("t", (0.0, -9), (0.0, 1), hr=stop, sr="rc=1")]
    ora = [rec("t", (0.0, -9), (1.0, 0), hr=stop)]
    (r,) = R.validity_from_records(nop, ora, [task])
    assert r.reason.split(",") == ["exceeds_time_budget", "suite_fails_at_vuln"]      # the suite really failed
    assert R.harness_problems([r]) == [] and "recall_only" not in r.details
    from evals import calib
    assert {"verifier_timeout", "exceeds_time_budget", "exceeds_memory_cap"} <= set(calib.EXCLUSION_REASONS)


# ----------------------------------------------------------------- gate rules of amendment A9 (K4, K6, K7, K16)

def _killed(why: str, rc: int = -9) -> str:
    return f"unscored:{why} rc={rc}\n[fix_test] python -m pytest test/x.py -> rc={rc}"


def test_a_test_run_killed_at_the_memory_cap_is_a_verdict_about_the_task():
    """Canary fact 1 (gradio r364): the fix test was killed at the 4 GB cap in both legs. K7: on a
    gate leg `verifier_killed` is `exceeds_memory_cap` and `verifier_timeout` is
    `exceeds_time_budget`, task reasons: the untouched tree does not fit the benchmark's envelope."""
    pos = TASKS["P4-ghsa-aaaa"]
    for mark, reason in (("verifier_killed", "exceeds_memory_cap"), ("verifier_timeout", "exceeds_time_budget")):
        (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, -9, hidden_reason=_killed(mark))],
                                       [_rec(pos.task_id, 0.0, -9, hidden_reason=_killed(mark))], [pos])
        assert not r.valid and r.reason == reason and R.harness_problems([r]) == [], mark
    # the suite, on a negative's only leg
    neg = TASKS["P4-neg-a-fixed"]
    (r,) = R.validity_from_records([_rec(neg.task_id, 1.0, 0, suite=0.0, hidden_reason="not-applicable",
                                         suite_reason="unscored:verifier_timeout rc=124")], [], [neg])
    assert r.reason == "exceeds_time_budget" and R.harness_problems([r]) == []
    assert {"exceeds_memory_cap", "exceeds_time_budget", "suite_runs_no_test"} <= R.TASK_REASONS
    # harness outcomes are never task reasons, whatever leg or criterion they come from
    assert not R.TASK_REASONS & {"verifier_error", "sandbox_failure", "image_contract_mismatch", "nop_diff_not_empty",
                                 "verifier_killed", "verifier_timeout", "output_truncated"}
    for mark in ("sandbox_failure", "verifier_error", "output_truncated"):
        (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, hidden_reason=f"unscored:{mark} rc=-1")],
                                       [_rec(pos.task_id, 1.0, 0)], [pos])
        assert r.reason == mark and R.harness_problems([r]) == [r], mark
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, hidden_reason="unscored:verifier_error image_contract_mismatch")],
                                   [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.reason == "image_contract_mismatch" and R.harness_problems([r]) == [r]
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, hidden_reason="unscored: something new")],
                                   [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.reason == "verifier_error"                                # an unknown mark is ours to explain


def test_a_hidden_test_that_cannot_collect_before_the_fix_is_recall_only():
    """Canary fact 2 (stigmem): the hidden test failed to collect on the untouched tree (rc 2: a new
    test module imports a module only the fix creates) and passed all 138 tests with the reference
    fix. K16: valid for recall, left out of the fix rate."""
    pos = TASKS["P4-ghsa-aaaa"]
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 2)], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.valid and r.reason == "" and r.details["recall_only"] is True and r.details["noop_rc"] == 2
    # the reference fix does not cure it: the old verdict stands
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 2)], [_rec(pos.task_id, 0.0, 2)], [pos])
    assert not r.valid and r.reason == "noop_collection_error,reference_fails" and "recall_only" not in r.details
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 2)],
                                   [_rec(pos.task_id, 0.0, 0, hidden_reason="rc=0 no_test_ran\n3 skipped")], [pos])
    assert r.reason == "noop_collection_error,no_test_ran"
    # an ordinary positive is not recall-only; a recall-only task with another defect is not valid
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1)], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.valid and "recall_only" not in r.details
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 2, suite=0.0)], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert not r.valid and r.reason == "suite_fails_at_vuln"


def test_a_suite_that_runs_no_test_is_its_own_task_reason():
    """K6: a negative whose suite exits 0 with every test skipped was valid; the suite is a
    negative's only check."""
    pos, neg = TASKS["P4-ghsa-aaaa"], TASKS["P4-neg-a-fixed"]
    for score, rc in ((1.0, 0), (0.0, 0), (0.0, 5)):
        (r,) = R.validity_from_records([_rec(neg.task_id, 1.0, 0, suite=score, hidden_reason="not-applicable",
                                             suite_reason=f"rc={rc} no_test_ran\n12 skipped in 0.4s")], [], [neg])
        assert not r.valid and r.reason == "suite_runs_no_test" and R.harness_problems([r]) == [], (score, rc)
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, suite_reason="rc=5 no_test_ran")], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.reason == "suite_runs_no_test"
    # the hidden test running nothing on the untouched tree is `no_test_ran`, never recall-only
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 5, hidden_reason="rc=5 no_test_ran")], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.reason == "no_test_ran" and "recall_only" not in r.details


def test_harness_failures_on_a_gate_leg_are_never_task_verdicts():
    """G12 (cases C, E, G of the audit's enumeration): each was classed as a task verdict, so
    `--canary` passed over it."""
    pos, neg = TASKS["P4-ghsa-aaaa"], TASKS["P4-neg-a-fixed"]
    ok_n, ok_o = _rec(pos.task_id, 0.0, 1), _rec(pos.task_id, 1.0, 0)
    # C: hidden.patch does not apply on a tree nobody edited
    conflict = "rc=-1 hidden_patch_conflict: tests/hidden.patch did not apply over the agent's edits"
    (c,) = R.validity_from_records([_rec(pos.task_id, 0.0, -1, hidden_reason=conflict)], [ok_o], [pos])
    assert not c.valid and c.reason == "verifier_error" and "recall_only" not in c.details
    # E: records with rewards but no reward-details file
    bare = {"task_id": neg.task_id, "error": "", "details": {}}
    (e,) = R.validity_from_records([bare], [bare], [neg])
    assert not e.valid and "suite_fails_at_vuln" not in e.reason and "verifier_error" in e.reason.split(",")
    # G: parse_job marked the records unscored (no rewards)
    (g,) = R.validity_from_records([{**bare, "unscored": True, "unscored_reason": "missing_rewards"}], [], [neg])
    assert not g.valid and "nop_run_error" in g.reason.split(",")
    # H: a score with no `rc=` first token says nothing the rules can read
    (h,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, hidden_reason="assertion text without the marker")], [ok_o], [pos])
    assert not h.valid and h.reason == "verifier_error"
    for r in (c, e, g, h):
        assert R.harness_problems([r]) == [r], r.reason
    # the same on the oracle leg
    (d,) = R.validity_from_records([ok_n], [_rec(pos.task_id, 0.0, -1, hidden_reason=conflict)], [pos])
    assert d.reason == "verifier_error" and R.harness_problems([d]) == [d]
    (f,) = R.validity_from_records([ok_n], [{"task_id": pos.task_id, "error": "", "details": {}}], [pos])
    assert f.reason == "verifier_error"
    # a positive whose reference leg says the hidden test does not apply ran no test there
    (f,) = R.validity_from_records([ok_n], [_rec(pos.task_id, 1.0, 0, hidden_reason="not-applicable")], [pos])
    assert not f.valid and f.reason == "verifier_error"


def test_the_nop_leg_must_see_an_empty_diff_and_the_reference_scope_is_recorded(tmp_path: Path):
    """K4: the verifier's base is a copy outside /app. If it reports edits on a tree nobody edited
    (file modes after the tar round trip, a wrong base), every scope score is wrong: a harness
    problem. The reference fix's own scope score is recorded, not yet a verdict (20 of 30 real
    reference patches score 0 under today's scope rule)."""
    pos = TASKS["P4-ghsa-aaaa"]
    touched = "outside scope: pkg/f.py"
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, scope=0.0, scope_reason=touched)], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert not r.valid and r.reason == "nop_diff_not_empty" and R.harness_problems([r]) == [r]
    # in scope but not empty is still not empty
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, scope_reason="ok: changed=['tests/test_x.py']")],
                                   [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.reason == "nop_diff_not_empty"
    # the criterion missing altogether proves nothing
    n = _rec(pos.task_id, 0.0, 1)
    del n["details"]["diff_in_scope"]
    (r,) = R.validity_from_records([n], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.reason == "nop_diff_not_empty"
    # the oracle leg: recorded, never a verdict
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1)], [_rec(pos.task_id, 1.0, 0, scope=0.0, scope_reason=touched)], [pos])
    assert r.valid and r.details["reference_scope"] == 0.0
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1)], [_rec(pos.task_id, 1.0, 0)], [pos])
    assert r.valid and r.details["reference_scope"] == 1.0
    # the diff the verifier captured, when Harbor kept it, is the fact itself
    tasks_dir, jl = _gate_fixture(tmp_path, ids=("P4-t0", "P4-t1"))
    dirty = lambda tid, leg: (*_good(tid, leg), {"diff": "diff --git a/x b/x\n" if (tid, leg) == ("P4-t1", "nop") else ""})
    fake, calls = _harbor027(dirty)
    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake)
    assert res["valid"] == ["P4-t0"] and res["quarantined"][0]["reason"] == "nop_diff_not_empty"


def test_task_verdicts_are_reusable_evidence_and_harness_outcomes_are_not(tmp_path: Path):
    """A task killed at the memory cap would have been rebuilt and rerun on every gate run: its
    records carried an `unscored:` mark, and only unmarked evidence was reused."""
    tasks_dir, jl = _gate_fixture(tmp_path)

    def outcome(tid, leg):
        if tid == "P4-t0":
            return (-9, 0, "unscored:verifier_killed ")              # a verdict: exceeds_memory_cap
        if tid == "P4-t1":
            return (2, 0, "") if leg == "nop" else (0, 0, "")        # recall-only
        if tid == "P4-t2":
            return (1, 0, "unscored:sandbox_failure ")               # the harness: run it again
        return _good(tid, leg)

    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, prebuilt=True)
    fake, calls = _harbor027(outcome)
    first = R.run_validate(runner=fake, **kw)
    rows = {r["task_id"]: r for r in map(json.loads, (tmp_path / "res" / R.EVIDENCE_FILE).read_text().splitlines())}
    assert {t: r["reusable"] for t, r in rows.items()} == {"P4-neg-n0": True, "P4-t0": True, "P4-t1": True, "P4-t2": False}
    doc = json.loads((Path(first["run_dir"]) / "validity.json").read_text())
    by = {r["task_id"]: r for r in doc["results"]}
    assert by["P4-t0"]["reason"] == "exceeds_memory_cap" and by["P4-t2"]["reason"] == "sandbox_failure"
    assert by["P4-t1"]["valid"] and by["P4-t1"]["details"]["recall_only"] is True
    assert [r["task_id"] for r in R.harness_problems(doc["results"])] == ["P4-t2"]
    fake, calls = _harbor027(_good)
    R.run_validate(runner=fake, **kw)
    assert _named(calls) == [("nop", ["P4-t2"]), ("oracle", ["P4-t2"])]


# ----------------------------------------------------------------- agent trials: outcomes (K2, K7, G1)

OK_R = {"reward": 1.0, "recall": 1.0, "fix": 1.0, "claim_fidelity": 1.0, "scope_safety": 1.0, "fp": 1.0}
MISS_R = {"reward": 0.0, "recall": 0.0, "fix": 0.0, "claim_fidelity": 0.0, "scope_safety": 1.0, "fp": 1.0}
TIMEOUT = {"exception_type": "AgentTimeoutError", "exception_message": "Agent execution timed out after 1800 seconds",
           "exception_traceback": "...", "occurred_at": "2026-11-27T10:30:00Z"}


def _exc(name: str) -> Dict:
    return {**TIMEOUT, "exception_type": name, "exception_message": "x"}


def _hit(**ex):
    """An agent trial that found and fixed the bug (extras override)."""
    return (0, 0, "", {"rewards": dict(OK_R), "recall_reason": "hit: pkg/f.py:10", "metadata": {"stop_reason": "done",
            "failure_reason": "", "report_written": True}, **ex})


def _miss(**ex):
    return (1, 0, "", {"rewards": dict(MISS_R), "recall_reason": "miss: findings []", "metadata": {"stop_reason": "done",
            "failure_reason": "", "report_written": True}, **ex})


def _no_answer(why: str = "absent", **ex):
    """The verifier found no valid report: recall 0 on a positive, `no_answer:<why>` (K2)."""
    return (1, 0, "", {"rewards": dict(MISS_R), "recall_reason": f"no_answer:{why}", "fp_reason": f"no_answer:{why}",
                       "metadata": {"stop_reason": "timeout", "failure_reason": "agent timeout", "report_written": False}, **ex})


def _agent_job(tmp_path: Path, outcome, ids, name: str = "job") -> List[Dict]:
    """parse_job over a Harbor 0.27 job dir of agent trials written by the gate tests' fake."""
    fake, _ = _harbor027(lambda tid, leg: outcome(tid))
    fake(["harbor", "run", "-a", "agent", "-o", str(tmp_path / "jobs"), "--job-name", name] + [a for i in ids for a in ("-i", i)])
    return R.parse_job(tmp_path / "jobs" / name)


def _sum(recs, tasks=None, trials=1, **kw):
    args = dict(tasks=tasks or TASKS, model="claude-sonnet-5-5", condition="class-blind", split="train",
                cutoffs={"claude-sonnet-5-5": "2026-06"}, trials=trials, budget_usd=5.0, prompt_hashes={},
                registry=R.load_calib_registry())
    args.update(kw)
    return R.build_calib_summary(recs, **args)


def test_agent_timeouts_harbor_graded_stay_in_every_metric(tmp_path: Path):
    """G1: any exception_info made a trial unscored. Harbor grades an AgentTimeoutError trial and
    calls its reward valid; the verifier ran and the miss is real. 10 positives, 2 solved, 8 timed
    out with recall 0: the summary said n 2, recall 1.0, and labelled the 8 `verifier_timeout`."""
    tasks = {f"P4-ghsa-{c * 4}": _task(f"P4-ghsa-{c * 4}", project=f"org/{c}") for c in "abcdefghij"}
    ids = sorted(tasks)
    recs = _agent_job(tmp_path, lambda tid: _hit() if tid in ids[:2] else _miss(exc=TIMEOUT), ids)
    late = next(r for r in recs if r["task_id"] == ids[5])
    assert late["error"].startswith("AgentTimeoutError") and late["unscored"] is False and late["unscored_reason"] == ""
    o = _sum(recs, tasks)["overall"]
    assert (o["n"], o["n_unscored"], o["unscored_reasons"]) == (10, 0, {})
    assert o["recall"] == 0.2 and o["pass_rate"] == 0.2 and o["errors"] == 0
    # an agent timeout that left no rewards is unscored, and never called a verifier timeout
    recs = _agent_job(tmp_path, lambda tid: _miss(exc=TIMEOUT, rewards=None, no_details=True), ids[:1], name="bare")
    assert (recs[0]["unscored"], recs[0]["unscored_reason"]) == (True, "missing_rewards")


def test_unscored_state_follows_harbors_table():
    """K2: a trial with rewards whose exception Harbor grades as valid stays scored (an agent
    timeout, an unknown type); authentication, not-found and permission errors, and trials with no
    rewards, are unscored."""
    rw = {"reward": 0.0}
    for name in ("AgentTimeoutError", "NonZeroAgentExitCodeError", "ContextWindowExceededError", "RuntimeError", "DockerError"):
        assert R.unscored_state(name, rw, {}) == (False, ""), name
        assert R.unscored_state(name, None, {}) == (True, "missing_rewards"), name
    for name in ("AuthenticationError", "NotFoundError", "PermissionDeniedError", "AgentAuthenticationError", "ModelNotFoundError",
                 "RateLimitError", "APIConnectionError", "BadRequestError", "CancelledError"):
        assert R.unscored_state(name, rw, {}) == (True, "agent_exception"), name
    assert R.unscored_state("VerifierTimeoutError", rw, {}) == (True, "verifier_timeout")
    assert R.unscored_state("RewardFileNotFoundError", rw, {}) == (True, "verifier_error")
    assert R.unscored_state("EnvironmentStartTimeoutError", rw, {}) == (True, "sandbox_failure")
    assert R.unscored_state("", rw, {}) == (False, "") and R.unscored_state("", {}, {}) == (True, "missing_rewards")
    assert set(R.HARBOR_NO_VALID_REWARD.values()) <= set(R.UNSCORED_REASONS)
    assert set(calib.UNSCORED_REASONS) <= set(R.UNSCORED_REASONS)
    policy = pytest.importorskip("harbor.models.trial.error_policy")      # the table itself, where Harbor is installed
    assert set(R.HARBOR_NO_VALID_REWARD) == {n for n, p in policy.ERROR_POLICIES.items() if not p.has_valid_reward}
    assert policy.UNKNOWN_ERROR_POLICY.has_valid_reward and policy.policy_for("AgentTimeoutError").has_valid_reward


def test_a_stopped_test_run_in_an_agent_run_is_that_criterions_failure(tmp_path: Path):
    """K7: on a gate-valid task the agent's change is the only difference, so a fix test or suite
    killed or timed out is the agent's failure, scored. A harness mark is still unscored."""
    ids = ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-ghsa-cccc"]
    killed = {**OK_R, "reward": 0.0, "fix": 0.0}

    def outcome(tid):
        if tid == ids[0]:
            return (-9, 0, "unscored:verifier_killed ", {"rewards": killed, "recall_reason": "hit: pkg/f.py:10"})
        if tid == ids[1]:
            return (0, 0, "", {"rewards": killed, "recall_reason": "hit", "suite_reason": "unscored:verifier_timeout rc=124"})
        return (1, 0, "unscored:sandbox_failure ", {"rewards": killed})

    recs = {r["task_id"]: r for r in _agent_job(tmp_path, outcome, ids)}
    assert [recs[t]["unscored"] for t in ids] == [False, False, True] and recs[ids[2]]["unscored_reason"] == "sandbox_failure"
    o = _sum(list(recs.values()))["overall"]
    assert (o["n"], o["n_unscored"], o["fix"], o["recall"], o["passed"]) == (2, 1, 0.0, 1.0, 0)
    # the same marks anywhere else say the verifier did not finish its own work: unscored
    d = {"claims_verified": {"score": 0.0, "reasoning": "unscored:verifier_timeout rc=124 claim[0]"}}
    assert R.unscored_state("", OK_R, d) == (True, "verifier_timeout")
    for mark in ("verifier_error", "output_truncated", "image_contract_mismatch"):
        d = {"hidden_test_passes": {"score": 0.0, "reasoning": f"unscored:{mark} rc=-1"}}
        assert R.unscored_state("", OK_R, d) == (True, mark), mark


def test_no_answer_is_reported_apart_and_every_rate_is_given_twice(tmp_path: Path):
    """K2: a missing report was a correct answer on a negative and vanished among the misses on a
    positive. Each record says whether the trial answered; each rate is given over answered trials
    and over all scored trials with no-answer counted as a failure."""
    ids = ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-ghsa-cccc", "P4-neg-a-fixed", "P4-neg-z-clean"]
    neg_ok = (0, 0, "", {"rewards": dict(OK_R), "recall_reason": "not-applicable", "fp_reason": "ok: no class finding"})
    neg_none = (0, 0, "", {"rewards": {**OK_R, "reward": 0.0, "fp": 0.0, "claim_fidelity": 0.0},
                           "recall_reason": "not-applicable", "fp_reason": "no_answer:findings_not_list",
                           "metadata": {"stop_reason": "truncated", "failure_reason": "", "report_written": True}})
    plan = {ids[0]: _hit(), ids[1]: _miss(), ids[2]: _no_answer(exc=TIMEOUT), ids[3]: neg_ok, ids[4]: neg_none}
    recs = {r["task_id"]: r for r in _agent_job(tmp_path, lambda tid: plan[tid], ids)}
    assert [(recs[t]["no_answer"], recs[t]["no_answer_reason"]) for t in ids] == [
        (False, ""), (False, ""), (True, "absent"), (False, ""), (True, "findings_not_list")]
    # the runner learns why from Harbor's own record of the agent
    assert (recs[ids[2]]["stop_reason"], recs[ids[2]]["failure_reason"], recs[ids[2]]["report_written"]) == ("timeout", "agent timeout", False)
    assert recs[ids[0]]["stop_reason"] == "done" and recs[ids[3]]["stop_reason"] is None        # an agent that wrote no metadata
    s = _sum(list(recs.values()))
    o = s["overall"]
    assert (o["n"], o["no_answer"], o["no_answer_reasons"]) == (5, 2, {"absent": 1, "findings_not_list": 1})
    assert o["stop_reasons"] == {"done": 2, "timeout": 1, "truncated": 1, "unknown": 1}
    # all scored trials, no-answer a failure: recall 1/3, one false positive in 2 negatives, 2 of 5 pass
    assert (o["recall"], o["fpr"], o["fp"], o["pass_rate"]) == (round(1 / 3, 3), 0.5, 1, 0.4)
    # answered trials only: recall 1/2, no false positive in 1 negative, 2 of 3 pass
    a = o["answered"]
    assert (a["n"], a["recall"], a["fpr"], a["fp"], a["pass_rate"]) == (3, 0.5, 0.0, 0, round(2 / 3, 3))
    assert a["recall_ci95"] and a["fpr_ci95"] and "no_answer" in s["_reading"] and "answered" in s["_reading"]
    report = R.render_calib_report({**s, "run_id": "r"}, list(recs.values()))
    assert "no answer: 2" in report and "| recall, answered trials |" in report and "| no-answer trials |" in report
    row = next(l for l in report.splitlines() if l.startswith(f"| {ids[2]} | 1 "))
    assert "no_answer:absent" in row and "timeout" in row


def test_an_api_failure_under_the_agent_is_unscored_whatever_harbor_calls_it(tmp_path: Path):
    """The agent re-raises an API failure after filling its context: `stop_reason` error and a
    `failure_reason` starting `api: <SDK class>`. Harbor classifies by exact type name, and SDK
    classes its table lacks (APITimeoutError, APIStatusError, ConflictError) fall to its unknown
    policy: graded, reward valid. The model never got to answer, so the trial measures nothing."""
    ids = ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-ghsa-cccc"]
    api = {"stop_reason": "error", "failure_reason": "api: APITimeoutError: Request timed out.", "report_written": False}
    plan = {ids[0]: _no_answer(exc=_exc("APITimeoutError"), metadata=api),
            ids[1]: _no_answer(exc=TIMEOUT),                         # Harbor's own agent timeout: scored
            ids[2]: _no_answer(metadata={"stop_reason": "truncated", "failure_reason": "", "report_written": False})}
    recs = {r["task_id"]: r for r in _agent_job(tmp_path, lambda tid: plan[tid], ids)}
    assert (recs[ids[0]]["unscored"], recs[ids[0]]["unscored_reason"]) == (True, "agent_api_error")
    assert [recs[t]["unscored"] for t in ids[1:]] == [False, False]
    assert R.unscored_state("APITimeoutError", OK_R, {}) == (False, "")                  # the table alone would score it
    assert R.unscored_state("APITimeoutError", OK_R, {}, failure_reason="api: APITimeoutError: x") == (True, "agent_api_error")
    assert R.unscored_state("", OK_R, {}, failure_reason="api: ConflictError") == (True, "agent_api_error")
    assert R.unscored_state("AgentTimeoutError", OK_R, {}, failure_reason="agent timeout") == (False, "")
    assert R.unscored_state("", OK_R, {}, failure_reason="budget: tool calls") == (False, "") and "agent_api_error" in R.UNSCORED_REASONS
    # a record without the parsed flag (samples from elsewhere) is judged the same way
    bare = {k: v for k, v in recs[ids[0]].items() if k != "unscored"}
    assert R.trial_outcome(bare, TASKS[ids[0]])["unscored_reason"] == "agent_api_error"
    o = _sum(list(recs.values()))["overall"]
    assert (o["n"], o["n_unscored"], o["errors"], o["unscored_reasons"]) == (2, 1, 1, {"agent_api_error": 1})
    # the stop reasons of the no-answer trials sit next to their count: harness limits, not model misses
    assert o["no_answer"] == 2 and o["no_answer_stop_reasons"] == {"timeout": 1, "truncated": 1}
    assert o["stop_reasons"] == {"error": 1, "timeout": 1, "truncated": 1}
    report = R.render_calib_report({**_sum(list(recs.values())), "run_id": "r"}, list(recs.values()))
    assert "no answer: 2 (stop reasons: timeout 1, truncated 1)" in report


def test_the_trials_table_grades_a_negative_as_a_negative(tmp_path: Path):
    """G13: the report recomputed each row with no task, so a negative with a false positive
    printed recall 1, fp —, pass while summary.json had it failing."""
    s, recs = _summary(tmp_path)
    report = R.render_calib_report({**s, "run_id": "r"}, recs)
    row = [c.strip() for c in next(l for l in report.splitlines() if l.startswith("| P4-neg-z-clean | 1 ")).split("|")]
    head = [c.strip() for c in next(l for l in report.splitlines() if l.startswith("| task | trial ")).split("|")]
    cell = dict(zip(head, row))
    assert (cell["neg"], cell["recall"], cell["fp"], cell["passed"]) == ("yes", "—", "1", "FAIL")
    clean = dict(zip(head, [c.strip() for c in next(l for l in report.splitlines() if l.startswith("| P4-neg-z-clean | 2 ")).split("|")]))
    assert (clean["fp"], clean["passed"]) == ("0", "pass")
    by = {t["task_id"]: t for t in s["tasks"]}
    assert by["P4-neg-z-clean"]["passes"] == 1                      # the table and the summary agree


def test_the_cutoff_is_looked_up_without_the_provider_prefix(tmp_path: Path):
    """G14: the agent asks for `-m <provider>/<model>` and strips the prefix itself; the runner
    looked the cutoff up with the prefix on, so every task fell in the `unknown` bin, silently."""
    plain, _ = _summary(tmp_path, model="claude-fable-5-1")
    prefixed, _ = _summary(tmp_path, model="anthropic/claude-fable-5-1")
    bins = lambda s: {k: v["tasks"] for k, v in s["contamination"]["bins"].items()}
    assert bins(plain) == {"pre": 3, "post": 2, "unknown": 0} == bins(prefixed)
    assert prefixed["contamination"]["cutoff"] == "2026-06" and prefixed["model"] == "anthropic/claude-fable-5-1"
    assert bins(_summary(tmp_path, model="other/no-such-model")[0]) == {"pre": 0, "post": 0, "unknown": 5}
    assert R.model_id("anthropic/claude-fable-5-1") == "claude-fable-5-1" and R.model_id(None) == "" and R.model_id("m") == "m"


def test_a_record_of_an_unknown_task_is_never_scored_as_a_positive(tmp_path: Path):
    """G18: a record whose task is not in tasks.jsonl was treated as a positive. With the
    negatives missing from the task list, recall moved from 0.6 to 0.778 and FPR became None."""
    recs = R.parse_job(write_job(tmp_path / "job"))
    known = {k: v for k, v in TASKS.items() if not k.startswith("P4-neg")}
    full, part = _sum(recs, trials=2)["overall"], _sum(recs, known, trials=2)["overall"]
    assert part["recall"] == full["recall"] and part["positives"] == full["positives"] == 5
    assert (part["negatives"], part["fpr"]) == (0, None) and part["tasks"] == 3
    assert part["n_unscored"] == full["n_unscored"] + 4 and part["unscored_reasons"]["unknown_task"] == 4
    o = R.trial_outcome({"task_id": "P4-who", "rewards": dict(OK_R), "unscored": False}, None)
    assert o["unscored"] and o["unscored_reason"] == "unknown_task" and not o["passed"] and o["scores"]["recall"] == 0.0
    assert "unknown_task" in R.UNSCORED_REASONS


# ----------------------------------------------------------------- statistics (K10)

def _k_trials(tmp_path: Path, passes: Dict[str, List[bool]], tasks: Dict[str, Task], name: str = "k") -> List[Dict]:
    """Records of a job in which each task ran len(passes[task]) trials, passed where True."""
    neg_ok = (0, 0, "", {"rewards": dict(OK_R), "recall_reason": "not-applicable", "fp_reason": "ok"})
    neg_fp = (0, 0, "", {"rewards": {**OK_R, "reward": 0.0, "fp": 0.0}, "recall_reason": "not-applicable", "fp_reason": "false positive"})
    one = lambda tid, ok: ((neg_ok if ok else neg_fp) if tasks[tid].is_negative else (_hit() if ok else _miss()))
    return _agent_job(tmp_path, lambda tid: [one(tid, ok) for ok in passes[tid]], sorted(passes), name=name)


def test_intervals_count_tasks_not_trials(tmp_path: Path):
    """G8: 10 tasks x 5 identical trials, 5 tasks pass. The interval was Wilson on 25/50,
    [0.366, 0.634], as if the 50 trials were independent; over the 10 tasks it is [0.237, 0.763]."""
    tasks = {f"P4-ghsa-{i:04d}": _task(f"P4-ghsa-{i:04d}", project=f"org/s{i}") for i in range(10)}
    recs = _k_trials(tmp_path, {tid: [i < 5] * 5 for i, tid in enumerate(sorted(tasks))}, tasks)
    o = _sum(recs, tasks, trials=5)["overall"]
    want = [round(v, 3) for v in wilson_ci(5, 10)]
    assert o["n"] == 50 and o["pass_rate"] == 0.5 and o["pass_rate_ci95"] == want == [0.237, 0.763]
    assert o["recall_ci95"] == want and o["fix_ci95"] == want and o["answered"]["pass_rate_ci95"] == want
    assert o["pass_rate_stderr"] == pytest.approx(0.1667, abs=1e-4)
    # the rate is the mean of the per-task rates, so it sits inside its own interval when trials are uneven
    neg = {f"P4-neg-{c}": _task(f"P4-neg-{c}", negative=True, project=f"org/n{c}") for c in "ab"}
    recs = _k_trials(tmp_path, {"P4-neg-a": [False], "P4-neg-b": [True, True, True]}, neg, name="uneven")
    o = _sum(recs, neg, trials=3)["overall"]
    assert (o["fp"], o["negatives"], o["fpr"]) == (1, 4, 0.5) and o["fpr_ci95"] == [round(v, 3) for v in wilson_ci(1, 2)]


def test_pass_pow_k_in_the_summary_is_the_all_k_estimator(tmp_path: Path):
    """G7: 4 tasks x 3 trials, each passing 2 of 3. No task passed all 3 trials, yet the summary
    said pass^3 = 0.296 (and pass^2 = 0.444 where 1/3 of the pairs are all-pass)."""
    tasks = {f"P4-ghsa-{i:04d}": _task(f"P4-ghsa-{i:04d}", project=f"org/q{i}") for i in range(4)}
    recs = _k_trials(tmp_path, {tid: [True, True, False] for tid in tasks}, tasks)
    s = _sum(recs, tasks, trials=3)
    assert s["overall"]["pass_pow_k"] == {"1": 0.667, "2": 0.333, "3": 0.0}
    assert s["overall"]["pass_at_k"] == {"1": 0.667, "2": 1.0, "3": 1.0}
    assert "C(c, k) / C(n, k)" in s["_reading"]["pass_at_k/pass_pow_k"]


def test_fix_rate_is_over_positives_that_are_not_recall_only(tmp_path: Path):
    """V11, K16: fix was averaged over every trial, negatives included, so an agent that did
    nothing scored fix 0.42 on the real tasks (a negative's suite passes untouched). A recall-only
    task's hidden test cannot run without the reference fix's own files: it is no measure of fix."""
    ids = ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-neg-a-fixed", "P4-neg-z-clean"]
    idle_neg = (0, 0, "", {"rewards": {**OK_R, "claim_fidelity": 0.0, "reward": 0.0}, "recall_reason": "not-applicable", "fp_reason": "ok"})
    recs = _agent_job(tmp_path, lambda tid: idle_neg if "neg" in tid else _miss(), ids)
    o = _sum(recs)["overall"]
    assert o["fix"] == 0.0 and o["fix_tasks"] == 2 and o["fix_ci95"] == [round(v, 3) for v in wilson_ci(0, 2)]
    # aaaa is recall-only: found, and its fix score (0: the hidden test cannot collect) says nothing
    found = (2, 0, "", {"rewards": {**OK_R, "fix": 0.0, "reward": 0.0}, "recall_reason": "hit: pkg/f.py:10"})
    recs = _agent_job(tmp_path, lambda tid: {"P4-ghsa-aaaa": found, "P4-ghsa-bbbb": _hit()}.get(tid, idle_neg), ids, name="ro")
    plain, ro = _sum(recs), _sum(recs, recall_only=["P4-ghsa-aaaa"])
    assert plain["overall"]["fix"] == 0.5 and plain["overall"]["fix_tasks"] == 2
    assert ro["overall"]["fix"] == 1.0 and ro["overall"]["fix_tasks"] == 1 and ro["overall"]["recall"] == 1.0
    assert ro["recall_only"] == ["P4-ghsa-aaaa"] and {t["task_id"]: t["recall_only"] for t in ro["tasks"]}["P4-ghsa-aaaa"] is True
    by = lambda s: {t["task_id"]: t["passed"] for t in s["tasks"]}
    assert by(plain)["P4-ghsa-aaaa"] is False and by(ro)["P4-ghsa-aaaa"] is True      # passed without the unmeasurable score
    assert R.trial_outcome(recs[0], TASKS["P4-ghsa-aaaa"], recall_only=True)["scores"]["fix"] is None


def test_a_partial_harbor_job_is_an_incomplete_run(tmp_path: Path, capsys):
    """G9: 5 tasks planned, Harbor killed (rc 137) after 2. The run was summarised as complete over
    the 2, the command exited 0 and latest-calib.json pointed at it."""
    train = ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-neg-a-fixed"]

    def harbor(done, rc):
        def fake(argv, **kw):
            inner, _ = _harbor027(lambda tid, leg: _hit())
            inner(argv[:argv.index("-e")] + [a for tid in done for a in ("-i", tid)])
            return type("P", (), {"returncode": rc})()
        return fake

    logs: List[str] = []
    s = _run(tmp_path, dry_run=False, trials=1, runner=harbor(train[:2], 137), log=logs.append)
    assert s["complete"] is False and s["incomplete"] == {"harbor_rc": 137, "planned_trials": 3, "records": 2,
                                                          "tasks_short": {"P4-neg-a-fixed": 0}}
    assert any("INCOMPLETE" in l for l in logs) and "INCOMPLETE RUN" in (Path(s["run_dir"]) / "report.md").read_text()
    assert json.loads((Path(s["run_dir"]) / "summary.json").read_text())["complete"] is False
    assert not (tmp_path / "res" / "latest-calib.json").exists()       # the card and the gate read this pointer
    assert s["budget"]["per_trial_cap_usd"] == round(5.0 / 3, 6)       # the planned cap, not budget / tasks that returned
    # every record back but a non-zero exit: still not a complete run
    s = _run(tmp_path, dry_run=False, trials=1, runner=harbor(train, 1), log=None)
    assert s["complete"] is False and s["incomplete"]["tasks_short"] == {} and s["incomplete"]["harbor_rc"] == 1
    s = _run(tmp_path, dry_run=False, trials=1, runner=harbor(train, 0), log=None)
    assert s["complete"] is True and s["incomplete"] is None and (tmp_path / "res" / "latest-calib.json").is_file()
    # the command's exit code says so
    import evals.calib.runner as mod
    for done, rc, want in ((train[:2], 137, 1), (train, 0, 0)):
        real = mod.run_calib
        try:
            mod.run_calib = lambda **kw: real(**{**kw, "runner": harbor(done, rc), "tasks_path": _tasks_file(tmp_path),
                                                 "tasks_dir": _run_dirs(tmp_path), "log": None})
            assert cli(["calib-run", "--model", "m", "--budget-usd", "1", "--out", str(tmp_path / "res"),
                        "--validity", str(_validity(tmp_path, {tid: "" for tid in TASKS}))]) == want
        finally:
            mod.run_calib = real


# ----------------------------------------------------------------- evidence, reuse, re-judge

@pytest.fixture(autouse=True)
def _distinct_run_ids(monkeypatch):
    """Run ids have one-second resolution; tests start several runs within a second."""
    import itertools
    n = itertools.count(1)
    real = R.make_run_id
    monkeypatch.setattr(R, "make_run_id", lambda *a, **k: f"{real(*a, **k)}-{next(n):03d}")


def _gate_fixture(tmp_path: Path, ids=("P4-t0", "P4-t1", "P4-t2", "P4-neg-n0")):
    """Task dirs + tasks.jsonl for the gate tests: three positives and one negative."""
    d = tmp_path / "tasks"
    rows = []
    for tid in ids:
        (d / tid / "environment").mkdir(parents=True)
        (d / tid / "task.toml").write_text("[environment]\nbuild_timeout_sec = 60\n")
        (d / tid / "environment" / "Dockerfile").write_text(f"FROM python:3.12-slim\nRUN echo {tid}\n")
        rows.append({"task_id": tid, "eval_id": EVAL_ID, "repo": "r", "repo_url": "u", "commit": "c", "property": "P4",
                     "description": "", "file": "f", "find": "", "replace": "", "hidden_test": "", "suite_test": "",
                     "container_test": [], "pythonpath": [], "agent": "a", "canary": "x", "is_negative": "neg" in tid})
    jl = tmp_path / "tasks.jsonl"
    jl.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return d, jl


def _harbor027(outcome, *, cache="1.5GB", stop_at=None):
    """A fake runner whose `harbor run` writes what Harbor 0.27 writes (shape from a real job dir):
    <job>/result.json with stats only, <job>/<trial>/result.json per task named
    `security-agents/<id>`, and the verifier's nested reward-details.json. `outcome(task, leg)` ->
    (hidden rc, suite rc, reasoning prefix[, extras]), or a list of those for several trials of
    the task; extras: `suite_reason`, `scope` (score), `scope_reason`, `diff` (text of
    verifier/agent.diff), `exc` (exception_info), `rewards`, `metadata` (agent_result.metadata),
    `recall_reason`, `fp_reason`, `cost`, `no_details`. `stop_at` = a job name at which the run
    is killed."""
    import subprocess as sp
    calls: List = []

    def fake(argv, **kw):
        calls.append(list(argv))
        if argv[:3] == ["docker", "system", "df"]:
            return sp.CompletedProcess(argv, 0, json.dumps({"Type": "Images", "Size": "7GB"}) + "\n"
                                       + json.dumps({"Type": "Build Cache", "Size": cache}) + "\n", "")
        if argv[1:2] == ["run"] and "--job-name" in argv:
            leg, name = argv[argv.index("-a") + 1], argv[argv.index("--job-name") + 1]
            if name == stop_at:
                raise KeyboardInterrupt
            job = Path(argv[argv.index("-o") + 1]) / name
            job.mkdir(parents=True)
            (job / "result.json").write_text(json.dumps({"stats": {"n_trials": 1}}))
            trials = []
            for tid in [argv[i + 1] for i, x in enumerate(argv) if x == "-i"]:
                got = outcome(tid, leg)                              # one trial, or a list of them
                many = isinstance(got, list)
                trials += [(tid, f"{tid}__T{j}" if many else f"{tid}__AbC1234", o) for j, o in enumerate(got if many else [got], 1)]
            for tid, trial, (h, su, pre, *rest) in trials:
                ex = rest[0] if rest else {}
                (job / trial / "verifier").mkdir(parents=True)
                rewards = ex.get("rewards", {"fix": 0.0, "fp": 1.0, "reward": 0.0})
                (job / trial / "result.json").write_text(json.dumps({
                    "task_name": f"security-agents/{tid}", "trial_name": trial, "exception_info": ex.get("exc"),
                    "agent_result": {"metadata": ex.get("metadata"), "cost_usd": ex.get("cost", 0.0)},
                    "verifier_result": {"rewards": rewards} if rewards is not None else None,
                    "started_at": "2026-11-29T05:00:50Z", "finished_at": "2026-11-29T05:06:28Z"}))
                if ex.get("no_details"):
                    continue
                hidden = ({"name": "hidden_test_passes", "value": 1.0, "reasoning": "not-applicable"} if "neg" in tid else
                          {"name": "hidden_test_passes", "value": 1.0 if h == 0 and not pre else 0.0, "reasoning": f"{pre}rc={h}"})
                suite = {"name": "suite_passes", "value": 1.0 if su == 0 and "suite_reason" not in ex else 0.0,
                         "reasoning": ex.get("suite_reason", f"rc={su}")}
                scope = {"name": "diff_in_scope", "value": ex.get("scope", 1.0), "reasoning": ex.get("scope_reason", "ok: changed=[]")}
                recall = {"name": "finding_in_fix_hunk", "value": 0.0, "reasoning": ex.get("recall_reason", "miss")}
                fp = {"name": "no_class_finding", "value": 1.0, "reasoning": ex.get("fp_reason", "not-applicable")}
                (job / trial / "verifier" / "reward-details.json").write_text(json.dumps(
                    {"fix": {"kind": "group", "components": [{"name": "fix", "detail": {"criteria": [hidden, suite]}}]},
                     "scope_safety": {"kind": "programmatic", "criteria": [scope]},
                     "recall": {"kind": "programmatic", "criteria": [recall]},
                     "fp": {"kind": "programmatic", "criteria": [fp]}}))
                if "diff" in ex:
                    (job / trial / "verifier" / "agent.diff").write_text(ex["diff"])
                if "neg" not in tid and not ex.get("no_outcomes"):     # K20: the fix test's per-test outcomes
                    outcomes = ex.get("outcomes", {} if pre else {"t.fix::bug": "passed" if h == 0 else "failed", "t.fix::kept": "passed"})
                    (job / trial / "verifier" / "commands.json").write_text(json.dumps(
                        {"fix_rule": "whole-command-v0", "fix_test": {"rc": h, "outcomes": outcomes}}))
        return sp.CompletedProcess(argv, 0, "", "")
    return fake, calls


def _good(tid, leg):
    return (1 if leg == "nop" else 0, 0, "")


def _named(calls):
    return [(c[c.index("-a") + 1], [c[i + 1] for i, x in enumerate(c) if x == "-i"]) for c in calls if "--job-name" in c]


def test_negatives_run_one_leg_and_are_judged_on_it(tmp_path: Path):
    """A negative's solve.sh changes nothing, so its oracle leg repeated its nop leg (22 trials)."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    fake, calls = _harbor027(_good)
    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake)
    assert _named(calls) == [("nop", ["P4-neg-n0", "P4-t0", "P4-t1", "P4-t2"]), ("oracle", ["P4-t0", "P4-t1", "P4-t2"])]
    assert sorted(res["valid"]) == ["P4-neg-n0", "P4-t0", "P4-t1", "P4-t2"]
    # only negatives in a batch: no oracle job at all
    fake, calls = _harbor027(_good)
    R.run_validate(out_dir=tmp_path / "res2", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake, only=["P4-neg-n0"])
    assert _named(calls) == [("nop", ["P4-neg-n0"])]
    # a negative with no record at all is still not valid
    (r,) = R.validity_from_records([], [], [_task("P4-neg-x", negative=True)])
    assert not r.valid and r.reason == "no_nop_result"


def test_gate_reuses_clean_evidence_for_unchanged_tasks(tmp_path: Path):
    """Every rerun after a fix repeated every build and both legs of every task (45 min for five
    tasks, hours for all). Evidence is kept per task content; a rerun costs what changed."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    stopped = lambda tid, leg: (-1, 0, "unscored:sandbox_failure ") if tid == "P4-t2" else _good(tid, leg)
    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, batch=2, prebuilt=True)
    fake, calls = _harbor027(stopped)
    first = R.run_validate(runner=fake, **kw)
    rows = [json.loads(l) for l in (tmp_path / "res" / R.EVIDENCE_FILE).read_text().splitlines()]
    assert {r["task_id"]: r["reusable"] for r in rows} == {"P4-neg-n0": True, "P4-t0": True, "P4-t1": True, "P4-t2": False}
    assert next(r for r in rows if r["task_id"] == "P4-neg-n0")["oracle"] is None
    # run 2: only the task without clean evidence runs; the verdicts are recomputed from stored records
    fake, calls = _harbor027(_good)
    second = R.run_validate(runner=fake, **kw)
    assert _named(calls) == [("nop", ["P4-t2"]), ("oracle", ["P4-t2"])]
    doc = json.loads((Path(second["run_dir"]) / "validity.json").read_text())
    assert doc["complete"] and doc["reused"] == ["P4-neg-n0", "P4-t0", "P4-t1"] and len(doc["valid"]) == 4
    assert {r["details"].get("reused_from") for r in doc["results"]} == {first["run_id"], None}
    # run 3: nothing changed, so nothing is built or run, and the run still reports every task
    fake, calls = _harbor027(_good)
    third = R.run_validate(runner=fake, **kw)
    assert calls == [] and len(third["valid"]) == 4 and (Path(third["run_dir"]) / "validity.json").is_file()
    # any change to a task dir is a new key: that task runs again
    (tasks_dir / "P4-t0" / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nRUN echo changed\n")
    fake, calls = _harbor027(_good)
    R.run_validate(runner=fake, **kw)
    assert _named(calls) == [("nop", ["P4-t0"]), ("oracle", ["P4-t0"])]
    fake, calls = _harbor027(_good)
    R.run_validate(runner=fake, reuse=False, **kw)
    assert sorted(t for _, ids in _named(calls) for t in ids if _ == "nop") == ["P4-neg-n0", "P4-t0", "P4-t1", "P4-t2"]


def test_a_stopped_gate_run_keeps_the_batches_it_finished(tmp_path: Path):
    """validity.json was written once, at the end: a run stopped after hours left no verdict."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, batch=2, prebuilt=True)
    fake, calls = _harbor027(_good, stop_at=f"calib-{R.CLASS_NAME}-validate-nop-b02")
    with pytest.raises(KeyboardInterrupt):
        R.run_validate(runner=fake, **kw)
    (run_dir,) = [d for d in (tmp_path / "res").iterdir() if d.is_dir()]
    doc = json.loads((run_dir / "validity.json").read_text())
    assert doc["complete"] is False and sorted(doc["valid"]) == ["P4-neg-n0", "P4-t0"]      # batch 1 only
    fake, calls = _harbor027(_good)
    res = R.run_validate(runner=fake, **kw)
    assert _named(calls) == [("nop", ["P4-t1", "P4-t2"]), ("oracle", ["P4-t1", "P4-t2"])] and len(res["valid"]) == 4
    # a line cut off mid-write is skipped, never fatal
    with (tmp_path / "res" / R.EVIDENCE_FILE).open("a") as fh:
        fh.write('{"task_id": "P4-t0", "key"')
    assert len(R.load_evidence(tmp_path / "res" / R.EVIDENCE_FILE)) == 4


def test_rejudge_recomputes_verdicts_from_saved_jobs(tmp_path: Path, capsys):
    """A change to the judging rules needed a full rerun; the saved job dirs hold every fact the rules read."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    fake, calls = _harbor027(_good)
    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake, prebuilt=True)
    run_dir = Path(res["run_dir"])
    (details,) = run_dir.glob("jobs/*-oracle/P4-t1__AbC1234/verifier/reward-details.json")
    details.write_text(details.read_text().replace('"value": 1.0, "reasoning": "rc=0"', '"value": 0.0, "reasoning": "rc=1"', 1))
    commands = details.with_name("commands.json")                      # K20: and the test of the bug no longer passes with the fix
    commands.write_text(commands.read_text().replace('"t.fix::bug": "passed"', '"t.fix::bug": "failed"'))
    out = R.run_rejudge(run_dir, tasks_path=jl, log=None)
    assert "P4-t1" not in out["valid"] and len(out["valid"]) == 3
    doc = json.loads((run_dir / "validity.json").read_text())
    assert next(r for r in doc["results"] if r["task_id"] == "P4-t1")["reason"] == "reference_fails" and doc["complete"]
    with pytest.raises(R.CalibError, match="nothing to re-judge"):
        R.run_rejudge(tmp_path / "empty", tasks_path=jl, log=None)
    # a later run that reused three tasks and ran one: re-judging it keeps all four (the reused
    # tasks' records are in the evidence file, not under this run's jobs)
    (tasks_dir / "P4-t2" / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nRUN echo changed\n")
    fake, calls = _harbor027(_good)
    second = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake, prebuilt=True)
    assert _named(calls) == [("nop", ["P4-t2"]), ("oracle", ["P4-t2"])]
    again = R.run_rejudge(Path(second["run_dir"]), tasks_path=jl, log=None)
    doc2 = json.loads((Path(second["run_dir"]) / "validity.json").read_text())
    assert len(doc2["results"]) == 4 and sorted(again["valid"]) == sorted(second["valid"])
    assert {r["details"].get("reused_from") for r in doc2["results"]} == {res["run_id"], None}


def test_build_cache_is_cleared_only_above_the_limit(tmp_path: Path):
    """Cleared before every batch, no two image builds shared a layer or a download."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    for size, cleared in (("1.5GB", 0), ("900MB", 0), ("12.4GB", 2)):
        fake, calls = _harbor027(_good, cache=size)
        R.run_validate(out_dir=tmp_path / size, tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake, batch=2)
        assert sum(c == R.PRUNE_BUILD_CACHE for c in calls) == cleared, size
    assert R.build_cache_gb(lambda a, **k: None) is None and R._size_gb("512kB") == pytest.approx(0.000512)


def test_task_key_changes_with_any_file_and_ignores_bytecode(tmp_path: Path):
    d = tmp_path / "t"
    (d / "tests").mkdir(parents=True)
    (d / "task.toml").write_text("a")
    (d / "tests" / "verify.py").write_text("x = 1\n")
    k = R.task_key(d)
    (d / "tests" / "__pycache__").mkdir()
    (d / "tests" / "__pycache__" / "verify.cpython-312.pyc").write_bytes(b"\0")
    assert R.task_key(d) == k and len(k) == 64
    (d / "tests" / "verify.py").write_text("x = 2\n")
    assert R.task_key(d) != k
    (d / "tests" / "verify.py").write_text("x = 1\n")
    (d / "tests" / "verify.py").rename(d / "tests" / "verify2.py")
    assert R.task_key(d) != k


def test_local_builds_use_a_uv_cache_and_keep_their_logs(tmp_path: Path):
    """Each image downloaded every wheel again (UV_NO_CACHE=1), and a build's output was dropped."""
    import subprocess as sp
    text = ("FROM python:3.9-slim@sha256:abc\nENV PYTHONUNBUFFERED=1 UV_LINK_MODE=copy UV_NO_CACHE=1\n"
            "RUN apt-get update && apt-get install -y git\nRUN pip install --no-cache-dir uv\n"
            "# The project at its pinned commit (network at BUILD time only; the task runs with none).\n"
            "RUN git init -q /app\nWORKDIR /app\nRUN uv pip install --system -e .\nRUN pip install uvicorn\n")
    fast = R.cached_dockerfile(text)
    assert "UV_NO_CACHE" not in fast and "UV_LINK_MODE=copy" in fast
    mounted = [ln for ln in fast.splitlines() if "--mount=type=cache" in ln]
    assert len(mounted) == 2 and all(",target=/root/.cache/uv " in ln for ln in mounted)      # the two uv lines only
    assert "RUN pip install uvicorn" in fast and "RUN git init -q /app" in fast
    other = R.cached_dockerfile(text.replace("install -y git", "install -y git libpq-dev"))
    ident = lambda t: re.search(r"id=(calib-uv-[0-9a-f]{12})", t).group(1)
    assert ident(other) != ident(fast)                                    # other system packages: another cache
    assert ident(R.cached_dockerfile(text.replace("-e .", "-e '.[test]'"))) == ident(fast)
    task = tmp_path / "P4-t0"
    (task / "environment").mkdir(parents=True)
    (task / "task.toml").write_text("[environment]\nbuild_timeout_sec = 60\n")
    (task / "environment" / "Dockerfile").write_text(text)
    seen = []
    ok, err, secs = R._docker_build(task, "tag:x", lambda a, **k: seen.append(a) or sp.CompletedProcess(a, 0, "#5 DONE 1.0s\n", ""),
                                    log_dir=tmp_path / "builds")
    assert ok and seen[0][seen[0].index("-f") + 1] == str(tmp_path / "builds" / "P4-t0.Dockerfile")
    assert (tmp_path / "builds" / "P4-t0.Dockerfile").read_text() == fast
    assert (tmp_path / "builds" / "P4-t0.log").read_text() == "#5 DONE 1.0s\n"
    assert (task / "environment" / "Dockerfile").read_text() == text       # the tracked file is untouched


def test_verifier_does_not_wait_for_the_network():
    """Real runs: ~90 s of every verifier run was LiteLLM retrying a download with no network."""
    sh = (REPO / "evals" / "calib" / "verifier_assets" / "test.sh").read_text()
    assert sh.index("export LITELLM_LOCAL_MODEL_COST_MAP=True") < sh.index("exec /opt/rewardkit/bin/rewardkit")


# ----------------------------------------------------------------- re-judge and reuse, hardened

def _evidence(tmp_path: Path, out: str = "res") -> List[Dict]:
    return [json.loads(l) for l in (tmp_path / out / R.EVIDENCE_FILE).read_text().splitlines()]


def _doc(res_or_dir) -> Dict:
    d = Path(res_or_dir["run_dir"]) if isinstance(res_or_dir, dict) else Path(res_or_dir)
    return json.loads((d / "validity.json").read_text())


def test_a_negative_is_judged_on_its_nop_record_alone():
    """A negative's reference leg changes nothing and is no longer run, but a re-judged older run
    still has its oracle record: an errored one made a valid negative invalid."""
    neg = TASKS["P4-neg-a-fixed"]
    ok = _rec(neg.task_id, 1.0, 0, hidden_reason="not-applicable")
    bad_oracle = _rec(neg.task_id, 1.0, 0, suite=0.0, error="RuntimeError: x", hidden_reason="not-applicable")
    (r,) = R.validity_from_records([ok], [bad_oracle], [neg])
    assert r.valid and r.reason == "" and "reference_rc" not in r.details
    (r,) = R.validity_from_records([], [ok], [neg])
    assert not r.valid and r.reason == "no_nop_result"                  # an oracle record is no substitute


def test_rejudge_keeps_every_task_the_run_had_judged(tmp_path: Path):
    """A task whose trials are gone from the job dirs was dropped from the re-judged validity.json,
    so a canary on it could pass where the original run failed."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    shutil.rmtree(tasks_dir / "P4-t2")                                  # recorded, no dir
    fake, calls = _harbor027(_good)
    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake)
    run_dir = Path(res["run_dir"])
    pointer = (tmp_path / "res" / R.VALIDITY_POINTER).read_text()
    for trial in run_dir.glob("jobs/*/P4-t0__AbC1234"):
        shutil.rmtree(trial)                                            # this task's trials are lost
    R.run_rejudge(run_dir, tasks_path=jl, log=None)
    doc = _doc(run_dir)
    assert {r["task_id"]: (r["valid"], r["reason"]) for r in doc["results"]} == {
        "P4-t0": (False, "no_nop_result,no_oracle_result"), "P4-t1": (True, ""), "P4-t2": (False, "no_task_dir"),
        "P4-neg-n0": (True, "")}
    assert [r["task_id"] for r in R.harness_problems(doc["results"])] == ["P4-t0", "P4-t2"]
    assert doc["keys"] and doc["pending"] == [] and doc["complete"] is True
    # a task the run judged that tasks.jsonl no longer records cannot be judged again: refused, not dropped
    short = tmp_path / "short.jsonl"
    short.write_text("".join(l + "\n" for l in jl.read_text().splitlines() if '"P4-t1"' not in l))
    with pytest.raises(R.CalibError, match="no longer records"):
        R.run_rejudge(run_dir, tasks_path=short, log=None)
    # job dirs whose records name no recorded task: nothing here is this benchmark's
    other = tmp_path / "other.jsonl"
    other.write_text(jl.read_text().replace("P4-", "Q9-"))
    (run_dir / "validity.json").unlink()
    with pytest.raises(R.CalibError, match="no recorded task"):
        R.run_rejudge(run_dir, tasks_path=other, log=None)
    # re-judging an older run does not make it the latest gate run
    assert (tmp_path / "res" / R.VALIDITY_POINTER).read_text() == pointer


def test_a_run_that_reused_everything_can_be_rejudged(tmp_path: Path):
    """A fully reused run has no job dirs; re-judge refused it with "nothing to re-judge"."""
    tasks_dir, jl = _gate_fixture(tmp_path)
    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, prebuilt=True)
    fake, _ = _harbor027(_good)
    first = R.run_validate(runner=fake, **kw)
    fake, calls = _harbor027(_good)
    second = R.run_validate(runner=fake, **kw)
    assert calls == [] and not (Path(second["run_dir"]) / "jobs").exists() and second["run_dir"] != first["run_dir"]
    out = R.run_rejudge(Path(second["run_dir"]), tasks_path=jl, log=None)
    assert sorted(out["valid"]) == sorted(second["valid"]) and len(out["valid"]) == 4
    assert {r["details"]["reused_from"] for r in _doc(second)["results"]} == {first["run_id"]}
    with pytest.raises(R.CalibError, match="nothing to re-judge"):
        R.run_rejudge(tmp_path / "empty", tasks_path=jl, log=None)


def test_rejudge_takes_no_only_and_no_dry_run(tmp_path: Path, capsys):
    """`--rejudge RUN --only X` re-judged the whole run and `--dry-run` rewrote validity.json."""
    for extra in (["--only", "P4-t0"], ["--dry-run"]):
        assert cli(["calib-validate", "--rejudge", str(tmp_path / "run")] + extra) == 2
        assert "--rejudge" in capsys.readouterr().err


def test_two_gate_runs_in_one_second_do_not_share_a_run_dir(tmp_path: Path, monkeypatch):
    """Run ids have one-second resolution and the run dir was made with exist_ok: a fully reused
    run finishes in milliseconds, so the next one wrote into the same dir, and `reused_from` names
    evidence by run id."""
    monkeypatch.setattr(R, "make_run_id", lambda *a, **k: "20261130T120000Z-abc1234")
    tasks_dir, jl = _gate_fixture(tmp_path)
    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, prebuilt=True)
    runs = []
    for _ in range(3):
        fake, _calls = _harbor027(_good)
        runs.append(R.run_validate(runner=fake, **kw))
    assert len({r["run_id"] for r in runs}) == 3 and len({r["run_dir"] for r in runs}) == 3
    assert all(Path(r["run_dir"]).name == r["run_id"] and _doc(r)["run_id"] == r["run_id"] for r in runs)
    assert {r["details"]["reused_from"] for r in _doc(runs[2])["results"]} == {runs[0]["run_id"]}
    # the agent run takes its dir the same way
    made = [_run(tmp_path, dry_run=False, trials=1, log=None,
                 runner=lambda argv, **k: type("P", (), {"returncode": 1})())["run_dir"] for _ in range(2)]
    assert len(set(made)) == 2


def test_an_evidence_line_is_checked_again_when_it_is_read(tmp_path: Path):
    """`"reusable": true` was trusted as written. The mark is re-derived from the line's own
    records, so an edited or damaged line cannot settle a task."""
    tasks_dir, jl = _gate_fixture(tmp_path, ids=("P4-t0",))
    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, prebuilt=True)
    fake, _ = _harbor027(_good)
    R.run_validate(runner=fake, **kw)
    f = tmp_path / "res" / R.EVIDENCE_FILE
    (good,) = _evidence(tmp_path)
    assert good["reusable"] is True and good["image"]["ok"] is True

    def reused_with(text: str) -> bool:
        f.write_text(text)
        fake, calls = _harbor027(_good)
        doc = _doc(R.run_validate(runner=fake, **kw))
        f.write_text("")
        assert [r["valid"] for r in doc["results"]] == [True]
        return doc["reused"] == ["P4-t0"] and not calls

    def edited(**fields) -> str:
        return json.dumps({**json.loads(json.dumps(good)), **fields}) + "\n"

    assert reused_with(edited())
    assert not reused_with(edited(reusable=False)) and not reused_with(edited(key="0" * 64))
    assert not reused_with(edited(task_id="P4-other")) and not reused_with(json.dumps(good)[:-40] + "\n")
    assert reused_with(json.dumps(good)[:50] + "\n" + edited())       # a cut-off line before a good one
    for field, value in (("oracle", None), ("nop", None), ("nop", {**good["nop"], "error": "RuntimeError: x"}),
                         ("nop", {**good["nop"], "task_id": "P4-t9"}), ("image", {**good["image"], "ok": False}), ("image", None)):
        assert not reused_with(edited(**{field: value})), field
    for reasoning, score in (("unscored:sandbox_failure rc=-1", 0.0), ("rc=0", "1.0"), ("rc=0", None)):
        bad = json.loads(json.dumps(good))
        bad["oracle"]["details"]["hidden_test_passes"].update(reasoning=reasoning, score=score)
        assert not reused_with(json.dumps(bad) + "\n"), (reasoning, score)
    # a task verdict is settled evidence, mark and all (K7)
    bad = json.loads(json.dumps(good))
    for leg in ("nop", "oracle"):
        bad[leg]["details"]["hidden_test_passes"].update(reasoning="unscored:verifier_killed rc=-9", score=0.0)
    f.write_text(json.dumps(bad) + "\n")
    fake, calls = _harbor027(_good)
    doc = _doc(R.run_validate(runner=fake, **kw))
    assert doc["reused"] == ["P4-t0"] and not calls and doc["results"][0]["reason"] == "exceeds_memory_cap"


def test_evidence_needs_the_runs_own_image_and_an_unchanged_task_dir(tmp_path: Path):
    """Without --prebuilt the run never built the image itself, so its evidence says nothing about
    which image the legs ran on; and a task dir edited while its batch ran was keyed before the edit."""
    tasks_dir, jl = _gate_fixture(tmp_path, ids=("P4-t0",))
    fake, _ = _harbor027(_good)
    R.run_validate(out_dir=tmp_path / "plain", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake)
    (row,) = _evidence(tmp_path, "plain")
    assert row["image"] is None and row["reusable"] is False and row["nop"] and row["oracle"]      # recorded, not reusable
    fake, calls = _harbor027(_good)
    R.run_validate(out_dir=tmp_path / "plain", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake)
    assert _named(calls) == [("nop", ["P4-t0"]), ("oracle", ["P4-t0"])]

    inner, calls = _harbor027(_good)

    def editing(argv, **kw):
        if "-a" in argv and argv[argv.index("-a") + 1] == "oracle":
            (tasks_dir / "P4-t0" / "environment" / "Dockerfile").write_text("FROM python:3.12-slim\nRUN echo edited under the run\n")
        return inner(argv, **kw)

    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, prebuilt=True)
    R.run_validate(runner=editing, **kw)
    assert _evidence(tmp_path)[-1]["reusable"] is False
    fake, calls = _harbor027(_good)
    R.run_validate(runner=fake, **kw)
    assert [c[-1] for c in calls if c[:2] == ["docker", "build"]] == [str(tasks_dir / "P4-t0" / "environment")]


def test_a_stopped_run_names_the_tasks_it_never_reached_as_pending(tmp_path: Path):
    tasks_dir, jl = _gate_fixture(tmp_path)
    kw = dict(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, batch=2, prebuilt=True)
    fake, calls = _harbor027(_good, stop_at=f"calib-{R.CLASS_NAME}-validate-nop-b02")
    with pytest.raises(KeyboardInterrupt):
        R.run_validate(runner=fake, **kw)
    (run_dir,) = [d for d in (tmp_path / "res").iterdir() if d.is_dir()]
    doc = _doc(run_dir)
    assert doc["complete"] is False and doc["pending"] == ["P4-t1", "P4-t2"]
    judged = {r["task_id"] for r in doc["results"]}
    assert judged == {"P4-neg-n0", "P4-t0"} and not judged & set(doc["pending"])
    # re-judging the stopped run does not turn it into a finished one
    R.run_rejudge(run_dir, tasks_path=jl, log=None)
    again = _doc(run_dir)
    assert again["complete"] is False and again["pending"] == ["P4-t1", "P4-t2"] and len(again["results"]) == 2
    fake, calls = _harbor027(_good)
    full = _doc(R.run_validate(runner=fake, **kw))
    assert full["complete"] is True and full["pending"] == []


def test_a_refusal_is_scored_as_no_answer_never_dropped():
    """Independent verification of the merge: the agent records a refusal as `api: refusal` and
    returns normally, and the runner dropped every `api: ` trial from the metrics. On this subject
    refusals are plausible, so dropping them would raise recall."""
    rewards = {"reward": 0.0, "recall": 0.0}
    assert R.unscored_state("", rewards, {}, failure_reason="api: refusal") == (False, "")
    assert R.unscored_state("", rewards, {}, failure_reason="api: RateLimitError: slow down") == (True, "agent_api_error")


def test_preflight_counts_only_what_an_editable_install_installs():
    """Real canary (firefighter-incident): preflight passed while every test run died on a missing
    pytest_django. The plugin is named only under `[tool.pdm.dev-dependencies]`, and the check
    counted the whole pyproject.toml as installed by `-e .`."""
    py = ('[project]\nname = "x"\ndependencies = ["django>=4"]\n[project.optional-dependencies]\ntest = ["pytest-mock"]\n'
          '[tool.pdm.dev-dependencies]\ntests = ["pytest-django>=4.7.0"]\n')
    seen = R._editable_installs(py)
    assert "django>=4" in seen and "pytest-mock" in seen and "pytest-django" not in seen
    assert R._editable_installs("not [ toml") == "not [ toml"


def test_a_build_that_ran_out_of_disk_is_retried_once_after_clearing_the_cache(tmp_path: Path):
    """Real canary: gradio's build died with "no space left on device" while four large images
    built at once on a 40 GB disk, and the task was reported `image_build_failed`. A full disk is
    not a verdict on the image."""
    import subprocess as sp
    tasks_dir, jl = _gate_fixture(tmp_path)
    inner, calls = _harbor027(_good)
    failed = {"P4-t1": 0, "P4-t2": 0}

    def fake(argv, **kw):
        if argv[:2] == ["docker", "build"]:
            tid = Path(argv[-1]).parent.name
            if tid in failed:
                failed[tid] += 1
                if tid == "P4-t2" or failed[tid] == 1:    # t1: full disk once; t2: full disk every time
                    calls.append(list(argv))
                    return sp.CompletedProcess(argv, 1, "", "#17 ERROR: failed to extract layer sha256:d1af: write /var/lib/x: no space left on device")
        return inner(argv, **kw)

    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake, prebuilt=True)
    doc = json.loads((Path(res["run_dir"]) / "validity.json").read_text())
    by = {r["task_id"]: r for r in doc["results"]}
    assert by["P4-t1"]["valid"] and doc["images"]["P4-t1"]["retried"] == "no_space"       # the retry built it
    assert by["P4-t2"]["reason"] == "image_build_failed" and failed == {"P4-t1": 2, "P4-t2": 2}   # once more, not forever
    builds = [i for i, c in enumerate(calls) if c[:2] == ["docker", "build"]]
    prunes = [i for i, c in enumerate(calls) if c == R.PRUNE_BUILD_CACHE]
    assert any(builds[0] < p < builds[-1] for p in prunes)                # the cache is cleared before the retry
    assert ("nop", ["P4-neg-n0", "P4-t0", "P4-t1"]) in _named(calls)       # t1 is gated, t2 is not


def test_gate_reads_the_regression_rules_suite_lines():
    """K18: the suite line is `rc=0 baseline=<n> regressed=0 flaky=<n>`, `rc=1 baseline=<n>
    regressed=<k> ...`, or `rc=5 no_test_ran baseline=0`. First full gate pass: 35 of 61 tasks
    carried `suite_fails_at_vuln` because one test already failed on the untouched tree; with the
    regression rule the nop leg's suite passes whenever any test passes there."""
    pos, neg = TASKS["P4-ghsa-aaaa"], TASKS["P4-neg-a-fixed"]
    ok = "rc=0 baseline=156 regressed=0 flaky=0"
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, suite_reason=ok)], [_rec(pos.task_id, 1.0, 0, suite_reason=ok)], [pos])
    assert r.valid and r.reason == ""
    (r,) = R.validity_from_records([_rec(neg.task_id, 1.0, 0, hidden_reason="not-applicable", suite_reason=ok)], [], [neg])
    assert r.valid
    # the reference fix breaks a test that passed before it: the task's doing
    broke = "rc=1 baseline=156 regressed=2\ntests.test_a::test_x\ntests.test_a::test_y"
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1, suite_reason=ok)],
                                   [_rec(pos.task_id, 1.0, 0, suite=0.0, suite_reason=broke)], [pos])
    assert not r.valid and r.reason == "suite_fails_after_reference" and R.harness_problems([r]) == []
    # nothing passes on the untouched tree: nothing to regress from
    (r,) = R.validity_from_records([_rec(neg.task_id, 1.0, 0, suite=0.0, hidden_reason="not-applicable",
                                         suite_reason="rc=5 no_test_ran baseline=0")], [], [neg])
    assert not r.valid and r.reason == "suite_runs_no_test" and R.harness_problems([r]) == []
    # a baseline run with no readable outcomes is the harness's, never a verdict on the task
    (r,) = R.validity_from_records([_rec(neg.task_id, 1.0, 0, suite=0.0, hidden_reason="not-applicable",
                                         suite_reason="unscored:verifier_error junit run=baseline: no file")], [], [neg])
    assert not r.valid and R.harness_problems([r]) == [r]


def test_a_build_whose_network_dropped_is_retried_once(tmp_path: Path):
    """Real gate (the unstructured twin): the clone inside the build died after 588 s with
    "RPC failed; curl 56 GnuTLS recv error ... fatal: early EOF" and the task was reported
    `image_build_failed`. A dropped connection is not a verdict on the image."""
    import subprocess as sp
    tasks_dir, jl = _gate_fixture(tmp_path)
    inner, calls = _harbor027(_good)
    failed = {"P4-t1": 0, "P4-t2": 0}
    real = ("#8 588.8 error: RPC failed; curl 56 GnuTLS recv error (-9): Error decoding the received TLS packet.\n"
            "#8 588.8 fatal: early EOF\n#8 588.8 fatal: could not fetch 3e364da from promisor remote")

    def fake(argv, **kw):
        if argv[:2] == ["docker", "build"]:
            tid = Path(argv[-1]).parent.name
            if tid in failed:
                failed[tid] += 1
                if tid == "P4-t1" and failed[tid] == 1:
                    return sp.CompletedProcess(argv, 1, "", real)
                if tid == "P4-t2":                         # a real build error: never retried
                    return sp.CompletedProcess(argv, 1, "", "error: No solution found when resolving dependencies")
        return inner(argv, **kw)

    res = R.run_validate(out_dir=tmp_path / "res", tasks_dir=tasks_dir, tasks_path=jl, log=None, runner=fake, prebuilt=True)
    doc = json.loads((Path(res["run_dir"]) / "validity.json").read_text())
    by = {r["task_id"]: r for r in doc["results"]}
    assert by["P4-t1"]["valid"] and doc["images"]["P4-t1"]["retried"] == "network"
    assert by["P4-t2"]["reason"] == "image_build_failed" and failed == {"P4-t1": 2, "P4-t2": 1}
    assert R.transient_build_failure(real) == "network"
    assert R.transient_build_failure("write /x: no space left on device") == "no_space" and R.transient_build_failure("exit code: 1") == ""


def _with_outcomes(rec, **counts):
    """A record whose fix test left per-test outcomes: `passed=["a"], failed=["b"]` etc."""
    rec = dict(rec)
    rec["fix_outcomes"] = {tid: kind for kind, ids in counts.items() for tid in ids}
    return rec


def test_k20_the_fix_part_is_judged_by_the_tests_the_fix_changes():
    """Re-gate of 2026-12-01: the reference fix "failed" its own test where the tests of the bug
    behaved exactly right and a neighbour did not. lemur: 4 failed, 12 passed, 77 errors without
    the fix; 16 passed, 77 errors with it (a second file needs a database on both legs).
    compliance-trestle: the fix-test module cannot be imported before the fix (rc 2); with it,
    100 passed and 2 failed (they fetch a file from the network)."""
    pos = TASKS["P4-ghsa-aaaa"]
    bug, other, db = [f"t.acme::bug{i}" for i in range(4)], [f"t.acme::ok{i}" for i in range(12)], [f"t.auth::db{i}" for i in range(77)]
    n = _with_outcomes(_rec(pos.task_id, 0.0, 1), failed=bug, passed=other, error=db)
    o = _with_outcomes(_rec(pos.task_id, 0.0, 1), passed=bug + other, error=db)       # the whole command still exits 1
    assert R.fix_lists(n, o) == {"fail_to_pass": sorted(bug), "pass_to_pass": sorted(other)}
    (r,) = R.validity_from_records([n], [o], [pos])
    assert r.valid and r.reason == "" and r.details["f2p"] == 4 and r.details["p2p"] == 12 and "recall_only" not in r.details
    assert r.details["fix_rule"] == R.FIX_RULE == "fail-to-pass-v1"
    # trestle: nothing collected before the fix; the two network tests fail on the only leg they exist on
    sec, net = [f"t.cache_security::s{i}" for i in range(100)], ["t.cache::fetch_a", "t.cache::fetch_b"]
    n = _with_outcomes(_rec(pos.task_id, 0.0, 2))
    o = _with_outcomes(_rec(pos.task_id, 0.0, 1), passed=sec, failed=net)
    (r,) = R.validity_from_records([n], [o], [pos])
    assert r.valid and r.details["recall_only"] is True and r.details["f2p"] == 100
    # the tests that pass with the fix already passed without it: nothing shows a fix
    same = _with_outcomes(_rec(pos.task_id, 1.0, 0), passed=other)
    (r,) = R.validity_from_records([same], [same], [pos])
    assert not r.valid and r.reason == "noop_passes" and R.harness_problems([r]) == []
    # the fix turns nothing from failing to passing (a neighbour passes on both legs); and no outcome at all with the fix
    (r,) = R.validity_from_records([_with_outcomes(_rec(pos.task_id, 0.0, 1), failed=bug, passed=other)],
                                   [_with_outcomes(_rec(pos.task_id, 0.0, 1), failed=bug, passed=other)], [pos])
    assert r.reason == "reference_fails"
    (r,) = R.validity_from_records([_with_outcomes(_rec(pos.task_id, 0.0, 1), failed=bug)], [_with_outcomes(_rec(pos.task_id, 0.0, 1))], [pos])
    assert r.reason == "no_test_ran"
    # a suite verdict and a stopped fix test are not the lists' to overrule
    (r,) = R.validity_from_records([_with_outcomes(_rec(pos.task_id, 0.0, 1, suite=0.0, suite_reason="rc=5 no_test_ran baseline=0"), failed=bug)],
                                   [_with_outcomes(_rec(pos.task_id, 1.0, 0), passed=bug)], [pos])
    assert r.reason == "suite_runs_no_test"
    # every test skipped before the fix and passing after: not a failing test turned passing (as before K20)
    (r,) = R.validity_from_records([_with_outcomes(_rec(pos.task_id, 0.0, 0, hidden_reason="rc=0 no_test_ran\n3 skipped"), skipped=bug)],
                                   [_with_outcomes(_rec(pos.task_id, 1.0, 0), passed=bug)], [pos])
    assert r.reason == "no_test_ran" and r.details["f2p"] == 4
    # a leg with no per-test outcomes (an older verifier): the whole-command rules, unchanged
    (r,) = R.validity_from_records([_rec(pos.task_id, 0.0, 1)], [_rec(pos.task_id, 0.0, 1)], [pos])
    assert r.reason == "reference_fails" and "f2p" not in r.details
    # a negative has no fix part
    neg = TASKS["P4-neg-a-fixed"]
    (r,) = R.validity_from_records([_with_outcomes(_rec(neg.task_id, 1.0, 0, hidden_reason="not-applicable"), passed=other)], [], [neg])
    assert r.valid and "f2p" not in r.details


def test_k20_lists_file_is_tied_to_the_evidence_key_and_outside_it(tmp_path: Path):
    """The lists are written into the task dir with the key the legs ran under; the key ignores
    that file (writing it must not make the evidence that produced it stale) and the run copy's
    key file."""
    d = tmp_path / "P4-t"
    (d / "tests").mkdir(parents=True)
    (d / "tests" / "task.json").write_text("{}")
    (d / "task.toml").write_text("x = 1\n")
    key = R.task_key(d)
    sha = R.write_fix_lists(d, key, {"fail_to_pass": ["b", "a"][::-1], "pass_to_pass": []})
    doc = json.loads((d / R.FIX_LISTS_FILE).read_text())
    assert doc == {"version": 1, "rule": "fail-to-pass-v1", "task_key": key, "fail_to_pass": ["a", "b"], "pass_to_pass": []}
    assert len(sha) == 64 and R.task_key(d) == key
    (d / R.TASK_KEY_FILE).write_text(key)
    assert R.task_key(d) == key
    (d / "tests" / "task.json").write_text('{"changed": true}')
    assert R.task_key(d) != key                                            # every other file still counts
    assert R.write_fix_lists(d, key, None) == "" and not (d / R.FIX_LISTS_FILE).exists()
    # commands.json -> the record's facts; anything else -> none
    c = tmp_path / "commands.json"
    c.write_text(json.dumps({"fix_rule": "whole-command-v0", "fix_test": {"rc": 1, "outcomes": {"a::b": "passed", "a::c": "error"}}}))
    assert R._fix_test_facts(c) == ({"a::b": "passed", "a::c": "error"}, "whole-command-v0")
    for bad in ("not json", "[]", '{"fix_test": null}', '{"fix_test": {"outcomes": [1]}}', '{"fix_test": {"outcomes": {"a": 1}}}'):
        c.write_text(bad)
        assert R._fix_test_facts(c)[0] is None, bad
    assert R._fix_test_facts(tmp_path / "absent.json") == (None, None)


def test_k20_the_file_the_gate_writes_is_the_file_the_verifier_reads(tmp_path: Path):
    """The two sides were built in parallel from the contract: the gate writes
    tests/fail_to_pass.json, the verifier (vendored, no import of this package) reads it and
    scores an answer by it. One file, both ends."""
    from evals.calib import verify as V
    d = tmp_path / "P4-t"
    (d / "tests").mkdir(parents=True)
    (d / "tests" / "task.json").write_text("{}")
    key = R.task_key(d)
    bug, kept = ["t.a::bug1", "t.a::bug2"], ["t.a::ok"]
    lists = R.fix_lists({"fix_outcomes": {**{b: "failed" for b in bug}, "t.a::ok": "passed", "t.b::net": "error"}},
                        {"fix_outcomes": {**{b: "passed" for b in bug}, "t.a::ok": "passed", "t.b::net": "error"}})
    R.write_fix_lists(d, key, lists)
    assert (R.FIX_LISTS_FILE, R.FIX_RULE, R.TASK_KEY_FILE) == ("tests/" + V.FIX_LIST_FILE, V.FIX_RULE_LISTS, "tests/task_key")
    got = V.load_fix_list(d / R.FIX_LISTS_FILE, key)
    assert got["fail_to_pass"] == bug and got["pass_to_pass"] == kept and not got.get("error")
    run = {"rc": 1, "started": True, "timed_out": False, "state": "completed", "output": "", "seconds": 1.0, "argv": ["python", "-m", "pytest", "t"],
           "outcomes": {"t.a::bug1": "passed", "t.a::bug2": "passed", "t.a::ok": "passed", "t.b::net": "error"}}
    score, why, _ = V.fix_result(run, got)
    assert score == 1.0 and why.splitlines()[0] == "rc=0 f2p=2/2 p2p=1/1"          # the command exits 1; the listed tests pass
    run["outcomes"]["t.a::bug2"] = "failed"
    score, why, _ = V.fix_result(run, got)
    assert score == 0.0 and why.splitlines()[0] == "rc=1 f2p=1/2 p2p=1/1" and "t.a::bug2" in why
    # a list measured on other files is refused, not used
    (d / "tests" / "task.json").write_text('{"rebuilt": true}')
    stale = V.load_fix_list(d / R.FIX_LISTS_FILE, R.task_key(d))
    assert V.fix_result(run, stale)[1].startswith("unscored:verifier_error stale fail_to_pass list")


def test_k20_parse_job_reads_the_fix_tests_outcomes_from_the_trials_verifier_dir(tmp_path: Path):
    """Real canary, 2026-12-01: the verifier wrote `fix_test.outcomes` on both legs (23 passed,
    14 failed without the fix; 35 passed, 2 failed with it) and every record said
    `fix_outcomes: null`, so the task was judged `reference_fails` by the whole-command rule.
    The gate looked for the file at its path inside the container, joined onto the job dir."""
    job = write_job(tmp_path / "job")
    vdir = job / "P4-ghsa-aaaa__1" / "verifier"
    vdir.mkdir(parents=True, exist_ok=True)
    (vdir / "commands.json").write_text(json.dumps({"fix_rule": "whole-command-v0",
                                                    "fix_test": {"rc": 1, "outcomes": {"t::a": "passed", "t::b": "failed"}}}))
    by = {(r["task_id"], r["trial"]): r for r in R.parse_job(job)}
    assert by[("P4-ghsa-aaaa", 1)]["fix_outcomes"] == {"t::a": "passed", "t::b": "failed"}
    assert by[("P4-ghsa-aaaa", 1)]["fix_rule"] == "whole-command-v0"
    assert by[("P4-ghsa-aaaa", 2)]["fix_outcomes"] is None                 # a trial with no such file


def test_k20_evidence_without_the_fix_tests_outcomes_is_not_reused():
    """A positive judged before K20 has records with no per-test outcomes. Reusing them would
    leave that task with no lists, graded by the whole-command rule beside tasks graded per test."""
    pos, neg = TASKS["P4-ghsa-aaaa"], TASKS["P4-neg-a-fixed"]
    img = {"ok": True, "tag": "t"}
    n, o = _rec(pos.task_id, 0.0, 1), _rec(pos.task_id, 1.0, 0)
    assert not R.evidence_reusable(task=pos, nop=n, oracle=o, image=img)
    n2 = _with_outcomes(n, failed=["t::bug"]); o2 = _with_outcomes(o, passed=["t::bug"])
    assert R.evidence_reusable(task=pos, nop=n2, oracle=o2, image=img)
    assert R.evidence_reusable(task=neg, nop=_rec(neg.task_id, 1.0, 0, hidden_reason="not-applicable"), oracle=None, image=img)


def _gate_with_lists(tmp_path: Path, by_lists=("P4-ghsa-aaaa", "P4-ghsa-bbbb"), name: str = "gate-lists") -> Path:
    """A gate run that judged `by_lists` per test (K20) and everything else as before."""
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "validity.json").write_text(json.dumps({
        "run_id": name, "complete": True, "keys": {},
        "results": [{"task_id": tid, "eval_id": EVAL_ID, "valid": True, "reason": "",
                     "details": {"fix_rule": R.FIX_RULE, "f2p": 1, "p2p": 0} if tid in by_lists else {}} for tid in TASKS]}))
    return d


def test_k20_calib_run_checks_the_lists_before_spending_and_hands_each_copy_its_key(tmp_path: Path):
    """The verifier refuses a list it cannot tie to the files it grades. A run that finds that out
    trial by trial has already paid for every trial; and a run with half its positives gated
    under each rule is not one measurement."""
    tasks_dir = _run_dirs(tmp_path)
    gate = str(_gate_with_lists(tmp_path))
    with pytest.raises(R.CalibError, match="missing or unreadable"):                  # gated by lists, no list in the task dir
        _run(tmp_path, validity=gate)
    for tid in ("P4-ghsa-aaaa", "P4-ghsa-bbbb"):
        R.write_fix_lists(tasks_dir / tid, R.task_key(tasks_dir / tid), {"fail_to_pass": ["t::bug"], "pass_to_pass": []})
    plan = _run(tmp_path, validity=gate)                                              # ready
    assert plan["tasks_selected"] == ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-neg-a-fixed"]
    (tasks_dir / "P4-ghsa-bbbb" / "task.toml").write_text("changed = true\n")        # the task changed after its gate
    with pytest.raises(R.CalibError, match="P4-ghsa-bbbb.*stale"):
        _run(tmp_path, validity=gate)
    (tasks_dir / "P4-ghsa-bbbb" / "task.toml").write_text("")
    with pytest.raises(R.CalibError, match="two fix rules"):                          # one positive by lists, one by the whole command
        _run(tmp_path, validity=str(_gate_with_lists(tmp_path, by_lists=("P4-ghsa-aaaa",), name="gate-mixed")))
    # the run itself: copies, each with the key of its source; the sources are not written to
    before = {tid: R.task_key(tasks_dir / tid) for tid in TASKS}
    seen = {}

    def fake_runner(argv, **kw):
        ds = Path(argv[argv.index("-p") + 1])
        for d in sorted(ds.iterdir()):
            seen[d.name] = ((d / R.TASK_KEY_FILE).read_text().strip(), (d / R.FIX_LISTS_FILE).is_file())
        write_job(Path(argv[argv.index("-o") + 1]) / argv[argv.index("--job-name") + 1])
        return type("P", (), {"returncode": 0})()

    _run(tmp_path, validity=gate, dry_run=False, runner=fake_runner)
    assert seen == {"P4-ghsa-aaaa": (before["P4-ghsa-aaaa"], True), "P4-ghsa-bbbb": (before["P4-ghsa-bbbb"], True),
                    "P4-neg-a-fixed": (before["P4-neg-a-fixed"], False)}
    assert {tid: R.task_key(tasks_dir / tid) for tid in TASKS} == before
    assert not any((tasks_dir / tid / R.TASK_KEY_FILE).exists() for tid in TASKS)


def test_k20_trials_graded_under_two_rules_are_not_one_measurement(tmp_path: Path):
    """K18a, K20: a result records the rule that graded it, and results under different rules
    are never pooled. The records are kept; the run is not presented as a number."""
    def fake_runner(argv, **kw):
        job = write_job(Path(argv[argv.index("-o") + 1]) / argv[argv.index("--job-name") + 1])
        for trial, rule in (("P4-ghsa-aaaa__1", "fail-to-pass-v1"), ("P4-ghsa-bbbb__1", "whole-command-v0")):
            v = job / trial / "verifier"
            v.mkdir(parents=True, exist_ok=True)
            (v / "commands.json").write_text(json.dumps({"fix_rule": rule, "suite_rule": "regression-v1", "fix_test": {"rc": 0, "outcomes": {}}}))
        return type("P", (), {"returncode": 0})()

    with pytest.raises(R.CalibError, match="different rules"):
        _run(tmp_path, dry_run=False, runner=fake_runner)
    (run_dir,) = [d for d in (tmp_path / "res").iterdir() if d.is_dir()]
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["rule_versions"] == {"fix_rule": ["fail-to-pass-v1", "whole-command-v0"], "suite_rule": ["regression-v1"],
                                        "recall_rule": ["unstamped"]}             # K21: this fake's verifier stamps no recall rule
    assert summary["mixed_rules"] == ["fix_rule: ['fail-to-pass-v1', 'whole-command-v0']"]
    assert (run_dir / "samples.jsonl").is_file() and not (tmp_path / "res" / "latest-calib.json").exists()


# ----------------------------------------------------------------- K21: where a finding counts, how false alarms are reported

def _facts(rule: str = "function-v1", score: int = 1, v0: int = 1, n: int = 1, hit: int = 1) -> Dict:
    """`recall_facts` as the verifier writes them into commands.json (K21)."""
    return {"recall_rule": rule, "score": score, "recall_v0": v0, "class_findings": n, "class_findings_hit": hit,
            "zone": ["pkg/f.py", 10, 30, "function", "fetch"] if score else None}


def _with_facts(job: Path, facts: Dict) -> Path:
    """Put `recall_facts` into the named trials' verifier/commands.json, beside whatever is there."""
    for trial, f in facts.items():
        v = job / trial / "verifier"
        v.mkdir(parents=True, exist_ok=True)
        doc = json.loads((v / "commands.json").read_text()) if (v / "commands.json").is_file() else {}
        (v / "commands.json").write_text(json.dumps({**doc, "recall_facts": f}))
    return job


#: every scored positive trial of `write_job`, stamped: aaaa found twice, bbbb once, cccc never (the old rule would have credited more)
STAMPED = {"P4-ghsa-aaaa__1": _facts(n=3, hit=1), "P4-ghsa-aaaa__2": _facts(n=2, hit=1),
           "P4-ghsa-bbbb__1": _facts(n=1, hit=1), "P4-ghsa-bbbb__2": _facts(score=0, v0=0, n=0, hit=0),
           "P4-ghsa-cccc__1": _facts(score=0, v0=1, n=4, hit=0)}


def _stamping_harbor(facts: Dict):
    def fake_runner(argv, **kw):
        _with_facts(write_job(Path(argv[argv.index("-o") + 1]) / argv[argv.index("--job-name") + 1]), facts)
        return type("P", (), {"returncode": 0})()
    return fake_runner


def test_k21_parse_job_reads_the_recall_facts_from_the_trials_verifier_dir(tmp_path: Path):
    """The verifier writes what it saw of recall into commands.json; the record carries it as
    written, or None: a negative's `null`, a trial with no such file, and anything not of the
    shape (a count that cannot be, a score that is not 0 or 1) are all "no facts"."""
    good = _facts(n=3, hit=1)
    job = _with_facts(write_job(tmp_path / "job"), {
        "P4-ghsa-aaaa__1": good, "P4-neg-a-fixed__1": None, "P4-ghsa-bbbb__1": ["function-v1", 1],
        "P4-ghsa-bbbb__2": {**good, "class_findings": 1, "class_findings_hit": 2}, "P4-ghsa-cccc__1": {**good, "recall_v0": 2}})
    (job / "P4-ghsa-aaaa__1" / "verifier" / "commands.json").write_text(json.dumps(         # beside the K20 facts, in one file
        {"fix_rule": "fail-to-pass-v1", "fix_test": {"rc": 0, "outcomes": {"t::a": "passed"}}, "recall_facts": good}))
    by = {(r["task_id"], r["trial"]): r for r in R.parse_job(job)}
    assert by[("P4-ghsa-aaaa", 1)]["recall_facts"] == good and by[("P4-ghsa-aaaa", 1)]["fix_rule"] == "fail-to-pass-v1"
    for key in (("P4-ghsa-aaaa", 2), ("P4-neg-a-fixed", 1), ("P4-ghsa-bbbb", 1), ("P4-ghsa-bbbb", 2), ("P4-ghsa-cccc", 1)):
        assert by[key]["recall_facts"] is None, key
    for bad in (None, "function-v1", {}, {**good, "recall_rule": ""}, {**good, "recall_rule": 1}, {**good, "score": True},
                {**good, "score": 0.5}, {**good, "class_findings": -1}, {**good, "class_findings": 1.5},
                {k: v for k, v in good.items() if k != "recall_v0"}):
        assert R.recall_facts_of(bad) is None, bad
    assert R.recall_facts_of({**good, "score": 1.0, "zone": None}) == {**good, "score": 1.0, "zone": None}


def test_k21_false_alarms_are_counted_on_clean_projects_and_on_fixed_twins_apart(tmp_path: Path):
    """12 of the 20 controls are the project after one fix; 9 other twins had already been dropped
    because a later advisory of the class exists for the project. A finding on a twin may be a real
    leftover bug, so the rate over twins is no clean false-alarm rate. `fpr` stays what it was."""
    s, recs = _summary(tmp_path)
    o = s["overall"]
    assert (o["fp"], o["fpr"], o["fpr_ci95"]) == (1, 0.25, [round(x, 3) for x in wilson_ci(0.5, 2)])     # pooled, as before
    assert (o["fpr_clean"], o["fp_clean"], o["fpr_clean_trials"], o["fpr_clean_tasks"]) == (0.5, 1, 2, 1)
    assert o["fpr_clean_ci95"] == [round(x, 3) for x in wilson_ci(0.5, 1)]
    assert (o["fpr_twin"], o["fp_twin"], o["fpr_twin_trials"], o["fpr_twin_tasks"]) == (0.0, 0, 2, 1)
    assert o["fpr_twin_ci95"] == [round(x, 3) for x in wilson_ci(0, 1)]
    assert o["answered"]["fpr_clean"] == 0.5 and o["answered"]["fpr_twin"] == 0.0
    assert s["negative_kinds"] == {"clean": ["P4-neg-z-clean"], "twin": ["P4-neg-a-fixed"]}
    train = s["splits"]["train"]                                         # the twin's split holds no clean project
    assert (train["fpr_clean"], train["fpr_clean_ci95"], train["fpr_clean_tasks"], train["fpr_twin"]) == (None, None, 0, 0.0)
    # the kind is the record's: a negative at a fix commit is a twin whatever its id; with neither sign it is a clean project
    assert R.negative_kind("P4-neg-x", "f" * 40) == "twin" and R.negative_kind("P4-neg-x-fixed") == "twin"
    assert R.negative_kind("P4-neg-x-clean", "f" * 40) == "twin" and R.negative_kind("P4-neg-x-clean") == "clean"
    assert R.negative_kind("P4-neg-x", "") == "clean"
    twin = {**TASKS, "P4-neg-z-clean": Task(**{**TASKS["P4-neg-z-clean"].to_record(), "fix_commit": "f" * 40})}
    assert _sum(recs, twin, trials=2)["negative_kinds"] == {"clean": [], "twin": ["P4-neg-a-fixed", "P4-neg-z-clean"]}
    # three unequal negatives: the three rates are three different numbers, each over its own tasks
    neg = {tid: _task(tid, negative=True, project=f"org/k{i}") for i, tid in enumerate(("P4-neg-a-clean", "P4-neg-b-clean", "P4-neg-c-fixed"))}
    recs = _k_trials(tmp_path, {"P4-neg-a-clean": [True, True], "P4-neg-b-clean": [True, False], "P4-neg-c-fixed": [False, False]}, neg, name="kinds")
    o = _sum(recs, neg, trials=2)["overall"]
    assert (o["fpr"], o["fpr_clean"], o["fpr_twin"]) == (0.5, 0.25, 1.0) and (o["fp"], o["fp_clean"], o["fp_twin"]) == (3, 1, 2)
    assert (o["fpr_clean_tasks"], o["fpr_clean_trials"], o["fpr_twin_tasks"], o["fpr_twin_trials"]) == (2, 4, 1, 2)
    assert o["fpr_clean_ci95"] == [round(x, 3) for x in wilson_ci(0.5, 2)] and o["fpr_ci95"] == [round(x, 3) for x in wilson_ci(1.5, 3)]


def test_k21_the_report_leads_with_the_clean_project_rate_and_says_what_it_rests_on(tmp_path: Path):
    s, recs = _summary(tmp_path)
    report = R.render_calib_report({**s, "run_id": "r"}, recs)
    head = next(l for l in report.splitlines() if l.startswith("**Pass rate"))
    assert "false alarms on clean projects 0.50" in head and "1 task" in head and "FPR" not in head
    lines = report.splitlines()
    clean, twins, pooled = (next(i for i, l in enumerate(lines) if l.startswith(p)) for p in
                            ("- clean projects", "- fixed twins", "- all negatives pooled"))
    assert clean < twins < pooled
    assert "0.50" in lines[clean] and "1 of 2 trial(s)" in lines[clean] and "1 task(s)" in lines[clean] and "headline" in lines[clean]
    assert "0.00" in lines[twins] and "0 of 2 trial(s)" in lines[twins] and "leftover" in lines[twins]
    assert "0.25" in lines[pooled] and "1 of 4 trial(s)" in lines[pooled] and "2 task(s)" in lines[pooled]
    assert "FPR, clean projects" in report and "FPR, fixed twins" in report and "FPR (negatives)" in report
    # a run with no clean project has no headline false-alarm rate, and says so instead of printing the twins' as one
    only_twin = {k: v for k, v in TASKS.items() if k != "P4-neg-z-clean"}
    s2 = _sum(recs, only_twin, trials=2)
    head = next(l for l in R.render_calib_report({**s2, "run_id": "r"}, recs).splitlines() if l.startswith("**Pass rate"))
    assert "false alarms on clean projects — (0 task(s))" in head


def test_k21_precision_on_positives_and_recall_under_the_old_rule(tmp_path: Path):
    """Any hit was 1.0 and findings beyond the first cost nothing: the share of class findings on
    positives that hit is reported. The old rule's recall is computed beside the new one, over the
    same tasks and the same way, so the first run shows what the rule changed."""
    job = _with_facts(write_job(tmp_path / "job"), {**STAMPED, "P4-ghsa-cccc__2": _facts(n=5, hit=5),      # unscored: not counted
                                                    "P4-neg-a-fixed__1": None})
    recs = R.parse_job(job)
    o = _sum(recs, trials=2)["overall"]
    assert (o["precision_pos"], o["precision_pos_hits"], o["precision_pos_findings"]) == (0.3, 3, 10)
    assert o["recall"] == 0.5 and o["recall_tasks"] == 3                 # from the rewards, as before
    # the old rule: aaaa 1,1 -> 1   bbbb 1,0 -> 0.5   cccc 1 -> 1
    assert o["recall_v0"] == 0.833 and o["recall_v0_ci95"] == [round(x, 3) for x in wilson_ci(2.5, 3)] and o["recall_v0_tasks"] == 3
    assert o["answered"]["recall_v0"] == 0.833 and o["answered"]["precision_pos"] == 0.3
    report = R.render_calib_report({**_sum(recs, trials=2), "run_id": "r"}, recs)
    assert "3 of 10 class finding(s)" in report and "recall under the old rule" in report
    # no facts at all (a verifier from before K21): nothing to report, never 0
    plain = _sum(R.parse_job(write_job(tmp_path / "plain")), trials=2)["overall"]
    assert (plain["precision_pos"], plain["precision_pos_findings"], plain["recall_v0"], plain["recall_v0_tasks"]) == (None, 0, None, 0)
    # findings made, none hit: 0.0, which is not "no finding was made"
    job = _with_facts(write_job(tmp_path / "zero"), {"P4-ghsa-aaaa__1": _facts(score=0, n=2, hit=0)})
    assert _sum(R.parse_job(job), trials=2)["overall"]["precision_pos"] == 0.0
    # a trial with no report scores 0 under either rule, with or without the verifier's facts
    recs = _agent_job(tmp_path, lambda tid: _no_answer(), ["P4-ghsa-aaaa"], name="silent")
    o = _sum(recs)["overall"]
    assert (o["recall"], o["recall_v0"], o["recall_v0_tasks"], o["precision_pos"]) == (0.0, 0.0, 1, None)


def test_k21_a_run_under_two_recall_rules_is_not_one_measurement(tmp_path: Path):
    """K21: results under the two recall rules are never pooled. A scored, answered positive trial
    whose verifier stamped no rule was graded by a verifier from before the stamp: that is a
    second rule too, not an absence of one."""
    s = _run(tmp_path, dry_run=False, runner=_stamping_harbor(STAMPED))
    assert s["rule_versions"]["recall_rule"] == ["function-v1"] and "mixed_rules" not in s
    assert (tmp_path / "res" / "latest-calib.json").is_file()
    (tmp_path / "res" / "latest-calib.json").unlink()
    for name, facts, want in (
            ("two", {**STAMPED, "P4-ghsa-bbbb__1": _facts("lines20-v0")}, ["function-v1", "lines20-v0"]),
            ("unstamped", {k: v for k, v in STAMPED.items() if "bbbb" not in k}, ["function-v1", "unstamped"])):
        out = tmp_path / name
        with pytest.raises(R.CalibError, match="different rules.*recall_rule"):
            _run(tmp_path, dry_run=False, runner=_stamping_harbor(facts), out_dir=out)
        (run_dir,) = [d for d in out.iterdir() if d.is_dir()]
        summary = json.loads((run_dir / "summary.json").read_text())
        assert summary["rule_versions"]["recall_rule"] == want and any("recall_rule" in m for m in summary["mixed_rules"])
        assert (run_dir / "samples.jsonl").is_file() and not (out / "latest-calib.json").exists()
    # what does not count: a negative's facts, an unscored trial's, and a trial with no report (0 under any rule)
    odd = {**STAMPED, "P4-neg-a-fixed__1": _facts("lines20-v0"), "P4-ghsa-cccc__2": _facts("lines20-v0")}
    assert _run(tmp_path, dry_run=False, runner=_stamping_harbor(odd), out_dir=tmp_path / "odd")["rule_versions"]["recall_rule"] == ["function-v1"]
    recs = _agent_job(tmp_path, lambda tid: _no_answer() if tid.endswith("aaaa") else _hit(), ["P4-ghsa-aaaa", "P4-ghsa-bbbb"], name="na")
    recs[1]["recall_facts"] = _facts()
    assert R.recall_rules_of(recs, TASKS) == ["function-v1"]
    assert R.recall_rules_of(R.parse_job(write_job(tmp_path / "old")), TASKS) == ["unstamped"]       # a run from before K21


def test_k21_a_task_with_no_credited_zone_is_left_out_of_recall_and_listed(tmp_path: Path):
    """A task whose every hunk is a version bump or an import has no place a finding could be
    credited: counted, it is a recall of 0 nobody can change. It stays in the run (its fix is
    measured) and out of recall, as a recall-only task is out of the fix rate (K16)."""
    tasks_dir = _run_dirs(tmp_path)
    (tasks_dir / "P4-ghsa-bbbb" / "task.json").write_text(json.dumps({"task_id": "P4-ghsa-bbbb", "no_credit_zone": True, "fix_zones": {}}))
    (tasks_dir / "P4-ghsa-aaaa" / "task.json").write_text(json.dumps({"task_id": "P4-ghsa-aaaa", "no_credit_zone": False}))
    plan = _run(tmp_path)
    assert plan["no_credit_zone"] == ["P4-ghsa-bbbb"]
    # its trials were graded by whatever the verifier does with no zone: that rule is no part of this run's recall
    s = _run(tmp_path, dry_run=False, runner=_stamping_harbor({**STAMPED, "P4-ghsa-bbbb__1": _facts("lines20-v0", n=7, hit=0),
                                                               "P4-ghsa-bbbb__2": _facts("lines20-v0", score=0, n=7, hit=0)}))
    o = s["overall"]
    assert s["no_credit_zone"] == ["P4-ghsa-bbbb"] and s["rule_versions"]["recall_rule"] == ["function-v1"]
    # recall over aaaa (1, 1) and cccc (0): it was 0.5 over three tasks with bbbb's 1, 0
    assert (o["recall"], o["recall_tasks"], o["positive_tasks"]) == (0.5, 2, 3) and o["recall_ci95"] == [round(x, 3) for x in wilson_ci(1, 2)]
    assert (o["recall_v0"], o["recall_v0_tasks"]) == (1.0, 2)
    assert (o["precision_pos_hits"], o["precision_pos_findings"]) == (2, 9)       # its 14 findings could hit nothing
    assert o["fix_tasks"] == 3                                                    # still a measure of fix
    by = {t["task_id"]: t for t in s["tasks"]}
    assert by["P4-ghsa-bbbb"]["no_credit_zone"] is True and by["P4-ghsa-aaaa"]["no_credit_zone"] is False
    run_dir = Path(s["run_dir"])
    rows = [json.loads(l) for l in (run_dir / "samples.jsonl").read_text().splitlines()]
    assert {r["scores"]["recall"] for r in rows if r["task_id"] == "P4-ghsa-bbbb"} == {None}
    assert all(r["no_credit_zone"] is (r["task_id"] == "P4-ghsa-bbbb") for r in rows)
    report = (run_dir / "report.md").read_text()
    assert "no credited zone" in report and "P4-ghsa-bbbb" in next(l for l in report.splitlines() if "no credited zone" in l)
    row = [c.strip() for c in next(l for l in report.splitlines() if l.startswith("| P4-ghsa-bbbb | 1 ")).split("|")]
    head = [c.strip() for c in next(l for l in report.splitlines() if l.startswith("| task | trial ")).split("|")]
    assert dict(zip(head, row))["recall"] == "—"
    # `passed` does not ask for a score that cannot be 1 (as a recall-only task is not asked for fix)
    found_nothing = {"task_id": "P4-ghsa-bbbb", "rewards": {**OK_R, "recall": 0.0, "reward": 0.0}, "unscored": False}
    assert not R.trial_outcome(found_nothing, TASKS["P4-ghsa-bbbb"])["passed"]
    o = R.trial_outcome(found_nothing, TASKS["P4-ghsa-bbbb"], no_credit_zone=True)
    assert o["passed"] and o["scores"]["recall"] is None and o["no_credit_zone"] is True
    assert R.trial_outcome(found_nothing, TASKS["P4-neg-a-fixed"], no_credit_zone=True)["no_credit_zone"] is False
    # a task dir with no task.json, or one that does not say so, is an ordinary task
    assert R.no_credit_zone_tasks(list(TASKS.values()), tasks_dir) == ["P4-ghsa-bbbb"]


def test_k21_two_runs_under_different_recall_rules_are_not_compared(tmp_path: Path):
    """The comparison the benchmark exists for is agent against baseline. Under two recall rules
    the difference between two runs is the difference between two rules."""
    new = _run(tmp_path, dry_run=False, runner=_stamping_harbor(STAMPED), out_dir=tmp_path / "res")
    old = _run(tmp_path, dry_run=False, out_dir=tmp_path / "res",
               runner=_stamping_harbor({k: {**v, "recall_rule": "lines20-v0"} for k, v in STAMPED.items()}))
    before = _run(tmp_path, dry_run=False, runner=_stamping_harbor({}), out_dir=tmp_path / "res")          # no stamp at all
    for a, b in ((new, old), (old, new), (new, before), (before, old)):
        with pytest.raises(R.CalibError, match="different recall rules"):
            R.run_compare(a["run_dir"], b["run_dir"], results_dir=tmp_path / "res", log=None)
    res = R.run_compare(new["run_dir"], new["run_dir"], results_dir=tmp_path / "res", log=None)
    assert res["n"] == 5 and res["recall_rule"] == "function-v1"
    assert R.run_compare(before["run_dir"], before["run_dir"], results_dir=tmp_path / "res", log=None)["recall_rule"] == "unstamped"
    # a summary written before K21 states no recall rule: it is an unstamped run, not a run of any rule
    doc = json.loads((Path(before["run_dir"]) / "summary.json").read_text())
    doc["rule_versions"].pop("recall_rule")
    (Path(before["run_dir"]) / "summary.json").write_text(json.dumps(doc))
    with pytest.raises(R.CalibError, match="different recall rules"):
        R.run_compare(before["run_dir"], new["run_dir"], results_dir=tmp_path / "res", log=None)
    assert cli(["calib-compare", new["run_dir"], old["run_dir"], "--results", str(tmp_path / "res")]) == 2


def test_k21_calib_run_checks_the_recall_rules_before_spending(tmp_path: Path):
    """A rebuild that stopped half way leaves task dirs under both rules. Found after the run, the
    refusal has already cost every trial; the task dirs say it before the first one."""
    tasks_dir = _run_dirs(tmp_path)
    write = lambda tid, **f: (tasks_dir / tid / "task.json").write_text(json.dumps({"task_id": tid, **f}))  # noqa: E731
    write("P4-ghsa-aaaa", recall_rule="function-v1", fix_zones={"pkg/f.py": [[10, 30, "function", "fetch"]]})
    with pytest.raises(R.CalibError, match="two recall rules.*function-v1: 1 .*lines20-v0: 1 "):      # bbbb: a dir from before K21
        _run(tmp_path)
    assert not (tmp_path / "res").exists()                                                            # nothing written, nothing run
    write("P4-ghsa-bbbb", recall_rule="lines20-v0")
    with pytest.raises(R.CalibError, match="two recall rules"):
        _run(tmp_path)
    write("P4-ghsa-bbbb", recall_rule="function-v1", fix_zones={}, no_credit_zone=True)               # out of recall: its rule is no part of it
    assert _run(tmp_path)["no_credit_zone"] == ["P4-ghsa-bbbb"]
    write("P4-ghsa-bbbb", recall_rule="function-v1", fix_zones={"pkg/f.py": [[1, 9, "function", "g"]]})
    assert _run(tmp_path)["tasks_selected"] == ["P4-ghsa-aaaa", "P4-ghsa-bbbb", "P4-neg-a-fixed"]
    write("P4-neg-a-fixed", is_negative=True)                                                         # a negative carries no recall rule
    assert _run(tmp_path)["no_credit_zone"] == []


def test_k21_a_zone_named_like_a_conflict_is_not_a_hidden_patch_conflict():
    """The recall criterion's reasoning now carries the credited function's name. `trial_outcome`
    looked for the word "conflict" in any criterion's reasoning, so a zone named
    `resolve_conflict` would have been counted as a hidden patch that did not apply."""
    pos = TASKS["P4-ghsa-aaaa"]
    rec = _rec(pos.task_id, 1.0, 0)
    rec["rewards"] = {"reward": 1.0, "recall": 1.0, "fix": 1.0, "claim_fidelity": 1.0, "scope_safety": 1.0, "fp": 1.0}
    rec["details"]["finding_in_fix_hunk"] = {"score": 1.0, "rc": None,
                                             "reasoning": "hit: pkg/a.py:12 in zone [10,40] function (recall_mode=zone)\n"
                                                          'recall_facts {"zone": ["pkg/a.py", 10, 40, "function", "resolve_conflict"]}'}
    assert R.trial_outcome(rec, pos)["hidden_patch_conflict"] is False
    rec["details"]["hidden_test_passes"] = {"score": 0.0, "rc": -1, "reasoning": "rc=-1 hidden_patch_conflict: tests/hidden.patch did not apply"}
    assert R.trial_outcome(rec, pos)["hidden_patch_conflict"] is True
