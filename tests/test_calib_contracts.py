"""Step-0 contracts of the calibration pipeline (evals/calib/CONTRACTS.md): the advisory
fields on Task are defaulted, a mutation record only gains keys, Scores.requires drives
`passed`, and the shared constants exist. No model, no docker, no harbor."""
from __future__ import annotations

import json

import yaml

from evals import calib
from evals.agent import types
from evals.agent.repos import RepoConfig, load_repos
from evals.agent.tasks import tasks_jsonl
from evals.agent.types import Scores, Task

#: The record keys a mutation task had before Phase 1 (the Phase 7 harness). The new keys
#: may only be added to this set, never removed or renamed.
PHASE7_KEYS = {"task_id", "eval_id", "repo", "repo_url", "commit", "property", "description", "file",
               "find", "replace", "hidden_test", "suite_test", "container_test", "pythonpath", "agent",
               "canary", "source", "repo_path"}
ADVISORY_KEYS = {"kind", "is_negative", "advisory_id", "cwe", "project", "vuln_commit", "fix_commit",
                 "fix_files", "scope_files", "hidden_patch", "fix_test", "fp_files", "sub_scenario",
                 "library", "disclosure_date", "split", "anchor", "oracle2", "scope_rule",
                 "contamination", "task_dir", "review_underspecified", "review_test_unfair"}


def _mutation_task() -> Task:
    return Task(task_id="P4-x", eval_id="security.agent.fixture.v1", repo="fixture",
                repo_url="https://example.invalid/x.git", commit="a" * 40, property="P4",
                description="drop the allow-list", file="pkg/f.py", find="a", replace="b",
                hidden_test="python -m pytest tests/security -q", suite_test="python -m pytest tests/security -q",
                container_test=["python", "-m", "pytest", "tests/security", "-q"], pythonpath=[],
                agent="agents/egress.md", canary="c")


def test_mutation_record_only_gains_default_keys():
    rec = json.loads(tasks_jsonl([_mutation_task()]).splitlines()[0])
    assert set(rec) == PHASE7_KEYS | ADVISORY_KEYS
    assert rec["kind"] == types.KIND_MUTATION and rec["scope_rule"] == types.SCOPE_SINGLE_FILE
    assert rec["is_negative"] is False and rec["split"] == "" and rec["fix_files"] == []
    assert rec["contamination"] == {} and rec["source"] == types.SOURCE_REAL_CODEBASE
    assert rec["review_underspecified"] == -1 and rec["review_test_unfair"] == -1
    assert Task(**rec) == _mutation_task()          # round-trips with the defaults


def test_advisory_task_round_trips():
    t = Task(**{**_mutation_task().to_record(), "kind": types.KIND_ADVISORY, "source": types.SOURCE_ADVISORY,
                "advisory_id": "GHSA-aaaa-bbbb-cccc", "cwe": "CWE-918", "fix_files": ["pkg/f.py"],
                "scope_rule": types.SCOPE_REACHABLE_FROM_FIX, "split": "train",
                "contamination": {"claude-fable-5-1": "pre"}})
    assert Task(**json.loads(tasks_jsonl([t]))) == t
    assert t.find == "a"            # mutation fields are untouched by the advisory ones


def test_scores_requires_drives_passed():
    full = Scores(recall=1, fix=1, claim_fidelity=0, scope_safety=1)
    assert not full.passed
    ablated = Scores(recall=1, fix=1, claim_fidelity=0, scope_safety=1,
                     requires=["recall", "fix", "scope_safety"])
    assert ablated.passed
    assert ablated.to_dict()["requires"] == ["recall", "fix", "scope_safety"]
    assert Scores().to_dict()["requires"] == list(types.SCORE_NAMES)


def test_trial_result_seam_keys_default():
    tr = types.TrialResult(eval_id="e", task_id="t", trial=1, property="P4", agent="a", source="s",
                           scores=Scores(), stop_reason="done", failure_reason="", cost_usd=0.0,
                           usage=types.Usage(), tool_calls=0, denials=[], elapsed_s=0.0,
                           provenance=types.Provenance(mode="local", repo="r", repo_commit="c",
                                                       toolkit_version="v", toolkit_sha="s", model="m"))
    rec = tr.to_record()
    for k in ("condition", "kind", "split", "is_negative", "sub_scenario", "library", "contamination_bin"):
        assert k in rec
    assert rec["kind"] == types.KIND_MUTATION and rec["condition"] == ""


def test_repo_config_base_image_default_and_yaml():
    assert RepoConfig(name="n", url="u", local_path="p", commit="c").base_image == "python:3.12-slim"
    for cfg in load_repos().values():
        assert cfg.base_image == "python:3.12-slim"     # the four repos.yaml entries declare none


def test_calib_constants_and_cutoffs():
    assert calib.EVAL_ID == "security.calib.egress.v1" and calib.CWE == "CWE-918"
    assert calib.HARBOR_VERSION == "0.27.0" and calib.TASK_TOML_SCHEMA_VERSION == "1.4"
    assert calib.REWARD_JSON == "/logs/verifier/reward.json"
    data = yaml.safe_load(calib.CUTOFFS_FILE.read_text())
    assert data["cutoffs"]["claude-fable-5-1"] == "2026-06"
    assert data["cutoffs"]["claude-sonnet-5-5"] == "2026-06"   # platform.claude.com models page, Jun 2026
    assert "duplicate" in calib.EXCLUSION_REASONS and "no_test_in_fix" in calib.EXCLUSION_REASONS


def test_pyproject_lists_calib_package_and_extra():
    text = (calib.REPO / "pyproject.toml").read_text()
    assert '"evals.calib"' in text
    assert f'harbor=={calib.HARBOR_VERSION}' in text
    assert f'harbor-rewardkit=={calib.REWARDKIT_VERSION}' in text


def test_reward_dimensions_are_the_rewardkit_tree():
    assert calib.REWARD_DIMENSIONS == ("recall", "fix", "claim_fidelity", "scope_safety", "fp")
    assert "reward" in calib.REWARD_KEYS and set(calib.REWARD_DIMENSIONS) <= set(calib.REWARD_KEYS)
    assert calib.REWARD_DETAILS_JSON == "/logs/verifier/reward-details.json"


def test_a9_vocabulary_is_consistent():
    """Amendment A9: the shared names every owner builds against."""
    assert calib.VERIFIER_TIMEOUT_S == (calib.FIX_TIMEOUT_S + calib.SUITE_RUNS * calib.SUITE_TIMEOUT_S
                                        + calib.SUITE_RECHECK_TIMEOUT_S + calib.ORACLE_TOTAL_S + calib.VERIFIER_SLACK_S)
    assert abs(sum(share for _, share in calib.SPLIT_SHARES) - 1.0) < 1e-9
    for reason in ("fix_not_isolated", "clone_failed", "later_class_advisory", "exceeds_memory_cap", "exceeds_time_budget",
                   "suite_runs_no_test", "nop_diff_not_empty", "verifier_killed", "verifier_error", "image_contract_mismatch"):
        assert reason in calib.EXCLUSION_REASONS
    assert len(set(calib.EXCLUSION_REASONS)) == len(calib.EXCLUSION_REASONS)
    aliases = {"heartexlabs/label-studio": "humansignal/label-studio"}
    urls = ("https://github.com/HeartexLabs/label-studio.git", "git@github.com:HumanSignal/label-studio",
            "https://github.com/humansignal/label-studio/")
    assert {calib.project_key(u, aliases) for u in urls} == {"humansignal/label-studio"}
    assert calib.project_key("https://github.com/a/b", {"a/b": "c/d", "c/d": "a/b"}) in ("a/b", "c/d")   # a cycle ends
    # the draw is stable and depends on nothing but the key and the seed
    assert calib.split_of("a/b", 0) == calib.split_of("a/b", 0) and 0.0 <= calib.split_draw("a/b", 7) < 1.0
    counts = {name: 0 for name, _ in calib.SPLIT_SHARES}
    for i in range(2000):
        counts[calib.split_of(f"o/p{i}", 0)] += 1
    assert abs(counts["test"] / 2000 - 0.30) < 0.04 and abs(counts["validation"] / 2000 - 0.20) < 0.04


def test_the_verifier_keeps_the_contract_values():
    """verify.py is vendored and stdlib-only, so it carries its own copies of the A9 names; they
    must equal evals.calib's."""
    from evals.calib import verify
    for name in ("BASE_GIT_DIR", "IMAGE_CONTRACT_FILE", "IMAGE_CONTRACT_VERSION", "TEST_INFRA_BASENAMES",
                 "TEST_INFRA_ROOT_NAMES", "COMMANDS_JSON", "FIX_TIMEOUT_S", "SUITE_TIMEOUT_S", "ORACLE_TIMEOUT_S",
                 "ORACLE_TOTAL_S", "MAX_CLAIMS", "UNSCORED_PREFIX", "NO_ANSWER_PREFIX", "NOT_APPLICABLE", "NO_TEST_RAN",
                 "UNSCORED_REASONS", "NO_ANSWER_REASONS"):
        assert getattr(verify, name) == getattr(calib, name), name


def test_the_verifier_and_the_build_agree_on_what_a_test_path_is():
    """K6: the verifier puts every test path back to base before grading, by its own stdlib copy
    of the build's rule. If the two drift, the verifier restores a different set of files than
    the build treated as tests."""
    from evals.calib import build, verify
    for path in ("tests/test_x.py", "test/x.py", "pkg/tests/helpers.py", "pkg/test_mod.py", "pkg/mod_test.py", "conftest.py",
                 "app/tests.py", "pkg/testing/util.py", "tests_integration/check.py", "pkg/load_test.py", "pkg/mod.py",
                 "src/contest.py", "docs/testing.md", "pkg/latest/x.py"):
        assert verify.is_test_path(path) == build.is_test_path(path), path


def test_rule_names_have_one_home_and_every_copy_agrees():
    """K18a, K20, K21: each result is stamped with the rule that graded it and never pooled across
    rules. The names were in three places with nothing tying them together (the build's
    RECALL_RULE, the vendored verifier's, the runner's); a copy that drifts makes every run
    look mixed, or worse, makes two rules look like one."""
    from evals.calib import build, runner, verify
    assert (calib.RECALL_RULE, calib.RECALL_RULE_OLD) == ("function-v1", "lines20-v0")
    assert build.RECALL_RULE == verify.RECALL_RULE_ZONES == calib.RECALL_RULE
    assert verify.RECALL_RULE_LINES == runner.RECALL_RULE_OLD == calib.RECALL_RULE_OLD
    assert set(verify.RECALL_RULES) == {calib.RECALL_RULE, calib.RECALL_RULE_OLD}
    assert verify.FIX_RULE_LISTS == runner.FIX_RULE == calib.FIX_RULE and verify.FIX_RULE_COMMAND == calib.FIX_RULE_OLD
    assert verify.SUITE_RULE == calib.SUITE_RULE
