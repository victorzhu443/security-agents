"""Negative controls after the 2026-11-30 audit (evals/calib/CONTRACTS.md, amendment A9: K3, K9,
K13 and finding B3) — on FAKE git repositories made in tmp. No network, no docker, no model."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

from evals import calib
from evals.agent.types import Task
from evals.calib import build, negatives

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_calib_build import (CANARY, SEND_FIXED, SEND_VULN, SUB_PYPROJECT, TEST_OK, TEST_OK2, URL, _base, _build_a9,  # noqa: E402
                              _commit, _git, _repo)


def _kw(root: Path, **over) -> dict:
    kw = dict(work=root / "work", tasks_dir=root / "tasks", canary=CANARY, repos_file=root / "repos.yaml",
              verify_source=root / "no-assets")
    kw.update(over)
    return kw


def _positive(root: Path, repo: Path, **cand) -> Task:
    """A built positive of the fake upstream `repo` (its fix: SEND_VULN -> SEND_FIXED)."""
    task, reason, _ = _build_a9(repo, root, **cand)
    assert reason is None, reason
    return task


def _lines(path: Path) -> dict:
    return {json.loads(l)["task_id"]: l for l in path.read_text().splitlines() if l.strip()}


# --------------------------------------------------------------------- K13: a failed clone

def test_a_negative_whose_clone_fails_keeps_its_earlier_task(tmp_path):
    """K13 (B10): a twin whose clone failed was excluded `other`, and merge_tasks_jsonl then
    removed the record and the task dir built on an earlier run."""
    from evals.calib import runner as R
    repo = _repo(tmp_path)
    _base(repo)
    fix = _commit(repo, {"pkg/send.py": SEND_FIXED, "tests/test_send.py": TEST_OK2}, "check the destination")
    pos = _positive(tmp_path, repo, fix_commit=fix)
    build.write_tasks_jsonl([pos], tmp_path / "tasks.jsonl")
    clean = _repo(tmp_path, "clean")
    head = _commit(clean, {"pkg/__init__.py": "", "pkg/net.py": "import requests\n", "tests/test_net.py": TEST_OK}, "initial")
    sel = {"negatives": {"clean": [{"project": "example/other", "repo_url": str(clean), "commit": head}]}}
    (tmp_path / "sel.yaml").write_text(yaml.safe_dump(sel))
    (tmp_path / "cands.jsonl").write_text(json.dumps({"_meta": {}}) + "\n")
    kw = dict(selection_path=tmp_path / "sel.yaml", candidates_path=tmp_path / "cands.jsonl", tasks_path=tmp_path / "tasks.jsonl",
              log=None, **_kw(tmp_path))
    ids = ["P4-neg-example-other-clean", "P4-neg-example-pkg-fixed"]
    assert sorted(R.run_negatives(**kw)["built"]) == ids
    before = _lines(tmp_path / "tasks.jsonl")
    repo.rename(tmp_path / "unreachable")                               # neither remote answers on this run
    clean.rename(tmp_path / "unreachable-too")
    res = R.run_negatives(fresh=True, **kw)
    assert res["built"] == [] and sorted(res["kept"]) == ids and res["removed"] == []
    assert sorted((x["entry"], x["reason"]) for x in res["excluded"]) == [("GHSA-aaaa-bbbb-cccc", "clone_failed"),
                                                                          ("example/other", "clone_failed")]
    assert _lines(tmp_path / "tasks.jsonl") == before                   # every record as it was
    for tid in ids:
        assert (tmp_path / "tasks" / tid / "task.toml").is_file()
    assert "clone_failed" in negatives.NEGATIVE_EXCLUSION_REASONS and "clone_failed" in calib.EXCLUSION_REASONS
    # nothing earlier to keep: excluded, and nothing written
    with pytest.raises(negatives.NegativeExcluded) as e:
        negatives.build_negative(pos, kind="fixed", **_kw(tmp_path, work=tmp_path / "w2", tasks_dir=tmp_path / "t2"))
    assert e.value.reason == "clone_failed" and e.value.note and not (tmp_path / "t2").exists()


# --------------------------------------------------------------------- K6: the suite directory

def test_a_fixed_twin_runs_the_suite_that_holds_its_positives_fix_tests(tmp_path):
    """K6 (B5): a twin's suite was detected like a clean project's, so langchain's twin ran
    libs/core/tests/benchmarks while the fix tests are under libs/core/tests/unit_tests."""
    repo = _repo(tmp_path, "mono")
    _commit(repo, {"libs/core/pyproject.toml": SUB_PYPROJECT, "libs/core/core/__init__.py": "", "libs/core/core/send.py": SEND_VULN,
                   "libs/core/tests/unit_tests/test_send.py": TEST_OK, "libs/core/tests/unit_tests/test_more.py": TEST_OK,
                   "libs/core/tests/benchmarks/test_bench.py": TEST_OK}, "initial")
    fix = _commit(repo, {"libs/core/core/send.py": SEND_FIXED, "libs/core/tests/unit_tests/test_send.py": TEST_OK2}, "check the destination")
    pos = _positive(tmp_path, repo, fix_commit=fix)
    neg = negatives.build_negative(pos, kind="fixed", **_kw(tmp_path))
    assert neg.container_test == pos.container_test == ["python", "-m", "pytest", "libs/core/tests", "-q", "-x", "-p", "no:cacheprovider"]


# --------------------------------------------------------------------- K9: one repository, one project

def test_class_advisories_are_matched_by_project_key(tmp_path):
    """K9 (B3, first gap): advisories were matched on the project or URL string, so the twin of
    heartexlabs/label-studio saw one class advisory; candidates.jsonl holds two later ones under
    HumanSignal/label-studio, the same repository after its rename."""
    advs = [{"_meta": {}}, {"ghsa_id": "A", "project": "OldOrg/Pkg", "repo_url": "https://github.com/OldOrg/Pkg"},
            {"ghsa_id": "B", "project": "neworg/pkg", "repo_url": "https://github.com/NewOrg/pkg.git"},
            {"ghsa_id": "C", "project": "other/pkg", "repo_url": "https://github.com/other/pkg"}]
    find = lambda *a, **kw: [x["ghsa_id"] for x in negatives.class_advisories_for(*a, **kw)]   # noqa: E731
    assert find("oldorg/pkg", "https://github.com/oldorg/pkg", advs, aliases={}) == ["A"]
    assert find("oldorg/pkg", "https://github.com/oldorg/pkg", advs, aliases={"oldorg/pkg": "neworg/pkg"}) == ["A", "B"]
    assert find("NewOrg/Pkg", "", advs, aliases={"oldorg/pkg": "neworg/pkg"}) == ["A", "B"]
    # the real case, with the selection file's aliases
    cands = [json.loads(l) for l in calib.CANDIDATES_FILE.read_text().splitlines() if l.strip()]
    got = find("heartexlabs/label-studio", "https://github.com/heartexlabs/label-studio", cands)
    assert got == ["GHSA-pc6f-259w-w3j6", "GHSA-p59w-9gqw-wj8r", "GHSA-m238-fmcw-wh58"]
