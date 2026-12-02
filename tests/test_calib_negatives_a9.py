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
    assert neg.container_test == pos.container_test == ["python", "-m", "pytest", "libs/core/tests/unit_tests", "-q", "-p", "no:cacheprovider", "--continue-on-collection-errors"]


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


# --------------------------------------------------------------------- B3: a fixed twin must be fixed

UPLOADER = "from .io import url_is_local\nimport urllib.request\n\n\ndef load(u):\n    if url_is_local(u){extra}:\n        raise ValueError(u)\n    return urllib.request.urlopen(u)\n"
IO_V1 = "def url_is_local(u):\n    return u.startswith('http://127.')\n"
IO_V2 = "def url_is_local(u):\n    return True  # every reserved range\n"


def _helper_repo(root: Path) -> dict:
    """An uploader that calls a helper. fix1 hardens the uploader (the positive's fix, where the
    twin sits); fix2, later, repairs the helper the uploader calls (label-studio's shape)."""
    repo = _repo(root)
    c0 = _commit(repo, {"app/__init__.py": "", "app/io.py": IO_V1, "app/uploader.py": UPLOADER.format(extra=""),
                        "tests/test_up.py": TEST_OK, "tests/test_more.py": TEST_OK}, "initial")
    fix1 = _commit(repo, {"app/uploader.py": UPLOADER.format(extra=" or u.startswith('file:')"), "tests/test_up.py": TEST_OK2},
                   "refuse local files (#5)")
    fix2 = _commit(repo, {"app/io.py": IO_V2, "tests/test_more.py": TEST_OK2}, "url_is_local missed most reserved ranges (#8)")
    return {"repo": repo, "c0": c0, "fix1": fix1, "fix2": fix2}


def test_a_twin_needs_every_other_class_advisory_of_its_project_fixed_at_its_commit(tmp_path):
    """B3: a later advisory counted only when its fix touched the twin's own files, only
    `fix_commit` was read, and an advisory with no fix commit, or one the clone lacked, was
    assumed fixed (6 of 20 recorded twins went through that branch). label-studio's 2022 twin
    kept the hole its 2024 advisory fixed in a helper the twin's file calls."""
    h = _helper_repo(tmp_path)
    repo, fix1, fix2 = h["repo"], h["fix1"], h["fix2"]
    unfixed = lambda at, *advs: negatives.unfixed_class_advisories(repo, at, list(advs), skip_id="GHSA-self")   # noqa: E731
    helper = {"ghsa_id": "GHSA-helper", "fix_commit": fix2, "disclosure_date": "2030-01-01"}
    assert unfixed(fix1, helper) == ["GHSA-helper"]                     # another file, the same hole
    assert unfixed(fix2, helper) == []                                  # fixed at (or before) the twin's commit
    assert unfixed(fix1, {"ghsa_id": "GHSA-self", "fix_commit": fix2}) == []            # the twin's own advisory
    assert unfixed(fix2, {"ghsa_id": "GHSA-before", "fix_commit": fix1}) == []
    # "no fix commit known" and "fix commit not in the repository" are not "fixed", whatever the dates
    assert unfixed(fix2, {"ghsa_id": "GHSA-nofix", "fix_commit": "", "disclosure_date": "2020-01-01"}) == ["GHSA-nofix"]
    assert unfixed(fix2, {"ghsa_id": "GHSA-gone", "fix_commit": "f" * 40, "disclosure_date": "2020-01-01"}) == ["GHSA-gone"]
    # the fix is read from fix_refs too: a commit URL, a pull request, several commits
    by_url = {"ghsa_id": "GHSA-byurl", "fix_commit": "", "fix_refs": [f"{URL}/commit/{fix2}"]}
    by_pull = {"ghsa_id": "GHSA-bypull", "fix_commit": "", "fix_refs": [f"{URL}/pull/8"]}
    both = {"ghsa_id": "GHSA-both", "fix_commit": fix1, "fix_refs": [f"{URL}/commit/{fix1}", f"{URL}/commit/{fix2}"]}
    part_gone = {"ghsa_id": "GHSA-partgone", "fix_commit": "", "fix_refs": [f"{URL}/commit/{fix1}", f"{URL}/commit/{'e' * 40}"]}
    assert unfixed(fix1, by_url, by_pull, both) == ["GHSA-both", "GHSA-bypull", "GHSA-byurl"]
    assert unfixed(fix2, by_url, by_pull, both) == [] and unfixed(fix2, part_gone) == ["GHSA-partgone"]
    # the twin itself
    pos = _positive(tmp_path, repo, fix_commit=fix1)
    assert pos.fix_files == ["app/uploader.py"]
    with pytest.raises(negatives.NegativeExcluded) as e:
        negatives.build_negative(pos, kind="fixed", class_advisories=[{"ghsa_id": pos.advisory_id, "fix_commit": fix1}, helper],
                                 **_kw(tmp_path, tasks_dir=tmp_path / "t"))
    assert e.value.reason == "later_class_advisory" and e.value.note == "GHSA-helper" and not (tmp_path / "t").exists()
    assert "later_class_advisory" in negatives.NEGATIVE_EXCLUSION_REASONS and "later_class_advisory" in calib.EXCLUSION_REASONS
    assert "later_advisory_same_files" not in negatives.NEGATIVE_EXCLUSION_REASONS


def test_the_twin_is_the_newest_class_fix_of_the_project_by_commit_order(tmp_path):
    """B3: twins were tried newest DISCLOSURE first. flyto-core's twin sat at a July commit for an
    advisory disclosed in November; the project's other fix, committed later, was not in it."""
    h = _helper_repo(tmp_path)
    repo, fix1, fix2 = h["repo"], h["fix1"], h["fix2"]
    # the earlier commit is the later disclosure
    early = _positive(tmp_path, repo, ghsa_id="GHSA-earl-earl-earl", fix_commit=fix1, disclosure_date="2025-11-01")
    late = _positive(tmp_path, repo, ghsa_id="GHSA-late-late-late", fix_commit=fix2, disclosure_date="2025-07-01")
    advisories = [{"ghsa_id": t.advisory_id, "project": t.project, "repo_url": t.repo_url, "fix_commit": t.fix_commit}
                  for t in (early, late)]
    res = negatives.build_twins([early, late], advisories, log=None, **_kw(tmp_path))
    assert res["built"] == ["P4-neg-example-pkg-fixed"]
    twin = res["tasks"][0]
    assert twin.commit == fix2 and twin.advisory_id == "GHSA-late-late-late"
    assert [(x["entry"], x["reason"]) for x in res["excluded"]] == [("GHSA-earl-earl-earl", "duplicate_project")]
    # a third class advisory of the project, not a built positive and not fixed at that commit: no twin at all
    open_one = {"ghsa_id": "GHSA-open-open-open", "project": "Example/Pkg", "repo_url": "", "fix_commit": ""}
    res = negatives.build_twins([early, late], advisories + [open_one], log=None, **_kw(tmp_path, tasks_dir=tmp_path / "t2"))
    assert res["built"] == [] and {x["reason"] for x in res["excluded"]} == {"later_class_advisory"}


def test_one_repository_under_two_names_gets_one_twin(tmp_path):
    """K9: the two label-studio positives carry heartexlabs/ and HumanSignal/, so each name got
    its own twin, and the older one never met the later advisories."""
    h = _helper_repo(tmp_path)
    repo, fix1, fix2 = h["repo"], h["fix1"], h["fix2"]
    old = _positive(tmp_path, repo, ghsa_id="GHSA-oldd-oldd-oldd", project="OldOrg/pkg", fix_commit=fix1, disclosure_date="2022-10-04")
    new = _positive(tmp_path, repo, ghsa_id="GHSA-neww-neww-neww", project="NewOrg/pkg", fix_commit=fix2, disclosure_date="2024-01-31")
    advisories = [{"ghsa_id": t.advisory_id, "project": t.project, "fix_commit": t.fix_commit} for t in (old, new)]
    res = negatives.build_twins([old, new], advisories, aliases={"oldorg/pkg": "neworg/pkg"}, log=None, **_kw(tmp_path))
    assert res["built"] == ["P4-neg-neworg-pkg-fixed"] and res["tasks"][0].commit == fix2
    assert res["tasks"][0].project == "NewOrg/pkg"                      # the name the project has now
    assert [(x["entry"], x["reason"]) for x in res["excluded"]] == [("GHSA-oldd-oldd-oldd", "duplicate_project")]


# --------------------------------------------------------------------- K3: fp_files is information

def test_a_negative_is_not_excluded_for_having_no_fp_files(tmp_path):
    """K3 (B4): any class finding on a negative is a false positive, on whatever file. fp_files
    used to be the only place one counted, so a project with none was refused
    (`no_http_client_files`); and the import scan behind it listed only fastapi's scripts/ and
    missed httpx's own _client.py."""
    clean = _repo(tmp_path, "clean")
    head = _commit(clean, {"pkg/__init__.py": "", "pkg/core.py": "import json\n", "tests/test_core.py": TEST_OK}, "initial")
    stub = negatives._clean_stub({"project": "example/quiet", "repo_url": str(clean), "commit": head}, CANARY)
    neg = negatives.build_negative(stub, kind="clean", **_kw(tmp_path))
    assert neg.task_id == "P4-neg-example-quiet-clean" and neg.is_negative and neg.fp_files == []
    assert "no_http_client_files" not in negatives.NEGATIVE_EXCLUSION_REASONS
    # still written when there is something to say
    _commit(clean, {"pkg/net.py": "import requests\n"}, "a client")
    head2 = _git(clean, "rev-parse", "HEAD")
    stub2 = negatives._clean_stub({"project": "example/loud", "repo_url": str(clean), "commit": head2}, CANARY)
    assert negatives.build_negative(stub2, kind="clean", **_kw(tmp_path)).fp_files == ["pkg/net.py"]


# --------------------------------------------------------------------- K21: a negative has no zones

def test_a_negative_carries_empty_zones_and_is_never_flagged_no_credit_zone(tmp_path):
    """K21 (impact): negatives are written through the positive builder's `task_record`, with no
    hunks. A negative has nothing to credit by design: empty zones, the rule's name like every
    task of the build, and never `no_credit_zone`, which means a positive nobody can be shown to
    have found."""
    import tomllib
    repo = _repo(tmp_path)
    _base(repo)
    # a positive whose only source hunk is an import: it is itself flagged
    fix = _commit(repo, {"pkg/send.py": SEND_VULN.replace("import urllib.request\n", "import urllib.request\nimport os\n"),
                         "tests/test_send.py": TEST_OK2}, "the fix")
    pos = _positive(tmp_path, repo, fix_commit=fix)
    assert json.loads((tmp_path / "tasks" / pos.task_id / "task.json").read_text())["no_credit_zone"] is True
    twin = negatives.build_negative(pos, kind="fixed", **_kw(tmp_path))
    clean = _repo(tmp_path, "clean")
    head = _commit(clean, {"pkg/__init__.py": "", "pkg/net.py": "import requests\n", "tests/test_net.py": TEST_OK}, "initial")
    stub = negatives._clean_stub({"project": "example/other", "repo_url": str(clean), "commit": head}, CANARY)
    other = negatives.build_negative(stub, kind="clean", **_kw(tmp_path))
    assert (twin.task_id, other.task_id) == ("P4-neg-example-pkg-fixed", "P4-neg-example-other-clean")
    for neg in (twin, other):
        d = tmp_path / "tasks" / neg.task_id
        rec = json.loads((d / "task.json").read_text())
        assert rec["is_negative"] is True and rec["fix_hunks"] == {} and rec["fix_zones"] == {} and rec["uncredited_hunks"] == []
        assert rec["recall_rule"] == "function-v1" and rec["no_credit_zone"] is False and rec["zone_fallback"] is False
        assert (d / "tests" / "task.json").read_text() == (d / "task.json").read_text()
        md = tomllib.loads((d / "task.toml").read_text())["metadata"]
        for k in ("fix_hunks", "fix_zones", "uncredited_hunks", "recall_rule", "no_credit_zone", "zone_fallback"):
            assert md[k] == rec[k], k
