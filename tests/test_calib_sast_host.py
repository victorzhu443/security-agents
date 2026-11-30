"""calib-sast: host-side SAST baselines, graded by the verifier's own graders, over the gate-valid
tasks of one split. A tool failure is an error for the task, never "no findings". No tool, no docker."""
import json
import subprocess as sp
from pathlib import Path

import pytest

from evals import calib
from evals.calib import runner as R
from evals.calib import sast_host as H
import yaml
#: The fixtures place projects by the same draw the code uses, so they read the registry's seed
#: instead of assuming it (the seed is a production choice and changed once already).
REG_SEED = int(yaml.safe_load(calib.REGISTRY_FILE.read_text())["splits"]["seed"])

GOOD = "a" * 40
BASE = json.loads(R.TASKS_JSONL.read_text().splitlines()[0])          # a real record, for every Task field


def _proj(split: str, tag: str) -> str:
    return next(f"org/{tag}{i}" for i in range(300) if calib.split_of(f"org/{tag}{i}", REG_SEED) == split)


def _world(tmp_path: Path, ids, *, split="train", quarantined=(), no_verdict=(), no_clone=(), complete=True):
    """tasks.jsonl + task dirs (task.json with the hunks) + clones + a gate run, for `ids`; an id
    starting with N- is a negative. Every task is in `split` unless given as {id: split}."""
    tasks, work, rows = tmp_path / "tasks", tmp_path / "work", []
    splits = ids if isinstance(ids, dict) else {tid: split for tid in ids}
    for n, (tid, sp_) in enumerate(splits.items()):
        neg = tid.startswith("N-")
        rec = {**BASE, "task_id": tid, "repo": tid, "repo_url": f"https://example.invalid/{_proj(sp_, f't{n}x')}.git",
               "vuln_commit": GOOD, "commit": GOOD, "is_negative": neg, "property": "P4",
               "fix_files": [] if neg else ["pkg/fetch.py"], "fp_files": ["pkg/fetch.py"] if neg else [],
               "fix_test": ["python", "-m", "pytest", "t.py"], "split": "", "contamination": {}}
        rows.append(rec)
        (tasks / tid).mkdir(parents=True, exist_ok=True)
        (tasks / tid / "task.json").write_text(json.dumps({**rec, "fix_hunks": {} if neg else {"pkg/fetch.py": [[40, 45]]}}))
        if tid not in no_clone:
            (work / tid / ".git").mkdir(parents=True, exist_ok=True)
    jl = tmp_path / "tasks.jsonl"
    jl.write_text("".join(json.dumps(r) + "\n" for r in rows))
    gate = tmp_path / "gate"
    gate.mkdir(exist_ok=True)
    (gate / "validity.json").write_text(json.dumps({"run_id": "gate", "complete": complete, "results": [
        {"task_id": tid, "valid": tid not in quarantined, "reason": "noop_passes" if tid in quarantined else "", "details": {}}
        for tid in splits if tid not in no_verdict]}))
    return dict(work=work, tasks_dir=tasks, tasks_path=jl, validity=str(gate), out=tmp_path / "out", log=None, split=split)


def _fake(outputs, calls, heads=None, version="bandit 1.9.4"):
    """outputs: tid -> (rc, stdout) or 'timeout'; heads: tid -> HEAD sha (default: the task's commit)."""
    def run(argv, **kw):
        calls.append((list(argv), kw.get("cwd")))
        if argv[:2] == ["git", "-C"]:
            return sp.CompletedProcess(argv, 0, (heads or {}).get(Path(argv[2]).name, GOOD) + "\n", "")
        if argv[-1] == "--version":
            return sp.CompletedProcess(argv, 0, version + "\n", "")
        out = outputs[Path(kw["cwd"]).name]
        if out == "timeout":
            raise sp.TimeoutExpired(argv, kw["timeout"])
        return sp.CompletedProcess(argv, out[0], out[1], "boom" if out[0] else "")
    return run


def _bandit(*hits, errors=()):
    return json.dumps({"errors": list(errors), "results": [
        {"test_id": "B310", "test_name": "urllib_urlopen", "filename": f"./{f}", "line_number": n, "issue_severity": "MEDIUM"}
        for f, n in hits]})


def _rows(run_dir: Path):
    return {r["task_id"]: r for r in map(json.loads, (run_dir / "samples.jsonl").read_text().splitlines())}


def test_scores_recall_and_fpr_with_the_verifier_graders_and_refuses_wrong_trees(tmp_path: Path):
    ids = ["P4-hit", "P4-miss", "P4-wrongtree", "P4-noclone", "P4-broken", "P4-slow", "N-clean", "N-fp"]
    kw = _world(tmp_path, ids, no_clone=("P4-noclone",))
    outputs = {
        "P4-hit": (0, _bandit(("pkg/fetch.py", 50))),        # 50 is inside 45+20
        "P4-miss": (0, _bandit(("pkg/fetch.py", 200), ("pkg/other.py", 42))),
        "P4-broken": (2, "not json"),
        "P4-slow": "timeout",
        "N-clean": (0, _bandit()),
        "N-fp": (0, _bandit(("pkg/fetch.py", 3))),
    }
    calls = []
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, calls, heads={"P4-wrongtree": "b" * 40}), **kw)
    rows = _rows(run_dir)
    assert rows["P4-hit"]["score"] == 1.0 and "hunk-span" in rows["P4-hit"]["evidence"]
    assert rows["P4-miss"]["score"] == 0.0 and rows["P4-miss"]["n_findings"] == 2
    assert rows["N-clean"]["score"] == 1.0 and rows["N-fp"]["score"] == 0.0
    assert rows["P4-wrongtree"]["score"] is None and rows["P4-wrongtree"]["error"].startswith("clone_at_wrong_commit")
    assert rows["P4-noclone"]["error"] == "clone_missing"
    assert rows["P4-broken"]["error"].startswith("tool_error rc=2") and rows["P4-slow"]["error"].startswith("tool_timeout")
    # the tool never ran on a tree it could not vouch for
    scanned = {Path(c).name for a, c in calls if c and a[0] == "/x/bandit"}
    assert "P4-wrongtree" not in scanned and "P4-noclone" not in scanned

    s = json.loads((run_dir / "summary.json").read_text())
    assert (s["positives"], s["recall"], s["negatives"], s["fpr"]) == (2, 0.5, 2, 0.5)
    assert s["mode"] == "host" and s["version"] == "bandit 1.9.4" and set(s["errors"]) == {
        "P4-wrongtree", "P4-noclone", "P4-broken", "P4-slow"}
    assert s["complete"] is False and s["split"] == "train" and s["validity"]["run_id"] == "gate" and s["tasks_selected"] == sorted(ids)
    # findings exit 0 (--exit-zero), so any other exit is the tool failing
    assert s["argv"][-3:] == ["-t", H.BANDIT_TESTS, "--exit-zero"]
    report = (run_dir / "report.md").read_text()
    assert "recall on positives (n=2): 0.50" in report and "NOT COMPLETE" in report and "split train" in report


SEMGREP_RC7 = ('{"version":"1.185.0","results":[],"errors":[{"code":2,"level":"error","type":"SemgrepError","message":'
               '"WARNING: unable to find a config; path `missing-rules.yml` does not exist"},{"code":7,"level":"error","type":'
               '"SemgrepError","message":"invalid configuration file found (1 configs were invalid)"}],"paths":{"scanned":[]}}')


def test_a_tool_that_failed_is_an_error_for_the_task_never_no_findings(tmp_path: Path):
    """G4: semgrep 1.185.0 exits 7 on a config error and still prints valid JSON with "results": []
    (the text below is its real output). Only unparseable output was an error, so every task scored
    clean: recall 0.0, FPR 0.00, "not scored (errors): 0". bandit's `errors` list (files it could
    not parse) was dropped the same way."""
    ids = ["P4-rc7", "N-rc7", "N-warn", "N-rc1-clean", "N-noresults", "N-list", "N-banditerr", "N-ok"]
    kw = _world(tmp_path, ids)
    clean = '{"version":"1.185.0","results":[],"errors":[]}'
    partial = '{"results":[],"errors":[{"code":3,"level":"warn","type":"PartialParsing","message":"Syntax error at pkg/old.py"}]}'
    outputs = {"P4-rc7": (7, SEMGREP_RC7), "N-rc7": (7, SEMGREP_RC7), "N-warn": (0, partial), "N-rc1-clean": (1, clean),
               "N-noresults": (0, '{"version":"1.185.0"}'), "N-list": (0, "[]"), "N-ok": (0, clean), "N-banditerr": (0, clean)}
    run_dir = H.run_sast(tool="semgrep", binary="/x/semgrep", runner=_fake(outputs, [], version="1.185.0"), **kw)
    rows = _rows(run_dir)
    for tid in ids[:-2]:
        assert rows[tid]["score"] is None and rows[tid]["error"], tid
    assert rows["P4-rc7"]["error"].startswith("tool_error rc=7") and "unable to find a config" in rows["P4-rc7"]["error"]
    assert rows["N-warn"]["error"].startswith("tool_reported_errors (1)") and "PartialParsing" in rows["N-warn"]["error"]
    assert rows["N-rc1-clean"]["error"].startswith("tool_error rc=1")
    assert rows["N-noresults"]["error"].startswith("tool_output_unusable") and rows["N-list"]["error"].startswith("tool_output_unusable")
    assert rows["N-ok"]["score"] == 1.0 and rows["N-ok"]["error"] == ""
    s = json.loads((run_dir / "summary.json").read_text())
    assert (s["negatives"], s["fpr"], s["positives"], s["recall"]) == (2, 0.0, 0, None) and len(s["errors"]) == 6
    assert "not scored (errors): 6" in (run_dir / "report.md").read_text()
    # bandit: a file it could not parse is a scan that did not cover the tree
    legacy = _bandit(("pkg/fetch.py", 3), errors=[{"filename": "./pkg/legacy.py", "reason": "syntax error while parsing AST from file"}])
    row = H.scan_task(json.loads((kw["tasks_dir"] / "N-banditerr" / "task.json").read_text()), tool="bandit", work=kw["work"],
                      binary="/x/bandit", runner=_fake({"N-banditerr": (0, legacy)}, []))
    assert row["score"] is None and row["error"].startswith("tool_reported_errors (1)") and "legacy.py" in row["error"]


def test_rules_are_made_absolute_before_the_tool_runs_in_the_clone(tmp_path: Path, monkeypatch):
    """G4: the tool runs with cwd = the clone, so a relative --rules resolved nowhere (semgrep rc 7,
    scored clean) while rules_sha256 was computed from the invoking directory: the summary pinned
    a ruleset the tool never loaded."""
    kw = _world(tmp_path, ["N-a"])
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "ssrf.yml").write_text("rules: []\n")
    monkeypatch.chdir(tmp_path)
    calls = []
    run_dir = H.run_sast(tool="semgrep", binary="/x/semgrep", rules="rules/ssrf.yml",
                         runner=_fake({"N-a": (0, '{"results":[],"errors":[]}')}, calls, version="1.185.0"), **kw)
    scan = next(a for a, cwd in calls if cwd and a[0] == "/x/semgrep")
    assert scan[scan.index("--config") + 1] == str((tmp_path / "rules" / "ssrf.yml").resolve())
    s = json.loads((run_dir / "summary.json").read_text())
    import hashlib
    assert s["rules_sha256"] == hashlib.sha256(b"rules: []\n").hexdigest() and s["argv"] == scan
    # a --rules path that is not there is refused before any scan (it is a local file by definition)
    with pytest.raises(R.CalibError, match="does not exist"):
        H.run_sast(tool="semgrep", binary="/x/semgrep", rules="rules/missing.yml", runner=_fake({}, []), **kw)
    argv = H.tool_argv("semgrep", "semgrep", str(tmp_path / "rules.yml"))
    assert argv[argv.index("--config") + 1] == str(tmp_path / "rules.yml")
    assert "--metrics" in argv and argv[argv.index("--metrics") + 1] == "off"
    report = H.adapt("semgrep", {"results": [{"check_id": "ssrf", "path": "pkg/fetch.py", "start": {"line": 41},
                                              "extra": {"severity": "ERROR", "message": "m"}}]}, commit=GOOD)
    assert report["findings"][0]["file"] == "pkg/fetch.py" and report["findings"][0]["line"] == 41
    assert report["findings"][0]["property"] == "P4"


def test_the_task_list_is_one_split_of_tasks_jsonl_valid_in_the_gate(tmp_path: Path):
    """G5: the task list was every directory holding a task.json: no split, the sealed test split
    pooled in, stale and quarantined dirs included, so the baseline's numbers were over another
    task set than any calib-run."""
    ids = {"P4-train": "train", "N-train": "train", "P4-quarantined": "train", "P4-val": "validation", "P4-test": "test"}
    kw = _world(tmp_path, ids, quarantined=("P4-quarantined",))
    stale = kw["tasks_dir"] / "P4-stale"                                # a dir with a task.json and no record
    stale.mkdir()
    (stale / "task.json").write_text((kw["tasks_dir"] / "P4-train" / "task.json").read_text().replace("P4-train", "P4-stale"))
    (kw["work"] / "P4-stale" / ".git").mkdir(parents=True)
    outputs = {tid: (0, _bandit()) for tid in list(ids) + ["P4-stale"]}
    calls = []
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, calls), **kw)
    assert sorted(_rows(run_dir)) == ["N-train", "P4-train"]
    assert {Path(c).name for a, c in calls if c and a[0] == "/x/bandit"} == {"N-train", "P4-train"}
    s = json.loads((run_dir / "summary.json").read_text())
    assert s["tasks_quarantined"] == {"P4-quarantined": "noop_passes"} and s["complete"] is True
    # the sealed split: refused without the unseal flag, as in calib-run
    with pytest.raises(R.SealedTestError):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **{**kw, "split": "test"})
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), unseal_test=True, **{**kw, "split": "test"})
    assert sorted(_rows(run_dir)) == ["P4-test"]
    with pytest.raises(R.CalibError, match="--split"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **{**kw, "split": "all"})
    # validity is enforced as in calib-run: no gate run, an unfinished one, a task with no verdict
    with pytest.raises(R.CalibError, match="no validity.json"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **{**kw, "validity": str(tmp_path / "nowhere")})
    kw2 = _world(tmp_path / "w2", ["P4-a", "P4-b"], no_verdict=("P4-b",))
    with pytest.raises(R.CalibError, match="no verdict"):
        H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake({}, []), **kw2)
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake({"P4-a": (0, _bandit())}, []),
                         allow_incomplete_validity=True, **kw2)
    assert sorted(_rows(run_dir)) == ["P4-a"] and json.loads((run_dir / "summary.json").read_text())["tasks_no_verdict"] == ["P4-b"]
    # --only narrows the split's valid tasks; it cannot reach outside them
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), only=["N-train", "P4-val"], **kw)
    assert sorted(_rows(run_dir)) == ["N-train"]
    # a recorded task whose dir has no task.json has no hunks to grade against: an error row
    (kw["tasks_dir"] / "P4-train" / "task.json").unlink()
    run_dir = H.run_sast(tool="bandit", binary="/x/bandit", runner=_fake(outputs, []), **kw)
    assert _rows(run_dir)["P4-train"]["error"] == "task_json_missing"


def test_cli_refuses_when_the_tool_is_not_installed_and_needs_a_split(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(H.shutil, "which", lambda _: None)
    assert H._sast_main(["--tool", "bandit", "--work", str(tmp_path), "--split", "train"]) == 2
    assert "not found" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        H._sast_main(["--tool", "bandit", "--work", str(tmp_path)])       # --split is required
    # run through the dispatcher, a refusal is exit 2; a run with unscored tasks is exit 1
    from evals.__main__ import main as cli
    monkeypatch.setattr(H.shutil, "which", lambda _: "/x/bandit")
    assert cli(["calib-sast", "--tool", "bandit", "--work", str(tmp_path), "--split", "train",
                "--validity", str(tmp_path / "nowhere")]) == 2
    assert "no validity.json" in capsys.readouterr().err
