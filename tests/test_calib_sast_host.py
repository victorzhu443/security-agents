"""calib-sast: host-side SAST baselines, graded by the verifier's own graders. No tool, no docker."""
import json
import subprocess as sp
from pathlib import Path

from evals.calib import sast_host as H

GOOD = "a" * 40


def _task(tasks_dir: Path, tid: str, *, negative=False, commit=GOOD):
    d = tasks_dir / tid
    d.mkdir(parents=True)
    rec = {"task_id": tid, "vuln_commit": commit, "commit": commit, "is_negative": negative,
           "fix_files": [] if negative else ["pkg/fetch.py"],
           "fix_hunks": {} if negative else {"pkg/fetch.py": [[40, 45]]},
           "fp_files": ["pkg/fetch.py"] if negative else [], "fix_test": ["python", "-m", "pytest", "t.py"]}
    (d / "task.json").write_text(json.dumps(rec))
    return rec


def _clone(work: Path, tid: str):
    (work / tid / ".git").mkdir(parents=True)


def _fake(heads, outputs, calls):
    """heads: tid -> HEAD sha; outputs: tid -> (rc, stdout) or 'timeout'."""
    def run(argv, **kw):
        calls.append((list(argv), kw.get("cwd")))
        if argv[:2] == ["git", "-C"]:
            return sp.CompletedProcess(argv, 0, heads[Path(argv[2]).name] + "\n", "")
        if argv[-1] == "--version":
            return sp.CompletedProcess(argv, 0, "bandit 1.8.6\n", "")
        out = outputs[Path(kw["cwd"]).name]
        if out == "timeout":
            raise sp.TimeoutExpired(argv, kw["timeout"])
        return sp.CompletedProcess(argv, out[0], out[1], "boom" if out[0] > 1 else "")
    return run


def _bandit(*hits):
    return json.dumps({"results": [{"test_id": "B310", "test_name": "urllib_urlopen", "filename": f"./{f}",
                                    "line_number": n, "issue_severity": "MEDIUM"} for f, n in hits]})


def test_scores_recall_and_fpr_with_the_verifier_graders_and_refuses_wrong_trees(tmp_path: Path):
    tasks, work = tmp_path / "tasks", tmp_path / "work"
    ids = ["P4-hit", "P4-miss", "P4-wrongtree", "P4-noclone", "P4-broken", "P4-slow", "N-clean", "N-fp"]
    for tid in ids:
        _task(tasks, tid, negative=tid.startswith("N-"))
        if tid != "P4-noclone":
            _clone(work, tid)
    heads = {tid: GOOD for tid in ids}
    heads["P4-wrongtree"] = "b" * 40
    outputs = {
        "P4-hit": (1, _bandit(("pkg/fetch.py", 50))),        # rc 1 = issues found, not an error; 50 is inside 45+20
        "P4-miss": (1, _bandit(("pkg/fetch.py", 200), ("pkg/other.py", 42))),
        "P4-broken": (2, "not json"),
        "P4-slow": "timeout",
        "N-clean": (0, _bandit()),
        "N-fp": (1, _bandit(("pkg/fetch.py", 3))),
    }
    calls = []
    run_dir = H.run_sast(tool="bandit", work=work, binary="/x/bandit", out=tmp_path / "out", tasks_dir=tasks,
                         runner=_fake(heads, outputs, calls), log=None)
    rows = {r["task_id"]: r for r in map(json.loads, (run_dir / "samples.jsonl").read_text().splitlines())}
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
    assert s["mode"] == "host" and s["version"] == "bandit 1.8.6" and set(s["errors"]) == {
        "P4-wrongtree", "P4-noclone", "P4-broken", "P4-slow"}
    assert s["argv"][-2:] == ["-t", H.BANDIT_TESTS]
    assert "recall on positives (n=2): 0.50" in (run_dir / "report.md").read_text()


def test_semgrep_argv_pins_a_local_ruleset_and_never_phones_home(tmp_path: Path):
    argv = H.tool_argv("semgrep", "semgrep", str(tmp_path / "rules.yml"))
    assert argv[argv.index("--config") + 1] == str(tmp_path / "rules.yml")
    assert "--metrics" in argv and argv[argv.index("--metrics") + 1] == "off"
    report = H.adapt("semgrep", {"results": [{"check_id": "ssrf", "path": "pkg/fetch.py", "start": {"line": 41},
                                              "extra": {"severity": "ERROR", "message": "m"}}]}, commit=GOOD)
    assert report["findings"][0]["file"] == "pkg/fetch.py" and report["findings"][0]["line"] == 41


def test_cli_refuses_when_the_tool_is_not_installed(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(H.shutil, "which", lambda _: None)
    assert H._sast_main(["--tool", "bandit", "--work", str(tmp_path)]) == 2
    assert "not found" in capsys.readouterr().out
