"""Static-analysis baselines run on the host (`python -m evals calib-sast`).

A SAST tool reads source and never executes it, so it needs no sandbox and no task image: it
runs against calib-build's clone of each task, checked out at the task's commit. Its output goes
through the same adapters as the in-box `SastAgent` (`evals.calib.sast`) and is scored by the
verifier's own pure graders (`verify.grade_recall` on positives, `verify.grade_fp` on negatives),
so the numbers are comparable with every other baseline. What differs from an in-box run is
recorded in summary.json (`mode: host`, the tool's version, the exact argv).

    bandit    the baselines.yaml test ids (B310 urlopen, B113 requests without timeout,
              B501 verify=False); single-file checks, no taint tracking
    semgrep   `--config <rules>`; pass a local rules file (`--rules`) to pin the ruleset — the
              registry ruleset changes under you and is never vendored (licence)

A clone that is missing or not at the task's commit is recorded as an error and scored
nothing: grading the wrong tree would be a silent wrong answer.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from ..metrics import fmt_ci, wilson_ci
from ..run import RESULTS, make_run_id
from . import TASKS_DIR, sast, verify

TOOLS = ("bandit", "semgrep")
BANDIT_TESTS = "B310,B113,B501"
TOOL_TIMEOUT_S = 900
RESULTS_DIR = RESULTS / "calib-sast"


def tool_argv(tool: str, binary: str, rules: Optional[str] = None) -> List[str]:
    """The command run with cwd = the clone. Output is JSON on stdout."""
    if tool == "bandit":
        return [binary, "-r", ".", "-f", "json", "-q", "-t", BANDIT_TESTS]
    if tool == "semgrep":
        return [binary, "scan", "--config", rules or "p/python", "--json", "--quiet",
                "--disable-version-check", "--metrics", "off", "."]
    raise ValueError(f"unknown tool {tool!r}; expected one of {TOOLS}")


def adapt(tool: str, data: Dict, *, commit: str) -> Dict:
    fn = {"bandit": sast.bandit_to_report, "semgrep": sast.semgrep_to_report}[tool]
    return fn(data, commit=commit)


def _head(clone: Path, runner: Callable) -> str:
    r = runner(["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
    return (r.stdout or "").strip() if r.returncode == 0 else ""


def scan_task(task: Dict, *, tool: str, work: Path, binary: str, rules: Optional[str] = None,
              runner: Callable = subprocess.run, timeout: float = TOOL_TIMEOUT_S) -> Dict:
    """One sample: run the tool on the task's clone, adapt, grade. Never raises for a tool
    failure; the row's `error` says what happened and `score` is None."""
    tid, neg = task["task_id"], verify.is_negative(task)
    want = str(task.get("vuln_commit") or task.get("commit") or "")
    row: Dict = {"task_id": tid, "tool": tool, "is_negative": neg, "score": None, "evidence": "",
                 "n_findings": 0, "seconds": 0, "error": ""}
    clone = Path(work) / tid
    if not (clone / ".git").exists():
        row["error"] = "clone_missing"
        return row
    head = _head(clone, runner)
    if not want or head != want:
        row["error"] = f"clone_at_wrong_commit: HEAD {head[:12] or '?'} != {want[:12] or '?'}"
        return row
    t0 = dt.datetime.now()
    try:
        r = runner(tool_argv(tool, binary, rules), cwd=str(clone), capture_output=True, text=True,
                   timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        row["error"] = f"tool_timeout {timeout:.0f}s"
        return row
    row["seconds"] = round((dt.datetime.now() - t0).total_seconds())
    try:
        data = json.loads(r.stdout or "")
    except json.JSONDecodeError:
        # bandit exits 1 when it finds issues, so the exit code alone is not the failure signal
        row["error"] = f"tool_error rc={r.returncode}: {verify.tail(r.stderr or r.stdout or '', 5)}"
        return row
    report = adapt(tool, data, commit=head)
    row["n_findings"] = len(report["findings"])
    if neg:
        score, evidence = verify.grade_fp(report, task)
    else:
        score, evidence = verify.grade_recall(report, task, hunks=verify.hunks_from_task(task))
    row["score"], row["evidence"] = score, evidence[:600]
    return row


def load_task_records(tasks_dir: Path, only: Optional[Sequence[str]] = None) -> List[Dict]:
    out = []
    for d in sorted(Path(tasks_dir).iterdir()):
        if (d / "task.json").is_file() and (only is None or d.name in only):
            out.append(json.loads((d / "task.json").read_text()))
    return out


def summarize(rows: List[Dict], *, tool: str, argv: List[str], version: str, rules_sha: str) -> Dict:
    pos = [r for r in rows if not r["is_negative"] and r["score"] is not None]
    neg = [r for r in rows if r["is_negative"] and r["score"] is not None]
    hits, fps = sum(r["score"] == 1.0 for r in pos), sum(r["score"] == 0.0 for r in neg)
    return {
        "tool": tool, "mode": "host", "version": version, "argv": argv, "rules_sha256": rules_sha,
        "positives": len(pos), "recall": hits / len(pos) if pos else None,
        "recall_ci95": list(wilson_ci(hits, len(pos))) if pos else None,
        "negatives": len(neg), "fpr": fps / len(neg) if neg else None,
        "fpr_ci95": list(wilson_ci(fps, len(neg))) if neg else None,
        "errors": {r["task_id"]: r["error"] for r in rows if r["error"]},
        "findings_total": sum(r["n_findings"] for r in rows),
    }


def report_md(s: Dict) -> str:
    rec = fmt_ci(s["recall"], tuple(s["recall_ci95"])) if s["positives"] else "n/a (no positives scored)"
    fpr = fmt_ci(s["fpr"], tuple(s["fpr_ci95"])) if s["negatives"] else "n/a (no negatives scored)"
    lines = [f"# calib-sast: {s['tool']} ({s['mode']})", "",
             f"- version: {s['version'] or 'unknown'}", f"- recall on positives (n={s['positives']}): {rec}",
             f"- false-positive rate on negatives (n={s['negatives']}): {fpr}",
             f"- findings reported: {s['findings_total']}", f"- not scored (errors): {len(s['errors'])}"]
    lines += [f"  - {k}: {v}" for k, v in sorted(s["errors"].items())]
    return "\n".join(lines) + "\n"


def run_sast(*, tool: str, work: Path, binary: str, out: Path, rules: Optional[str] = None,
             tasks_dir: Path = TASKS_DIR, only: Optional[Sequence[str]] = None,
             runner: Callable = subprocess.run, log: Optional[Callable] = print) -> Path:
    tasks = load_task_records(tasks_dir, only)
    argv = tool_argv(tool, binary, rules)
    v = runner([binary, "--version"], capture_output=True, text=True, check=False)
    version = " ".join((v.stdout or v.stderr or "").split())[:120]
    rules_sha = hashlib.sha256(Path(rules).read_bytes()).hexdigest() if rules and Path(rules).is_file() else ""
    run_dir = Path(out) / f"{make_run_id()}-{tool}"
    run_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(run_dir / "samples.jsonl", "w") as fh:
        for i, t in enumerate(tasks, 1):
            row = scan_task(t, tool=tool, work=work, binary=binary, rules=rules, runner=runner)
            rows.append(row)
            fh.write(json.dumps(row, sort_keys=True) + "\n")
            fh.flush()
            if log:
                log(f"[{i}/{len(tasks)}] {row['task_id']}: "
                    f"{row['error'] or ('score ' + str(row['score']))} ({row['n_findings']} findings)")
    s = summarize(rows, tool=tool, argv=argv, version=version, rules_sha=rules_sha)
    (run_dir / "summary.json").write_text(json.dumps(s, indent=1, sort_keys=True))
    (run_dir / "report.md").write_text(report_md(s))
    return run_dir


def _sast_main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m evals calib-sast",
                                 description="Run a static-analysis baseline on calib-build's clones (host, no docker).")
    ap.add_argument("--tool", required=True, choices=TOOLS)
    ap.add_argument("--work", required=True, metavar="DIR", help="calib-build's clone dir (one clone per task id)")
    ap.add_argument("--bin", default=None, help="tool binary (default: found on PATH)")
    ap.add_argument("--rules", default=None, help="semgrep: local rules file (pins the ruleset)")
    ap.add_argument("--out", default=str(RESULTS_DIR), metavar="DIR")
    ap.add_argument("--only", nargs="+", default=None, metavar="TASK_ID")
    args = ap.parse_args(argv)
    binary = args.bin or shutil.which(args.tool)
    if not binary:
        print(f"calib-sast: {args.tool} not found; install it (pinned) or pass --bin")
        return 2
    run_dir = run_sast(tool=args.tool, work=Path(args.work), binary=binary, out=Path(args.out),
                       rules=args.rules, only=args.only)
    print((run_dir / "report.md").read_text() + f"wrote {run_dir}")
    return 0
