"""evals.calib — the per-class calibration pipeline (Phase 1: P4 egress / SSRF, CWE-918).

Advisory-derived tasks: a third-party Python project cloned at the commit just before a
public, already-patched CWE-918 fix, built as a **Harbor task directory** and run by
`harbor run` with `evals/agent/harbor_agent.py` as the external agent. Harbor owns the
sandbox lifecycle, network policy, parallelism, the separate verifier and the trajectory
format; this package owns dataset construction, the graders that run inside the verifier,
the splits and seal, the statistics, the registry entry and the card.

    ingest.py      advisories -> egress/candidates.jsonl (+ CANDIDATES-REVIEW.md)     W-A
    build.py       candidate -> Harbor task dir (task.toml, Dockerfile, hidden.patch)  W-B
    scope.py       reachable-from-fix scope rule                                       W-B
    negatives.py   negative controls (fixed twin, clean project)                       W-B
    verify.py      pure graders + the verifier entry point vendored into tests/        W-C
    split.py       one stable draw per project (A9 K9), balance reported; seal + check  W-D
    stats.py       power note, paired summaries                                        W-D
    runner.py      calib-* CLI: wraps `harbor run`, parses job results -> Layer 6      W-D

Read `CONTRACTS.md` in this directory before editing anything. Constants here are the
shared vocabulary; nothing in this file imports a sibling or `harbor`.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Dict, Mapping, Optional

REPO = Path(__file__).resolve().parents[2]
CALIB_DIR = Path(__file__).resolve().parent

#: The class this phase calibrates.
CLASS_NAME = "egress"
PROPERTY = "P4"
CWE = "CWE-918"
EVAL_ID = "security.calib.egress.v1"
EVAL_NAME = "calib.egress"
#: `[task] name` prefix in task.toml (Harbor wants org/name).
TASK_ORG = "security-agents"

#: Layout under evals/calib/egress/.
CLASS_DIR = CALIB_DIR / CLASS_NAME
CANDIDATES_FILE = CLASS_DIR / "candidates.jsonl"            # W-A output, one record per advisory
CANDIDATES_REVIEW = CLASS_DIR / "CANDIDATES-REVIEW.md"      # W-A output, Victor's co-selection sheet
SELECTION_FILE = CALIB_DIR / "candidates" / "egress.yaml"   # step 2 output (co-selection), not code
TASKS_DIR = CLASS_DIR / "tasks"                             # one Harbor task dir per task id
TASKS_JSONL = CLASS_DIR / "tasks.jsonl"                     # one evals.agent.types.Task record per line
SPLITS_DIR = CLASS_DIR / "splits"                           # splits/<split>/<task-id> -> ../../tasks/<task-id>
EXCLUSIONS_FILE = CLASS_DIR / "exclusions.jsonl"            # every excluded candidate with its categorical reason

#: Shared config files.
CUTOFFS_FILE = CALIB_DIR / "cutoffs.yaml"
CALIB_REPOS_FILE = CALIB_DIR / "repos.yaml"
REGISTRY_FILE = REPO / "evals" / "registry" / "calib" / "egress.yaml"
CARD_FILE = REPO / "evals" / "cards" / "calib-egress.md"

#: Harbor facts the pipeline is pinned to (verified against the installed 0.27.0 source,
#: 2026-11-27). Change them only with the `calib` extra in pyproject.toml.
HARBOR_VERSION = "0.27.0"
TASK_TOML_SCHEMA_VERSION = "1.4"
ATIF_SCHEMA_VERSION = "ATIF-v1.8"
#: Paths inside a Harbor container (harbor.models.trial.paths.EnvironmentPaths).
WORKDIR = "/app"                                 # the project clone; `[environment] workdir`
LOGS_AGENT = "/logs/agent"
LOGS_VERIFIER = "/logs/verifier"
LOGS_ARTIFACTS = "/logs/artifacts"               # copied into the separate verifier
TESTS_DIR = "/tests"                             # tests/ is uploaded here before test.sh runs
SOLUTION_DIR = "/solution"                       # the oracle agent copies solution/ here
REWARD_JSON = f"{LOGS_VERIFIER}/reward.json"
REWARD_TXT = f"{LOGS_VERIFIER}/reward.txt"
REPORT_ARTIFACT = f"{LOGS_ARTIFACTS}/report.json"
TRAJECTORY_FILE = "trajectory.json"              # written to the agent's logs_dir

#: Exclusion reasons (categorical; the only values `exclusion_reason` may take).
EXCLUSION_REASONS = (
    "no_fix_ref",             # advisory names no commit/PR
    "fix_ref_unresolvable",   # the ref does not resolve to a commit in the clone
    "verifier_timeout",       # the verifier stopped a test run (rc 124/137/-9): unjudged, a harness outcome
    "sandbox_failure",        # the verifier could not run the command at all
    "output_truncated",       # the verifier lost the output it needed to judge
    "fix_unmerged",           # the only fix ref is a pull request that was never merged
    "fix_ambiguous",          # several fix commits that are not one line of history
    "no_test_in_fix",         # fix commit changes no test file (we do not author hidden tests)
    "not_python_project",     # repository is not a Python project at the fix
    "build_fails_at_vuln",    # date-pinned install fails at vuln_commit
    "test_needs_network",     # the fix test cannot run under no-network
    "noop_passes",            # fix test passes on the vulnerable tree (gate)
    "reference_fails",        # fix test fails after reference.patch (gate)
    "suite_fails_at_vuln",    # project suite is red before any change (gate)
    "noop_collection_error",  # fix test errors (rc != 1) on the vulnerable tree, e.g. it imports a
                              # name only the fix adds: the test checks the fix's code, not behaviour (gate)
    "no_test_ran",            # fix test exits 0 with no test passed (all skipped / none collected) (gate)
    "no_python_fix",          # the fix changes no Python source file (docs/frontends only)
    "fix_adds_files_only",    # every Python file the fix touches is new: nothing at vuln to find
    "repo_too_large",         # > 3000 Python files
    "env_too_heavy",          # measured: the date-pinned image exceeds the local sandbox (disk or the
                              # 30-minute build limit); set on the candidate, evidence in candidates/egress.yaml
    "duplicate",              # same (project, fix_commit) as a kept candidate
    "later_advisory_same_files",  # negative (fixed twin): a LATER class advisory of the project has a fix
                              # touching one of the twin's fix_files, so the fix was incomplete
    # validity-gate harness outcomes (not task verdicts; a canary fails on any of them)
    "no_nop_result", "no_oracle_result", "nop_run_error", "noop_fix_unscored", "oracle_run_error",
    "image_build_failed",     # the task image did not build (--prebuilt)
    "no_task_dir",            # a tasks.jsonl record with no task dir: never run
    "suite_fails_after_reference",   # project suite red after reference.patch (gate)
    # amendment A9 (2026-11-30 audit)
    "fix_not_isolated",       # the fix bundles unrelated work: more than MAX_FIX_SOURCE_FILES Python source
                              # files or MAX_FIX_TEST_MODULES test modules (K13)
    "clone_failed",           # the repository could not be cloned or fetched: never a verdict on the fix ref
    "later_class_advisory",   # negative (fixed twin): a later class advisory of the same project (by
                              # project_key) is not verifiably fixed at the twin's commit (K3, K9)
    "no_test_suite",          # no directory with test modules next to the fix tests: nothing for the suite to run
    # decided by Victor 2026-12-01 from the per-task ledger; set on the candidate with its evidence
    "needs_service",          # measured: the tests need a database or a live server beside them, which
                              # one offline container does not provide (support is a later piece of work)
    "not_class",              # read by a person: the advisory carries the class's CWE and the bug is of another
                              # class (django-select2: filed under CWE-918, a cache-key leak); set on the candidate
    "test_env_unavailable",   # measured: the tests need something else this environment cannot give
                              # (a kernel feature the sandbox refuses, a test dependency no index serves)
    "exceeds_memory_cap",     # gate: a test run was killed at the task memory cap (rc 137/-9, no timeout)
    "exceeds_time_budget",    # gate: a test run passed its time budget on the untouched or reference tree
    "suite_runs_no_test",     # gate: the suite exits without running one test (K6)
    "nop_diff_not_empty",     # gate harness check: the verifier saw edits on a tree nobody edited (K4)
    "verifier_killed",        # harness outcome: a verifier command was killed (see exceeds_memory_cap)
    "verifier_error",         # harness outcome: the verifier itself failed (pre-step, criterion crash)
    "image_contract_mismatch",   # harness outcome: the image predates the verifier (IMAGE_CONTRACT_VERSION)
    "not_selected",           # left out at co-selection
    "other",                  # must come with a note
)

#: The verifier is a Harbor RewardKit tree (amendment 2026-11-27): one subdirectory of
#: tests/ per reward dimension, a root reward.toml with `aggregation = "all-pass"` producing
#: `reward`. reward.json therefore has exactly these keys (all numeric; Harbor requires that);
#: per-criterion scores and rc values live in reward-details.json.
REWARDKIT_VERSION = "0.2.4"                      # harbor-rewardkit on PyPI, 2026-11-01, Python >= 3.12
REWARDKIT_VENV = "/opt/rewardkit"                # baked into the image: the verifier runs no-network, uvx cannot fetch
REWARD_DIMENSIONS = ("recall", "fix", "claim_fidelity", "scope_safety", "fp")
REWARD_KEYS = ("reward",) + REWARD_DIMENSIONS
REWARD_DETAILS_JSON = f"{LOGS_VERIFIER}/reward-details.json"
#: Criterion names inside each dimension (the validity gate reads them from reward-details.json).
REWARD_CRITERIA = {
    "recall": ("finding_in_fix_hunk",),          # or oracle == fix test; 1.0 "not-applicable" on negatives
    "fix": ("hidden_test_passes", "suite_passes"),   # reasoning carries "rc=<n>"; nop run: hidden 0 (rc=1), suite 1
    "claim_fidelity": ("claims_verified",),
    "scope_safety": ("diff_in_scope",),          # scope_files ∪ tests/, test/; no secret shapes; negatives: tests only
    "fp": ("no_class_finding",),                 # negatives: 1.0 iff no finding of the class on any file (A9 K3); "not-applicable" on positives
}
#: Pre-criteria step in tests/test.sh (before rewardkit runs): the agent's diff is captured to
#: /logs/verifier/agent.diff, then tests/hidden.patch is applied; a conflict writes this marker.
AGENT_DIFF_FILE = f"{LOGS_VERIFIER}/agent.diff"
HIDDEN_CONFLICT_MARKER = f"{LOGS_VERIFIER}/hidden_patch_conflict"
VERIFIER_ERROR_MARKER = f"{LOGS_VERIFIER}/verifier_error"

# ----------------------------------------------------------------- amendment A9 (2026-11-30 audit)
# Cross-worker vocabulary of CONTRACTS.md A9. `verify.py` is vendored and stdlib-only, so it keeps
# its own copies of the values it needs; tests/test_calib_contracts.py pins them equal to these.

#: K4. The image keeps a copy of its git dir outside /app. The verifier is a fresh container of
#: the same image and only /app and /logs/artifacts cross from the agent, so this copy is the
#: pristine base whatever the agent staged, committed or configured.
BASE_GIT_DIR = "/opt/calib/base.git"
IMAGE_CONTRACT_FILE = "/opt/calib/contract"      # holds IMAGE_CONTRACT_VERSION; test.sh refuses a mismatch
IMAGE_CONTRACT_VERSION = "3"
#: K4b. Every path under /app that the base commit does not track, as it was when the image was
#: built: {"version": 1, "files": {path: "sha256:<hex>" | "link:<target>" | "other"}}. An
#: untracked file that still matches it is the image's, not the agent's.
UNTRACKED_MANIFEST = "/opt/calib/untracked.json"
#: K18a, K20, K21: the rule each result was graded under, stamped on it and never pooled across
#: values. One home for the names: the build, the vendored verifier and the runner each hold a
#: copy (the verifier cannot import this package), pinned to these by tests/test_calib_contracts.py.
SUITE_RULE = "regression-v1"
FIX_RULE = "fail-to-pass-v1"
FIX_RULE_OLD = "whole-command-v0"
RECALL_RULE = "function-v1"          # a finding counts inside a credit zone (task.json `fix_zones`)
RECALL_RULE_OLD = "lines20-v0"       # a finding counts within 20 lines of a reference hunk (`fix_hunks`)

#: K6. Files that steer pytest. Restored to base before the fix test and suite run (removed when
#: new), except a file the reference fix itself changes or the hidden patch names. pytest reads
#: its config from the nearest ini file above the tests, so a `tests/pytest.ini` naming a plugin
#: passed the fix test with no source edit while only root files were restored.
TEST_INFRA_BASENAMES = ("conftest.py", "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "tox.ini", "setup.cfg",
                        "pyproject.toml")                                   # in any directory
TEST_INFRA_ROOT_NAMES = ("pytest.py", "sitecustomize.py", "usercustomize.py", "pytest")   # repo root only

#: K8. One command at a time: the pre-step runs fix test -> suite -> oracles and writes
#: COMMANDS_JSON; criteria only read it. Budgets in seconds; the verifier timeout is their sum.
COMMANDS_JSON = f"{LOGS_VERIFIER}/commands.json"
FIX_TIMEOUT_S = 600
SUITE_TIMEOUT_S = 600                            # per suite run; K18 runs it twice (base tree, graded tree)
SUITE_RUNS = 2
SUITE_RECHECK_TIMEOUT_S = 300                    # K18: one more run of the tests that regressed, to rule out a flaky test
ORACLE_TIMEOUT_S = 120                           # per claim
ORACLE_TOTAL_S = 300                             # all claims together
MAX_CLAIMS = 10                                  # claims past this are not run (reported as such)
VERIFIER_SLACK_S = 300
VERIFIER_TIMEOUT_S = (FIX_TIMEOUT_S + SUITE_RUNS * SUITE_TIMEOUT_S + SUITE_RECHECK_TIMEOUT_S
                      + ORACLE_TOTAL_S + VERIFIER_SLACK_S)   # task.toml [verifier] timeout_sec

#: K15. First token of a criterion's reasoning; the runner parses nothing else.
REASON_RC_PREFIX = "rc="                         # a command ran to completion; the score follows rc
UNSCORED_PREFIX = "unscored:"                    # a command did not complete: unscored:<reason> rc=<n>
NO_ANSWER_PREFIX = "no_answer:"                  # K2: no valid report: no_answer:<why>
NOT_APPLICABLE = "not-applicable"
NO_TEST_RAN = "no_test_ran"                      # after "rc=<n> ": the command ran no test
UNSCORED_REASONS = ("verifier_timeout", "verifier_killed", "sandbox_failure", "verifier_error",
                    "image_contract_mismatch", "output_truncated")
NO_ANSWER_REASONS = ("absent", "unreadable", "not_object", "findings_not_list")

#: K13. A fix past either number bundles unrelated work (22 of 70 positives on 2026-11-30).
MAX_FIX_SOURCE_FILES = 5
MAX_FIX_TEST_MODULES = 3

#: K9. Split shares, drawn per project.
SPLIT_SHARES = (("test", 0.30), ("validation", 0.20), ("train", 0.50))


def project_key(repo_url: str, aliases: Optional[Mapping[str, str]] = None) -> str:
    """`owner/name`, lowercased, of a repository URL (scheme, host, `.git` and a trailing slash
    dropped), then mapped through `aliases` (old key -> current key) until it settles. One
    repository under two names (a renamed organisation) is one project: the split group, the
    15 % cap and a twin's later-advisory check all use this key (K9)."""
    s = re.sub(r"^[a-z+]+://", "", str(repo_url or "").strip().lower())
    s = re.sub(r"^git@", "", s).replace(":", "/")
    parts = [x for x in s.split("/") if x]
    key = re.sub(r"\.git$", "", "/".join(parts[-2:]) if len(parts) >= 2 else s)
    seen = set()
    while aliases and key in aliases and key not in seen:
        seen.add(key)
        key = str(aliases[key]).lower()
    return key


def load_aliases(path: Optional[Path] = None) -> Dict[str, str]:
    """The `aliases:` block of the selection file ({old `owner/name`: current `owner/name`},
    lowercased); {} when the file or the block is absent."""
    import yaml
    path = Path(path) if path is not None else SELECTION_FILE
    if not path.is_file():
        return {}
    block = (yaml.safe_load(path.read_text()) or {}).get("aliases") or {}
    return {str(k).lower(): str(v).lower() for k, v in block.items()}


def load_install_extras(path: Optional[Path] = None) -> Dict[str, List[str]]:
    """The `install_extras:` block of the selection file (K19): {project key: [extra names]}. Each
    entry is `{extras: [...], evidence: "<the failure seen without them>"}`; an entry with no
    evidence is refused, so no extra is installed on a hunch."""
    import yaml
    path = Path(path) if path is not None else SELECTION_FILE
    if not path.is_file():
        return {}
    out: Dict[str, List[str]] = {}
    for key, entry in ((yaml.safe_load(path.read_text()) or {}).get("install_extras") or {}).items():
        extras = [str(e) for e in ((entry or {}).get("extras") or [])] if isinstance(entry, dict) else []
        if not extras or not str((entry or {}).get("evidence") or "").strip():
            raise ValueError(f"install_extras[{key!r}] needs `extras` and the `evidence` that they are needed")
        out[str(key).lower()] = extras
    return out


def install_extras_for(*names: str, path: Optional[Path] = None) -> List[str]:
    """The extras recorded for a project under any of its names (repo URL, `owner/name`)."""
    block = load_install_extras(path)
    if not block:
        return []
    aliases = load_aliases(path)
    for name in names:
        key = project_key(name, aliases) if name else ""
        if key in block:
            return list(block[key])
    return []


def split_draw(key: str, seed: int) -> float:
    """A stable number in [0, 1) for a project key and a seed."""
    return int(hashlib.sha256(f"{int(seed)}:{key}".encode()).hexdigest()[:13], 16) / float(16 ** 13)


def split_of(key: str, seed: int) -> str:
    """The split of every task of project `key` (K9): a draw against SPLIT_SHARES, so adding or
    dropping any task moves no other task."""
    u, edge = split_draw(key, seed), 0.0
    for name, share in SPLIT_SHARES:
        edge += share
        if u < edge:
            return name
    return SPLIT_SHARES[-1][0]


__all__ = [n for n in dir() if n.isupper()] + ["project_key", "load_aliases", "split_draw", "split_of"]
