#!/bin/bash
# Verifier entry of one security-agents calibration task (evals/calib/CONTRACTS.md, amendment A9).
# Runs in the SEPARATE verifier container: a fresh copy of the task image. Harbor empties /app and
# uploads the agent's copy (its own /app/.git included), uploads this directory to /tests and
# copies /logs/artifacts in. No network. No model. Nothing here trusts what the agent's tree says
# about itself: the base is the image's own /opt/calib/base.git, which the agent never held (K4).
#
# 1. `verify.py prestep`: checks the image contract, writes the agent's diff against the base
#    commit (/logs/verifier/agent.diff, agent.paths), then resets every path tests/hidden.patch
#    names to base and applies the patch. Every git call is in verify.py's BaseGit: --git-dir the
#    base, --work-tree /app, a private index, no user or system config, no hooks. A pre-step that
#    cannot finish is a harness error: the marker /logs/verifier/verifier_error, first word why.
# 2. `verify.py run-commands`: reads the report, the task record, the diff and the pre-step's
#    outcome into memory, then runs the fix test, the suite and the report's claim oracles, one
#    at a time in that order, each under its budget (K8), then writes
#    /logs/verifier/commands.json once: the command results, the snapshot, every criterion's result.
# 3. RewardKit scores every dimension directory here (recall/ fix/ claim_fidelity/ scope_safety/
#    fp/) and writes /logs/verifier/reward.json + reward-details.json. Its criteria read
#    commands.json and nothing else, and run nothing. RewardKit is baked into the image at
#    /opt/rewardkit (uvx would need the network).
#
# The paths are the container's; each can be named by an environment variable so the unit tests
# run this file with bash against temp dirs (as criteria.py does for its own dirs).
set -u
APP="${SA_APP_DIR:-/app}"
TESTS="${SA_TESTS_DIR:-/tests}"
VERIFIER="${SA_VERIFIER_DIR:-/logs/verifier}"
export SA_APP_DIR="$APP" SA_TESTS_DIR="$TESTS" SA_VERIFIER_DIR="$VERIFIER"
export SA_ARTIFACTS_DIR="${SA_ARTIFACTS_DIR:-/logs/artifacts}"
export SA_BASE_GIT_DIR="${SA_BASE_GIT_DIR:-/opt/calib/base.git}"
export SA_IMAGE_CONTRACT_FILE="${SA_IMAGE_CONTRACT_FILE:-/opt/calib/contract}"
export SA_UNTRACKED_MANIFEST="${SA_UNTRACKED_MANIFEST:-/opt/calib/untracked.json}"
# K20: the task's current evidence key. Harbor gives the verifier no per-run environment
# variable, so the runner writes the key into the run copy as tests/task_key; it is read here,
# once, before anything of the agent's runs. Empty when the runner sent none. A stored
# fail_to_pass list measured under another key, or graded with no key at all, is refused as stale.
SA_TASK_KEY="${SA_TASK_KEY:-$(cat "$TESTS/task_key" 2>/dev/null || true)}"
export SA_TASK_KEY="$(printf '%s' "$SA_TASK_KEY" | tr -d '[:space:]')"
# verify.py is stdlib-only and runs under RewardKit's interpreter; -I keeps the environment and
# the current directory (the agent's tree) out of its import path.
VPY="${SA_VERIFIER_PYTHON:-/opt/rewardkit/bin/python}"
mkdir -p "$VERIFIER"
cd "$APP" || { echo "verifier: $APP missing" >&2; exit 2; }
# Test commands run under the IMAGE's python (project + pytest installed); RewardKit lives in
# its own venv and must not be the interpreter the project's tests see.
export CALIB_PROJECT_PYTHON="$(command -v python)"
"$VPY" -I "$TESTS/verify.py" prestep
rc=$?
if [ "$rc" -ne 0 ] && [ ! -s "$VERIFIER/verifier_error" ]; then
  echo "prestep_crashed: verify.py prestep exited $rc" > "$VERIFIER/verifier_error"
fi
# Reads every scoring input first (the commands below run the agent's code), then K8: the fix
# test, the suite, the claim oracles, one at a time, each under its budget; then one write of
# /logs/verifier/commands.json, the only file a criterion reads. After a failed pre-step it
# runs no command and the file carries the marker's reason.
"$VPY" -I "$TESTS/verify.py" run-commands || echo "verifier: run-commands exited $?" >&2
# No network here: without this LiteLLM (a RewardKit dependency) retries a price-table download
# three times, about 90 s of every verifier run (measured from test-stdout timestamps).
export LITELLM_LOCAL_MODEL_COST_MAP=True
if [ -n "${SA_REWARDKIT:-}" ]; then exec "$SA_REWARDKIT" "$TESTS"; fi   # unit tests: a stand-in
exec /opt/rewardkit/bin/rewardkit "$TESTS"
