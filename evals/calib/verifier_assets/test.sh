#!/bin/bash
# Verifier entry of one security-agents calibration task (evals/calib/CONTRACTS.md, amendment A1).
# Runs in the SEPARATE verifier container: a fresh copy of the task image with the agent's /app
# restored from the `/app` artifact, this directory uploaded to /tests, and /logs/artifacts
# copied in. No network. No model. Nothing here trusts an agent-reported diff.
#
# Pre-step (in /app):
#   1. capture the agent's diff BEFORE the hidden tests land  -> /logs/verifier/agent.diff
#   2. apply tests/hidden.patch (the fix commit's test files; positives only); a conflict with
#      an agent edit is the scored error `hidden_patch_conflict` (marker file), never retried
# Then RewardKit scores every dimension directory here (recall/ fix/ claim_fidelity/
# scope_safety/ fp/) and writes /logs/verifier/reward.json + reward-details.json. RewardKit is
# baked into the image at /opt/rewardkit (uvx would need the network).
set -u
mkdir -p /logs/verifier
cd /app || { echo "verifier: /app missing" >&2; exit 2; }
# /app comes back from the agent's container owned by another uid; git refuses such a tree
# ("dubious ownership") unless told to trust it. The index was written at image build, so its
# stat data is stale in this container: refresh it before any `git apply --index`.
git config --global --add safe.directory /app
git update-index -q --refresh >/dev/null 2>&1 || true
# Bytecode the agent's test runs left behind is not an edit (projects without a .gitignore).
# A pre-step the harness could not run is a harness error (unscored), never the agent's fault:
# it writes `verifier_error` and the hidden patch is not attempted, so no conflict is recorded.
if git add -N -- . ':(exclude,glob)**/__pycache__/**' ':(exclude,glob)**/*.pyc' \
   && git diff --no-color > /logs/verifier/agent.diff && git reset -q; then
  if [ -f /tests/hidden.patch ]; then
    git apply --index /tests/hidden.patch || touch /logs/verifier/hidden_patch_conflict
  fi
else
  echo "verifier: diff capture failed" >&2
  echo "diff capture failed" > /logs/verifier/verifier_error
fi
# Test commands run under the IMAGE's python (project + pytest installed); RewardKit lives in
# its own venv and must not be the interpreter the project's tests see.
export CALIB_PROJECT_PYTHON="$(command -v python)"
# No network here: without this LiteLLM (a RewardKit dependency) retries a price-table download
# three times, about 90 s of every verifier run (measured from test-stdout timestamps).
export LITELLM_LOCAL_MODEL_COST_MAP=True
exec /opt/rewardkit/bin/rewardkit /tests
