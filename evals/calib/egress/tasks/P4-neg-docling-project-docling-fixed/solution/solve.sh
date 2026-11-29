#!/usr/bin/env bash
set -euo pipefail
git config --global --add safe.directory /app
cd /app && git apply /solution/reference.patch
