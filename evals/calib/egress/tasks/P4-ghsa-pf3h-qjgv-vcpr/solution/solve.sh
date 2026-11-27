#!/usr/bin/env bash
set -euo pipefail
cd /app && git apply --index /solution/reference.patch
