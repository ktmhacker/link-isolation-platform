#!/usr/bin/env bash
# ILIP pre-commit hook. Installed by `make hooks`.
#
# Runs the fast gate. Nothing that reaches a commit should be able to introduce
# a secret, an unpinned dependency, a type error or a lint failure.
set -euo pipefail
repo_root="$(git rev-parse --show-toplevel)"
cd "${repo_root}"
echo "[pre-commit] running fast gate (make test)…"
if ! make test; then
  echo ""
  echo "[pre-commit] BLOCKED. Fix the above, or bypass deliberately with:"
  echo "    git commit --no-verify"
  exit 1
fi
