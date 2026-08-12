#!/usr/bin/env bash
# Secret scanning (SR-SC-06).
#
# gitleaks is the primary engine. It is a Go binary, so it is not guaranteed to
# be present on a developer machine or in an air-gapped build environment;
# detect-secrets (pip-installable, and therefore always available wherever the
# dev requirements are installed) is the fallback. A control that silently skips
# itself when its tool is missing is not a control, so this script fails hard if
# neither engine can be found.
#
# Usage:  scripts/secret_scan.sh [path]
# Exit:   0 = clean, 1 = findings, 2 = no engine available

set -euo pipefail

TARGET="${1:-.}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG="${REPO_DIR}/.gitleaks.toml"

# The detect-secrets fallback is installed into the project virtualenv, which is
# not on PATH when this script is invoked from a test subprocess or a git hook.
# Resolve the interpreter explicitly rather than relying on an activated shell:
# the fallback existing but being invisible is the same outcome as no fallback.
if [ -n "${PYTHON:-}" ]; then
  :
elif [ -x "${REPO_DIR}/.venv/bin/python" ]; then
  PYTHON="${REPO_DIR}/.venv/bin/python"
else
  PYTHON="python3"
fi

# Paths excluded from secret scanning, applied identically to every engine.
#   .venv/, .git/       - not our source
#   requirements/*.txt  - sha256 dependency hashes are high-entropy by design
#                         and are verified instead by scripts/check_pinned.py
#   .env, .env.*        - see below
#
# .env is where `make dev-env` puts real generated local credentials. It is
# supposed to contain live secrets, and it is gitignored so it cannot be
# committed. Scanning it means the gate fails for every developer the moment
# they set up, which is how a control gets switched off for good. What this
# exclusion rests on is the *ignore rule*, not the filename -- so
# tests/security/test_sr_sc_06_secret_scanning.py asserts `.env` is gitignored,
# and .env.example (which is committed) stays in scope and is separately
# asserted to hold no live-shaped value.
EXCLUDE_REGEX='(^|/)(\.git|\.venv|node_modules|htmlcov|\.pytest_cache|\.mypy_cache|\.ruff_cache|__pycache__|build|dist)/|^\./requirements/.*\.txt$|(^|/)requirements/.*\.txt$|(^|/)\.env$|(^|/)\.env\.(?!example)[^/]*$'

log() { printf '[secret-scan] %s\n' "$*" >&2; }

# --no-git scans the working tree as files. That is the right mode for a
# pre-commit hook and for scanning a temporary fixture directory, and it works
# whether or not the target is a git repository. Git *history* is scanned
# separately in CI, where the full clone is available -- a secret that was
# committed and then removed is still a leaked secret.
run_gitleaks_native() {
  log "engine: gitleaks (native)"
  local rc=0
  gitleaks detect \
    --source "${TARGET}" \
    --config "${CONFIG}" \
    --no-git \
    --redact \
    --no-banner \
    --exit-code 1 || rc=$?

  # Same contract as the docker path: only 0 and 1 are verdicts.
  if [ "${rc}" -gt 1 ]; then
    log "gitleaks could not run (exit ${rc}); falling through"
    return 2
  fi
  return "${rc}"
}

# Returns 0 (clean) or 1 (findings) when the scan actually ran, and 2 when the
# engine could not run at all.
#
# The distinction is load-bearing. `docker info` succeeding only proves a daemon
# is reachable -- it does not prove this daemon can bind-mount this path. Docker
# Desktop refuses mounts outside its configured file-sharing roots and exits 125,
# and an earlier version of this script passed that straight through as if it
# were a verdict. It is not a verdict: it is the scanner never having looked.
# Any exit code that is not 0 or 1 therefore means "engine unusable, try the
# next one" rather than "clean".
run_gitleaks_docker() {
  log "engine: gitleaks (docker)"
  local rc=0
  docker run --rm \
    --network none \
    -v "$(cd "${TARGET}" && pwd):/repo:ro" \
    -v "${CONFIG}:/config.toml:ro" \
    zricethezav/gitleaks:latest detect \
    --source /repo \
    --config /config.toml \
    --no-git \
    --redact \
    --no-banner \
    --exit-code 1 || rc=$?

  if [ "${rc}" -gt 1 ]; then
    log "gitleaks-in-docker could not run (exit ${rc}); falling through"
    return 2
  fi
  return "${rc}"
}

have_detect_secrets() {
  "${PYTHON}" -c 'import detect_secrets' >/dev/null 2>&1
}

run_detect_secrets() {
  log "engine: detect-secrets (fallback)"
  # detect-secrets always exits 0 from `scan`; the findings live in its JSON
  # output, so the verdict is computed by scripts/detect_secrets_verdict.py.
  #
  # The `cd` is load-bearing, not tidiness. detect-secrets resolves scanned
  # paths relative to the working directory; given an absolute path to a
  # directory outside cwd it silently scans *nothing* and reports clean. That
  # was caught by the planted-secret test in
  # tests/security/test_sr_sc_06_secret_scanning.py, which is the entire reason
  # a control needs a test that makes it fire.
  (
    cd "${TARGET}" || exit 2
    "${PYTHON}" -m detect_secrets scan --all-files \
      --exclude-files "${EXCLUDE_REGEX}" \
      . \
    | "${PYTHON}" "${REPO_DIR}/scripts/detect_secrets_verdict.py"
  )
}

# Engines are tried in preference order. An engine that cannot run hands control
# to the next one; only exhausting the list is a hard failure. Each candidate is
# invoked with `|| rc=$?` because `set -e` would otherwise abort on the exit code
# 1 that means "findings found" -- the one result this script most needs to
# report.
rc=2

if command -v gitleaks >/dev/null 2>&1; then
  rc=0; run_gitleaks_native || rc=$?
fi

if [ "${rc}" -eq 2 ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  rc=0; run_gitleaks_docker || rc=$?
fi

if [ "${rc}" -eq 2 ] && have_detect_secrets; then
  rc=0; run_detect_secrets || rc=$?
fi

if [ "${rc}" -eq 2 ]; then
  log "ERROR: no secret-scanning engine could complete a scan."
  log "Install one of:"
  log "  gitleaks        https://github.com/gitleaks/gitleaks (preferred)"
  log "  detect-secrets  make install   (installs it into ${REPO_DIR}/.venv)"
fi

exit "${rc}"
