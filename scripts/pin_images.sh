#!/usr/bin/env bash
# Resolve container base-image tags to immutable digests (SR-SC-02).
#
# Requires registry access. Rewrites deploy/images/*.Dockerfile and
# deploy/compose/*.yml in place, turning `image:tag` into `image:tag@sha256:...`.
# After running this once, enable `--require-digest` in CI permanently.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
command -v docker >/dev/null 2>&1 || { echo "docker is required"; exit 2; }

resolve() {
  local ref="$1"
  docker buildx imagetools inspect "${ref}" --format '{{.Manifest.Digest}}' 2>/dev/null \
    || { docker pull --quiet "${ref}" >/dev/null && \
         docker inspect --format '{{index .RepoDigests 0}}' "${ref}" | cut -d@ -f2; }
}

mapfile -t refs < <(
  { grep -hoE '^\s*FROM\s+\S+' "${root}"/deploy/images/*.Dockerfile | awk '{print $2}';
    grep -hoE '^\s*image:\s*\S+'  "${root}"/deploy/compose/*.yml    | awk '{print $2}'; } \
  | grep -v '@sha256:' | grep -v '^\$' | sort -u
)

for ref in "${refs[@]}"; do
  # Skip build-stage aliases such as `FROM builder`.
  [[ "${ref}" == *:* || "${ref}" == *"/"* ]] || continue
  echo "resolving ${ref}…"
  digest="$(resolve "${ref}")"
  [[ -n "${digest}" ]] || { echo "  could not resolve ${ref}"; exit 1; }
  echo "  ${digest}"
  find "${root}/deploy" -type f \( -name '*.Dockerfile' -o -name '*.yml' \) -print0 \
    | xargs -0 sed -i "s|\([[:space:]]\)${ref}\([[:space:]]\|$\)|\1${ref}@${digest}\2|g"
done

echo "done. Re-run: python scripts/check_images.py --require-digest"
