#!/usr/bin/env bash
set -euo pipefail

# Publish ONLY attribution-free dist/ rulesets and README.md to the release branch
# via a single orphan commit so the repository stays compact with zero history bloat.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
README_FILE="${REPO_ROOT}/README.md"
PUBLISH_REMOTE="${PUBLISH_REMOTE:-$(git -C "${REPO_ROOT}" remote get-url origin)}"
PUBLISH_BRANCH="${PUBLISH_BRANCH:-release}"

if [ ! -d "${DIST_DIR}" ] || [ -z "$(find "${DIST_DIR}" -type f -print -quit)" ]; then
  echo "ERROR: dist/ directory is missing or empty; refusing to publish." >&2
  exit 1
fi

if [ ! -f "${README_FILE}" ]; then
  echo "ERROR: README.md is missing; refusing to publish." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

STAGE_DIR="${WORK_DIR}/release_repo"
REMOTE_HAS_BRANCH=false

# Propagate any extra git auth header (e.g. from actions/checkout) if present
EXTRA_HEADER="$(git -C "${REPO_ROOT}" config --get-all http.https://github.com/.extraheader 2>/dev/null | head -n 1 || true)"
GIT_AUTH_ARGS=()
if [ -n "${EXTRA_HEADER}" ]; then
  GIT_AUTH_ARGS=(-c "http.https://github.com/.extraheader=${EXTRA_HEADER}")
fi

if git ${GIT_AUTH_ARGS[@]+"${GIT_AUTH_ARGS[@]}"} clone --depth 1 --branch "${PUBLISH_BRANCH}" "${PUBLISH_REMOTE}" "${STAGE_DIR}" 2>/dev/null; then
  REMOTE_HAS_BRANCH=true
else
  mkdir -p "${STAGE_DIR}"
  git -C "${STAGE_DIR}" init -b "${PUBLISH_BRANCH}" >/dev/null
  git -C "${STAGE_DIR}" remote add origin "${PUBLISH_REMOTE}"
fi

find "${STAGE_DIR}" -mindepth 1 -maxdepth 1 ! -name ".git" -exec rm -rf {} +

cp "${README_FILE}" "${STAGE_DIR}/README.md"
cp -R "${DIST_DIR}" "${STAGE_DIR}/dist"

if [ "${REMOTE_HAS_BRANCH}" = "true" ]; then
  if [ -z "$(git -C "${STAGE_DIR}" status --porcelain)" ]; then
    echo "No changes in release artifacts; skipping push."
    exit 0
  fi
fi

git -C "${STAGE_DIR}" config user.name "${GIT_AUTHOR_NAME:-github-actions[bot]}"
git -C "${STAGE_DIR}" config user.email "${GIT_AUTHOR_EMAIL:-41898282+github-actions[bot]@users.noreply.github.com}"

git -C "${STAGE_DIR}" checkout --orphan "__publish_release__" >/dev/null 2>&1
git -C "${STAGE_DIR}" add -A
git -C "${STAGE_DIR}" commit -q -m "chore(rules): update multi-client rulesets"
git -C "${STAGE_DIR}" ${GIT_AUTH_ARGS[@]+"${GIT_AUTH_ARGS[@]}"} push --force origin "HEAD:refs/heads/${PUBLISH_BRANCH}"

echo "Published clean README.md and dist/ to branch '${PUBLISH_BRANCH}'."
