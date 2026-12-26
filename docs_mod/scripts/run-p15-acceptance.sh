#!/usr/bin/env bash
# P1-5 受け入れ: [implementation-roadmap.md §受け入れ](../implementation-roadmap.md)
set -euo pipefail

CHECKOUTS_DIR="${1:-}"
if [[ -z "$CHECKOUTS_DIR" || ! -d "$CHECKOUTS_DIR" ]]; then
  echo "usage: $0 /path/to/SourcePackages/checkouts" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SYFT="${ROOT}/bin/syft"
OUT_OFF="${ROOT}/.tmp/p15-out-off.spdx.json"
OUT_ON="${ROOT}/.tmp/p15-out-on.spdx.json"
mkdir -p "${ROOT}/.tmp"

if [[ ! -x "$SYFT" ]]; then
  echo "building ${SYFT}…" >&2
  (cd "${ROOT}/docs_mod" && npm run build:go) >/dev/null
fi

echo "=== flag OFF ===" >&2
"$SYFT" scan "dir:${CHECKOUTS_DIR}" -o "spdx-json=${OUT_OFF}"
echo "=== flag ON (--notice-filesystem-enrichment) ===" >&2
"$SYFT" scan "dir:${CHECKOUTS_DIR}" -o "spdx-json=${OUT_ON}" --notice-filesystem-enrichment

for label in OFF ON; do
  f="${OUT_OFF}"
  [[ "$label" == ON ]] && f="${OUT_ON}"
  echo "--- ${label} (swift-concurrency-extras | textual) ---" >&2
  jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
    "\(.name) \(.versionInfo) \(.licenseDeclared)"' "$f"
done