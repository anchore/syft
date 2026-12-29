#!/usr/bin/env bash
# Notice filesystem enrichment 変更パッケージだけ golangci-lint する (リポジトリ直下の .golangci.yaml)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

GOLANGCI="${ROOT}/.tool/golangci-lint"
if [[ ! -x "$GOLANGCI" ]]; then
  echo "golangci-lint not found; installing via make lint…" >&2
  make lint
  exit $?
fi

exec "$GOLANGCI" run \
  --build-tags=containers_image_openpgp,exclude_graphdriver_btrfs \
  ./syft/pkg/cataloger/noticeenrichment/ \
  ./syft/cataloging/ \
  ./cmd/syft/internal/options/