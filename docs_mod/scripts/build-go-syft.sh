#!/usr/bin/env bash
# fork 用 syft CLI をリポジトリ直下 bin/syft にビルドする (P1-5 受け入れや PATH 差し替え向け)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

OUT="${ROOT}/bin/syft"
mkdir -p "${ROOT}/bin"

echo "Building syft → ${OUT}" >&2
go build -o "$OUT" ./cmd/syft

echo "$OUT"