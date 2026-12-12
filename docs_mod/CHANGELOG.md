# stein2nd/syft - CHANGELOG

## unreleased

## 0.0.1 - 2026-12-12

### 追加

* **フェーズ1 (PoC):** Notice filesystem enrichment — `notice.filesystem-enrichment.*` 設定と CLI (`--notice-filesystem-enrichment`)、`syft/pkg/cataloger/noticeenrichment/`、`CreateSBOM` 後段のライセンス補完 (フラグ OFF デフォルト)。
* **docs_mod:** `package.json` に `lint:go*` / `build:go` / `lint:go:notice`、`scripts/lint-go-notice.sh` / `build-go-syft.sh`。
* **開発環境:** `syft.code-workspace`、`npm.exclude` (testdata)、`.golangci.yaml` で `docs_mod` 除外。

### 変更

* 実装状況は `status.md` を更新 (P1-1〜 P1-4完了、P1-5手動受け入れ待ち)。
* `.vscode/settings.json` はインストール済み拡張に合わせて整理 (Go / textlint の未登録キーを除去)。
