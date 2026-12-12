# stein2nd/syft - CHANGELOG

## unreleased

### 変更

* `implementation-roadmap.md` / ADR-001 / `upstream-pr/001` を enricher 拡張 (eligibility、探索順、`license.Declared`) に同期。

## 0.0.2 - 2026-12-12

### 追加

* Notice enricher (`eligibility.go` / `enrichmentCheckoutDirs`): 誤帰属 license の差し替え、`<p.Name>` / `checkouts/<p.Name>` の常時試行、RelativeToPackage の後回し。補完は `license.Declared`。
* P1-5用: `accept:p1-5` / `scripts/run-p15-acceptance.sh`。

### 変更

* [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) ローカル checkouts で P1-5を再実行 (`test-results.md` § Cozy Brew P1-5)。再採取で `swift-concurrency-extras` 全バージョン `MIT`。**実質充足** (`textual` は `MIT AND LicenseRef-…` のまま)。
* `status.md` / `test-results.md` を P1-5結果に同期。

## 0.0.1 - 2026-12-12

### 追加

* **フェーズ1 (PoC):** Notice filesystem enrichment — `notice.filesystem-enrichment.*` 設定と CLI (`--notice-filesystem-enrichment`)、`syft/pkg/cataloger/noticeenrichment/`、`CreateSBOM` 後段のライセンス補完 (フラグ OFF デフォルト)。
* **docs_mod:** `package.json` に `lint:go*` / `build:go` / `lint:go:notice`、`scripts/lint-go-notice.sh` / `build-go-syft.sh`。
* **開発環境:** `syft.code-workspace`、`npm.exclude` (testdata)、`.golangci.yaml` で `docs_mod` 除外。

### 変更

* 実装状況は `status.md` を更新 (P1-1〜 P1-4完了、P1-5手動受け入れ待ち)。
* `.vscode/settings.json` はインストール済み拡張に合わせて整理 (Go / textlint の未登録キーを除去)。
