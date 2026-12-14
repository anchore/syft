# stein2nd/syft - CHANGELOG

## unreleased

## 0.0.4 - 2026-12-14

### Changed

* **Copyright 抽出 (focus #8):** `looksLikeCopyrightLine` を行頭 `Copyright` / `©` / `(c)` に厳格化し GPL 本文の `copyright on the Program…` を除外。複数通知は `; ` 連結。

### Verified

* **Cozy Brew + Ack v0.5.1 (2026-12-14):** fork Syft と Ack の `copyrightText` 折りたたみで Notice Components の **Copyright 列パイプ表分裂を解消** ([test-results § focus #8](./test-results.md#docs_mod_test-results-s-focus8-notice-table)、[Cozy Brew 記録](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md#ack-051--notice-表-focus-8-再生成-2026-12-14-ack-sbom-license-trace-s-ack-051-focus8))。

## 0.0.3 - 2026-12-13

### Added

* **フェーズ2 (Copyright):** `--notice-filesystem-enrichment-copyright` で LICENSE 行頭の著作権行を抽出し `pkg.NoticeFilesystem` 経由で SPDX / CycloneDX / syft-json に出力。
* **出力配線:** SPDX **tag-value** `PackageCopyrightText`、CycloneDX **XML** `<copyright>` (`spdxtagvalue` / `cyclonedxxml` テスト含む)。
* **回帰:** フラグ OFF 時 SPDX 要約ゴールデン (`noticeenrichment/regression_test.go` + `testdata/regression-flag-off-spdx-summaries.json`)。同一テストで tag-value 著作権フィールドも不変を確認。
* **ADR-001:** 決定 #6–#12 (複合 SPDX 保持、CI 回帰方針、Ack `tools.syftPath` 契約、[S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 本番 `ack.config.json` 恒久マージ)。`s-h006` 解消。

### Changed

* `implementation-roadmap.md` / ADR-001 / `upstream-pr/001` / `integration/s2j-acknowledgements.md` をフェーズ2、フォーマット配線、横断、P3下書きに同期。
* `upstream-pr/001-notice-filesystem-enrichment.md` を現行実装 (License/Copyright 分割、テスト一覧、手動証跡) に更新。
* P2-3: [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 手動を `test-results.md` § P2に記録。`status.md` フェーズ2完了。
* 横断検証を `test-results.md` §横断に記録 (本番 `ack.config.json` 恒久化は ADR #12、ホスト側反映)。

## 0.0.2 - 2026-12-12

### Added

* Notice enricher (`eligibility.go` / `enrichmentCheckoutDirs`): 誤帰属 license の差し替え、`<p.Name>` / `checkouts/<p.Name>` の常時試行、RelativeToPackage の後回し。補完は `license.Declared`。
* P1-5用: `accept:p1-5` / `scripts/run-p15-acceptance.sh`。

### Changed

* [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) ローカル checkouts で P1-5を再実行 (`test-results.md` § Cozy Brew P1-5)。再採取で `swift-concurrency-extras` 全バージョン `MIT`。**実質充足** (`textual` は `MIT AND LicenseRef-…` のまま)。
* `status.md` / `test-results.md` を P1-5結果に同期。

## 0.0.1 - 2026-12-12

### Added

* **フェーズ1 (PoC):** Notice filesystem enrichment — `notice.filesystem-enrichment.*` 設定と CLI (`--notice-filesystem-enrichment`)、`syft/pkg/cataloger/noticeenrichment/`、`CreateSBOM` 後段のライセンス補完 (フラグ OFF デフォルト)。
* **docs_mod:** `package.json` に `lint:go*` / `build:go` / `lint:go:notice`、`scripts/lint-go-notice.sh` / `build-go-syft.sh`。
* **開発環境:** `syft.code-workspace`、`npm.exclude` (testdata)、`.golangci.yaml` で `docs_mod` 除外。

### Changed

* 実装状況は `status.md` を更新 (P1-1〜 P1-4完了、P1-5手動受け入れ待ち)。
* `.vscode/settings.json` はインストール済み拡張に合わせて整理 (Go / textlint の未登録キーを除去)。