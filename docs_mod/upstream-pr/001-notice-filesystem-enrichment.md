# 上流向け PR 下書き — optional filesystem license enrichment (Notice)

**状態:** 下書き (fork: License + Copyright 実装済み・本文をコードと同期)  
**対象:** [anchore/syft](https://github.com/anchore/syft)  
**fork 正本:** [ADR-001](../decisions/001-notice-filesystem-enrichment.md)、[test-results.md](../test-results.md)

## タイトル (案) `{@001-notice-filesystem-enrichment:s-h001}`

`feat: optional post-catalog filesystem enrichment for SBOM/Notice workflows`

(PR **1** のみ先出しする場合は、次でも可: `feat: optional post-catalog license enrichment from filesystem (Notice-oriented)`)

## Summary (英語ブロック案) `{@001-notice-filesystem-enrichment:s-summary}`

* Add **opt-in** `notice.filesystem-enrichment` settings (default **off**): CLI `--notice-filesystem-enrichment`, app config / `CreateSBOMConfig`, and JSON `notice.filesystem-enrichment.enabled`.
* Run **after all catalog tasks finish**, immediately before `CreateSBOM` returns the SBOM (language-agnostic) .
* **License (PR1):** When enabled, enrich packages that need filesystem help: empty licenses, SPDX `licenseDeclared` that would be **NOASSERTION**, or **suspected misattribution** (license file paths that do not live under the package ’ s own checkout/name) . Do **not** overwrite rows that already have a valid `license.Declared` with a non-empty SPDX expression.
* Discover `LICENSE` / `COPYING` via existing internal helpers (**no network**) . Search order: package-named dirs first (`<name>`, `checkouts/<name>`, segments inferred from `.../checkouts/<segment>/` in locations) , then `RelativeToPackage` only when location evidence suggests the package name (reduces sibling LICENSE bleed in flat SPM checkout scans) .
* File hits are stored as **`license.Declared`** so SPDX `licenseDeclared` is populated. **Do not normalize** composite expressions (e.g. keep `MIT AND LicenseRef-…` when multiple license files apply) .
* **Copyright (PR2):** Optional `--notice-filesystem-enrichment-copyright` / `notice.filesystem-enrichment.copyright` (requires enabled) . Extract **line-leading** `Copyright` / `©` / `(c)` lines from LICENSE / enriched license contents into `pkg.Package.NoticeFilesystem` (`hash:"ignore"`) , exposed as `NoticeCopyrightText()` for formatters — not merged into language-specific `Metadata`.
* **Output (PR2):** SPDX JSON and **tag-value** `PackageCopyrightText`; CycloneDX JSON and **XML** `copyright`; **syft-json** `noticeFilesystem`. No extra Syft-only blocks on SPDX/CycloneDX wire formats.
* **Scope:** SBOM / Notice-oriented, **best-effort** — not a legal compliance guarantee.

## Test plan `{@001-notice-filesystem-enrichment:s-test-plan}`

### Automated (fork)

* [x] **License / eligibility:** `noticeenrichment` — `eligibility_test.go`, `checkouts_test.go`, `filesystem_enrichment_test.go`
* [x] **Copyright:** `copyright_test.go`, `filesystem_enrichment_test.go` (copyright flag integration)
* [x] **Regression (flags off):** `TestRegression_noticeFilesystemEnrichment_flagOff_spdxUnchanged` + `testdata/regression-flag-off-spdx-summaries.json` — default notice config **and** copyright-only without `enabled` leave SPDX summaries unchanged; **SPDX tag-value** `PackageCopyrightText` unchanged on same fixture
* [x] **SPDX:** `spdxhelpers` — `packageCopyrightText` / `notice_copyright_test.go`
* [x] **SPDX tag-value:** `spdxtagvalue/notice_copyright_test.go`
* [x] **CycloneDX:** `cyclonedxutil/helpers/notice_copyright_test.go`, `cyclonedxxml/notice_copyright_test.go`
* [x] **syft-json:** round-trip `noticeFilesystem` on package model
* [x] `go test ./syft/pkg/cataloger/noticeenrichment/...` and affected format packages

### Manual (fork; evidence in `docs_mod/test-results.md`)

* [x] `syft scan dir:…/SourcePackages/checkouts` on [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) — e.g. `swift-concurrency-extras` versions → `MIT`; copyright lines with both flags (`§P1-5`, `§P2`)
* [x] [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) `generate --keep-intermediate` with `syft.extraArgs` (+ host `tools.syftPath` to fork binary) — Notice leaves `(unknown)` for enriched SPDX rows; `packageOverrides` can remain `patched 0` when Syft pre-fills (`§cross`)

### Upstream PR checklist

* [ ] CI green on anchore/syft
* [ ] Maintainer agreement on split vs single PR
* [ ] User-facing config docs (if required — see ADR open point on official capabilities table)

## 分割案 `{@001-notice-filesystem-enrichment:s-h004}`

| PR | 内容 | 主なパス (案) |
| --- | --- | --- |
| **1— License** | `NoticeConfig` / CLI `--notice-filesystem-enrichment`; post-catalog hook; `noticeenrichment` license パス (`eligibility`, `checkouts`, `filesystem_enrichment`) ; `license.Declared` + SPDX `licenseDeclared`; regression golden (flags off) | `syft/cataloging/notice_*.go`, `syft/pkg/cataloger/noticeenrichment/*`, `syft/create_sbom*.go`, `cmd/syft/internal/options/notice.go` |
| **2— Copyright** | `--notice-filesystem-enrichment-copyright`; `NoticeFilesystemMetadata` / `Package.NoticeFilesystem`; copyright extract + format wiring (SPDX / tag-value / CycloneDX / syft-json) ; unit + encoder tests | `noticeenrichment/copyright.go`, `syft/pkg/notice_filesystem.go`, `syft/format/**`, syft-json model |

* **順序:** PR **1** を先にマージし、PR **2** はその上に rebase (maintainer が単一 PR を希望する場合は **1 + 2** をまとめて可)。
* **含めない:** fork の `docs_mod/`(本ファイル、ADR、ホスト手順)。Ack / Cozy Brew 連携は S2J リポジトリ側の話として PR 本文では `extraArgs` 例程度にとどめる。
* **デフォルト:** 両フラグ **off** — upstream 既存ユーザーの SPDX 出力は回帰テストで不変。

詳細設計は fork 側 [implementation-roadmap.md](../implementation-roadmap.md) (マージに含めない)。