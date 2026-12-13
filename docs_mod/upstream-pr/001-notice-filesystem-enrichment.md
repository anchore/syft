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

## 既存 issue との関係 `{@001-notice-filesystem-enrichment:s-related-issues}`

PR 本文に貼れる英語短文も併記します (2026-12-13時点で fork 専用の議論 issue は未作成)。

| Issue | 関連 | 本 PR との位置付け |
| --- | --- | --- |
| [#2861 Capture licenses for all packages](https://github.com/anchore/syft/issues/2861) | **動機は近い** (SPDX に載るライセンスを増やしたい) | **別レイヤー**。エコシステム別 cataloger / リモート取得の umbrella であり、本提案は **catalog 完了後の任意 filesystem パス** (デフォルト off)。#2861のチェックリストを代替しない。関連としてリンクし「Notice / checkout スキャン向けの補助」と説明する。 |
| [#2765 License not pickedup for binaries…](https://github.com/anchore/syft/issues/2765) | **問題域は似ている** (ディスク上 LICENSE はあるのに SBOM にない) | **直接の修正ではない**。binary cataloger がコンポーネントを切ったあと、`openjdk/legal/.../LICENSE` のようなパスが **パッケージ checkout ヒューリスティックに乗らない** ケースは残り得る。将来の統合はあり得るが、本 PR は **Fixes #2765を謳わない** (主戦場は SPM 平坦 `checkouts` 等の fork 実測)。 |
| [#5193 `--enrich` concurrent registry requests](https://github.com/anchore/syft/issues/5193) | **無関係** | ネットワーク経由の **enrich** 性能。本機能は **enrich を有効にせず**、既存のローカル `licenses` 探索のみ。コードパス・フラグ・目的が異なる。 |

**Related issues (for PR description, English):**

* **#2861** — Same broad goal (more complete `licenseDeclared`) , but this change is an **opt-in, post-catalog filesystem pass**; it does not replace per-ecosystem cataloger work tracked there.
* **#2765** — Similar symptom (on-disk LICENSE not reflected on the package) , but **not targeted at binary cataloging**; do not claim Fixes #2765unless follow-up proves eligibility on those paths.
* **#5193** — **Unrelated** (`--enrich` / registry concurrency vs offline NOTICE file pass) .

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