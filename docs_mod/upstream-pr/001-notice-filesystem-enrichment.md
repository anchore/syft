# 上流向け PR 下書き — optional filesystem license enrichment (Notice)

**状態:** 下書き (fork **0.0.4**: License + Copyright 実装済み、focus 課題8の受け入れ済み、本文をコードと同期)  
**対象:** [anchore/syft](https://github.com/anchore/syft)  
**fork 正本:** [ADR-001](../decisions/001-notice-filesystem-enrichment.md)、[test-results.md](../test-results.md)

## タイトル (案)

**推奨:** 単一 PR、またはライセンスと著作権をまとめて提出する場合

`feat: optional post-catalog filesystem enrichment for SBOM/Notice workflows`

| 出し分け | タイトル案 (英語) | 備考 |
| --- | --- | --- |
| **ライセンスのみ** (分割 PR の第1本) | `feat: optional post-catalog license enrichment from filesystem (Notice-oriented)` | `--notice-filesystem-enrichment` のみ。著作権フラグ・`NoticeFilesystem` 配線は含めない diff にする |
| **著作権のみ** (分割 PR の第2本、第1本マージ後) | `feat: populate SPDX/CycloneDX copyright from NOTICE files (post-catalog opt-in)` | `--notice-filesystem-enrichment-copyright`・`copyright.go`・エンコーダ配線。第1本の config / フックに依存 |
| **単一 PR** | 上の **推奨** 1行をそのまま使用 | [分割案](#001-notice-filesystem-enrichment-s-h008)の2行をひとつの PR にまとめる場合 |

**PR 本文:** タイトル直下に [Summary 英語ブロック](#001-notice-filesystem-enrichment-s-summary) と [Test plan](#001-notice-filesystem-enrichment-s-test-plan) を貼る。**Related:** [#2861](https://github.com/anchore/syft/issues/2861) 等はリンクのみ — **Fixes #2765** は付けない ([既存 issue](#001-notice-filesystem-enrichment-s-issue))。

## Summary (英語ブロック案)

* Add **opt-in** `notice.filesystem-enrichment` settings (default **off**): CLI `--notice-filesystem-enrichment`, app config / `CreateSBOMConfig`, and JSON `notice.filesystem-enrichment.enabled`.
* Run **after all catalog tasks finish**, immediately before `CreateSBOM` returns the SBOM (language-agnostic) .
* **License (PR1):** When enabled, enrich packages that need filesystem help: empty licenses, SPDX `licenseDeclared` that would be **NOASSERTION**, or **suspected misattribution** (license file paths that do not belong to that package checkout tree) . Do **not** overwrite rows that already have a valid `license.Declared` with a non-empty SPDX expression.
* Discover `LICENSE` / `COPYING` via existing internal helpers (**no network**) . Search order: package-named dirs first (`<name>`, `checkouts/<name>`, segments inferred from `.../checkouts/<segment>/` in locations) , then `RelativeToPackage` only when location evidence suggests the package name (reduces sibling LICENSE bleed in flat SPM checkout scans) .
* File hits are stored as **`license.Declared`** so SPDX `licenseDeclared` is populated. **Do not normalize** composite expressions (e.g. keep `MIT AND LicenseRef-…` when multiple license files apply) .
* **Copyright (PR2):** Optional `--notice-filesystem-enrichment-copyright` / `notice.filesystem-enrichment.copyright` (requires `enabled`) . Extract **notice-shaped** lines only: line-leading **`Copyright`** (title case) / `©` / `(c)` from LICENSE or enriched `License.Contents` — **not** GPL body sentences such as `copyright on the Program…`. Multiple notices in one package are joined with **`; `** so SPDX `copyrightText` stays **one line** (helps downstream Markdown Notice tables) .
* **Output (PR2):** SPDX JSON and **tag-value** `PackageCopyrightText`; CycloneDX JSON and **XML** `copyright`; **syft-json** `noticeFilesystem`. No extra Syft-only blocks on SPDX/CycloneDX wire formats.
* **Notice pipeline (out of scope for anchore PR):** S2J hosts may run [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) **v0.5.1+**, which can also collapse any remaining multiline `copyrightText` before oss-notice — **defense in depth** alongside this Syft pass (`; ` joining) .
* **Scope:** SBOM / Notice-oriented, **best-effort** — not a legal compliance guarantee.

## 既存 issue との関係

anchore/syft に **notice filesystem enrichment 専用の issue は未作成** (2026-12-14)。下表は PR 本文の **Related** 用。fork では License + Copyright を実装済みで、Notice 表の Copyright 列分裂は **Syft の `; ` 連結** と下流ツールの折りたたみで **focus 課題8の受け入れ済み** — いずれも下記 issue の **Fixes とは別物** ([test-results § focus #8](../test-results.md#docs_mod_test-results-s-cozy-brew-focus-notice))。

| Issue | 関連 | 本 PR との位置付け |
| --- | --- | --- |
| [#2861 Capture licenses for all packages](https://github.com/anchore/syft/issues/2861) | **動機は近い** (`licenseDeclared` と Notice 向け `copyrightText` を増やしたい) | **別レイヤー**。エコシステム別 cataloger / リモート取得の umbrella。本提案は **catalog 完了後の任意 filesystem パス** (デフォルト off)。**ライセンス PR** は空 / `NOASSERTION` / 誤帰属疑いの `licenseDeclared` 補完。**著作権 PR** (任意) は標準 SPDX/CycloneDX の著作権フィールド。[#2861](https://github.com/anchore/syft/issues/2861) のチェックリストは代替しない —「checkout / Notice スキャン向けの補助」として関連リンク。 |
| [#2765 License not pickedup for binaries…](https://github.com/anchore/syft/issues/2765) | **症状は似ている** (ディスク上 LICENSE が SBOM にない) | **直接の修正ではない**。JAR 内 `legal/...` など **binary 分割後** に checkout ヒューリスティックが効かない行は残り得る。**Fixes #2765を謳わない**。fork 実測の主戦場は SPM 平坦 `checkouts` + [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) ([§P1-5](../test-results.md#docs_mod_test-results-s-cozy-brew-p1-5))。 |
| [#5193 `--enrich` concurrent registry requests](https://github.com/anchore/syft/issues/5193) | **無関係** | レジストリ経由 **`--enrich`** の並行性能。本機能は enrich **不使用**・**オフライン**の既存 `licenses` ヘルパーのみ ([ADR #7](../decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001) 複合 SPDX も enrich で潰さない)。 |

**Related issues (for PR description, English):**

* **No dedicated issue** for this feature yet; link related items below only.
* **#2861** — Overlapping goal (richer `licenseDeclared`; optional copyright pass also fills `PackageCopyrightText` / CycloneDX `copyright` for Notice workflows) , but this is an **opt-in post-catalog filesystem pass** — does **not** replace per-ecosystem cataloger work or close that issue checklist.
* **#2765** — Similar symptom (on-disk LICENSE missing on the package row) , but **not aimed at binary/JAR legal paths**; do **not** claim Fixes #2765. Primary fork validation is flat SPM `checkouts` (e.g. Cozy Brew) .
* **#5193** — **Unrelated** (registry `--enrich` concurrency vs offline NOTICE file pass; no network) .
* **Downstream Notice tables (context only):** Multiline `copyrightText` can split Markdown pipe tables; the copyright pass joins notice lines with **`; `** (GPL boilerplate lines excluded) . Host-level re-check is out of scope for anchore ([test plan § Manual — Ack](#001-notice-filesystem-enrichment-s-manual-ack)) .

## Test plan

### Automated (fork)

* [x] **License / eligibility:** `noticeenrichment` — `eligibility_test.go`, `checkouts_test.go`, `filesystem_enrichment_test.go`
* [x] **Copyright:** `copyright_test.go` (`extractCopyrightLines`, GPL boilerplate excluded, `; ` join) , `filesystem_enrichment_test.go` (copyright flag integration)
* [x] **Regression (flags off):** `TestRegression_noticeFilesystemEnrichment_flagOff_spdxUnchanged` + `testdata/regression-flag-off-spdx-summaries.json` — default notice config **and** copyright-only without `enabled` leave SPDX summaries unchanged; **SPDX tag-value** `PackageCopyrightText` unchanged on same fixture
* [x] **SPDX:** `spdxhelpers` — `packageCopyrightText` / `notice_copyright_test.go`
* [x] **SPDX tag-value:** `spdxtagvalue/notice_copyright_test.go`
* [x] **CycloneDX:** `cyclonedxutil/helpers/notice_copyright_test.go`, `cyclonedxxml/notice_copyright_test.go`
* [x] **syft-json:** round-trip `noticeFilesystem` on package model
* [x] `go test ./syft/pkg/cataloger/noticeenrichment/...` and affected format packages

### Manual — Syft only (fork; `docs_mod/test-results.md`)

* [x] `syft scan dir:…/SourcePackages/checkouts` on [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) — e.g. `swift-concurrency-extras` versions → `MIT`; copyright lines with both flags (`§P1-5`, `§P2`)

### Manual — Ack pipeline (fork ecosystem; not submitted to anchore)

* [x] `generate --keep-intermediate` with `syft.extraArgs` + host `tools.syftPath` — enriched SPDX rows; `packageOverrides` can stay `patched 0` when Syft pre-fills (`§cross`)
* [x] **focus #8 (2026-12-14):** Cozy Brew + fork (**0.0.4** copyright rules) + Ack **v0.5.1** — `ACKNOWLEDGEMENTS.md` Components table **no row split** on Copyright column (one Markdown row per package; twenty-four rows total) ; `swiftui-math` copyright in **one cell** (`; `) ; `textual` composite SPDX unchanged ([test-results § focus #8](../test-results.md#docs_mod_test-results-s-cozy-brew-focus-notice), [Cozy Brew trace](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md#ack-051--notice-表-focus-8-再生成-2026-12-14-ack-sbom-license-trace-s-ack-051-focus8))
* [ ] **follow-up (host / Ack, not Syft):** GPL `s2j-*` copyright **wording** (FSF + GPL placeholder only today) ; `textual` → single **MIT** via `packageOverrides` if desired

### Upstream PR checklist

#### fork 提出前 (stein2nd/syft)

* [x] PR 下書き (Summary / Test plan / issue / 分割) を fork **0.0.4** と focus 課題8の受け入れと同期
* [x] 機械テスト: `noticeenrichment` 回帰 (flags off + tag-value) ・著作権ユニット・各エンコーダ ([Automated](#001-notice-filesystem-enrichment-s-automated-fork))
* [ ] `anchore/syft` の最新 `main` に rebase (または merge) し、コンフリクト解消
* [ ] PR diff に **`docs_mod/**`・ホスト専用設定が含まれていない**こと ([upstream-pr/README](./README.md))
* [ ] 分割提出時: ライセンス用ブランチ / 著作権用ブランチのコミット範囲を [分割案](#001-notice-filesystem-enrichment-s-h008)どおりに整理

#### anchore/syft 上の PR

* [ ] **P3-1** PR 作成 — ベース `anchore/syft`、タイトルは [タイトル案](#001-notice-filesystem-enrichment-s-h001)
* [ ] 本文: 英語 Summary + Test plan + Related issues (専用 issue なしでも可)
* [ ] **デフォルト off**・既存ユーザーへの後方互換を明示 (回帰テスト参照)
* [ ] **単一 PR vs 二分割** (License → Copyright) の maintainer 合意
* [ ] **CI green** (anchore の全必須チェック)
* [ ] マージ後: fork を上流に追従 ([status §P3](../status.md#docs_mod_status-p3))

#### ドキュメント (maintainer 判断)

* [ ] `notice.filesystem-enrichment.enabled` / `.copyright` を Syft 公式の **app-config** と **capabilities** 一覧に載せるか ([ADR 未決 §設定](../decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h005)) — CLI ヘルプと PR 本文だけで足りるかを PR で確認
* [ ] ユーザー向け短い例 (`syft scan … --notice-filesystem-enrichment`) を wiki / docs に寄せるか (要否はレビュー時)

#### docs_mod / ADR (上流 PR には含めない)

* [ ] anchore 提出後に [status.md §P3](../status.md#docs_mod_status-p3) の **P3-1** を完了として更新
* [ ] [status §P3](../status.md#docs_mod_status-p3) の ADR 状態更新 (実装済み fork ラベル) — **上流マージとは別ゲート** ([status ゲート外](../status.md#docs_mod_status-gates))

## 分割案

fork 上は **フェーズ1とフェーズ2を同一ブランチ** に載せ済み ([CHANGELOG 0.0.4](../CHANGELOG.md))。上流提出時は maintainer 意向で **二分割 PR** に機械分割するか **単一 PR** にまとめるかを選ぶ。

| PR | 内容 | 主なパス (fork 正本) |
| --- | --- | --- |
| **1— License** | `NoticeFilesystemEnrichmentConfig` + CLI `--notice-filesystem-enrichment`; `CreateSBOM` 直前の post-catalog フック; `noticeenrichment` の eligibility / checkouts / license 置換; `license.Declared` → SPDX `licenseDeclared`; **flags-off** 回帰 (`regression-flag-off-spdx-summaries.json`) | `syft/cataloging/notice_filesystem_enrichment.go`, `syft/create_sbom.go`, `syft/pkg/cataloger/noticeenrichment/{eligibility,checkouts,filesystem_enrichment}.go` (+ `*_test.go`) , `cmd/syft/internal/options/notice.go`, `noticeenrichment/regression_test.go` |
| **2— Copyright** | `--notice-filesystem-enrichment-copyright` (`enabled` 必須・単独では no-op) ; `copyright.go` + `applyCopyrightReplacements`; `NoticeFilesystemMetadata` / `Package.NoticeFilesystem` (`hash:"ignore"`) ; `NoticeCopyrightText()` → SPDX JSON、**tag-value**、CycloneDX JSON、**XML**、**syft-json**; 著作権ユニット + エンコーダテスト (tag-value 回帰はライセンス PR の regression に同居) | `noticeenrichment/copyright.go`, `filesystem_enrichment.go` (copyright 分岐) , `syft/pkg/notice_filesystem.go`, `syft/format/common/spdxhelpers/*`, `syft/format/spdxtagvalue/`, `syft/format/cyclonedxutil/helpers/`, `syft/format/cyclonedxxml/`, syft-json モデル |

* **順序:** **ライセンス PR を先に** マージし、著作権 PR を rebase (単一 PR なら表の2行をひとつの diff にまとめてよい)。
* **フラグ契約:** `copyright` は `enabled` なしでは動かない。`enabled=false` かつ `copyright=true` だけの構成でも SPDX 要約と tag-value `PackageCopyrightText` は **不変** (回帰テスト済み、[ADR #8–#10](../decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001))。
* **CI 境界:** Cozy Brew 全文 SBOM ゴールデンは **CI に載せない** — 固定フィクスチャ + SPDX 要約 JSON + tag-value 比較のみ ([roadmap §フェーズ2](../implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright))。
* **含めない:** fork の `docs_mod/` (本ファイル、ADR、ホスト手順)。Ack **v0.5.1+** / Cozy Brew / focus 課題8は **エコシステム検証** — PR コードには入れず、本文では `notice.filesystem-enrichment.*` と `syft.extraArgs` の例にとどめる ([Test plan § Manual — Ack](#001-notice-filesystem-enrichment-s-manual-ack))。
* **デフォルト:** 両フラグ **off** — upstream 既存ユーザーの SPDX/CycloneDX 出力は回帰で不変。

詳細設計・抽出アルゴリズムは fork 側 [implementation-roadmap.md](../implementation-roadmap.md) (マージに含めない)。