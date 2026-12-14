# 上流向け PR 下書き — optional filesystem license enrichment (Notice)

**状態:** 下書き (fork **0.0.4**: License + Copyright 実装済み、focus 課題8の受け入れ済み、本文をコードと同期)  
**対象:** [anchore/syft](https://github.com/anchore/syft)  
**fork 正本:** [ADR-001](../decisions/001-notice-filesystem-enrichment.md)、[test-results.md](../test-results.md)

## タイトル (案) `{@001-notice-filesystem-enrichment:s-h001}`

**決定 (2026-12-14):** anchore/syft には [分割案](#001-notice-filesystem-enrichment-s-h008)どおり **二分割 PR**(**1— License →2— Copyright**)。fork の開発ブランチ `s2j/notice-filesystem-enrichment` は統合のまま。上流向けは提出用ブランチで diff を切る。

| 順番 | タイトル案 (英語) | 本文から貼る節 |
| --- | --- | --- |
| **PR1— License** | `feat: optional post-catalog license enrichment from filesystem (Notice-oriented)` | [Summary](#001-notice-filesystem-enrichment-s-summary) の **License (PR1)** 行のみ + [Test plan](#001-notice-filesystem-enrichment-s-test-plan) の License / flags-off 回帰 |
| **PR2— Copyright** | `feat: populate SPDX/CycloneDX copyright from NOTICE files (post-catalog opt-in)` | Summary の **Copyright (PR2)**・**Output (PR2)** 行 + Test plan の Copyright ・フォーマット配線 (**PR1マージ後**にベースを更新) |

**Related (両 PR 共通):** [#2861](https://github.com/anchore/syft/issues/2861) 等はリンクのみ — **Fixes #2765** は付けない ([既存 issue](#001-notice-filesystem-enrichment-s-issue))。PR2の説明に **Depends on / follows PR1** を一文入れる。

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
* [ ] 提出用ブランチを [分割案 § 提出手順](#001-notice-filesystem-enrichment-s-h008-submit)どおり切る — 先 License、次 Copyright
* [x] 提出方針: **二分割**。先に License、のち Copyright — 単一 PR は不採用 ([分割案](#001-notice-filesystem-enrichment-s-h008))

#### anchore/syft 上の PR

* [ ] **P3-1a** PR **1** 作成 — ベース `anchore/syft` `main`、タイトルは [タイトル案 PR1](#001-notice-filesystem-enrichment-s-h001)
* [ ] **P3-1b** PR **2** 作成 — ベースは **PR1マージ後の** `main`(または PR1ブランチ)、タイトルは表の PR2
* [ ] 各 PR 本文: 上表の節だけ貼る + Related issues
* [ ] **デフォルト off**・後方互換を各 PR で明示 (回帰テスト参照)
* [ ] **CI green** (anchore の全必須チェック、PR ごと)
* [ ] PR2マージ後: fork を上流に追従 ([status §P3](../status.md#docs_mod_status-p3))

#### ドキュメント (maintainer 判断)

* [ ] `notice.filesystem-enrichment.enabled` / `.copyright` を Syft 公式の **app-config** と **capabilities** 一覧に載せるか ([ADR 未決 §設定](../decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h005)) — CLI ヘルプと PR 本文だけで足りるかを PR で確認
* [ ] ユーザー向け短い例 (`syft scan … --notice-filesystem-enrichment`) を wiki / docs に寄せるか (要否はレビュー時)

#### docs_mod / ADR (上流 PR には含めない)

* [ ] anchore 提出後に [status.md §P3](../status.md#docs_mod_status-p3) の **P3-1** を完了として更新
* [ ] [status §P3](../status.md#docs_mod_status-p3) の ADR 状態更新 (実装済み fork ラベル) — **上流マージとは別ゲート** ([status ゲート外](../status.md#docs_mod_status-gates))

## 分割案 `{@001-notice-filesystem-enrichment:s-h008}`

fork 上は **フェーズ1とフェーズ2を同一ブランチ** に載せ済み ([CHANGELOG 0.0.4](../CHANGELOG.md))。**anchore 提出は二分割 PR に固定**(下表 **1→2**、単一 PR は使わない)。

| PR | 内容 | 主なパス (fork 正本) |
| --- | --- | --- |
| **1— License** | `NoticeFilesystemEnrichmentConfig` + CLI **`--notice-filesystem-enrichment` のみ** — `copyright` キーと第2フラグは **著作権 PR まで入れない**; post-catalog フック; eligibility / checkouts / **license 置換のみ**; **flags-off** 回帰は `licenseDeclared` 中心。著作権フィールド比較は **PR2** で拡張 | `notice_filesystem_enrichment.go`, `create_sbom.go`, `noticeenrichment/{eligibility,checkouts,filesystem_enrichment}.go` — 著作権分岐なし, テストから copyright 系除外, `notice.go` — enabled のみ, `regression_test.go` |
| **2— Copyright** | **`--notice-filesystem-enrichment-copyright`** + `copyright` 設定; `copyright.go` + `applyCopyrightReplacements`; `NoticeFilesystem` モデルと各エンコーダ配線; regression に tag-value / `copyrightText` を追加 | `copyright.go`, `copyright_test.go`, `filesystem_enrichment.go` — copyright 分岐, `notice_filesystem.go`, `format/**/notice_copyright*`, syft-json, `regression_test.go` 拡張 |

### 提出手順 (fork) `{@001-notice-filesystem-enrichment:s-h008-submit}`

1. `git fetch upstream` — `anchore/syft` `main` を最新化。
2. **PR1用ブランチ**(案: `s2j/upstream-notice-fs-license`) を `upstream/main` から作成し、上表 **1— License** のパスのみ cherry-pick / 手動適用 (`docs_mod/**` は含めない)。
3. anchore に **PR1** を開く。本文は [タイトル案](#001-notice-filesystem-enrichment-s-h001) の PR1行 + License 節のみ。
4. **PR1マージ後**、**PR2用ブランチ**(案: `s2j/upstream-notice-fs-copyright`) を更新した `upstream/main` から作成し、表 **2— Copyright** の差分のみ。
5. anchore に **PR2** を開く。PR1へのリンクと Depends を明記。

統合ブランチ `s2j/notice-filesystem-enrichment` は S2J 検証用として維持し、上流 PR の diff 正本は上記提出用ブランチとする。

* **順序:** **PR1 (License) をマージしてから PR2 (Copyright)**。PR2は PR1の config / フック上に載る。
* **フラグ契約:** `copyright` は `enabled` なしでは動かない。`enabled=false` かつ `copyright=true` だけの構成でも SPDX 要約と tag-value `PackageCopyrightText` は **不変** (回帰テスト済み、[ADR #8–#10](../decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001))。
* **CI 境界:** Cozy Brew 全文 SBOM ゴールデンは **CI に載せない** — 固定フィクスチャ + SPDX 要約 JSON + tag-value 比較のみ ([roadmap §フェーズ2](../implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright))。
* **含めない:** fork の `docs_mod/` (本ファイル、ADR、ホスト手順)。Ack **v0.5.1+** / Cozy Brew / focus 課題8は **エコシステム検証** — PR コードには入れず、本文では `notice.filesystem-enrichment.*` と `syft.extraArgs` の例にとどめる ([Test plan § Manual — Ack](#001-notice-filesystem-enrichment-s-manual-ack))。
* **デフォルト:** 両フラグ **off** — upstream 既存ユーザーの SPDX/CycloneDX 出力は回帰で不変。

詳細設計・抽出アルゴリズムは fork 側 [implementation-roadmap.md](../implementation-roadmap.md) (マージに含めない)。