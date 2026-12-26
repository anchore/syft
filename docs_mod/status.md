# stein2nd/syft (fork) — 実装状況 (docs_mod)

| 項目 | 内容 |
| --- | --- |
| 最終更新 | 2026-12-14 |
| イニシアチブ | Notice filesystem enrichment ([ADR-001](./decisions/001-notice-filesystem-enrichment.md)) |
| 設計・タスク正本 | [implementation-roadmap.md](./implementation-roadmap.md) |
| 手動実測ログ | [test-results.md](./test-results.md) |
| ブランチ | `s2j/notice-filesystem-enrichment` |

---

## 概要 `{@docs_mod_status:s-h001}`

**現時点のスナップショット** です。Go 本体の進捗は本ファイルと `test-results.md` で追い、細部の設計は [implementation-roadmap.md](./implementation-roadmap.md) を正本にします。

**実装** … コード・設定がリポジトリに入り、レビュー可能な状態。  
**テスト** … 自動 (`go test` 等) または [test-results.md](./test-results.md) に記録した手動検証。

## 正本との関係 `{@docs_mod_status:s-h002}`

| トピック | 正本 |
| --- | --- |
| 何を・いつ・どこに挿すか | [ADR-001](./decisions/001-notice-filesystem-enrichment.md) |
| タスク ID (P1-1等)、受け入れコマンド | [implementation-roadmap.md](./implementation-roadmap.md) |
| [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) `extraArgs`、検証段階 | [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md) |
| SPDX トレース (ホスト横断) | [s2j-acknowledgements sbom-license-copyright-trace](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md) |
| [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 上の Notice / trace | [Cozy Brew ack-sbom-license-trace](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md)、[Cozy Brew status](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/status.md) |
| anchore 向け PR 文案 | [upstream-pr/001-notice-filesystem-enrichment.md](./upstream-pr/001-notice-filesystem-enrichment.md) |

**運用:** P* の実装・テストが進んだら **最終更新**、下表、該当チェックリストを同期する。手動結果は `test-results.md` に日付付きで追記 ([S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 側の詳細はホスト `test-results` / trace にリンク可)。

## 機能一覧 `{@docs_mod_status:s-h003}`

**実装％** = 下表「実装」列の `はい` 数 ÷ 行数 (横断検証は別枠)。  
**テスト％** =「テスト」列の `はい` 数 ÷ 同じ行数 (未実装タスクはテスト `—` を分母から除外してもよいが、本表では **未着手は0% 扱い**)。

| ブロック | 実装 | テスト | 実装％ | テスト％ | チェックリスト |
| --- | --- | --- | --- | --- | --- |
| docs_mod 設計・運用 | 進行中 | 一部 | 83 | 17 | [§ドキュメント](#docs_mod_status-docs) |
| フェーズ1: PoC (License) | ほぼ完了 | 一部 | 80 | 20 | [§P1](#docs_mod_status-p1) |
| フェーズ2: Copyright | 完了 | 一部 | 100 | 67 | [§P2](#docs_mod_status-p2) |
| フェーズ3: 上流、ADR 締め | 進行中 | — | 13 | — | [§P3](#docs_mod_status-p3) |
| 横断 (fork Syft × [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) × [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew)) | はい | はい | 100 | 100 | [§横断検証](#docs_mod_status-cross) |

## 進捗サマリー (タスク ID) `{@docs_mod_status:s-id}`

[implementation-roadmap.md §実装タスク分割](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h006) と同じ ID。

| ID | 実装 | テスト | メモ |
| --- | :---: | :---: | --- |
| P1-1: config + CLI | はい | 一部 | `notice.filesystem-enrichment.*`、`--notice-filesystem-enrichment` |
| P1-2: enricher 本体 | はい | はい | `noticeenrichment/` (eligibility / `enrichmentCheckoutDirs` / `Declared` 変換) |
| P1-3: `CreateSBOM` 呼び出し | はい | 一部 | catalog task 完了直後; フラグ OFF 回帰は未記録 |
| P1-4: ユニットテスト | はい | はい | `go test` / `golangci-lint` (変更パッケージ) ローカル緑 |
| P1-5: 結合確認 | はい | はい | Cozy Brew @ `50075c49`: `swift-concurrency-extras` 全バージョン `MIT` ([test-results](./test-results.md)) |
| P2-1: copyright 抽出 | はい | はい | `copyright.go` (行頭 `Copyright` / `©` / `(c)`) |
| P2-2: SPDX `copyrightText` | はい | はい | `Package.NoticeFilesystem` → `to_format_model` |
| P2-3: [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 3件追記 | はい | はい | [test-results §P2](./test-results.md#docs_mod_test-results-s-cozy-brew-p2) (未 push) |
| P3-1: anchore に PR (License → Copyright) | いいえ | — | 方針: 二分割を確定。[§P3](#docs_mod_status-p3) |
| P3-2: ADR 実装済み (fork) ラベル | いいえ | — | 上流マージとは別 ([§ゲート外](#docs_mod_status-gates)) |

## 100% 完了条件チェックリスト `{@docs_mod_status:s100}`

### ドキュメント、docs_mod `{@docs_mod_status-docs}` `{@docs_mod_status:s-docsmod}`

* [x] [ADR-001](./decisions/001-notice-filesystem-enrichment.md) 承認 (fork 実装に)
* [x] [implementation-roadmap.md](./implementation-roadmap.md) (ブランチ、フラグ、**補完アルゴリズム**、受け入れ期待値)
* [x] [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md) (`extraArgs`、横断検証 §)
* [x] [upstream-pr/001-notice-filesystem-enrichment.md](./upstream-pr/001-notice-filesystem-enrichment.md) 下書き (fork **v0.0.4**、focus 課題8、四段 checklist)
* [x] 本ファイル `status.md`
* [x] `test-results.md` に初回実測行 (**P1-5** 含む Cozy Brew)
* [x] `npm run lint:docs` / `docs:heading-tags` が通る運用 ([README](./README.md))

### フェーズ1: PoC (License) `{@docs_mod_status-p1}` `{@docs_mod_status:s-poc-license}`

正本: [roadmap §フェーズ1](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-poc-license-off)

* [x] **P1-1** config + CLI 配線 — **テスト:** フラグ OFF で既存 CLI スナップショット / 設定 JSON 変化なし (スナップショット未追加)
* [x] **P1-2** enricher 本体 ([roadmap §補完アルゴリズム](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h005)) — **テスト:** P1-4
* [x] **P1-3** `CreateSBOM` から呼び出し — **テスト:** enricher 無効時 no-op (P1-4) ; フル SBOM 回帰は未記録
* [x] **P1-4** `go test ./syft/pkg/cataloger/noticeenrichment/...` — **記録:** ローカル2026-12-12緑
* [x] **P1-5** 手動 `syft scan dir:…/checkouts` + `jq` — **記録:** [test-results.md §Cozy Brew P1-5](./test-results.md#docs_mod_test-results-s-cozy-brew-p1-5) (`50075c49`)

### フェーズ2: Copyright `{@docs_mod_status-p2}` `{@docs_mod_status:s-copyright}`

正本: [roadmap §フェーズ2](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright)

* [x] **P2-1** LICENSE から著作権行の抽出 — **テスト:** `copyright_test.go` / enricher 統合テスト
* [x] **P2-2** SPDX / CycloneDX / syft-json → copyright — **テスト:** `notice_copyright_test.go` (SPDX / CDX)、回帰 `regression_test.go`
* [x] **P2-3** [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 代表3件 — **記録:** [test-results.md §Cozy Brew P2](./test-results.md#docs_mod_test-results-s-cozy-brew-p2)

### フェーズ3: ドキュメント・上流 `{@docs_mod_status-p3}` `{@docs_mod_status:s-h009}`

詳細・英語文案: [upstream-pr/001](./upstream-pr/001-notice-filesystem-enrichment.md)。チェックリストは同ファイル [§ Upstream PR checklist](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-upstream-pr-checklist) と **同型の4段** (完了は両方でそろえる)。

#### fork 提出前 (stein2nd/syft) `{@docs_mod_status:s-fork-stein2nd-syft}`

* [x] PR 下書き (Summary / Test plan / issue / 分割 / タイトル) を fork **0.0.4** と focus 課題8の受け入れと同期
* [x] 機械テスト: `noticeenrichment` 回帰 (flags off + tag-value)、著作権ユニット、各エンコーダ ([upstream § Automated](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-automated-fork))
* [ ] `anchore/syft` の最新 `main` に rebase (または merge) し、コンフリクト解消
* [ ] PR diff に **`docs_mod/**`・ホスト専用設定が含まれていない**こと ([upstream-pr/README](./upstream-pr/README.md))
* [ ] `s2j/notice-filesystem-enrichment` を `upstream/main` に rebase して push ([upstream § 提出手順](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h008-submit))
* [x] 提出方針: **二分割 PR**、head は統合ブランチのみ。マージ順 PR1→ PR2 ([upstream § 分割案](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h008))

#### anchore/syft 上の PR (P3-1) `{@docs_mod_status:s-anchore-syft-pr-p3-1}`

* [ ] **P3-1a** anchore **PR1License** — head `s2j/notice-filesystem-enrichment`、[タイトル案](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001)
* [ ] **P3-1b** License PR の番号 **`NNNN` 確定後** — [PR2 伝言](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-pr2-intro)を置換し文案用意 — まだ Copyright PR は anchore に作らない
* [ ] **P3-1c** **License PR マージ後**に anchore に **Copyright PR** を同 head で作成 — [提出手順](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h008-submit)
* [ ] **P3-1d** マージ順 PR1→ PR2。PR2を rebase → CI → マージ
* [ ] 各 PR 本文: upstream 文案の該当節のみ + Related issues
* [ ] **デフォルト off**、後方互換を各 PR で明示 (回帰テスト参照)
* [ ] **CI green** (PR ごと)
* [ ] PR2マージ後: fork を上流に追従

#### ドキュメント (maintainer 判断) `{@docs_mod_status:s-maintainer}`

* [ ] `notice.filesystem-enrichment.enabled` / `.copyright` を Syft 公式の **app-config** と **capabilities** 一覧に載せるか ([ADR 未決 §設定](./decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h005)) — CLI ヘルプと PR 本文だけで足りるかを PR で確認
* [ ] ユーザー向け短い例 (`syft scan … --notice-filesystem-enrichment`) を wiki / docs に寄せるか (要否はレビュー時)

#### docs_mod / ADR (上流 PR には含めない) (P3-2) `{@docs_mod_status:s-docsmod-adr-pr-p3-2}`

* [ ] anchore 提出後: 本節の **P3-1** ブロックを完了として記録し、[upstream § checklist](./upstream-pr/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-upstream-pr-checklist) と同期
* [ ] [ADR-001](./decisions/001-notice-filesystem-enrichment.md) の状態を「実装済み (fork)」に遷移 — **上流マージとは別ゲート** ([§ゲート外](#docs_mod_status-gates))

### 横断検証 (fork × [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) × [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew)) `{@docs_mod_status-cross}` `{@docs_mod_status:s-h014}`

**P1-5** 単体を超え、[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) パイプラインまで通した記録。

* [x] fork `syft` + Notice フラグ — 横断は一時 config ([test-results §横断](./test-results.md#docs_mod_test-results-s-cross)) ；本番 [Cozy Brew `ack.config.json`](https://github.com/stein2nd/s2j-cozy-brew/blob/main/ack.config.json) に恒久マージ ([ADR-001 #12](./decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001))
* [x] `generate --keep-intermediate` — partial-1で `MIT` 5件・`swift-concurrency-extras` 全バージョン `MIT` ([sbom-license-copyright-trace](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md))
* [x] `packageOverrides` — `textual` で patched0 (Syft 先充足、override 競合なし)
* [x] Notice 表 — `swift-concurrency-extras` 3行が `(unknown)` → **MIT** (+ Copyright)

## ゲート外 (任意) `{@docs_mod_status-gates}` `{@docs_mod_status:s-h015}`

* 上流 anchore/syft へのマージ完了
* 全 SPM checkout の License / Copyright **100%** 充足
* [x] [s2j-acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) `tools.syftPath` ([ADR-001 #11](./decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001)、unreleased)