# stein2nd/syft (fork) — 実装状況 (docs_mod)

| 項目 | 内容 |
| --- | --- |
| 最終更新 | 2026-12-12 (仕様同期: roadmap/ADR/upstream + P1-5再採取、未 push) |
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
| フェーズ2: Copyright | 未着手 | 未着手 | 0 | 0 | [§P2](#docs_mod_status-p2) |
| フェーズ3: 上流、ADR 締め | 未着手 | — | 0 | — | [§P3](#docs_mod_status-p3) |
| 横断 (fork Syft × [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) × [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew)) | 未着手 | 未着手 | 0 | 0 | [§横断検証](#docs_mod_status-cross) |

## 進捗サマリー (タスク ID) `{@docs_mod_status:s-id}`

[implementation-roadmap.md §実装タスク分割](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h006) と同じ ID。

| ID | 実装 | テスト | メモ |
| --- | :---: | :---: | --- |
| P1-1: config + CLI | はい | 一部 | `notice.filesystem-enrichment.*`、`--notice-filesystem-enrichment` |
| P1-2: enricher 本体 | はい | はい | `noticeenrichment/` (eligibility / `enrichmentCheckoutDirs` / `Declared` 変換) |
| P1-3: `CreateSBOM` 呼び出し | はい | 一部 | catalog task 完了直後; フラグ OFF 回帰は未記録 |
| P1-4: ユニットテスト | はい | はい | `go test` / `golangci-lint` (変更パッケージ) ローカル緑 |
| P1-5: 結合確認 | はい | はい | Cozy Brew 再採取: `swift-concurrency-extras` 全バージョン `MIT` ([test-results](./test-results.md))。commit / push 待ち |
| P2-1: copyright 抽出 | いいえ | いいえ | |
| P2-2: SPDX `copyrightText` | いいえ | いいえ | |
| P2-3: [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 3件追記 | いいえ | いいえ | テスト = ホスト実測 |
| P3-1: upstream PR 本文 | いいえ | — | 文案のみ |
| P3-2: **ADR-001** 実装済み | いいえ | — | |

## 100% 完了条件チェックリスト `{@docs_mod_status:s100}`

### ドキュメント、docs_mod `{@docs_mod_status-docs}` `{@docs_mod_status:s-docsmod}`

* [x] [ADR-001](./decisions/001-notice-filesystem-enrichment.md) 承認 (fork 実装に)
* [x] [implementation-roadmap.md](./implementation-roadmap.md) (ブランチ、フラグ、**補完アルゴリズム**、受け入れ期待値)
* [x] [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md) (`extraArgs` 案)
* [x] [upstream-pr/001-notice-filesystem-enrichment.md](./upstream-pr/001-notice-filesystem-enrichment.md) 下書き
* [x] 本ファイル `status.md`
* [x] `test-results.md` に初回実測行 (**P1-5** 含む Cozy Brew)
* [x] `npm run lint:docs` / `docs:heading-tags` が通る運用 ([README](./README.md))

### フェーズ1: PoC (License) `{@docs_mod_status-p1}` `{@docs_mod_status:s-poc-license}`

正本: [roadmap §フェーズ1](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-poc-license-off)

* [x] **P1-1** config + CLI 配線 — **テスト:** フラグ OFF で既存 CLI スナップショット / 設定 JSON 変化なし (スナップショット未追加)
* [x] **P1-2** enricher 本体 ([roadmap §補完アルゴリズム](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h005)) — **テスト:** P1-4
* [x] **P1-3** `CreateSBOM` から呼び出し — **テスト:** enricher 無効時 no-op (P1-4) ; フル SBOM 回帰は未記録
* [x] **P1-4** `go test ./syft/pkg/cataloger/noticeenrichment/...` — **記録:** ローカル2026-12-12緑
* [x] **P1-5** 手動 `syft scan dir:…/checkouts` + `jq` — **記録:** [test-results.md §Cozy Brew P1-5](./test-results.md#docs_mod_test-results-s-cozy-brew-p1-5) (再採取で roadmap 期待を **充足**、未 push)

### フェーズ2: Copyright `{@docs_mod_status-p2}` `{@docs_mod_status:s-copyright}`

* [ ] **P2-1** LICENSE から著作権行の抽出
* [ ] **P2-2** `to_format_model` → `copyrightText`
* [ ] **P2-3** [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) トレース3件 — **記録:** `test-results.md` + 必要なら [Cozy Brew trace](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md)

### フェーズ3: ドキュメント・上流 `{@docs_mod_status-p3}` `{@docs_mod_status:s-h009}`

* [ ] **P3-1** anchore/syft に PR 提出 (fork 内 PR 先行可)
* [ ] **P3-2** ADR-001状態「実装済み (fork)」

### 横断検証 (fork × [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) × [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew)) `{@docs_mod_status-cross}` `{@docs_mod_status:s-h010}`

**P1-5** 単体を超え、[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) パイプラインまで通した記録。

* [ ] fork `syft` を PATH 先頭に `ack.config` `syft.extraArgs` で `--notice-filesystem-enrichment`
* [ ] `generate --keep-intermediate` で Syft 出力の `licenseDeclared` 改善を [トレース手順](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md) で確認
* [ ] `pipeline.packageOverrides` **fill-unknown** と競合しない (手動行は優先)
* [ ] Notice 表 (oss-notice) で代表1行以上が unknown から脱却 — **記録:** `test-results.md` (ホスト名・日付・パッケージ名)

## ゲート外 (任意) `{@docs_mod_status-gates}` `{@docs_mod_status:s-h011}`

* 上流 anchore/syft へのマージ完了
* 全 SPM checkout の License / Copyright **100%** 充足
* [s2j-acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) への `tools.syftPath` 実装