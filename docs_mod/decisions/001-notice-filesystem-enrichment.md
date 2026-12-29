# stein2nd/syft — ADR-001 (docs_mod): Notice 向け filesystem enrichment

**状態:** 承認 (fork: **フェーズ1** License、**フェーズ2** Copyright、横断検証まで実装)  
**日付:** 2026-12-12  
**関連:** [s2j-acknowledgements ADR-008](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)  
**実装手順:** [implementation-roadmap.md](../implementation-roadmap.md)

## 決定 `{@001-notice-filesystem-enrichment:s-h001}`

1. **タイミング:** 全 catalog task 完了後、`CreateSBOM` が SBOM を返す直前。言語非依存 (checkout 直下の LICENSE、`checkouts/<name>/` ヒント、必要時のみ Primary Evidence 横)。
2. **フラグ:** `notice.filesystem-enrichment.enabled` デフォルト **false**。Copyright は `notice.filesystem-enrichment.copyright` で別途 (デフォルト false)。CLI 案は roadmap 参照。best effort、Notice 補助と明記。
3. **補完対象 (フェーズ1・決定):** `Licenses.Empty()` に加え、SPDX `licenseDeclared` が実質 `NOASSERTION` な行、および **他パッケージ LICENSE の誤帰属** 疑いの行。有効な `license.Declared` + SPDX がある行は上書きしない。探索順・誤帰属判定は [roadmap §補完アルゴリズム](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h005)。
4. **Copyright (フェーズ2):** `notice.filesystem-enrichment.copyright` + `--notice-filesystem-enrichment-copyright`。`enabled` が false なら copyright も実行しない。著作権データは `Metadata` ではなく **`pkg.Package.NoticeFilesystem`** (`*NoticeFilesystemMetadata`) に載せ、既存 Swift 等の `Metadata` と共存する。
5. **著作権抽出:** LICENSE / 補完済み `License.Contents` から、行頭が `Copyright` / `©` / `(c)` の行だけを連結 (best effort)。詳細は [roadmap §フェーズ2](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright)。
6. **著作権の出力:** `pkg.Package.NoticeCopyrightText()` を SPDX JSON / **tag-value** の `PackageCopyrightText`、CycloneDX JSON / **XML** の `copyright`、`syft-json` の `noticeFilesystem` に配線 (データがないときは従来どおり空 / `NOASSERTION`)。SPDX、CycloneDX には syft 専用の `noticeFilesystem` ブロックは載せない (標準フィールドのみ)。
7. **複合 SPDX (フェーズ1出力):** `MIT AND LicenseRef-…` のような式は **正規化しない**。SPDX のベストプラクティスでは、複数根拠があるときは **AND 式 + `LicenseRef-*` (OtherLicense)** で表すのが妥当。`textual` のように LICENSE と付帯ファイルを検出した結果はそのまま `license.Declared` に載せる。Notice 表で「MIT 一語」に寄せる必要がある場合は [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) の `packageOverrides` や表示層で扱い、enricher で MIT のみに潰さない。
8. **回帰 (フラグ OFF):** Notice デフォルト OFF では SPDX 上の `licenseDeclared` / `copyrightText` が変わらないことを、`noticeenrichment` のゴールデン JSON + `TestRegression_noticeFilesystemEnrichment_flagOff_spdxUnchanged` で記録 (上流 PR 用)。
9. **Ack:** `pipeline.packageOverrides` は監査層 (手動、fill-unknown)。`syft.extraArgs` で fork フラグを渡す。Cozy Brew 横断の受け入れは [test-results §横断](../test-results.md#docs_mod_test-results-s-cross)。
10. **回帰拡張 (CI):** 代表ホスト (Cozy Brew) の **フル SBOM ゴールデンは CI に載せない** (依存更新・パス・サイズで差分が大きく、上流 Syft も小 fixture のスナップショットが主)。機械回帰は **noticeenrichment 固定フィクスチャ + SPDX 要約 JSON** に加え、tag-value エンコード後の `PackageCopyrightText` がフラグ OFF で不変であることを同一テストで確認する。ホスト全体の受け入れは **手動 + test-results** に残す。
11. **Ack `tools.syftPath` (連携契約):** [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) に **`tools.syftPath` の実装は必須** (fork フラグ運用の再現性のため。横断検証の PATH 差し替えは開発用の暫定)。解決順は **`tools.onotPath` と同型**: (1) 設定値があればホストルート相対または絶対パスで存在確認、(2) なければ **`which("syft")`** (PATH 先頭の実行ファイル。macOS では多くの場合 Homebrew の **anchore/syft** だが、Homebrew 固定ではない)、(3) 見つからなければ `doctor` / `generate` で失敗。fork 利用時は config にビルド済みバイナリを書くか、CI で PATH を先頭に足す。**実装リポジトリは Ack 側** (fork の docs_mod は契約の正本)。
12. **[S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 本番配線:** `ack.config.json` に **`tools.syftPath`: `../syft/bin/syft`** (stein2nd/syft fork) と **`syft.extraArgs`** で Notice enrichment 両フラグを **恒久マージ**。`npm run ack:generate` 前に fork を `bin/syft` にビルドすること。上流 Syft のみに戻す場合は当該ブロックを削除する。

## 解消済み (受け入れ・記録) `{@001-notice-filesystem-enrichment:s-h002}`

fork 上の実装判断は **決定** に収め、実測の正本は `test-results.md` に置きます (push 後にコミット SHA を各節に追記)。

| トピック | 記録 |
| --- | --- |
| P1-5 (License / checkouts) | [§P1-5](../test-results.md#docs_mod_test-results-s-cozy-brew-p1-5) (`50075c49` 以降、enricher 拡張は別コミット) |
| P2 (Copyright) | [§P2](../test-results.md#docs_mod_test-results-s-cozy-brew-p2) |
| Ack × Cozy Brew 横断 | [§横断](../test-results.md#docs_mod_test-results-s-cross)、[integration §横断](../integration/s2j-acknowledgements.md#s2j-acknowledgements-s-cross) |
| `packageOverrides` と競合しないこと | 横断実測: Syft 先充足時 `patched 0` でも可 ([決定 #9](#001-notice-filesystem-enrichment-s-h001)) |
| フラグ OFF 回帰 (SPDX 要約) | `syft/.../noticeenrichment/testdata/regression-flag-off-spdx-summaries.json` ([決定 #8](#001-notice-filesystem-enrichment-s-h001)) |
| Copyright フォーマット配線 | SPDX tag-value / CycloneDX XML / syft-json 含む ([決定 #6](#001-notice-filesystem-enrichment-s-h001)) |
| 複合 SPDX 方針 | 保持、enricher で単語化しない ([決定 #7](#001-notice-filesystem-enrichment-s-h001)) |
| 回帰 (tag-value) | `TestRegression_…` 内 tag-value 一致 ([決定 #10](#001-notice-filesystem-enrichment-s-h001)) |
| CI フルホスト SBOM | 採らない ([決定 #10](#001-notice-filesystem-enrichment-s-h001)) |
| Ack `tools.syftPath` | Ack `syft-path.ts` 実装 ([決定 #11](#001-notice-filesystem-enrichment-s-h001)) |
| Cozy Brew 本番 `ack.config.json` | fork `syftPath` + `extraArgs` 恒久 ([決定 #12](#001-notice-filesystem-enrichment-s-h001)) |

## 未決 (2026-12-13時点) `{@001-notice-filesystem-enrichment:s-h003}`

フェーズ1–2と横断検証は fork で充足しました。**残りは上流・ホスト運用・品質ゲート** です。

### 上流・ドキュメント (P3) `{@001-notice-filesystem-enrichment:s-p3}`

* **anchore/syft への PR**: 分割 (License のみ / Copyright 別 PR) と本文 ([upstream-pr/001](../upstream-pr/001-notice-filesystem-enrichment.md)) の提出タイミング ([status §P3](../status.md#docs_mod_status-p3))
* **ADR-001状態**: 実装済み (fork) ラベルに遷移する条件 (push 済みタグ・コミット範囲の固定)

### 設定・配線 `{@001-notice-filesystem-enrichment:s-h005}`

* **app-config / capabilities**: `notice.filesystem-enrichment.*` を Syft 公式設定表に載せる要否 (現状は fork の CLI / JSON / `CreateSBOMConfig` で十分か)
* **[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) `tools.syftPath`**: [決定 #11](#001-notice-filesystem-enrichment-s-h001) — Ack 側実装済み ([integration §Syft の解決](../integration/s2j-acknowledgements.md#s2j-acknowledgements-s-syft))
* **[S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew)**: [決定 #12](#001-notice-filesystem-enrichment-s-h001) で本番 `ack.config.json` に反映済み

### 挙動・品質 (任意) `{@001-notice-filesystem-enrichment:s-h006}`

* (2026-12-13) SPDX tag-value / CycloneDX XML の著作権配線と回帰方針は [決定 #6](#001-notice-filesystem-enrichment-s-h001)・[#10](#001-notice-filesystem-enrichment-s-h001) に移管済み。残タスクなし。