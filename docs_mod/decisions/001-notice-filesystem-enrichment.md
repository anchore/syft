# stein2nd/syft — ADR-001 (docs_mod): Notice 向け filesystem enrichment

**状態:** 承認 (fork 実装に進む)  
**日付:** 2026-12-12  
**関連:** [s2j-acknowledgements ADR-008](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)  
**実装手順:** [implementation-roadmap.md](../implementation-roadmap.md)

## 決定 `{@001-notice-filesystem-enrichment:s-h001}`

1. **タイミング:** 全 catalog task 完了後、`CreateSBOM` が SBOM を返す直前。言語非依存 (checkout 直下の LICENSE、`checkouts/<name>/` ヒント、必要時のみ Primary Evidence 横)。
2. **フラグ:** `notice.filesystem-enrichment.enabled` デフォルト **false**。Copyright は `notice.filesystem-enrichment.copyright` で別途 (デフォルト false)。CLI 案は roadmap 参照。best effort、Notice 補助と明記。
3. **補完対象 (フェーズ1・決定):** `Licenses.Empty()` に加え、SPDX `licenseDeclared` が実質 `NOASSERTION` な行、および **他パッケージ LICENSE の誤帰属** 疑いの行。有効な `license.Declared` + SPDX がある行は上書きしない。探索順・誤帰属判定は [roadmap §補完アルゴリズム](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h005)。
4. **Copyright:** フェーズ2。同一 LICENSE 読取から抽出し、フラグ ON 時のみ SPDX `copyrightText` に配線 (`to_format_model` 拡張)。
5. **Ack:** `pipeline.packageOverrides` は監査層として維持 (手動が優先)。`syft.extraArgs` で fork フラグを渡す。

## 未決 (実装中に都度更新) `{@001-notice-filesystem-enrichment:s-h002}`

* app-config / capabilities へのキー登録要否 (fork のみで十分か)
* `textual` 等の **複合 SPDX** (`MIT AND LicenseRef-…`) を単語一語にそろえる要否 (現状は Syft の license 検出結果をそのまま `Declared` に載せる)
* [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 受け入れの **固定期待値** — `swift-concurrency-extras` 全バージョン `MIT` / フラグなし `NOASSERTION` は [test-results.md §P1-5](../test-results.md#docs_mod_test-results-s-cozy-brew-p1-5) に記録済み (commit SHA は push 後に追記)