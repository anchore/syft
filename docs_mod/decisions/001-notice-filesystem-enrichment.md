# stein2nd/syft — ADR-001 (docs_mod): Notice 向け filesystem enrichment

**状態:** 承認 (fork 実装に進む)  
**日付:** 2026-12-12  
**関連:** [s2j-acknowledgements ADR-008](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)  
**実装手順:** [implementation-roadmap.md](../implementation-roadmap.md)

## 決定 `{@001-notice-filesystem-enrichment:s-h001}`

1. **タイミング:** 全 catalog task 完了後、`CreateSBOM` が SBOM を返す直前。言語非依存 (Primary Evidence 横の LICENSE、`checkouts/<name>/` ヒント)。
2. **フラグ:** `notice.filesystem-enrichment.enabled` デフォルト **false**。Copyright は `notice.filesystem-enrichment.copyright` で別途 (デフォルト false)。CLI 案は roadmap 参照。best effort、Notice 補助と明記。
3. **Copyright:** フェーズ2。同一 LICENSE 読取から抽出し、フラグ ON 時のみ SPDX `copyrightText` に配線 (`to_format_model` 拡張)。
4. **Ack:** `pipeline.packageOverrides` は監査層として維持 (手動が優先)。`syft.extraArgs` で fork フラグを渡す。

## 未決 (実装中に都度更新) `{@001-notice-filesystem-enrichment:s-h002}`

* app-config / capabilities へのキー登録要否 (fork のみで十分か)
* [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 受け入れの SPDX ID 期待値の固定 (実測で `test-results.md` に)