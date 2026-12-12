# 上流向け PR 下書き — optional filesystem license enrichment (Notice)

**状態:** 下書き (fork で PoC 後に肉付け)
**対象:** [anchore/syft](https://github.com/anchore/syft)

## タイトル (案) `{@001-notice-filesystem-enrichment:s-h001}`

`feat: optional post-catalog license enrichment from filesystem (Notice-oriented)`

## Summary (英語ブロック案) `{@001-notice-filesystem-enrichment:s-summary}`

* Add an **opt-in** flag (default **off**) that, after package cataloging, enriches packages with **empty** declared licenses by reading `LICENSE` / `COPYING` files next to primary evidence locations and under `checkouts/<name>/` directory layouts (SwiftPM checkouts)
* Reuses existing internal license discovery helpers; does **not** enable network fetches.
* Intended for **SBOM/Notice workflows**, best-effort only — not a legal compliance guarantee.
* Optional second flag (follow-up PR) may populate SPDX `copyrightText` from license file headers.

## Test plan `{@001-notice-filesystem-enrichment:s-test-plan}`

* [ ] Unit tests with in-memory filesystem and fake resolver
* [ ] Regression: default config unchanged SBOM output
* [ ] Manual: `syft scan dir:.../checkouts` with flag on for packages with on-disk `LICENSE`

## 分割案 `{@001-notice-filesystem-enrichment:s-h004}`

1. PR **1:** config + license enrichment only  
2. PR **2:** copyright text → SPDX (if upstream wants it)

詳細設計は fork 側 `docs_mod/` (マージに含めない)。