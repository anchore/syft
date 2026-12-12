# 上流向け PR 下書き — optional filesystem license enrichment (Notice)

**状態:** 下書き (fork PoC 実装済み・本文をコードと同期)
**対象:** [anchore/syft](https://github.com/anchore/syft)

## タイトル (案) `{@001-notice-filesystem-enrichment:s-h001}`

`feat: optional post-catalog license enrichment from filesystem (Notice-oriented)`

## Summary (英語ブロック案) `{@001-notice-filesystem-enrichment:s-summary}`

* Add an **opt-in** flag (default **off**) that, after package cataloging, enriches packages when **declared SPDX would be empty / NOASSERTION**, or when existing license evidence appears **misattributed** (e.g. neighbor `LICENSE` under another package パス) , by reading `LICENSE` / `COPYING` files
* Search order: package-named checkout dirs first (`<name>`, `checkouts/<name>`, then paths inferred from `.../checkouts/<segment>/` in locations) ; **then** `RelativeToPackage` only when evidence paths mention the package name (avoids picking up sibling licenses in flat SPM checkout scans)
* File hits are stored as `license.Declared` so SPDX `licenseDeclared` is populated; reuses existing internal license discovery helpers; does **not** enable network fetches
* Intended for **SBOM/Notice workflows**, best-effort only — not a legal compliance guarantee.
* Optional second flag (follow-up PR) may populate SPDX `copyrightText` from license file headers.

## Test plan `{@001-notice-filesystem-enrichment:s-test-plan}`

* [x] Unit tests (`noticeenrichment` — eligibility, checkout dirs, enrichment flow)
* [ ] Regression: default config unchanged SBOM output (full SBOM snapshot not recorded in fork)
* [x] Manual: `syft scan dir:.../SourcePackages/checkouts` — Cozy Brew fixture; multiple versions of same SPM package get consistent `MIT` when each checkout has `LICENSE` (see fork `docs_mod/test-results.md`)

## 分割案 `{@001-notice-filesystem-enrichment:s-h004}`

1. PR **1:** config + license enrichment only  
2. PR **2:** copyright text → SPDX (if upstream wants it)

詳細設計は fork 側 `docs_mod/` (マージに含めない)。