# stein2nd/syft — 手動実測 (docs_mod)

進捗のチェックリストは [status.md](./status.md)。ここは **生出力の要約** だけを残します (例: `jq` 抜粋、コミット SHA、fork `syft` バージョン)。

| 日付 | ホスト / 条件 | 操作 | 結果 |
| --- | --- | --- | --- |
| 2026-12-12 | fork `s2j/notice-filesystem-enrichment` @ `52dac96b` | `npm run build:go` → `bin/syft` | ビルド成功 |
| 2026-12-12 | 同上; `noticeenrichment/testdata` | scan OFF/ON | Swift パッケージなし (roadmap `jq` 対象外) |
| 2026-12-12 | Cozy Brew checkouts @ `52dac96b` (初回) | scan + `jq` | オン／オフ とも `NOASSERTION` |
| 2026-12-12 | Cozy Brew; **実装修正版** (`52dac96b` + enricher 拡張・作業ツリー) | [roadmap P1-5](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h010) | § Cozy Brew P1-5。**実質充足** (下記・再採取含む) |
| 2026-12-12 | Cozy Brew; **フェーズ2** Copyright (作業ツリー) | [roadmap P2-3](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright) | § Cozy Brew P2 (下記) |
| 2026-12-12 | Cozy Brew × Ack × fork syft (作業ツリー) | [status §横断](./status.md#docs_mod_status-cross) | §横断検証 (下記) |

[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 側の正本: [s2j-acknowledgements test-results.md](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/test-results.md)

### Cozy Brew P1-5受け入れ (2026-12-12) `{@docs_mod_test-results:s-cozy-brew-p1-5}`

**ホスト:** [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) ローカル clone  
**checkouts:** `~/GitHub/s2j-cozy-brew/build/DerivedData/SourcePackages/checkouts`  
**syft:** fork `s2j/notice-filesystem-enrichment` @ `50075c49` (enricher 拡張: eligibility、`enrichmentCheckoutDirs`、`license.Declared`)

```zsh
cd ~/GitHub/syft
go build -o ./bin/syft ./cmd/syft
CHECKOUTS=~/GitHub/s2j-cozy-brew/build/DerivedData/SourcePackages/checkouts
./bin/syft scan "dir:${CHECKOUTS}" -o spdx-json=./docs_mod/.tmp/p15-cozy-off.spdx.json
./bin/syft scan "dir:${CHECKOUTS}" -o spdx-json=./docs_mod/.tmp/p15-cozy-on.spdx.json \
  --notice-filesystem-enrichment
jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
  "\(.name) \(.versionInfo) \(.licenseDeclared)"' ./docs_mod/.tmp/p15-cozy-off.spdx.json
jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
  "\(.name) \(.versionInfo) \(.licenseDeclared)"' ./docs_mod/.tmp/p15-cozy-on.spdx.json
```

**`jq` 抜粋 — フラグなし:**

```text
swift-concurrency-extras 1.3.1 NOASSERTION
swift-concurrency-extras 1.3.2 NOASSERTION
swift-concurrency-extras 1.4.3 NOASSERTION
textual 0.5.0 NOASSERTION
```

**`jq` 抜粋 — `--notice-filesystem-enrichment` (初回 enricher 拡張):**

```text
swift-concurrency-extras 1.3.1 MIT AND LicenseRef-f4ef1845bfaf7cd68affb6ba7f9f15b2e205712757302ab13357601fac492616
swift-concurrency-extras 1.3.2 NOASSERTION
swift-concurrency-extras 1.4.3 GPL-3.0-only
textual 0.5.0 GPL-3.0-only
```

**`jq` 抜粋 — 同一ホスト・再採取 (checkouts 名ヒント + 探索順の修正後):**

```text
swift-concurrency-extras 1.3.1 MIT
swift-concurrency-extras 1.3.2 MIT
swift-concurrency-extras 1.4.3 MIT
textual 0.5.0 MIT AND LicenseRef-f4ef1845bfaf7cd68affb6ba7f9f15b2e205712757302ab13357601fac492616
```

**バージョン差分の理由 (1.3.1のみ取れる現象):** 各バージョンの根拠が `Package.resolved` の **パスだけ** 異なり (`/textual/...` など、`checkouts/` を含まない)。旧ロジックは (1) 近傍 `RelativeToPackage` が `textual` 側 LICENSE を拾うバージョンと (2) `checkouts/` ヒントがなく checkout 直下を見に行けないバージョンが混在。**対策:** `checkouts/<p.Name>` / `<p.Name>` を常に試し、根拠パスが自パッケージ名を含まないときは Relative を後回し。

**判定 (roadmap 期待との対照、再採取後):**

| 期待 | 結果 |
| --- | --- |
| フラグなしで従来どおり `NOASSERTION` になりうる | **OK** |
| フラグありで checkout の `LICENSE` から `licenseDeclared` に SPDX が入る | **OK** — `swift-concurrency-extras` 3バージョンとも `MIT`。`textual` は `MIT` を含む (付随 `LicenseRef` あり) |
| オン／オフで差分がある | **OK** |

**結論:** P1-5は **実質充足** (`50075c49` で記録)。

### Cozy Brew P2 (Copyright) (2026-12-12) `{@docs_mod_test-results:s-cozy-brew-p2-copyright}`

**ホスト / checkouts:** P1-5と同じ  
**フラグ:** `--notice-filesystem-enrichment` **および** `--notice-filesystem-enrichment-copyright`  
**出力:** `docs_mod/.tmp/p2-cozy-copyright.spdx.json` (ローカル、gitignore)

```zsh
./bin/syft scan "dir:${CHECKOUTS}" -o spdx-json=./docs_mod/.tmp/p2-cozy-copyright.spdx.json \
  --notice-filesystem-enrichment --notice-filesystem-enrichment-copyright
jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
  "\(.name) \(.versionInfo) | \(.copyrightText)"' ./docs_mod/.tmp/p2-cozy-copyright.spdx.json
```

**代表3件 (roadmap P2-3):**

| パッケージ | `copyrightText` (抜粋) |
| --- | --- |
| `swift-concurrency-extras` 1.3.1 | `Copyright (c) 2023 Point-Free` |
| `swift-concurrency-extras` 1.4.3 | `Copyright (c) 2023 Point-Free` (1.3.2も同様) |
| `textual` 0.5.0 | `Copyright (c) 2024 Guille Gonzalez` |

**フラグなし / copyright フラグのみ:** `copyrightText` は `NOASSERTION` のまま (未再採取・仕様どおり)。

**結論:** P2-1〜 P2-3を **作業ツリーで充足** (commit 前)。

### 横断検証 (Cozy Brew × Acknowledgements × fork syft) (2026-12-12) `{@docs_mod_test-results:s-h003}`

**ホスト:** [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) v1.2.0 (Release `.app` + SPM checkouts マージ)  
**syft:** `~/GitHub/syft/bin/syft` (`PATH` 先頭。ビルド元は `85d62f1f` + フェーズ2 **Copyright 未 push 作業ツリー**)  
**設定 (当時):** `ack.config.json` に `syft.extraArgs` を足した一時ファイル `build/oss-notice/ack-cross-fork-notice.config.json` (ホスト側、gitignore 配下)。**2026-12-13以降** は本番 `ack.config.json` に `tools.syftPath` + `syft.extraArgs` を恒久マージ ([ADR-001 #12](./decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001))。

```json
"syft": {
  "extraArgs": [
    "--notice-filesystem-enrichment",
    "--notice-filesystem-enrichment-copyright"
  ]
}
```

```zsh
cd ~/GitHub/s2j-cozy-brew
mkdir -p build/oss-notice
jq '.syft = {"extraArgs": ["--notice-filesystem-enrichment", "--notice-filesystem-enrichment-copyright"]}' \
  ack.config.json > build/oss-notice/ack-cross-fork-notice.config.json
export PATH="$HOME/GitHub/syft/bin:$PATH"
npx s2j-acknowledgements generate \
  --config build/oss-notice/ack-cross-fork-notice.config.json \
  --keep-intermediate --verbose
```

**verbose 確認:** 両 `syft scan` 行末に `--notice-filesystem-enrichment --notice-filesystem-enrichment-copyright`。  
**成果物:** `build/oss-notice/sbom.partial-*.spdx.json`, `sbom.spdx.json` (ホスト・ローカル)

**partial-1 `licenseDeclared` ヒストグラム (checkouts):**

| バケット | 件数 |
| --- | --- |
| `missing_or_noassertion` | 25 |
| `MIT` | 5 |
| `GPL-3.0-or-later` | 3 |
| `MIT AND LicenseRef-…` | 1 |

**同一 checkouts、フラグなし fork 単体 scan (参考):** `NOASSERTION` 系 **66** 件、`swift-concurrency-extras` 全バージョン `NOASSERTION`。

**マージ後 SBOM — 代表パッケージ:**

| パッケージ | `licenseDeclared` | `copyrightText` |
| --- | --- | --- |
| `swift-concurrency-extras` 1.3.1 / 1.3.2 / 1.4.3 | `MIT` | `Copyright (c) 2023 Point-Free` |
| `textual` 0.5.0 | `MIT AND LicenseRef-…` | `Copyright (c) 2024 Guille Gonzalez` |

**`pipeline.packageOverrides`:** verbose `packageOverrides: patched 0 row(s) from 1/1 rule(s)` — `textual` は Syft 側ですでに SPDX が載っており、fill-unknown 用 override は **上書き不要** (競合なし)。

**Notice 表 (`CozyBrewApp/Resources/ACKNOWLEDGEMENTS.md`):**

| 行 | 以前典型 | 今回 |
| --- | --- | --- |
| `swift-concurrency-extras` 1.3.x / 1.4.3 | `(unknown)` | **MIT** + Copyright 列あり |
| `textual` 0.5.0 | override で MIT 化の事例 | **MIT AND LicenseRef-…** + Copyright (Syft 補完; override は patch 不要) |

**結論:** [status §横断](./status.md#docs_mod_status-cross) 4項目を **ホスト実測で充足** (記録正本は [roadmap §横断](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-cross))。

### Cozy Brew — **focus #8** Notice 表 (2026-12-14) `{@docs_mod_test-results:s-cozy-brew-focus-notice}`

**ホスト:** [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) v1.2.0 (build **8**)  
**Ack:** `@s2j/acknowledgements` **v0.5.1** (`collapseSpdxCopyrightTextForNoticeTables`)  
**Syft:** fork `tools.syftPath` + 両 Notice フラグ ([0.0.4](../CHANGELOG.md) copyright 厳格化 + `; ` 連結)

**正本:** [Cozy Brew ack-sbom-license-trace § focus #8 再生成](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md#ack-051--notice-表-focus-8-再生成-2026-12-14-ack-sbom-license-trace-s-ack-051-focus8)、[Ack test-results `Cozy Brew-focus8-notice-copyright-051`](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/test-results.md)

| 観点 | 結果 |
| --- | --- |
| Components 物理行数 | **24行 = 24パッケージ** (Copyright 列による **Markdown 表分裂なし**) |
| `swiftui-math` | MIT + Copyright **1セル** (`; ` 区切り、3件) |
| `textual` | 複合 SPDX + Copyright (期待どおり) |
| `s2j-*` GPL | **1行/パッケージ** だがセル内容は FSF + GPL プレースホルダ (文言整理は fork / `packageOverrides` 次) |
| Ack verbose | `copyright collapsed 0 row(s)` (fork 側ですでに1行化) |

**結論:** fork + Ack **v0.5.1** で **表分裂問題は解消**。GPL `s2j-*` の Copyright **文言** と `textual` → **MIT** 一語は未着手 (案 C)。