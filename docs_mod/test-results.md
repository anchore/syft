# stein2nd/syft — 手動実測 (docs_mod)

進捗のチェックリストは [status.md](./status.md)。ここは **生出力の要約** だけを残します (例: `jq` 抜粋、コミット SHA、fork `syft` バージョン)。

| 日付 | ホスト / 条件 | 操作 | 結果 |
| --- | --- | --- | --- |
| 2026-12-12 | fork `s2j/notice-filesystem-enrichment` @ `52dac96b` | `npm run build:go` → `bin/syft` | ビルド成功 |
| 2026-12-12 | 同上; `noticeenrichment/testdata` | scan OFF/ON | Swift パッケージなし (roadmap `jq` 対象外) |
| 2026-12-12 | Cozy Brew checkouts @ `52dac96b` (初回) | scan + `jq` | オン／オフ とも `NOASSERTION` |
| 2026-12-12 | Cozy Brew; **実装修正版** (`52dac96b` + enricher 拡張・作業ツリー) | [roadmap P1-5](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h010) | § Cozy Brew P1-5。**実質充足** (下記・再採取含む) |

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

**判定 (roadmap 期待との対照, 再採取後):**

| 期待 | 結果 |
| --- | --- |
| フラグなしで従来どおり `NOASSERTION` になりうる | **OK** |
| フラグありで checkout の `LICENSE` から `licenseDeclared` に SPDX が入る | **OK** — `swift-concurrency-extras` 3バージョンとも `MIT`。`textual` は `MIT` を含む (付随 `LicenseRef` あり) |
| オン／オフで差分がある | **OK** |

**結論:** P1-5は **実質充足** (`50075c49` で記録)。