# Syft fork 実装ロードマップ — S2J Acknowledgements 連携

## Syft の解決 `{@s2j-acknowledgements:s-syft}`

[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) は `which("syft")` 固定とします (`src/application/syft.ts`)。fork ビルドを使うときは **テスト用シェルで PATH を先頭に差す** か、将来 `tools.syftPath` を検討します。

fork 側の進捗チェックリスト: [status.md §横断検証](../status.md#docs_mod_status-cross)。

## 検証の段階 `{@s2j-acknowledgements:s-h002}`

1. fork `syft scan` + `jq` — 典型入力は `dir:…/SourcePackages/checkouts` (平坦ツリー; roadmap の `enrichmentCheckoutDirs` が `<name>` / `checkouts/<name>` を試す)
2. `npx s2j-acknowledgements generate --verbose --keep-intermediate`
3. ホスト ([S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 等) の Notice 表

## 追加フラグ `{@s2j-acknowledgements:s-h003}`

fork 実装後、PoC フラグを `syft.extraArgs` から渡します (名称は [implementation-roadmap.md](../implementation-roadmap.md) と同期):

```json
"syft": {
  "extraArgs": ["--notice-filesystem-enrichment"]
}
```

Copyright まで有効にする場合 (フェーズ2):

```json
"extraArgs": [
  "--notice-filesystem-enrichment",
  "--notice-filesystem-enrichment-copyright"
]
```
