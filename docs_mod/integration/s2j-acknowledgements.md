# Syft fork — S2J Acknowledgements 連携

## Syft の解決 `{@s2j-acknowledgements:s-syft}`

**契約 (ADR-001決定 #11):** Ack は `tools.syftPath` を実装する (`tools.onotPath` と同型のヘルパー想定)。未指定時は **`which("syft")`** — PATH 上の先頭の `syft` を使う (多くの開発 Mac では Homebrew 入りの **公式 anchore/syft** になるが、**Homebrew 専用ではない**。asdf、手動 `bin/`、CI の `PATH` も同じ規則)。

| 優先 | ソース | 用途 |
| --- | --- | --- |
| 1 | `tools.syftPath` (存在するファイル) | fork ビルドや CI の固定バイナリ |
| 2 | `which("syft")` | デフォルト。本番ホストで upstream Syft のみ使う場合はここだけでよい |
| — | どちらも不可 | `doctor` で WARN/FAIL、`generate` は127相当 |

**実装:** Ack `src/lib/syft-path.ts` + `tools.syftPath` (schema 同梱)。fork 利用例:

```json
"tools": {
  "syftPath": "../../syft/bin/syft"
},
"syft": {
  "extraArgs": ["--notice-filesystem-enrichment", "--notice-filesystem-enrichment-copyright"]
}
```

ホストルートからの相対パスでビルド済みバイナリを指す。未設定時は従来どおり PATH。横断検証の `PATH=…` は CI でも有効だが、config 明示を推奨。

## 検証の段階 `{@s2j-acknowledgements:s-h002}`

1. fork `syft scan` + `jq` — 典型入力は `dir:…/SourcePackages/checkouts` ([roadmap §フェーズ1 受け入れ](../implementation-roadmap.md#docs_mod_implementation-roadmap-s-h010))
2. `npx s2j-acknowledgements generate --verbose --keep-intermediate` — [roadmap §横断](../implementation-roadmap.md#docs_mod_implementation-roadmap-s-cross)
3. ホスト ([S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 等) の Notice 表と `build/oss-notice/sbom*.spdx.json`

## 追加フラグ `{@s2j-acknowledgements:s-h003}`

名称は [implementation-roadmap.md §CLI](../implementation-roadmap.md#docs_mod_implementation-roadmap-s-cli) と同期。`runSyftScan` は **末尾にそのまま付与** されます。

**License のみ (フェーズ1):**

```json
"syft": {
  "extraArgs": ["--notice-filesystem-enrichment"]
}
```

**License + Copyright (フェーズ2):**

```json
"syft": {
  "extraArgs": [
    "--notice-filesystem-enrichment",
    "--notice-filesystem-enrichment-copyright"
  ]
}
```

`copyright` は Syft 設定上 **`enabled` が true のときだけ** 効きます (CLI では両フラグを付ける)。

## 横断検証 (Cozy Brew 手順) `{@s2j-acknowledgements:s-cozy-brew}`

実測ログ: [test-results.md §横断](../test-results.md#docs_mod_test-results-s-cross)。**本番** [Cozy Brew `ack.config.json`](https://github.com/stein2nd/s2j-cozy-brew/blob/main/ack.config.json) に `tools.syftPath` + `syft.extraArgs` を恒久マージ済み ([ADR-001 #12](../decisions/001-notice-filesystem-enrichment.md#001-notice-filesystem-enrichment-s-h001))。

```zsh
cd ~/GitHub/syft/docs_mod && npm run build:go
cd ~/GitHub/s2j-cozy-brew
npx s2j-acknowledgements doctor
npx s2j-acknowledgements generate --keep-intermediate --verbose
```

**確認項目:**

| 項目 | 期待 |
| --- | --- |
| verbose | 各 `syft scan` に `--notice-filesystem-enrichment` と `--notice-filesystem-enrichment-copyright` |
| `sbom.partial-1.spdx.json` | `swift-concurrency-extras` 各バージョン `licenseDeclared` = `MIT` (fork フラグなしより `NOASSERTION` 減) |
| `packageOverrides` | Syft 先充足時は `patched 0` でも競合なし ([ADR-008 P8](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)) |
| Notice 表 | 例: `swift-concurrency-extras` が `(unknown)` → **MIT** (+ Copyright 列) |

**注意:** `generate` はホストの `ACKNOWLEDGEMENTS.md` を上書きします。`tools.syftPath` はリポジトリ隣接の `../syft/bin/syft` を想定するため、`stein2nd/syft` を `s2j-cozy-brew` と同階層に clone し、先にビルドしてください。

## トレース正本 `{@s2j-acknowledgements:s-h005}`

* Ack: [sbom-license-copyright-trace.md](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md)
* Cozy Brew: [ack-sbom-license-trace.md](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md)