# stein2nd/syft — docs_mod (S2J 下流専用)

このディレクトリは **[stein2nd/syft](https://github.com/stein2nd/syft)** (fork) 向けの **設計メモ・実測・上流向け PR 下書き** の置き場です。

**[anchore/syft](https://github.com/anchore/syft) (上流) の公式ドキュメントではありません。** リリースバイナリにも同梱しません。

## VS Code / npm スクリプト

リポジトリ内の **fixture 用 `package.json`** (`**/testdata/**`) が NPM Scripts ビューを埋めないよう、[s2j-acknowledgements のワークスペース](https://github.com/stein2nd/s2j-acknowledgements) と同様に `npm.exclude` を設定しています。

| 開き方 | 設定の場所 |
| --- | --- |
| フォルダーをそのまま開く | `.vscode/settings.json` (gitignore 対象・ローカル) |
| ワークスペース | リポジトリ直下 `syft.code-workspace` |

**`docs_mod/package.json` のスクリプトは `docs_mod` 直下のため除外されません。** 例: `lint:docs`、`lint:go`、`build:go`。

`.vscode/` にビルド用タスクを置くのは **任意** です。NPM Scripts から `build:go` / `lint:go` を呼べば足ります。ショートカットからビルドしたいときだけ `.vscode/tasks.json` を参照してください。本リポジトリでは gitignore 対象のローカル設定として同梱しています。

Go のエディター診断は **拡張機能 `golang.go` が入っているときだけ** `go.*` 設定が有効です。未導入の Cursor / VS Code では「不明な構成設定」になるため、デフォルトの `settings.json` には含めていません。導入後は `.vscode/settings.golang.jsonc.example` を `settings.json` にマージしてください。lint、build の正本は `npm run lint:go` / `npm run build:go` です。

## Go 本体の lint (fork 実装)

上流と同じ **[golangci-lint](https://golangci-lint.run/)** 設定 (正本: リポジトリ直下の `.golangci.yaml`)。初回は `npm run lint:go` (内部で `make lint`) により `.tool/golangci-lint` が入ります。

```zsh
cd docs_mod
npm run lint:go          # リポジトリ全体 (修正なし)
npm run lint:go:fix      # gci / gofmt 等の自動修正
npm run format:go        # 整形のみ
npm run lint:go:notice   # Notice enrichment 変更パッケージのみ
```

リポジトリ直下から従来どおり `make lint` / `make lint:fix` / `make format` でも可。

## Go 本体のビルド (fork CLI)

[P1-5 受け入れ](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h010) で fork バイナリを PATH 先頭に置く想定。出力先はリポジトリ直下の `bin/syft` です。`bin/` は gitignore 対象です。

```zsh
cd docs_mod
npm run build:go
../bin/syft version
```

[P1-5 受け入れ](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h010) (Cozy Brew 等の `SourcePackages/checkouts`):

```zsh
npm run build:go
npm run accept:p1-5 -- /path/to/SourcePackages/checkouts
```

フェーズ2 (Copyright) と Ack 横断は [roadmap §フェーズ2](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright)、[integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md) §横断検証を参照。

## ドキュメント品質ゲート

```zsh
cd docs_mod
npm install
npm run lint:docs
```

## 姉妹リポジトリ

| リポジトリ | 役割 |
| --- | --- |
| [s2j-acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) | `generate` で `syft` を子プロセス呼び出し |
| [s2j-cozy-brew](https://github.com/stein2nd/s2j-cozy-brew) 等 | 実ホスト trace |

Ack: [sbom-license-copyright-trace.md](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md)、[ADR-008](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)。

## 目次

| パス | 内容 |
| --- | --- |
| [decisions/](./decisions/) | fork 上の設計決定 (ADR) |
| [implementation-roadmap.md](./implementation-roadmap.md) | ブランチ、フェーズ、**License/Copyright アルゴリズム**、P1/P2/横断受け入れ |
| [status.md](./status.md) | 実装・テスト進捗 (P1/P2、[S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) 横断) |
| [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md) | [S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 連携・検証 |
| [test-results.md](./test-results.md) | 手動実測ログ (`status.md` と対) |
| [upstream-pr/](./upstream-pr/) | anchore/syft 向け PR 下書き |

## 運用

* 実験中の長文は上流 `README.md` ではなくここに書く。
* Notice enricher (License / Copyright) を変えたら [roadmap §補完アルゴリズム](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-h005)、[§フェーズ2](./implementation-roadmap.md#docs_mod_implementation-roadmap-s-copyright)、[ADR-001](./decisions/001-notice-filesystem-enrichment.md) を同じ PR で同期する。Ack 連携を変えたら [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md) も更新する。
* 上流向け PR にはコードと短い説明のみ。詳細は `upstream-pr/` から抜粋。
* `docs_mod/**` は上流同期時のコンフリクトを避けるため、Go 本体とは分離する。
