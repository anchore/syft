# Syft fork 実装ロードマップ — Notice filesystem enrichment

**状態:** 進行中 (branch 前の設計固定)  
**日付:** 2026-12-12  
**正本 ADR:** [001-notice-filesystem-enrichment.md](./decisions/001-notice-filesystem-enrichment.md)  
**[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 連携:** [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md)  
**進捗管理:** [status.md](./status.md) (実装済み / テスト済み)、手動ログ [test-results.md](./test-results.md)

## ゴール `{@docs_mod_implementation-roadmap:s-h001}`

言語非依存の **filesystem enrichment** で、`licenseDeclared` が空 / `NOASSERTION` になりやすい行に、checkout 直下の `LICENSE` 等から SPDX ID を **best effort** で補います。Copyright は同一読取から **後続フェーズ** で `copyrightText` に配線します。[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) の `pipeline.packageOverrides` は **手動・監査層** として維持し、自動補完で上書きしません。

## Git ブランチ `{@docs_mod_implementation-roadmap:s-git}`

| 項目 | 値 |
| --- | --- |
| 起点 | fork `main` (上流 `anchore/syft` 同期後でよい) |
| ブランチ名 | `s2j/notice-filesystem-enrichment` |
| 最初の PR (fork 内) | PoC: フラグ OFF デフォルト、License のみ、テスト付き |
| 上流向け | 別リポ `upstream-pr/` に短文 PR; `docs_mod/**` は通常含めない |

```zsh
cd ~/GitHub/syft
git switch -c s2j/notice-filesystem-enrichment main
```

## パイプライン上の挿入点 (決定) `{@docs_mod_implementation-roadmap:s-h003}`

```text
source + file resolver
  → task groups (既存 catalogers)
  → [NEW] notice filesystem enrichment  (config ON 時のみ)
  → sbom.SBOM を返却
  → format (SPDX JSON) は既存: p.Licenses → licenseDeclared
```

* **マージ前 / マージ後:** catalog **完了後**、**フォーマッタ前**の SBOM パッケージ集合に対して一括適用 (`syft/create_sbom.go` の task ループ直後が第一候補)。
* **Swift 専用 cataloger は増やさない。** 既存 `syft/pkg/cataloger/internal/licenses` を resolver 経由で再利用する。

## 設定、CLI (決定案) `{@docs_mod_implementation-roadmap:s-cli}`

| キー | デフォルト | 意味 |
| --- | --- | --- |
| `notice.filesystem-enrichment.enabled` | `false` | 全体スイッチ |
| `notice.filesystem-enrichment.copyright` | `false` | `true` 時のみ LICENSE 本文から著作権行を抽出し SPDX に出す (フェーズ2) |

CLI (案):

* `--notice-filesystem-enrichment` … enabled を true
* `--notice-filesystem-enrichment-copyright` … copyright を true (enabled が前提)

[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) からは `ack.config.json` の `syft.extraArgs` で同等フラグを渡します (実装後に [integration](./integration/s2j-acknowledgements.md) を更新)。

ドキュメント上の位置付け: **Notice / compliance 補助。法務上の正確性は保証しない (best effort)。**

## 補完アルゴリズム (フェーズ1) `{@docs_mod_implementation-roadmap:s-h005}`

対象: `p.Licenses.Empty()` のパッケージのみ (既存 cataloger 結果を尊重)。

1. **Primary Evidence 横** — 既存 `licenses.RelativeToPackage(ctx, resolver, p)` と同型 (WordPress / JavaScript 等がすでに利用)。
2. **候補 B: checkouts レイアウト** — いずれかの `p.Locations` のパスが `.../checkouts/<segment>/...` に一致するとき、`<segment>` を SwiftPM チェックアウト名とみなし、`FindInDirs(ctx, resolver, ".../checkouts/<segment>")` を追加試行。`<segment>` は `p.Name` と一致する場合を優先 (不一致時はパス由来のみ)。

著作権 (フェーズ2): 読み取った LICENSE テキストから `Copyright` 行を抽出。`pkg.Package` に専用メタデータ (例: `pkg.NoticeFilesystemMetadata`) を載せ、`syft/format/common/spdxhelpers/to_format_model.go` の `PackageCopyrightText` が **現状常に `NOASSERTION`** であるため、フラグ ON かつメタデータありのときだけ埋める。

## 実装タスク分割 `{@docs_mod_implementation-roadmap:s-h006}`

### フェーズ1: PoC (License、フラグ OFF デフォルト) `{@docs_mod_implementation-roadmap:s-poc-license-off}`

| ID | 内容 | 主な触る場所 |
| --- | --- | --- |
| P1-1 | config + CLI 配線 | `syft/cataloging/` 新規小 struct、`cmd/syft/internal/options/`、`CreateSBOMConfig` |
| P1-2 | enricher 本体 | `syft/pkg/cataloger/noticeenrichment/` (新規パッケージ) |
| P1-3 | `CreateSBOM` から呼び出し | `syft/create_sbom.go` |
| P1-4 | ユニットテスト | `afero` + fake resolver、`testdata/checkouts/foo/LICENSE` |
| P1-5 | 結合の確認手順 | 本ファイル § 受け入れ |

**含めない:** Copyright、ネットワーク取得、[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 側コード変更。

### フェーズ2: Copyright 配線 `{@docs_mod_implementation-roadmap:s-copyright}`

| ID | 内容 |
| --- | --- |
| P2-1 | LICENSE から copyright 抽出 (既知の簡易ヒューリスティック) |
| P2-2 | SPDX `copyrightText` 出力 |
| P2-3 | `docs_mod/test-results.md` に [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) **3** 件追記 |

### フェーズ3: ドキュメント・上流 `{@docs_mod_implementation-roadmap:s-h009}`

| ID | 内容 |
| --- | --- |
| P3-1 | `upstream-pr/001-*.md` から anchore 向け PR 本文 |
| P3-2 | **ADR-001** 状態を「実装済み (fork)」に更新 |

## 受け入れ (フェーズ1) `{@docs_mod_implementation-roadmap:s-h010}`

ホスト例: [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) `SourcePackages/checkouts`。

```zsh
# fork ビルドを PATH 先頭に
syft scan "dir:/path/to/SourcePackages/checkouts" -o spdx-json=./out.spdx.json \
  --notice-filesystem-enrichment

jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
  "\(.name) \(.versionInfo) \(.licenseDeclared)"' out.spdx.json
```

期待 (例; ホスト実測で確定):

* フラグ **なし:** 従来どおり `NOASSERTION` または空に近い行が残りうる。
* フラグ **あり:** checkout に `LICENSE` がある行で `licenseDeclared` に SPDX ID (または既存 Syft の license 表現) が入る。

[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 経路:

```json
"syft": {
  "extraArgs": ["--notice-filesystem-enrichment"]
}
```

`prepareSpdxFile` / `packageOverrides` は **fill-unknown** のまま、Syft が埋めた行は Feluda 前でも unknown 判定から外れることを確認。

## リスク・上流との関係 `{@docs_mod_implementation-roadmap:s-h011}`

* **挙動変更はフラグ OFF ではゼロ**: 上流 PR の説明の中心。
* `checkouts/<name>` ヒューリスティックは SwiftPM 以外のディレクトリ名でも誤爆しうる → フェーズ1は **Licenses が空のときだけ**、かつログを debug にとどめる。
* Copyright の自動抽出は誤検出がありうる → 別フラグ、Notice 用明記必須。

## 関連 `{@docs_mod_implementation-roadmap:s-h012}`

* [s2j-acknowledgements ADR-008](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)
* [sbom-license-copyright-trace](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md)