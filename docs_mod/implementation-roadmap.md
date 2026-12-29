# Syft fork 実装ロードマップ — Notice filesystem enrichment

**状態:** 進行中 (フェーズ1–2 + 横断検証まで fork 実装済み・本ファイルをコードと同期)  
**日付:** 2026-12-12  
**正本 ADR:** [001-notice-filesystem-enrichment.md](./decisions/001-notice-filesystem-enrichment.md)  
**[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 連携:** [integration/s2j-acknowledgements.md](./integration/s2j-acknowledgements.md)  
**進捗管理:** [status.md](./status.md) (実装済み / テスト済み)、手動ログ [test-results.md](./test-results.md)

## ゴール `{@docs_mod_implementation-roadmap:s-h001}`

言語非依存の **filesystem enrichment** で、`licenseDeclared` が空 / `NOASSERTION` になりやすい行に、checkout 直下の `LICENSE` 等から SPDX ID を **best effort** で補います。フェーズ2では同一 LICENSE 読取から **著作権行** を抽出し SPDX `copyrightText` に配線します (別フラグ)。[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) の `pipeline.packageOverrides` は **手動・監査層** として維持し、自動補完で上書きしません。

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

[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) からは `ack.config.json` の `syft.extraArgs` で同等フラグを渡します ([integration](./integration/s2j-acknowledgements.md)、横断受け入れは [§横断検証](#docs_mod_implementation-roadmap-s-cross))。

ドキュメント上の位置付け: **Notice / compliance 補助。法務上の正確性は保証しない (best effort)。**

## 補完アルゴリズム (フェーズ1) `{@docs_mod_implementation-roadmap:s-h005}`

**コード正本:** `syft/pkg/cataloger/noticeenrichment/` (`eligibility.go`, `checkouts.go`, `filesystem_enrichment.go`)。

### 対象パッケージ (`needsFilesystemLicenseEnrichment`) `{@docs_mod_implementation-roadmap:s-needsfilesystemlicenseenrichment}`

すでに **有効な `license.Declared` と非空の SPDX 表現** がある行は触らない。次のいずれかなら補完を試す。

| 条件 | 意味 |
| --- | --- |
| `p.Licenses.Empty()` | cataloger がライセンスを返していない |
| SPDX `licenseDeclared` が実質 `NOASSERTION` | `Declared` 以外だけ、または `Declared` の SPDX が空 |
| **誤帰属** | ライセンス証拠パスが、当該パッケージの checkout 直下でもパスに `/<p.Name>/` が現れない (他パッケージの `LICENSE` を拾った疑い) |

SPDX 出力では **`license.Declared` のみ** が `licenseDeclared` に載るため、ファイル由来の補完結果は `asDeclaredLicenseSet` で **`Declared` に変換** する (`internal/licenses` のデフォルトは `Concluded`)。

### 探索順 (`enrichPackage`) `{@docs_mod_implementation-roadmap:s-enrichpackage}`

1. **`enrichmentCheckoutDirs(p)`** — 次を **`p.Name` 一致を先頭** にマージし、重複除去。
   * リゾルバ相対の `<p.Name>` と `checkouts/<p.Name>` (**常に試行**。`dir:…/SourcePackages/checkouts` の平坦スキャンで `Locations` に `checkouts/` がなくても試す)
   * `p.Locations` から推論した `.../checkouts/<segment>/` (`checkoutDirs`)
2. 各ディレクトリで `licenses.FindInDirs` — **最初にヒットしたセットで確定** (成功時は元の licenses を捨て置換)。
3. **RelativeToPackage** — 上記で見つからず、かつ `packageLocationsSuggestRelativeLicenseSearch` が true のときだけ (パッケージ証拠パスに `/<p.Name>/` が含まれる、または `Locations` が空)。**誤帰属疑いのときは Relative を後回し** し、隣接パッケージの LICENSE 誤拾いを抑える。
4. 補完失敗時は **変更前の `pkg.Package` を返す** (部分的なクリアを残さない)。

### checkouts ヒューリスティック `{@docs_mod_implementation-roadmap:s-checkouts}`

* `checkoutRootFromLocalPath` がパス中の `checkouts/<segment>` を検出。
* `enrichmentCheckoutDirs` は SwiftPM の **フラット checkout ツリー** と、`Package.resolved` だけが別パッケージ配下にある SPM ケース向け。

## 実装タスク分割 `{@docs_mod_implementation-roadmap:s-h009}`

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

**コード正本 (P2-1 / P2-2):** `noticeenrichment/copyright.go`、`filesystem_enrichment.go` (`applyCopyrightReplacements`)、`pkg.NoticeFilesystemMetadata` + `pkg.Package.NoticeFilesystem` (`pkg/notice_filesystem.go`、`hash:"ignore"`)、`spdxhelpers.packageCopyrightText`。

**有効条件:** `notice.filesystem-enrichment.enabled` が **true** かつ `copyright` が **true** (`ApplyFilesystemEnrichment` は `enabled` でないと全 no-op)。CLI は `--notice-filesystem-enrichment` と `--notice-filesystem-enrichment-copyright` の **両方**。

### 著作権補完アルゴリズム (`enrichCopyright`) `{@docs_mod_implementation-roadmap:s-enrichcopyright}`

ライセンス置換ループの **後** に全パッケージに独立パス (eligibility は使わない)。

1. すでに `NoticeFilesystem.CopyrightText` が非空ならスキップ。
2. 各 `pkg.License.Contents` から `extractCopyrightLines` — 行頭が `Copyright` (大文字始まり) / `©` / `(c)` のみ。GPL 本文の `copyright on the Program…` は **含めない**。複数行は **`; `** で1フィールドに連結。
3. まだ空なら `enrichmentCheckoutDirs` + `licenses.FindInDirs` で LICENSE を読み、同抽出。
4. 非空なら `p.NoticeFilesystem = &NoticeFilesystemMetadata{CopyrightText: …}`。`NoticeFilesystem` は ID ハッシュに含めないため、カタログは `oldID` のまま差し替え。

**出力フォーマット (P2-2):**

| フォーマット | フィールド |
| --- | --- |
| SPDX JSON / tag-value | `PackageCopyrightText` (`packageCopyrightText`) |
| CycloneDX | `component.copyright` (`EncodeComponent`) |
| syft-json | `artifacts.packages[].noticeFilesystem` |

**回帰 (フラグ OFF):** `noticeenrichment/regression_test.go` + `testdata/regression-flag-off-spdx-summaries.json` — デフォルト `NoticeConfig` および `copyright` のみ ON でも SPDX 要約が不変。同一テストで **SPDX tag-value** エンコード後の `PackageCopyrightText` も比較。Cozy Brew 全体のフル SBOM ゴールデンは CI に載せず手動受け入れ (ADR #10)。

**複合 SPDX:** enricher は `MIT AND LicenseRef-…` を **単語 MIT に潰さない** (ADR-001決定 #7)。

**受け入れ (P2-3):** [test-results.md §Cozy Brew P2](./test-results.md#docs_mod_test-results-s-cozy-brew-p2)

```zsh
syft scan "dir:…/SourcePackages/checkouts" -o spdx-json=./out.spdx.json \
  --notice-filesystem-enrichment --notice-filesystem-enrichment-copyright
jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
  "\(.name) \(.versionInfo) copyright=\(.copyrightText)"' out.spdx.json
```

### フェーズ3: ドキュメント・上流 `{@docs_mod_implementation-roadmap:s-h013}`

| ID | 内容 |
| --- | --- |
| P3-1 | `upstream-pr/001-*.md` から anchore 向け PR 本文 |
| P3-2 | **ADR-001** 状態を「実装済み (fork)」に更新 |

## 横断検証 (fork × Acknowledgements × Cozy Brew) `{@docs_mod_implementation-roadmap:s-fork-acknowledgements-cozy-brew}`

[status.md §横断検証](./status.md#docs_mod_status-cross) と同じゲート。正本ログ: [test-results.md §横断](./test-results.md#docs_mod_test-results-s-cross)。

| 観点 | 手順・期待 |
| --- | --- |
| fork `syft` | `PATH` 先頭に `~/GitHub/syft/bin`。ホスト `ack.config.json` に `syft.extraArgs` (検証時は一時 config でも可) |
| フラグ | `["--notice-filesystem-enrichment", "--notice-filesystem-enrichment-copyright"]` |
| generate | `npx s2j-acknowledgements generate --keep-intermediate --verbose` — verbose の **両方** の `syft scan` 行末にフラグ |
| SPDX | `sbom.partial-1.spdx.json`: `swift-concurrency-extras` 全バージョン `licenseDeclared` = `MIT` (フラグなし単体 scan より改善) |
| overrides | `packageOverrides` は **fill-unknown**。Syft が先に埋めた行は `patched 0` でもよい (`textual` 等) |
| Notice | `ACKNOWLEDGEMENTS.md` で代表行が `(unknown)` から脱却 (例: `swift-concurrency-extras` **MIT** + Copyright) |

詳細は [sbom-license-copyright-trace](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md)、ホスト [ack-sbom-license-trace](https://github.com/stein2nd/s2j-cozy-brew/blob/main/docs/ack-sbom-license-trace.md)。

## 受け入れ (フェーズ1) `{@docs_mod_implementation-roadmap:s-h015}`

ホスト例: [S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) `SourcePackages/checkouts`。

```zsh
# fork ビルドを PATH 先頭に
syft scan "dir:/path/to/SourcePackages/checkouts" -o spdx-json=./out.spdx.json \
  --notice-filesystem-enrichment

jq -r '.packages[] | select(.name=="swift-concurrency-extras" or .name=="textual") |
  "\(.name) \(.versionInfo) \(.licenseDeclared)"' out.spdx.json
```

期待 ([S2J Cozy Brew](https://github.com/stein2nd/s2j-cozy-brew) ローカル checkouts、**再採取後**; 詳細は [test-results.md §P1-5](./test-results.md#docs_mod_test-results-s-cozy-brew-p1-5)):

| 観点 | 期待 |
| --- | --- |
| フラグ **なし** | 対象パッケージは従来どおり `NOASSERTION` (例: `swift-concurrency-extras` 全バージョン、`textual`) |
| フラグ **あり** | checkout 直下 `LICENSE` から SPDX が `licenseDeclared` に入る。例: `swift-concurrency-extras` **1.3.1 / 1.3.2 / 1.4.3とも `MIT`** |
| オン／オフ差分 | 少なくとも上記 `swift-concurrency-extras` 行で差分あり |
| 複合表現 | `textual` は `MIT AND LicenseRef-…` のように **一語 SPDX に限らない** 場合あり (`LICENSE` + 付帯ファイル由来) |

**バージョンごとに1.3.1だけ MIT になる** のは旧実装のバグ相当でしょう (根拠パス差 + checkout ヒント欠落)。現仕様では `enrichmentCheckoutDirs` と探索順でそろえます。

[S2J Acknowledgements](https://github.com/stein2nd/s2j-acknowledgements) 経路:

```json
"syft": {
  "extraArgs": ["--notice-filesystem-enrichment"]
}
```

`prepareSpdxFile` / `packageOverrides` は **fill-unknown** のまま、Syft が埋めた行は Feluda 前でも unknown 判定から外れることを確認しました。

## リスク・上流との関係 `{@docs_mod_implementation-roadmap:s-h016}`

* **挙動変更はフラグ OFF ではゼロ**: 上流 PR の説明の中心。
* `checkouts/<name>` / `<p.Name>` ヒューリスティックは SwiftPM 以外でも誤爆しうる → 対象は **eligibility 通過時のみ** (空、`NOASSERTION` 相当、誤帰属)。すでに妥当な `Declared` は不変。
* **RelativeToPackage** は証拠パスにパッケージ名がないときは後回し。それでも隣接 LICENSE を拾うリスクは残る (best effort)。
* Copyright の自動抽出は誤検出がありうる → **別フラグ** (`copyright`)、行頭ヒューリスティックのみ、Notice 用明記必須。
* Ack 横断では **ホスト `ack.config` 本体** に `extraArgs` を入れる前に、一時 config + `generate` で partial / Notice を確認する運用を推奨 (`ACKNOWLEDGEMENTS.md` が上書きされる)。

## 関連 `{@docs_mod_implementation-roadmap:s-h017}`

* [s2j-acknowledgements ADR-008](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/decisions/008-spm-sbom-license-and-copyright.md)
* [sbom-license-copyright-trace](https://github.com/stein2nd/s2j-acknowledgements/blob/main/docs/sbom-license-copyright-trace.md)