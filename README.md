# SecurityReport PoC v2.1

社内向けの脆弱性速報を、配信元の公開情報と任意のシステム台帳から生成します。[設計書](DESIGN.md) の採点規則を使い、取得履歴と検知履歴を SQLite に保存します。直近7日の脆弱性と Google トレンドを別枠で確認できます。ブラウザで直接開ける単一の HTML と表示用の JSON を出力します。

[設計書](DESIGN.md)　[UIレビュー対応と動作確認](docs/ui-review-v2.1.md)　[Power Automate・SharePoint への引き継ぎ書](docs/power-automate-handover.md)

## 移行先の構成

PoC第一弾はローカルで検証します。次の段階では、**画面をSharePoint OnlineのHTMLページ、DBをSharePointリスト、APをPower Automateのスケジュール済みクラウドフロー**に移す計画です。別環境での作業は [Copilot向けの引き継ぎ書](docs/power-automate-handover.md) から始めてください。

[![SecurityReport の移行後の全体構成](docs/sharepoint-architecture.png)](docs/sharepoint-architecture.svg)

## まずデモを見る

Windows の PowerShell でリポジトリ直下から実行します。Python 3.11 で動作確認しています。仮想環境の作成と依存関係の導入は初回だけ必要です。

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m securityreport demo
Start-Process .\var\demo\index.html
```

デモには架空の案件と [サンプル台帳](inventory.example.csv) を使います。外部通信は発生しません。実データ用の DB も変更しません。

## 公開情報を取得する

```powershell
.\.venv\Scripts\python.exe -m securityreport sync
Start-Process .\var\live\index.html
```

**初回同期時は過去分の通知を抑止します。** 初期表示は初回分も含む直近7日です。左上で「全期間」「初回同期以降」「初回同期分」に切り替えられます。画像、CSS、JavaScript は外部から読み込みません。更新後はブラウザで再読み込みしてください。

| 目的 | `python -m securityreport` の後に指定する引数 |
|---|---|
| その時点で収集時刻を迎えている取得先を確認 | `sync` |
| 同じ時間枠でも全取得先の新着・改訂を確認 | `sync --force` |
| 欠測した取得先だけを再確認 | `sync --retry` |
| 起動直後と、日本時間の毎時 00・15・30・45 分に実行 | `watch` |
| DB に保存した最終集計時刻の情報から HTML を再生成 | `render` |
| 任意のディレクトリ配下に live または demo を作成 | `--data-dir パス` を追加 |

継続運用するときは、次のコマンドを実行したままにします。終了は Ctrl+C です。Windows のタスクスケジューラで 15 分おきに `sync` を実行する方法も使えます。開始フォルダーはリポジトリ直下を指定してください。

```powershell
.\.venv\Scripts\python.exe -m securityreport watch
```

- 取得先ごとに [設計書の周期](DESIGN.md#2-機械収集) を使います。未取得の配信元は初回に同期します。KEV は前回成功分と比較し、新規追加分だけ CVE 公式レコードを照会します。公開日時または評価が欠けている場合、初出から 24 時間以内に再試行します。
- 「取得状況」に最終成功、欠測、照合保留を表示します。一部の記事で失敗した場合も、成功した記事を保存して前回の成功データを維持します。CVE の「待機中」は初回追加待ちです。
- X API は使いません。旧版の `--enable-x` は廃止しました。外部サービスのトークンや有料の検索APIは不要です。

## Google トレンド

日本の全カテゴリRSSを30分ごとに取得し、脆弱性、インシデント、障害に関連する検索語を抽出します。**RSSの対象は急上昇の一部です。** 初回に過去7日分やテクノロジー全件を取れる保証はありません。RSSを定期取得するには `watch` または `sync` の定期実行が必要です。

1. [日本・テクノロジー・過去7日間](https://trends.google.com/trending?geo=JP&hl=ja&category=18&hours=168) を開き、「エクスポート」から日本語CSVをダウンロードします。
2. `var/trends/` に元の名前で保存すると、次の sync または watch で最新の `trending*JP*.csv` を取り込みます。同じ内容の再保存では最終成功時刻を更新しません。古いファイルを入れ替えても、直近7日間の異なる急上昇は保持します。
3. ファイルを直接指定する場合は次のコマンドで取り込めます。render は事前の sync が必要で、ネットワークを使いません。

```powershell
New-Item -ItemType Directory -Force -Path .\var\trends
.\.venv\Scripts\python.exe -m securityreport render --trends-csv .\var\benchmarks\google-trends-JP-technology-20261220-1612.csv
Start-Process .\var\live\index.html
```

上記の固定サンプルは2026年12月20日の資料です。期間を過ぎると表示されません。今のデータを使う場合はパスを最新のCSVに差し替えます。収集に失敗した場合は「取得状況」または「取得元」を確認してください。CSVエラーは正しいファイルの再取込で解消します。

トレンド欄では分類ごとに絞り込めます。棒は急上昇した時間帯、点は終了時刻不明を示します。24時間以上が判明したものに「継続」を付けます。検索語を選ぶと、分類の参考にした内訳、参照リンク、候補が特定できた場合は関連案件を開けます。検索ボリュームはGoogle側の概数です。漏洩や障害の事実認定には利用できません。

## 社内台帳を照合する

[サンプル](inventory.example.csv) と同じ列名の UTF-8 CSV を `var\inventory.csv` に置きます。1 行が 1 システムと 1 製品の組です。

| 列名 | 内容 |
|---|---|
| system | システム名 |
| importance | 高・中・低のいずれか |
| public | 外部公開ありは 1、なしは 0 |
| product | 製品名 |
| aliases | 複数の別名を半角の縦線（&#124;）で区切る。空欄可 |
| version | 使用版。空欄や比較不能の場合は要確認 |

```powershell
.\.venv\Scripts\python.exe -m securityreport render --inventory .\var\inventory.csv
.\.venv\Scripts\python.exe -m securityreport watch --inventory .\var\inventory.csv
```

`--inventory` は実行ごとに指定します。台帳がなければ全製品を表示します。台帳によって得点は変化しません。台帳は配信元への検索やダウンロードに使いません。報道の照合には [公開製品辞書](securityreport/products.json) と公式情報の製品名を使います。

**台帳、DB、生成 HTML・JSON は社内のアクセス制限された場所に置いてください。** 標準出力先の `var/` は Git の追跡対象から除外しています。別の出力先を選んだ場合は、そのディレクトリも公開対象から外してください。履歴を維持するには `var/live/history.sqlite3` を引き継ぎます。

## 画面の読み方

一覧の **「？ 採点基準」** で全ルール、案件を開いた後の **「？ 算出根拠」** でその案件に成立した条件を確認できます。同じ修正版に複数のCVEがある場合は、対象を切り替えて比較できます。「採用」が表示点の根拠で、「該当」は同時に成立した他の条件です。各CVEでは成立した条件の最高点を取り、一覧には同一修正の中の最高点を表示します。

- **緊急（100点）と警告（原則70〜99点）はページ送りなしで全件表示します。** 件数が多いときは画面を下にスクロールします。「修正版未確認」は取得した情報から修正版を特定できていない状態です。
- 下段は優先確認（60〜69点）から始めます。「日次確認」（通常40〜59点）を選ぶと同じ枠で切り替わります。同じ製品の複数案件は行を開いてCVEと修正状況を確認できます。39点以下は通常の一覧から外れます。
- 製品名、CVE、システム名、修正版で検索できます。検索や公開日指定で下段に日次確認の案件だけが該当するときは、その一覧を自動で開きます。
- 上部の「新規・更新」を押すと、期間・台帳・検索・公開日で絞った全区分の該当案件を開けます。比較期間は前回収集後、直近24時間、直近7日です。初回や収集間隔が7日を超えた場合は直近24時間を選択します。個人の閲覧日時は保存しません。初回の取り込みや記録開始前の推定値は含めません。
- 案件を開くと台帳の判定、検知時刻、対象版、修正版、採点履歴、個別の出典が表示されます。同一修正の表示点は各 CVE の最高点です。CVE ごとの根拠は個別に保持します。
- 70 点への到達、100 点への昇格、重要予告に対応する公式の修正版公開を各 1 回記録します。同時成立時は 1 件に集約します。直近168時間に70点以上になった案件や重要予告に対応する修正版公開は、現在点が下がっても警告欄に残します。公式の Critical 予告は公開予定があれば70点とする仮ルールです。報道量と検索トレンドは加点しません。再起動や再表示で同じイベントは増えません。
- 右上の「公開カレンダー」でトレンド欄を切り替えます。カレンダーの橙色は公開予定、緑色は公開済みです。日付を選ぶと絞り込めます。同じ日を再選択すると解除します。予定時刻を過ぎても公式発表が届くまで公開済みにはしません。

## 収集と判定の範囲

- 初回の通信量を抑えるため、MSRC は過去 31 日の新規文書、IPA・Node.js・CERT-EU は過去 62 日の掲載記事を本文取得の初期範囲とし、古い文書は索引を保存します。以降は配信元の索引内で新規・改訂を確認します。RSS から消えた記事や索引の更新に現れない古い本文の変更は拾えない場合があります。
- 製品名、対象版、修正版、記事の主題、転載、端末専用の更新は書式・辞書・明示的な文言で判定します。独自の版体系、構成に依存する条件や配信元の書式変更には限界があります。対応を決める際は詳細画面の公式情報と照合してください。
- 予告は公式 URL のフラグメントを保持して照合します。同じ製品・予定日で複数候補がある記事は保留します。時刻を特定できない予定は日付単位で扱います。
- DB の `versions` に版別の根拠、`current` に有効な版、`scores` に得点の変化、`signals` に強調イベント、`state` に[公式情報の直近7日の変化](securityreport/changes.py)、`feeds` に取得状況を保存します。ソースの処理は [収集](securityreport/collect.py)、[記事](securityreport/feeds.py)、[JSON](securityreport/records.py)、[照合](securityreport/matching.py)、[採点](securityreport/scoring.py) に分かれています。

## オフラインテスト

```powershell
.\.venv\Scripts\python.exe -m unittest discover -v
```

[受入テスト](tests/test_acceptance.py) で設計書の Cisco・SiteGuard・PHP の時系列、24 時間の境界、同一修正の集約、再起動、台帳を確認します。[取得テスト](tests/test_collect.py) は配信形式、差分、再試行、部分障害を固定入力で検証します。過去の実配信全体や初版設計書末尾の 72 CVE の参考件数を再現するバックテストは含みません。
