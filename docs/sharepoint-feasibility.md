# SecurityReport のクラウド移行検討

2026-12-20 時点の検討案。現行の [設計書](../DESIGN.md) と実装は変更していない。対象は Power Automate のクラウドフローと SharePoint Online の「サイト ページ」にある HTML ページ機能。組織のテナントでは未検証。

## 結論

**画面を一度公開し、フローはデータだけを更新する**構成を第一候補にする。最初の確認事項は、手作りの HTML ページから閲覧者権限でリストの最新値を表示できるかどうか。

| 担当 | 役割 |
|---|---|
| Power Automate | 公開情報を定期取得し、前回成功分と比較する。差分と再評価期限を迎えた案件だけを採点して更新する |
| SharePoint リスト「案件」 | CVE または予告 ID を一意キーにする。製品、根拠、出典、修正版、予定・公開日時、点数、初報・昇格・公開確認時刻、同一修正の識別子を持つ |
| SharePoint リスト「取得状況」 | 取得元ごとの最終成功、エラー、前回成功版の識別子を保存する。KEV の既知 ID 一覧などは必要に応じてフロー専用の JSON ファイルに分ける |
| SharePoint HTML ページ | リストのライブデータを読み込み、同一修正の集約・検索・詳細表示・カレンダーをページ内で処理する。画面を開いていない間も初報時刻はフロー側で確定する |

ローカル検証では表示用 JSON を使い、クラウド移行時はデータを受け取る部分だけを交換できるようにする。PC 上のファイルをクラウドから直接扱う場合は [オンプレミス データ ゲートウェイ](https://learn.microsoft.com/en-us/connectors/filesystem/) が必要になる。実台帳を導入する際は権限を分け、表示に必要な影響先だけを渡す。

## ① 取得条件の簡素化

2026-12-20 14:22 JST の初回同期をメモリ上で再集計した。入力件数は取得元ごとの有効な根拠レコード数。採点後に同一修正をまとめた表示件数とは異なる。全件が基準データであり、実際の新規通知は 0 件。

| 比較条件 | 入力 | 100 点 | 70〜99 点 | 60〜69 点 | 40〜59 点 |
|---|---:|---:|---:|---:|---:|
| 現行 | 4,998 | 34 | 3 | 113 | 1,664 |
| MSRC のみ Critical または実悪用明記に限定 | 2,382 | 34 | 3 | 113 | 1,665 |
| 現行から KEV の文言判定だけを除外 | 4,998 | 2 | 2 | 4 | 1,806 |

- **MSRC を先に絞る。** 2,948 件中 332 件が残り、この時点の 70 点以上の判定対象は維持された。修正版の情報も減るため、集約結果が変わり日次欄が 1 件増えた。これは保存・更新する件数の試算で、文書の取得量やフローの消費量が同率で減ることを意味しない。
- **KEV の文言判定は残す。** フロー向けに条件を短くする場合も、現行と並べて取りこぼしを数える。JPCERT/CC と IPA は一覧の新着・更新を入口にし、個別案件と判断できないときは保留する。更新日時が変わらない本文改訂には定期的な再確認が必要。
- **報道の全記事解析を絞る。** まず公式 Critical の予告に関係する記事だけを独立社数の判定に回す。報道を全廃すると [PHP の受入例](../tests/test_acceptance.py) は 70 点から 40 点に下がる。X は初期段階では無効でよい。
- **時刻と重複防止を残す。** 新着がゼロでも報道の 6 時間失効、CVE の再照会、重要予告の保持期限を評価する。取得失敗時は比較元を上書きしない。再実行時に初報・昇格・修正版公開を二重登録しない。

上記は単一時点の比較。過去 72 CVE の再現率は未測定。条件決定前に Cisco・SiteGuard・PHP の時系列と、今後の同じ取得データで現行版と簡素版の差を確認する。

## ② HTML ページと UI

[Microsoft の HTML ページ仕様](https://support.microsoft.com/ja-jp/sharepoint/create-edit-publish-html-pages) では、単一 HTML 内の JavaScript とリストのライブデータに対応する。任意の fetch・外部 API・localStorage は使えない。外部リンクはドメイン許可が必要。現行 HTML は約 3.32 MB で上限 10 MB 以内。通常の文書ライブラリに置いたファイルのプレビューとは動作が異なる。

[Microsoft の発表と 12 月 11 日の担当者回答](https://techcommunity.microsoft.com/blog/spblog/publish-rich-and-interactive-content-with-html-pages-in-sharepoint/4565918) によると、リストはページ再読み込み時に反映できる一方、HTML ページ自体の Graph・Power Automate による作成・更新は回答時点で未対応。フローの実行間隔と閲覧中の画面の鮮度を区別し、最終成功時刻と再読み込みの案内を出す。

ローカルでデモを Chromium の iframe（sandbox は allow-scripts のみ）に入れたところ、検索、詳細、ページ送り、日付絞り込みが動作した。SharePoint 固有のデータ連携、リンク制御、外枠は再現していない。

| iframe の内寸 | 必要な高さ | 次の UI 検討 |
|---|---:|---|
| 1,280 × 720 | 720 px | 現行配置を維持できる |
| 1,200 × 600 | 624 px | ヘッダーと余白を圧縮する |
| 1,021 × 640 | 640 px | 2 列配置を維持できる |
| 1,020 × 640 | 1,213 px | [現行 CSS](../securityreport/dashboard.css) でカレンダーが下に移る。狭い幅はカレンダーをボタンで開き、緊急・速報を先頭に保つ |

## 移行判断のための最小試験

1. 対象サイトの「サイト ページ」で HTML のアップロード可否を確認し、架空の案件 3 件を入れたリストを用意する。フローから 1 件変更し、公開済み HTML を閲覧者権限で再読み込みして変更を確認する。外部の出典リンクと取得失敗表示も試す。連携できない場合は [リスト Web パーツ](https://support.microsoft.com/ja-jp/sharepoint/lists/web-parts-and-apps-in-sharepoint/use-the-list-web-part) と [ビューの JSON 書式設定](https://learn.microsoft.com/ja-jp/sharepoint/dev/declarative-customization/view-formatting) を代替にする。
2. 外部 HTTP の利用可否を調べる。汎用 HTTP は [Premium 対象](https://learn.microsoft.com/en-us/power-automate/error-reference)。定期フローは [所有者のライセンスまたはフローのライセンス](https://learn.microsoft.com/en-us/power-platform/admin/power-automate-licensing/faqs) と [組織の接続先制限](https://learn.microsoft.com/ja-jp/power-platform/admin/connector-endpoint-filtering) を確認する。
3. [RSS コネクタ](https://learn.microsoft.com/en-us/connectors/rss/) の新着トリガーは最短 30 分で、同一公開時刻などで見落とし得る。15 分が必要な取得先は [スケジュール実行](https://learn.microsoft.com/en-us/power-automate/run-scheduled-tasks) と一覧取得の組み合わせで、RDF・Atom の読み取り、改訂検出、欠測後の復旧を実測する。リストは [5,000 件のビューしきい値](https://support.microsoft.com/en-us/sharepoint/data-and-lists/use-filtering-to-modify-a-sharepoint-view) を考慮し、キーや更新日を索引化する。
