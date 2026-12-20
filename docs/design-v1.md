# SecurityReport｜脆弱性速報 PoC 初版設計書（旧仕様）

比較用の記録。現行仕様は [PoC v2 設計書](../DESIGN.md) を参照。

**目的**　サーバー、ネットワーク機器、ライブラリの脆弱性から、今すぐ確認する案件・影響先・根拠を社内向けHTMLの1画面で示す。端末専用の更新は除外する。国家サイバー統括室の [@cyber_forecast](https://x.com/cyber_forecast) は検証用にのみ使用する。

## 1. 処理の流れ

```mermaid
flowchart LR
    B[定期収集と履歴保存] --> C[CVE・予告ごとに採点]
    C --> D[同一修正を集約]
    D --> E[社内台帳と照合]
    E --> F[HTML更新]
```

定期実行する単一バッチ、履歴用のローカルDB、静的HTMLで完結させる。実装言語は任意。ここでの速報はHTML上の強調表示を指す。社内台帳と生成レポートは社内に保持する。

## 2. 機械収集

日本時間の毎正時を起点とする。15分周期は毎時00・15・30・45分。新着と同一URLの改訂を取り込む。

| 周期 | 取得先 | 処理 |
|---|---|---|
| 15分 | [CISA KEV公式ミラー](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json) | `vulnerabilities[].cveID` を前回成功分と差分比較。追加時の `shortDescription` と初出時刻を保存 |
| KEV追加時 | [CVE公式レコード](https://cveawg.mitre.org/api/cve/CVE-2026-76461) | `GET /api/cve/{CVE-ID}`。公開日時とCVSSを取得。未公表・評価欠落なら15分ごとに初出から24時間後まで再試行 |
| 15分 | [JPCERT/CC](https://www.jpcert.or.jp/rss/jpcert.rdf) | `/at/` へのリンクを抽出し、本文・参考リンク・改訂履歴の差分を確認 |
| 30分 | [IPA](https://www.ipa.go.jp/security/security-alert/index.html) | 「緊急」「注意」を取得。「緊急」の個別案件のみ国内警告 |
| 毎日0時 | [CERT-EU](https://cert.europa.eu/publications/security-advisories-rss) | 個別のSecurity Advisory。RSSのTTLは1,440分 |
| 15分 | [PHP](https://www.php.net/feed.atom)・[Node.js](https://nodejs.org/en/feed/vulnerability.xml) | PHPはカテゴリ `security` または本文に `security release` を含む項目。Node.jsは予告とCVE別見出し。公式の深刻度、予定、対象版、修正版を抽出 |
| 15分 | [Microsoft MSRC](https://api.msrc.microsoft.com/cvrf/v3.0/updates) | 更新文書を `/cvrf/v3.0/cvrf/{ID}` からJSONで取得。CVE別に対象製品、Severity、`Exploited:Yes` を抽出 |
| 毎正時 | [ASCII](https://ascii.jp/rss.xml)・[窓の杜](https://forest.watch.impress.co.jp/data/rss/1.0/wf/feed.rdf)・[Security NEXT](https://www.security-next.com/feed)・[BleepingComputer](https://www.bleepingcomputer.com/feed/) | 見出しに製品名・別名またはCVEがある記事の本文を照合。製品辞書は社内台帳と分離し、公式情報の製品名も使う |
| 15分・利用可能時 | [X recent search](https://docs.x.com/x-api/posts/search-recent-posts) | 候補のCVE完全一致で検索。リポスト・返信・引用・統括室自身を除く。未接続でも他の経路は動かす |

### 記録と照合

- 出典URL、発表・更新日時、初回取得日時、各版の取得日時と根拠、製品、CVE、対象版、修正版、公開予定、得点の推移を保存。初回同期は基準データとし、過去分を一斉に速報扱いしない。
- 照合順は **CVE完全一致 → 公式記事URL一致 → 同一製品・同じ公開予定日に一意の予告 → 製品・修正版一致**。記事識別用のURLフラグメントを残す。曖昧な候補は保留する。
- CVE不明の予告は仮の案件IDで採点する。公開時にCVEをひも付ける。異なるCVEの悪用実績や加点を混ぜない。同一修正の表示と初報のみ集約し、表示点は子の最高点とする。
- **検知時刻は、根拠が初めてそろった取得時刻**。後から届いた情報で初報を過去に移さない。取得失敗は欠測とし、直前の成功データを保持して最終成功時刻を表示する。

## 3. 採点規則

各取得後に再計算し、**成立した行の最高点**を使う。月例一括・一般啓発・他案件への言及は個別警告に含めない。

| 点 | 条件 |
|---:|---|
| 100 | KEV掲載 かつ（国内個別警告 または 認証不要で管理者権限取得） |
| 80 | JPCERT/CCの個別注意喚起 または IPAの個別「緊急」 |
| 75 | KEV掲載 かつ 認証不要でコード等を実行可能 かつ（同じCVEのCERT-EU個別警告 または 24時間条件） |
| 65 | KEV掲載 かつ（認証不要でコード等を実行可能 または 同じCVEのCERT-EU個別警告） |
| 60 | KEV掲載 かつ 24時間条件 |
| 55 | KEV掲載 または 取得対象のベンダーが実悪用を明記。悪用の可能性のみは除外 |
| 50 | CERT-EU個別警告 |
| 0〜70 | 公式・報道・SNSの計算結果（最大70点） |

**公式・報道・SNS**　`公式点 + min(30, 報道点 + SNS点)`。不成立は0点。

- 公式点はベンダーが対象をCriticalと明記したら40点。CVSS数値から換算しない。
- 報道点は記事公開時刻が直近6時間以内で、同じ案件を主題とした独立1社で15点、2社以上で30点。同一企業系列は1社。転載・月例一覧は除外。
- SNS点は直近60分に同一CVEに言及した異なる `author_id` が5以上で15点。利用不可は欠測・加点なし。検索件数は採点しない。

**24時間条件**　CVEの `cveMetadata.datePublished` とKEV初出の差の絶対値が24時間以内で、同一のCVSS v3系・v4ベクトルが基本値9.0以上かつ `AV:N/PR:N/UI:N` の3項目をすべて満たす。項目は個別に比較する。CNAの評価を優先し、欠落時のみCISA ADPの評価を使う。両方の情報が届く前は加点しない。KEV初出は稼働時は初回取得、過去検証ではミラーの追加コミット時刻とする。日付のみの `dateAdded` は使わない。

**KEVの文言判定**　追加時の `shortDescription` を小文字化し、「認証不要で管理者権限取得」は1行目と2行目の両方、「認証不要でコード等を実行可能」は1行目と3行目の両方に同一CVE内で一致した場合に成立する。以下は机上検証で使用した条件。本文の該当箇所を根拠として残す。

```text
認証不要    \b(?:unauthenticated|pre[- ]?auth(?:entication)?|without (?:authentication|credentials))\b
管理者権限  \b(?:(?:root|system|admin|administrator|administrative) (?:access|privileges?|rights?|permissions?|user|account|role)|as (?:root|system|administrator))\b
実行        \b(?:remote code execution|execute (?:arbitrary )?(?:os |operating system )?(?:commands?|code|scripts?))\b
```

## 4. HTMLと社内台帳

- PCの1画面に収める。上段は**100点の緊急、70〜99点の速報**を最も目立たせる。60〜69点は優先確認欄に即時表示。40〜59点は小さく日次欄へ、39点以下は通常非表示。件数超過時はページ切替で閲覧可能にする。
- 製品、得点と理由、検知時刻、影響先、修正版、出典を表示。カレンダーで公開予定と公開済みを区別し、日付選択で案件を絞る。
- 台帳はシステム名、重要度（高・中・低）、外部公開有無、使用製品・別名、版。**全製品を採点してから照合**し、得点は変えない。該当と版不明の「要確認」を優先。対象外・未登録は件数から一覧を開けるようにする。台帳なしでも全製品を表示する。
- 表示順は得点降順 → システム重要度降順 → 外部公開あり優先 → 検知時刻降順。
- 初めて70点以上になった時、100点への昇格時、重要予告の修正版公開時に各1回強調。同時成立は1回。重要予告は予定時刻の24時間後まで保持し、実際の公開は公式発表で確認する。再取得・再起動で重複させない。

## 5. 受入テスト

2026年9〜10月の机上検証を基に、当時取得可能だった情報を時系列で投入する。時刻は日本時間の試算。統括室の投稿内容・投稿時刻、製品固有の例外、速報件数の上限は判定に使わない。テストでは空の基準データを同期した後に以下の入力を与える。

| 入力 | 期待結果 |
|---|---|
| [Cisco CVE-2026-76461](https://github.com/cisagov/kev-data/commit/349e157aed0b72843c991efc0ec37854f81d6515) のKEV追加 9/15 07:17。認証不要とroot権限の明記 | **07:30に100点**。報道を待たない |
| [SiteGuard CVE-2026-106931](https://www.jpcert.or.jp/at/2026/at260032.html) の国内警告 10/14 14:18 | **14:30に80点**。後日KEV追加で同案件が100点 |
| [PHPの公式Critical予告](https://www.php.net/archive/2026.php#2026-10-20-1)と独立2社の記事 10/21 05:56・09:40 | **10:00に70点**。CVEなしで速報し、修正版公開時に1回再通知 |
| KEV単独、CERT-EU単独、同一CVEで両方 | 順に55、50、65点。いずれも速報なし |
| KEVが先に届き、後発CVEの評価が24時間条件を満たす | 55→60点。認証不要の実行も成立する場合は65→75点。24時間ちょうどは対象、1秒超過は対象外 |
| 公式Critical＋1社、転載を追加、独立2社目を追加（SNSなし） | 55→55→70点。報道だけなら最大30点 |
| 同一修正のNetScaler 2 CVE、修正対象が異なるCheck Point 2 CVE | 初報はそれぞれ1案件、2案件。CVE別の根拠は残る |
| 台帳未設定、版不明、取得先の障害、同一記事の再取得 | 全件採点、要確認表示、欠測表示、重複速報なし |

参考値は、統括室の個別初報3案件を維持し、同室が個別に扱わなかった実悪用72 CVEのうち速報10、優先確認14、日次確認48。速報を修正単位にまとめると統括室分を含め12案件。SNS加点は当時の履歴を復元できず0点とした。
