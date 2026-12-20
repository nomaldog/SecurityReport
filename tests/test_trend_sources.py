"""Offline examples of the two Google Trends Japan export formats."""

import unittest

from securityreport.trend_sources import parse_csv, parse_rss

HEADER = '"トレンド","検索ボリューム","発生日時","終了","トレンドの内訳","[探す] ページのリンク"\r\n'
ONGOING = '"東芝","2,000+","2026年12月18日 21:40:00 UTC+9",,"東芝","./explore?q=東芝&geo=JP&hl=ja"\r\n'
ENDED = (
    '"php","2万+","2026年12月17日 8:40:00 UTC+9","2026年12月18日 18:40:00 UTC+9",'
    '"php,cve-2026-151113,cve-2026-128988","./explore?q=php&geo=JP&hl=ja"\r\n'
)
RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:ht="https://trends.google.com/trending/rss">
  <channel>
    <item>
      <title>A &amp; B</title><ht:approx_traffic>20,000+</ht:approx_traffic>
      <pubDate>Fri, 18 Dec 2026 15:30:00 +0000</pubDate>
      <link>https://example.invalid/</link>
      <ht:news_item>
        <ht:news_item_title><![CDATA[最初の記事]]></ht:news_item_title>
        <ht:news_item_snippet>記事の本文</ht:news_item_snippet>
      </ht:news_item>
      <ht:news_item><ht:news_item_title> 続報 </ht:news_item_title></ht:news_item>
    </item>
    <item>
      <title>サッカー</title><ht:approx_traffic>500+</ht:approx_traffic>
      <pubDate>Fri, 18 Dec 2026 07:00:00 +0900</pubDate>
    </item>
  </channel>
</rss>"""


class TrendSources(unittest.TestCase):
    def test_japanese_csv(self):
        ongoing, ended = parse_csv((HEADER + ONGOING + ENDED).encode("utf-8-sig"))
        self.assertEqual(ongoing["end"], "")
        self.assertEqual(ongoing["volume"], "2,000+")
        self.assertEqual(
            ended,
            {
                "title": "php",
                "volume": "2万+",
                "start": "2026-12-17T08:40:00+09:00",
                "end": "2026-12-18T18:40:00+09:00",
                "url": "https://trends.google.com/trends/explore?q=php&geo=JP&hl=ja",
                "related": ["php", "cve-2026-151113", "cve-2026-128988"],
            },
        )

    def test_csv_untrusted_link_is_rebuilt(self):
        row = parse_csv((HEADER + ONGOING.replace("./explore", "//example.invalid/")).encode())[0]
        self.assertEqual(
            row["url"], "https://trends.google.com/trends/explore?q=%E6%9D%B1%E8%8A%9D&geo=JP&hl=ja"
        )

    def test_invalid_csv_fails_whole_import(self):
        for data in [
            b"",
            b"\xff",
            HEADER.encode(),
            (HEADER + ONGOING + '"invalid').encode(),
            (HEADER + ONGOING + "php,500+").encode(),
            (HEADER + ENDED.replace("UTC+9", "UTC+8")).encode(),
            (HEADER + ENDED.replace("18日", "16日")).encode(),
            (HEADER + ONGOING.replace("2,000+", "")).encode(),
        ]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_csv(data)

    def test_rss_returns_all_topics_and_only_news_titles_as_related(self):
        first, second = parse_rss(RSS.encode())
        self.assertEqual(
            first,
            {
                "title": "A & B",
                "volume": "20,000+",
                "start": "2026-12-19T00:30:00+09:00",
                "end": "",
                "url": "https://trends.google.com/trends/explore?q=A%20%26%20B&geo=JP&hl=ja",
                "related": ["最初の記事", "続報"],
            },
        )
        self.assertEqual(second["title"], "サッカー")
        self.assertEqual(second["related"], [])
        self.assertEqual(second["start"], "2026-12-18T07:00:00+09:00")

    def test_invalid_rss_fails_whole_import(self):
        for data in [
            "<rss>",
            "<html/>",
            "<rss><channel/></rss>",
            "<!DOCTYPE rss>" + RSS[RSS.index("<rss") :],
            RSS.replace("500+", ""),
            RSS.replace("サッカー", ""),
            RSS.replace(" +0900", ""),
            RSS.replace("07:00:00", "bad"),
        ]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                parse_rss(data.encode())
