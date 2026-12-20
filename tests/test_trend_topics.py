import unittest

from securityreport.trend_topics import case_links, classify


class TrendTopics(unittest.TestCase):
    def test_jp_technology_queries(self):
        for title, related, expected in [
            ("php 脆弱性", [], "脆弱性"),
            ("php", ["php", "cve-2026-151113", "cve-2026-128988"], "脆弱性"),
            ("cve-2026-105519", ["iis"], "脆弱性"),
            ("cve-2026-143945", [], "脆弱性"),
            ("メルカリ 個人 情報 漏洩", [], "インシデント"),
            ("トレンドマイクロ", ["トレンドマイクロ 情報 漏洩"], "インシデント"),
            ("不正 アクセス", [], "インシデント"),
            ("サイバー攻撃", [], "インシデント"),
            ("ドコモ 通信障害", [], "障害"),
            ("azure 障害", [], "障害"),
            ("サービス 障害", [], "障害"),
        ]:
            with self.subTest(title):
                self.assertEqual(expected, classify(title, related))

    def test_general_terms_and_news_context_do_not_trigger(self):
        for title in ["障害", "障害 年金", "発達 障害", "通信", "セキュリティ", "php", "東芝", "トレンド"]:
            with self.subTest(title):
                news = [
                    title + "、他社で発生した情報漏洩を解説",
                    "通信障害の原因",
                    "記事でCVE-2026-143945に言及",
                ]
                self.assertEqual("", classify(title, news))

    def test_explicit_ids_win_even_in_grouped_cards(self):
        cards = [
            {"id": "fix:1", "details": [{"id": "CVE-2026-151113"}, {"id": "CVE-2026-128988"}]},
            {"id": "CVE-2026-143945", "products": ["PHP"]},
        ]
        self.assertEqual(["fix:1"], case_links("php", ["cve-2026-151113", "cve-2026-128988"], cards))
        self.assertEqual(
            ["CVE-2026-143945"], case_links("ＣＶＥ－２０２６－１４３９４５", ["cve-2026-151113"], cards)
        )
        self.assertEqual([], case_links("PHP 脆弱性", ["CVE-2026-1439450"], cards))

    def test_product_requires_a_unique_whole_name_and_vulnerability_context(self):
        cards = [{"id": "a", "products": ["Node.js", "PHP", "Example Server"]}]
        self.assertEqual(["a"], case_links("NodeJS の脆弱性", [], cards))
        self.assertEqual([], case_links("Example 脆弱性", [], cards))
        self.assertEqual([], case_links("Node.js 障害", [], cards))
        self.assertEqual([], case_links("Node.js", [], cards))
        cards.append({"id": "b", "products": ["PHP"]})
        self.assertEqual([], case_links("php 脆弱性", [], cards))
