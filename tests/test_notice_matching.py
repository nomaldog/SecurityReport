import unittest

from securityreport.feeds import Entry, announced, parse_article, parse_php, product_pattern
from securityreport.matching import resolve
from securityreport.model import Fact, stamp
from securityreport.scoring import Observation

PUBLISHED = stamp("2026-12-17T10:24")
RELEASE = stamp("2026-12-17T23:00")


def article(source, text):
    row = Entry("https://example.org/" + source, "PHPの脆弱性対策", PUBLISHED)
    (fact,) = parse_article(source, row, f"<article>{text}</article>".encode(), product_pattern())
    return fact


def match(*facts):
    return resolve([Observation(f, PUBLISHED, PUBLISHED) for f in facts])


class NoticeMatchingTest(unittest.TestCase):
    def test_announcement_time_is_not_the_release_time(self):
        forest = article(
            "forest",
            "2026年12月17日 10:24 12月16日（協定世界時）、セキュリティリリースを行うと事前告知した。"
            "リリースは12月17日14時から14時30分（協定世界時、日本時間では同日23時から23時30分）"
            "に予定されている。12月31日にサポート終了予定。",
        )
        self.assertEqual(RELEASE, forest.planned)
        other = article("next", "12月17日に修正版を公開予定。現地時間12月16日、事前告知した。")
        self.assertEqual(stamp("2026-12-17"), other.planned)
        plan = Entry(
            "https://example.org/plan",
            "Upcoming PHP Security Release",
            PUBLISHED,
            content="Announced 16 December 2026. Scheduled for Thursday, 17 December 2026, "
            "between 14:00 and 14:30 UTC.",
            security=True,
        )
        (vendor,) = parse_php([plan])
        self.assertEqual(RELEASE, vendor.planned)
        cases, pending = match(forest, other, vendor)
        self.assertEqual(1, len(cases))
        self.assertFalse(pending)

    def test_ambiguous_dates_and_unrelated_deadlines(self):
        for text in (
            "12月16日、アップデートの公開に先がけて予告を行った。",
            "2026年12月31日にサポート終了予定。修正版を公開した。",
            "12月17日に修正版を公開予定。12月19日にアップデートを公開予定。",
            "2月30日に修正版を公開予定。",
            "Support ends on 31 December 2026. Please upgrade.",
        ):
            with self.subTest(text=text):
                self.assertEqual("", announced(text, PUBLISHED))
        self.assertEqual(
            stamp("2026-12-18T01:30"),
            announced("リリースは12月17日16時30分（UTC）に予定。", PUBLISHED),
        )

    def test_vendor_release_is_indexed_before_domestic_advisories(self):
        ipa = article(
            "ipa", "脆弱性を修正したPHP 8.2.37、8.3.38、8.4.29、8.5.14および8.6.1が公開されました。"
        )
        forest = article(
            "forest", "v8.6.1、v8.5.14、v8.4.29、v8.3.38、v8.2.37が公開。12月31日にサポート終了予定。"
        )
        other = article(
            "next", "「PHP 8.6.1」「同8.5.14」「同8.4.29」「同8.3.38」「同8.2.37」をリリースした。"
        )
        (vendor,) = parse_php(
            [
                Entry(
                    "https://example.org/release",
                    "PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1 Released!",
                    RELEASE,
                    security=True,
                ),
            ]
        )
        self.assertEqual(5, len(vendor.fixed))
        for report in (ipa, forest, other):
            self.assertCountEqual(vendor.fixed, report.fixed)
            self.assertFalse(report.planned)
            self.assertFalse(report.release)
        cases, pending = match(ipa, forest, other, vendor)
        self.assertFalse(pending)
        self.assertEqual(1, len(cases))
        self.assertIs(vendor, next(iter(cases.values())).release)
        prior = Fact("ipa", "https://example.org/past", "PHP", ["PHP"], "CVE-2026-10000")
        ipa.links = [prior.url, vendor.url]
        cases, pending = match(ipa, prior, vendor)
        self.assertFalse(pending)
        self.assertEqual([prior], cases[prior.cve].facts)
        self.assertEqual([vendor, ipa], next(case for case in cases.values() if case.release).facts)

    def test_partial_or_ambiguous_overlap_does_not_select_a_cve(self):
        news = article("forest", "v8.6.1、v8.5.14が公開。")
        a = Fact("php", "https://example.org/a", "PHP", ["PHP"], "CVE-2026-10001", fixed=["8.6.1"])
        b = Fact("php", "https://example.org/b", "PHP", ["PHP"], "CVE-2026-10002", fixed=news.fixed)
        for cases in ([a], [a, b]):
            _, pending = match(news, *cases)
            self.assertEqual([news], [item.fact for item in pending])
        self.assertFalse(article("ipa", "PHP 8.2.37、8.3.38が公開予定。").fixed)
