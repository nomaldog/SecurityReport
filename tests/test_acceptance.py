"""Chronological examples from DESIGN.md, evaluated without network access."""

import unittest
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from securityreport.inventory import Asset, version_status
from securityreport.model import SOURCES, Fact, dt, stamp
from securityreport.report import build_report, render
from securityreport.storage import Store

NOW = dt("2026-10-21T10:00:00+09:00")
ONE = "CVE-2099-10001"
TWO = "CVE-2099-10002"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def fact(source, cve=ONE, name="Example Server", **kwargs):
    url = kwargs.pop("url", "https://example.invalid/" + source + "/" + cve)
    return Fact(source, url, name, [name], cve, **kwargs)


def metric(score=9, vector=VECTOR):
    return dict(score=score, vector=vector, provider="CNA")


class Acceptance(unittest.TestCase):
    legacy = False

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "history.sqlite3"
        self.db = Store(self.path)
        self.addCleanup(lambda: self.db.close())
        for source in SOURCES:
            self.db.ingest(source, [], dt("2026-09-01"))
        self.assets = []

    def run_batch(self, *facts, now=NOW):
        with self.db.db:
            for src in {f.source for f in facts}:
                self.db.ingest(src, [f for f in facts if f.source == src], now)
            self.report = build_report(self.db, now, self.assets, legacy=self.legacy)
        return self.report["cards"]

    def signals(self):
        return [tuple(r) for r in self.db.db.execute("SELECT kind,points FROM signals ORDER BY id")]

    def test_cisco_direct_to_100_at_next_slot(self):
        kev = fact(
            "kev",
            "CVE-2026-76461",
            "Cisco Secure Email",
            added=stamp("2026-09-15T07:17"),
            evidence="Unauthenticated user gains root privileges.",
        )
        t = dt("2026-09-15T07:30")
        (card,) = self.run_batch(kev, now=t)
        self.assertEqual((100, stamp(t)), (card["score"], card["detected"]))
        self.assertEqual(["unauthenticated", "root privileges"], card["details"][0]["proof"])
        self.run_batch(kev, now=t + timedelta(minutes=15))
        self.assertEqual([("緊急", 100)], self.signals())

    def test_siteguard_promotes_once_and_survives_restart(self):
        jp = fact(
            "jpcert", "CVE-2026-106931", "SiteGuard", warning=True, published=stamp("2026-10-14T14:18")
        )
        start = dt("2026-10-14T14:30")
        (a,) = self.run_batch(jp, now=start)
        self.assertEqual((80, stamp(start)), (a["score"], a["detected"]))
        (b,) = self.run_batch(fact("kev", jp.cve, "SiteGuard"))
        self.assertEqual((100, stamp(start)), (b["score"], b["detected"]))
        self.db.close()
        self.db = Store(self.path)
        self.run_batch(jp, now=NOW + timedelta(minutes=15))
        self.assertEqual([("速報", 80), ("緊急", 100)], self.signals())
        self.assertEqual(2, len(self.db.histories()[jp.cve]))

    def test_legacy_php_advance_notice_without_cve_and_confirmed_release(self):
        self.legacy = True
        url = "https://www.php.net/archive/2026.php#2026-10-20-1"
        plan = fact("php", "", "PHP", url=url, critical=True, planned=stamp("2026-10-21T23:00"))
        a = fact("forest", "", "PHP", links=[url], published=stamp("2026-10-21T05:56"))
        b = fact("next", "", "PHP", links=[url], published=stamp("2026-10-21T09:40"))
        (early,) = self.run_batch(plan, a, now=dt("2026-10-21T06:00"))
        self.assertEqual(55, early["score"])
        (first,) = self.run_batch(b)
        self.assertTrue(first["id"].startswith("notice:"))
        self.assertEqual((70, stamp(NOW)), (first["score"], first["detected"]))
        (held,) = self.run_batch(now=dt("2026-10-21T23:15"))
        self.assertEqual((70, ""), (held["score"], held["released"]))
        release = fact(
            "php",
            ONE,
            "PHP",
            release=True,
            fixed=["8.3.1"],
            links=[url],
            published=stamp("2026-10-21T23:05"),
        )
        (released,) = self.run_batch(release, now=dt("2026-10-21T23:30"))
        self.assertEqual("修正版公開", released["highlight"])
        self.assertEqual((ONE, first["id"]), tuple(d["id"] for d in released["details"]))
        self.assertEqual(stamp(NOW), released["detected"])
        self.run_batch(release, now=dt("2026-10-21T23:45"))
        self.assertEqual(["速報", "修正版公開"], [k for k, _ in self.signals()])

    def test_plan_expires_without_confirmation(self):
        plan = fact("php", "", "PHP", critical=True, planned=stamp(NOW))
        news = [
            fact(src, "", "PHP", published=stamp(NOW), planned=stamp(NOW)) for src in ["ascii", "forest"]
        ]
        self.run_batch(plan, *news)
        (card,) = self.run_batch(now=NOW + timedelta(hours=24))
        self.assertEqual(70, card["score"])
        (card,) = self.run_batch(now=NOW + timedelta(hours=24, seconds=1))
        self.assertEqual(40, card["score"])
        self.assertFalse(card["released"])
        self.assertFalse(card["planned"])
        self.assertEqual([("速報", 70)], self.signals())

    def test_same_url_publishes_release_without_cve(self):
        url = "https://example.invalid/vendor#entry"
        plan = fact("node", "", "Node.js", url=url, critical=True, planned=stamp(NOW))
        news = [fact(s, "", "Node.js", published=stamp(NOW), links=[url]) for s in ["ascii", "next"]]
        self.run_batch(plan, *news)
        new = fact("node", "", "Node.js", url=url, release=True, fixed=["24.1.2"], published=stamp(NOW))
        (result,) = self.run_batch(new, now=NOW + timedelta(minutes=15))
        self.assertEqual("修正版公開", result["highlight"])
        self.assertEqual(stamp(NOW), result["released"])
        self.run_batch(new, now=NOW + timedelta(minutes=30))
        self.assertEqual(["速報", "修正版公開"], [k for k, _ in self.signals()])

    def test_release_siblings_share_one_prior_notice_and_one_event(self):
        plan = fact("php", "", "PHP", critical=True, planned=stamp(NOW))
        news = [fact(s, "", "PHP", published=stamp(NOW), links=[plan.url]) for s in ["ascii", "next"]]
        self.run_batch(plan, *news)
        releases = [
            fact(
                "php",
                k,
                "PHP",
                url="https://example.invalid/php#release",
                release=True,
                critical=True,
                published=stamp(NOW),
                fixed=["8.4.2", "8.3.4"],
            )
            for k in (ONE, TWO)
        ]
        (card,) = self.run_batch(*releases, now=NOW + timedelta(hours=8))
        self.assertEqual(["速報", "修正版公開"], [k for k, _ in self.signals()])
        self.assertEqual(40, card["score"])
        self.assertEqual(3, len(card["details"]))
        self.assertEqual("修正版公開", card["highlight"])

    def test_initial_decision_uses_acquisition_not_render_time(self):
        self.db.ingest("jpcert", [fact("jpcert", warning=True)], NOW)
        (card,) = self.run_batch(now=NOW + timedelta(minutes=2))
        self.assertEqual(stamp(NOW), card["detected"])
        self.assertEqual(stamp(NOW), card["highlight_at"])

    def test_vendor_exploitation_distinct_from_critical(self):
        first, second = self.run_batch(fact("msrc", exploited=True), fact("msrc", TWO, critical=True))
        self.assertEqual([55, 40], [first["score"], second["score"]])
        self.assertFalse(self.signals())

    def test_kev_and_eu_are_scored_per_cve(self):
        a, b = self.run_batch(fact("kev"), fact("eu", TWO, warning=True))
        self.assertEqual([55, 50], [a["score"], b["score"]])
        a, b = self.run_batch(fact("eu", warning=True))
        self.assertEqual([65, 50], [a["score"], b["score"]])
        self.assertFalse(self.signals())

    def test_late_record_24h_exact_no_backdating(self):
        cards = self.run_batch(fact("kev"), fact("kev", TWO, evidence="Pre-auth remote code execution"))
        self.assertEqual([65, 55], [c["score"] for c in cards])
        late = NOW + timedelta(hours=24)
        cards = self.run_batch(
            *(fact("cve", k, published=stamp(late), metrics=[metric()]) for k in (ONE, TWO)), now=late
        )
        self.assertEqual([75, 60], [c["score"] for c in cards])
        self.assertEqual(stamp(late), cards[0]["detected"])
        card = self.run_batch(
            fact("cve", TWO, published=stamp(late + timedelta(seconds=1)), metrics=[metric()]),
            now=late + timedelta(minutes=15),
        )[0]
        self.assertEqual(65, card["score"])

    def test_vector_fields_cannot_be_combined(self):
        bad = [
            metric(8.9),
            metric(9.9, VECTOR.replace("AV:N", "AV:L")),
            metric(10, VECTOR.replace("PR:N", "MPR:N")),
        ]
        (card,) = self.run_batch(fact("kev"), fact("cve", metrics=bad, published=stamp(NOW)))
        self.assertEqual(55, card["score"])
        (card,) = self.run_batch(
            fact("cve", metrics=[metric(9.1, "CVSS:4.0/AV:N/PR:N/UI:N")], published=stamp(NOW))
        )
        self.assertEqual(60, card["score"])

    def test_historical_commit_time_and_original_description_only(self):
        old = stamp(NOW - timedelta(days=4))
        self.run_batch(fact("kev", added=old, evidence="New report"))
        (card,) = self.run_batch(
            fact("kev", evidence="unauthenticated root access"),
            fact("cve", metrics=[metric()], published=old),
        )
        self.assertEqual(60, card["score"])
        self.assertEqual(3, self.db.db.execute("SELECT count(*) FROM versions").fetchone()[0])

    def test_legacy_independent_media_cap_and_expiration(self):
        self.legacy = True
        vendor = fact("php", critical=True)
        story = fact("ascii", published=stamp(NOW), company="Group A")
        copy = fact("forest", published=stamp(NOW), reprint=True)
        same = fact("bleeping", published=stamp(NOW), company="Group A")
        second = fact("next", published=stamp(NOW), company="Group B")
        self.assertEqual(55, self.run_batch(vendor, story)[0]["score"])
        self.assertEqual(55, self.run_batch(copy, same)[0]["score"])
        self.assertEqual(70, self.run_batch(second)[0]["score"])
        self.assertEqual(70, self.run_batch(now=NOW + timedelta(hours=6))[0]["score"])
        self.assertEqual(40, self.run_batch(now=NOW + timedelta(hours=6, seconds=1))[0]["score"])
        self.assertEqual([55, 70, 40], [h["points"] for h in self.db.histories()[ONE]])

    def test_legacy_media_alone_is_hidden(self):
        self.legacy = True
        self.assertFalse(
            self.run_batch(*(fact(s, published=stamp(NOW)) for s in ["next", "ascii", "forest"]))
        )
        self.assertEqual(30, self.db.histories()[ONE][-1]["points"])

    def test_legacy_social_exact_authors_and_feed_outage(self):
        self.legacy = True
        people = {str(i): stamp(NOW - timedelta(minutes=60)) for i in range(5)}
        (card,) = self.run_batch(
            fact("php", critical=True), fact("x", authors=people), fact("ascii", published=stamp(NOW))
        )
        self.assertEqual(70, card["score"])
        self.db.fail("x", NOW, "HTTP 503")
        self.assertEqual(55, self.run_batch()[0]["score"])
        self.assertEqual(stamp(NOW), self.report["feeds"]["x"]["success"])
        self.db.ingest("x", [], NOW)
        self.assertEqual(55, self.run_batch(now=NOW + timedelta(seconds=1))[0]["score"])

    def test_same_fix_one_alert_different_fixes_two(self):
        cases = [
            fact("jpcert", f"CVE-2099-{10000 + n}", name, warning=True, fixed=[version])
            for n, (name, version) in enumerate(
                [
                    ("NetScaler", "1.3"),
                    ("Citrix ADC", "1.3"),
                    ("Check Point", "1.2"),
                    ("Check Point", "1.4"),
                ]
            )
        ]
        cards = self.run_batch(*cases)
        self.assertEqual([1, 1, 2], sorted(len(c["details"]) for c in cards))
        self.assertEqual(3, len(self.signals()))
        updated = self.run_batch(fact("kev", cases[0].cve, "NetScaler"))
        self.assertEqual([100, 80], [d["score"] for d in updated[0]["details"]])
        self.assertEqual(4, len(self.signals()))

    def test_inventory_impact_alias_and_order(self):
        item = fact("jpcert", name="NetScaler", warning=True, affected=[">=1,<2"])
        other = fact("jpcert", TWO, warning=True)
        self.assertEqual("台帳なし", self.run_batch(item, other)[0]["scope"])
        self.assets = [
            Asset("業務", "中", False, "Citrix ADC", version="1.2"),
            Asset("検証", "高", True, "社内名", "NetScaler"),
        ]
        a, b = self.run_batch()
        self.assertEqual(["要確認", "該当"], [x["status"] for x in a["systems"]])
        self.assertEqual(("未登録", 80), (b["scope"], b["score"]))
        self.assertEqual("対象外", version_status("2.0", item.affected))
        self.assertEqual("要確認", version_status("vNext", item.affected))
        self.assertEqual("要確認", version_status("3", ["product build 1"]))

    def test_legacy_ambiguous_hold_and_matching_fragment(self):
        self.legacy = True
        first = fact(
            "php", "", "PHP", critical=True, url="https://example.invalid/php#a", planned=stamp(NOW)
        )
        second = fact(
            "php", "", "PHP", critical=True, url="https://example.invalid/php#b", planned=stamp(NOW)
        )
        news = fact("next", "", "PHP", published=stamp(NOW), planned=stamp(NOW))
        self.run_batch(first, second, news)
        self.assertEqual(1, len(self.report["pending"]))
        news.links = [second.url]
        self.assertEqual([55, 40], [c["score"] for c in self.run_batch(news)])
        self.assertFalse(self.report["pending"])

    def test_baseline_and_failed_source_preserve_evidence(self):
        kev = fact("kev", evidence="Unauthenticated root access")
        self.db.ingest("kev", [kev], NOW, baseline=True)
        self.assertTrue(self.run_batch()[0]["baseline"])
        self.db.fail("kev", NOW + timedelta(minutes=15), "HTTP 503")
        self.assertEqual(100, self.run_batch()[0]["score"])
        self.assertFalse(self.signals())
        self.assertEqual(stamp(NOW), self.report["feeds"]["kev"]["success"])
        # A metadata revision must not light up a baseline-only threshold.
        kev.title = "Revised"
        self.assertFalse(self.run_batch(kev)[0]["highlight"])
        self.assertFalse(self.signals())

    def test_static_data_is_escaped(self):
        data = "</script><b>untrusted</b>"
        self.run_batch(fact("jpcert", name=data, warning=True))
        target = self.path.parent / "index.html"
        render(self.report, target)
        output = target.read_text(encoding="utf8")
        self.assertNotIn(data, output)
        self.assertIn(r"\u003c/script\u003e", output)

    def test_critical_schedule_and_publication_need_no_media(self):
        plan = fact("php", "", "PHP", planned=stamp(NOW + timedelta(hours=1)), critical=True)
        (card,) = self.run_batch(plan)
        self.assertEqual((70, "速報"), (card["score"], card["highlight"]))
        release = fact(
            "php",
            ONE,
            "PHP",
            release=True,
            critical=True,
            links=[plan.url],
            published=plan.planned,
            fixed=["1.2.3"],
        )
        (published,) = self.run_batch(release, now=NOW + timedelta(hours=1))
        self.assertEqual((40, 70, True), (published["score"], published["weekPeak"], published["followup"]))
        later = NOW + timedelta(days=14)
        (urgent,) = self.run_batch(fact("jpcert", warning=True), fact("kev"), now=later)
        self.assertEqual(("緊急", stamp(later)), (urgent["highlight"], urgent["highlight_at"]))
        self.assertEqual([("速報", 70), ("修正版公開", 40), ("緊急", 100)], self.signals())

    def test_new_media_cannot_promote_or_refresh_an_old_vulnerability(self):
        old = NOW - timedelta(days=9)
        self.db.ingest("msrc", [fact("msrc", critical=True, published=stamp(old))], NOW, baseline=True)
        people = {str(i): stamp(NOW) for i in range(8)}
        (card,) = self.run_batch(
            fact("ascii", published=stamp(NOW)),
            fact("next", published=stamp(NOW)),
            fact("x", authors=people),
        )
        self.assertEqual((40, False, True), (card["score"], card["weekly"], card["baseline"]))
        self.assertFalse(self.signals())

    def test_recent_baseline_uses_publication_then_real_revision(self):
        initial = NOW - timedelta(days=7)
        warning = fact("jpcert", warning=True, published=stamp(initial), body_hash="original")
        self.db.ingest("jpcert", [warning], initial, baseline=True)
        self.assertTrue(self.run_batch(now=NOW - timedelta(seconds=1))[0]["weekly"])
        warning.title = "reparsed metadata"
        self.assertFalse(self.run_batch(warning)[0]["weekly"])
        warning.body_hash = "revised"
        (card,) = self.run_batch(warning)
        self.assertTrue(card["weekly"])
        self.assertEqual(stamp(NOW), card["activeAt"])
        self.assertEqual("更新", card["activeKind"])
        self.assertFalse(self.signals())
        self.assertFalse(self.run_batch(now=NOW + timedelta(days=7))[0]["weekly"])

    def test_keep_retracted_warning_for_seven_days_without_inventing_an_alert(self):
        self.run_batch(fact("jpcert", warning=True))
        (card,) = self.run_batch(fact("jpcert", warning=False), now=NOW + timedelta(days=1))
        self.assertEqual((0, 80, True), (card["score"], card["weekPeak"], card["weekly"]))
        self.assertFalse(self.run_batch(now=NOW + timedelta(days=7)))
        self.assertEqual([("速報", 80)], self.signals())

    def test_unique_article_reference_works_without_a_score_bonus(self):
        one = fact("php", "", "PHP", critical=True, url="https://example.invalid/php#a", planned=stamp(NOW))
        two = fact("php", "", "PHP", critical=True, url="https://example.invalid/php#b", planned=stamp(NOW))
        story = fact("next", "", "PHP", published=stamp(NOW), planned=stamp(NOW))
        self.run_batch(one, two, story)
        self.assertEqual(1, len(self.report["pending"]))
        story.links = [two.url]
        paired = self.run_batch(story)
        self.assertEqual([70, 70], [c["score"] for c in paired])
        self.assertFalse(self.report["pending"])
        self.assertEqual([1, 2], sorted(len(c["details"][0]["sources"]) for c in paired))
