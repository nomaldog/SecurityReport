import unittest
from dataclasses import replace
from datetime import timedelta

from securityreport.model import Fact, dt, stamp
from securityreport.report import build_report
from securityreport.storage import Store

START = dt("2026-12-20T12:00")
STEP = timedelta(minutes=15)
CVE = "CVE-2099-12345"
ALERT = Fact(
    "jpcert",
    "https://example.invalid/at",
    "PHP",
    ["PHP"],
    CVE,
    published=stamp("2023-01-01"),
    warning=True,
    body_hash="v1",
)


class ReportChanges(unittest.TestCase):
    def setUp(self):
        self.db = Store()
        self.addCleanup(self.db.close)

    def batch(self, tick, *facts, baseline=False):
        now = START + STEP * tick
        for f in facts:
            self.db.ingest(f.source, [f], now, baseline=baseline)
        return build_report(self.db, now)

    def test_previous_sync_and_offline_render_ignore_reads_and_secondary_sources(self):
        first = self.batch(0, ALERT, baseline=True)
        self.assertEqual("", first["previousAt"])
        self.assertEqual([], first["cards"][0]["changes"])
        second = self.batch(1, ALERT, replace(ALERT, source="next"), replace(ALERT, source="x"))
        self.assertEqual(stamp(START), second["previousAt"])
        self.assertEqual([], second["cards"][0]["changes"])
        writes = self.db.db.total_changes
        offline = build_report(self.db, START + STEP * 2, save=False)
        self.assertEqual(stamp(START), offline["previousAt"])
        self.assertEqual(writes, self.db.db.total_changes)
        self.assertEqual(stamp(START + STEP), self.batch(3)["previousAt"])

    def test_revisions_do_not_relabel_an_initial_record_as_new(self):
        self.batch(0, ALERT, baseline=True)
        self.assertFalse(self.batch(1, replace(ALERT, affected=["new parser"]))["cards"][0]["changes"])
        self.batch(2, replace(ALERT, body_hash="v2"))
        self.batch(3, replace(ALERT, body_hash="v3"))
        (card,) = self.batch(4)["cards"]
        self.assertEqual(
            [{"at": stamp(START + STEP * t), "kind": "更新"} for t in (3, 2)],
            card["changes"],
        )

    def test_same_second_refresh_keeps_the_prior_cutoff_and_detects_late_versions_once(self):
        self.batch(0, ALERT, baseline=True)
        at = stamp(START + STEP)
        first = self.batch(1, replace(ALERT, body_hash="v2"))
        again = self.batch(1)
        self.assertEqual(first["previousAt"], again["previousAt"])
        self.assertEqual(first["cards"][0]["changes"], again["cards"][0]["changes"])
        self.batch(1, Fact("kev", "https://example.invalid/kev", "PHP", ["PHP"], CVE))
        result = self.batch(1)
        self.assertEqual(stamp(START), result["previousAt"])
        self.assertCountEqual(
            [{"at": at, "kind": k} for k in ("更新", "悪用確認", "重要度上昇")],
            result["cards"][0]["changes"],
        )

    def test_existing_journal_does_not_replay_old_rows_after_upgrade(self):
        self.db.ingest("jpcert", [ALERT], START, baseline=False)
        self.db.put("as_of", stamp(START))
        old = build_report(self.db, START, save=False)
        self.assertEqual("", old["previousAt"])
        self.assertFalse(old["cards"][0]["changes"])
        run = self.batch(1)
        self.assertEqual(stamp(START), run["previousAt"])
        self.assertFalse(run["cards"][0]["changes"])

    def test_initial_article_revised_in_the_same_second_does_not_become_new(self):
        self.db.ingest("jpcert", [ALERT], START)
        self.batch(0)
        self.db.ingest("jpcert", [replace(ALERT, body_hash="real edit")], START)
        (card,) = self.batch(0)["cards"]
        self.assertEqual([{"at": stamp(START), "kind": "更新"}], card["changes"])

    def test_unconfirmed_fix_is_not_a_release(self):
        self.batch(0, ALERT)
        future = stamp(START + STEP * 3)
        for tick, fact in enumerate(
            (
                replace(ALERT, source="ipa", fixed=["8.4.8"]),
                replace(ALERT, source="php", planned=future, critical=True, fixed=["8.4.8"]),
                replace(ALERT, source="node", published=stamp(START + STEP * 4), release=True),
            ),
            1,
        ):
            (card,) = self.batch(tick, fact)["cards"]
            self.assertNotIn("修正版公開", [c["kind"] for c in card["changes"]])

    def test_observed_time_not_publication_and_expiry_at_168_hours(self):
        report = self.batch(0, ALERT)
        self.assertEqual([{"at": stamp(START), "kind": "新規"}], report["cards"][0]["changes"])
        kev = Fact("kev", "https://example.invalid/kev", "PHP", ["PHP"], CVE)
        self.batch(1, kev)
        self.batch(2, kev)
        offline = build_report(self.db, START + timedelta(days=7), save=False)
        (card,) = offline["cards"]
        self.assertCountEqual(
            [{"at": stamp(START + STEP), "kind": k} for k in ("悪用確認", "重要度上昇")],
            card["changes"],
        )
        self.assertEqual(100, card["score"])
        self.assertEqual([], self.batch(7 * 96 + 1)["cards"][0]["changes"])

    def test_notice_followed_by_release_and_confirmed_exploitation(self):
        plan = Fact(
            "php",
            "https://example.invalid/plan",
            "PHP",
            ["PHP"],
            planned=stamp(START + STEP),
            critical=True,
        )
        release = Fact(
            "php",
            "https://example.invalid/release",
            "PHP",
            ["PHP"],
            CVE,
            published=stamp(START + STEP),
            fixed=["8.4.8"],
            release=True,
            critical=True,
            links=[plan.url],
        )
        self.batch(0, plan)
        self.batch(1, release)
        exploited = replace(release, exploited=True)
        self.batch(2, exploited)
        (card,) = self.batch(3, replace(exploited, title="Revision"))["cards"]
        self.assertCountEqual(
            [
                {"at": stamp(START + tick * STEP), "kind": kind}
                for tick, kind in (
                    (0, "新規"),
                    (1, "修正版公開"),
                    (2, "悪用確認"),
                    (2, "重要度上昇"),
                    (3, "更新"),
                )
            ],
            card["changes"],
        )
