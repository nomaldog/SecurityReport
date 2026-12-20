"""Offline integration of the Google Trends feeds, journal and report."""

import json
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from email.utils import format_datetime
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from securityreport.__main__ import execute
from securityreport.collect import DownloadError
from securityreport.model import Fact, dt, stamp
from securityreport.report import build_report
from securityreport.storage import Store
from securityreport.trends import trend_view, update_trends

NOW = dt("2026-12-20T12:00:00+09:00")
DAY = timedelta(days=1)
SECOND = timedelta(seconds=1)
CVE = "CVE-2026-143945"
HEADER = "トレンド,検索ボリューム,発生日時,終了,トレンドの内訳,[探す] ページのリンク\n"
ENDED = "Node.js 脆弱性,2万+,2026年12月18日 12:00:00 UTC+9,2026年12月19日 12:00:00 UTC+9,,\n"


def rss(*entries):
    items = "".join(
        f"<item><title>{title}</title><pubDate>{format_datetime(start)}</pubDate>"
        "<approx_traffic>500+</approx_traffic></item>"
        for title, start in entries
    )
    return Mock(return_value=(f"<rss><channel>{items}</channel></rss>".encode(), {}))


class Trends(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.addCleanup(self.store.close)
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.csv = Path(folder.name) / "trends.csv"

    def test_seven_days_excludes_left_boundary_and_future_even_without_polling(self):
        cutoff = NOW - 7 * DAY
        get = rss(*[("通信障害", t) for t in (cutoff, cutoff + SECOND, NOW, NOW + SECOND)])
        state = update_trends(self.store, NOW, get=get)
        self.assertEqual({stamp(cutoff + SECOND), stamp(NOW)}, {i["start"] for i in state["items"]})
        view = trend_view(self.store, NOW + SECOND, [])
        self.assertEqual(stamp(cutoff + SECOND), view["from"])
        self.assertEqual([stamp(NOW)], [i["start"] for i in view["items"]])

    def test_csv_wins_same_spike_but_repeated_term_stays_separate(self):
        self.csv.write_text(HEADER + ENDED, encoding="utf-8")
        get = rss(("Ｎｏｄｅ.js脆弱性", NOW - 2 * DAY), ("Node.js 脆弱性", NOW - DAY))
        update_trends(self.store, NOW, self.csv, get=get)
        update_trends(self.store, NOW + SECOND, get=get, force=True)
        active, ended = trend_view(self.store, NOW + DAY, [])["items"]
        self.assertEqual(("csv", "2万+", 1440), (ended["source"], ended["volume"], ended["duration"]))
        self.assertTrue(ended["persistent"])
        self.assertEqual(stamp(NOW + SECOND), active["observed"])
        self.assertIsNone(active["duration"])
        self.assertFalse(active["persistent"])

    def test_bad_imports_retain_last_success_and_retry_recovers(self):
        self.csv.write_text(HEADER + ENDED, encoding="utf-8")
        get = rss(("サイバー攻撃", NOW))
        previous = update_trends(self.store, NOW, self.csv, get=get)
        self.csv.write_text(HEADER + ENDED.replace("2万+", "5万+") + "broken", encoding="utf-8")
        bad = Mock(side_effect=[DownloadError("HTTP 503"), (b"<rss>", {})])
        for tick in [1, 2]:
            state = update_trends(self.store, NOW + tick * SECOND, self.csv, get=bad, force=True)
            self.assertEqual(previous["items"], state["items"])
            for feed in ("rss", "csv"):
                self.assertTrue(state[feed]["error"])
                self.assertEqual(stamp(NOW), state[feed]["success"])
        self.csv.write_text(HEADER + ENDED, encoding="utf-8")
        later = NOW + 3 * SECOND
        recovered = update_trends(self.store, later, self.csv, get=get, retry=True)
        for feed in ("rss", "csv"):
            self.assertEqual("", recovered[feed]["error"])
            self.assertEqual(stamp(later), recovered[feed]["success"])

    def test_saved_ongoing_csv_has_no_estimated_duration(self):
        self.csv.write_text(HEADER + ENDED.replace("2026年12月19日 12:00:00 UTC+9", ""), encoding="utf-8")
        update_trends(self.store, NOW, self.csv, offline=True, get=self.fail)
        (item,) = trend_view(self.store, NOW + DAY, [])["items"]
        self.assertEqual(stamp(NOW), item["observed"])
        self.assertIsNone(item["duration"])
        self.assertFalse(item["persistent"])

    def test_command_inbox_offline_render_and_repeated_import(self):
        root = self.csv.parent
        inbox = root / "trends"
        inbox.mkdir()
        topic = inbox / "trending_JP_7d_20261220.csv"
        topic.write_text(HEADER + ENDED, encoding="utf-8-sig")
        (inbox / "inventory.csv").write_text("unrelated", encoding="utf8")
        options = SimpleNamespace(
            command="sync", data_dir=root, inventory=None, retry=False, force=False, trends_csv=None
        )
        with (
            patch("securityreport.__main__.datetime") as clock,
            patch("securityreport.__main__.Collector") as collector,
            patch(
                "securityreport.__main__.update_trends",
                side_effect=lambda *a, **kw: update_trends(*a, get=rss(("通信障害", NOW)), **kw),
            ),
            redirect_stdout(StringIO()),
        ):
            clock.now.return_value = NOW
            execute(options)
            clock.now.return_value = NOW + SECOND
            execute(options)
            options.command = "render"
            options.trends_csv = topic
            topic.write_text(HEADER + ENDED.replace("2万+", "5万+"), encoding="utf8")
            execute(options)
            options.trends_csv = None
            execute(options)
            self.assertEqual(2, collector.call_count)
        report = json.loads((root / "live/index.json").read_text(encoding="utf8"))
        self.assertEqual(2, report["schema"])
        self.assertEqual(["500+", "5万+"], [i["volume"] for i in report["trends"]["items"]])
        html = (root / "live/index.html").read_text(encoding="utf8")
        self.assertEqual(report, json.loads(html.split('id="data">')[1].split("</script>")[0]))

    def test_only_an_exact_cve_can_link_an_old_card_and_scores_do_not_change(self):
        fact = Fact("kev", "https://example.invalid/", "Node.js", ["Node.js"], CVE)
        self.store.ingest("kev", [fact], NOW - 10 * DAY, baseline=False)
        build_report(self.store, NOW)
        previous = self.store.histories()
        self.csv.write_text(HEADER + ENDED.replace(",,", f",関連記事で{CVE}にも言及,"), encoding="utf-8")
        update_trends(self.store, NOW, self.csv, get=rss((CVE, NOW)))
        after = build_report(self.store, NOW)
        exact, product = after["trends"]["items"]
        self.assertEqual([CVE], exact["links"])
        self.assertEqual([], product["links"])
        self.assertEqual(previous, self.store.histories())
        self.assertEqual(55, after["cards"][0]["score"])
        weekly = {"id": "current", "weekly": True, "products": ["Node.js"]}
        view = trend_view(self.store, NOW, [*after["cards"], weekly])
        self.assertEqual(["current"], view["items"][1]["links"])
