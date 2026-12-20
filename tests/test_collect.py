"""Offline wire-format fixtures for the individual public sources."""

import json
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO

from securityreport.__main__ import next_slot
from securityreport.collect import Collector, DownloadError, article_url, due
from securityreport.feeds import (
    URLS,
    Entry,
    feed_entries,
    ipa_entries,
    parse_article,
    parse_node,
    parse_php,
    product_pattern,
)
from securityreport.inventory import Asset, impact
from securityreport.model import SOURCES, dt, stamp
from securityreport.records import CVE_API, KEV, MSRC, parse_cve, parse_kev, parse_msrc, x_posts, x_query
from securityreport.report import build_report
from securityreport.storage import Store

NOW = dt("2026-10-21T10:00:00+09:00")
CVE = "CVE-2099-10001"
OTHER = "CVE-2099-10002"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
METRIC = {"cvssV3_1": {"baseScore": 9.8, "vectorString": VECTOR}}


def catalog(cve, name="Example Server"):
    return {"cveID": cve, "product": name, "shortDescription": "Example", "dateAdded": "2020-01-01"}


def record():
    return {
        "cveMetadata": {"cveId": CVE, "datePublished": stamp(NOW)},
        "containers": {
            "cna": {"metrics": []},
            "adp": [
                {"providerMetadata": {"shortName": "OTHER"}, "metrics": [METRIC]},
                {"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [METRIC]},
            ],
        },
    }


def microsoft():
    return {
        "ProductTree": {
            "FullProductName": [
                {"ProductID": "1", "Value": "Example Server"},
                {"ProductID": "2", "Value": "Windows 11"},
            ]
        },
        "Vulnerability": [
            {
                "CVE": CVE,
                "Title": {},
                "ProductStatuses": [{"Type": 3, "ProductID": ["1", "2"]}],
                "Threats": [
                    {"Description": {"Value": "Critical"}, "Type": 3, "ProductID": ["2"]},
                    {"Description": {"Value": "Exploited:No;Exploitation More Likely"}, "Type": 1},
                ],
                "Remediations": [{"Type": 2, "ProductID": ["1"], "FixedBuild": "3.1.1"}],
            }
        ],
    }


class Parsing(unittest.TestCase):
    def test_kev_integrity_and_client_filter(self):
        content = {"count": 2, "vulnerabilities": [catalog(OTHER, "iOS"), catalog(CVE)]}
        self.assertEqual([CVE], list(parse_kev(content)))
        content["count"] = 3
        with self.assertRaises(ValueError):
            parse_kev(content)

    def test_cna_priority_then_cisa(self):
        r = record()
        self.assertEqual(["CISA ADP"], [m["provider"] for m in parse_cve(r, CVE).metrics])
        r["containers"]["cna"]["metrics"] = [{"cvssV3_1": {"baseScore": 5, "vectorString": VECTOR}}]
        self.assertEqual([5], [m["score"] for m in parse_cve(r, CVE).metrics])
        r["cveMetadata"]["state"] = "RESERVED"
        self.assertFalse(parse_cve(r, CVE).published)

    def test_microsoft_threats_for_affected_servers_only(self):
        doc = {"ID": "2099-Jan", "InitialReleaseDate": stamp(NOW)}
        data = microsoft()
        (f,) = parse_msrc(doc, data)
        self.assertEqual(
            (["Example Server"], ["3.1.1"], False, False), (f.products, f.fixed, f.critical, f.exploited)
        )
        threats = data["Vulnerability"][0]["Threats"]
        threats[0]["ProductID"] = ["1"]
        threats[1]["Description"]["Value"] = "Publicly Disclosed:No;Exploited:Yes"
        (result,) = parse_msrc(doc, data)
        self.assertTrue(result.critical and result.exploited)

    def test_cna_ranges_are_local_to_each_product(self):
        r = record()
        r["containers"]["cna"]["affected"] = [
            {
                "product": name,
                "versions": [{"version": "1.0", "lessThan": upper, "status": "affected"}],
                "defaultStatus": other,
            }
            for name, upper, other in [
                ("First", "2.0", "unaffected"),
                ("Second", "4.0", "unaffected"),
                ("Third", "2.0", "unknown"),
            ]
        ]
        f = parse_cve(r, CVE)
        assets = [Asset(name, "高", True, name, version="2.5") for name in f.products]
        systems = impact([f], assets)[1]
        self.assertEqual(
            {"First": "対象外", "Second": "該当", "Third": "要確認"},
            {s["product"]: s["status"] for s in systems},
        )

    def test_atom_xhtml_id_and_scheduled_utc(self):
        atom = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry>
        <title>Upcoming Critical PHP Security Release</title>
        <id>https://www.php.net/archive/2026.php#notice-1</id><link href="/"/>
        <published>2026-10-20T18:00:00Z</published><category term="security"/>
        <content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">
        <p>These releases are scheduled for Wednesday, 21 October 2026 at 14:00 UTC.</p>
        </div></content></entry></feed>"""
        (f,) = parse_php(feed_entries(atom, "php"))
        self.assertTrue(f.url.endswith("#notice-1") and f.critical and not f.release)
        self.assertEqual(stamp("2026-10-21T23:00"), f.planned)
        self.assertFalse(list(parse_php([Entry("https://www.php.net/", "ordinary update", "")])))
        (rel,) = parse_php(
            [
                Entry(
                    "https://www.php.net/",
                    "PHP 8.3.4 and PHP 8.4.1 Released!",
                    stamp(NOW),
                    content="These are security releases.",
                )
            ]
        )
        self.assertEqual(["8.3.4", "8.4.1"], rel.fixed)
        self.assertTrue(rel.release)

    def test_node_per_heading_and_prior_reference(self):
        raw = f"""<main><h2>Security releases available</h2>
              <h3 id="a">Incomplete fix for {OTHER} ({CVE}) - (critical)</h3>
              <h3 id="b">Other issue ({OTHER}) - (low)</h3>
              <a href="/en/blog/release/v22.5.1/">Node.js v22.5.1</a></main>""".encode()
        row = Entry("https://nodejs.org/en/blog/vulnerability/report", "Node.js update", stamp(NOW))
        a, b = parse_node(row, raw)
        self.assertEqual((CVE, OTHER), (a.cve, b.cve))
        self.assertTrue(a.critical and not b.critical and a.release)
        self.assertEqual(["22.5.1"], b.fixed)
        self.assertTrue(b.url.endswith("#b"))

    def test_ipa_individual_urgent_only_and_jpcert_revisions(self):
        index = """<a href="/one"><li class="--urgent">緊急</li><p class="news-list__ttl">PHPの脆弱性</p></a>
                 <a href="/two"><li class="--attention">注意</li><p class="news-list__ttl">PHPの脆弱性</p></a>"""
        first, second = ipa_entries(index.encode())
        raw = f'<article>{CVE} 参考情報 {OTHER} <a href="/note#rev">参考</a>改訂履歴 1</article>'.encode()

        def read(src, row, body=raw):
            return list(parse_article(src, row, body, product_pattern()))

        self.assertTrue(read("ipa", first)[0].warning)
        self.assertFalse(read("ipa", second)[0].warning)
        (jp,) = read("jpcert", first)
        self.assertEqual(CVE, jp.cve)
        self.assertTrue(jp.links[0].endswith("#rev"))
        self.assertNotEqual(jp.body_hash, read("jpcert", first, raw.replace(b" 1<", b" 2<"))[0].body_hash)
        self.assertFalse(read("jpcert", Entry(first.url, "月例更新のお知らせ", "")))
        self.assertFalse(read("jpcert", Entry(first.url, "Adobe AcrobatおよびReaderの脆弱性", "")))

    def test_feed_format_and_request_scope(self):
        raw = b'<rdf xmlns:dc="urn:date"><item><title>Title</title><link>/at/example</link><dc:date>2026-10-21T01:00:00Z</dc:date></item></rdf>'
        (row,) = feed_entries(raw, "jpcert")
        self.assertTrue(article_url("jpcert", row.url))
        self.assertFalse(article_url("jpcert", "https://www.jpcert.or.jp/news/a"))
        self.assertFalse(article_url("jpcert", "https://www.jpcert.or.jp.example.invalid/at/a"))
        self.assertEqual(stamp(NOW), row.published)
        (eu,) = parse_article(
            "eu",
            Entry(
                "https://cert.europa.eu/a",
                "Critical Vulnerability in Example Server",
                stamp("Wed, 21 Oct 2026 02:00:00 CET"),
            ),
            CVE.encode(),
            product_pattern(),
        )
        self.assertTrue(eu.warning)
        self.assertEqual(["Example Server"], eu.products)
        self.assertEqual(stamp(NOW), eu.published)

    def test_news_reprint_and_secondary_mentions(self):
        r = Entry("https://www.security-next.com/1", "PHPの脆弱性 " + CVE, stamp(NOW))
        raw = f"<article>{CVE} 参考情報 {OTHER} から転載</article>".encode()
        (parsed,) = parse_article("next", r, raw, product_pattern())
        self.assertEqual((CVE, "Security NEXT", True), (parsed.cve, parsed.company, parsed.reprint))

    def test_social_exact_match_without_replies_quotes_or_official_account(self):
        data = [{"author_id": str(i), "text": CVE, "created_at": stamp(NOW)} for i in range(7)]
        data[1]["text"] += "0"
        for i, kind in enumerate(["replied_to", "retweeted", "quoted"], 2):
            data[i]["referenced_tweets"] = [{"type": kind}]
        data.append(data[-1].copy())
        page = {"data": data, "includes": {"users": [{"id": "0", "username": "cyber_forecast"}]}}
        (result,) = x_posts([page], [CVE], NOW)
        self.assertEqual(2, len(result.authors))
        self.assertIn("-from:cyber_forecast", x_query([CVE], NOW)["query"])


class Scheduling(unittest.TestCase):
    def setUp(self):
        self.db = Store()
        self.addCleanup(self.db.close)
        self.docs = {}
        self.requests = []
        for s in SOURCES:
            if s not in {"kev", "cve"}:
                self.db.ingest(s, [], NOW + timedelta(days=2))

    def get(self, url, **kwargs):
        self.requests.append(url)
        data = self.docs[url]
        if isinstance(data, Exception):
            raise data
        if isinstance(data, bytes):
            return data, {}
        return json.dumps(data).encode(), {}

    def sync(self, now):
        with self.db.db, redirect_stdout(StringIO()):
            Collector(self.db, now, get=self.get).run()
            return build_report(self.db, now)

    def test_scheduling_jst(self):
        last = stamp(NOW)
        self.assertFalse(due(last, NOW + timedelta(minutes=14, seconds=59), 15))
        self.assertTrue(due(last, NOW + timedelta(minutes=15), 15))
        self.assertFalse(due(last, NOW + timedelta(minutes=15), 30))
        self.assertTrue(due(last, NOW + timedelta(minutes=30), 30))
        self.assertFalse(due(last, NOW + timedelta(minutes=59), 60))
        self.assertTrue(due(last, dt("2026-10-22"), 1440))
        self.assertEqual(dt("2026-10-22"), next_slot(dt("2026-10-21T23:59")))

    def test_kev_publication_day_is_for_the_weekly_view_only(self):
        first, second = catalog(CVE), catalog(OTHER)
        first["dateAdded"] = NOW.date().isoformat()
        second["dateAdded"] = "2026-02-31"
        self.docs[KEV] = {"vulnerabilities": [first, second]}
        report = self.sync(NOW)
        active = [c["id"] for c in report["cards"] if c["weekly"]]
        self.assertEqual([CVE], active)
        self.assertTrue(all(c["baseline"] and not c["highlight"] for c in report["cards"]))
        self.assertFalse(self.db.due_cves(NOW))

    def test_baseline_delta_retry_and_recovery(self):
        self.docs[KEV] = {"vulnerabilities": [catalog(OTHER)]}
        self.sync(NOW)
        self.sync(NOW + timedelta(minutes=5))
        self.assertEqual([KEV], self.requests)
        self.docs[KEV]["vulnerabilities"].append(catalog(CVE))
        self.docs[CVE_API + CVE] = DownloadError("HTTP 404")
        first = self.sync(NOW + timedelta(minutes=15))
        self.assertTrue(first["feeds"]["cve"]["error"])
        self.assertEqual([CVE], self.db.due_cves(NOW + timedelta(hours=24, minutes=15)))
        self.assertFalse(self.db.due_cves(NOW + timedelta(hours=24, minutes=15, seconds=1)))
        self.docs[KEV] = DownloadError("HTTP 503")
        self.docs[CVE_API + CVE] = record()
        final = self.sync(NOW + timedelta(minutes=30))
        self.assertEqual([60, 55], [c["score"] for c in final["cards"]])
        self.assertEqual(stamp(NOW + timedelta(minutes=15)), final["feeds"]["kev"]["success"])
        self.assertFalse(self.db.get("retry"))

    def test_msrc_revision_marker_is_committed_after_success_only(self):
        doc = {"ID": "2099-Jan", "InitialReleaseDate": stamp(NOW), "CurrentReleaseDate": stamp(NOW)}
        self.docs[MSRC + "updates"] = {"value": [doc]}
        path = MSRC + "cvrf/" + doc["ID"]
        self.docs[path] = microsoft()
        c = Collector(self.db, NOW, get=self.get)
        self.assertEqual(1, len(c.msrc()[0]))
        self.assertFalse(c.msrc()[0])
        doc["CurrentReleaseDate"] = stamp(NOW + timedelta(minutes=15))
        self.docs[path] = DownloadError("HTTP 503")
        self.assertTrue(c.msrc()[2])
        self.docs[path] = microsoft()
        self.assertTrue(c.msrc()[0])

    def test_retry_partial_bootstrap_keeps_old_items_out_of_alerts(self):
        prefix = "https://www.jpcert.or.jp/at/2099/"
        feed = URLS["jpcert"]
        self.db.db.execute("DELETE FROM feeds WHERE source='jpcert'")
        self.docs[KEV] = {"vulnerabilities": [catalog(OTHER)]}
        self.docs[feed] = (
            "<rss>"
            + "".join(
                f"<item><title>PHPの脆弱性</title><link>{prefix}{n}</link>"
                "<pubDate>Tue, 20 Oct 2026 09:00:00 GMT</pubDate></item>"
                for n in [1, 2]
            )
            + "</rss>"
        ).encode()
        self.docs[prefix + "1"] = f"<article>{CVE}</article>".encode()
        self.docs[prefix + "2"] = DownloadError("HTTP 503")
        first = self.sync(NOW)
        self.assertTrue(first["feeds"]["jpcert"]["error"])
        self.docs[prefix + "2"] = f"<article>{OTHER}</article>".encode()
        self.requests.clear()
        later = NOW + timedelta(minutes=1)
        with self.db.db, redirect_stdout(StringIO()):
            Collector(self.db, later, get=self.get, retry=True).run()
            report = build_report(self.db, later)
        self.assertNotIn(KEV, self.requests)
        self.assertFalse(report["feeds"]["jpcert"]["error"])
        self.assertTrue(all(c["baseline"] for c in report["cards"]))
        self.assertEqual(0, self.db.db.execute("SELECT count(*) FROM signals").fetchone()[0])

    def test_article_revisions_and_repeated_inputs(self):
        url = "https://www.jpcert.or.jp/at/2099/one"
        self.docs[URLS["jpcert"]] = (
            f"<rss><item><title>PHPの脆弱性</title><link>{url}</link></item></rss>".encode()
        )
        self.docs[url] = f"<article>{CVE}</article>".encode()
        for n in range(3):
            now = NOW + timedelta(minutes=15 * n)
            if n == 2:
                self.docs[url] = f"<article>{CVE} 改訂履歴 2</article>".encode()
            facts, retired, errors = Collector(self.db, now, get=self.get).articles("jpcert")
            self.db.ingest("jpcert", facts, now, retired=retired)
        self.assertEqual(2, self.db.db.execute("SELECT count(*) FROM versions").fetchone()[0])
        (o,) = self.db.observations()
        self.assertEqual(stamp(NOW), o.first)
        self.assertEqual(stamp(now), o.changed)
