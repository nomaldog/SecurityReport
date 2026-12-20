"""The score guide and each subject's decision must describe the same rules."""

import unittest
from datetime import timedelta

from securityreport.model import stamp
from securityreport.report import build_report
from securityreport.storage import Store
from tests.test_acceptance import NOW, ONE, TWO, fact, metric


class ScoreGuide(unittest.TestCase):
    def matches(self, *facts):
        db = Store()
        self.addCleanup(db.close)
        for source in {f.source for f in facts}:
            db.ingest(source, [f for f in facts if f.source == source], NOW, baseline=False)
        report = build_report(db, NOW)
        rules = [(r["score"], r["reason"]) for r in report["scoreRules"]]
        self.assertEqual([100, 100, 80, 75, 75, 70, 65, 65, 60, 55, 55, 50, 40, 0], [s for s, _ in rules])
        self.assertEqual(len(rules), len(set(rules)))
        (card,) = report["cards"]
        result = {}
        for detail in card["details"]:
            if "score" not in detail:
                continue
            ids = detail["matches"]
            self.assertTrue(ids and all(type(i) is int and 0 <= i < len(rules) for i in ids))
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual((detail["score"], detail["reason"]), rules[ids[0]])
            result[detail["id"]] = [rules[i] for i in ids]
        self.assertEqual((card["score"], card["reason"]), next(iter(result.values()))[0])
        return result

    def test_matches_preserve_tied_rules_and_select_the_domestic_warning(self):
        matched = self.matches(
            fact("kev", evidence="Unauthenticated remote code execution with root privileges."),
            fact("jpcert", warning=True),
            fact("eu", warning=True),
            fact("msrc", exploited=True, critical=True),
            fact("cve", published=stamp(NOW - timedelta(hours=24)), metrics=[metric()]),
        )[ONE]
        self.assertEqual((100, "KEV ＋ 国内の個別注意喚起"), matched[0])
        self.assertIn((60, "KEV ＋ 24時間条件"), matched)
        self.assertCountEqual([100, 100, 80, 75, 75, 65, 65, 60, 55, 55, 50, 40], [s for s, _ in matched])

    def test_24_hour_rule_expires_even_if_cert_eu_keeps_the_same_score(self):
        matched = self.matches(
            fact("kev", evidence="Pre-auth remote code execution"),
            fact("eu", warning=True),
            fact("cve", published=stamp(NOW - timedelta(days=1, seconds=1)), metrics=[metric()]),
        )[ONE]
        self.assertEqual((75, "KEV ＋ 認証不要の実行 ＋ CERT-EU"), matched[0])
        self.assertFalse(any("24時間" in reason for _, reason in matched))

    def test_scheduled_release_matches_both_vendor_conditions(self):
        (matched,) = self.matches(fact("php", "", "PHP", planned=stamp(NOW), critical=True)).values()
        self.assertEqual([(70, "公式 Critical 予告"), (40, "公式 Critical")], matched)

    def test_shared_fix_does_not_pool_evidence_between_cves(self):
        third = "CVE-2099-10003"
        matches = self.matches(
            *(fact("msrc", cve, fixed=["1.2.3"], release=True) for cve in (ONE, TWO, third)),
            fact("jpcert", ONE, warning=True),
            fact("kev", TWO),
        )
        self.assertEqual([(80, "国内の個別注意喚起")], matches[ONE])
        self.assertEqual([(55, "KEV 掲載")], matches[TWO])
        self.assertEqual([(0, "採点条件外")], matches[third])
