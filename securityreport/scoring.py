"""Score one subject at a time, before grouping or inventory matching."""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from .model import MEDIA, Fact, dt

NO_AUTH = re.compile(
    r"\b(?:unauthenticated|pre[- ]?auth(?:entication)?|without (?:authentication|credentials))\b"
)
ADMIN = re.compile(
    r"\b(?:(?:root|system|admin|administrator|administrative) (?:access|privileges?|rights?|permissions?|user|account|role)|as (?:root|system|administrator))\b"
)
EXEC = re.compile(
    r"\b(?:remote code execution|execute (?:arbitrary )?(?:os |operating system )?(?:commands?|code|scripts?))\b"
)


class Rule(Enum):
    """Shared by the decision and its guide. The first match wins ties."""

    KEV_DOMESTIC = 100, "KEV ＋ 国内の個別注意喚起"
    KEV_ADMIN = 100, "KEV ＋ 認証不要の管理者権限取得"
    DOMESTIC = 80, "国内の個別注意喚起"
    EXEC_EU = 75, "KEV ＋ 認証不要の実行 ＋ CERT-EU"
    EXEC_EARLY = 75, "KEV ＋ 認証不要の実行 ＋ 24時間条件"
    PLAN = 70, "公式 Critical 予告"
    KEV_EXEC = 65, "KEV ＋ 認証不要のコード実行"
    KEV_EU = 65, "KEV ＋ CERT-EU"
    KEV_EARLY = 60, "KEV ＋ 24時間条件"
    KEV = 55, "KEV 掲載"
    EXPLOITED = 55, "ベンダーが実悪用を確認"
    EU = 50, "CERT-EU 個別警告"
    CRITICAL = 40, "公式 Critical"
    NONE = 0, "採点条件外"

    def __init__(self, points, reason):
        self.points = points
        self.reason = reason


RULES = tuple(sorted(Rule, key=lambda rule: -rule.points))


@dataclass
class Observation:
    fact: Fact
    first: str
    changed: str
    baseline: bool = False


def qualifies(metric):
    fields = metric["vector"].split("/")
    return (
        fields[0] in {"CVSS:3.0", "CVSS:3.1", "CVSS:4.0"}
        and metric["score"] >= 9
        and {"AV:N", "PR:N", "UI:N"} <= set(fields[1:])
    )


def recent(value, now, hours):
    return bool(value) and timedelta() <= now - dt(value) <= timedelta(hours=hours)


def score(items: list[Observation], now: datetime, x_online: bool, *, legacy=False):
    facts = [item.fact for item in items]
    kev = next((o for o in items if o.fact.source == "kev"), None)
    record = next((f for f in facts if f.source == "cve"), None)
    domestic = any(f.warning and f.source in {"jpcert", "ipa"} for f in facts)
    eu = any(f.warning and f.source == "eu" for f in facts)
    matched = set()
    evidence = []
    if eu:
        matched.add(Rule.EU)
    if domestic:
        matched.add(Rule.DOMESTIC)
    if any(f.vendor and f.exploited for f in facts):
        matched.add(Rule.EXPLOITED)
    if kev:
        matched.add(Rule.KEV)
        text = kev.fact.evidence.lower()
        auth, admin, execution = (pattern.search(text) for pattern in (NO_AUTH, ADMIN, EXEC))
        evidence.extend(m.group() for m in (auth, admin, execution) if m)
        early = False
        if record and record.published:
            span = abs(dt(kev.fact.added or kev.first) - dt(record.published))
            match = next((m for m in record.metrics if qualifies(m)), None)
            if span <= timedelta(hours=24) and match:
                early = True
                evidence.append(f"{match['provider']} {match['score']} · {match['vector']}")
                matched.add(Rule.KEV_EARLY)
        if eu:
            matched.add(Rule.KEV_EU)
        if auth and execution:
            matched.add(Rule.KEV_EXEC)
            if eu:
                matched.add(Rule.EXEC_EU)
            if early:
                matched.add(Rule.EXEC_EARLY)
        if domestic:
            matched.add(Rule.KEV_DOMESTIC)
        if auth and admin:
            matched.add(Rule.KEV_ADMIN)

    critical = any(f.vendor and f.critical for f in facts)
    if not legacy:
        # A vendor's scheduled Critical release is actionable before CVEs exist.
        # Do not combine an unrelated Critical flag with another vendor's schedule.
        plans = [f for f in facts if f.vendor and f.critical and f.planned]
        if any(now <= dt(f.planned) + timedelta(hours=24) for f in plans) and not any(
            f.vendor and f.release for f in facts
        ):
            matched.add(Rule.PLAN)
        if critical:
            matched.add(Rule.CRITICAL)
        if not matched:
            matched.add(Rule.NONE)
        indices = [i for i, rule in enumerate(RULES) if rule in matched]
        best = RULES[indices[0]]
        return best.points, best.reason, evidence, indices

    # Reproduce first-generation acceptance examples for comparison only.
    official = 40 if critical else 0
    reasons = {rule.points: rule.reason for rule in reversed(RULES) if rule in matched}
    firms = {
        f.company or f.source
        for f in facts
        if f.source in MEDIA and not f.reprint and recent(f.published, now, 6)
    }
    authors = {
        user
        for f in facts
        if f.source == "x" and x_online
        for user, when in f.authors.items()
        if recent(when, now, 1)
    }
    social = len(authors) >= 5
    total = official + min(30, 15 * (len(firms) + social))
    parts = []
    if official:
        parts.append("公式 Critical")
    if firms:
        parts.append(f"報道 {len(firms)} 社")
    if social:
        parts.append(f"SNS {len(authors)} 人")
    reasons.setdefault(total, " ＋ ".join(parts) or "採点条件外")
    best = max(reasons)
    return best, reasons[best], evidence, []
