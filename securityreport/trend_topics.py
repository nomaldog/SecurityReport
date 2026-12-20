"""Classify search topics independently of vulnerability scoring."""

import re
from unicodedata import normalize

from .model import CVE, product_key

VULNERABILITY = ("脆弱性", "ゼロデイ", "セキュリティホール", "vulnerability", "vulnerabilities")
INCIDENT = [
    "情報漏洩",
    "情報漏えい",
    "情報流出",
    "データ漏洩",
    "データ漏えい",
    "データ流出",
    "不正アクセス",
    "不正ログイン",
    "サイバー攻撃",
    "ランサムウェア",
    "アカウント乗っ取り",
    "ddos攻撃",
    "ransomware",
    "cyberattack",
    "databreach",
]
OUTAGE = [
    "通信障害",
    "システム障害",
    "サービス障害",
    "接続障害",
    "ネットワーク障害",
    "サーバー障害",
    "サーバ障害",
    "ログイン障害",
    "回線障害",
    "サービス停止",
]
SUFFIXES = {*VULNERABILITY, *INCIDENT, *OUTAGE, "個人情報漏洩", "個人情報漏えい", "個人情報流出", "障害"}


def _text(value):
    return " ".join(normalize("NFKC", value).casefold().split())


def _signals(title, related):
    """Accept standalone CVEs and query variants, not arbitrary words from news headlines."""
    yield title
    if not title or CVE.search(title):
        return
    for item in related:
        query = _text(item)
        if (
            CVE.fullmatch(query)
            or query.startswith(title)
            and query[len(title) :].replace(" ", "") in SUFFIXES
        ):
            yield query


def classify(title: str, related: list[str]) -> str:
    for query in _signals(_text(title), related):
        compact = query.replace(" ", "")
        if CVE.search(query) or any(term in compact for term in VULNERABILITY):
            return "脆弱性"
        if any(term in compact for term in INCIDENT):
            return "インシデント"
        # An isolated 障害 is also used in medical and welfare searches.
        if any(term in compact for term in OUTAGE) or re.fullmatch(
            r"[a-z][a-z0-9._+ -]*(?:障害| outage)", query
        ):
            return "障害"
    return ""


def topic_ids(title, related):
    return {cve.upper() for text in _signals(_text(title), related) for cve in CVE.findall(text)}


def case_links(title: str, related: list[str], cards: list[dict]) -> list[str]:
    """A named CVE must never fall back to a different vulnerability in the same product."""
    if classify(title, related) != "脆弱性":
        return []
    query = _text(title)
    cves = topic_ids(title, related)
    if cves:
        return [
            card["id"]
            for card in cards
            if card["id"].upper() in cves
            or any(item["id"].upper() in cves for item in card.get("details", []))
        ]
    query = query.replace(" ", "")
    for term in VULNERABILITY:
        query = query.replace(term, "")
    product = product_key(query.removesuffix("の"))
    if len(product) < 3 or product in {"server", "software", "cloud", "サーバー", "サーバ", "ソフトウェア"}:
        return []
    matches = [
        card["id"]
        for card in cards
        if any(product_key(name) == product for name in card.get("products", []))
    ]
    return matches if len(matches) == 1 else []
