"""RDF/RSS/Atom and article adapters. Page links are evidence, never fetch targets."""

import re
from dataclasses import dataclass
from urllib.parse import urljoin

from bs4 import BeautifulSoup
from defusedxml import ElementTree as ET

from .model import CVE, MEDIA, PRODUCTS, Fact, digest, dt, endpoint_only, stamp, unique

URLS = {
    "jpcert": "https://www.jpcert.or.jp/rss/jpcert.rdf",
    "ipa": "https://www.ipa.go.jp/security/security-alert/index.html",
    "eu": "https://cert.europa.eu/publications/security-advisories-rss",
    "php": "https://www.php.net/feed.atom",
    "node": "https://nodejs.org/en/feed/vulnerability.xml",
    "ascii": "https://ascii.jp/rss.xml",
    "forest": "https://forest.watch.impress.co.jp/data/rss/1.0/wf/feed.rdf",
    "next": "https://www.security-next.com/feed",
    "bleeping": "https://www.bleepingcomputer.com/feed/",
}
FIRMS = {"ascii": "KADOKAWA", "forest": "Impress", "next": "Security NEXT", "bleeping": "BleepingComputer"}
BULLETIN = re.compile(
    r"月例|月次|週間|啓発|まとめ|長期休暇|年末年始|更新プログラムに関する注意喚起|"
    r"(?:Microsoft|マイクロソフト)\s*製品の脆弱性対策について\s*[（(]\d{4}年|"
    r"パッチチューズデー|patch tuesday|monthly (?:update|roundup)|weekly|複数製品|悪用カタログに脆弱性\d+件",
    re.I,
)
VERSION = r"\d+\.\d+\.\d+(?:\.\d+)?"
MONTH = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
DATE = re.compile(
    rf"(?:\d{{1,2}}(?:st|nd|rd|th)? {MONTH} \d{{4}}|{MONTH} \d{{1,2}}(?:st|nd|rd|th)?,? \d{{4}})", re.I
)
JP_DATE = re.compile(
    r"(?:(\d{4})年)?(\d{1,2})月(\d{1,2})日"
    r"(?:[（(][月火水木金土日]曜?日?[）)])?"
    r"(?:\s*(\d{1,2})時(?:(\d{1,2})分)?(?:から\d{1,2}時(?:\d{1,2}分)?)?"
    r"(?:[（(](協定世界時|UTC|GMT|日本時間|JST)[^）)。「」]{0,50}[）)])?)?"
)
JP_PLAN = re.compile(r"^\s*(?:に|の)?[^。、年月日]{0,24}?(?:公開|リリース|提供)(?:する|される|の)?予定")


@dataclass
class Entry:
    url: str
    title: str
    published: str
    updated: str = ""
    content: str = ""
    security: bool = False


def clean(value):
    return " ".join(value.split())


def feed_entries(raw, source):
    root = ET.fromstring(raw)
    rows = [row for row in root.iter() if row.tag.split("}")[-1] in {"item", "entry"}]
    if not rows:
        raise ValueError("no entries")
    entries = []
    for row in rows:
        title = clean(row.findtext("{*}title") or "")
        links = [link.get("href") or link.text for link in row.findall("{*}link")]
        url = (row.findtext("{*}id") if source == "php" else "") or next(iter(links), "")
        if not url:
            continue
        published = stamp(
            row.findtext("{*}published")
            or row.findtext("{*}pubDate")
            or row.findtext("{*}date")
            or row.findtext("{*}updated")
        )
        content = row.find("{*}content")
        body = ""
        if content is not None:
            body = clean(" ".join(content.itertext()))
            if "<" in body:
                body = BeautifulSoup(body, "html.parser").get_text(" ", strip=True)
        tags = [el.get("term", "").lower() for el in row.findall("{*}category")]
        entries.append(
            Entry(
                urljoin(URLS[source], url.strip()),
                title,
                published,
                stamp(row.findtext("{*}updated")),
                body,
                "security" in tags,
            )
        )
    if not entries:
        raise ValueError("no feed links")
    return entries


def ipa_entries(raw):
    soup = BeautifulSoup(raw, "html.parser", from_encoding="utf-8")
    entries = {}
    for a in soup.select("a[href]:has(.--urgent), a[href]:has(.--attention)"):
        url = urljoin(URLS["ipa"], a["href"])
        title = a.select_one(".news-list__ttl")
        date = a.select_one(".news-list__date")
        if title and url not in entries:
            day = re.sub(r"[年月]", "-", date.get_text(strip=True)).replace("日", "") if date else ""
            entries[url] = Entry(
                url, title.get_text(strip=True), stamp(day), security=bool(a.select_one(".--urgent"))
            )
    if not entries:
        raise ValueError("IPA index format")
    return list(entries.values())


def announced(text, published, *, vendor=False):
    """Keep the release date separate from the article, announcement and EOL dates."""
    dates = list(DATE.finditer(text))
    if not vendor or len(dates) > 1:
        dates = [
            m
            for m in dates
            if re.search(
                r"(?:scheduled for|release[sd]? on|release date[: ]+)\s*(?:\w+,? )?$",
                text[max(0, m.start() - 70) : m.start()],
                re.I,
            )
        ]
    if len(dates) == 1:
        m = dates[0]
        day = dt(m.group()).date().isoformat()
        when = re.search(
            r"(\d{1,2}:\d\d)(?:\s*(?:and|[-–])\s*\d{1,2}:\d\d)?\s*(UTC|GMT|JST)",
            text[m.end() : m.end() + 65],
            re.I,
        )
        if when:
            offset = "+09:00" if when[2].upper() == "JST" else "+00:00"
            return stamp(day + " " + when[1].zfill(5) + offset)
        return stamp(day)
    candidates = set()
    for jp in JP_DATE.finditer(text):
        if not (jp[1] or published):
            continue
        before = text[max(0, jp.start() - 30) : jp.start()]
        after = text[jp.end() : jp.end() + 48]
        subject = re.search(r"(?:リリース|公開|提供)(?:予定日)?[はが：:]\s*$", before)
        if not (JP_PLAN.match(after) or (subject and re.match(r"^\s*に?予定", after))):
            continue
        year = int(jp[1]) if jp[1] else dt(published).year
        day = f"{year}-{int(jp[2]):02}-{int(jp[3]):02}"
        if jp[4] and jp[6]:
            offset = "+00:00" if jp[6] in {"協定世界時", "UTC", "GMT"} else "+09:00"
            day += f"T{int(jp[4]):02}:{int(jp[5] or 0):02}{offset}"
        try:
            candidates.add(stamp(day))
        except ValueError:
            continue
    if len({dt(t).date() for t in candidates}) == 1:
        return max(candidates)
    return ""


def ranges(versions):
    return [f">={'.'.join(v.split('.')[:2])}.0,<{v}" for v in versions]


def parse_php(entries):
    for row in entries:
        if not row.security and "security release" not in row.content.lower():
            continue
        text = row.title + " " + row.content
        upcoming = bool(
            re.search(r"\b(?:upcoming|advance notice|scheduled for|will (?:be )?release)\b", text, re.I)
        )
        released = not upcoming and bool(
            re.search(
                r"released|immediate availability|now available|updated (?:windows )?builds|update now",
                text,
                re.I,
            )
        )
        fixed = []
        if released:
            # A coordinated release may name PHP only once before a version list.
            versions = re.search(
                rf"\bPHP\s+(?:{VERSION}(?:-\d+)?(?:,?\s+(?:and\s+)?(?:PHP\s+)?)?)+", text, re.I
            )
            if versions:
                fixed = unique(re.findall(rf"{VERSION}(?:-\d+)?", versions.group()))
            released = bool(fixed)
        for cve in unique(CVE.findall(text.upper())) or [""]:
            yield Fact(
                "php",
                row.url,
                row.title,
                ["PHP"],
                cve,
                row.published,
                row.updated,
                planned=announced(text, row.published, vendor=True) if upcoming else "",
                affected=ranges(fixed),
                fixed=fixed,
                critical=bool(re.search(r"\bcritical\b", text, re.I)),
                release=released,
                evidence=row.content[:600],
                body_hash=digest(row.content),
            )


def page(raw, url):
    soup = BeautifulSoup(raw, "html.parser", from_encoding="utf-8")
    for el in soup.select("script, style, nav, footer, aside, noscript, template"):
        el.decompose()
    article = (
        soup.select_one("article, .article-body, .entry-content, #articleBody, .post-content")
        or soup.find("main")
        or soup.body
        or soup
    )
    text = clean(article.get_text(" ", strip=True))
    if not text or re.search(r"^(?:Just a moment|Access Denied|Forbidden|Bad Gateway)\b", text, re.I):
        raise ValueError("missing article")
    links = unique(
        urljoin(url, a["href"]) for a in article.select("a[href]") if not a["href"].startswith("#")
    )
    return article, text, [u for u in links if u.startswith(("https://", "http://"))]


def parse_node(row, raw):
    article, text, links = page(raw, row.url)
    versions = unique(m[1] for url in links if (m := re.search(rf"/blog/release/v({VERSION})(?:/|$)", url)))
    heading_ids = []
    for heading in article.select("h2, h3, h4"):
        title = heading.get_text(" ", strip=True)
        ids = CVE.findall(title.upper())
        if ids:
            # The subject is the final parenthesized identifier. Earlier IDs can be prior fixes.
            heading_ids.append((ids[-1], title, heading.get("id", "")))
    if not heading_ids:
        heading_ids = [
            (v, row.title, "") for v in unique(CVE.findall((row.title + " " + text[:900]).upper()))
        ]
    release = bool(
        versions
        or re.search(
            r"(?:security releases?|updates?) (?:are )?(?:now )?available|"
            r"\bfixes a\b|have been released",
            text,
            re.I,
        )
    )
    if not versions and release:
        versions = unique(re.findall(rf"\b(?:Node\.js|v)\s*({VERSION})", row.title, re.I))
    for cve, title, fragment in heading_ids or [("", row.title, "")]:
        official = title if len(heading_ids) > 1 else title + " " + text[:1000]
        yield Fact(
            "node",
            row.url + ("#" + fragment if fragment else ""),
            title,
            ["Node.js"],
            cve,
            row.published,
            row.updated,
            planned="" if release else announced(text, row.published, vendor=True),
            affected=[f">={v.split('.')[0]}.0.0,<{v}" for v in versions],
            fixed=versions,
            release=release,
            critical=bool(re.search(r"\bcritical\b", official, re.I)),
            links=unique([row.url] + links),
            evidence=official[:450],
            body_hash=digest(text),
        )


def product_pattern(extra=()):
    aliases = {a.casefold(): name for name, items in PRODUCTS.items() for a in [name, *items]}
    for name in extra:
        if 3 <= len(name) <= 90:
            aliases.setdefault(name.casefold(), name)
    choices = "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True))
    pattern = re.compile(r"(?<![a-z0-9])(?:" + choices + r")(?![a-z0-9])", re.I)
    return lambda text: unique(aliases.get(m.group().casefold(), m.group()) for m in pattern.finditer(text))


def subject_name(title):
    match = re.search(r"vulnerabilit(?:y|ies) (?:in|affecting) (.+)$", title, re.I)
    if match:
        return match[1].strip()[:100]
    title = re.sub(r"^(?:注意喚起[:：]\s*|更新：|【.*?】)", "", title)
    return re.split(
        r"の脆弱性|における|に関する|のセキュリティ|[（(]| vulnerability| vulnerabilities",
        title,
        flags=re.I,
    )[0].strip("「」 ")[:100]


def php_repairs(text):
    """Only a list explicitly announced as published, not affected or supported versions."""
    version = rf"v?{VERSION}(?:-\d+)?"
    releases = re.finditer(
        rf"(?:「?PHP\s+|(?=v\d))({version}(?:\s*(?:、|および|」「同)\s*(?:PHP\s+)?{version})+)"
        r"」?\s*(?:が公開|をリリース)(?!予定|する予定|される予定)",
        text,
        re.I,
    )
    return unique(v for m in releases for v in re.findall(rf"{VERSION}(?:-\d+)?", m[1]))


def parse_article(source, row, raw, find_products):
    _, text, links = page(raw, row.url)
    media = source in MEDIA
    if BULLETIN.search(row.title) or endpoint_only(row.title):
        return
    products = find_products(row.title)
    ids = unique(CVE.findall(row.title.upper()))
    intro = re.split(
        r"参考情報|参考文献|改訂履歴|関連情報|関連記事|References|Related articles", text, flags=re.I
    )[0]
    if not ids:
        mentioned = unique(CVE.findall(intro.upper()))
        if len(mentioned) == 1:
            ids = mentioned
        elif len(mentioned) > 1 and not media:
            ids = unique(CVE.findall(intro[:550].upper()))
    if media:
        if not (ids or products) or len(ids) > 1:
            return
        if not re.search(
            r"CVE-|脆弱性|セキュリティ|修正版|security|vulnerab|critical flaw|patch",
            row.title + " " + intro[:500],
            re.I,
        ):
            return
    elif not products:
        products = [subject_name(row.title)]
    individual = bool(ids or re.search("脆弱性|vulnerabilit|security (?:issue|advisory)", row.title, re.I))
    warning = individual and (source in {"jpcert", "eu"} or (source == "ipa" and row.security))
    fixed = unique(re.findall(rf"(?:修正版(?:は|の)?|fixed in|patched in)\s*v?({VERSION})", intro, re.I))
    if not fixed and products == ["PHP"] and not ids:
        fixed = php_repairs(intro)
    for cve in ids or [""]:
        yield Fact(
            source,
            row.url,
            row.title,
            products,
            cve,
            row.published,
            row.updated,
            planned=announced(intro, row.published) if media else "",
            warning=warning,
            fixed=fixed,
            links=links,
            body_hash=digest(text),
            company=FIRMS.get(source, ""),
            reprint=bool(re.search("転載|republished from|syndicated from", text, re.I)),
            evidence=intro[:380],
        )
