"""Normalized observations. All persisted times are ISO 8601 with a timezone."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dateutil.parser import parse

JST = timezone(timedelta(hours=9))
UTC = timezone.utc
CVE = re.compile(r"(?<![A-Za-z0-9-])CVE-\d{4}-\d{4,}(?![A-Za-z0-9-])", re.I)
VENDORS = {"php", "node", "msrc"}
MEDIA = {"ascii", "forest", "next", "bleeping"}
SOURCES = {
    "kev": ("CISA KEV", 15),
    "cve": ("CVE Records", 15),
    "jpcert": ("JPCERT/CC", 15),
    "ipa": ("IPA", 30),
    "eu": ("CERT-EU", 1440),
    "php": ("PHP", 15),
    "node": ("Node.js", 15),
    "msrc": ("Microsoft MSRC", 15),
    "ascii": ("ASCII", 60),
    "forest": ("窓の杜", 60),
    "next": ("Security NEXT", 60),
    "bleeping": ("BleepingComputer", 60),
    "x": ("X recent search", 15),
}


def dt(value: str | datetime) -> datetime:
    if not isinstance(value, datetime):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            value = parse(
                value,
                tzinfos={
                    "CET": 3600,
                    "CEST": 7200,
                    "JST": 32400,
                    "EST": -18000,
                    "EDT": -14400,
                    "PST": -28800,
                    "PDT": -25200,
                },
            )
    return value.astimezone(JST) if value.tzinfo else value.replace(tzinfo=JST)


def stamp(value) -> str:
    return dt(value).isoformat(timespec="seconds") if value else ""


def unique(items):
    return list(dict.fromkeys(x for x in items if x))


def dump(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(data):
    return hashlib.sha256(data.encode()).hexdigest()


def norm(name):
    return re.sub(r"[\s._-]+", "", name.casefold())


PRODUCTS = json.loads(Path(__file__).with_name("products.json").read_text(encoding="utf-8"))
ALIASES = {norm(alias): name for name, aliases in PRODUCTS.items() for alias in [name, *aliases]}


def product_key(name):
    return norm(ALIASES.get(norm(name), name))


def endpoint_only(product):
    """Keep mixed server/client advisories. Only exclude explicit client products."""
    if re.search(r"server|exchange|sharepoint|gateway|router|enterprise linux|サーバ", product, re.I):
        return False
    return bool(
        re.search(
            r"\b(?:iOS|iPadOS|watchOS|macOS|Android|Chrome(?: OS)?|Firefox|Safari|Thunderbird|"
            r"Windows (?:XP|Vista|[7-9]|1[01])|Microsoft (?:Edge|Office|Word|Excel|PowerPoint|Outlook)|"
            r"Acrobat(?: Reader)?|Adobe Reader|Google Pixel|iPhone|iPad)(?![A-Za-z0-9])|スマートフォン",
            product,
            re.I,
        )
    )


@dataclass
class Fact:
    source: str
    url: str
    title: str
    products: list[str] = field(default_factory=list)
    cve: str = ""
    published: str = ""
    updated: str = ""
    planned: str = ""
    affected: list[str] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    evidence: str = ""
    # Changes in advisory body, references or revision history are meaningful revisions.
    body_hash: str = ""
    warning: bool = False
    critical: bool = False
    exploited: bool = False
    release: bool = False
    company: str = ""
    reprint: bool = False
    metrics: list[dict] = field(default_factory=list)
    authors: dict[str, str] = field(default_factory=dict)
    # A CNA can give different version ranges for different products in the same CVE.
    versions_by_product: dict[str, list[str]] = field(default_factory=dict)
    incomplete_products: list[str] = field(default_factory=list)
    # Historical KEV replays may specify the mirror addition commit, never dateAdded.
    added: str = ""

    @property
    def key(self):
        if self.source in {"kev", "cve", "x"}:
            return f"{self.source}:{self.cve}"
        if self.vendor and self.release and not self.cve:
            # A publisher may replace a notice in place without assigning a CVE.
            return f"{self.source}:{self.url}|published"
        return f"{self.source}:{self.url}|{self.cve}"

    @property
    def vendor(self):
        return self.source in VENDORS

    def encode(self):
        return dump(asdict(self))
