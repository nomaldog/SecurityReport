"""Resolve evidence to subjects. A release can link a notice, never merge CVE scores."""

from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .model import MEDIA, digest, dt, product_key, unique
from .scoring import Observation


def url_key(url):
    parts = urlsplit(url)
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path.rstrip("/"), parts.query, parts.fragment)
    )


@dataclass
class Case:
    key: str
    items: list[Observation] = field(default_factory=list)
    notices: list[str] = field(default_factory=list)

    @property
    def facts(self):
        return [o.fact for o in self.items if o.fact.source not in MEDIA | {"x"}]

    @property
    def products(self):
        return unique(p for f in self.facts for p in f.products)

    @property
    def fixed(self):
        return unique(v for f in self.facts for v in f.fixed)

    @property
    def plan(self):
        return next((f.planned for f in self.facts if f.vendor and f.planned), "")

    @property
    def release(self):
        return next((f for f in self.facts if f.vendor and f.release), None)

    @property
    def group(self):
        # Use a single authoritative fix; adding KEV or news must not change the key.
        repairs = [f for f in self.facts if f.fixed and f.products]
        if not repairs:
            return self.key
        authority = next((f.source for f in repairs if f.vendor), repairs[0].source)
        pairs = {
            (product_key(p), version)
            for f in repairs
            if f.source == authority
            for p in f.products
            for version in f.fixed
        }
        return "fix:" + digest(str(sorted(pairs)))[:24]


class Index:
    def __init__(self):
        self.urls = defaultdict(set)
        self.days = defaultdict(set)
        self.versions = defaultdict(set)

    def add(self, case):
        for f in case.facts:
            if f.source not in {"kev", "cve"}:
                self.urls[url_key(f.url)].add(case.key)
            for p in f.products:
                if f.vendor and f.planned:
                    self.days[product_key(p), dt(f.planned).date()].add(case.key)
                for version in f.fixed:
                    self.versions[product_key(p), version].add(case.key)

    def version_matches(self, f, skip):
        # A partial overlap can refer to a different CVE or a different release.
        if len(f.products) != 1 or not f.fixed:
            return set()
        product = product_key(f.products[0])
        matches = [self.versions.get((product, version), set()) - {skip} for version in f.fixed]
        return matches[0] if all(keys == matches[0] for keys in matches) else set()

    def candidates(self, f, skip=""):
        urls = set()
        for url in [f.url, *f.links]:
            urls.update(self.urls.get(url_key(url), ()))
        urls.discard(skip)
        if urls:
            # Domestic advisories may also link older CVEs. Only a unique release
            # notice supported by every listed fix can disambiguate these links.
            if len(urls) > 1 and len(f.fixed) > 1 and not f.cve:
                versions = self.version_matches(f, skip)
                if len(versions) == 1 and versions <= urls and next(iter(versions)).startswith("notice:"):
                    return versions
            return urls
        day = f.planned or (f.published if f.release else "")
        if day:
            plans = set()
            for p in f.products:
                plans.update(self.days.get((product_key(p), dt(day).date()), ()))
            if plans - {skip}:
                return plans - {skip}
        return self.version_matches(f, skip)


def resolve(observations):
    cases, pending, unmatched = {}, [], []
    for o in observations:
        f = o.fact
        if f.cve:
            cases.setdefault(f.cve, Case(f.cve)).items.append(o)
        elif f.source in MEDIA or not (f.vendor and f.planned):
            pending.append(o)
        else:
            key = "notice:" + digest(f.key)[:16]
            cases[key] = Case(key, [o])

    index, notice_index = Index(), Index()
    for case in cases.values():
        index.add(case)
        if case.plan and not case.key.startswith("CVE-"):
            notice_index.add(case)
    # Release with explicit CVE: preserve the old notice ID for one-time highlighting.
    for case in list(cases.values()):
        if case.release and case.key.startswith("CVE-"):
            # Other children often share the release URL or version. Only an
            # advance notice can be the parent, even in a multi-CVE publication.
            plans = list(notice_index.candidates(case.release))
            if len(plans) == 1:
                case.notices = plans

    # Register vendor releases before matching alerts, even if the alert was collected first.
    for o in sorted(pending, key=lambda x: (x.fact.source in MEDIA, not x.fact.vendor)):
        f = o.fact
        keys = index.candidates(f)
        if len(keys) == 1:
            case = cases[next(iter(keys))]
        elif keys or f.source in MEDIA:
            unmatched.append(o)
            continue
        else:
            key = "notice:" + digest(f.key)[:16]
            case = cases.setdefault(key, Case(key))
        case.items.append(o)
        if f.source not in MEDIA:
            index.add(case)
    return cases, unmatched
