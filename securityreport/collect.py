"""Periodic pull of public advisories. No inventory or private URLs enter this module."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta
from urllib.parse import urlsplit

import requests

from .feeds import (
    BULLETIN,
    URLS,
    feed_entries,
    ipa_entries,
    parse_article,
    parse_node,
    parse_php,
    product_pattern,
)
from .model import CVE, JST, MEDIA, SOURCES, dt, endpoint_only, stamp
from .records import CVE_API, KEV, MSRC, X_API, parse_cve, parse_kev, parse_msrc, x_posts, x_query


class DownloadError(Exception):
    pass


ARTICLE_REVISION = 2


def fetch(url, *, headers=None, params=None, validators=None):
    extra = {"User-Agent": "SecurityReport/0.1 (advisory feed reader)", **(headers or {})}
    if validators:
        extra.update(validators)
    with requests.get(
        url, headers=extra, params=params, timeout=(6, 20), stream=True, allow_redirects=False
    ) as response:
        if response.status_code == 304 and validators:
            return None, validators
        if response.status_code != 200:
            raise DownloadError(f"HTTP {response.status_code}")
        content = bytearray()
        for block in response.iter_content(65536):
            content.extend(block)
            if len(content) > 96 * 1024 * 1024:
                raise DownloadError("文書サイズ上限")
        cache = {
            key: response.headers[h]
            for h, key in [("ETag", "If-None-Match"), ("Last-Modified", "If-Modified-Since")]
            if h in response.headers
        }
        return bytes(content), cache


def failure(exc):
    if isinstance(exc, DownloadError):
        return str(exc)
    if isinstance(exc, requests.Timeout):
        return "タイムアウト"
    if isinstance(exc, requests.RequestException):
        return "通信エラー"
    return "解析エラー " + type(exc).__name__


def due(last, now, every):
    """JST time slots. Catch up once when the previous run was skipped."""
    minute = now.hour * 60 + now.minute
    slot = now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(
        minutes=minute // every * every
    )
    return not last or dt(last) < slot


def article_url(source, url):
    parts, base = urlsplit(url), urlsplit(URLS[source])
    return (
        parts.scheme == "https"
        and parts.netloc == base.netloc
        and "\\" not in url
        and (source != "jpcert" or parts.path.startswith("/at/"))
    )


class Collector:
    def __init__(self, store, now=None, *, get=fetch, token="", force=False, retry=False):
        self.store, self._fixed_time, self.get = store, now, get
        self.token, self.force = token, force
        self.retry = retry

    @property
    def now(self):
        return self._fixed_time or datetime.now(JST)

    def json(self, url, **kwargs):
        return json.loads(self.get(url, headers={"Accept": "application/json"}, **kwargs)[0])

    def run(self):
        statuses = self.store.status()
        slot = self.now
        for source, (_, interval) in SOURCES.items():
            old = statuses[source]
            if source == "x" and not self.token:
                self.store.fail("x", self.now, "未接続")
                continue
            if self.retry and not old.get("error"):
                continue
            if not (self.retry or self.force or due(old.get("attempted"), slot, interval)):
                continue
            if source == "cve" and not self.store.due_cves(self.now):
                continue
            self.store.db.execute("SAVEPOINT feed")
            try:
                if source == "kev":
                    facts, retired, errors = self.kev()
                elif source == "cve":
                    facts, retired, errors = self.cves()
                elif source == "msrc":
                    facts, retired, errors = self.msrc()
                elif source == "x":
                    facts, retired, errors = self.social()
                else:
                    facts, retired, errors = self.articles(source)
                # Catch-up documents from a partial bootstrap are still historical.
                cutoff = self.store.get("baseline_time:" + source)
                initial = not old.get("success") and not cutoff
                self.store.ingest(
                    source,
                    facts,
                    self.now,
                    retired=retired,
                    baseline=initial,
                    baseline_before=cutoff if not old.get("success") else None,
                )
                if initial:
                    self.store.put("baseline_time:" + source, stamp(slot))
                if errors:
                    # Preserve successful documents but don't advance a feed-wide success time.
                    self.store.db.execute(
                        "UPDATE feeds SET success=? WHERE source=?", (old.get("success"), source)
                    )
                    self.store.fail(source, self.now, f"{len(errors)}件 未取得（{errors[0]}）")
            except (
                requests.RequestException,
                DownloadError,
                ValueError,
                KeyError,
                TypeError,
                SyntaxError,
                IndexError,
                AttributeError,
                OverflowError,
            ) as exc:
                self.store.db.execute("ROLLBACK TO feed")
                self.store.fail(source, self.now, failure(exc))
            finally:
                self.store.db.execute("RELEASE feed")
            current = self.store.status()[source]
            print(
                f"{source:10} {current.get('error') or 'OK'}  更新 {current.get('count') or 0} 件",
                flush=True,
            )

    def kev(self):
        raw = self.json(KEV)
        catalog = parse_kev(raw)
        # For the weekly view only. A day of listing cannot replace the observed
        # timestamp required by the 24-hour KEV rule.
        dates = {}
        for row in raw["vulnerabilities"]:
            try:
                dates[row["cveID"].upper()] = date.fromisoformat(row.get("dateAdded", "")).isoformat()
            except (ValueError, TypeError):
                continue
        self.store.put("kev_dates", dates)
        previous = self.store.get("kev_ids")
        retry = self.store.get("retry", {})
        if previous is not None:
            retry.update({cve: stamp(self.now) for cve in catalog.keys() - set(previous)})
        self.store.put("kev_ids", sorted(catalog))
        self.store.put(
            "retry",
            {k: v for k, v in retry.items() if k in catalog and self.now <= dt(v) + timedelta(hours=24)},
        )
        removed = set(previous or []) - catalog.keys()
        return list(catalog.values()), ["kev:" + cve for cve in removed], []

    def cves(self):
        facts, errors = [], []
        retry = self.store.get("retry", {})
        for cve in self.store.due_cves(self.now):
            try:
                item = parse_cve(self.json(CVE_API + cve), cve)
                facts.append(item)
                if item.published and item.metrics:
                    retry.pop(cve, None)
            except (requests.RequestException, DownloadError, ValueError, KeyError) as exc:
                errors.append(failure(exc))
        self.store.put("retry", retry)
        return facts, [], errors

    def msrc(self):
        documents = self.json(MSRC + "updates")["value"]
        if not documents:
            raise ValueError("missing update list")
        manifest = self.store.get("msrc_docs", {})
        init = not manifest
        errors, facts, retired = [], [], []
        for doc in documents:
            key, revision = doc["ID"], doc["CurrentReleaseDate"]
            if not re.fullmatch(r"[\w.-]+", key):
                raise ValueError("invalid update id")
            if init and dt(doc["InitialReleaseDate"]) < self.now - timedelta(days=31):
                manifest[key] = revision
            if manifest.get(key) == revision:
                continue
            try:
                parsed = list(parse_msrc(doc, self.json(MSRC + "cvrf/" + key)))
                facts.extend(parsed)
                retired.extend(self.retire("msrc:" + key, parsed))
                manifest[key] = revision
            except (requests.RequestException, DownloadError, KeyError, ValueError, TypeError) as exc:
                errors.append(failure(exc))
        self.store.put("msrc_docs", manifest)
        return facts, retired, errors

    def retire(self, owner, facts):
        previous = self.store.get("members:" + owner, [])
        current = {f.key for f in facts}
        self.store.put("members:" + owner, sorted(current))
        return set(previous) - current

    def articles(self, source):
        raw = self.get(URLS[source])[0]
        entries = ipa_entries(raw) if source == "ipa" else feed_entries(raw, source)
        if source == "php":
            return list(parse_php(entries)), [], []
        extra = []
        if source in MEDIA:
            extra = self.official_products()
        find = product_pattern(extra)
        cache = self.store.get("cache:" + source, {})
        jobs = {}
        for row in entries:
            if not article_url(source, row.url) or BULLETIN.search(row.title) or endpoint_only(row.title):
                continue
            if source in MEDIA and not (find(row.title) or CVE.search(row.title)):
                continue
            # Only the initial archive is seeded by its index. New links and feed
            # revisions are always fetched even when the publication date is old.
            archived = cache.get(row.url, {}).get("archived")
            if (
                source in {"node", "ipa", "eu"}
                and row.published
                and dt(row.published) < self.now - timedelta(days=62)
                and (not self.store.get("indexed:" + source) or archived == vars(row))
            ):
                cache[row.url] = {"archived": vars(row)}
                continue
            jobs[row.url] = row

        parsed, errors, retired = [], [], []
        with ThreadPoolExecutor(max_workers=3) as pool:
            tasks = {}
            for url, row in jobs.items():
                prior = cache.get(url, {})
                current = prior.get("parser") == ARTICLE_REVISION and prior.get("index") == vars(row)
                validators = prior.get("headers") if current else None
                tasks[url] = pool.submit(self.get, url, validators=validators)
            for url, task in tasks.items():
                row = jobs[url]
                try:
                    raw, headers = task.result()
                    if raw is None:
                        continue
                    facts = list(
                        parse_node(row, raw) if source == "node" else parse_article(source, row, raw, find)
                    )
                    parsed.extend(facts)
                    # Retain a pre-release notice for a subsequent in-place Node.js release.
                    if source != "node" or not any(f.release for f in facts):
                        retired.extend(self.retire(source + ":" + url, facts))
                    cache[url] = {"index": vars(row), "headers": headers, "parser": ARTICLE_REVISION}
                except (requests.RequestException, DownloadError, ValueError, KeyError, TypeError) as exc:
                    errors.append(failure(exc))
        self.store.put("cache:" + source, cache)
        self.store.put("indexed:" + source, True)
        return parsed, retired, errors

    def official_products(self):
        if not hasattr(self, "_products"):
            self._products = {
                name
                for o in self.store.observations()
                if o.fact.source not in MEDIA | {"x"}
                for name in o.fact.products
            }
        return self._products

    def social(self):
        candidates = sorted(
            {
                o.fact.cve
                for o in self.store.observations()
                if o.fact.source not in MEDIA | {"x"}
                and o.fact.cve
                and not o.baseline
                and self.now - dt(o.changed) <= timedelta(days=1)
            }
        )
        facts = []
        for n in range(0, len(candidates), 12):
            ids = candidates[n : n + 12]
            query = x_query(ids, self.now)
            pages = []
            seen = set()
            while True:
                raw = self.get(X_API, headers={"Authorization": "Bearer " + self.token}, params=query)[0]
                page = json.loads(raw)
                pages.append(page)
                token = page.get("meta", {}).get("next_token")
                if not token:
                    break
                if token in seen:
                    raise ValueError("repeated pagination token")
                seen.add(token)
                query["next_token"] = token
            facts.extend(x_posts(pages, ids, self.now))
        return facts, [], []
