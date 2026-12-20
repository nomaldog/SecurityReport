"""Seven-day search interest. This data never enters case matching or scoring."""

from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from unicodedata import normalize

import requests

from .collect import DownloadError, due, failure, fetch
from .model import dt, stamp
from .trend_sources import parse_csv, parse_rss
from .trend_topics import case_links, classify, topic_ids

RSS = "https://trends.google.com/trending/rss?geo=JP"
TECH = "https://trends.google.com/trending?geo=JP&hl=ja&category=18&hours=168"
WINDOW = timedelta(days=7)
STATE = "google-trends-jp"


def _key(row):
    return ("".join(normalize("NFKC", row["title"]).casefold().split()), row["start"])


def _current(rows, now):
    return {_key(row): row for row in rows if now - WINDOW < dt(row["start"]) <= now}


def _merge(rows, incoming, now, source):
    """Keep different spikes of the same term separate. RSS cannot clear CSV end times."""
    for key, row in _current(incoming, now).items():
        if source == "rss" and rows.get(key, {}).get("source") == "csv":
            continue
        kind = classify(row["title"], row["related"])
        if kind:
            rows[key] = {**row, "kind": kind, "source": source, "observed": stamp(now)}
        else:
            rows.pop(key, None)


def update_trends(store, now, csv_path=None, *, get=fetch, retry=False, force=False, offline=False):
    """The RSS is incremental. A CSV export supplements it without deleting terms absent from the export."""
    data = store.get(STATE, {})
    rows = _current(data.get("items", []), now)
    rss = data.setdefault("rss", {})
    if not offline and (bool(rss.get("error")) if retry else force or due(rss.get("attempted"), now, 30)):
        rss["attempted"] = stamp(now)
        try:
            entries = parse_rss(get(RSS)[0])
            _merge(rows, entries, now, "rss")
            rss.update(error="", success=stamp(now), count=len(entries))
        except (DownloadError, requests.RequestException, ValueError, OverflowError) as exc:
            rss["error"] = failure(exc)

    if csv_path:
        csv = data.setdefault("csv", {})
        try:
            raw = Path(csv_path).read_bytes()
            identity = sha256(raw).hexdigest()
            if identity != csv.get("checksum") or csv.get("error"):
                entries = parse_csv(raw)
                _merge(rows, entries, now, "csv")
                csv.update(
                    error="",
                    attempted=stamp(now),
                    success=stamp(now),
                    count=len(entries),
                    checksum=identity,
                )
        except (ValueError, OSError, OverflowError) as exc:
            csv["attempted"] = stamp(now)
            csv["error"] = str(exc) if isinstance(exc, ValueError) else "CSV読込エラー"
    data["items"] = list(rows.values())
    store.put(STATE, data)
    return data


def trend_view(store, now, cards):
    data = store.get(STATE, {})
    items = []
    for item in _current(data.get("items", []), now).values():
        # Neither pubDate nor the import time of a saved CSV tells us the end time.
        span = dt(item["end"]) - dt(item["start"]) if item["end"] and dt(item["end"]) <= now else None
        exact = bool(topic_ids(item["title"], item["related"]))
        candidates = cards if exact else [c for c in cards if c["weekly"]]
        items.append(
            {
                **item,
                "links": case_links(item["title"], item["related"], candidates),
                "match": "CVE" if exact else "製品名・直近7日",
                "duration": max(0, int(span.total_seconds() / 60)) if span is not None else None,
                "persistent": bool(span and span >= timedelta(hours=24)),
            }
        )
    items.sort(key=lambda item: item["start"], reverse=True)
    return {
        "items": items,
        "rss": data.get("rss", {}),
        "csv": data.get("csv", {}),
        "url": TECH,
        "from": stamp(now - WINDOW),
    }
