"""Seven-day journal of observed official changes, keyed by CVE or notice ID."""

import json
from collections import defaultdict

from .model import MEDIA, stamp
from .trends import WINDOW


def kinds(store, observation, first):
    """Consult the indexed preceding version only for incoming changes."""
    fact = observation.fact
    row = store.db.execute(
        "SELECT payload FROM versions WHERE subject=? ORDER BY id DESC LIMIT 1 OFFSET 1",
        (fact.key,),
    ).fetchone()
    if first and not row:
        return {"新規"}
    prior = json.loads(row[0]) if row else {}
    # Reparsing unchanged article text is not an editorial revision.
    if fact.body_hash and all(
        prior.get(key) == getattr(fact, key) for key in ("body_hash", "title", "updated", "links")
    ):
        return set()
    result = set()
    if (fact.source == "kev" and not prior) or (
        fact.vendor and fact.exploited and not prior.get("exploited")
    ):
        result.add("悪用確認")
    if (
        fact.vendor
        and fact.release
        and (not fact.published or fact.published <= observation.changed)
        and (not prior.get("release") or set(fact.fixed) - set(prior.get("fixed", [])))
    ):
        result.add("修正版公開")
    return result or {"更新"}


class Changes:
    def __init__(self, store, now, save):
        self.store = store
        self.end = stamp(now)
        start = stamp(now - WINDOW)
        last = store.get("as_of", "")
        self.previous = last if save and last != self.end else store.get("previous_as_of", "")
        # Timestamps have second precision. Use the append-only version ID to
        # distinguish a second ingest in the same second from a plain redraw.
        cursor = store.get("changes_version")
        self.changed = None
        self.since = max(start, last) if save else self.end
        if save and cursor is not None:
            self.since = start
            self.changed = {
                k for (k,) in store.db.execute("SELECT subject FROM versions WHERE id>?", (cursor,))
            }
        self.events = defaultdict(set)
        for key, entries in store.get("official_changes", {}).items():
            self.events[key].update((at, kind) for at, kind in entries if start < at <= self.end)

    def card(self, related, histories):
        # A changed repair can rename a card. Keep its history on the stable subjects.
        official = [(c.key, o) for c in related for o in c.items if o.fact.source not in MEDIA | {"x"}]
        first = min((o.first for _, o in official), default="")
        known = self.changed is not None and any(o.fact.key not in self.changed for _, o in official)
        for key, o in official:
            at = o.changed
            if o.baseline or not self.since < at <= self.end:
                continue
            if self.changed is not None and o.fact.key not in self.changed:
                continue
            labels = kinds(self.store, o, at == first and not known)
            history = histories.get(key, [])
            if (
                labels
                and "新規" not in labels
                and len(history) >= 2
                and history[-1]["at"] == at
                and history[-1]["points"] > history[-2]["points"]
            ):
                labels.discard("更新")
                labels.add("重要度上昇")
            self.events[key].update((at, label) for label in labels)
        entries = {entry for c in related for entry in self.events.get(c.key, ())}
        return [dict(at=at, kind=kind) for at, kind in sorted(entries, reverse=True)]

    def save(self):
        self.store.put(
            "changes_version",
            self.store.db.execute("SELECT COALESCE(MAX(id),0) FROM versions").fetchone()[0],
        )
        self.store.put("previous_as_of", self.previous)
        self.store.put("official_changes", {k: sorted(v) for k, v in self.events.items() if v})
