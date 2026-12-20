"""SQLite journal. The current index only points to immutable observation versions."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

from .model import SOURCES, Fact, digest, dt, dump, stamp
from .scoring import Observation

SCHEMA = """
CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY, subject TEXT NOT NULL, fetched TEXT NOT NULL,
    checksum TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS versions_by_subject ON versions(subject, id);
CREATE TABLE IF NOT EXISTS current (
    subject TEXT PRIMARY KEY, source TEXT NOT NULL, first_seen TEXT NOT NULL,
    version INTEGER NOT NULL REFERENCES versions(id), baseline INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS feeds (
    source TEXT PRIMARY KEY, attempted TEXT, success TEXT, error TEXT, count INTEGER
);
CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scores (
    id INTEGER PRIMARY KEY, subject TEXT, at TEXT, points INTEGER, reason TEXT, baseline INTEGER
);
CREATE INDEX IF NOT EXISTS scores_by_subject ON scores(subject, id);
CREATE TABLE IF NOT EXISTS signals (
    id INTEGER PRIMARY KEY, subject TEXT, at TEXT, kind TEXT, points INTEGER
);
CREATE TABLE IF NOT EXISTS markers (
    subject TEXT, kind TEXT, at TEXT, PRIMARY KEY(subject,kind)
);
"""


class Store:
    def __init__(self, path=":memory:"):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def get(self, key, default=None):
        row = self.db.execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", (key, dump(value)))

    def status(self):
        rows = {r["source"]: dict(r) for r in self.db.execute("SELECT * FROM feeds")}
        return {
            k: dict(name=name, interval=interval, **rows.get(k, {}))
            for k, (name, interval) in SOURCES.items()
        }

    def fail(self, source, now, error):
        self.db.execute(
            """INSERT INTO feeds(source,attempted,error) VALUES(?,?,?)
                           ON CONFLICT(source) DO UPDATE SET attempted=excluded.attempted,
                           error=excluded.error""",
            (source, stamp(now), error),
        )

    def ingest(self, source, facts, now, *, baseline=None, retired=(), baseline_before=None):
        at = stamp(now)
        if baseline is None:
            baseline = not self.status()[source].get("success")
        existing = {
            r["subject"]: r
            for r in self.db.execute(
                """SELECT c.*,v.checksum,v.payload FROM current c JOIN versions v ON c.version=v.id
               WHERE c.source=?""",
                (source,),
            )
        }
        count = 0
        for f in facts:
            if f.source != source:
                raise ValueError("取得元が異なります")
            prev = existing.get(f.key)
            historical = bool(
                baseline
                or (not prev and baseline_before and f.published and dt(f.published) <= dt(baseline_before))
            )
            payload = f.encode()
            if prev and prev["checksum"] == digest(payload) and prev["active"]:
                continue
            if prev and f.body_hash:
                prior_hash = json.loads(prev["payload"]).get("body_hash")
                if prior_hash and f.body_hash != prior_hash:
                    self.put("revision:" + f.key, at)
            version = self.db.execute(
                "INSERT INTO versions(subject,fetched,checksum,payload) VALUES(?,?,?,?)",
                (f.key, at, digest(payload), payload),
            ).lastrowid
            self.db.execute(
                """INSERT INTO current VALUES(?,?,?,?,?,1) ON CONFLICT(subject)
                   DO UPDATE SET version=excluded.version,baseline=excluded.baseline,active=1""",
                (f.key, source, at, version, historical),
            )
            count += 1
        self.db.executemany("UPDATE current SET active=0 WHERE subject=?", [(key,) for key in retired])
        self.db.execute("INSERT OR REPLACE INTO feeds VALUES(?,?,?,'',?)", (source, at, at, count))

    def observations(self):
        for row in self.db.execute(
            """SELECT c.first_seen,c.baseline,v.payload,v.fetched,
                      CASE WHEN c.source='kev' THEN
                      (SELECT payload FROM versions WHERE subject=c.subject ORDER BY id LIMIT 1)
                      END AS original
               FROM current c JOIN versions v ON c.version=v.id WHERE c.active=1
               ORDER BY c.subject"""
        ):
            fact = Fact(**json.loads(row["payload"]))
            if row["original"]:
                first = json.loads(row["original"])
                fact.evidence, fact.added = first["evidence"], first["added"]
            yield Observation(fact, row["first_seen"], row["fetched"], bool(row["baseline"]))

    def due_cves(self, now):
        retry = self.get("retry", {})
        return [cve for cve, first in retry.items() if dt(first) <= now <= dt(first) + timedelta(hours=24)]

    def histories(self):
        history = {}
        for row in self.db.execute("SELECT * FROM scores ORDER BY id"):
            history.setdefault(row["subject"], []).append(dict(row))
        return history

    def record(self, key, history, now, points, reason, baseline):
        previous = history[-1] if history else {}
        if (points, reason, baseline) != (
            previous.get("points"),
            previous.get("reason"),
            previous.get("baseline"),
        ):
            row = dict(subject=key, at=stamp(now), points=points, reason=reason, baseline=baseline)
            self.db.execute(
                """INSERT INTO scores(subject,at,points,reason,baseline)
                               VALUES(:subject,:at,:points,:reason,:baseline)""",
                row,
            )
            history.append(row)

    def marks(self):
        return {(r["subject"], r["kind"]): r["at"] for r in self.db.execute("SELECT * FROM markers")}

    def revisions(self):
        return {
            key.removeprefix("revision:"): json.loads(value)
            for key, value in self.db.execute("SELECT key,value FROM state WHERE key LIKE 'revision:%'")
        }

    def signal(self, marks, group, subjects, now, points, kinds, baseline):
        """Persist all coincident thresholds but emit only one event per repair."""
        keys = set(subjects) | {group}
        fresh = []
        for kind in kinds:
            previous = [marks[k, kind] for k in keys if (k, kind) in marks]
            if not previous and not baseline:
                fresh.append(kind)
            # Empty is a suppression marker, never a user-visible notification time.
            at = min(previous) if previous else ("" if baseline else stamp(now))
            for key in keys:
                if (key, kind) not in marks:
                    self.db.execute("INSERT INTO markers VALUES (?,?,?)", (key, kind, at))
                    marks[key, kind] = at
        if fresh:
            self.db.execute(
                "INSERT INTO signals(subject,at,kind,points) VALUES(?,?,?,?)",
                (group, stamp(now), fresh[-1], points),
            )
            return fresh[-1]
        return ""
