"""One end-of-batch decision and the data model for the self-contained page."""

import os
import tempfile
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

from .changes import Changes
from .inventory import impact
from .matching import resolve
from .model import MEDIA, SOURCES, VENDORS, dt, dump, stamp, unique
from .scoring import RULES, score
from .trends import WINDOW, trend_view


def source_view(o):
    f = o.fact
    return dict(
        name=SOURCES[f.source][0],
        url=f.url,
        title=f.title,
        published=f.published,
        updated=f.updated,
        fetched=o.changed,
        first=o.first,
        links=f.links,
        evidence=f.evidence,
        metrics=f.metrics,
        reprint=f.reprint,
    )


def activity(related, previous, now, kev_dates, revisions):
    """Keep older cases visible when an authority updates them, without dating the initial archive today."""
    stamps = []
    for case in related:
        for o in case.items:
            f = o.fact
            if f.source in MEDIA | {"x"}:
                continue
            values = [(f.published, "公表"), (f.updated, "更新"), (revisions.get(f.key), "更新")]
            if f.source == "kev":
                values.append((kev_dates.get(f.cve), "KEV掲載"))
            if not o.baseline and (o.first == o.changed or not any(t for t, _ in values)):
                values.append((o.changed, "検知"))
            stamps.extend((instant, label) for t, label in values if t and (instant := dt(t)) <= now)
    stamps.extend(
        (dt(h["at"]), "判定")
        for h in previous
        if not h["baseline"] and h["points"] >= 70 and dt(h["at"]) <= now
    )
    at, kind = max(stamps, key=lambda item: item[0], default=(None, ""))
    return stamp(at), kind


def build_report(store, now, assets=(), demo=False, *, save=True, legacy=False):
    changes = Changes(store, now, save)
    feeds = store.status()
    online = feeds["x"].get("success") and not feeds["x"].get("error")
    cases, pending = resolve(store.observations())
    histories = store.histories()
    kev_dates = store.get("kev_dates", {})
    revisions = store.revisions()
    marks = store.marks()
    groups = defaultdict(list)
    linked = {k for case in cases.values() for k in case.notices}
    for key, case in cases.items():
        if key in linked:
            continue
        pts, reason, evidence, matches = score(case.items, now, bool(online), legacy=legacy)
        history = histories.setdefault(key, [])
        baseline = all(o.baseline for o in case.items if legacy or o.fact.source not in MEDIA | {"x"})
        # Metadata-only revisions of old records are not new alerts.
        if history and history[-1]["baseline"] and pts <= history[-1]["points"]:
            baseline = True
        if save:
            decision = now
            if not history or pts > history[-1]["points"]:
                latest = max(
                    (dt(o.changed) for o in case.items if legacy or o.fact.source not in MEDIA | {"x"}),
                    default=now,
                )
                if not history or latest > dt(history[-1]["at"]):
                    decision = latest
            store.record(key, history, decision, pts, reason, baseline)
        groups[case.group].append((case, pts, reason, evidence, matches, baseline))

    cards = []
    for group, children in groups.items():
        children.sort(key=lambda x: -x[1])
        top, points, reason, *_ = children[0]
        cases_here = [c[0] for c in children]
        notices = unique(k for c in cases_here for k in c.notices)
        related = cases_here + [cases[k] for k in notices]
        events = changes.card(related, histories)
        subjects = [c.key for c in related]
        baseline = all(c[-1] for c in children)
        plan = next((c.plan for c in related if c.plan), "")
        release = next((c.release for c in cases_here if c.release), None)
        previous = [h for k in subjects for h in histories.get(k, [])]
        important = max([points, *(h["points"] for h in previous)]) >= 70
        release_time = min(
            (o.changed for c in cases_here for o in c.items if o.fact.vendor and o.fact.release), default=""
        )
        released = bool(
            plan
            and release
            and any(
                h["points"] >= 70 and h["at"] <= release_time
                for c in related
                if c.plan
                for h in histories.get(c.key, [])
            )
        )
        if (
            legacy
            and plan
            and important
            and not release
            and now <= dt(plan) + timedelta(hours=24)
            and points < 70
        ):
            points, reason = 70, "重要予告を保持中"
        if save:
            kinds = []
            if points >= 70:
                kinds.append("速報")
            if points == 100:
                kinds.append("緊急")
            if released:
                kinds.append("修正版公開")
            first_release = released and not any((s, "修正版公開") in marks for s in [*subjects, group])
            event_time = dt(release_time) if first_release else dt(histories[top.key][-1]["at"])
            store.signal(marks, group, subjects, event_time, points, kinds, baseline)
        times = [
            (marks[k, kind], kind)
            for k in set(subjects + [group])
            for kind in ["速報", "緊急", "修正版公開"]
            if marks.get((k, kind))
        ]
        last, label = max(
            times, key=lambda x: (x[0], ["速報", "緊急", "修正版公開"].index(x[1])), default=("", "")
        )
        if not last or now - dt(last) >= WINDOW or baseline:
            label = ""
        if plan and not release and now > dt(plan) + timedelta(hours=24):
            plan = ""
        followup = bool(
            release
            and release.published
            and now - WINDOW < dt(release.published) <= now
            and any(f.vendor and f.critical and f.planned for case in related for f in case.facts)
        )
        peak = max(
            [
                points,
                *(h["points"] for h in previous if not h["baseline"] and now - WINDOW < dt(h["at"]) <= now),
            ]
        )
        if points < 40 and not (
            peak >= 70 or label or followup or plan and not release and dt(plan) >= now
        ):
            continue
        # Do not give a released child its parent's vendor/media points.
        facts = [f for c in cases_here for f in c.facts]
        products = unique(p for c in cases_here for p in c.products)
        status, systems, rank, public = impact(facts, assets)
        detected = next(
            (
                t
                for t in sorted(
                    h["at"]
                    for h in previous
                    if h["points"] >= (70 if important else points) and not h["baseline"]
                )
            ),
            "",
        )
        detected = detected or min((o.first for c in related for o in c.items), default=stamp(now))
        details = []
        for c, pts, why, proof, matched_rules, _ in children:
            details.append(
                dict(
                    id=c.key,
                    score=pts,
                    reason=why,
                    proof=proof,
                    matches=matched_rules,
                    affected=unique(v for f in c.facts for v in f.affected),
                    history=histories.get(c.key, []),
                    sources=[source_view(o) for o in c.items],
                )
            )
        for key in notices:
            details.append(
                dict(
                    id=key,
                    reason="関連する公開予告",
                    history=histories.get(key, []),
                    sources=[source_view(o) for o in cases[key].items],
                )
            )
        published = (release.published if release else "") or min(
            (f.published for f in facts if f.published and f.source in VENDORS), default=""
        )
        active_at, active_kind = activity(related, previous, now, kev_dates, revisions)
        weekly = bool((active_at and dt(active_at) > now - WINDOW) or label or (plan and not release))
        cards.append(
            dict(
                id=group,
                changes=events,
                weekly=weekly,
                activeAt=active_at,
                activeKind=active_kind,
                weekPeak=peak,
                followup=followup,
                products=products or [facts[0].title if facts else top.key],
                score=points,
                reason=reason,
                details=details,
                systems=systems,
                scope=status,
                rank=rank,
                public=public,
                baseline=baseline,
                fixed=unique(v for c in cases_here for v in c.fixed),
                sources=unique(
                    SOURCES[f.source][0]
                    for c in related
                    for o in c.items
                    if (f := o.fact).source not in MEDIA | {"x"}
                ),
                detected=detected,
                highlight=label,
                highlight_at=last,
                planned=plan if not release else "",
                released=published if release else "",
            )
        )
    cards.sort(
        key=lambda c: (c["score"], c["rank"], c["public"], c["activeAt"], c["detected"]), reverse=True
    )
    if save:
        changes.save()
        store.put("as_of", stamp(now))
    return dict(
        schema=2,
        scoreRules=[] if legacy else [dict(score=rule.points, reason=rule.reason) for rule in RULES],
        collectedAt=store.get("as_of", stamp(now)),
        previousAt=changes.previous,
        trends=trend_view(store, now, cards),
        at=stamp(now),
        cards=cards,
        feeds=feeds,
        inventory=bool(assets),
        demo=demo,
        pending=[source_view(o) for o in pending],
    )


def write_atomic(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as tmp:
        tmp.write(text)
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def render(report, path):
    """Atomic publication. JSON is inert and all article strings are rendered as text."""
    folder = Path(__file__).parent
    html = (folder / "dashboard.html").read_text(encoding="utf-8")
    payload = dump(report).replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    html = html.replace("/*STYLE*/", (folder / "dashboard.css").read_text(encoding="utf-8"))
    html = html.replace("/*SCRIPT*/", (folder / "dashboard.js").read_text(encoding="utf-8"))
    html = html.replace("<!--DATA-->", payload)
    write_atomic(Path(path).with_suffix(".json"), dump(report))
    write_atomic(path, html)
