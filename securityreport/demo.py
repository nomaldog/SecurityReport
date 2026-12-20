"""Offline illustration. Days/times, systems and observations are test inputs."""

from collections import defaultdict
from pathlib import Path

from .inventory import read_inventory
from .model import SOURCES, Fact, dt, stamp
from .report import build_report
from .storage import Store
from .trends import STATE, TECH


def demo_report(inventory=None):
    store = Store()
    assets = read_inventory(inventory or Path(__file__).resolve().parents[1] / "inventory.example.csv")
    batches = defaultdict(list)

    def at(value):
        return stamp("2026-10-" + value + "+09:00")

    def add(time, source, name, number=None, **kw):
        cve = f"CVE-2099-{number:05d}" if number else ""
        link = "https://example.invalid/" + source + "/" + (cve or name.replace(" ", "-"))
        item = Fact(
            source,
            kw.pop("url", link),
            kw.pop("title", name + " の脆弱性に関するサンプル"),
            [name],
            cve,
            kw.pop("published", at(time)),
            **kw,
        )
        batches[time].append(item)
        return item

    add(
        "21T07:30",
        "kev",
        "Cisco Secure Email",
        101,
        evidence="Unauthenticated access with root privileges.",
    )
    add("21T08:15", "jpcert", "Aster Gateway", 102, warning=True, fixed=["4.2.4"], affected=["<4.2.4"])
    add("21T10:00", "kev", "Aster Gateway", 102)
    add(
        "21T08:45",
        "jpcert",
        "SiteGuard Server Edition",
        103,
        warning=True,
        fixed=["8.0"],
        affected=["<8.0"],
    )
    plan = add(
        "20T23:15",
        "php",
        "PHP",
        planned=at("21T23:00"),
        critical=True,
        title="Upcoming Critical PHP Security Release",
        evidence="公式の重要度は Critical。公開時刻は予定です。",
    )
    add("21T06:00", "forest", "PHP", published=at("21T05:56"), links=[plan.url])
    add("21T10:00", "next", "PHP", published=at("21T09:40"), links=[plan.url])

    for seed, product, version, when in [
        (104, "NetScaler", "13.1", "21T09:15"),
        (105, "Orbis VPN", "2.2.0", "21T08:30"),
        (106, "Atlas Connect", "5.4.0", "21T07:00"),
        (107, "Sora Linux", "6.2.0", "20T18:15"),
    ]:
        add(when, "kev", product, seed)
        if seed % 2 == 0:
            add(when, "eu", product, seed, warning=True, fixed=[version], affected=["<" + version])
        else:
            add(
                when,
                "cve",
                product,
                seed,
                fixed=[version],
                affected=["<" + version],
                metrics=[
                    {
                        "provider": "CNA",
                        "score": 9.2,
                        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L",
                    }
                ],
            )
    add("21T09:15", "eu", "NetScaler", 110, warning=True, fixed=["13.1"], affected=["<13.1"])
    add("21T09:00", "kev", "Nova DB", 111, affected=["<2.4.0"], fixed=["2.4.0"])
    add("21T07:15", "kev", "Lake Server", 112)
    add("20T17:30", "eu", "Harbor Monitor", 113, warning=True)
    add("21T09:00", "node", "Node.js", critical=True, planned=at("23T19:00"))
    add("20T19:00", "msrc", "Cobalt CMS", 115, critical=True, planned=at("27T09:00"))
    for seed, name, when, v in [
        (116, "Aster Drive", "19T12:15", "7.0.2"),
        (117, "Luna Backup", "14T09:45", "4.1.0"),
        (118, "Slate Core", "07T11:30", "1.0.5"),
        (119, "Aster Drive", "12T12:15", "6.5.0"),
        (120, "Zephyr API", "16T07:45", "5.0.0"),
    ]:
        add(when, "msrc", name, seed, release=True, critical=True, fixed=[v], affected=["<" + v])

    for source in SOURCES:
        store.ingest(source, [], dt(at("01T00:00")))
    now = dt(at("21T10:00"))
    for when, batch in sorted(batches.items()):
        observed = dt(at(when))
        for source in {item.source for item in batch}:
            store.ingest(source, [item for item in batch if item.source == source], observed)
        if observed < now:
            build_report(store, observed)
    for source in SOURCES:
        store.ingest(source, [], now if source != "eu" else dt(at("21T00:00")))
    store.fail("x", now, "未接続")
    samples = [
        ("みなと通信 通信障害", "障害", "2万+", "21T07:00", ""),
        ("PHP 脆弱性", "脆弱性", "5,000+", "20T21:00", ""),
        ("CVE-2099-00102", "脆弱性", "1,000+", "19T10:00", "20T13:30"),
        ("サンプル商事 情報漏洩", "インシデント", "2万+", "17T13:00", "18T15:30"),
        ("Node.js 脆弱性", "脆弱性", "500+", "15T10:00", "15T15:00"),
    ]
    store.put(
        STATE,
        {
            "items": [
                dict(
                    title=name,
                    kind=kind,
                    volume=volume,
                    start=at(start),
                    end=at(end) if end else "",
                    source="csv",
                    observed=stamp(now),
                    related=[],
                    url=TECH,
                )
                for name, kind, volume, start, end in samples
            ],
            "csv": dict(success=stamp(now), count=len(samples)),
        },
    )
    report = build_report(store, now, assets, demo=True)
    store.close()
    return report
