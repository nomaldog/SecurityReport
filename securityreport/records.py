"""Parsers for KEV, CVE JSON 5, MSRC CVRF JSON and optional X results."""

import re
from datetime import timedelta

from .model import CVE, UTC, Fact, digest, dt, endpoint_only, stamp, unique

KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CVE_API = "https://cveawg.mitre.org/api/cve/"
MSRC = "https://api.msrc.microsoft.com/cvrf/v3.0/"
X_API = "https://api.x.com/2/tweets/search/recent"


def parse_kev(data):
    rows = data["vulnerabilities"]
    if not rows or data.get("count", len(rows)) != len(rows):
        raise ValueError("incomplete KEV catalog")
    result = {}
    for row in rows:
        cve = row["cveID"].upper()
        if not CVE.fullmatch(cve) or cve in result:
            raise ValueError("invalid KEV identifier")
        product = row["product"]
        if endpoint_only(product):
            continue
        vendor = row.get("vendorProject", "")
        name = (
            product
            if not vendor or product.casefold().startswith(vendor.casefold())
            else f"{vendor} {product}"
        )
        result[cve] = Fact(
            "kev",
            KEV,
            row.get("vulnerabilityName", name),
            [name],
            cve,
            evidence=row["shortDescription"],
            links=[f"https://www.cve.org/CVERecord?id={cve}"],
        )
    return result


def metrics(container, provider):
    for metric in container.get("metrics", []):
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            cvss = metric.get(key, {})
            if cvss.get("vectorString") and cvss.get("baseScore") is not None:
                yield dict(provider=provider, vector=cvss["vectorString"], score=float(cvss["baseScore"]))


def parse_cve(data, cve):
    meta = data["cveMetadata"]
    if meta["cveId"].upper() != cve:
        raise ValueError("mismatched CVE identifier")
    containers = data.get("containers", {})
    cna = containers.get("cna", {})
    ratings = list(metrics(cna, "CNA"))
    if not ratings:
        for adp in containers.get("adp", []):
            provider = adp.get("providerMetadata", {})
            if (
                provider.get("shortName", "").upper() in {"CISA-ADP", "CISA ADP"}
                or provider.get("orgId") == "134c704f-9b21-4f54-91cc-9934c25e5b3f"
            ):
                ratings.extend(metrics(adp, "CISA ADP"))
    products, affected, fixed = [], [], []
    ranges, incomplete = {}, []
    for p in cna.get("affected", []):
        name = p.get("product", "")
        if name.lower() in {"n/a", "unknown"} or endpoint_only(name):
            continue
        products.append(name)
        current = ranges.setdefault(name, [])
        if p.get("defaultStatus") != "unaffected":
            incomplete.append(name)
        for v in p.get("versions", []):
            if v.get("status") != "affected":
                continue
            low, high = v.get("version"), v.get("lessThan") or v.get("lessThanOrEqual")
            if high and high != "*":
                op = "<" if v.get("lessThan") else "<="
                current.append((f">={low}," if low and low != "*" else "") + op + high)
            elif low:
                current.append(f">={low}" if high == "*" else low)
            if v.get("changes"):
                incomplete.append(name)
            fixed.extend(ch["at"] for ch in v.get("changes", []) if ch.get("status") == "unaffected")
        affected.extend(current)
    published = meta.get("datePublished") if meta.get("state", "PUBLISHED") == "PUBLISHED" else ""
    return Fact(
        "cve",
        CVE_API + cve,
        cna.get("title") or cve,
        unique(products),
        cve,
        published=stamp(published),
        updated=stamp(meta.get("dateUpdated")),
        metrics=ratings,
        affected=unique(affected),
        fixed=unique(fixed),
        versions_by_product=ranges,
        incomplete_products=unique(incomplete),
    )


def ms_time(value):
    if not value or value.startswith("0001-"):
        return ""
    if not value.endswith("Z") and not re.search(r"[+-]\d\d:\d\d$", value):
        value += "Z"
    return stamp(value)


def parse_msrc(doc, data):
    products = {p["ProductID"]: p["Value"] for p in data["ProductTree"]["FullProductName"]}
    for v in data["Vulnerability"]:
        cve = v.get("CVE", "").upper()
        if not CVE.fullmatch(cve):
            continue
        statuses = v.get("ProductStatuses", [])
        ids = unique(pid for row in statuses if row["Type"] == 3 for pid in row.get("ProductID", []))
        ids = [pid for pid in ids if pid in products and not endpoint_only(products[pid])]
        if not ids:
            continue
        kept = set(ids)
        severity, exploits = [], []
        for t in v.get("Threats", []):
            if t.get("ProductID") and not kept.intersection(t["ProductID"]):
                continue
            value = t.get("Description", {}).get("Value", "")
            if t.get("Type") == 3:
                severity.append(value)
            if re.search(r"\bExploited:\s*Yes\b", value, re.I):
                exploits.append(value)
        fixes = unique(
            r.get("FixedBuild")
            for r in v.get("Remediations", [])
            if r.get("Type") == 2 and (not r.get("ProductID") or kept.intersection(r["ProductID"]))
        )
        dates = sorted(ms_time(rev["Date"]) for rev in v.get("RevisionHistory", []) if rev.get("Date"))
        yield Fact(
            "msrc",
            f"{MSRC}cvrf/{doc['ID']}#{cve}",
            v.get("Title", {}).get("Value") or cve,
            unique(products[pid] for pid in ids),
            cve,
            published=ms_time(v.get("ReleaseDate"))
            or (dates[0] if dates else ms_time(doc["InitialReleaseDate"])),
            updated=dates[-1] if dates else "",
            fixed=fixes,
            release=bool(fixes),
            critical="critical" in [s.lower() for s in severity],
            exploited=bool(exploits),
            evidence=" / ".join(unique(severity + exploits)),
            links=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"],
        )


def x_posts(pages, candidates, now):
    users = {cve: {} for cve in candidates}
    for page in pages:
        if page.get("errors"):
            raise ValueError("incomplete X results")
        excluded = {
            u["id"]
            for u in page.get("includes", {}).get("users", [])
            if u["username"].lower() == "cyber_forecast"
        }
        for post in page.get("data", []):
            user = post.get("author_id")
            if not user or user in excluded or post.get("referenced_tweets"):
                continue
            posted = dt(post["created_at"])
            if not now - timedelta(hours=1) <= posted <= now:
                continue
            for cve in set(CVE.findall(post["text"].upper())) & users.keys():
                key = digest(user)
                users[cve][key] = max(stamp(posted), users[cve].get(key, ""))
    for cve, by_author in users.items():
        yield Fact(
            "x",
            "https://x.com/search?q=" + cve,
            cve,
            cve=cve,
            authors=by_author,
            evidence=f"直近60分の投稿者 {len(by_author)} 人",
        )


def x_query(ids, now):
    return {
        "query": "(" + " OR ".join(f'"{c}"' for c in ids) + ") "
        "-is:retweet -is:reply -is:quote -from:cyber_forecast",
        "start_time": (now - timedelta(hours=1)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tweet.fields": "author_id,created_at,referenced_tweets",
        "expansions": "author_id",
        "user.fields": "username",
        "max_results": 100,
    }
