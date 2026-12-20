"""Match a local, optional CSV inventory conservatively, after scoring."""

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from .model import product_key

RANK = {"高": 3, "中": 2, "低": 1}


@dataclass
class Asset:
    system: str
    importance: str
    public: bool
    product: str
    aliases: str = ""
    version: str = ""


def read_inventory(path):
    if not path:
        return []
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if set(reader.fieldnames or []) != set(Asset.__annotations__):
            raise ValueError("台帳の列名を inventory.example.csv と合わせてください")
        assets = []
        for i, row in enumerate(reader, 2):
            if (
                None in row
                or None in row.values()
                or row["importance"] not in RANK
                or row["public"] not in {"1", "0"}
                or not row["product"]
                or not row["system"]
            ):
                raise ValueError(f"台帳の {i} 行目を確認してください")
            row["public"] = row["public"] == "1"
            assets.append(Asset(**row))
        return assets


def version_status(version, affected):
    if not version or not affected:
        return "要確認"
    unknown = False
    for expr in affected:
        if expr == version:
            return "該当"
        try:
            if re.fullmatch(r"\d+(?:\.\d+)*(?:\.\*)?", expr):
                expr = "==" + expr
            if not expr or Version(version) in SpecifierSet(expr):
                return "該当" if expr else "要確認"
        except (InvalidSpecifier, InvalidVersion):
            unknown = True
    return "要確認" if unknown else "対象外"


def asset_status(asset, names, matching):
    by_subject = {}
    for f in matching:
        states = by_subject.setdefault(f.cve, [])
        if f.versions_by_product:
            for product, ranges in f.versions_by_product.items():
                if product_key(product) in names:
                    result = version_status(asset.version, ranges)
                    if result == "対象外" and product in f.incomplete_products:
                        result = "要確認"
                    states.append(result)
        elif f.affected:
            states.append(version_status(asset.version, f.affected))
    verdicts = [state for states in by_subject.values() for state in (states or ["要確認"])]
    if "該当" in verdicts:
        return "該当"
    return "要確認" if "要確認" in verdicts else "対象外"


def impact(facts, assets):
    if not assets:
        return "台帳なし", [], 0, False
    rows = []
    for asset in assets:
        names = {product_key(p) for p in [asset.product, *asset.aliases.split("|")] if p}
        matching = [f for f in facts if any(product_key(p) in names for p in f.products)]
        if not matching:
            continue
        # A product match without version information must not be cleared automatically.
        state = asset_status(asset, names, matching)
        rows.append({**vars(asset), "status": state})
    rows.sort(key=lambda a: (a["status"] != "対象外", RANK[a["importance"]], a["public"]), reverse=True)
    active = [a for a in rows if a["status"] != "対象外"]
    state = "影響あり" if active else "対象外" if rows else "未登録"
    return (
        state,
        rows,
        max((RANK[a["importance"]] for a in active), default=0),
        any(a["public"] for a in active),
    )
