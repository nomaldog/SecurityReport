"""Google Trends Japan exports and all-category RSS, without network access."""

import csv
from datetime import datetime
from email.utils import parsedate_to_datetime
from io import StringIO
from urllib.parse import quote

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from .model import JST, stamp, unique

_CSV_COLUMNS = {"トレンド", "検索ボリューム", "発生日時", "終了", "トレンドの内訳", "[探す] ページのリンク"}


def _trend(title, volume, start, end, related):
    if not title or not volume or not start or (end and end < start):
        raise ValueError("Google トレンドの項目または期間が不正です")
    # The export contains relative URLs. Rebuild the JP Explore link without trusting input hosts.
    return {
        "title": title,
        "volume": volume,
        "start": start,
        "end": end,
        "url": f"https://trends.google.com/trends/explore?q={quote(title, safe='!')}&geo=JP&hl=ja",
        "related": unique(term.strip() for term in related),
    }


def _csv_time(value):
    if not value:
        return ""
    try:
        return stamp(datetime.strptime(value, "%Y年%m月%d日 %H:%M:%S UTC+9").replace(tzinfo=JST))
    except ValueError as exc:
        raise ValueError("Google トレンドCSVの日時が不正です") from exc


def parse_csv(raw: bytes) -> list[dict]:
    """Parse the Japanese UTF-8 CSV. A blank end time denotes an ongoing trend."""
    results = []
    try:
        reader = csv.DictReader(StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        headers = reader.fieldnames or []
        if not _CSV_COLUMNS.issubset(headers) or len(headers) != len(set(headers)):
            raise ValueError("Google トレンドの日本語CSVの列を確認してください")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"Google トレンドCSVの{reader.line_num}行目の列数が不正です")
            results.append(
                _trend(
                    row["トレンド"].strip(),
                    row["検索ボリューム"].strip(),
                    _csv_time(row["発生日時"].strip()),
                    _csv_time(row["終了"].strip()),
                    row["トレンドの内訳"].split(","),
                )
            )
    except (csv.Error, UnicodeDecodeError) as exc:
        raise ValueError("Google トレンドCSVの形式または文字コードが不正です") from exc
    if not results:
        raise ValueError("Google トレンドCSVにデータ行がありません")
    return results


def parse_rss(raw: bytes) -> list[dict]:
    """Parse the JP feed. It carries a publication time but no end time or category."""
    try:
        root = ET.fromstring(raw, forbid_dtd=True)
    except (ET.ParseError, DefusedXmlException, LookupError) as exc:
        raise ValueError("Google トレンドRSSの形式が不正です") from exc
    items = root.findall("{*}channel/{*}item")
    if root.tag.split("}")[-1] != "rss" or not items:
        raise ValueError("Google トレンドRSSに項目がありません")
    results = []
    for item in items:
        try:
            published = parsedate_to_datetime(item.findtext("{*}pubDate", "").strip())
            if published.tzinfo is None:
                raise ValueError("missing timezone")
            start = stamp(published)
        except (ValueError, OverflowError) as exc:
            raise ValueError("Google トレンドRSSの日時またはタイムゾーンが不正です") from exc
        results.append(
            _trend(
                item.findtext("{*}title", "").strip(),
                item.findtext("{*}approx_traffic", "").strip(),
                start,
                "",
                (node.text or "" for node in item.findall("{*}news_item/{*}news_item_title")),
            )
        )
    return results
