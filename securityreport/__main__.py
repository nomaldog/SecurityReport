"""python -m securityreport {demo,sync,watch,render}"""

import argparse
import time
from datetime import datetime, timedelta
from pathlib import Path

from .collect import Collector
from .demo import demo_report
from .inventory import read_inventory
from .model import JST, dt, stamp
from .report import build_report, render
from .storage import Store
from .trends import update_trends


def next_slot(now):
    return now.replace(minute=now.minute // 15 * 15, second=0, microsecond=0) + timedelta(minutes=15)


def execute(options):
    demo = options.command == "demo"
    directory = options.data_dir / ("demo" if demo else "live")
    if demo:
        report = demo_report(options.inventory)
    else:
        assets = read_inventory(options.inventory)
        store = Store(directory / "history.sqlite3")
        try:
            if options.command == "render" and not options.trends_csv:
                if not store.get("as_of"):
                    raise ValueError("先に sync を実行してください")
                report = build_report(
                    store, dt(max(store.get("as_of"), store.get("trend_as_of", ""))), assets, save=False
                )
            else:
                with store.db:
                    store.db.execute("BEGIN IMMEDIATE")
                    offline = options.command == "render"
                    if offline and not store.get("as_of"):
                        raise ValueError("先に sync を実行してください")
                    if not offline:
                        Collector(store, force=options.force, retry=options.retry).run()
                    now = datetime.now(JST)
                    csv_path = options.trends_csv
                    if not offline and not csv_path:
                        inbox = options.data_dir / "trends"
                        # Only Google exports in this dedicated folder, never inventory files.
                        csv_path = max(
                            inbox.glob("trending*JP*.csv"),
                            default=None,
                            key=lambda p: (p.stat().st_mtime_ns, p.name),
                        )
                    trends = update_trends(
                        store, now, csv_path, force=options.force, retry=options.retry, offline=offline
                    )
                    if csv_path and trends["csv"].get("error"):
                        print("Google トレンド CSV 取込失敗 " + trends["csv"]["error"], flush=True)
                    if offline:
                        store.put("trend_as_of", stamp(now))
                    report = build_report(store, now, assets, save=not offline)
        finally:
            store.close()
    path = directory / "index.html"
    render(report, path)
    baseline = sum(card["baseline"] for card in report["cards"])
    errors = [s for s, row in report["feeds"].items() if row.get("error") and row["error"] != "未接続"]
    errors.extend(
        "トレンド " + source for source in ("rss", "csv") if report["trends"][source].get("error")
    )
    print(
        f"通常 {len(report['cards']) - baseline} 件 / 初回同期 {baseline} 件 / 欠測 {', '.join(errors) or 'なし'}"
    )
    print(path.resolve(), flush=True)


def main():
    parser = argparse.ArgumentParser(description="社内向け脆弱性速報 HTML の生成")
    parser.add_argument("command", choices=("demo", "sync", "watch", "render"))
    parser.add_argument("--inventory", type=Path, help="社内台帳 CSV")
    parser.add_argument("--data-dir", type=Path, default=Path("var"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--force", action="store_true", help="全取得先を今すぐ確認する")
    mode.add_argument("--retry", action="store_true", help="欠測中の取得先のみ再試行する")
    parser.add_argument("--trends-csv", type=Path, help="日本のGoogleトレンド急上昇CSVを追加（任意）")
    options = parser.parse_args()
    if options.command == "demo" and options.trends_csv:
        parser.error("実データの取込には sync または render を利用してください")
    try:
        while True:
            execute(options)
            if options.command != "watch":
                break
            options.force = False
            options.retry = False
            options.trends_csv = None
            now = datetime.now(JST)
            time.sleep((next_slot(now) - now).total_seconds())
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
