from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

from aegisam.config import Settings
from aegisam.models import Classification
from aegisam.monitor import RealTimeMonitor
from aegisam.pipeline import DetectionPipeline
from aegisam.quarantine import QuarantineManager
from aegisam.scanner import ScanService, full_scan_targets, quick_scan_targets
from aegisam.storage import Database
from aegisam.updates import RuleUpdateManager


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegisam",
        description="Explainable user-mode anti-malware laboratory prototype",
    )
    parser.add_argument("--home", type=Path, help="Override the AegisAM data directory")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init", help="Create the local database, rules, and quarantine layout")

    scan = subparsers.add_parser("scan", help="Scan files or directories")
    scan.add_argument("targets", nargs="*", type=Path)
    scan_mode = scan.add_mutually_exclusive_group()
    scan_mode.add_argument(
        "--quick", action="store_true", help="Scan common user startup locations"
    )
    scan_mode.add_argument(
        "--full", action="store_true", help="Scan all mounted fixed filesystems"
    )
    scan.add_argument("--json", action="store_true", help="Write JSON Lines results")
    scan.add_argument("--report", type=Path, help="Save all results as one JSON report")
    scan.add_argument(
        "--quarantine",
        action="store_true",
        help="Quarantine probable-malicious and malicious results",
    )

    history = subparsers.add_parser("history", help="Show recent scan history")
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--json", action="store_true")

    quarantine = subparsers.add_parser("quarantine", help="Manage isolated files")
    quarantine_commands = quarantine.add_subparsers(dest="quarantine_command", required=True)
    q_list = quarantine_commands.add_parser("list", help="List quarantine records")
    q_list.add_argument("--all", action="store_true", help="Include restored and deleted records")
    q_list.add_argument("--json", action="store_true")
    q_restore = quarantine_commands.add_parser("restore", help="Restore an isolated file")
    q_restore.add_argument("item_id")
    q_restore.add_argument("--to", type=Path)
    q_delete = quarantine_commands.add_parser("delete", help="Permanently delete an isolated file")
    q_delete.add_argument("item_id")
    q_delete.add_argument(
        "--yes-really-delete", action="store_true", help="Required destructive confirmation"
    )

    rules = subparsers.add_parser("rules", help="Verify or install signed rule bundles")
    rule_commands = rules.add_subparsers(dest="rules_command", required=True)
    verify = rule_commands.add_parser("verify", help="Verify a signed rule bundle")
    verify.add_argument("bundle", type=Path)
    verify.add_argument("--public-key", required=True, type=Path)
    install = rule_commands.add_parser("install", help="Install a signed rule bundle")
    install.add_argument("bundle", type=Path)
    install.add_argument("--public-key", required=True, type=Path)
    install.add_argument("--allow-downgrade", action="store_true")

    monitor = subparsers.add_parser("monitor", help="Monitor directories for file changes")
    monitor.add_argument("paths", nargs="+", type=Path)
    monitor.add_argument("--json", action="store_true")

    subparsers.add_parser("gui", help="Launch the PySide6 desktop interface")
    return parser


def _components(home: Path | None) -> tuple[
    Settings, Database, DetectionPipeline, ScanService, QuarantineManager
]:
    settings = Settings.load(home)
    database = Database(settings.database_path)
    pipeline = DetectionPipeline(settings, database)
    scanner = ScanService(settings, pipeline)
    quarantine = QuarantineManager(settings, database)
    return settings, database, pipeline, scanner, quarantine


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "gui":
        from aegisam.gui.app import main as gui_main

        return gui_main(home=args.home)

    settings, database, pipeline, scanner, quarantine = _components(args.home)
    if args.command == "init":
        print(f"AegisAM data directory: {settings.home}")
        print(f"Database: {settings.database_path}")
        print(f"Rules: {settings.active_rules_dir} ({settings.rule_version()})")
        return 0
    if args.command == "scan":
        return _scan_command(args, scanner, quarantine)
    if args.command == "history":
        return _history_command(args, database)
    if args.command == "quarantine":
        return _quarantine_command(args, database, quarantine)
    if args.command == "rules":
        return _rules_command(args, settings)
    if args.command == "monitor":
        return _monitor_command(args, settings, pipeline)
    return 1


def _scan_command(
    args: argparse.Namespace, scanner: ScanService, quarantine: QuarantineManager
) -> int:
    targets = list(args.targets)
    if args.quick:
        targets.extend(quick_scan_targets())
    if args.full:
        targets.extend(full_scan_targets())
    if not targets:
        raise SystemExit("Provide at least one target or use --quick/--full")
    results = []

    def progress(index: int, total: int, path: Path) -> None:
        if not args.json:
            print(f"[{index}/{total}] {path}", file=sys.stderr)

    for result in scanner.scan_targets(targets, progress=progress):
        results.append(result)
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False))
        else:
            print(
                f"{result.classification.value:20} score={result.score:3d} "
                f"{result.path}"
            )
            if result.error:
                print(f"  error: {result.error}")
            for finding in result.findings:
                for reason in finding.reasons:
                    print(f"  {finding.engine}: {reason}")
            for engine, error in result.engine_errors.items():
                print(f"  {engine} error: {error}")
        if args.quarantine and result.should_quarantine and result.path.exists():
            try:
                record = quarantine.quarantine(result.path, result)
                print(f"  quarantined: {record['id']}", file=sys.stderr)
            except Exception as exc:
                print(f"  quarantine failed: {exc}", file=sys.stderr)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            json.dumps([item.to_dict() for item in results], ensure_ascii=False, indent=2)
            + "\n",
            encoding="utf-8",
        )
    serious = {
        Classification.PROBABLE_MALICIOUS,
        Classification.MALICIOUS,
    }
    if any(result.classification in serious for result in results):
        return 2
    return 1 if any(r.error or r.engine_errors for r in results) else 0


def _history_command(args: argparse.Namespace, database: Database) -> int:
    rows = database.list_scans(args.limit)
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    for row in rows:
        print(
            f"{row['scanned_at']} {row['classification']:20} "
            f"score={row['score']:3d} {row['path']}"
        )
    return 0


def _quarantine_command(
    args: argparse.Namespace, database: Database, manager: QuarantineManager
) -> int:
    if args.quarantine_command == "list":
        rows = database.list_quarantine(include_inactive=args.all)
        if args.json:
            print(json.dumps(rows, ensure_ascii=False, indent=2))
        else:
            for row in rows:
                print(
                    f"{row['id']} {row['status']:9} score={row['score']:3d} "
                    f"{row['original_path']}"
                )
        return 0
    if args.quarantine_command == "restore":
        restored = manager.restore(args.item_id, args.to)
        print(restored)
        return 0
    if args.quarantine_command == "delete":
        manager.delete(args.item_id, confirmed=args.yes_really_delete)
        print(f"Deleted quarantine item {args.item_id}")
        return 0
    return 1


def _rules_command(args: argparse.Namespace, settings: Settings) -> int:
    manager = RuleUpdateManager(settings)
    if args.rules_command == "verify":
        print(
            json.dumps(
                manager.verify_bundle(args.bundle, args.public_key),
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    if args.rules_command == "install":
        version = manager.install_bundle(
            args.bundle, args.public_key, allow_downgrade=args.allow_downgrade
        )
        print(f"Installed rule bundle {version}")
        return 0
    return 1


def _monitor_command(
    args: argparse.Namespace, settings: Settings, pipeline: DetectionPipeline
) -> int:
    def on_result(result: Any) -> None:
        if args.json:
            print(json.dumps(result.to_dict(), ensure_ascii=False), flush=True)
        else:
            print(
                f"{result.classification.value:20} score={result.score:3d} {result.path}",
                flush=True,
            )

    monitor = RealTimeMonitor(
        settings,
        pipeline,
        on_result=on_result,
        on_event=lambda message: print(message, file=sys.stderr, flush=True),
    )
    monitor.start(args.paths)
    print("Monitoring. Press Ctrl+C to stop.", file=sys.stderr)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        monitor.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

