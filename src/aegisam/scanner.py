from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from threading import Event

from aegisam.config import Settings
from aegisam.models import ScanResult
from aegisam.pipeline import DetectionPipeline
from aegisam.utils import is_within

ProgressCallback = Callable[[int, int, Path], None]


class ScanService:
    def __init__(self, settings: Settings, pipeline: DetectionPipeline) -> None:
        self.settings = settings
        self.pipeline = pipeline

    def enumerate_files(
        self, targets: Iterable[Path | str], cancel: Event | None = None
    ) -> Iterator[Path]:
        seen: set[Path] = set()
        for raw_target in targets:
            if cancel is not None and cancel.is_set():
                return
            target = Path(raw_target).expanduser()
            if target.is_file():
                resolved = target.resolve()
                if resolved not in seen and not is_within(resolved, self.settings.quarantine_dir):
                    seen.add(resolved)
                    yield resolved
                continue
            if not target.is_dir():
                continue
            base_depth = len(target.resolve().parts)
            for root, directories, files in os.walk(target, followlinks=False):
                if cancel is not None and cancel.is_set():
                    return
                root_path = Path(root)
                depth = len(root_path.resolve().parts) - base_depth
                directories[:] = [
                    name
                    for name in directories
                    if depth < self.settings.max_scan_depth
                    and not is_within(root_path / name, self.settings.quarantine_dir)
                ]
                for name in files:
                    if cancel is not None and cancel.is_set():
                        return
                    candidate = root_path / name
                    try:
                        resolved = candidate.resolve()
                    except OSError:
                        continue
                    if resolved not in seen:
                        seen.add(resolved)
                        yield resolved

    def scan_targets(
        self,
        targets: Iterable[Path | str],
        cancel: Event | None = None,
        pause: Event | None = None,
        progress: ProgressCallback | None = None,
    ) -> Iterator[ScanResult]:
        target_list = list(targets)
        total = (
            len(target_list)
            if target_list and all(Path(target).expanduser().is_file() for target in target_list)
            else 0
        )
        files = self.enumerate_files(target_list, cancel=cancel)
        for index, path in enumerate(files, start=1):
            if cancel is not None and cancel.is_set():
                break
            while pause is not None and pause.is_set():
                if cancel is not None and cancel.is_set():
                    return
                time.sleep(0.1)
            if progress is not None:
                progress(index, total, path)
            yield self.pipeline.scan(path)


def quick_scan_targets() -> list[Path]:
    home = Path.home()
    candidates = [
        home / "Downloads",
        home / "Desktop",
        Path(os.environ.get("TEMP", home / "AppData" / "Local" / "Temp")),
        Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup",
    ]
    return [path for path in candidates if path.exists()]


def full_scan_targets() -> list[Path]:
    try:
        import psutil

        targets = []
        for partition in psutil.disk_partitions(all=False):
            options = {item.lower() for item in partition.opts.split(",")}
            if "cdrom" in options:
                continue
            mount = Path(partition.mountpoint)
            if mount.exists():
                targets.append(mount)
        if targets:
            return targets
    except ImportError:
        pass
    return [Path.home()]

