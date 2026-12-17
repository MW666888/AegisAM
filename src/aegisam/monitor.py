from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aegisam.config import Settings
from aegisam.models import ScanResult
from aegisam.pipeline import DetectionPipeline
from aegisam.utils import is_within

ResultCallback = Callable[[ScanResult], None]
EventCallback = Callable[[str], None]


class RealTimeMonitor:
    def __init__(
        self,
        settings: Settings,
        pipeline: DetectionPipeline,
        on_result: ResultCallback | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self.on_result = on_result
        self.on_event = on_event
        self._queue: queue.Queue[Path] = queue.Queue(maxsize=settings.monitor_queue_size)
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._observer: Any | None = None
        self._last_seen: dict[Path, float] = {}

    def start(self, paths: list[Path]) -> None:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError as exc:
            raise RuntimeError("watchdog is required for real-time monitoring") from exc

        monitor = self

        class Handler(FileSystemEventHandler):
            def on_created(self, event: Any) -> None:
                self._submit(event)

            def on_modified(self, event: Any) -> None:
                self._submit(event)

            def on_moved(self, event: Any) -> None:
                destination = getattr(event, "dest_path", None)
                if destination:
                    monitor.submit(Path(destination))

            @staticmethod
            def _submit(event: Any) -> None:
                if not getattr(event, "is_directory", True):
                    monitor.submit(Path(str(event.src_path)))

        observer = Observer()
        handler = Handler()
        scheduled = 0
        for path in paths:
            if path.is_dir() and not is_within(path, self.settings.quarantine_dir):
                observer.schedule(handler, str(path), recursive=True)
                scheduled += 1
        if not scheduled:
            raise ValueError("No valid monitoring directories were supplied")
        self._stop.clear()
        self._worker = threading.Thread(target=self._work, daemon=True, name="aegisam-monitor")
        self._worker.start()
        observer.start()
        self._observer = observer

    def submit(self, path: Path) -> None:
        if is_within(path, self.settings.quarantine_dir):
            return
        now = time.monotonic()
        previous = self._last_seen.get(path, 0.0)
        if now - previous < self.settings.monitor_debounce_seconds:
            return
        self._last_seen[path] = now
        try:
            self._queue.put_nowait(path)
        except queue.Full:
            if self.on_event is not None:
                self.on_event(f"Monitor queue full; deferred catch-up needed for {path.parent}")

    def stop(self) -> None:
        self._stop.set()
        observer = self._observer
        if observer is not None:
            observer.stop()
            observer.join(timeout=5)
        if self._worker is not None:
            self._worker.join(timeout=5)
        self._observer = None
        self._worker = None

    def _work(self) -> None:
        while not self._stop.is_set():
            try:
                path = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                if self._wait_until_stable(path):
                    result = self.pipeline.scan(path)
                    if self.on_result is not None:
                        self.on_result(result)
            finally:
                self._queue.task_done()

    def _wait_until_stable(self, path: Path) -> bool:
        deadline = time.monotonic() + 10.0
        previous: tuple[int, int] | None = None
        stable_since = time.monotonic()
        while time.monotonic() < deadline and not self._stop.is_set():
            try:
                stat = path.stat()
            except OSError:
                return False
            current = (stat.st_size, stat.st_mtime_ns)
            if current != previous:
                previous = current
                stable_since = time.monotonic()
            elif time.monotonic() - stable_since >= self.settings.monitor_stability_seconds:
                return path.is_file()
            time.sleep(0.2)
        return False

