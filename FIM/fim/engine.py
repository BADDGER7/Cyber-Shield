"""FIM engine: baseline, monitoring, change detection, classification, events, alerts.

Each baseline record holds two states:
  trusted - what the file is supposed to look like (changes only via accept())
  seen    - what was last reported
An event fires when the disk differs from `seen`, so one change is reported once
instead of every 60 seconds, while `trusted` is never silently overwritten.
"""
import logging
import os
import socket
import threading
import uuid
from datetime import datetime, timezone

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from . import scanner

log = logging.getLogger("fim")

SEVERITY = {
    "created": "medium", "modified": "high", "deleted": "high", "renamed": "medium",
    "permission_changed": "medium", "ownership_changed": "medium",
    "restored": "low", "baseline_accepted": "info",
}
DEBOUNCE_SECONDS = 0.5


def now():
    return datetime.now(timezone.utc)


def differences(old, new):
    """Compare two states of the same path and name what changed."""
    changes = []
    # An unreadable file has no hash; that alone doesn't prove the content changed.
    if old["sha256"] and new["sha256"] and old["sha256"] != new["sha256"]:
        changes.append("modified")
    if old["mode"] != new["mode"]:
        changes.append("permission_changed")
    if (old["uid"], old["gid"]) != (new["uid"], new["gid"]):
        changes.append("ownership_changed")
    return changes


class _Handler(FileSystemEventHandler):
    """Real-time monitoring. It only records *which* paths to look at."""

    def __init__(self, engine):
        self.engine = engine

    def on_any_event(self, event):
        if event.event_type not in ("created", "modified", "deleted", "moved"):
            return
        if event.is_directory:
            if event.event_type != "modified":  # folder moved/removed: rescan all
                self.engine._mark(None)
            return
        for path in (event.src_path, getattr(event, "dest_path", "")):
            if path:
                self.engine._mark(os.path.abspath(os.fsdecode(path)))


class FIMEngine:
    def __init__(self, cfg, db, on_alert=None):
        self.cfg = cfg
        self.db = db
        self.on_alert = on_alert or (lambda alert: None)
        self.host = socket.gethostname()
        self.last_scan = None
        self._lock = threading.RLock()       # watchdog and periodic scan never overlap
        self._dirty_lock = threading.Lock()
        self._dirty = set()
        self._full = False
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._threads = []
        self._observer = None

    # ---------- baseline ----------
    def _root_of(self, path):
        try:
            path.encode("utf-8")
        except UnicodeEncodeError:  # MongoDB can't store it; don't let it abort the scan
            log.warning("Cannot track a file name that is not valid UTF-8: %r", path)
            return None
        for root in self.cfg.protected_paths:
            if scanner.is_under(path, root) and not scanner.is_excluded(path, root, self.cfg.exclude):
                return root
        return None

    def ensure_baseline(self):
        """Baseline Exists? If not, Create Trusted Baseline (per protected path)."""
        with self._lock:
            for root in self.cfg.protected_paths:
                if self.db.roots.find_one({"_id": root}):
                    continue
                if not os.path.exists(root):
                    log.warning("Protected path does not exist, not baselined: %s", root)
                    continue
                count = 0
                for path in scanner.walk(root, self.cfg.exclude):
                    state = scanner.snapshot(path)
                    if state and not self.db.baseline.find_one({"_id": path}):
                        self.db.baseline.insert_one(
                            {"_id": path, "trusted": state, "seen": state, "last_checked": now()})
                        count += 1
                self.db.roots.insert_one({"_id": root, "created": now()})
                log.info("Baseline created for %s (%d files)", root, count)

    def accept(self, paths):
        """The user confirms these changes are legitimate: trust the current state."""
        with self._lock:
            for path in paths:
                record = self.db.baseline.find_one({"_id": path})
                if not record or record["seen"] == record["trusted"]:
                    continue
                if record["seen"] is None:
                    self.db.baseline.delete_one({"_id": path})
                else:
                    self.db.baseline.update_one({"_id": path}, {"$set": {"trusted": record["seen"]}})
                self._record("baseline_accepted", path, record["trusted"], record["seen"], alert=False)

    # ---------- change detection ----------
    def scan(self):
        """Periodic scan: every file on disk plus every file we expect to be there."""
        with self._lock:
            paths = set()
            for root in self.cfg.protected_paths:
                paths.update(scanner.walk(root, self.cfg.exclude))
            paths.update(r["_id"] for r in self.db.baseline.find({}, {"_id": 1})
                         if self._root_of(r["_id"]))
            events = self.check(paths)
            self.last_scan = now()
            return events

    def check(self, paths):
        """Hash the current files, compare with the local baseline, classify."""
        with self._lock:
            events, gone, new = [], [], []
            for path in sorted(paths):
                if not self._root_of(path):
                    continue
                record = self.db.baseline.find_one({"_id": path})
                seen = record["seen"] if record else None
                current = scanner.snapshot(path)
                if seen is None and current is None:
                    continue
                if seen is None:
                    new.append((path, record, current))
                elif current is None:
                    gone.append((path, record))
                else:
                    events += self._compare(path, record, current)

            # A disappearance + an appearance of the same file (same ID, same hash) is a rename.
            for path, record, current in new:
                match = next((g for g in gone
                              if g[1]["seen"]["file_id"] == current["file_id"]
                              and g[1]["seen"]["sha256"] == current["sha256"]), None)
                if match:
                    gone.remove(match)
                    old_path, old_record = match
                    events.append(self._record("renamed", path, old_record["seen"], current,
                                               old_path=old_path))
                    self._set_seen(old_path, old_record, None)
                elif record and record["trusted"]:  # a deleted file came back
                    # Only claim "restored" if the content could actually be read and compared.
                    kinds = (differences(record["trusted"], current)
                             or ["restored" if current["sha256"] else "created"])
                    events += [self._record(k, path, record["trusted"], current) for k in kinds]
                else:
                    events.append(self._record("created", path, None, current))
                self._set_seen(path, record, current)

            for path, record in gone:
                events.append(self._record("deleted", path, record["seen"], None))
                self._set_seen(path, record, None)
            return events

    def _compare(self, path, record, current):
        trusted = record["trusted"]
        seen = record["seen"]
        if seen["sha256"] is None and trusted:  # was unreadable: compare with trusted content
            seen = {**seen, "sha256": trusted["sha256"]}
        kinds = differences(seen, current)
        if current["sha256"] is None:  # keep the last known hash while unreadable
            current = {**current, "sha256": seen["sha256"]}
        if kinds and trusted and trusted["sha256"] and not differences(trusted, current):
            kinds = ["restored"]
        events = [self._record(k, path, record["seen"], current) for k in kinds]
        # Hash and metadata match -> this just updates Last Checked Time.
        self._set_seen(path, record, current)
        return events

    def _set_seen(self, path, record, state):
        if state is None and (record is None or record["trusted"] is None):
            self.db.baseline.delete_one({"_id": path})  # an untrusted file that is gone again
            return
        self.db.baseline.update_one(
            {"_id": path},
            {"$set": {"seen": state, "last_checked": now()}, "$setOnInsert": {"trusted": None}},
            upsert=True)

    # ---------- events and alerts ----------
    def _record(self, kind, path, old, new, old_path=None, alert=True):
        """Generate Security Event -> file_events, alert, sync queue."""
        event = {
            "_id": uuid.uuid4().hex, "time": now(), "host": self.host,
            "type": kind, "severity": SEVERITY[kind], "path": path, "old_path": old_path,
            "old": old, "new": new,
        }
        self.db.events.insert_one(event)
        self.db.queue.insert_one({
            "_id": event["_id"], "created": event["time"], "collection": "file_events",
            "document": event, "status": "pending", "attempts": 0,
        })
        log.warning("%s: %s%s", kind.upper(), f"{old_path} -> " if old_path else "", path)
        if alert:
            note = {"_id": event["_id"], "time": event["time"], "severity": event["severity"],
                    "message": f"{kind.replace('_', ' ')}: {path}"}
            self.db.alerts.insert_one(note)
            try:
                self.on_alert(note)  # Notify User
            except Exception:
                log.exception("Alert callback failed")
        return event

    # ---------- monitoring threads ----------
    def _mark(self, path):
        with self._dirty_lock:
            if path is None:
                self._full = True
            elif self._root_of(path):
                self._dirty.add(path)
            else:
                return
        self._wake.set()

    def _realtime_loop(self):
        while not self._stop.is_set():
            self._wake.wait()
            if self._stop.wait(DEBOUNCE_SECONDS):  # let a burst of writes finish
                return
            with self._dirty_lock:
                paths, full = self._dirty, self._full
                self._dirty, self._full = set(), False
                self._wake.clear()
            try:
                self.scan() if full else self.check(paths)
            except Exception:
                log.exception("Real-time check failed")

    def _periodic_loop(self):
        while True:
            try:
                self.scan()  # first pass also catches changes made while we were off
            except Exception:
                log.exception("Periodic scan failed")
            if self._stop.wait(self.cfg.scan_interval_seconds):
                return

    @property
    def running(self):
        return bool(self._threads)

    def start(self):
        if self.running:
            return
        self._stop.clear()
        self._wake.clear()
        self.ensure_baseline()
        self._observer = Observer()
        handler = _Handler(self)
        watches = set()
        for root in self.cfg.protected_paths:
            if os.path.isdir(root):
                watches.add((root, True))
            elif os.path.isdir(os.path.dirname(root)):
                watches.add((os.path.dirname(root), False))  # single file: watch its folder
        for folder, recursive in watches:
            try:
                self._observer.schedule(handler, folder, recursive=recursive)
            except OSError as exc:
                log.warning("Cannot watch %s (%s); periodic scan still covers it", folder, exc)
        self._observer.start()
        self._threads = [threading.Thread(target=t, daemon=True)
                         for t in (self._realtime_loop, self._periodic_loop)]
        for thread in self._threads:
            thread.start()

    def stop(self):
        if not self.running:
            return
        self._stop.set()
        self._wake.set()
        self._observer.stop()
        self._observer.join()
        for thread in self._threads:
            thread.join(timeout=10)
        self._threads = []
