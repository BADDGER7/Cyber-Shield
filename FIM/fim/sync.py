"""Internet Available? -> Sync Worker -> Atlas -> Verify -> Mark Synced."""
import logging
import threading
from datetime import datetime, timezone

from pymongo import MongoClient
from pymongo.errors import PyMongoError

log = logging.getLogger("fim.sync")


class SyncWorker:
    def __init__(self, cfg, db, cloud_client=None):
        self.cfg = cfg
        self.db = db
        self._client = cloud_client
        self.status = "not configured" if not (cfg.atlas_uri or cloud_client) else "waiting"
        self._stop = threading.Event()
        self._thread = None

    def _cloud(self):
        if self._client is None:
            self._client = MongoClient(self.cfg.atlas_uri, serverSelectionTimeoutMS=4000)
        return self._client

    def sync_once(self):
        """Push pending items, oldest first. Returns how many were confirmed."""
        if not (self.cfg.atlas_uri or self._client):
            return 0
        done = 0
        try:
            cloud = self._cloud()
            cloud.admin.command("ping")  # "Internet Available?" = can we reach Atlas
            for item in list(self.db.queue.find({"status": "pending"}).sort("created", 1).limit(500)):
                if self._stop.is_set():
                    break
                target = cloud[self.cfg.database][item["collection"]]
                doc = item["document"]
                # upsert by _id: retrying after a dropped connection can't duplicate
                target.replace_one({"_id": doc["_id"]}, doc, upsert=True)
                if target.find_one({"_id": doc["_id"]}, {"_id": 1}):
                    self.db.queue.update_one(
                        {"_id": item["_id"]},
                        {"$set": {"status": "synced", "synced_at": datetime.now(timezone.utc)}})
                    done += 1
                else:
                    self.db.queue.update_one({"_id": item["_id"]}, {"$inc": {"attempts": 1}})
            self.status = "online"
        except PyMongoError as exc:
            self.status = "offline"
            log.info("Cloud unreachable, items stay pending: %s", type(exc).__name__)
        return done

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.sync_once()
            except Exception:
                log.exception("Sync failed")
            self._stop.wait(self.cfg.sync_interval_seconds)

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
