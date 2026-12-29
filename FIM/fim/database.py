"""Local MongoDB: baseline, file_events, alerts, sync_queue."""
from pymongo import ASCENDING, DESCENDING, MongoClient


class Database:
    def __init__(self, cfg, client=None):
        client = client or MongoClient(cfg.local_mongo_uri, serverSelectionTimeoutMS=3000)
        client.admin.command("ping")  # fail early with a clear error
        db = client[cfg.database]
        self.baseline = db.baseline      # _id = path, trusted state + last seen state
        self.roots = db.roots            # protected paths that already have a baseline
        self.events = db.file_events
        self.alerts = db.alerts
        self.queue = db.sync_queue
        self.queue.create_index([("status", ASCENDING), ("created", ASCENDING)])
        self.events.create_index([("time", DESCENDING)])

    def recent_events(self, limit=200):
        return list(self.events.find().sort("time", DESCENDING).limit(limit))

    def pending_count(self):
        return self.queue.count_documents({"status": "pending"})
