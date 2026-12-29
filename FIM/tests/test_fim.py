import os
import sys
import time

import mongomock
import pytest
from pymongo.errors import ServerSelectionTimeoutError

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from fim.config import Config
from fim.database import Database
from fim.engine import FIMEngine
from fim.sync import SyncWorker

# Set FIM_TEST_MONGO=mongodb://... to run against a real server.
REAL = os.environ.get("FIM_TEST_MONGO")


@pytest.fixture
def setup(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "a.txt").write_text("alpha")
    (data / "b.txt").write_text("bravo")
    cfg = Config(path=tmp_path / "config.json", protected_paths=[str(data)], exclude=["*.swp"],
                 database=f"fim_test_{time.time_ns()}", local_mongo_uri=REAL or "")
    client = None if REAL else mongomock.MongoClient()
    db = Database(cfg, client)
    engine = FIMEngine(cfg, db)
    engine.ensure_baseline()
    yield data, cfg, db, engine
    engine.stop()
    if REAL:
        db.events.database.client.drop_database(cfg.database)


def kinds(events):
    return sorted(e["type"] for e in events)


def test_clean_scan_is_quiet(setup):
    assert setup[3].scan() == []


def test_create_modify_delete_reported_once(setup):
    data, _, db, engine = setup
    (data / "new.txt").write_text("n")
    (data / "a.txt").write_text("tampered")
    (data / "b.txt").unlink()
    assert kinds(engine.scan()) == ["created", "deleted", "modified"]
    assert engine.scan() == []
    assert db.alerts.count_documents({}) == 3 and db.pending_count() == 3


def test_rename(setup):
    data, _, _, engine = setup
    (data / "a.txt").rename(data / "z.txt")
    events = engine.scan()
    assert kinds(events) == ["renamed"]
    assert events[0]["old_path"].endswith("a.txt")


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_permission(setup):
    data, _, _, engine = setup
    os.chmod(data / "a.txt", 0o777)
    assert kinds(engine.scan()) == ["permission_changed"]


def test_ownership(setup):
    data, _, db, engine = setup
    path = str(data / "a.txt")
    db.baseline.update_one({"_id": path}, {"$set": {"seen.uid": 4321, "trusted.uid": 4321}})
    assert kinds(engine.scan()) == ["ownership_changed"]


def test_restore_and_accept(setup):
    data, _, _, engine = setup
    target = data / "a.txt"
    target.write_text("tampered")
    engine.scan()
    target.write_text("alpha")
    assert kinds(engine.scan()) == ["restored"]
    target.write_text("v2")
    engine.scan()
    engine.accept([str(target)])
    target.write_text("alpha")
    assert kinds(engine.scan()) == ["modified"]  # v2 is the trusted one now


def test_baseline_survives_restart(setup):
    data, cfg, db, _ = setup
    (data / "a.txt").write_text("changed while off")
    again = FIMEngine(cfg, db)
    again.ensure_baseline()
    assert kinds(again.scan()) == ["modified"]


def test_excluded(setup):
    data, _, _, engine = setup
    (data / "x.swp").write_text("x")
    assert engine.scan() == []


def test_single_file_target(tmp_path, setup):
    _, cfg, _, engine = setup
    one = tmp_path / "one.txt"
    one.write_text("1")
    cfg.protected_paths = [str(one)]
    engine.ensure_baseline()
    one.unlink()
    assert kinds(engine.scan()) == ["deleted"]


def test_realtime(setup):
    data, cfg, db, engine = setup
    cfg.scan_interval_seconds = 3600  # so only watchdog can find these
    engine.start()
    time.sleep(1)
    (data / "a.txt").write_text("live change")
    (data / "b.txt").rename(data / "c.txt")
    deadline = time.time() + 8
    while time.time() < deadline and db.events.count_documents({}) < 2:
        time.sleep(0.2)
    time.sleep(1)
    assert kinds(db.recent_events()) == ["modified", "renamed"]


class Offline:
    class admin:
        @staticmethod
        def command(*_):
            raise ServerSelectionTimeoutError("no network")


def test_offline_then_sync(setup):
    data, cfg, db, engine = setup
    (data / "a.txt").write_text("tampered")
    engine.scan()
    offline = SyncWorker(cfg, db, Offline())
    assert offline.sync_once() == 0 and offline.status == "offline" and db.pending_count() == 1
    cloud = mongomock.MongoClient()
    assert SyncWorker(cfg, db, cloud).sync_once() == 1
    assert db.pending_count() == 0
    assert cloud[cfg.database].file_events.count_documents({}) == 1


def test_tamper_hidden_behind_unreadable_is_caught(setup, monkeypatch):
    data, _, _, engine = setup
    target = data / "a.txt"
    target.unlink()
    engine.scan()

    def locked(_):
        raise PermissionError

    with monkeypatch.context() as m:
        m.setattr("fim.scanner.sha256_file", locked)
        target.write_text("evil!")
        assert kinds(engine.scan()) == ["created"]  # never "restored" unread
    assert kinds(engine.scan()) == ["modified"]


@pytest.mark.skipif(sys.platform != "linux", reason="needs raw byte file names")
def test_bad_filename_does_not_stop_scan(setup):
    data, _, _, engine = setup
    open(os.fsencode(data) + b"/bad\xff", "w").close()
    (data / "a.txt").write_text("tampered")
    assert kinds(engine.scan()) == ["modified"]
