"""START: FIM Engine.

  python main.py                  open the window
  python main.py --cli            run without a window (Ctrl+C to stop)
  python main.py --add PATH       protect a file or folder
"""
import argparse
import logging
import sys
import time
from pathlib import Path

from pymongo.errors import PyMongoError

from fim.config import Config
from fim.database import Database
from fim.engine import FIMEngine
from fim.sync import SyncWorker


def main():
    parser = argparse.ArgumentParser(description="File Integrity Monitor")
    parser.add_argument("--config", default=str(Path(__file__).with_name("config.json")))
    parser.add_argument("--add", action="append", default=[], metavar="PATH")
    parser.add_argument("--cli", action="store_true", help="run without the window")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    cfg = Config.load(args.config)
    for path in args.add:
        cfg.add_path(path)
    try:
        db = Database(cfg)
    except PyMongoError:
        sys.exit(f"Cannot reach local MongoDB at {cfg.local_mongo_uri}. Is the MongoDB service running?")
    engine = FIMEngine(cfg, db)
    sync = SyncWorker(cfg, db)

    if not args.cli:
        from fim.gui import run
        run(cfg, db, engine, sync)
        return
    if not cfg.protected_paths:
        sys.exit("Nothing to protect. Use --add PATH first.")
    engine.start()
    sync.start()
    logging.info("Monitoring. Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        sync.stop()


if __name__ == "__main__":
    main()
