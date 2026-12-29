# FIM - File Integrity Monitor

## Run
1. Install Python 3.10+ and MongoDB Community Server (keep the MongoDB service running).
2. `pip install -r requirements.txt`
3. `python main.py`  ->  Add folder / Add file  ->  Start / Stop

Without the window: `python main.py --add "C:\path\to\folder" --cli`
(Linux may need `sudo apt install python3-tk` for the window.)

### GUI
- **One tab per protected file or folder** (plus an "All events" tab), so several
  paths can be kept under surveillance at the same time, each with its own event list.
- Every event row shows **old hash → new hash** (hover a cell for the full SHA-256),
  so a detected change is visible at a glance.
- **Close a tab**: each path tab ends with a ``×``. Clicking it stops monitoring that
  path and deletes its baseline, events and alerts (logs).
- **Custom name**: when you add a file or folder you are asked for a display name,
  which is used as the tab label instead of the raw path.
- **"⏻ Start / ⏻ Stop"** button uses a coloured power symbol — green to start
  monitoring, red to stop.
- "Accept selected" trusts the current state of the selected files in the active tab.

### Cloud sync (optional)
Set the Atlas connection string before starting. It is read from the environment only.

    PowerShell:  $env:MONGO_ATLAS_URI = "mongodb+srv://USER:PASS@cluster.../"
    Linux/macOS: export MONGO_ATLAS_URI="mongodb+srv://USER:PASS@cluster.../"

Without it, or while offline, events wait in `sync_queue`. Synced events include
full file paths and the computer name.

## Flowchart -> code
| Step | Where |
|---|---|
| Load configuration / protected paths | `fim/config.py`, `config.json` |
| Scan, metadata, SHA-256 | `fim/scanner.py` |
| Baseline, Watchdog + 60 s scan, compare, classify, events, alerts | `fim/engine.py` |
| Local MongoDB collections | `fim/database.py` |
| Queue, internet check, Atlas sync, verify, mark synced | `fim/sync.py` |
| Notify user | `fim/gui.py` (bell + window), log output |

## Choices that go beyond the flowchart
- **The baseline is never overwritten automatically.** Each file keeps a *trusted* state and
  a *last seen* state, so a change is reported once, not every 60 s. "Accept selected"
  is how you make a change trusted.
- Changes made while the FIM was off are reported at the next start.
- Monitoring doesn't wait for cloud sync; sync runs in its own thread.
- Extra event types: `restored` and `baseline_accepted`.

## For the front end
    from fim.config import Config
    from fim.database import Database
    from fim.engine import FIMEngine

    cfg = Config.load("config.json"); db = Database(cfg)
    engine = FIMEngine(cfg, db, on_alert=print)   # called from a background thread
    cfg.add_path("some/folder")                   # add paths while stopped
    engine.start(); engine.scan(); engine.accept([path]); engine.stop()
    db.recent_events()

## Limitations
- On Windows, ownership and ACL changes are not detected (only the read-only flag).
- Every file is re-hashed each scan; very large folders need a longer `scan_interval_seconds`.
- A file renamed *and* edited between two checks shows as deleted + created.
- Symlinks are not followed. Names in `exclude` are not monitored.
- Anyone with write access to the local MongoDB can alter the baseline. Enable MongoDB
  authentication and put the user in `local_mongo_uri` for real use.

## Tests
`pytest tests` (uses an in-memory MongoDB stand-in).
To test on your server: set `FIM_TEST_MONGO=mongodb://localhost:27017` first.
