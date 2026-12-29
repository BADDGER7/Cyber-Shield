"""Load Configuration / Load Protected Files and Folders."""
import json
import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    path: Path
    protected_paths: list = field(default_factory=list)
    local_mongo_uri: str = "mongodb://localhost:27017"
    database: str = "fim"
    scan_interval_seconds: float = 60
    sync_interval_seconds: float = 15
    exclude: list = field(default_factory=list)
    # Read from the environment only, so the password never lands in the project.
    atlas_uri: str = ""

    @classmethod
    def load(cls, path="config.json"):
        path = Path(path).resolve()
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        data.pop("atlas_uri", None)
        cfg = cls(path=path, atlas_uri=os.environ.get("MONGO_ATLAS_URI", ""), **data)
        cfg.protected_paths = [cfg.absolute(p) for p in cfg.protected_paths]
        return cfg

    def absolute(self, p):
        """Relative paths are relative to the config file's folder."""
        p = Path(p).expanduser()
        return os.path.abspath(p if p.is_absolute() else self.path.parent / p)

    def add_path(self, p):
        p = self.absolute(p)
        if p not in self.protected_paths:
            self.protected_paths.append(p)
            self.save()

    def save(self):
        keys = ("protected_paths", "local_mongo_uri", "database",
                "scan_interval_seconds", "sync_interval_seconds", "exclude")
        data = {k: getattr(self, k) for k in keys}
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")
