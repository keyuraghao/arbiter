"""UI state that is remembered but is not configuration: window layout, recent files, saved filters, filter history."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..core.settings import config_dir

DEFAULTS: dict[str, Any] = {
    "geometry": "",
    "dock_state": "",
    "recent_files": [],
    "saved_filters": [],
    "filter_history": [],
}


class UiState:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or config_dir() / "ui-state.json"
        self.data: dict[str, Any] = dict(DEFAULTS)
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if k in DEFAULTS and isinstance(v, type(DEFAULTS[k])):
                        self.data[k] = v
        except (OSError, ValueError):
            pass

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.data[key] = value

    def add_recent(self, path: str, limit: int = 12) -> None:
        path = os.path.abspath(path)
        files = [p for p in self.data["recent_files"] if p != path]
        self.data["recent_files"] = [path, *files][:limit]
        self.save()

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass
