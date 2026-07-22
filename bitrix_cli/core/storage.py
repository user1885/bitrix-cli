"""Profile storage: ~/.bitrix-cli/credentials.json, written atomically."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .errors import StorageError

VERSION = 1
DEFAULT_PROFILE = "default"


def home_dir() -> Path:
    override = os.environ.get("BITRIX_CLI_HOME")
    return Path(override) if override else Path.home() / ".bitrix-cli"


def credentials_path() -> Path:
    return home_dir() / "credentials.json"


class Storage:
    """Reads and writes credentials.json."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or credentials_path()

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": VERSION, "profiles": {}}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise StorageError(
                f"storage is corrupted: {self.path} ({exc})",
                hint="delete the file or fix the JSON by hand",
            ) from exc
        except OSError as exc:
            raise StorageError(f"could not read {self.path}: {exc}") from exc

        if not isinstance(raw, dict) or not isinstance(raw.get("profiles"), dict):
            raise StorageError(f"unexpected structure in {self.path}")
        return raw

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Write to a temp file alongside and swap it in: a crash won't blank the tokens.
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=".credentials-")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
            _restrict(tmp)
            os.replace(tmp, self.path)
        except OSError as exc:
            tmp.unlink(missing_ok=True)
            raise StorageError(f"could not write {self.path}: {exc}") from exc

    def list_profiles(self) -> list[str]:
        return sorted(self._read()["profiles"])

    def get(self, name: str = DEFAULT_PROFILE) -> dict[str, Any]:
        """The profile, or an empty dict if it does not exist yet."""
        return self._read()["profiles"].get(name, {})

    def require(self, name: str = DEFAULT_PROFILE) -> dict[str, Any]:
        profile = self.get(name)
        if not profile:
            known = self.list_profiles()
            raise StorageError(
                f"profile '{name}' not found in {self.path}",
                hint=f"available: {', '.join(known)}" if known else "run `bitrix-cli auth login` first",
            )
        return profile

    def update(self, name: str, values: dict[str, Any]) -> dict[str, Any]:
        """Merge values into the profile. None values are ignored so nothing gets wiped."""
        data = self._read()
        profile = data["profiles"].get(name, {})
        profile.update({k: v for k, v in values.items() if v is not None})
        profile["updated_at"] = datetime.now(tz=UTC).isoformat()
        data["profiles"][name] = profile
        data["version"] = VERSION
        self._write(data)
        return profile

    def delete(self, name: str) -> None:
        data = self._read()
        if name not in data["profiles"]:
            raise StorageError(f"profile '{name}' not found")
        del data["profiles"][name]
        self._write(data)


def _restrict(path: Path) -> None:
    """Permissions 0600. On Windows chmod means next to nothing — see warn_if_insecure()."""
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def insecure_permissions_warning() -> str | None:
    """Warning text if the file sits with permissions other users can see through."""
    if sys.platform == "win32":
        return (
            "on Windows file permissions are not restricted via chmod; "
            f"check access to {credentials_path()} by hand"
        )
    path = credentials_path()
    if not path.exists():
        return None
    mode = path.stat().st_mode & 0o077
    if mode:
        return f"{path} is readable by other users (mode {mode:03o}), expected 0600"
    return None
