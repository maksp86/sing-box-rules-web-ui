"""Thread-safe and process-safe JSON rule-set storage.

All mutations are serialised with an in-process RLock plus a cross-process
file lock, always re-read the file under the lock, and write atomically
(temp file + ``os.replace``).  Readers return deep copies and transparently
pick up changes made by other processes.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, TypeVar

from filelock import FileLock, Timeout

from errors import ConflictError, NotFoundError, StoreError, ValidationError
from rules import SCOPES, new_ruleset, normalize_ruleset, normalize_value

T = TypeVar("T")


class RuleSetStore:
    def __init__(self, path: str | os.PathLike[str], lock_timeout: float = 15.0):
        self.path = Path(path)
        self._thread_lock = threading.RLock()
        self._lock_path = str(self.path) + ".lock"
        self._lock_timeout = lock_timeout
        self._cache: dict[str, Any] | None = None
        self._cache_sig: tuple[int, int] | None = None

    def _file_lock(self) -> FileLock:
        """Create a lock object for the current call.

        ``filelock`` binds a lock instance to the process that created it and
        refuses to use it in a forked child (e.g. a pre-forked WSGI worker),
        so lock objects must never be cached on long-lived instances.
        """

        return FileLock(self._lock_path, timeout=self._lock_timeout)

    # ------------------------------------------------------------------ io
    def _stat_sig(self) -> tuple[int, int] | None:
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return None
        return (stat.st_mtime_ns, stat.st_size)

    def _read_disk(self) -> dict[str, Any]:
        try:
            with open(self.path, "r", encoding="utf-8") as file:
                raw = json.load(file)
        except FileNotFoundError:
            return new_ruleset()
        except json.JSONDecodeError as exc:
            raise StoreError(f"{self.path.name} is not valid JSON: {exc}") from exc
        except OSError as exc:
            raise StoreError(f"Cannot read {self.path.name}: {exc}") from exc
        try:
            return normalize_ruleset(raw)
        except ValueError as exc:
            raise StoreError(f"{self.path.name}: {exc}") from exc

    def _load_locked(self, force: bool = False) -> dict[str, Any]:
        sig = self._stat_sig()
        if not force and self._cache is not None and sig == self._cache_sig:
            return self._cache
        data = self._read_disk()
        self._cache = data
        self._cache_sig = sig
        return data

    def _save_locked(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
                json.dump(data, file, ensure_ascii=False, indent=2)
                file.write("\n")
                file.flush()
                os.fsync(file.fileno())
            os.replace(tmp_name, self.path)
        except Exception as exc:  # noqa: BLE001 - cleanup then re-raise
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            if isinstance(exc, StoreError):
                raise
            raise StoreError(f"Cannot write {self.path.name}: {exc}") from exc
        self._cache = data
        self._cache_sig = self._stat_sig()

    # --------------------------------------------------------------- public
    def read(self) -> dict[str, Any]:
        """Return a deep copy of the whole rule-set document."""

        with self._thread_lock:
            return copy.deepcopy(self._load_locked())

    def read_fields(self) -> dict[str, list[str]]:
        """Return a deep copy of the editable first rule."""

        with self._thread_lock:
            data = self._load_locked()
            return copy.deepcopy(data["rules"][0])

    def read_with_meta(self) -> dict[str, Any]:
        with self._thread_lock:
            data = self._load_locked()
            fields = {scope: list(data["rules"][0].get(scope) or []) for scope in SCOPES}
            sig = self._cache_sig
            return {
                "fields": fields,
                "exists": sig is not None,
                "mtime": (sig[0] / 1_000_000_000) if sig else None,
            }

    def _mutate(self, fn: Callable[[dict[str, Any]], T]) -> T:
        with self._thread_lock:
            try:
                with self._file_lock():
                    # Always re-read under the file lock so changes made by
                    # another process since our last read are not lost.
                    data = copy.deepcopy(self._load_locked(force=True))
                    result = fn(data)
                    normalize_ruleset(data)
                    self._save_locked(data)
                    return result
            except Timeout as exc:
                raise StoreError("Timed out waiting for the config file lock") from exc

    def add(self, scope: str, value: Any) -> str:
        normalized = normalize_value(scope, value)

        def op(data: dict[str, Any]) -> str:
            target = data["rules"][0][scope]
            if normalized in target:
                raise ConflictError("Already exists")
            target.append(normalized)
            return normalized

        return self._mutate(op)

    def add_many(self, items: list[tuple[str, Any]]) -> dict[str, list[dict[str, str]]]:
        """Validate every item first, then add all of them in one atomic write."""

        prepared: list[tuple[str, str]] = []
        for scope, value in items:
            prepared.append((scope, normalize_value(scope, value)))
        if not prepared:
            return {"added": [], "skipped": []}

        def op(data: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
            added: list[dict[str, str]] = []
            skipped: list[dict[str, str]] = []
            targets = data["rules"][0]
            seen: set[tuple[str, str]] = set()
            for scope, value in prepared:
                key = (scope, value)
                if key in seen:
                    skipped.append({"scope": scope, "value": value, "reason": "duplicate"})
                    continue
                seen.add(key)
                target = targets[scope]
                if value in target:
                    skipped.append({"scope": scope, "value": value, "reason": "exists"})
                else:
                    target.append(value)
                    added.append({"scope": scope, "value": value})
            return {"added": added, "skipped": skipped}

        return self._mutate(op)

    def remove(self, scope: str, value: Any) -> str:
        """Remove an entry; matches the raw stored value first for backwards compatibility."""

        if value is None:
            raise ValidationError("Empty value")
        raw = str(value).strip()
        if not raw:
            raise ValidationError("Empty value")
        try:
            normalized: str | None = normalize_value(scope, raw)
        except ValidationError:
            normalized = None

        def op(data: dict[str, Any]) -> str:
            target = data["rules"][0][scope]
            if raw in target:
                target.remove(raw)
                return raw
            if normalized is not None and normalized in target:
                target.remove(normalized)
                return normalized
            raise NotFoundError("Not exist")

        return self._mutate(op)

    def save(self) -> None:
        """Rewrite the file atomically (also creates it with defaults if missing)."""

        self._mutate(lambda data: None)
