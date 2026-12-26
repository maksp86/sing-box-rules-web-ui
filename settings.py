"""Application settings: environment defaults plus a persisted settings.json."""

from __future__ import annotations

import json
import os
import tempfile
import threading
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from filelock import FileLock, Timeout

from errors import StoreError, ValidationError

PERSISTED_FIELDS: tuple[str, ...] = (
    "clash_api_url",
    "clash_api_secret",
    "reload_command",
    "singbox_config_path",
    "exclude_rule_set_tag",
    "direct_outbound_tag",
    "stalled_min_age",
    "stalled_max_bytes",
)

INT_FIELDS = {"stalled_min_age", "stalled_max_bytes"}


@dataclass
class Settings:
    clash_api_url: str = "http://127.0.0.1:9090"
    clash_api_secret: str = ""
    reload_command: str = ""
    singbox_config_path: str = ""
    ruleset_file: str = "ruleset.json"
    exclude_file: str = "exclude.json"
    exclude_rule_set_tag: str = "exclude-direct"
    direct_outbound_tag: str = "direct"
    stalled_min_age: int = 60
    stalled_max_bytes: int = 1024
    dashboard_url: str = ""
    host: str = "127.0.0.1"
    port: int = 5000
    debug: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_dotenv(path: Path) -> None:
    """Minimal .env loader (KEY=VALUE lines, optional quotes, comments)."""

    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value


def _env_first(env: Mapping[str, str], *names: str, default: str = "") -> str:
    for name in names:
        value = env.get(name)
        if value is not None and value != "":
            return value
    return default


def _env_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValidationError(f"{name} must be an integer") from exc


def _env_bool(env: Mapping[str, str], *names: str, default: bool = False) -> bool:
    raw = _env_first(env, *names, default="")
    if raw == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class SettingsManager:
    """Holds the effective settings; ``settings.json`` overrides env defaults."""

    def __init__(
        self,
        base_dir: str | os.PathLike[str],
        env: Mapping[str, str] | None = None,
        settings_file: str | os.PathLike[str] | None = None,
    ):
        self.base_dir = Path(base_dir).resolve()
        self.env = dict(os.environ if env is None else env)
        env_settings_file = self.env.get("SETTINGS_FILE", "").strip()
        if settings_file is not None:
            self.settings_file = Path(settings_file)
        elif env_settings_file:
            self.settings_file = Path(env_settings_file)
        else:
            self.settings_file = self.base_dir / "settings.json"
        if not self.settings_file.is_absolute():
            self.settings_file = (self.base_dir / self.settings_file).resolve()
        self._lock = threading.RLock()
        self._lock_path = str(self.settings_file) + ".lock"
        self._lock_timeout = 15.0
        self._settings = self._load()

    def _file_lock(self) -> FileLock:
        """Create a lock object for the current call (never reuse across fork)."""

        return FileLock(self._lock_path, timeout=self._lock_timeout)

    # --------------------------------------------------------------- loading
    def _env_defaults(self) -> Settings:
        env = self.env
        ruleset_file = _env_first(env, "RULESET_FILE", default="ruleset.json")
        exclude_file = _env_first(env, "EXCLUDE_FILE", default="exclude.json")
        dashboard_url = _env_first(env, "DASHBOARD_URL", "DASHBOARD_HREF", default="").strip()
        if dashboard_url:
            parsed_dashboard = urlparse(dashboard_url)
            if parsed_dashboard.scheme and parsed_dashboard.scheme not in ("http", "https"):
                raise ValidationError(
                    "DASHBOARD_URL must be an http(s) URL or a relative path"
                )
        return Settings(
            clash_api_url=_env_first(
                env, "SINGBOX_CLASH_API_URL", "CLASH_API_URL", default="http://127.0.0.1:9090"
            ),
            clash_api_secret=_env_first(env, "SINGBOX_CLASH_API_SECRET", "CLASH_API_SECRET"),
            reload_command=_env_first(env, "SINGBOX_RELOAD_COMMAND"),
            singbox_config_path=_env_first(env, "SINGBOX_CONFIG_PATH"),
            ruleset_file=ruleset_file,
            exclude_file=exclude_file,
            exclude_rule_set_tag=_env_first(env, "EXCLUDE_RULE_SET_TAG", default="exclude-direct"),
            direct_outbound_tag=_env_first(env, "SINGBOX_DIRECT_TAG", default="direct"),
            stalled_min_age=_env_int(env, "STALLED_MIN_AGE", 60),
            stalled_max_bytes=_env_int(env, "STALLED_MAX_BYTES", 1024),
            dashboard_url=dashboard_url,
            host=_env_first(env, "HOST", default="127.0.0.1"),
            port=_env_int(env, "PORT", 5000),
            debug=_env_bool(env, "FLASK_DEBUG", "DEBUG", default=False),
        )

    def _load(self) -> Settings:
        settings = self._env_defaults()
        # Resolve path-like fields relative to the project directory.
        settings.ruleset_file = str(self._resolve_path(settings.ruleset_file))
        settings.exclude_file = str(self._resolve_path(settings.exclude_file))
        settings.singbox_config_path = (
            str(self._resolve_path(settings.singbox_config_path))
            if settings.singbox_config_path.strip()
            else ""
        )
        settings = self._apply_validated(settings, asdict(settings))

        if self.settings_file.is_file():
            try:
                raw = json.loads(self.settings_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise StoreError(f"Cannot read {self.settings_file.name}: {exc}") from exc
            if not isinstance(raw, dict):
                raise StoreError(f"{self.settings_file.name} must contain a JSON object")
            patch = {key: raw[key] for key in PERSISTED_FIELDS if key in raw}
            settings = self._apply_validated(settings, patch)
        return settings

    # ------------------------------------------------------------ validation
    def _resolve_path(self, value: str) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = self.base_dir / path
        return path.resolve()

    def _coerce(self, name: str, value: Any) -> Any:
        if name in INT_FIELDS:
            if isinstance(value, bool):
                raise ValidationError(f"{name} must be an integer")
            if isinstance(value, int):
                number = value
            else:
                text = str(value).strip()
                if text == "":
                    raise ValidationError(f"{name} must be an integer")
                try:
                    number = int(text)
                except ValueError as exc:
                    raise ValidationError(f"{name} must be an integer") from exc
            if number < 0:
                raise ValidationError(f"{name} must be zero or greater")
            if name == "stalled_min_age" and number > 30 * 24 * 3600:
                raise ValidationError("stalled_min_age is unreasonably large")
            return number

        if not isinstance(value, str):
            value = "" if value is None else str(value)
        text = value.strip()
        if name == "clash_api_url":
            if not text:
                raise ValidationError("Clash API URL is required")
            parsed = urlparse(text)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValidationError("Clash API URL must be an http:// or https:// URL")
            return text.rstrip("/")
        if name == "singbox_config_path":
            return str(self._resolve_path(text)) if text else ""
        if name in ("exclude_rule_set_tag", "direct_outbound_tag"):
            if not text:
                raise ValidationError(f"{name} must not be empty")
            if any(ch.isspace() for ch in text):
                raise ValidationError(f"{name} must not contain whitespace")
            return text
        if name == "clash_api_secret":
            return value.strip()
        if name == "reload_command":
            return value.strip()
        return text

    def _apply_validated(self, settings: Settings, patch: Mapping[str, Any]) -> Settings:
        changes: dict[str, Any] = {}
        for name, value in patch.items():
            if name not in PERSISTED_FIELDS:
                continue
            changes[name] = self._coerce(name, value)
        return replace(settings, **changes)

    # --------------------------------------------------------------- public
    def get(self) -> Settings:
        with self._lock:
            return replace(self._settings)

    def update(self, patch: Mapping[str, Any]) -> Settings:
        if not isinstance(patch, Mapping):
            raise ValidationError("Settings payload must be an object")
        with self._lock:
            try:
                with self._file_lock():
                    unknown = [key for key in patch if key not in PERSISTED_FIELDS]
                    if unknown:
                        raise ValidationError(f"Unknown setting(s): {', '.join(sorted(unknown))}")
                    # Re-read under the lock so concurrent editors/processes
                    # do not overwrite each other's changes.
                    updated = self._apply_validated(self._load(), patch)
                    self._write_locked(updated)
                    self._settings = updated
                    return replace(updated)
            except Timeout as exc:
                raise StoreError("Timed out waiting for the settings file lock") from exc

    def _write_locked(self, settings: Settings) -> None:
        self.settings_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {key: getattr(settings, key) for key in PERSISTED_FIELDS}
        fd, tmp_name = tempfile.mkstemp(
            prefix=self.settings_file.name + ".",
            suffix=".tmp",
            dir=str(self.settings_file.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
                json.dump(payload, file, ensure_ascii=False, indent=2)
                file.write("\n")
                file.flush()
                os.fsync(file.fileno())
            os.replace(tmp_name, self.settings_file)
        except OSError as exc:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise StoreError(f"Cannot write {self.settings_file.name}: {exc}") from exc
