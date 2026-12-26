"""sing-box config wiring for the exclude rule-set and reload command."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import hjson
from filelock import FileLock, Timeout

from errors import StoreError, ValidationError


def build_exclude_snippet(
    exclude_path: str | os.PathLike[str],
    tag: str = "exclude-direct",
    direct_tag: str = "direct",
) -> dict[str, Any]:
    """Return the route config needed to send exclude rule-set entries direct."""

    return {
        "route": {
            "rules": [
                {
                    "rule_set": [tag],
                    "outbound": direct_tag,
                }
            ],
            "rule_set": [
                {
                    "tag": tag,
                    "type": "local",
                    "format": "source",
                    "path": str(Path(exclude_path).expanduser().resolve()),
                }
            ],
        }
    }


def _to_plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _to_plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_to_plain(item) for item in value]
    return value


def _read_config_text(path: Path) -> tuple[str, dict[str, Any], bool]:
    """Read a sing-box config.

    Returns ``(text, data, is_standard_json)``.  Parsing is delegated to hjson,
    which understands sing-box's comments (``#``, ``//``, ``/* */``) and
    trailing commas.  ``is_standard_json`` is False for such JSONC files.
    """

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ValidationError(f"File not found: {path}") from exc
    except OSError as exc:
        raise ValidationError(f"Cannot read {path}: {exc}") from exc
    try:
        data = _to_plain(hjson.loads(text))
    except hjson.HjsonDecodeError as exc:
        raise ValidationError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{path} must contain a JSON object")
    try:
        json.loads(text)
        is_standard_json = True
    except json.JSONDecodeError:
        is_standard_json = False
    return text, data, is_standard_json


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp_name, path)
    except OSError as exc:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise StoreError(f"Cannot write {path}: {exc}") from exc


def _rule_set_refs(rule: dict[str, Any]) -> tuple[list[str], bool]:
    refs = rule.get("rule_set")
    if isinstance(refs, str):
        return [refs], False
    if isinstance(refs, list):
        return [str(ref) for ref in refs], True
    return [], True


def _wire_config_data(
    original: dict[str, Any],
    exclude_file: Path,
    tag: str,
    direct_tag: str,
) -> dict[str, Any]:
    """Return the desired sing-box config data with exclude wiring applied."""

    cfg = copy.deepcopy(original)

    route = cfg.get("route")
    if route is None:
        route = {}
        cfg["route"] = route
    if not isinstance(route, dict):
        raise ValidationError("'route' must be an object in sing-box config")

    rule_sets = route.get("rule_set")
    if rule_sets is None:
        rule_sets = []
        route["rule_set"] = rule_sets
    if not isinstance(rule_sets, list):
        raise ValidationError("'route.rule_set' must be a list in sing-box config")

    entry = next(
        (item for item in rule_sets if isinstance(item, dict) and item.get("tag") == tag),
        None,
    )
    if entry is not None:
        if entry.get("type") not in (None, "local"):
            raise ValidationError(
                f"rule_set tag '{tag}' already exists with type "
                f"'{entry.get('type')}'; refusing to modify it"
            )
        entry["type"] = "local"
        entry["format"] = "source"
        entry["path"] = str(exclude_file)
    else:
        rule_sets.append(
            {
                "tag": tag,
                "type": "local",
                "format": "source",
                "path": str(exclude_file),
            }
        )

    rules = route.get("rules")
    if rules is None:
        rules = []
        route["rules"] = rules
    if not isinstance(rules, list):
        raise ValidationError("'route.rules' must be a list in sing-box config")

    kept: list[Any] = []
    for rule in rules:
        if isinstance(rule, dict):
            refs, was_list = _rule_set_refs(rule)
            if tag in refs:
                remaining = [ref for ref in refs if ref != tag]
                if remaining:
                    new_rule = dict(rule)
                    new_rule["rule_set"] = remaining if was_list else remaining[0]
                    kept.append(new_rule)
                continue
        kept.append(rule)

    desired = {"rule_set": [tag], "outbound": direct_tag}
    route["rules"] = [desired] + kept
    return cfg


def apply_exclude_wiring(
    config_path: str | os.PathLike[str],
    exclude_path: str | os.PathLike[str],
    tag: str = "exclude-direct",
    direct_tag: str = "direct",
    allow_comment_loss: bool = False,
) -> dict[str, Any]:
    """Insert/refresh the exclude rule-set and a first direct route rule.

    The sing-box config is backed up to ``<config>.bak`` before it is changed.
    If the config uses comments/trailing commas (JSONC), rewriting it as plain
    JSON would drop them, so that requires ``allow_comment_loss=True``.
    """

    if not str(config_path).strip():
        raise ValidationError("sing-box config path is not set")
    config_file = Path(config_path).expanduser()
    exclude_file = Path(exclude_path).expanduser().resolve()
    backup_path = config_file.with_name(config_file.name + ".bak")

    try:
        with FileLock(str(config_file) + ".lock", timeout=15):
            _, original, is_standard_json = _read_config_text(config_file)
            target = _wire_config_data(original, exclude_file, tag, direct_tag)
            changed = target != original
            has_comments = not is_standard_json
            if changed:
                if has_comments and not allow_comment_loss:
                    raise ValidationError(
                        "sing-box config contains comments or non-standard JSON "
                        "(JSONC). Rewriting it as plain JSON would remove them; "
                        "insert the route snippet manually, or confirm rewriting "
                        "(a .bak backup is kept)."
                    )
                try:
                    shutil.copyfile(config_file, backup_path)
                except OSError as exc:
                    raise StoreError(
                        f"Cannot create backup {backup_path}: {exc}"
                    ) from exc
                _atomic_write_json(config_file, target)
    except Timeout as exc:
        raise StoreError("Timed out waiting for the sing-box config lock") from exc

    return {
        "ok": True,
        "changed": changed,
        "has_comments": has_comments,
        "config_path": str(config_file),
        "backup_path": str(backup_path) if changed else None,
        "snippet": build_exclude_snippet(exclude_file, tag, direct_tag),
        "wiring": check_exclude_wiring(config_file, exclude_file, tag, direct_tag),
    }


def check_exclude_wiring(
    config_path: str | os.PathLike[str],
    exclude_path: str | os.PathLike[str],
    tag: str = "exclude-direct",
    direct_tag: str = "direct",
) -> dict[str, Any]:
    """Report whether the exclude rule-set is wired into the sing-box config."""

    result: dict[str, Any] = {
        "configured": bool(str(config_path).strip()),
        "wired": False,
        "has_comments": False,
        "tag": tag,
        "direct_tag": direct_tag,
        "config_path": str(config_path) if str(config_path).strip() else "",
        "exclude_path": str(Path(exclude_path).expanduser().resolve()),
        "message": "",
        "error": False,
    }
    if not result["configured"]:
        result["message"] = "sing-box config path is not set"
        return result

    config_file = Path(config_path).expanduser()
    exclude_file = Path(exclude_path).expanduser().resolve()
    if not config_file.is_file():
        result["message"] = f"sing-box config not found: {config_file}"
        result["error"] = True
        return result
    try:
        _, cfg, is_standard_json = _read_config_text(config_file)
    except ValidationError as exc:
        result["message"] = exc.message
        result["error"] = True
        return result
    result["has_comments"] = not is_standard_json

    route = cfg.get("route") if isinstance(cfg.get("route"), dict) else {}
    rule_sets = route.get("rule_set") if isinstance(route.get("rule_set"), list) else []
    entry = next(
        (item for item in rule_sets if isinstance(item, dict) and item.get("tag") == tag),
        None,
    )
    if entry is None:
        result["message"] = f"rule_set '{tag}' is not defined in sing-box config"
        return result
    if entry.get("type") not in (None, "local"):
        result["message"] = f"rule_set '{tag}' has unsupported type '{entry.get('type')}'"
        return result
    entry_path = entry.get("path")
    if not entry_path:
        result["message"] = f"rule_set '{tag}' has no local path"
        return result

    try:
        same_path = Path(str(entry_path)).expanduser().resolve() == exclude_file
        if not same_path and not Path(str(entry_path)).is_absolute():
            same_path = (config_file.parent / str(entry_path)).resolve() == exclude_file
    except OSError:
        same_path = False
    if not same_path:
        result["message"] = (
            f"rule_set '{tag}' points to {entry_path}, expected {exclude_file}"
        )
        return result

    rules = route.get("rules") if isinstance(route.get("rules"), list) else []
    rule_index: int | None = None
    outbound_ok = False
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        refs, _ = _rule_set_refs(rule)
        if tag in refs:
            rule_index = index
            outbound_ok = rule.get("outbound") == direct_tag
            break

    if rule_index is None:
        result["message"] = f"no route rule references rule_set '{tag}'"
        return result
    if not outbound_ok:
        result["message"] = (
            f"route rule for '{tag}' must route to outbound '{direct_tag}'"
        )
        result["rule_index"] = rule_index
        return result
    if rule_index != 0:
        result["message"] = (
            f"route rule for '{tag}' is at position {rule_index + 1}; "
            "move it to the top so it takes precedence"
        )
        result["rule_index"] = rule_index
        return result

    result.update(
        {
            "wired": True,
            "rule_index": 0,
            "message": (
                f"Wired: route rule #1 sends rule_set '{tag}' to outbound '{direct_tag}'"
            ),
        }
    )
    return result


def _run_command(command: str, timeout: int) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "message": f"Reload command timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "ok": False,
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "message": f"Cannot run reload command: {exc}",
        }
    ok = proc.returncode == 0
    return {
        "ok": ok,
        "command": command,
        "returncode": proc.returncode,
        "stdout": (proc.stdout or "")[-4000:],
        "stderr": (proc.stderr or "")[-4000:],
        "message": "sing-box reloaded" if ok else f"Reload command failed with exit code {proc.returncode}",
    }


def _run_quiet(args: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _detect_reload_command() -> str:
    if os.name == "nt":
        return ""
    if shutil.which("systemctl"):
        probe = _run_quiet(["systemctl", "is-active", "--quiet", "sing-box"])
        if probe is not None and probe.returncode == 0:
            return "systemctl reload sing-box"
    if shutil.which("pgrep") and shutil.which("pkill"):
        probe = _run_quiet(["pgrep", "-x", "sing-box"])
        if probe is not None and probe.returncode == 0:
            return "pkill -HUP -x sing-box"
    return ""


def reload_singbox(command: str = "", timeout: int = 30) -> dict[str, Any]:
    """Run the configured reload command (or a safe POSIX auto-detection)."""

    explicit = (command or "").strip()
    cmd = explicit
    if not cmd:
        cmd = _detect_reload_command()
        if not cmd:
            return {
                "ok": False,
                "command": "",
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "message": (
                    "Reload command is not configured. Set it in Settings "
                    "(or SINGBOX_RELOAD_COMMAND), e.g. 'systemctl restart sing-box'."
                ),
            }

    result = _run_command(cmd, timeout)
    if not result["ok"] and not explicit and result["returncode"] not in (None, 0):
        combined = f"{result['stdout']} {result['stderr']}".lower()
        if "reload" in cmd and ("not applicable" in combined or "not supported" in combined):
            fallback = cmd.replace("reload", "restart", 1)
            alt = _run_command(fallback, timeout)
            alt["message"] = alt["message"] + " (fell back to restart)"
            return alt
    return result
