"""Sing-box config editor web application."""

from __future__ import annotations

import os
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, redirect, render_template, request, url_for

from autocomplete import build_suggestions
from clash import ClashService
from errors import AppError, NotFoundError, ValidationError
from rules import SCOPE_META, SCOPES, compute_overlaps
from settings import PERSISTED_FIELDS, SettingsManager, load_dotenv
from singbox import (
    apply_exclude_wiring,
    build_exclude_snippet,
    check_exclude_wiring,
    reload_singbox,
)
from store import RuleSetStore

CONFIG_NAMES = ("ruleset", "exclude")
CONFIG_LABELS = {"ruleset": "Ruleset", "exclude": "Exclude → direct"}


def _fmt_time(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    try:
        return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return None


class AppContext:
    def __init__(
        self,
        base_dir: str | os.PathLike[str],
        env: dict[str, str] | None = None,
        settings_manager: SettingsManager | None = None,
    ):
        self.base_dir = Path(base_dir).resolve()
        if settings_manager is None:
            if env is None:
                load_dotenv(self.base_dir / ".env")
                settings_manager = SettingsManager(self.base_dir)
            else:
                settings_manager = SettingsManager(self.base_dir, env=env)
        self.settings = settings_manager
        settings = self.settings.get()
        self.stores: dict[str, RuleSetStore] = {
            "ruleset": RuleSetStore(settings.ruleset_file),
            "exclude": RuleSetStore(settings.exclude_file),
        }
        self.clash = ClashService(
            self.settings, self.stores["ruleset"], self.stores["exclude"]
        )

    def store(self, name: str) -> RuleSetStore:
        if name not in self.stores:
            raise NotFoundError(f"Unknown config '{name}'")
        return self.stores[name]

    def exclude_status(self) -> dict[str, Any]:
        settings = self.settings.get()
        return {
            "wiring": check_exclude_wiring(
                settings.singbox_config_path,
                settings.exclude_file,
                settings.exclude_rule_set_tag,
                settings.direct_outbound_tag,
            ),
            "snippet": build_exclude_snippet(
                settings.exclude_file,
                settings.exclude_rule_set_tag,
                settings.direct_outbound_tag,
            ),
        }

    def snapshot(self) -> dict[str, Any]:
        settings = self.settings.get()
        configs: dict[str, Any] = {}
        all_fields: dict[str, dict[str, Any]] = {}
        for name in CONFIG_NAMES:
            meta = self.store(name).read_with_meta()
            all_fields[name] = meta["fields"]
            configs[name] = {
                "name": name,
                "label": CONFIG_LABELS[name],
                "fields": meta["fields"],
                "exists": meta["exists"],
                "updated": _fmt_time(meta["mtime"]),
                "updated_ts": meta["mtime"],
                "count": sum(len(values) for values in meta["fields"].values()),
            }
        status = self.exclude_status()
        return {
            "ok": True,
            "scopes": SCOPE_META,
            "configs": configs,
            "settings": asdict(settings),
            "overlaps": compute_overlaps(all_fields["ruleset"], all_fields["exclude"]),
            "exclude_wiring": status["wiring"],
            "exclude_snippet": status["snippet"],
        }


def _rules_payload(ctx: AppContext, store: RuleSetStore, **extra: Any) -> dict[str, Any]:
    meta = store.read_with_meta()
    overlaps = compute_overlaps(
        ctx.stores["ruleset"].read_fields(),
        ctx.stores["exclude"].read_fields(),
    )
    payload: dict[str, Any] = {
        "ok": True,
        "fields": meta["fields"],
        "updated": _fmt_time(meta["mtime"]),
        "updated_ts": meta["mtime"],
        "overlaps": overlaps,
    }
    payload.update(extra)
    return payload


def create_app(
    base_dir: str | os.PathLike[str] | None = None,
    env: dict[str, str] | None = None,
    settings_manager: SettingsManager | None = None,
) -> Flask:
    app_dir = Path(__file__).resolve().parent
    base = Path(base_dir).resolve() if base_dir is not None else app_dir
    ctx = AppContext(base, env=env, settings_manager=settings_manager)

    app = Flask(
        __name__,
        template_folder=str(app_dir / "templates"),
        static_folder=str(app_dir / "static"),
    )
    app.config["CTX"] = ctx
    app.json.ensure_ascii = False

    def get_ctx() -> AppContext:
        return app.config["CTX"]

    @app.context_processor
    def inject_globals():
        return {"dashboard_url": get_ctx().settings.get().dashboard_url}

    def payload() -> dict[str, Any]:
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            return data
        return request.form.to_dict()

    # ------------------------------------------------------------ errors
    @app.errorhandler(AppError)
    def handle_app_error(error: AppError):
        if request.path.startswith("/api/") or request.is_json:
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": error.message,
                        "code": error.status_code,
                    }
                ),
                error.status_code,
            )
        return redirect(url_for("index", error=error.message))

    @app.errorhandler(404)
    def handle_404(error):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Not found", "code": 404}), 404
        return error

    @app.errorhandler(405)
    def handle_405(error):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "Method not allowed", "code": 405}), 405
        return error

    # ------------------------------------------------------------- pages
    @app.get("/healthz")
    def healthz():
        return jsonify({"ok": True})

    @app.get("/")
    def index():
        snapshot = get_ctx().snapshot()
        return render_template(
            "index.html",
            page="editor",
            scopes=SCOPE_META,
            update_time=snapshot["configs"]["ruleset"]["updated"] or "never",
            error=request.args.get("error"),
            error_type=request.args.get("error_type"),
            lastvalue=request.args.get("lastvalue") or "",
        )

    @app.post("/")
    def submit():
        """Legacy no-JS form endpoint (also keeps the old redirect contract)."""

        current = get_ctx()
        config_name = request.form.get("config") or "ruleset"
        scope = request.form.get("scope") or ""
        action = request.form.get("action") or ""
        raw_value = request.form.get("value") or ""
        try:
            store = current.store(config_name)
            if action == "save":
                store.save()
                return redirect(url_for("index", error="Saved", error_type="success"))
            if scope not in SCOPES:
                raise ValidationError("Unknown scope")
            if action == "add":
                normalized = store.add(scope, raw_value)
                return redirect(url_for("index", lastvalue=normalized))
            if action == "remove":
                store.remove(scope, raw_value)
                return redirect(url_for("index"))
            raise ValidationError("Unknown action")
        except AppError as error:
            return redirect(
                url_for("index", error=error.message, lastvalue=raw_value)
            )

    @app.get("/connections")
    def connections():
        return render_template("connections.html", page="connections")

    @app.get("/settings")
    def settings_page():
        return render_template("settings.html", page="settings")

    # ------------------------------------------------------------- state
    @app.get("/api/state")
    def api_state():
        return jsonify(get_ctx().snapshot())

    # ------------------------------------------------------------- rules
    @app.post("/api/rules/<config_name>/add")
    def api_rule_add(config_name: str):
        current = get_ctx()
        store = current.store(config_name)
        data = payload()
        scope = str(data.get("scope") or "")
        if scope not in SCOPES:
            raise ValidationError("Unknown scope")
        value = data.get("value")
        normalized = store.add(scope, "" if value is None else value)
        return jsonify(_rules_payload(current, store, value=normalized, message="Added"))

    @app.post("/api/rules/<config_name>/remove")
    def api_rule_remove(config_name: str):
        current = get_ctx()
        store = current.store(config_name)
        data = payload()
        scope = str(data.get("scope") or "")
        if scope not in SCOPES:
            raise ValidationError("Unknown scope")
        value = data.get("value")
        removed = store.remove(scope, "" if value is None else value)
        return jsonify(_rules_payload(current, store, value=removed, message="Removed"))

    @app.post("/api/rules/<config_name>/save")
    def api_rule_save(config_name: str):
        current = get_ctx()
        store = current.store(config_name)
        store.save()
        return jsonify(_rules_payload(current, store, message="Saved"))

    # ------------------------------------------------------ autocomplete
    @app.get("/api/autocomplete")
    def api_autocomplete():
        current = get_ctx()
        scope = request.args.get("scope") or ""
        if scope not in SCOPES:
            raise ValidationError("Unknown scope")
        query = request.args.get("q") or ""
        preferred = request.args.get("config") or ""
        order = [preferred] + [name for name in CONFIG_NAMES if name != preferred]
        existing: list[str] = []
        for name in order:
            if name not in current.stores:
                continue
            fields = current.store(name).read_fields()
            existing.extend(str(value) for value in (fields.get(scope) or []))

        if scope == "domain_regex":
            observed = {"hosts": set(), "ips": set()}
        else:
            observed = current.clash.observed()
        suggestions = build_suggestions(
            scope,
            query,
            existing,
            observed["hosts"],
            observed["ips"],
        )
        return jsonify({"ok": True, "scope": scope, "suggestions": suggestions})

    # ------------------------------------------------------- connections
    @app.get("/api/connections")
    def api_connections():
        return jsonify(get_ctx().clash.overview())

    @app.post("/api/connections/close-stalled")
    def api_connections_close_stalled():
        result = get_ctx().clash.close_stalled()
        closed_count = len(result["closed"])
        if result["stalled"] == 0:
            message = "No stalled connections to close"
        else:
            message = f"Closed {closed_count} of {result['stalled']} stalled connection(s)"
        result.update({"ok": True, "message": message})
        return jsonify(result)

    @app.post("/api/connections/<path:connection_id>/close")
    def api_connection_close(connection_id: str):
        get_ctx().clash.close(connection_id)
        return jsonify(
            {"ok": True, "id": connection_id, "message": "Connection closed"}
        )

    @app.post("/api/suggestions/add")
    def api_suggestions_add():
        current = get_ctx()
        data = payload()
        target = str(data.get("target") or "exclude")
        if target not in CONFIG_NAMES:
            raise ValidationError("Unknown target config")
        items = data.get("items")
        if not isinstance(items, list) or not items:
            raise ValidationError("No items to add")
        close_ids = data.get("close_ids") or []
        if not isinstance(close_ids, list):
            raise ValidationError("close_ids must be a list")

        prepared: list[tuple[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                raise ValidationError("Invalid item")
            scope = str(item.get("scope") or "")
            if scope not in SCOPES:
                raise ValidationError("Unknown scope")
            value = item.get("value")
            prepared.append((scope, "" if value is None else str(value)))

        store = current.store(target)
        result = store.add_many(prepared)

        close_ids = [str(connection_id) for connection_id in close_ids[:1000]]
        closed, close_errors = current.clash.close_many(close_ids)

        return jsonify(
            _rules_payload(
                current,
                store,
                added=result["added"],
                skipped=result["skipped"],
                closed=closed,
                close_errors=close_errors,
            )
        )

    # ---------------------------------------------------------- exclude
    @app.get("/api/exclude/status")
    def api_exclude_status():
        status = get_ctx().exclude_status()
        return jsonify(
            {"ok": True, "wiring": status["wiring"], "snippet": status["snippet"]}
        )

    @app.post("/api/exclude/apply")
    def api_exclude_apply():
        current = get_ctx()
        settings = current.settings.get()
        if not settings.singbox_config_path:
            raise ValidationError(
                "sing-box config path is not set. Configure it in Settings first."
            )
        data = payload()
        result = apply_exclude_wiring(
            settings.singbox_config_path,
            settings.exclude_file,
            settings.exclude_rule_set_tag,
            settings.direct_outbound_tag,
            allow_comment_loss=bool(data.get("allow_comment_loss")),
        )
        result["ok"] = True
        return jsonify(result)

    # --------------------------------------------------------- settings
    @app.get("/api/settings")
    def api_settings_get():
        settings = get_ctx().settings.get()
        return jsonify({"ok": True, "settings": asdict(settings)})

    @app.post("/api/settings")
    def api_settings_update():
        current = get_ctx()
        data = payload()
        patch = {key: data[key] for key in PERSISTED_FIELDS if key in data}
        if not patch:
            raise ValidationError("No settings to update")
        settings = current.settings.update(patch)
        status = current.exclude_status()
        return jsonify(
            {
                "ok": True,
                "settings": asdict(settings),
                "exclude_wiring": status["wiring"],
                "exclude_snippet": status["snippet"],
            }
        )

    # ----------------------------------------------------------- reload
    @app.post("/api/reload")
    def api_reload():
        settings = get_ctx().settings.get()
        return jsonify(reload_singbox(settings.reload_command))

    return app


app = create_app()


if __name__ == "__main__":
    settings = app.config["CTX"].settings.get()
    app.run(host=settings.host, port=settings.port, debug=settings.debug, threaded=True)
