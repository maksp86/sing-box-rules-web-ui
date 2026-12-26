from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from conftest import make_connection


def test_pages_render(app_bundle):
    client = app_bundle["client"]
    for path in ("/", "/connections", "/settings", "/healthz"):
        response = client.get(path)
        assert response.status_code == 200, path
    editor_html = client.get("/").data
    assert b"Rule editor" in editor_html
    assert b'href="/connections"' in editor_html
    # /dashboard is not served by the app (reserved for yacd behind nginx)
    assert client.get("/dashboard").status_code == 404
    # Dashboard button takes its href from DASHBOARD_URL
    assert b'href="http://dash.example/ui/"' in editor_html
    assert b"Suggested exclusions" in client.get("/connections").data
    assert b"Clash API URL" in client.get("/settings").data


def test_dashboard_url_hidden_when_not_set(tmp_path, fake_clash):
    from app import create_app

    env = {
        "SINGBOX_CLASH_API_URL": fake_clash.url,
        "RULESET_FILE": str(tmp_path / "ruleset.json"),
        "EXCLUDE_FILE": str(tmp_path / "exclude.json"),
    }
    client = create_app(base_dir=tmp_path, env=env).test_client()
    assert client.get("/").status_code == 200
    assert b"box-arrow-up-right" not in client.get("/").data

    # Relative hrefs are allowed, unsafe schemes are rejected.
    env["DASHBOARD_URL"] = "yacd"
    client = create_app(base_dir=tmp_path, env=env).test_client()
    assert b'href="yacd"' in client.get("/").data

    from errors import ValidationError

    env["DASHBOARD_URL"] = "javascript:alert(1)"
    with pytest.raises(ValidationError):
        create_app(base_dir=tmp_path, env=env)


def test_state_initial(app_bundle):
    res = app_bundle["client"].get("/api/state").get_json()
    assert res["ok"] is True
    assert [scope["name"] for scope in res["scopes"]] == [
        "domain",
        "domain_keyword",
        "domain_regex",
        "domain_suffix",
        "ip_cidr",
    ]
    assert res["configs"]["ruleset"]["fields"]["domain"] == []
    assert res["configs"]["exclude"]["fields"]["ip_cidr"] == []
    assert res["configs"]["ruleset"]["exists"] is False
    assert res["exclude_wiring"]["wired"] is False
    assert res["exclude_wiring"]["configured"] is True
    assert res["exclude_snippet"]["route"]["rules"][0]["outbound"] == "direct"


def test_api_add_remove_save_and_validation(app_bundle):
    client = app_bundle["client"]
    res = client.post("/api/rules/ruleset/add", json={"scope": "domain", "value": "Example.COM"})
    assert res.status_code == 200
    body = res.get_json()
    assert body["value"] == "example.com"
    assert body["fields"]["domain"] == ["example.com"]

    dup = client.post("/api/rules/ruleset/add", json={"scope": "domain", "value": "example.com"})
    assert dup.status_code == 409
    assert dup.get_json()["error"] == "Already exists"

    bad = client.post("/api/rules/ruleset/add", json={"scope": "domain", "value": "bad domain"})
    assert bad.status_code == 400

    bad_scope = client.post("/api/rules/ruleset/add", json={"scope": "nope", "value": "x"})
    assert bad_scope.status_code == 400

    suffix = client.post("/api/rules/exclude/add", json={"scope": "domain_suffix", "value": "ads.example.com"})
    assert suffix.get_json()["value"] == ".ads.example.com"
    cidr = client.post("/api/rules/exclude/add", json={"scope": "ip_cidr", "value": "10.0.0.5"})
    assert cidr.get_json()["value"] == "10.0.0.5/32"

    saved = client.post("/api/rules/exclude/save").get_json()
    assert saved["ok"] is True
    exclude_file = app_bundle["tmp_path"] / "exclude.json"
    stored = json.loads(exclude_file.read_text(encoding="utf-8"))
    assert stored["rules"][0]["domain_suffix"] == [".ads.example.com"]
    assert stored["rules"][0]["ip_cidr"] == ["10.0.0.5/32"]

    removed = client.post("/api/rules/exclude/remove", json={"scope": "ip_cidr", "value": "10.0.0.5/32"})
    assert removed.status_code == 200
    assert removed.get_json()["fields"]["ip_cidr"] == []

    missing = client.post("/api/rules/exclude/remove", json={"scope": "ip_cidr", "value": "10.0.0.5/32"})
    assert missing.status_code == 404

    unknown_config = client.post("/api/rules/nope/add", json={"scope": "domain", "value": "a.com"})
    assert unknown_config.status_code == 404


def test_legacy_form_endpoint(app_bundle):
    client = app_bundle["client"]
    res = client.post("/", data={"scope": "domain", "action": "add", "value": "Legacy.Example"})
    assert res.status_code == 302
    assert "lastvalue=legacy.example" in res.headers["Location"]
    state = client.get("/api/state").get_json()
    assert state["configs"]["ruleset"]["fields"]["domain"] == ["legacy.example"]

    dup = client.post("/", data={"scope": "domain", "action": "add", "value": "legacy.example"})
    assert "error=Already+exists" in dup.headers["Location"] or "error=Already%20exists" in dup.headers["Location"]

    saved = client.post("/", data={"action": "save", "scope": "domain"})
    assert "error_type=success" in saved.headers["Location"]

    removed = client.post("/", data={"scope": "domain", "action": "remove", "value": "legacy.example"})
    assert removed.status_code == 302
    assert client.get("/api/state").get_json()["configs"]["ruleset"]["fields"]["domain"] == []


def test_concurrent_api_adds(app_bundle):
    application = app_bundle["app"]
    count = 24
    barrier = threading.Barrier(count)
    statuses: list[int] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        client = application.test_client()
        barrier.wait(timeout=10)
        res = client.post(
            "/api/rules/ruleset/add",
            json={"scope": "domain", "value": f"thread{index}.example"},
        )
        with lock:
            statuses.append(res.status_code)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert statuses == [200] * count
    stored = json.loads((app_bundle["tmp_path"] / "ruleset.json").read_text(encoding="utf-8"))
    assert sorted(stored["rules"][0]["domain"]) == sorted(f"thread{i}.example" for i in range(count))


def test_connections_and_suggestions_flow(app_bundle):
    client = app_bundle["client"]
    fake = app_bundle["fake_clash"]

    # Pre-existing exclude entry should suppress one suggestion.
    client.post("/api/rules/exclude/add", json={"scope": "domain", "value": "known.example.com"})

    fake.connections = [
        make_connection("c1", host="stalled.example.com", age=300, upload=10, download=0),
        make_connection("c2", host="stalled.example.com", age=120, upload=0, download=50, port="80"),
        make_connection("c3", host="known.example.com", age=300),
        make_connection("c4", host="active.example.com", age=5),
        make_connection("c5", host="proxied.example.com", age=300, chains=("proxy", "node")),
        make_connection("c6", host="", ip="203.0.113.9", age=400),
        make_connection("c7", host="tracked.example.com", age=300),
    ]
    client.post("/api/rules/ruleset/add", json={"scope": "domain", "value": "tracked.example.com"})

    res = client.get("/api/connections").get_json()
    assert res["ok"] is True and res["connected"] is True
    assert res["counts"] == {
        "total": 7,
        "direct": 6,
        "stalled": 5,
        "suggestions": 3,
        "suggestion_variants": 1,
    }
    values = {item["value"]: item for item in res["suggestions"]}
    assert set(values) == {"stalled.example.com", "203.0.113.9/32", ".example.com"}
    assert values["stalled.example.com"]["count"] == 2
    assert sorted(values["stalled.example.com"]["connection_ids"]) == ["c1", "c2"]
    assert values["stalled.example.com"]["scope"] == "domain"
    assert values["203.0.113.9/32"]["scope"] == "ip_cidr"
    assert values[".example.com"]["kind"] == "suffix_variant"
    assert values[".example.com"]["scope"] == "domain_suffix"
    assert values[".example.com"]["count"] == 2
    assert values[".example.com"]["hosts"] == ["stalled.example.com"]

    by_id = {conn["id"]: conn for conn in res["connections"]}
    assert by_id["c3"]["covered_by"] == "exclude"
    assert by_id["c7"]["covered_by"] == "ruleset"
    assert by_id["c6"]["candidate"] == {"scope": "ip_cidr", "value": "203.0.113.9/32"}

    # Add selected suggestion to exclude and close its connections.
    added = client.post(
        "/api/suggestions/add",
        json={
            "target": "exclude",
            "items": [{"scope": "domain", "value": "stalled.example.com"}],
            "close_ids": ["c1", "c2"],
        },
    ).get_json()
    assert added["ok"] is True
    assert added["added"] == [{"scope": "domain", "value": "stalled.example.com"}]
    assert added["skipped"] == []
    assert sorted(added["closed"]) == ["c1", "c2"]
    assert sorted(fake.closed) == ["c1", "c2"]
    assert "stalled.example.com" in added["fields"]["domain"]

    # Now that it is excluded, it no longer shows up as a suggestion.
    res2 = client.get("/api/connections").get_json()
    assert [item["value"] for item in res2["suggestions"]] == ["203.0.113.9/32"]
    assert {conn["id"]: conn for conn in res2["connections"]}["c1"]["covered_by"] == "exclude"

    # Adding it again is reported as skipped, not an error.
    again = client.post(
        "/api/suggestions/add",
        json={"target": "exclude", "items": [{"scope": "domain", "value": "stalled.example.com"}]},
    ).get_json()
    assert again["added"] == []
    assert again["skipped"] == [{"scope": "domain", "value": "stalled.example.com", "reason": "exists"}]

    # Closing a single connection works via the per-connection endpoint.
    closed = client.post("/api/connections/c5/close")
    assert closed.status_code == 200
    assert "c5" in fake.closed

    # Empty / invalid bulk requests are rejected.
    assert client.post("/api/suggestions/add", json={"target": "exclude", "items": []}).status_code == 400
    assert client.post("/api/suggestions/add", json={"target": "exclude", "items": [{"scope": "domain", "value": "bad domain"}]}).status_code == 400
    assert client.post("/api/suggestions/add", json={"target": "nope", "items": [{"scope": "domain", "value": "a.com"}]}).status_code == 400


def test_connections_api_unreachable(app_bundle):
    client = app_bundle["client"]
    client.post("/api/settings", json={"clash_api_url": "http://127.0.0.1:9"})
    res = client.get("/api/connections").get_json()
    assert res["ok"] is False and res["connected"] is False
    assert res["connections"] == [] and res["suggestions"] == []
    assert "Cannot connect" in res["error"] or "timed out" in res["error"]


def test_connections_auth_error(app_bundle):
    client = app_bundle["client"]
    client.post("/api/settings", json={"clash_api_secret": "wrong"})
    res = client.get("/api/connections").get_json()
    assert res["connected"] is False
    assert "authentication" in res["error"].lower()


def test_autocomplete(app_bundle):
    client = app_bundle["client"]
    fake = app_bundle["fake_clash"]
    client.post("/api/rules/ruleset/add", json={"scope": "domain", "value": "example.com"})
    client.post("/api/rules/exclude/add", json={"scope": "domain", "value": "excluded.example.org"})
    fake.connections = [
        make_connection("c1", host="cdn.example.net", ip="203.0.113.5", age=5),
        make_connection("c2", host="static.assets.example.net", ip="203.0.113.6", age=5),
    ]

    res = client.get("/api/autocomplete?scope=domain&q=ex").get_json()
    values = [item["value"] for item in res["suggestions"]]
    assert "example.com" in values
    assert "excluded.example.org" in values
    assert "cdn.example.net" in values
    assert all("ex" in value for value in values)
    sources = {item["value"]: item["source"] for item in res["suggestions"]}
    assert sources["example.com"] == "config"
    assert sources["cdn.example.net"] == "live"

    suffix = client.get("/api/autocomplete?scope=domain_suffix&q=example").get_json()
    suffix_values = {item["value"] for item in suffix["suggestions"]}
    assert ".example.net" in suffix_values
    assert ".assets.example.net" in suffix_values

    keyword = client.get("/api/autocomplete?scope=domain_keyword&q=assets").get_json()
    assert any(item["value"] == "assets" for item in keyword["suggestions"])

    cidr = client.get("/api/autocomplete?scope=ip_cidr&q=203.0.113").get_json()
    cidr_values = [item["value"] for item in cidr["suggestions"]]
    assert "203.0.113.5/32" in cidr_values
    assert "203.0.113.0/24" in cidr_values

    common = client.get("/api/autocomplete?scope=ip_cidr&q=192.168").get_json()
    assert any(item["value"] == "192.168.0.0/16" and item["source"] == "common" for item in common["suggestions"])

    regex = client.get("/api/autocomplete?scope=domain_regex&q=").get_json()
    assert regex["suggestions"] == []

    assert client.get("/api/autocomplete?scope=nope").status_code == 400


def test_exclude_wiring_apply_and_status(app_bundle):
    client = app_bundle["client"]
    config_path: Path = app_bundle["config_path"]
    original = json.loads(config_path.read_text(encoding="utf-8"))

    applied = client.post("/api/exclude/apply")
    assert applied.status_code == 200
    body = applied.get_json()
    assert body["ok"] is True and body["changed"] is True
    assert body["wiring"]["wired"] is True
    assert Path(body["backup_path"]).is_file()
    assert json.loads(Path(body["backup_path"]).read_text(encoding="utf-8")) == original

    updated = json.loads(config_path.read_text(encoding="utf-8"))
    rules = updated["route"]["rules"]
    assert rules[0] == {"rule_set": ["exclude-direct"], "outbound": "direct"}
    assert rules[1] == {"domain": ["keep.example"], "outbound": "proxy"}
    rule_sets = updated["route"]["rule_set"]
    assert len(rule_sets) == 1
    assert rule_sets[0]["tag"] == "exclude-direct"
    assert rule_sets[0]["type"] == "local"
    assert rule_sets[0]["format"] == "source"
    assert Path(rule_sets[0]["path"]) == (app_bundle["tmp_path"] / "exclude.json").resolve()
    # unrelated keys preserved
    assert updated["outbounds"] == original["outbounds"]
    assert updated["route"]["final"] == "proxy"

    state = client.get("/api/state").get_json()
    assert state["exclude_wiring"]["wired"] is True
    assert state["exclude_snippet"]["route"]["rule_set"][0]["tag"] == "exclude-direct"

    # Idempotent second run
    again = client.post("/api/exclude/apply").get_json()
    assert again["changed"] is False
    assert again["backup_path"] is None
    final = json.loads(config_path.read_text(encoding="utf-8"))
    assert final == updated


def test_exclude_wiring_handles_missing_route_and_conflicts(app_bundle, tmp_path):
    client = app_bundle["client"]
    config_path: Path = app_bundle["config_path"]
    config_path.write_text(json.dumps({"outbounds": []}), encoding="utf-8")
    body = client.post("/api/exclude/apply").get_json()
    assert body["changed"] is True
    updated = json.loads(config_path.read_text(encoding="utf-8"))
    assert updated["route"]["rules"][0] == {"rule_set": ["exclude-direct"], "outbound": "direct"}
    assert updated["route"]["rule_set"][0]["tag"] == "exclude-direct"

    # Conflicting remote rule_set with the same tag is refused
    config_path.write_text(
        json.dumps(
            {
                "route": {
                    "rule_set": [
                        {"tag": "exclude-direct", "type": "remote", "url": "https://example.com/x.srs"}
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    conflict = client.post("/api/exclude/apply")
    assert conflict.status_code == 400
    assert "refusing" in conflict.get_json()["error"]
    # file unchanged
    assert json.loads(config_path.read_text(encoding="utf-8"))["route"]["rule_set"][0]["type"] == "remote"

    # Not configured
    client.post("/api/settings", json={"singbox_config_path": ""})
    unset = client.post("/api/exclude/apply")
    assert unset.status_code == 400
    assert "not set" in unset.get_json()["error"]
    state = client.get("/api/state").get_json()
    assert state["exclude_wiring"]["configured"] is False


def test_exclude_wiring_reports_rule_not_first(app_bundle):
    client = app_bundle["client"]
    config_path: Path = app_bundle["config_path"]
    client.post("/api/exclude/apply")
    cfg = json.loads(config_path.read_text(encoding="utf-8"))
    cfg["route"]["rules"] = [cfg["route"]["rules"][1], cfg["route"]["rules"][0]]
    config_path.write_text(json.dumps(cfg), encoding="utf-8")
    state = client.get("/api/state").get_json()
    assert state["exclude_wiring"]["wired"] is False
    assert "position 2" in state["exclude_wiring"]["message"]
    fixed = client.post("/api/exclude/apply").get_json()
    assert fixed["changed"] is True
    assert fixed["wiring"]["wired"] is True


def test_exclude_wiring_with_commented_config(app_bundle):
    client = app_bundle["client"]
    config_path: Path = app_bundle["config_path"]
    commented = (
        '{\n'
        '  // comment\n'
        '  "outbounds": [{ "type": "direct", "tag": "direct" }],\n'
        '  #      "auto_redirect": true,\n'
        '  "route": {\n'
        '    "rules": [\n'
        '      { "domain": ["keep.example"], "outbound": "proxy" }, // keep\n'
        '    ],\n'
        '  },\n'
        '}\n'
    )
    config_path.write_text(commented, encoding="utf-8")

    state = client.get("/api/state").get_json()
    assert state["exclude_wiring"]["error"] is False
    assert state["exclude_wiring"]["has_comments"] is True

    refused = client.post("/api/exclude/apply")
    assert refused.status_code == 400
    assert "comments" in refused.get_json()["error"].lower()
    assert config_path.read_text(encoding="utf-8") == commented

    confirmed = client.post("/api/exclude/apply", json={"allow_comment_loss": True})
    assert confirmed.status_code == 200
    body = confirmed.get_json()
    assert body["changed"] is True
    assert body["has_comments"] is True
    assert body["wiring"]["wired"] is True
    rewritten = json.loads(config_path.read_text(encoding="utf-8"))
    assert rewritten["route"]["rules"][0] == {
        "rule_set": ["exclude-direct"],
        "outbound": "direct",
    }
    assert Path(body["backup_path"]).read_text(encoding="utf-8") == commented


def test_settings_update_and_thresholds(app_bundle):
    client = app_bundle["client"]
    fake = app_bundle["fake_clash"]
    settings = client.get("/api/settings").get_json()["settings"]
    assert settings["clash_api_url"] == fake.url
    assert settings["stalled_min_age"] == 60
    assert settings["stalled_max_bytes"] == 1024

    fake.connections = [
        make_connection("c1", host="young.example.com", age=30),
        make_connection("c2", host="old.example.com", age=120),
    ]
    before = client.get("/api/connections").get_json()
    assert {s["value"] for s in before["suggestions"]} == {"old.example.com", ".example.com"}

    updated = client.post("/api/settings", json={"stalled_min_age": "20", "stalled_max_bytes": "0"})
    assert updated.status_code == 200
    assert updated.get_json()["settings"]["stalled_min_age"] == 20
    saved = json.loads((app_bundle["tmp_path"] / "settings.json").read_text(encoding="utf-8"))
    assert saved["stalled_min_age"] == 20

    after = client.get("/api/connections").get_json()
    assert after["thresholds"]["min_age"] == 20
    assert {s["value"] for s in after["suggestions"]} == {
        "young.example.com",
        "old.example.com",
        ".example.com",
    }
    suffix_row = next(s for s in after["suggestions"] if s["value"] == ".example.com")
    assert suffix_row["count"] == 2
    assert sorted(suffix_row["hosts"]) == ["old.example.com", "young.example.com"]

    for payload in (
        {"clash_api_url": "ftp://bad"},
        {"stalled_min_age": "-1"},
        {"stalled_min_age": "abc"},
        {"direct_outbound_tag": "has space"},
        {"unknown_field": "x"},
    ):
        res = client.post("/api/settings", json=payload)
        assert res.status_code == 400, payload

    # Settings survive a restart of the app with the same base dir / env
    from app import create_app

    restarted = create_app(base_dir=app_bundle["tmp_path"], env=app_bundle["env"])
    settings_after = restarted.test_client().get("/api/settings").get_json()["settings"]
    assert settings_after["stalled_min_age"] == 20
    assert settings_after["stalled_max_bytes"] == 0


def test_reload_command(app_bundle):
    client = app_bundle["client"]
    ok = client.post("/api/reload").get_json()
    assert ok["ok"] is True
    assert ok["command"] == "echo reloaded"
    assert "reloaded" in ok["stdout"]
    assert ok["returncode"] == 0

    client.post("/api/settings", json={"reload_command": "exit 3"})
    failed = client.post("/api/reload").get_json()
    assert failed["ok"] is False
    assert failed["returncode"] == 3
    assert "exit code 3" in failed["message"]


def test_overlaps_in_state_and_mutation_responses(app_bundle):
    client = app_bundle["client"]
    client.post("/api/rules/exclude/add", json={"scope": "domain_suffix", "value": "example.com"})
    added = client.post(
        "/api/rules/ruleset/add", json={"scope": "domain", "value": "a.example.com"}
    ).get_json()
    assert added["overlaps"]["ruleset"]["domain"]["a.example.com"] == {
        "type": "covered",
        "by_scope": "domain_suffix",
        "by_value": ".example.com",
    }
    assert added["overlaps"]["exclude"] == {}

    state = client.get("/api/state").get_json()
    assert state["overlaps"]["ruleset"]["domain"]["a.example.com"]["type"] == "covered"

    # Exact duplicate: both sides are highlighted, exact takes precedence.
    dup = client.post(
        "/api/rules/exclude/add", json={"scope": "domain", "value": "a.example.com"}
    ).get_json()
    assert dup["overlaps"]["ruleset"]["domain"]["a.example.com"]["type"] == "exact"
    assert dup["overlaps"]["exclude"]["domain"]["a.example.com"]["type"] == "exact"

    removed = client.post(
        "/api/rules/ruleset/remove", json={"scope": "domain", "value": "a.example.com"}
    ).get_json()
    assert removed["overlaps"] == {"ruleset": {}, "exclude": {}}

    # Exclude entries are highlighted too when the ruleset covers them.
    client.post("/api/rules/ruleset/add", json={"scope": "domain_suffix", "value": "example.com"})
    client.post("/api/rules/ruleset/add", json={"scope": "ip_cidr", "value": "10.0.0.0/8"})
    client.post("/api/rules/exclude/add", json={"scope": "ip_cidr", "value": "10.1.2.0/24"})
    state = client.get("/api/state").get_json()
    assert state["overlaps"]["exclude"]["domain_suffix"][".example.com"]["type"] == "exact"
    assert state["overlaps"]["exclude"]["ip_cidr"]["10.1.2.0/24"] == {
        "type": "covered",
        "by_scope": "ip_cidr",
        "by_value": "10.0.0.0/8",
    }


def test_close_all_stalled(app_bundle):
    client = app_bundle["client"]
    fake = app_bundle["fake_clash"]
    fake.connections = [
        make_connection("c1", host="one.example.com", age=300),
        make_connection("c2", host="", ip="203.0.113.8", age=200),
        make_connection("c3", host="active.example.com", age=5),
        make_connection("c4", host="proxied.example.com", age=300, chains=("proxy", "node")),
    ]
    res = client.post("/api/connections/close-stalled").get_json()
    assert res["ok"] is True
    assert res["stalled"] == 2
    assert sorted(res["closed"]) == ["c1", "c2"]
    assert res["errors"] == []
    assert sorted(fake.closed) == ["c1", "c2"]

    fake.connections = [make_connection("c3", host="active.example.com", age=5)]
    fake.closed.clear()
    none = client.post("/api/connections/close-stalled").get_json()
    assert none["ok"] is True
    assert none["stalled"] == 0
    assert none["closed"] == []
    assert "No stalled" in none["message"]
    assert fake.closed == []


def test_suffix_variant_grouping_and_add(app_bundle):
    client = app_bundle["client"]
    fake = app_bundle["fake_clash"]
    fake.connections = [
        make_connection("c1", host="a.example.co.uk", age=300),
        make_connection("c2", host="b.example.co.uk", age=200),
    ]
    res = client.get("/api/connections").get_json()
    variants = [s for s in res["suggestions"] if s["kind"] == "suffix_variant"]
    assert [v["value"] for v in variants] == [".example.co.uk"]
    variant = variants[0]
    assert variant["scope"] == "domain_suffix"
    assert variant["count"] == 2
    assert sorted(variant["hosts"]) == ["a.example.co.uk", "b.example.co.uk"]
    assert sorted(variant["connection_ids"]) == ["c1", "c2"]

    added = client.post(
        "/api/suggestions/add",
        json={
            "target": "exclude",
            "items": [{"scope": variant["scope"], "value": variant["value"]}],
            "close_ids": variant["connection_ids"],
        },
    ).get_json()
    assert added["added"] == [{"scope": "domain_suffix", "value": ".example.co.uk"}]
    assert sorted(added["closed"]) == ["c1", "c2"]
    assert ".example.co.uk" in added["fields"]["domain_suffix"]

    # Once excluded, neither exact rows nor suffix variants remain.
    after = client.get("/api/connections").get_json()
    assert after["suggestions"] == []
