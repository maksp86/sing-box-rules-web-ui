from __future__ import annotations

import json

import pytest

from errors import ValidationError
from singbox import apply_exclude_wiring, check_exclude_wiring

COMMENTED_CONFIG = """{
  // Main sing-box config
  "log": {
    "level": "info", // verbose logs
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "address": ["172.19.0.1/30"],
      #      "auto_redirect": true,
    },
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" },
    { "type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1080 },
  ],
  "route": {
    // Rules are evaluated top to bottom
    "rules": [
      { "domain": ["keep.example"], "outbound": "proxy" }, // keep this rule
    ],
    "rule_set": [
      // existing rule-set
      { "tag": "other", "type": "local", "format": "source", "path": "/tmp/other.json" },
    ],
    "final": "proxy",
  },
}
"""


def test_check_accepts_comments_and_flags_jsonc(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(COMMENTED_CONFIG, encoding="utf-8")
    exclude = tmp_path / "exclude.json"
    status = check_exclude_wiring(config, exclude)
    assert status["error"] is False
    assert status["wired"] is False
    assert status["has_comments"] is True
    assert "not defined" in status["message"]


def test_apply_refuses_rewrite_of_commented_config_by_default(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(COMMENTED_CONFIG, encoding="utf-8")
    exclude = tmp_path / "exclude.json"
    with pytest.raises(ValidationError) as excinfo:
        apply_exclude_wiring(config, exclude)
    assert "comments" in excinfo.value.message.lower()
    # Config untouched, no backup created
    assert config.read_text(encoding="utf-8") == COMMENTED_CONFIG
    assert not (tmp_path / "config.json.bak").exists()


def test_apply_with_comment_loss_confirmation_writes_valid_json(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(COMMENTED_CONFIG, encoding="utf-8")
    exclude = tmp_path / "exclude.json"

    result = apply_exclude_wiring(config, exclude, allow_comment_loss=True)
    assert result["changed"] is True
    assert result["has_comments"] is True
    assert result["wiring"]["wired"] is True
    assert result["wiring"]["has_comments"] is False
    assert (tmp_path / "config.json.bak").read_text(encoding="utf-8") == COMMENTED_CONFIG

    new_text = config.read_text(encoding="utf-8")
    data = json.loads(new_text)  # strict JSON now
    assert data["route"]["rules"][0] == {
        "rule_set": ["exclude-direct"],
        "outbound": "direct",
    }
    assert data["route"]["rules"][1] == {"domain": ["keep.example"], "outbound": "proxy"}
    tags = [entry["tag"] for entry in data["route"]["rule_set"]]
    assert tags == ["other", "exclude-direct"]
    entry = data["route"]["rule_set"][1]
    assert entry["type"] == "local"
    assert entry["format"] == "source"
    assert entry["path"] == str(exclude.resolve())
    assert data["route"]["final"] == "proxy"
    assert data["inbounds"][0]["type"] == "tun"

    # Idempotent: second run does not change a single character.
    again = apply_exclude_wiring(config, exclude)
    assert again["changed"] is False
    assert again["backup_path"] is None
    assert again["has_comments"] is False
    assert config.read_text(encoding="utf-8") == new_text


def test_apply_handles_multi_reference_rule_and_existing_entry(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(
        """{
  "route": {
    // rule using our tag together with another set
    "rules": [
      { "rule_set": ["exclude-direct", "other"], "outbound": "proxy" }, // mixed
      { "domain": ["a.example"], "outbound": "proxy" },
    ],
    "rule_set": [
      {
        "tag": "exclude-direct",
        "type": "local",
        "path": "/old/path.json", // outdated path
      },
    ],
  },
}
""",
        encoding="utf-8",
    )
    exclude = tmp_path / "exclude.json"
    result = apply_exclude_wiring(config, exclude, allow_comment_loss=True)
    assert result["changed"] is True
    data = json.loads(config.read_text(encoding="utf-8"))
    assert data["route"]["rules"] == [
        {"rule_set": ["exclude-direct"], "outbound": "direct"},
        {"rule_set": ["other"], "outbound": "proxy"},
        {"domain": ["a.example"], "outbound": "proxy"},
    ]
    assert data["route"]["rule_set"][0]["format"] == "source"
    assert data["route"]["rule_set"][0]["path"] == str(exclude.resolve())


def test_apply_creates_route_when_missing_and_handles_nulls(tmp_path):
    config = tmp_path / "config.json"
    exclude = tmp_path / "exclude.json"
    config.write_text(
        """{
  // only outbounds here
  "outbounds": [
    { "type": "direct", "tag": "direct" },
  ],
}
""",
        encoding="utf-8",
    )
    result = apply_exclude_wiring(config, exclude, allow_comment_loss=True)
    assert result["changed"] is True
    data = json.loads(config.read_text(encoding="utf-8"))
    assert data["route"]["rules"][0]["rule_set"] == ["exclude-direct"]
    assert data["route"]["rule_set"][0]["tag"] == "exclude-direct"

    # null route / rule_set / rules are treated as missing (plain JSON)
    config.write_text('{\n  "route": null\n}\n', encoding="utf-8")
    apply_exclude_wiring(config, exclude)
    assert json.loads(config.read_text(encoding="utf-8"))["route"]["rules"][0]["rule_set"] == ["exclude-direct"]

    config.write_text(
        '{\n  "route": {\n    "rules": null,\n    "rule_set": null\n  }\n}\n',
        encoding="utf-8",
    )
    apply_exclude_wiring(config, exclude)
    data = json.loads(config.read_text(encoding="utf-8"))
    assert data["route"]["rules"][0]["outbound"] == "direct"
    assert data["route"]["rule_set"][0]["tag"] == "exclude-direct"


def test_apply_reports_real_json_errors_with_line(tmp_path):
    config = tmp_path / "config.json"
    config.write_text('{\n  "route": {\n    "final": "proxy",\n', encoding="utf-8")
    exclude = tmp_path / "exclude.json"
    with pytest.raises(ValidationError) as excinfo:
        apply_exclude_wiring(config, exclude)
    assert "Invalid JSON" in excinfo.value.message
    assert "line" in excinfo.value.message


def test_conflicting_remote_rule_set_still_refused_with_comments(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(
        """{
  // remote set with the same tag
  "route": {
    "rule_set": [
      { "tag": "exclude-direct", "type": "remote", "url": "https://example.com/x.srs" },
    ],
  },
}
""",
        encoding="utf-8",
    )
    exclude = tmp_path / "exclude.json"
    with pytest.raises(ValidationError) as excinfo:
        apply_exclude_wiring(config, exclude, allow_comment_loss=True)
    assert "refusing" in excinfo.value.message
