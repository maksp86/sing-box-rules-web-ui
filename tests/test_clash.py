from __future__ import annotations

from datetime import datetime, timezone

import pytest

from clash import ClashClient, analyze_connections, parse_rfc3339
from errors import ClashAPIError


def ts(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"


def raw_conn(cid, *, host="", ip="198.51.100.1", port="443", upload=0, download=0, age=100, chains=("direct",), sniff="", rule="Match"):
    now = 1_800_000_000.0
    return {
        "id": cid,
        "metadata": {
            "network": "tcp",
            "destinationIP": ip,
            "destinationPort": port,
            "host": host,
            "sniffHost": sniff,
        },
        "upload": upload,
        "download": download,
        "start": ts(now - age),
        "chains": list(chains),
        "rule": rule,
        "rulePayload": "",
    }


def test_parse_rfc3339_variants():
    base = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc).timestamp()
    assert parse_rfc3339("2026-01-02T03:04:05Z") == base
    assert parse_rfc3339("2026-01-02T03:04:05.123456789Z") == pytest.approx(base + 0.123456)
    assert parse_rfc3339("2026-01-02T05:04:05+02:00") == base
    assert parse_rfc3339("2026-01-02T05:04:05+0200") == base
    assert parse_rfc3339("garbage") is None
    assert parse_rfc3339(None) is None


def test_analyze_connections_stalled_and_suggestions():
    now = 1_800_000_000.0
    raw = {
        "connections": [
            raw_conn("c1", host="stalled.example.com", age=300, upload=10, download=0),
            raw_conn("c2", host="stalled.example.com", age=120, upload=0, download=100, port="80"),
            raw_conn("c3", host="active.example.com", age=10, upload=0, download=0),
            raw_conn("c4", host="busy.example.com", age=300, upload=5000, download=0),
            raw_conn("c5", host="proxied.example.com", age=300, chains=("proxy", "node")),
            raw_conn("c6", host="already.example.com", age=300),
            raw_conn("c7", host="", ip="203.0.113.7", age=400),
            raw_conn("c8", host="", sniff="sniffed.example.net", age=200),
            raw_conn("c9", host="edge.example.com", age=60, upload=1024, download=0),  # exactly at thresholds
            raw_conn("c10", host="just-over.example.com", age=60, upload=1025, download=0),
        ]
    }
    result = analyze_connections(
        raw,
        now=now,
        direct_tags=["direct"],
        min_age=60,
        max_bytes=1024,
        ruleset_fields={"domain": ["covered-in-ruleset.example"]},
        exclude_fields={"domain_suffix": [".already.example.com"], "ip_cidr": ["10.0.0.0/8"]},
    )
    by_id = {conn["id"]: conn for conn in result["connections"]}
    assert by_id["c1"]["is_stalled"] is True
    assert by_id["c2"]["is_stalled"] is True
    assert by_id["c3"]["is_stalled"] is False
    assert by_id["c4"]["is_stalled"] is False
    assert by_id["c5"]["is_direct"] is False and by_id["c5"]["is_stalled"] is False
    assert by_id["c6"]["is_stalled"] is True and by_id["c6"]["covered_by"] == "exclude"
    assert by_id["c9"]["is_stalled"] is True
    assert by_id["c10"]["is_stalled"] is False
    assert by_id["c8"]["host"] == "sniffed.example.net"

    suggestions = {item["value"]: item for item in result["suggestions"]}
    # c1 + c2 aggregate into one domain suggestion
    assert suggestions["stalled.example.com"]["scope"] == "domain"
    assert suggestions["stalled.example.com"]["kind"] == "exact"
    assert suggestions["stalled.example.com"]["count"] == 2
    assert suggestions["stalled.example.com"]["age"] == 300
    assert suggestions["stalled.example.com"]["upload"] == 10
    assert suggestions["stalled.example.com"]["download"] == 100
    assert sorted(suggestions["stalled.example.com"]["connection_ids"]) == ["c1", "c2"]
    # Suffix variants are always offered, even for a single stalled host, and
    # aggregate all uncovered stalled hosts sharing the registrable suffix.
    suffix_variant = suggestions[".example.com"]
    assert suffix_variant["scope"] == "domain_suffix"
    assert suffix_variant["kind"] == "suffix_variant"
    assert suffix_variant["count"] == 3
    assert sorted(suffix_variant["connection_ids"]) == ["c1", "c2", "c9"]
    assert sorted(suffix_variant["hosts"]) == ["edge.example.com", "stalled.example.com"]
    assert suffix_variant["age"] == 300
    assert suffix_variant["upload"] == 1034
    assert suffix_variant["download"] == 100
    single_variant = suggestions[".example.net"]
    assert single_variant["kind"] == "suffix_variant"
    assert single_variant["count"] == 1
    assert single_variant["hosts"] == ["sniffed.example.net"]
    # IP-only connection becomes an ip_cidr /32 suggestion (no suffix variant)
    assert suggestions["203.0.113.7/32"]["scope"] == "ip_cidr"
    # sniffHost is used when host is empty
    assert "sniffed.example.net" in suggestions
    assert "edge.example.com" in suggestions
    # excluded / proxied / active / busy connections are not suggested
    assert "already.example.com" not in suggestions
    assert "proxied.example.com" not in suggestions
    assert "active.example.com" not in suggestions
    assert "busy.example.com" not in suggestions
    assert "just-over.example.com" not in suggestions
    assert result["counts"] == {
        "total": 10,
        "direct": 9,
        "stalled": 6,
        "suggestions": 6,
        "suggestion_variants": 2,
    }
    # sorted by age descending within exact suggestions
    assert result["suggestions"][0]["value"] == "203.0.113.7/32"


def test_analyze_ruleset_covered_is_not_suggested():
    now = 1_800_000_000.0
    raw = {"connections": [raw_conn("c1", host="tracked.example.com", age=300)]}
    result = analyze_connections(
        raw,
        now=now,
        direct_tags=["direct"],
        min_age=60,
        max_bytes=1024,
        ruleset_fields={"domain": ["tracked.example.com"]},
        exclude_fields={"domain": []},
    )
    assert result["suggestions"] == []
    assert result["connections"][0]["covered_by"] == "ruleset"
    assert result["counts"]["suggestion_variants"] == 0


def test_analyze_handles_bad_payloads():
    now = 1_800_000_000.0
    result = analyze_connections(
        {"connections": [None, "x", {"id": "c1", "metadata": None, "start": "bad"}]},
        now=now,
        direct_tags=["direct"],
        min_age=0,
        max_bytes=10**9,
        ruleset_fields={},
        exclude_fields={},
    )
    assert len(result["connections"]) == 1
    assert result["connections"][0]["is_stalled"] is False
    assert result["suggestions"] == []
    assert analyze_connections(None, now=now, direct_tags=["direct"], min_age=0, max_bytes=0, ruleset_fields={}, exclude_fields={})["counts"]["total"] == 0


def test_clash_client_auth_and_close(fake_clash):
    fake_clash.secret = "topsecret"
    fake_clash.connections = [raw_conn("c1", host="example.com")]
    client = ClashClient(fake_clash.url, "topsecret")
    data = client.get_connections()
    assert data["connections"][0]["id"] == "c1"
    client.close_connection("abc/123")
    assert fake_clash.closed == ["abc/123"]

    with pytest.raises(ClashAPIError) as excinfo:
        ClashClient(fake_clash.url, "wrong").get_connections()
    assert "authentication" in excinfo.value.message.lower()


def test_clash_client_unreachable():
    client = ClashClient("http://127.0.0.1:9", timeout=(0.3, 0.3))
    with pytest.raises(ClashAPIError) as excinfo:
        client.get_connections()
    assert "Cannot connect" in excinfo.value.message or "timed out" in excinfo.value.message
