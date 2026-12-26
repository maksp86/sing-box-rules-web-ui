from __future__ import annotations

import pytest

from errors import ValidationError
from rules import (
    compute_overlaps,
    find_matching_rule,
    normalize_value,
    registrable_suffix,
)


@pytest.mark.parametrize(
    ("scope", "raw", "expected"),
    [
        ("domain", "Example.COM.", "example.com"),
        ("domain", "пример.рф", "xn--e1afmkfd.xn--p1ai"),
        ("domain", "sub.example.co.uk", "sub.example.co.uk"),
        ("domain", "localhost", "localhost"),
        ("domain_suffix", "example.com", ".example.com"),
        ("domain_suffix", ".Example.COM.", ".example.com"),
        ("domain_suffix", ".com", ".com"),
        ("domain_keyword", "  Ads ", "ads"),
        ("domain_regex", r"(.*\.)?example\.com", r"(.*\.)?example\.com"),
        ("ip_cidr", "192.168.1.5", "192.168.1.5/32"),
        ("ip_cidr", "10.0.0.1/24", "10.0.0.0/24"),
        ("ip_cidr", "2001:DB8::1", "2001:db8::1/128"),
        ("ip_cidr", "2001:db8::/32", "2001:db8::/32"),
    ],
)
def test_normalize_value_valid(scope, raw, expected):
    assert normalize_value(scope, raw) == expected


@pytest.mark.parametrize(
    ("scope", "raw"),
    [
        ("domain", ""),
        ("domain", "   "),
        ("domain", "bad domain.com"),
        ("domain", "-bad.com"),
        ("domain", "a" * 64 + ".com"),
        ("domain_suffix", "."),
        ("domain_keyword", "has space"),
        ("domain_regex", "(unclosed"),
        ("domain_regex", "(?=lookahead)"),
        ("domain_regex", r"(a)\1"),
        ("ip_cidr", "999.1.1.1"),
        ("ip_cidr", "10.0.0.0/33"),
        ("unknown", "value"),
    ],
)
def test_normalize_value_invalid(scope, raw):
    with pytest.raises(ValidationError):
        normalize_value(scope, raw)


def test_find_matching_rule_domains():
    fields = {
        "domain": ["Exact.example"],
        "domain_suffix": [".suffix.test"],
        "domain_keyword": ["tracker"],
        "domain_regex": [r"^ads\d+\."],
        "ip_cidr": ["10.0.0.0/8", "2001:db8::/32"],
    }
    assert find_matching_rule(fields, "exact.example") == ("domain", "Exact.example")
    assert find_matching_rule(fields, "suffix.test") == ("domain_suffix", ".suffix.test")
    assert find_matching_rule(fields, "a.b.suffix.test") == ("domain_suffix", ".suffix.test")
    assert find_matching_rule(fields, "my-tracker-host.net") == ("domain_keyword", "tracker")
    assert find_matching_rule(fields, "ads42.example.org") == ("domain_regex", r"^ads\d+\.")
    assert find_matching_rule(fields, "unrelated.org") is None
    assert find_matching_rule(fields, None, "10.1.2.3") == ("ip_cidr", "10.0.0.0/8")
    assert find_matching_rule(fields, None, "2001:db8::5") == ("ip_cidr", "2001:db8::/32")
    assert find_matching_rule(fields, None, "11.0.0.1") is None
    # Bare IPs stored by older versions still match as /32
    assert find_matching_rule({"ip_cidr": ["1.2.3.4"]}, None, "1.2.3.4") == ("ip_cidr", "1.2.3.4")


def test_find_matching_rule_ignores_broken_entries():
    fields = {"domain_regex": ["(bad"], "ip_cidr": ["nope"], "domain_suffix": [""]}
    assert find_matching_rule(fields, "example.com", "1.1.1.1") is None


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("www.example.com", ".example.com"),
        ("a.b.example.com", ".example.com"),
        ("example.com", ".example.com"),
        ("www.example.co.uk", ".example.co.uk"),
        ("deep.sub.example.co.jp", ".example.co.jp"),
        ("cdn.example.com.au", ".example.com.au"),
        ("localhost", None),
        ("1.2.3.4", None),
        ("", None),
    ],
)
def test_registrable_suffix(host, expected):
    assert registrable_suffix(host) == expected


def test_compute_overlaps_exact_and_covered():
    ruleset = {
        "domain": ["a.example.com", "same.example", "not-covered.example"],
        "domain_suffix": [".sub.example.net", ".example.org"],
        "domain_keyword": ["ads"],
        "domain_regex": [r"^x\."],
        "ip_cidr": ["10.0.0.0/24", "192.168.1.0/24"],
    }
    exclude = {
        "domain": ["same.example"],
        "domain_suffix": [".example.com", ".example.net"],
        "domain_keyword": ["ad"],
        "domain_regex": [],
        "ip_cidr": ["10.0.0.0/8"],
    }
    overlaps = compute_overlaps(ruleset, exclude)
    rs = overlaps["ruleset"]
    assert rs["domain"]["same.example"] == {
        "type": "exact",
        "by_scope": "domain",
        "by_value": "same.example",
    }
    assert rs["domain"]["a.example.com"] == {
        "type": "covered",
        "by_scope": "domain_suffix",
        "by_value": ".example.com",
    }
    assert "not-covered.example" not in rs["domain"]
    assert rs["domain_suffix"][".sub.example.net"]["type"] == "covered"
    assert rs["domain_suffix"][".sub.example.net"]["by_value"] == ".example.net"
    assert ".example.org" not in rs["domain_suffix"]
    assert rs["domain_keyword"]["ads"] == {
        "type": "covered",
        "by_scope": "domain_keyword",
        "by_value": "ad",
    }
    assert rs["ip_cidr"]["10.0.0.0/24"] == {
        "type": "covered",
        "by_scope": "ip_cidr",
        "by_value": "10.0.0.0/8",
    }
    assert "192.168.1.0/24" not in rs["ip_cidr"]
    # In the other direction only the exact duplicate is flagged.
    ex = overlaps["exclude"]
    assert ex["domain"]["same.example"]["type"] == "exact"
    assert ".example.com" not in ex.get("domain_suffix", {})
    assert "ad" not in ex.get("domain_keyword", {})
    assert "10.0.0.0/8" not in ex.get("ip_cidr", {})


def test_compute_overlaps_empty():
    assert compute_overlaps({}, {}) == {"ruleset": {}, "exclude": {}}
    assert compute_overlaps(None, None) == {"ruleset": {}, "exclude": {}}
