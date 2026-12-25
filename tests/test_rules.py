from __future__ import annotations

import pytest

from errors import ValidationError
from rules import find_matching_rule, normalize_value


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
