"""Rule-set schema, value validation/normalisation and rule matching helpers.

The edited files are sing-box source rule-sets (version 2) with a single rule
holding the five supported fields.  In sing-box these fields all belong to the
same OR group, so a single rule object is the correct representation.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from errors import ValidationError

SCOPES: tuple[str, ...] = (
    "domain",
    "domain_keyword",
    "domain_regex",
    "domain_suffix",
    "ip_cidr",
)

SCOPE_META: list[dict[str, str]] = [
    {
        "name": "domain",
        "label": "Domain",
        "placeholder": "example.com",
        "hint": "Exact domain match (case-insensitive).",
    },
    {
        "name": "domain_keyword",
        "label": "Domain keyword",
        "placeholder": "example",
        "hint": "Matches any domain containing this keyword.",
    },
    {
        "name": "domain_regex",
        "label": "Domain regex",
        "placeholder": r"(.*\.)?example\.com",
        "hint": "RE2-compatible regular expression matched against the domain.",
    },
    {
        "name": "domain_suffix",
        "label": "Domain suffix",
        "placeholder": ".example.com",
        "hint": "Matches a domain and its subdomains (a leading dot is added automatically).",
    },
    {
        "name": "ip_cidr",
        "label": "IP CIDR",
        "placeholder": "192.168.1.0/24",
        "hint": "IP address or CIDR range (a bare IP becomes /32 or /128).",
    },
]

SCOPE_LABELS: dict[str, str] = {item["name"]: item["label"] for item in SCOPE_META}
SCOPE_PLACEHOLDERS: dict[str, str] = {item["name"]: item["placeholder"] for item in SCOPE_META}

MAX_VALUE_LENGTH = 512
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RE2_UNSUPPORTED_RE = re.compile(r"\(\?[=!<]|\\[1-9]")


def new_ruleset() -> dict[str, Any]:
    """Return a fresh default rule-set document."""

    return {"version": 2, "rules": [{scope: [] for scope in SCOPES}]}


def normalize_ruleset(data: Any) -> dict[str, Any]:
    """Validate the outer rule-set structure in place and fill missing fields.

    Unknown top-level keys and extra rules are preserved so manually edited
    files are not destroyed.
    """

    if not isinstance(data, dict):
        raise ValueError("Rule-set must be a JSON object")
    data.setdefault("version", 2)
    rules = data.get("rules")
    if rules is None:
        rules = []
        data["rules"] = rules
    if not isinstance(rules, list):
        raise ValueError("'rules' must be a list")
    if not rules:
        rules.append({scope: [] for scope in SCOPES})
    first = rules[0]
    if not isinstance(first, dict):
        raise ValueError("'rules[0]' must be an object")
    for scope in SCOPES:
        current = first.get(scope)
        if current is None:
            first[scope] = []
        elif not isinstance(current, list):
            raise ValueError(f"'rules[0].{scope}' must be a list")
    return data


def _normalize_domain(value: str) -> str:
    candidate = value.strip().lower().rstrip(".")
    if not candidate:
        raise ValidationError("Not a valid domain name")
    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:  # pragma: no cover - depends on input
        raise ValidationError("Not a valid domain name") from exc
    if len(ascii_domain) > 253:
        raise ValidationError("Not a valid domain name")
    labels = ascii_domain.split(".")
    for label in labels:
        if not label or len(label) > 63 or not LABEL_RE.match(label):
            raise ValidationError("Not a valid domain name")
    return ascii_domain


def normalize_value(scope: str, value: Any) -> str:
    """Validate a value for the given scope and return its canonical form."""

    if value is None:
        raise ValidationError("Empty value")
    if not isinstance(value, str):
        value = str(value)
    raw = value.strip()
    if not raw:
        raise ValidationError("Empty value")
    if len(raw) > MAX_VALUE_LENGTH:
        raise ValidationError("Value is too long")

    if scope == "domain":
        return _normalize_domain(raw)

    if scope == "domain_suffix":
        candidate = raw.lower().rstrip(".")
        if not candidate.startswith("."):
            candidate = "." + candidate
        rest = candidate[1:]
        if not rest:
            raise ValidationError("Not a valid domain suffix")
        return "." + _normalize_domain(rest)

    if scope == "domain_keyword":
        candidate = raw.lower()
        if any(ch.isspace() or ord(ch) < 32 for ch in candidate):
            raise ValidationError("Not a valid domain keyword")
        return candidate

    if scope == "domain_regex":
        try:
            re.compile(raw)
        except re.error as exc:
            raise ValidationError(f"Not a valid regex: {exc}") from exc
        if RE2_UNSUPPORTED_RE.search(raw):
            raise ValidationError(
                "Lookarounds and backreferences are not supported by sing-box (RE2)"
            )
        return raw

    if scope == "ip_cidr":
        try:
            if "/" in raw:
                network = ipaddress.ip_network(raw, strict=False)
            else:
                address = ipaddress.ip_address(raw)
                network = ipaddress.ip_network(
                    f"{address}/{address.max_prefixlen}", strict=False
                )
        except ValueError as exc:
            raise ValidationError("Not a valid IP or CIDR") from exc
        return str(network)

    raise ValidationError(f"Unknown scope: {scope}")


def find_matching_rule(
    fields: dict[str, Any] | None,
    host: str | None = None,
    ip: str | None = None,
) -> tuple[str, str] | None:
    """Return ``(scope, value)`` of the first rule matching host/ip, or None."""

    if not isinstance(fields, dict):
        return None

    host_l = str(host or "").strip().lower().rstrip(".")
    ip_obj = None
    if ip:
        try:
            ip_obj = ipaddress.ip_address(str(ip).strip().strip("[]"))
        except ValueError:
            ip_obj = None

    if host_l:
        for value in fields.get("domain") or []:
            if isinstance(value, str) and host_l == value.strip().lower().rstrip("."):
                return ("domain", value)

        for value in fields.get("domain_suffix") or []:
            if not isinstance(value, str):
                continue
            bare = value.strip().lower().rstrip(".").lstrip(".")
            if bare and (host_l == bare or host_l.endswith("." + bare)):
                return ("domain_suffix", value)

        for value in fields.get("domain_keyword") or []:
            if isinstance(value, str):
                keyword = value.strip().lower()
                if keyword and keyword in host_l:
                    return ("domain_keyword", value)

        for value in fields.get("domain_regex") or []:
            if not isinstance(value, str) or not value:
                continue
            try:
                if re.search(value, host_l, re.IGNORECASE):
                    return ("domain_regex", value)
            except re.error:
                continue

    if ip_obj is not None:
        for value in fields.get("ip_cidr") or []:
            if not isinstance(value, str):
                continue
            try:
                network = ipaddress.ip_network(value.strip(), strict=False)
            except ValueError:
                continue
            if network.version == ip_obj.version and ip_obj in network:
                return ("ip_cidr", value)

    return None
