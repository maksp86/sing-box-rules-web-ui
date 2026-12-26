"""Rule-set schema, value validation/normalisation and rule matching helpers.

The edited files are sing-box source rule-sets (version 2) with a single rule
holding the five supported fields.  In sing-box these fields all belong to the
same OR group, so a single rule object is the correct representation.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import tldextract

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

# Bundled Public Suffix List snapshot; suffix_list_urls=() disables network
# updates so lookups are offline and deterministic.
_PSL_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def registrable_suffix(host: str) -> str | None:
    """Return a ``.suffix`` suggestion for a hostname (``.example.com``).

    Uses the Public Suffix List (tldextract), so ``www.example.co.uk`` gives
    ``.example.co.uk``.  Returns ``None`` for single-label hosts / IPs.
    """

    labels = str(host or "").strip().lower().rstrip(".").split(".")
    if len(labels) < 2 or any(not label for label in labels):
        return None
    try:
        extracted = _PSL_EXTRACTOR(host)
    except Exception:  # noqa: BLE001 - malformed host should never crash analysis
        return None
    if not extracted.domain or not extracted.suffix:
        return None
    registered = f"{extracted.domain}.{extracted.suffix}"
    if "." not in registered:
        return None
    return "." + registered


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


def entry_covered_by(
    other_fields: dict[str, Any] | None,
    scope: str,
    value: str,
) -> tuple[str, str] | None:
    """Return the rule in ``other_fields`` that makes ``(scope, value)`` redundant.

    Only semantic containment is checked (an exact duplicate is also covered).
    Regex entries are only considered for exact duplicates.
    """

    if not isinstance(other_fields, dict) or not isinstance(value, str):
        return None

    if scope == "domain":
        return find_matching_rule(other_fields, host=value)

    if scope == "domain_suffix":
        bare = value.strip().lower().rstrip(".").lstrip(".")
        if not bare:
            return None
        for candidate in other_fields.get("domain_suffix") or []:
            if not isinstance(candidate, str):
                continue
            other = candidate.strip().lower().rstrip(".").lstrip(".")
            if other and (bare == other or bare.endswith("." + other)):
                return ("domain_suffix", candidate)
        for candidate in other_fields.get("domain_keyword") or []:
            if not isinstance(candidate, str):
                continue
            keyword = candidate.strip().lower()
            if keyword and keyword in bare:
                return ("domain_keyword", candidate)
        for candidate in other_fields.get("domain_regex") or []:
            if not isinstance(candidate, str) or not candidate:
                continue
            try:
                if re.search(candidate, bare, re.IGNORECASE) and re.search(
                    candidate, "x." + bare, re.IGNORECASE
                ):
                    return ("domain_regex", candidate)
            except re.error:
                continue
        return None

    if scope == "domain_keyword":
        keyword = value.strip().lower()
        if not keyword:
            return None
        for candidate in other_fields.get("domain_keyword") or []:
            if not isinstance(candidate, str):
                continue
            other = candidate.strip().lower()
            if other and other in keyword:
                return ("domain_keyword", candidate)
        return None

    if scope == "ip_cidr":
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            return None
        for candidate in other_fields.get("ip_cidr") or []:
            if not isinstance(candidate, str):
                continue
            try:
                other = ipaddress.ip_network(candidate.strip(), strict=False)
            except ValueError:
                continue
            if other.version == network.version and network.subnet_of(other):
                return ("ip_cidr", candidate)
        return None

    return None


def compute_overlaps(
    ruleset_fields: dict[str, Any] | None,
    exclude_fields: dict[str, Any] | None,
) -> dict[str, dict[str, dict[str, dict[str, str]]]]:
    """Map entries in each config that are duplicated/covered by the other one.

    Result shape: ``{"ruleset": {scope: {value: {"type": "exact"|"covered",
    "by_scope": ..., "by_value": ...}}}, "exclude": {...}}``.
    """

    def overlaps_for(
        own_fields: dict[str, Any] | None,
        other_fields: dict[str, Any] | None,
    ) -> dict[str, dict[str, dict[str, str]]]:
        result: dict[str, dict[str, dict[str, str]]] = {}
        if not isinstance(own_fields, dict):
            return result
        for scope in SCOPES:
            mapping: dict[str, dict[str, str]] = {}
            other_entries = (other_fields or {}).get(scope) or []
            for value in own_fields.get(scope) or []:
                if not isinstance(value, str):
                    continue
                if value in other_entries:
                    mapping[value] = {
                        "type": "exact",
                        "by_scope": scope,
                        "by_value": value,
                    }
                    continue
                covered = entry_covered_by(other_fields, scope, value)
                if covered:
                    mapping[value] = {
                        "type": "covered",
                        "by_scope": covered[0],
                        "by_value": covered[1],
                    }
            if mapping:
                result[scope] = mapping
        return result

    return {
        "ruleset": overlaps_for(ruleset_fields, exclude_fields),
        "exclude": overlaps_for(exclude_fields, ruleset_fields),
    }
