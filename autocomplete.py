"""Autocomplete suggestions for rule values."""

from __future__ import annotations

import ipaddress
from typing import Iterable

COMMON_CIDRS: list[str] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
    "fe80::/10",
    "::1/128",
]

SOURCE_PRIORITY = {"config": 0, "live": 1, "common": 2}


def build_suggestions(
    scope: str,
    query: str,
    existing: Iterable[str],
    hosts: Iterable[str],
    ips: Iterable[str],
    limit: int = 20,
) -> list[dict[str, str]]:
    """Build ranked autocomplete entries for the given scope.

    Sources: values already present in the configs, live hostnames/IPs observed
    through the Clash API, and a small list of common private CIDRs.
    """

    candidates: list[tuple[str, str]] = []

    def add(value: str, source: str) -> None:
        if value:
            candidates.append((value, source))

    for value in existing:
        if isinstance(value, str) and value.strip():
            add(value.strip(), "config")

    hosts = sorted({str(h).strip().lower().rstrip(".") for h in hosts if h})
    ips = sorted({str(ip).strip() for ip in ips if ip})

    if scope == "domain":
        for host in hosts:
            add(host, "live")

    elif scope == "domain_suffix":
        for host in hosts:
            labels = host.split(".")
            if len(labels) >= 2:
                add("." + ".".join(labels[-2:]), "live")
                if len(labels) >= 3:
                    add("." + ".".join(labels[-3:]), "live")

    elif scope == "domain_keyword":
        for host in hosts:
            add(host, "live")
            for label in host.split("."):
                if len(label) >= 3:
                    add(label, "live")

    elif scope == "ip_cidr":
        for ip in ips:
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue
            add(f"{address}/{address.max_prefixlen}", "live")
            if address.version == 4:
                try:
                    add(str(ipaddress.ip_network(f"{address}/24", strict=False)), "live")
                except ValueError:
                    pass
        for cidr in COMMON_CIDRS:
            add(cidr, "common")

    # domain_regex: only existing config values make sense as suggestions.

    q = (query or "").strip().lower()
    seen: set[str] = set()
    scored: list[tuple[tuple[int, int, int], int, str, str]] = []
    for index, (value, source) in enumerate(candidates):
        dedupe_key = value.lower()
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        if q:
            lower = value.lower()
            position = lower.find(q)
            if position < 0:
                continue
            score = (0 if position == 0 else 1, position, len(value))
        else:
            score = (SOURCE_PRIORITY.get(source, 9), 0, len(value))
        scored.append((score, index, value, source))

    scored.sort(key=lambda entry: (entry[0], entry[1]))
    return [
        {"value": value, "source": source}
        for _, _, value, source in scored[:limit]
    ]
