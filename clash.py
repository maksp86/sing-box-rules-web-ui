"""Clash API client and connection analysis for sing-box."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from errors import ClashAPIError, ValidationError
from rules import find_matching_rule, normalize_value, registrable_suffix

RFC3339_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:?\d{2})?$"
)


def parse_rfc3339(value: Any) -> float | None:
    """Parse an RFC3339 timestamp (with optional nanoseconds) into epoch seconds."""

    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    match = RFC3339_RE.match(text)
    if not match:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
        except ValueError:
            return None
    else:
        base, fraction, tz = match.groups()
        fraction = (fraction or "")[:6].ljust(6, "0")
        if not tz or tz in ("Z", "z"):
            tz = "+00:00"
        elif len(tz) == 5:  # +0500 -> +05:00
            tz = f"{tz[:3]}:{tz[3:]}"
        try:
            parsed = datetime.fromisoformat(f"{base}.{fraction}{tz}")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _to_int(value: Any) -> int:
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        return 0


class ClashClient:
    """Small client for the subset of the Clash API exposed by sing-box."""

    def __init__(
        self,
        base_url: str,
        secret: str = "",
        timeout: tuple[float, float] | float = (2.0, 5.0),
    ):
        self.base_url = (base_url or "").rstrip("/")
        if not self.base_url:
            raise ClashAPIError("Clash API URL is not configured")
        self.secret = secret or ""
        self.timeout = timeout
        self._session = requests.Session()
        # Local API should never go through HTTP(S)_PROXY from the environment.
        self._session.trust_env = False

    def _request(self, method: str, path: str) -> requests.Response:
        url = f"{self.base_url}{path}"
        headers = {"Accept": "application/json"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        try:
            response = self._session.request(
                method, url, headers=headers, timeout=self.timeout
            )
        except requests.exceptions.Timeout as exc:
            raise ClashAPIError(f"Clash API request timed out: {url}") from exc
        except requests.exceptions.ConnectionError as exc:
            raise ClashAPIError(f"Cannot connect to Clash API at {self.base_url}") from exc
        except requests.RequestException as exc:
            raise ClashAPIError(f"Clash API request failed: {exc}") from exc

        if response.status_code in (401, 403):
            raise ClashAPIError("Clash API authentication failed (check the secret)")
        if response.status_code >= 400:
            detail = (response.text or "").strip()[:200]
            suffix = f": {detail}" if detail else ""
            raise ClashAPIError(
                f"Clash API returned HTTP {response.status_code}{suffix}"
            )
        return response

    def get_connections(self) -> dict[str, Any]:
        response = self._request("GET", "/connections")
        try:
            data = response.json()
        except ValueError as exc:
            raise ClashAPIError("Clash API returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ClashAPIError("Clash API returned an unexpected /connections payload")
        return data

    def close_connection(self, connection_id: str) -> None:
        connection_id = (connection_id or "").strip()
        if not connection_id:
            raise ValidationError("Missing connection id")
        if len(connection_id) > 256:
            raise ValidationError("Connection id is too long")
        self._request("DELETE", f"/connections/{quote(connection_id, safe='')}")


def _candidate_for(host: str, dest_ip: str) -> tuple[dict[str, str] | None, str, str]:
    """Return ``(candidate_entry, domain_host, ip_string)`` for a connection."""

    host = (host or "").strip().strip("[]")
    dest_ip = (dest_ip or "").strip().strip("[]")

    if host:
        try:
            ip_obj = ipaddress.ip_address(host)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            return (
                {"scope": "ip_cidr", "value": f"{ip_obj}/{ip_obj.max_prefixlen}"},
                "",
                str(ip_obj),
            )
        try:
            domain = normalize_value("domain", host)
        except ValidationError:
            domain = ""
        if domain:
            return {"scope": "domain", "value": domain}, domain, dest_ip

    if dest_ip:
        try:
            ip_obj = ipaddress.ip_address(dest_ip)
        except ValueError:
            ip_obj = None
        if ip_obj is not None:
            return (
                {"scope": "ip_cidr", "value": f"{ip_obj}/{ip_obj.max_prefixlen}"},
                "",
                str(ip_obj),
            )
    return None, "", dest_ip


def analyze_connections(
    raw: dict[str, Any] | None,
    *,
    now: float,
    direct_tags: list[str] | tuple[str, ...],
    min_age: int,
    max_bytes: int,
    ruleset_fields: dict[str, Any] | None,
    exclude_fields: dict[str, Any] | None,
) -> dict[str, Any]:
    """Normalise Clash API connections and build exclusion suggestions.

    A connection is considered stalled when it is routed through a direct
    outbound, has been open for at least ``min_age`` seconds and transferred at
    most ``max_bytes`` bytes in total.
    """

    direct_set = {str(tag).strip().lower() for tag in direct_tags if str(tag).strip()}
    raw_connections = raw.get("connections") if isinstance(raw, dict) else None
    if not isinstance(raw_connections, list):
        raw_connections = []

    connections: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    suffix_groups: dict[str, dict[str, Any]] = {}

    for item in raw_connections:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        connection_id = str(item.get("id") or "")
        host_raw = str(meta.get("host") or "").strip()
        sniff_host = str(meta.get("sniffHost") or "").strip()
        dest_ip = str(meta.get("destinationIP") or "").strip()
        display_host = host_raw or sniff_host or dest_ip

        candidate, domain_host, ip_string = _candidate_for(host_raw or sniff_host, dest_ip)
        chains = [str(chain) for chain in (item.get("chains") or []) if chain is not None]
        is_direct = any(chain.strip().lower() in direct_set for chain in chains)

        start_ts = parse_rfc3339(item.get("start"))
        age = int(max(0.0, now - start_ts)) if start_ts is not None else 0
        upload = _to_int(item.get("upload"))
        download = _to_int(item.get("download"))
        total = upload + download
        is_stalled = bool(
            is_direct
            and start_ts is not None
            and age >= min_age
            and total <= max_bytes
        )

        match_ip = ip_string or dest_ip
        exclude_match = find_matching_rule(exclude_fields, domain_host or None, match_ip or None)
        ruleset_match = find_matching_rule(ruleset_fields, domain_host or None, match_ip or None)
        if exclude_match:
            covered_by: str | None = "exclude"
            covered_rule = exclude_match
        elif ruleset_match:
            covered_by = "ruleset"
            covered_rule = ruleset_match
        else:
            covered_by = None
            covered_rule = None

        rule = str(item.get("rule") or "")
        rule_payload = str(item.get("rulePayload") or "")
        network = str(meta.get("network") or "")
        dest_port = str(meta.get("destinationPort") or "")
        process_path = str(meta.get("processPath") or "")

        connections.append(
            {
                "id": connection_id,
                "host": display_host,
                "domain_host": domain_host,
                "destination_ip": dest_ip,
                "destination_port": dest_port,
                "source_ip": str(meta.get("sourceIP") or ""),
                "source_port": str(meta.get("sourcePort") or ""),
                "network": network,
                "type": str(meta.get("type") or ""),
                "upload": upload,
                "download": download,
                "total": total,
                "start": start_ts,
                "age": age,
                "chains": chains,
                "rule": rule,
                "rule_payload": rule_payload,
                "process_path": process_path,
                "is_direct": is_direct,
                "is_stalled": is_stalled,
                "covered_by": covered_by,
                "covered_rule": (
                    {"scope": covered_rule[0], "value": covered_rule[1]}
                    if covered_rule
                    else None
                ),
                "candidate": candidate,
            }
        )

        if not (is_stalled and covered_by is None and candidate is not None):
            continue

        key = (candidate["scope"], candidate["value"])
        group = groups.get(key)
        destination = f"{dest_ip}:{dest_port}" if dest_ip else display_host
        if group is None:
            group = groups[key] = {
                "scope": candidate["scope"],
                "value": candidate["value"],
                "kind": "exact",
                "hosts": [],
                "count": 0,
                "age": 0,
                "upload": 0,
                "download": 0,
                "connection_ids": [],
                "destinations": [],
                "sample": {
                    "host": display_host,
                    "destination_ip": dest_ip,
                    "destination_port": dest_port,
                    "network": network,
                    "chains": chains,
                    "rule": rule,
                    "rule_payload": rule_payload,
                    "process_path": process_path,
                },
            }
        group["count"] += 1
        group["age"] = max(group["age"], age)
        group["upload"] += upload
        group["download"] += download
        if connection_id:
            group["connection_ids"].append(connection_id)
        if destination and destination not in group["destinations"] and len(group["destinations"]) < 10:
            group["destinations"].append(destination)
        if domain_host and domain_host not in group["hosts"] and len(group["hosts"]) < 20:
            group["hosts"].append(domain_host)

        # Always offer the registrable suffix as an alternative, even for a
        # single stalled host. Hosts sharing a suffix are aggregated together.
        if candidate["scope"] == "domain" and domain_host:
            suffix = registrable_suffix(domain_host)
            if suffix:
                suffix_group = suffix_groups.get(suffix)
                if suffix_group is None:
                    suffix_group = suffix_groups[suffix] = {
                        "scope": "domain_suffix",
                        "value": suffix,
                        "kind": "suffix_variant",
                        "hosts": [],
                        "count": 0,
                        "age": 0,
                        "upload": 0,
                        "download": 0,
                        "connection_ids": [],
                        "destinations": [],
                        "sample": {
                            "host": display_host,
                            "destination_ip": dest_ip,
                            "destination_port": dest_port,
                            "network": network,
                            "chains": chains,
                            "rule": rule,
                            "rule_payload": rule_payload,
                            "process_path": process_path,
                        },
                    }
                suffix_group["count"] += 1
                suffix_group["age"] = max(suffix_group["age"], age)
                suffix_group["upload"] += upload
                suffix_group["download"] += download
                if connection_id:
                    suffix_group["connection_ids"].append(connection_id)
                if destination and destination not in suffix_group["destinations"] and len(suffix_group["destinations"]) < 10:
                    suffix_group["destinations"].append(destination)
                if domain_host not in suffix_group["hosts"] and len(suffix_group["hosts"]) < 20:
                    suffix_group["hosts"].append(domain_host)

    connections.sort(key=lambda conn: (-conn["age"], conn["host"]))
    exact_suggestions = sorted(
        groups.values(), key=lambda s: (-s["age"], -s["count"], s["value"])
    )
    suffix_suggestions = sorted(
        suffix_groups.values(), key=lambda s: (-s["age"], -s["count"], s["value"])
    )
    suggestions = exact_suggestions + suffix_suggestions

    counts = {
        "total": len(connections),
        "direct": sum(1 for conn in connections if conn["is_direct"]),
        "stalled": sum(1 for conn in connections if conn["is_stalled"]),
        "suggestions": len(suggestions),
        "suggestion_variants": len(suffix_suggestions),
    }
    return {"connections": connections, "suggestions": suggestions, "counts": counts}


class ClashService:
    """High level Clash API operations bound to settings and rule stores."""

    def __init__(self, settings_manager: Any, ruleset_store: Any, exclude_store: Any):
        self.settings = settings_manager
        self.ruleset_store = ruleset_store
        self.exclude_store = exclude_store
        self._obs_lock = threading.Lock()
        self._obs_cache: tuple[tuple[str, str], float, dict[str, set[str]]] | None = None

    def _client(self, settings: Any, timeout: tuple[float, float] | float = (2.0, 5.0)) -> ClashClient:
        return ClashClient(settings.clash_api_url, settings.clash_api_secret, timeout=timeout)

    def overview(self) -> dict[str, Any]:
        settings = self.settings.get()
        now = time.time()
        thresholds = {
            "min_age": settings.stalled_min_age,
            "max_bytes": settings.stalled_max_bytes,
            "direct_tags": [settings.direct_outbound_tag],
        }
        base: dict[str, Any] = {
            "api_url": settings.clash_api_url,
            "now": now,
            "thresholds": thresholds,
        }
        try:
            ruleset_fields = self.ruleset_store.read()["rules"][0]
            exclude_fields = self.exclude_store.read()["rules"][0]
        except Exception as exc:  # noqa: BLE001 - surfaced as a readable error
            base.update(
                {
                    "ok": False,
                    "connected": False,
                    "error": str(exc),
                    "connections": [],
                    "suggestions": [],
                    "counts": {"total": 0, "direct": 0, "stalled": 0, "suggestions": 0},
                }
            )
            return base

        try:
            raw = self._client(settings).get_connections()
        except ClashAPIError as exc:
            base.update(
                {
                    "ok": False,
                    "connected": False,
                    "error": exc.message,
                    "connections": [],
                    "suggestions": [],
                    "counts": {"total": 0, "direct": 0, "stalled": 0, "suggestions": 0},
                }
            )
            return base

        analysis = analyze_connections(
            raw,
            now=now,
            direct_tags=[settings.direct_outbound_tag],
            min_age=settings.stalled_min_age,
            max_bytes=settings.stalled_max_bytes,
            ruleset_fields=ruleset_fields,
            exclude_fields=exclude_fields,
        )
        base.update(
            {
                "ok": True,
                "connected": True,
                "error": None,
                "connections": analysis["connections"],
                "suggestions": analysis["suggestions"],
                "counts": analysis["counts"],
                "totals": {
                    "upload": _to_int(raw.get("uploadTotal")),
                    "download": _to_int(raw.get("downloadTotal")),
                },
            }
        )
        return base

    def close(self, connection_id: str) -> None:
        settings = self.settings.get()
        self._client(settings).close_connection(connection_id)

    def close_many(self, connection_ids: list[str]) -> tuple[list[str], list[dict[str, str]]]:
        """Close several connections concurrently; returns ``(closed, errors)``."""

        unique_ids = list(dict.fromkeys(str(cid) for cid in connection_ids if str(cid).strip()))
        if not unique_ids:
            return [], []
        settings = self.settings.get()

        def close_one(cid: str) -> tuple[str, str | None]:
            try:
                self._client(settings).close_connection(cid)
                return cid, None
            except (ClashAPIError, ValidationError) as exc:
                return cid, exc.message

        closed: list[str] = []
        errors: list[dict[str, str]] = []
        with ThreadPoolExecutor(max_workers=min(8, len(unique_ids))) as pool:
            for cid, error in pool.map(close_one, unique_ids):
                if error:
                    errors.append({"id": cid, "error": error})
                else:
                    closed.append(cid)
        return closed, errors

    def close_stalled(self) -> dict[str, Any]:
        """Close every currently stalled direct connection."""

        overview = self.overview()
        if not overview.get("connected"):
            raise ClashAPIError(overview.get("error") or "Clash API is not reachable")
        stalled_ids = [
            conn["id"]
            for conn in overview.get("connections") or []
            if conn.get("is_stalled") and conn.get("id")
        ]
        if not stalled_ids:
            return {"stalled": 0, "closed": [], "errors": []}
        closed, errors = self.close_many(stalled_ids)
        return {"stalled": len(stalled_ids), "closed": closed, "errors": errors}

    def observed(self, max_age: float = 3.0) -> dict[str, set[str]]:
        """Return recently observed hosts/IPs for autocomplete (cached briefly)."""

        settings = self.settings.get()
        key = (settings.clash_api_url, settings.clash_api_secret)
        now = time.time()
        with self._obs_lock:
            cache = self._obs_cache
            if cache is not None and cache[0] == key and now - cache[1] < max_age:
                return {
                    "hosts": set(cache[2]["hosts"]),
                    "ips": set(cache[2]["ips"]),
                }

        hosts: set[str] = set()
        ips: set[str] = set()
        try:
            raw = self._client(settings, timeout=(1.0, 2.5)).get_connections()
        except ClashAPIError:
            result = {"hosts": hosts, "ips": ips}
            with self._obs_lock:
                self._obs_cache = (key, now, result)
            return {"hosts": set(), "ips": set()}

        for item in raw.get("connections") or []:
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            for field in ("host", "sniffHost"):
                host = str(meta.get(field) or "").strip().strip("[]").lower().rstrip(".")
                if not host:
                    continue
                try:
                    ip_obj = ipaddress.ip_address(host)
                except ValueError:
                    if re.match(r"^[a-z0-9.-]+$", host) and "." in host:
                        hosts.add(host)
                else:
                    ips.add(str(ip_obj))
            dest_ip = str(meta.get("destinationIP") or "").strip().strip("[]")
            if dest_ip:
                try:
                    ips.add(str(ipaddress.ip_address(dest_ip)))
                except ValueError:
                    pass

        result = {"hosts": hosts, "ips": ips}
        with self._obs_lock:
            self._obs_cache = (key, now, result)
        return {"hosts": set(hosts), "ips": set(ips)}
