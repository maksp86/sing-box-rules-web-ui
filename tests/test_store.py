from __future__ import annotations

import json
import os
import threading

import pytest

from errors import ConflictError, NotFoundError, ValidationError
from settings import SettingsManager
from store import RuleSetStore


def test_add_remove_persist(tmp_path):
    path = tmp_path / "ruleset.json"
    store = RuleSetStore(path)
    assert store.read_fields()["domain"] == []
    assert store.add("domain", "Example.COM") == "example.com"
    assert store.add("ip_cidr", "192.168.1.5") == "192.168.1.5/32"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["version"] == 2
    assert data["rules"][0]["domain"] == ["example.com"]
    assert data["rules"][0]["ip_cidr"] == ["192.168.1.5/32"]

    with pytest.raises(ConflictError):
        store.add("domain", "example.com")

    assert store.remove("domain", "example.com") == "example.com"
    with pytest.raises(NotFoundError):
        store.remove("domain", "example.com")
    with pytest.raises(ValidationError):
        store.add("domain", "not a domain")


def test_preserves_extra_keys_and_rules(tmp_path):
    path = tmp_path / "ruleset.json"
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "extra": True,
                "rules": [
                    {"domain": ["a.com"], "ip_cidr": ["1.2.3.4"]},
                    {"domain_suffix": [".manual.example"]},
                ],
            }
        ),
        encoding="utf-8",
    )
    store = RuleSetStore(path)
    store.add("domain", "b.com")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["extra"] is True
    assert data["rules"][0]["domain"] == ["a.com", "b.com"]
    assert data["rules"][1] == {"domain_suffix": [".manual.example"]}
    # Removing an old-style bare IP entry works with the raw value.
    assert store.remove("ip_cidr", "1.2.3.4") == "1.2.3.4"


def test_read_picks_up_external_changes(tmp_path):
    path = tmp_path / "ruleset.json"
    store_a = RuleSetStore(path)
    store_b = RuleSetStore(path)
    assert store_a.read_fields()["domain"] == []
    store_b.add("domain", "from-b.example")
    assert store_a.read_fields()["domain"] == ["from-b.example"]
    store_a.add("domain", "from-a.example")
    assert store_b.read_fields()["domain"] == ["from-b.example", "from-a.example"]


def test_concurrent_threads_do_not_lose_updates(tmp_path):
    path = tmp_path / "ruleset.json"
    store = RuleSetStore(path)
    count = 40
    barrier = threading.Barrier(count)
    errors: list[Exception] = []

    def worker(index: int) -> None:
        try:
            barrier.wait(timeout=10)
            store.add("domain", f"host{index}.example")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)

    assert not errors
    data = json.loads(path.read_text(encoding="utf-8"))
    assert sorted(data["rules"][0]["domain"]) == sorted(
        f"host{i}.example" for i in range(count)
    )


def test_add_many_deduplicates(tmp_path):
    store = RuleSetStore(tmp_path / "exclude.json")
    result = store.add_many(
        [
            ("domain", "a.example"),
            ("domain", "A.example"),
            ("domain_suffix", "example.org"),
            ("ip_cidr", "10.0.0.1"),
        ]
    )
    assert [item["value"] for item in result["added"]] == [
        "a.example",
        ".example.org",
        "10.0.0.1/32",
    ]
    assert result["skipped"] == [
        {"scope": "domain", "value": "a.example", "reason": "duplicate"}
    ]
    again = store.add_many([("domain", "a.example")])
    assert again["added"] == []
    assert again["skipped"][0]["reason"] == "exists"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires POSIX fork")
def test_locks_work_in_forked_child(tmp_path):
    """A pre-forked worker (gunicorn/uWSGI) must be able to mutate files."""

    store = RuleSetStore(tmp_path / "ruleset-exclude.json")
    manager = SettingsManager(tmp_path, env={})
    pid = os.fork()
    if pid == 0:
        try:
            store.add("domain", "child.example")
            manager.update({"stalled_min_age": 120})
        except BaseException:  # noqa: BLE001 - report failure through exit code
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    assert store.read_fields()["domain"] == ["child.example"]
    assert SettingsManager(tmp_path, env={}).get().stalled_min_age == 120
