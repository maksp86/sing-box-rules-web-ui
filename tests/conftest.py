from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402


class FakeClashServer:
    def __init__(self):
        self.connections: list[dict] = []
        self.upload_total = 0
        self.download_total = 0
        self.closed: list[str] = []
        self.secret: str | None = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # noqa: D401 - silence test server
                return

            def _authorized(self) -> bool:
                if outer.secret is None:
                    return True
                if self.headers.get("Authorization") == f"Bearer {outer.secret}":
                    return True
                self.send_response(401)
                self.end_headers()
                return False

            def _json(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if not self._authorized():
                    return
                if self.path.split("?")[0] == "/connections":
                    self._json(
                        200,
                        {
                            "downloadTotal": outer.download_total,
                            "uploadTotal": outer.upload_total,
                            "connections": outer.connections,
                        },
                    )
                else:
                    self._json(404, {"message": "not found"})

            def do_DELETE(self):  # noqa: N802
                if not self._authorized():
                    return
                prefix = "/connections/"
                if self.path.startswith(prefix):
                    outer.closed.append(unquote(self.path[len(prefix):]))
                    self.send_response(204)
                    self.end_headers()
                else:
                    self._json(404, {"message": "not found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "FakeClashServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def make_connection(
    cid: str,
    *,
    host: str = "",
    ip: str = "198.51.100.10",
    port: str = "443",
    upload: int = 0,
    download: int = 0,
    age: float = 120,
    chains: tuple[str, ...] = ("direct",),
    rule: str = "Match",
    sniff_host: str = "",
    network: str = "tcp",
    process_path: str = "",
) -> dict:
    start = datetime.now(timezone.utc) - timedelta(seconds=age)
    start_str = start.strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"
    return {
        "id": cid,
        "metadata": {
            "network": network,
            "type": "HTTP",
            "sourceIP": "127.0.0.1",
            "destinationIP": ip,
            "sourcePort": "50000",
            "destinationPort": port,
            "host": host,
            "dnsMode": "normal",
            "processPath": process_path,
            "sniffHost": sniff_host,
        },
        "upload": upload,
        "download": download,
        "start": start_str,
        "chains": list(chains),
        "rule": rule,
        "rulePayload": "",
    }


@pytest.fixture
def fake_clash():
    server = FakeClashServer().start()
    try:
        yield server
    finally:
        server.stop()


@pytest.fixture
def app_bundle(tmp_path, fake_clash):
    config_path = tmp_path / "sing-box-config.json"
    config_path.write_text(
        json.dumps(
            {
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {
                    "rules": [{"domain": ["keep.example"], "outbound": "proxy"}],
                    "final": "proxy",
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    fake_clash.secret = "s3cret"
    env = {
        "SINGBOX_CLASH_API_URL": fake_clash.url,
        "SINGBOX_CLASH_API_SECRET": "s3cret",
        "SINGBOX_CONFIG_PATH": str(config_path),
        "SINGBOX_RELOAD_COMMAND": "echo reloaded",
        "STALLED_MIN_AGE": "60",
        "STALLED_MAX_BYTES": "1024",
        "RULESET_FILE": str(tmp_path / "ruleset.json"),
        "EXCLUDE_FILE": str(tmp_path / "exclude.json"),
        "DASHBOARD_URL": "http://dash.example/ui/",
    }
    application = create_app(base_dir=tmp_path, env=env)
    application.config["TESTING"] = True
    return {
        "app": application,
        "client": application.test_client(),
        "tmp_path": tmp_path,
        "config_path": config_path,
        "fake_clash": fake_clash,
        "env": env,
    }
