from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from forgehand.errors import PolicyError
from forgehand.provider import (
    ProviderConfig,
    load_config,
    make_provider,
    validate_loopback_endpoint,
)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.1:11434",
        "http://127.42.1.9:8000/base",
        "http://[::1]:9000",
        "https://localhost:443",
    ],
)
def test_loopback_endpoints_are_allowed(endpoint):
    assert validate_loopback_endpoint(endpoint)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://example.com",
        "http://192.168.1.2",
        "file:///tmp/socket",
        "http://user:password@127.0.0.1",
        "http://127.0.0.1?next=outside",
        "http://localhost.example",
        "http://127.0.0.1:99999",
        "http://127.0.0.1/\r\nX-Injected: yes",
    ],
)
def test_non_loopback_or_ambiguous_endpoints_are_rejected(endpoint):
    with pytest.raises(PolicyError):
        validate_loopback_endpoint(endpoint)


def test_config_is_strict_and_contains_no_secret_fields(tmp_path: Path):
    path = tmp_path / "config.toml"
    path.write_text(
        '[provider]\nname="ollama"\nendpoint="http://127.0.0.1:11434"\n'
        'model="synthetic"\napi_key="forbidden"\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError):
        load_config(path)


def test_only_builtin_provider_names_can_be_constructed():
    with pytest.raises(PolicyError):
        make_provider(ProviderConfig("python:dynamic", "http://127.0.0.1", "model"))


@pytest.mark.parametrize(
    ("name", "expected_path", "response_text"),
    [
        (
            "ollama",
            "/api/generate",
            {"response": '{"type":"edit.proposal","operations":[]}', "eval_count": 3},
        ),
        (
            "openai-compatible-local",
            "/v1/chat/completions",
            {
                "choices": [{"message": {"content": '{"type":"edit.proposal","operations":[]}'}}],
                "usage": {"completion_tokens": 4},
            },
        ),
    ],
)
def test_builtin_providers_use_loopback_json_transport(name, expected_path, response_text):
    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received["path"] = self.path
            length = int(self.headers["Content-Length"])
            received["body"] = json.loads(self.rfile.read(length))
            body = json.dumps(response_text).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        provider = make_provider(
            ProviderConfig(name, f"http://127.0.0.1:{server.server_port}", "synthetic")
        )
        result = provider.complete("synthetic prompt", max_tokens=17, timeout_seconds=2)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert received["path"] == expected_path
    assert received["body"]["model"] == "synthetic"
    assert result.text.startswith('{"type":"edit.proposal"')
