"""Offline loopback-provider harness for the canonical black-box runner."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class _ProviderHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        try:
            request = json.loads(self.rfile.read(length).decode("utf-8"))
            prompt = json.loads(request["prompt"])
            content = (
                "synthetic local worker modified result\n"
                if any(
                    operation["operation"] == "replace"
                    for operation in prompt["authorized_operations"]
                )
                else "synthetic local worker result\n"
            )
            operations = [
                {
                    **operation,
                    "content": content,
                }
                for operation in prompt["authorized_operations"]
            ]
            response = {
                "response": json.dumps(
                    {"type": "edit.proposal", "operations": operations},
                    separators=(",", ":"),
                ),
                "prompt_eval_count": 1,
                "eval_count": 1,
            }
            body = json.dumps(response, separators=(",", ":")).encode("utf-8")
        except (KeyError, TypeError, ValueError, UnicodeError):
            body = b'{"error":"invalid synthetic request"}'
            self.send_response(400)
        else:
            time.sleep(0.15)
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        del format, args


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runner", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    return parser


def main() -> int:
    args = _parser().parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ProviderHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="forgehand-conformance-home-") as raw_home:
            home = Path(raw_home)
            config = home / ".config" / "forgehand" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[provider]\n"
                'name = "ollama"\n'
                f'endpoint = "http://127.0.0.1:{server.server_port}"\n'
                'model = "synthetic-conformance"\n',
                encoding="utf-8",
            )
            environment = {
                "HOME": str(home),
                "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "NO_PROXY": "127.0.0.1,localhost",
            }
            completed = subprocess.run(
                [
                    os.fspath(Path(sys.executable)),
                    os.fspath(args.runner),
                    "--worker",
                    os.fspath(args.worker.resolve()),
                    "--output",
                    os.fspath(args.output),
                ],
                env=environment,
                check=False,
            )
            return completed.returncode
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main())
