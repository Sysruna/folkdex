# SPDX-License-Identifier: Apache-2.0
"""Hardened HTTP/1.1 & Stateless MCP 2026-07-28 base server utilities (pure Python stdlib)."""
from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

MCP_PROTOCOL_VERSION = "2026-07-28"
DEFAULT_ALLOWED_ORIGINS = {"http://127.0.0.1", "http://localhost", "https://www.sysruna.com", "https://ereon.sysruna.com"}


def _allowed_origins() -> set[str]:
    extra = os.environ.get("FOLKDEX_ALLOWED_ORIGINS", "").strip()
    if not extra:
        return DEFAULT_ALLOWED_ORIGINS
    return DEFAULT_ALLOWED_ORIGINS | {x.strip().rstrip("/") for x in extra.split(",") if x.strip()}


def is_origin_allowed(origin: str | None) -> bool:
    if not origin:
        return True
    parsed = urlparse(origin.strip())
    base = f"{parsed.scheme}://{parsed.hostname}" if parsed.scheme and parsed.hostname else origin.strip().rstrip("/")
    return base in _allowed_origins() or parsed.hostname in ("127.0.0.1", "localhost")


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], RequestHandlerClass: type[BaseHTTPRequestHandler], max_workers: int = 32):
        self.worker_sem = threading.Semaphore(max_workers)
        super().__init__(server_address, RequestHandlerClass)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self.worker_sem.acquire(timeout=1.0):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                request.close()
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.worker_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            request.settimeout(10.0)
            super().process_request_thread(request, client_address)
        finally:
            self.worker_sem.release()


class FolkdexBaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "sysruna-folkdex/0.1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy stdout access logs during embedded unit test runs
        pass

    def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
        self._send_bytes(status, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode("utf-8"), extra_headers)

    def send_problem(
        self,
        status: int,
        ptype: str,
        title: str,
        detail: str,
        *,
        retryable: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        trace_id = str(uuid.uuid4())
        body = {
            "type": ptype,
            "title": title,
            "status": status,
            "detail": detail,
            "retryable": retryable,
            "trace_id": trace_id,
        }
        self._send_bytes(status, "application/problem+json; charset=utf-8", json.dumps(body, ensure_ascii=False).encode("utf-8"), extra_headers)

    def read_json_body(self, max_bytes: int = 1_048_576) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            raise ValueError("Missing Content-Length header")
        length = int(raw_len)
        if length < 0 or length > max_bytes:
            raise OverflowError(f"Request body exceeds limit ({length} > {max_bytes})")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data
