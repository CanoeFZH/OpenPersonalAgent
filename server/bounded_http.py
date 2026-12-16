"""Bounded connection-limited ThreadingHTTPServer and per-key inflight concurrency limiter.

Security & availability invariants:
- Pure Python 3.10+ stdlib (ZERO third-party deps).
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Enforces non-blocking `BoundedSemaphore` acquisition BEFORE spawning a handler thread so
  slowloris / burst floods on public `:8791` or noisy tenants on `:8790` can never exhaust
  container `pids_limit` or starve health probes.
- Guarantees semaphore release on thread startup errors, request exceptions, disconnects,
  and normal completion.
"""
from __future__ import annotations

from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import json
import threading
from typing import Any, Callable, Iterator


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with hard concurrent connection cap enforced before thread creation."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        handler_cls: type,
        *,
        max_connections: int = 16,
        reject_status: int = 503,
        reject_body: dict[str, Any] | None = None,
        on_reject: Callable[[], None] | None = None,
        request_queue_size: int | None = None,
    ):
        self.max_connections = max(1, int(max_connections))
        self.connections = threading.BoundedSemaphore(self.max_connections)
        self._reject_status = int(reject_status)
        self._reject_payload = json.dumps(
            reject_body
            if reject_body is not None
            else {'error': {'code': 'service_overloaded', 'message': '当前并发连接较多，请稍后重试'}},
            ensure_ascii=False,
        ).encode('utf-8')
        self._on_reject = on_reject
        if request_queue_size is not None:
            self.request_queue_size = max(1, int(request_queue_size))
        self._rejected_count = 0
        self._rejected_lock = threading.Lock()
        super().__init__(address, handler_cls)

    @property
    def rejected_connections(self) -> int:
        with self._rejected_lock:
            return self._rejected_count

    def _send_fast_reject(self, request: Any) -> None:
        raw = (
            f'HTTP/1.1 {self._reject_status} Service Unavailable\r\n'
            'Content-Type: application/json; charset=utf-8\r\n'
            f'Content-Length: {len(self._reject_payload)}\r\n'
            'Retry-After: 1\r\n'
            'Cache-Control: no-store\r\n'
            'Connection: close\r\n'
            '\r\n'
        ).encode('ascii') + self._reject_payload
        try:
            request.settimeout(0.25)
            request.sendall(raw)
        except OSError:
            pass

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self.connections.acquire(blocking=False):
            with self._rejected_lock:
                self._rejected_count += 1
            if self._on_reject is not None:
                try:
                    self._on_reject()
                except Exception:
                    pass
            try:
                self._send_fast_reject(request)
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


class KeyedConcurrencyLimiter:
    """Thread-safe per-key (and optional global) inflight request concurrency guard."""

    def __init__(self, *, max_per_key: int = 4, max_global: int | None = None):
        self.max_per_key = max(1, int(max_per_key))
        self.max_global = None if max_global is None else max(1, int(max_global))
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}
        self._total = 0

    def try_acquire(self, key: str) -> tuple[bool, str]:
        with self._lock:
            if self.max_global is not None and self._total >= self.max_global:
                return False, 'global'
            cur = self._counts.get(key, 0)
            if cur >= self.max_per_key:
                return False, 'per_key'
            self._counts[key] = cur + 1
            self._total += 1
            return True, ''

    def release(self, key: str) -> None:
        with self._lock:
            cur = self._counts.get(key, 0)
            if cur <= 1:
                self._counts.pop(key, None)
            else:
                self._counts[key] = cur - 1
            if self._total > 0:
                self._total -= 1

    def active_count(self, key: str | None = None) -> int:
        with self._lock:
            if key is None:
                return self._total
            return self._counts.get(key, 0)

    @contextmanager
    def guard(self, key: str, *, on_reject: Callable[[str], Exception]) -> Iterator[None]:
        ok, reason = self.try_acquire(key)
        if not ok:
            raise on_reject(reason)
        try:
            yield
        finally:
            self.release(key)
