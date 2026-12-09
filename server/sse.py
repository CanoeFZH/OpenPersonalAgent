"""Lightweight stdlib-only Server-Sent Events (SSE) helpers for PA-148.

Provides strict Accept header negotiation, single-writer streaming responses
with immediate initial progress + periodic keepalive heartbeats, and bounded
incremental UTF-8 parsing with post-header idle timeouts and monotonic total
deadlines.
"""

from __future__ import annotations

import codecs
import json
import math
import re
import socket
import threading
import time
from typing import Any, Callable

SSE_MEDIA_TYPE = 'text/event-stream'
SSE_CONTENT_TYPE = 'text/event-stream; charset=utf-8'
DEFAULT_HEARTBEAT_SECONDS = 15.0
DEFAULT_IDLE_TIMEOUT_SECONDS = 60.0
DEFAULT_WRITE_TIMEOUT_SECONDS = 15.0
MIN_PROGRESS_INTERVAL_SECONDS = 0.2

_EVENT_NAME_RE = re.compile(r'^[A-Za-z0-9_-]{1,32}$')

ALLOWED_STAGES = frozenset({
    'queued',
    'dedup_wait',
    'prefetch',
    'model',
    'tool',
    'commit',
    'running',
    'working',
})


class SSEError(RuntimeError):
    """Structured client-side SSE transport or protocol error."""

    def __init__(self, kind: str, message: str, *, status: int | None = None, payload: dict[str, Any] | None = None):
        super().__init__(message)
        self.kind = str(kind)
        self.status = status
        self.payload = payload if isinstance(payload, dict) else None


class SSEStreamError(SSEError):
    """Terminal ``event: error`` received over an SSE stream."""

    def __init__(self, payload: dict[str, Any]):
        status_raw = payload.get('status')
        status = status_raw if type(status_raw) is int and 400 <= status_raw <= 599 else 500
        error = payload.get('error')
        message = error.get('message') if isinstance(error, dict) else error
        message = str(message or payload.get('message') or f'SSE stream error ({status})')
        super().__init__('event_error', message, status=status, payload=payload)


def accepts_sse(accept_header: str | None) -> bool:
    """Return True iff *accept_header* explicitly accepts ``text/event-stream`` with q > 0.

    Wildcards such as ``*/*`` and ``text/*`` return False so legacy HTTP clients
    continue receiving JSON responses unchanged.
    """
    if not accept_header or not isinstance(accept_header, str):
        return False
    qualities: list[float] = []
    for raw_part in accept_header.split(','):
        part = raw_part.strip()
        if not part:
            continue
        segments = [seg.strip() for seg in part.split(';')]
        media_type = segments[0].lower()
        if media_type != SSE_MEDIA_TYPE:
            continue
        q_val = 1.0
        for param in segments[1:]:
            if '=' not in param:
                continue
            key, val = param.split('=', 1)
            if key.strip().lower() != 'q':
                continue
            try:
                parsed = float(val.strip())
            except ValueError:
                q_val = 0.0
                break
            if not math.isfinite(parsed) or parsed < 0.0 or parsed > 1.0:
                q_val = 0.0
                break
            q_val = parsed
            break
        qualities.append(q_val)
    return bool(qualities) and min(qualities) > 0.0


def is_sse_content_type(content_type: str | None) -> bool:
    """Return True iff *content_type* has media type ``text/event-stream``."""
    if not content_type or not isinstance(content_type, str):
        return False
    return content_type.split(';', 1)[0].strip().lower() == SSE_MEDIA_TYPE


def sanitize_stage(stage: str | None, default: str = 'running') -> str:
    """Clamp *stage* to the low-cardinality allowed progress enum."""
    cleaned = str(stage or '').strip().lower()
    if cleaned in ALLOWED_STAGES:
        return cleaned
    return default if default in ALLOWED_STAGES else 'running'


def format_sse_comment(text: str = 'keepalive') -> bytes:
    """Encode an SSE comment frame (used for keepalive heartbeats)."""
    safe = str(text or 'keepalive').replace('\r', ' ').replace('\n', ' ')
    return f': {safe}\n\n'.encode('utf-8')


def format_sse_event(event_name: str, payload: dict[str, Any]) -> bytes:
    """Encode a single-line JSON SSE event frame."""
    name = str(event_name or '').strip()
    if not _EVENT_NAME_RE.match(name):
        raise ValueError(f'Invalid SSE event name: {event_name!r}')
    body = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    body = body.replace('\r', '\\r').replace('\n', '\\n')
    return f'event: {name}\ndata: {body}\n\n'.encode('utf-8')


class ProgressTracker:
    """Thread-safe low-cardinality progress state for an active SSE stream."""

    def __init__(self, initial_stage: str = 'running', *, clock: Callable[[], float] = time.monotonic):
        self._lock = threading.Lock()
        self._clock = clock
        self._started = clock()
        self._stage = sanitize_stage(initial_stage)
        self._version = 0

    def update(self, stage: str) -> bool:
        safe = sanitize_stage(stage, default=self._stage)
        with self._lock:
            if safe == self._stage:
                return False
            self._stage = safe
            self._version += 1
            return True

    def version(self) -> int:
        with self._lock:
            return self._version

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            stage = self._stage
            elapsed = max(0.0, self._clock() - self._started)
        return {'stage': stage, 'elapsed_s': round(elapsed, 1)}


def _write_frame(handler: Any, data: bytes) -> bool:
    try:
        handler.wfile.write(data)
        handler.wfile.flush()
        return True
    except (OSError, ValueError, TimeoutError):
        return False


def stream_sse_response(
    handler: Any,
    worker_fn: Callable[[Callable[[str], None]], tuple[str, dict[str, Any]]],
    *,
    heartbeat_interval: float = DEFAULT_HEARTBEAT_SECONDS,
    write_timeout: float = DEFAULT_WRITE_TIMEOUT_SECONDS,
    initial_stage: str = 'running',
    extra_headers: Callable[[], None] | dict[str, str] | None = None,
    error_mapper: Callable[[BaseException], dict[str, Any]] | None = None,
    on_complete: Callable[[], None] | None = None,
    disconnect_event: threading.Event | None = None,
    min_progress_interval: float = MIN_PROGRESS_INTERVAL_SECONDS,
    thread_name: str = 'pa-sse-worker',
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run *worker_fn* in one dedicated thread while streaming SSE frames on *handler*.

    All authentication, request validation, and concurrency admission MUST happen
    before calling this function. Once response headers are sent, this function
    never raises back to the caller so no duplicate HTTP status line can be written.
    *on_complete* is guaranteed to execute exactly once when *worker_fn* finishes
    (or immediately if the worker thread could not be started).
    """
    hb = max(0.02, float(heartbeat_interval))
    wt = max(0.05, float(write_timeout))
    min_pi = max(0.0, float(min_progress_interval))
    tracker = ProgressTracker(initial_stage=initial_stage, clock=clock)
    wake_event = threading.Event()
    done_event = threading.Event()
    disc_event = disconnect_event if disconnect_event is not None else threading.Event()
    result_box: dict[str, Any] = {}
    complete_lock = threading.Lock()
    complete_called = False

    def _run_complete() -> None:
        nonlocal complete_called
        with complete_lock:
            if complete_called:
                return
            complete_called = True
        if on_complete is not None:
            try:
                on_complete()
            except Exception:
                pass

    def _progress_cb(stage: str) -> None:
        if tracker.update(stage):
            wake_event.set()

    def _worker_entry() -> None:
        try:
            outcome = worker_fn(_progress_cb)
            if isinstance(outcome, tuple) and len(outcome) == 2 and outcome[0] in ('result', 'error') and isinstance(outcome[1], dict):
                result_box['kind'] = outcome[0]
                result_box['payload'] = outcome[1]
            else:
                result_box['kind'] = 'error'
                result_box['payload'] = {'status': 500, 'error': 'invalid internal SSE result'}
        except BaseException as exc:
            if error_mapper is not None:
                try:
                    mapped = error_mapper(exc)
                except Exception:
                    mapped = {'status': 500, 'error': 'internal server error'}
            else:
                mapped = {'status': 500, 'error': 'internal server error'}
            result_box['kind'] = 'error'
            result_box['payload'] = mapped if isinstance(mapped, dict) else {'status': 500, 'error': 'internal server error'}
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
        finally:
            done_event.set()
            wake_event.set()
            _run_complete()

    handler.close_connection = True
    conn = getattr(handler, 'connection', None)
    if conn is not None and hasattr(conn, 'settimeout'):
        try:
            conn.settimeout(wt)
        except OSError:
            pass

    headers_ok = False
    try:
        handler.send_response(200)
        handler.send_header('Content-Type', SSE_CONTENT_TYPE)
        handler.send_header('Cache-Control', 'no-cache, no-store, must-revalidate')
        handler.send_header('Connection', 'close')
        handler.send_header('X-Accel-Buffering', 'no')
        if callable(extra_headers):
            extra_headers()
        elif isinstance(extra_headers, dict):
            for hk, hv in extra_headers.items():
                handler.send_header(str(hk), str(hv))
        handler.end_headers()
        headers_ok = True
    except (OSError, ValueError, TimeoutError):
        disc_event.set()
        _run_complete()
        return {'disconnected': True, 'terminal_kind': None, 'headers_sent': False, 'worker_thread': None}

    if not _write_frame(handler, format_sse_event('progress', tracker.snapshot())):
        disc_event.set()
        _run_complete()
        return {'disconnected': True, 'terminal_kind': None, 'headers_sent': headers_ok, 'worker_thread': None}

    worker = threading.Thread(target=_worker_entry, name=thread_name, daemon=True)
    try:
        worker.start()
    except RuntimeError:
        err_payload = {'status': 503, 'error': 'worker thread unavailable', 'code': 'server_busy'}
        _write_frame(handler, format_sse_event('error', err_payload))
        _run_complete()
        return {'disconnected': False, 'terminal_kind': 'error', 'headers_sent': True, 'worker_thread': None}

    last_version = tracker.version()
    last_emit = clock()
    next_hb = last_emit + hb
    disconnected = False

    while not done_event.is_set():
        now = clock()
        wait_for = max(0.01, next_hb - now)
        if tracker.version() != last_version and (now - last_emit) < min_pi:
            wait_for = min(wait_for, max(0.01, min_pi - (now - last_emit)))
        wake_event.wait(timeout=wait_for)
        wake_event.clear()
        if done_event.is_set():
            break
        now = clock()
        cur_version = tracker.version()
        stage_changed = cur_version != last_version and (now - last_emit) >= min_pi
        hb_due = now >= next_hb
        if stage_changed:
            frame = format_sse_event('progress', tracker.snapshot())
            if not _write_frame(handler, frame):
                disconnected = True
                disc_event.set()
                break
            last_version = cur_version
            last_emit = now
            next_hb = now + hb
        elif hb_due:
            frame = format_sse_comment('keepalive') + format_sse_event('progress', tracker.snapshot())
            if not _write_frame(handler, frame):
                disconnected = True
                disc_event.set()
                break
            last_version = cur_version
            last_emit = now
            next_hb = now + hb

    terminal_kind: str | None = None
    if not disconnected:
        terminal_kind = str(result_box.get('kind') or 'error')
        terminal_payload = result_box.get('payload')
        if not isinstance(terminal_payload, dict):
            terminal_kind = 'error'
            terminal_payload = {'status': 500, 'error': 'missing SSE terminal payload'}
        try:
            terminal_frame = format_sse_event(terminal_kind, terminal_payload)
        except (TypeError, ValueError, RecursionError):
            terminal_kind = 'error'
            terminal_frame = format_sse_event('error', {'status': 500, 'error': 'invalid SSE terminal payload'})
        if not _write_frame(handler, terminal_frame):
            disconnected = True
            disc_event.set()
        worker.join(timeout=1.0)

    return {
        'disconnected': disconnected,
        'terminal_kind': terminal_kind,
        'headers_sent': True,
        'worker_thread': worker,
    }


def extract_response_socket(resp: Any) -> Any:
    """Best-effort unwrap of the underlying socket from HTTPResponse/urllib response."""
    if resp is None:
        return None
    if hasattr(resp, 'settimeout') and callable(resp.settimeout):
        return resp
    candidates = [
        getattr(resp, 'sock', None),
        getattr(resp, 'fp', None),
    ]
    fp = getattr(resp, 'fp', None)
    if fp is not None:
        candidates.append(getattr(fp, '_sock', None))
        raw = getattr(fp, 'raw', None)
        if raw is not None:
            candidates.append(raw)
            candidates.append(getattr(raw, '_sock', None))
    for obj in candidates:
        if obj is not None and hasattr(obj, 'settimeout') and callable(obj.settimeout):
            return obj
    return None


def _read_some(fp: Any, chunk_size: int = 8192) -> bytes:
    """Read available bytes using at most one underlying recv when supported."""
    read1 = getattr(fp, 'read1', None)
    if callable(read1):
        data = read1(chunk_size)
        return bytes(data) if data else b''
    recv = getattr(fp, 'recv', None)
    if callable(recv):
        data = recv(chunk_size)
        return bytes(data) if data else b''
    read = getattr(fp, 'read', None)
    if callable(read):
        data = read(chunk_size)
        return bytes(data) if data else b''
    raise SSEError('protocol', 'SSE reader object lacks read1/recv/read')


def read_sse_stream(
    fp: Any,
    sock: Any = None,
    *,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT_SECONDS,
    deadline: float | None = None,
    max_line_bytes: int | None = None,
    max_event_bytes: int | None = None,
    max_payload_bytes: int = 4 * 1024 * 1024,
    max_total_bytes: int | None = None,
    chunk_size: int = 8192,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
    clock: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Read an SSE stream until terminal ``event: result`` or ``event: error``.

    Switches *sock* to ``min(idle_timeout, remaining_deadline)`` on every read.
    Keepalive comments and progress events reset the idle read timeout, but never
    extend the monotonic *deadline*.
    """
    if clock is None:
        clock = time.monotonic
    payload_cap = int(max_payload_bytes)
    line_cap = int(max_line_bytes) if max_line_bytes is not None else payload_cap + 4096
    event_cap = int(max_event_bytes) if max_event_bytes is not None else payload_cap + 8192
    total_cap = int(max_total_bytes) if max_total_bytes is not None else payload_cap + 1024 * 1024
    if min(payload_cap, line_cap, event_cap, total_cap) < 0:
        raise ValueError('SSE byte limits must be nonnegative')
    idle = max(0.01, float(idle_timeout))
    target_sock = sock if sock is not None else extract_response_socket(fp)

    total_bytes = 0
    line_buf = bytearray()
    line_decoder = codecs.getincrementaldecoder('utf-8')('strict')
    pending_cr = False
    event_name: str | None = None
    data_lines: list[str] = []
    cur_event_bytes = 0

    def _finish_event() -> tuple[bool, dict[str, Any] | None]:
        nonlocal event_name, data_lines, cur_event_bytes
        if not data_lines:
            event_name = None
            cur_event_bytes = 0
            return False, None
        ev = event_name or 'message'
        raw_data = '\n'.join(data_lines)
        event_name = None
        data_lines = []
        cur_event_bytes = 0
        raw_len = len(raw_data.encode('utf-8'))
        if ev == 'progress':
            if raw_len <= 4096 and on_progress is not None:
                try:
                    parsed = json.loads(raw_data)
                except (ValueError, RecursionError):
                    return False, None
                if isinstance(parsed, dict):
                    try:
                        on_progress(parsed)
                    except Exception:
                        pass
            return False, None
        if ev in ('result', 'error'):
            if raw_len > payload_cap:
                raise SSEError('too_large', f'SSE {ev} payload exceeded limit ({payload_cap} bytes)')
            try:
                parsed = json.loads(raw_data)
            except (ValueError, RecursionError) as exc:
                raise SSEError('protocol', f'SSE {ev} payload is not valid JSON') from exc
            if not isinstance(parsed, dict):
                raise SSEError('protocol', f'SSE {ev} payload must be a JSON object')
            if ev == 'error':
                raise SSEStreamError(parsed)
            return True, parsed
        return False, None

    def _count_event_bytes(size: int) -> None:
        nonlocal cur_event_bytes
        cur_event_bytes += size
        if cur_event_bytes > event_cap:
            raise SSEError('too_large', f'SSE event exceeded limit ({event_cap} bytes)')

    def _consume_line(raw_line: bytes, end_bytes: int = 1) -> tuple[bool, dict[str, Any] | None]:
        nonlocal event_name
        try:
            text = line_decoder.decode(raw_line, final=True)
        except UnicodeDecodeError as exc:
            raise SSEError('protocol', 'SSE stream contained invalid UTF-8') from exc
        finally:
            line_decoder.reset()
        if text == '':
            return _finish_event()
        # Wire bytes of all nonblank lines, including their actual terminators.
        _count_event_bytes(len(raw_line) + end_bytes)
        if text.startswith(':'):
            return False, None
        if ':' in text:
            field, value = text.split(':', 1)
            if value.startswith(' '):
                value = value[1:]
        else:
            field, value = text, ''
        if field == 'event':
            event_name = value
        elif field == 'data':
            data_lines.append(value)
        return False, None

    while True:
        if deadline is not None:
            rem = deadline - clock()
            if rem <= 0.0:
                raise SSEError('deadline', 'SSE total deadline exceeded')
            read_timeout = min(idle, max(0.001, rem))
        else:
            read_timeout = idle

        if target_sock is not None and hasattr(target_sock, 'settimeout'):
            try:
                target_sock.settimeout(read_timeout)
            except OSError:
                pass

        try:
            chunk = _read_some(fp, chunk_size)
        except (TimeoutError, socket.timeout) as exc:
            if deadline is not None and clock() >= deadline:
                raise SSEError('deadline', 'SSE total deadline exceeded') from exc
            raise SSEError('idle_timeout', f'SSE idle timeout after {read_timeout:.1f}s') from exc

        if deadline is not None and clock() >= deadline:
            raise SSEError('deadline', 'SSE total deadline exceeded')
        if not chunk:
            raise SSEError('eof', 'SSE stream ended without terminal event')

        total_bytes += len(chunk)
        if total_bytes > total_cap:
            raise SSEError('too_large', f'SSE total stream exceeded limit ({total_cap} bytes)')

        pos = 0
        n = len(chunk)
        if pending_cr:
            pending_cr = False
            if pos < n and chunk[pos] == 10:  # '\n'
                if cur_event_bytes:
                    _count_event_bytes(1)
                pos += 1

        while pos < n:
            cr_idx = chunk.find(b'\r', pos)
            lf_idx = chunk.find(b'\n', pos)
            if cr_idx == -1 and lf_idx == -1:
                line_buf.extend(chunk[pos:])
                if len(line_buf) > line_cap:
                    raise SSEError('too_large', f'SSE line exceeded limit ({line_cap} bytes)')
                pos = n
                break
            if cr_idx != -1 and (lf_idx == -1 or cr_idx < lf_idx):
                line_buf.extend(chunk[pos:cr_idx])
                if len(line_buf) > line_cap:
                    raise SSEError('too_large', f'SSE line exceeded limit ({line_cap} bytes)')
                crlf = cr_idx + 1 < n and chunk[cr_idx + 1] == 10
                done, payload = _consume_line(bytes(line_buf), 2 if crlf else 1)
                line_buf.clear()
                if done and payload is not None:
                    return payload
                if crlf:
                    pos = cr_idx + 2
                else:
                    if cr_idx + 1 == n:
                        pending_cr = True
                    pos = cr_idx + 1
            else:
                line_buf.extend(chunk[pos:lf_idx])
                if len(line_buf) > line_cap:
                    raise SSEError('too_large', f'SSE line exceeded limit ({line_cap} bytes)')
                done, payload = _consume_line(bytes(line_buf))
                line_buf.clear()
                if done and payload is not None:
                    return payload
                pos = lf_idx + 1
