"""Standard Webhooks (whsec_ + HMAC-SHA256) signing, verification, and durable ingress dedupe."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time
from typing import Any

MAX_SIGNATURE_CANDIDATES = 8
DEFAULT_TOLERANCE_SECONDS = 300
MIN_SECRET_BYTES = 16


class StandardWebhookError(ValueError):
    """Raised when Standard Webhooks headers, key, freshness, or signature fail verification."""


def decode_webhook_secret(secret: str) -> bytes:
    """Decode a `whsec_<base64>` secret strictly (or raw UTF-8 when unprefixed)."""
    if not isinstance(secret, str) or not secret:
        raise StandardWebhookError('Webhook secret is required')
    if any(ch in secret for ch in '\r\n\x00') or secret != secret.strip():
        raise StandardWebhookError('Webhook secret must not contain whitespace or control characters')
    if secret.startswith('whsec_'):
        encoded = secret[len('whsec_'):]
        if not encoded:
            raise StandardWebhookError('whsec_ secret body is empty')
        try:
            key = base64.b64decode(encoded.encode('ascii'), validate=True)
        except Exception as exc:
            raise StandardWebhookError('whsec_ secret is not valid strict base64') from exc
    else:
        key = secret.encode('utf-8')
    if len(key) < MIN_SECRET_BYTES:
        raise StandardWebhookError(f'Webhook secret must be at least {MIN_SECRET_BYTES} bytes')
    return key


def sign_standard_webhook(secret: str, webhook_id: str, webhook_timestamp: str | int, raw_body: bytes) -> str:
    """Compute a Standard Webhooks `v1,<base64>` HMAC-SHA256 signature over raw bytes."""
    if not isinstance(webhook_id, str) or not webhook_id or '.' in webhook_id:
        raise StandardWebhookError('webhook-id must be a non-empty string without dots')
    ts_str = str(webhook_timestamp)
    if not ts_str.isascii() or not ts_str.isdigit():
        raise StandardWebhookError('webhook-timestamp must be an integer Unix epoch string')
    if not isinstance(raw_body, (bytes, bytearray)):
        raise StandardWebhookError('raw_body must be bytes')
    key = decode_webhook_secret(secret)
    signed_bytes = f'{webhook_id}.{ts_str}.'.encode('utf-8') + bytes(raw_body)
    digest = hmac.new(key, signed_bytes, hashlib.sha256).digest()
    return 'v1,' + base64.b64encode(digest).decode('ascii')


def verify_standard_webhook(
    secret: str,
    *,
    webhook_id: str,
    webhook_timestamp: str,
    webhook_signature: str,
    raw_body: bytes,
    now: float | None = None,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
) -> tuple[str, int]:
    """Verify Standard Webhooks headers against exact raw payload bytes BEFORE JSON parsing.

    Returns `(webhook_id, parsed_timestamp)` on success; raises `StandardWebhookError` on any mismatch.
    """
    if not isinstance(webhook_id, str) or not webhook_id or len(webhook_id) > 128 or any(ch in webhook_id for ch in ' \t\r\n\x00.'):
        raise StandardWebhookError('Invalid webhook-id header')
    if not isinstance(webhook_timestamp, str) or not webhook_timestamp.isascii() or not webhook_timestamp.isdigit() or len(webhook_timestamp) > 16:
        raise StandardWebhookError('Invalid webhook-timestamp header')
    if not isinstance(webhook_signature, str) or not webhook_signature.isascii() or not webhook_signature.strip():
        raise StandardWebhookError('Missing webhook-signature header')
    if not isinstance(raw_body, (bytes, bytearray)):
        raise StandardWebhookError('raw_body must be bytes')

    ts = int(webhook_timestamp)
    now_ts = time.time() if now is None else float(now)
    if abs(now_ts - ts) > float(tolerance_seconds):
        raise StandardWebhookError('Webhook timestamp outside allowed replay window')

    expected = sign_standard_webhook(secret, webhook_id, webhook_timestamp, bytes(raw_body))
    candidates = [tok for tok in webhook_signature.strip().split(' ') if tok]
    if not candidates or len(candidates) > MAX_SIGNATURE_CANDIDATES:
        raise StandardWebhookError('Invalid number of webhook signature candidates')

    matched = False
    for cand in candidates:
        if not cand.startswith('v1,'):
            continue
        if hmac.compare_digest(cand, expected):
            matched = True
    if not matched:
        raise StandardWebhookError('Webhook signature verification failed')
    return webhook_id, ts


def open_private_journal(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    # SQLite derives the WAL and SHM creation modes from the database file.
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    for entry in (path, Path(str(path) + '-wal'), Path(str(path) + '-shm')):
        try:
            info = entry.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise ValueError('Journal must use private regular files owned by the service')
            if stat.S_IMODE(info.st_mode) != 0o600:
                entry.chmod(0o600)
        except FileNotFoundError:
            if entry == path:
                raise
    conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA busy_timeout=5000')
        conn.execute('PRAGMA journal_mode=WAL')
    except Exception:
        conn.close()
        raise
    return conn


class IngressDedupeStore:
    """Durable SQLite journal deduplicating `(publisher, webhook_id, payload_sha256)` across restarts."""

    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self._lock = threading.Lock()
        self._conn = open_private_journal(self.path)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS webhook_ingress_events(
                 publisher TEXT NOT NULL,
                 webhook_id TEXT NOT NULL,
                 payload_sha256 TEXT NOT NULL,
                 status TEXT NOT NULL,
                 http_status INTEGER,
                 response_json TEXT,
                 created_at REAL NOT NULL,
                 updated_at REAL NOT NULL,
                 PRIMARY KEY(publisher, webhook_id)
               )"""
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def claim(self, publisher: str, webhook_id: str, raw_body: bytes) -> tuple[str, dict[str, Any] | None]:
        """Atomically claim `(publisher, webhook_id)` bound to `sha256(raw_body)`.

        Returns:
        - `('claimed', None)` if newly claimed and caller should process.
        - `('replay', {'http_status': int, 'body': dict})` if previously completed with identical payload.
        - `('in_progress', None)` if currently being processed concurrently with identical payload.
        - `('conflict', None)` if the same `(publisher, webhook_id)` was seen with DIFFERENT bytes!
        """
        fp = hashlib.sha256(raw_body).hexdigest()
        now = time.time()
        with self._lock:
            self._conn.execute('BEGIN IMMEDIATE')
            try:
                row = self._conn.execute(
                    'SELECT * FROM webhook_ingress_events WHERE publisher=? AND webhook_id=?',
                    (publisher, webhook_id),
                ).fetchone()
                if row is not None:
                    if row['payload_sha256'] != fp:
                        result = ('conflict', None)
                    elif row['status'] == 'done':
                        result = ('replay', {
                            'http_status': int(row['http_status']),
                            'body': json.loads(row['response_json']),
                        })
                    elif row['status'] == 'retryable':
                        self._conn.execute(
                            "UPDATE webhook_ingress_events SET status='processing', updated_at=? "
                            "WHERE publisher=? AND webhook_id=?", (now, publisher, webhook_id),
                        )
                        result = ('claimed', None)
                    else:
                        result = ('in_progress', None)
                    self._conn.execute('COMMIT')
                    return result
                self._conn.execute(
                    """INSERT INTO webhook_ingress_events(
                         publisher, webhook_id, payload_sha256, status, http_status, response_json, created_at, updated_at
                       ) VALUES (?,?,?,'processing',NULL,NULL,?,?)""",
                    (publisher, webhook_id, fp, now, now),
                )
                self._conn.execute('COMMIT')
                return 'claimed', None
            except Exception:
                self._conn.execute('ROLLBACK')
                raise

    def finish(self, publisher: str, webhook_id: str, http_status: int, response_doc: dict[str, Any]) -> None:
        now = time.time()
        encoded = json.dumps(response_doc, ensure_ascii=False, separators=(',', ':'))
        with self._lock:
            self._conn.execute(
                """UPDATE webhook_ingress_events
                   SET status='done', http_status=?, response_json=?, updated_at=?
                   WHERE publisher=? AND webhook_id=?""",
                (int(http_status), encoded, now, publisher, webhook_id),
            )

    def release(self, publisher: str, webhook_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE webhook_ingress_events SET status='retryable', updated_at=? "
                "WHERE publisher=? AND webhook_id=? AND status='processing'",
                (time.time(), publisher, webhook_id),
            )
