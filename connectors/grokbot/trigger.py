"""Explicit outbound Grok trigger profiles with SSRF pinning and durable receipt journaling.

Two distinct, vendor-accurate profiles:
1. `grok_routine`    — Grok Bot Routine trigger (`Authorization: Bearer <token>`, expects HTTP `200`).
2. `grok_automation` — Grok Automations webhook (Standard Webhooks HMAC `v1,...`, expects HTTP `202`).

Both responses acknowledge submission. Receipts are durably recorded BEFORE network dispatch so a
crash or ambiguous network error never causes a blind duplicate trigger on restart.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import http.client
import json
import math
from pathlib import Path
import ssl
import threading
import time
from typing import Any

from server.net_security import (
    OutboundNetworkError,
    pinned_request,
    resolve_and_validate_target,
    validate_outbound_url,
)
from .standard_webhooks import decode_webhook_secret, open_private_journal, sign_standard_webhook

VALID_TRIGGER_PROFILES = frozenset({'grok_routine', 'grok_automation'})


@dataclass(frozen=True)
class TriggerResult:
    delivery_id: str
    profile: str
    state: str  # 'sent' | 'failed' | 'uncertain'
    http_status: int | None
    replayed: bool = False
    error_code: str = ''


class TriggerJournal:
    """Durable SQLite journal preventing blind duplicate triggers across restarts."""

    def __init__(self, db_path: str | Path):
        self.path = Path(db_path)
        self._lock = threading.Lock()
        self._conn = open_private_journal(self.path)
        try:
            with self._conn:
                self._conn.execute('BEGIN IMMEDIATE')
                self._conn.execute(
                    """CREATE TABLE IF NOT EXISTS grok_trigger_receipts(
                         delivery_id TEXT PRIMARY KEY,
                         profile TEXT NOT NULL,
                         state TEXT NOT NULL,
                         http_status INTEGER,
                         error_code TEXT NOT NULL DEFAULT '',
                         attempt_id TEXT NOT NULL DEFAULT '',
                         created_at REAL NOT NULL,
                         updated_at REAL NOT NULL,
                         request_sha256 TEXT NOT NULL DEFAULT ''
                       )"""
                )
                columns = {row['name'] for row in self._conn.execute('PRAGMA table_info(grok_trigger_receipts)')}
                if 'request_sha256' not in columns:
                    self._conn.execute("ALTER TABLE grok_trigger_receipts ADD COLUMN request_sha256 TEXT NOT NULL DEFAULT ''")
        except Exception:
            self._conn.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def begin(self, delivery_id: str, profile: str, *, attempt_id: str = '',
              request_sha256: str = '') -> dict[str, Any] | None:
        """Record an initial `uncertain` row BEFORE sending. Returns existing row if already recorded."""
        now = time.time()
        with self._lock:
            self._conn.execute('BEGIN IMMEDIATE')
            try:
                row = self._conn.execute(
                    'SELECT * FROM grok_trigger_receipts WHERE delivery_id=?', (delivery_id,)
                ).fetchone()
                if row is not None:
                    self._conn.execute('COMMIT')
                    return dict(row)
                self._conn.execute(
                    """INSERT INTO grok_trigger_receipts(
                         delivery_id, profile, state, http_status, error_code, attempt_id, created_at, updated_at,
                         request_sha256
                       ) VALUES (?,?,'uncertain',NULL,'in_flight',?,?,?,?)""",
                    (delivery_id, profile, attempt_id, now, now, request_sha256),
                )
                self._conn.execute('COMMIT')
                return None
            except Exception:
                self._conn.execute('ROLLBACK')
                raise

    def settle(self, delivery_id: str, state: str, *, http_status: int | None = None,
               error_code: str = '') -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """UPDATE grok_trigger_receipts
                   SET state=?, http_status=?, error_code=?, updated_at=?
                   WHERE delivery_id=?""",
                (state, http_status, error_code[:64], now, delivery_id),
            )

    def get(self, delivery_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                'SELECT * FROM grok_trigger_receipts WHERE delivery_id=?', (delivery_id,)
            ).fetchone()
            return dict(row) if row is not None else None


class GrokTriggerClient:
    """Explicit outbound trigger client for Grok Bot Routines (Bearer, 200) or Automations (HMAC, 202)."""

    def __init__(
        self,
        *,
        profile: str,
        target_url: str,
        bearer_token: str = '',
        signing_secret: str = '',
        journal: TriggerJournal,
        allow_loopback_http: bool = False,
        timeout: float = 15.0,
    ):
        if profile not in VALID_TRIGGER_PROFILES:
            raise ValueError(f'Unsupported Grok trigger profile: {profile!r}')
        self.profile = profile
        self.allow_loopback_http = bool(allow_loopback_http)
        self.target_url = validate_outbound_url(
            target_url,
            allow_loopback_http=self.allow_loopback_http,
            label='Grok trigger URL',
        )
        self.timeout = float(timeout)
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError('trigger timeout must be finite and positive')
        self.journal = journal
        if profile == 'grok_routine':
            clean_tok = (bearer_token or '').strip()
            if len(clean_tok) < 16 or not all(33 <= ord(ch) <= 126 for ch in clean_tok):
                raise ValueError('grok_routine profile requires a valid bearer_token (>=16 chars)')
            if signing_secret:
                raise ValueError('grok_routine profile uses bearer_token only (do not mix signing_secret)')
            self.bearer_token = clean_tok
            self.signing_secret = ''
            self.expected_status = 200
        else:
            decode_webhook_secret(signing_secret)
            if bearer_token:
                raise ValueError('grok_automation profile uses signing_secret only (do not mix bearer_token)')
            self.bearer_token = ''
            self.signing_secret = signing_secret
            self.expected_status = 202

    def trigger(
        self,
        delivery_id: str,
        payload: dict[str, Any],
        *,
        attempt_id: str = '',
        now: float | None = None,
    ) -> TriggerResult:
        """Submit one idempotent trigger using `delivery_id` as the stable external ID."""
        did = delivery_id.strip() if isinstance(delivery_id, str) else ''
        if not 1 <= len(did) <= 128 or '.' in did or not all(33 <= ord(ch) <= 126 for ch in did):
            raise ValueError('delivery_id must contain 1–128 visible ASCII characters without dots')
        if not isinstance(payload, dict):
            raise ValueError('trigger payload must be a JSON object')
        try:
            raw_body = json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False,
                                  separators=(',', ':')).encode('utf-8')
        except (TypeError, ValueError, RecursionError):
            raise ValueError('trigger payload must be a finite JSON object') from None
        headers: dict[str, str] = {
            'Content-Type': 'application/json; charset=utf-8',
            'User-Agent': 'OpenPersonalAgent-GrokTrigger/1.0',
        }
        if self.profile == 'grok_routine':
            headers['Authorization'] = 'Bearer ' + self.bearer_token
            headers['X-OPA-Delivery-Id'] = did
        else:
            ts = str(int(time.time() if now is None else now))
            sig = sign_standard_webhook(self.signing_secret, did, ts, raw_body)
            headers['webhook-id'] = did
            headers['webhook-timestamp'] = ts
            headers['webhook-signature'] = sig

        # Bind the receipt to the logical destination and canonical payload.
        # A credential rotation or a retry's fresh signing timestamp may change.
        request_sha256 = hashlib.sha256(self.target_url.encode('utf-8') + b'\0' + raw_body).hexdigest()
        existing = self.journal.begin(did, self.profile, attempt_id=attempt_id, request_sha256=request_sha256)
        if existing is not None:
            if existing['profile'] != self.profile:
                raise ValueError('delivery_id already belongs to another trigger profile')
            if not existing['request_sha256']:
                return TriggerResult(did, self.profile, 'uncertain', None, replayed=True,
                                     error_code='legacy_receipt_unverified')
            if existing['request_sha256'] != request_sha256:
                raise ValueError('delivery_id already belongs to another target or payload')
            return TriggerResult(did, self.profile, existing['state'], existing['http_status'],
                                 replayed=True, error_code=existing['error_code'] or '')

        try:
            target_info = resolve_and_validate_target(
                self.target_url,
                allow_loopback_http=self.allow_loopback_http,
                label='Grok trigger URL',
            )
        except OutboundNetworkError:
            self.journal.settle(did, 'failed', error_code='ssrf_blocked')
            return TriggerResult(did, self.profile, 'failed', None, error_code='ssrf_blocked')

        try:
            status, _, _ = pinned_request(
                target_info, 'POST', body=raw_body, headers=headers,
                timeout=self.timeout, max_response_bytes=65536,
            )
        except ssl.SSLCertVerificationError:
            self.journal.settle(did, 'failed', error_code='tls_verification_failed')
            return TriggerResult(did, self.profile, 'failed', None, error_code='tls_verification_failed')
        except (TimeoutError, ssl.SSLError, http.client.HTTPException, OSError, OverflowError):
            self.journal.settle(did, 'uncertain', http_status=None, error_code='transport_uncertain')
            return TriggerResult(did, self.profile, 'uncertain', None, error_code='transport_uncertain')

        if status == self.expected_status:
            self.journal.settle(did, 'sent', http_status=status, error_code='')
            return TriggerResult(did, self.profile, 'sent', status)
        if 300 <= status < 500:
            code = 'redirect_rejected' if status < 400 else f'http_{status}'
            self.journal.settle(did, 'failed', http_status=status, error_code=code)
            return TriggerResult(did, self.profile, 'failed', status, error_code=code)
        self.journal.settle(did, 'uncertain', http_status=status, error_code=f'http_{status}')
        return TriggerResult(did, self.profile, 'uncertain', status, error_code=f'http_{status}')
