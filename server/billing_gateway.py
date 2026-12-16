#!/usr/bin/env python3
"""Pure-stdlib managed LLM billing & quota gateway for physically isolated tenants.

Security & accounting invariants:
- Pure Python 3.10+ stdlib + `server/net_security.py` (ZERO third-party pip deps).
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Owner's upstream master API key lives ONLY inside `<billing_private_dir>/upstream.json` (0600,
  mounted read-only at `/run/billing-upstream` in `pa-billing-gateway`, absent from `pa-pay-portal`);
  tenant containers NEVER see the master key and authenticate solely with revocable
  per-tenant virtual keys (`pa-vk-...`), stored in SQLite ONLY as SHA-256 hashes.
- Exact integer arithmetic in microcredits (`1.00 currency unit = 1,000,000 microcredits`)
  with atomic SQLite WAL `BEGIN IMMEDIATE` two-phase reserve -> upstream -> settle/release
  preventing concurrent overdraft and charging ZERO on upstream failures.
- Upstream forwarding enforces strict public HTTPS (`net_security.pinned_request`,
  zero redirects, zero env proxy) and overrides request `model` with operator-approved model.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlsplit

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.bounded_http import BoundedThreadingHTTPServer, KeyedConcurrencyLimiter
from server.net_security import pinned_request, resolve_and_validate_target

MICROCREDITS_PER_UNIT = 1_000_000
MAX_GATEWAY_BODY_BYTES = 256 * 1024
MAX_UPSTREAM_RESPONSE_BYTES = 512 * 1024
DEFAULT_RESERVE_TTL_SECONDS = 120
DEFAULT_UPSTREAM_TOTAL_DEADLINE = 90.0
DEFAULT_MAX_GATEWAY_CONNECTIONS = 16
DEFAULT_MAX_INFLIGHT_PER_TENANT = 4
DEFAULT_MIN_RESERVE_MICRO = 1_000  # 0.001 currency unit minimum reservation when balance permits
RECEIPT_RETENTION = timedelta(days=7)
RECEIPT_REAP_BATCH = 256
DEFAULT_INPUT_PRICE_PER_1M_MICRO = 2_000_000   # 2.00 CNY / 1M input tokens
DEFAULT_OUTPUT_PRICE_PER_1M_MICRO = 3_000_000  # 3.00 CNY / 1M output tokens
DEFAULT_RPM_LIMIT = 20
MAX_OUTPUT_TOKENS = 1024
DEFAULT_UPSTREAM_TIMEOUT = 45.0
TENANT_ID_RE = re.compile(r'^[a-z0-9](?!.*--)[a-z0-9-]{1,30}[a-z0-9]$')
INSTANCE_ID_RE = re.compile(r'^[0-9a-f]{16,64}$')
CURRENCY_RE = re.compile(r'^[A-Z]{3,6}$')
HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
UTC_ISO_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$')
BILLING_SCHEMA_VERSION = 2


class BillingError(RuntimeError):
    """Operational or validation error in the managed billing gateway."""


class QuotaDeniedError(BillingError):
    """Structured denial carrying HTTP status (402/429/403) and machine-readable code."""

    def __init__(self, message: str, *, status: int = 402, code: str = 'insufficient_quota'):
        super().__init__(message)
        self.status = int(status)
        self.code = str(code)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso(now: datetime | None = None) -> str:
    dt = utc_now() if now is None else now.astimezone(timezone.utc)
    return dt.isoformat(timespec='seconds')


def parse_utc_iso(value: str | None) -> datetime | None:
    if value is None or value == '':
        return None
    if not isinstance(value, str) or not UTC_ISO_RE.fullmatch(value.strip()):
        raise BillingError(f'无效的 UTC ISO 时间戳：{value!r}')
    dt = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    if dt.tzinfo is None:
        raise BillingError('时间戳必须包含时区')
    return dt.astimezone(timezone.utc)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def redact_review_tokens(value: str) -> str:
    return re.sub(r'rv[0-9a-f]{48}', '[REDACTED_REVIEW_TOKEN]', value)


def amount_to_microcredits(amount: float | int | str | Decimal) -> int:
    """Convert decimal currency amount (e.g. 10.50 CNY) to exact integer microcredits using Decimal."""
    if isinstance(amount, bool):
        raise BillingError(f'无效金额：{amount!r}')
    try:
        dec = amount if isinstance(amount, Decimal) else Decimal(str(amount).strip())
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise BillingError(f'无效金额：{amount!r}') from exc
    if not dec.is_finite():
        raise BillingError(f'金额必须为有限数字：{amount!r}')
    scaled = (dec * Decimal(MICROCREDITS_PER_UNIT)).quantize(Decimal('1'), rounding=ROUND_HALF_UP)
    return int(scaled)


def validate_instance_id(value: str | None) -> str:
    cleaned = str(value or '').strip()
    if not cleaned:
        return ''
    if not INSTANCE_ID_RE.fullmatch(cleaned):
        raise BillingError(f'无效 instance_id：{value!r}')
    return cleaned


def microcredits_to_amount(micro: int) -> float:
    return round(int(micro) / MICROCREDITS_PER_UNIT, 6)


def validate_tenant_id(value: str) -> str:
    if not isinstance(value, str) or not TENANT_ID_RE.fullmatch(value):
        raise BillingError(f'无效 tenant_id：{value!r}')
    return value


def validate_currency(value: str) -> str:
    cleaned = str(value or 'CNY').strip().upper()
    if not CURRENCY_RE.fullmatch(cleaned):
        raise BillingError(f'无效货币代码：{value!r}')
    return cleaned


def validate_upstream_base_url(value: str, *, allow_loopback_http: bool = False) -> str:
    if not isinstance(value, str):
        raise BillingError('上游模型地址必须为字符串')
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 1024 or not cleaned.isascii() or any(c.isspace() for c in cleaned):
        raise BillingError('上游模型地址格式无效')
    parsed = urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise BillingError('上游模型地址不能包含凭据、查询参数或片段')
    if parsed.scheme == 'http':
        if not allow_loopback_http or (parsed.hostname or '').lower() not in ('127.0.0.1', 'localhost', '::1'):
            raise BillingError('上游模型地址必须使用公网 HTTPS')
    elif parsed.scheme != 'https':
        raise BillingError('上游模型地址必须使用 HTTPS')
    if not parsed.hostname:
        raise BillingError('上游模型地址缺少主机名')
    return cleaned.rstrip('/')


def _atomic_write_private(path: Path, text: str, *, mode: int = 0o600) -> None:
    if os.path.lexists(path) and path.is_symlink():
        raise BillingError(f'拒绝写入符号链接：{path}')
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    os.chmod(parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}-', dir=str(parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text.encode('utf-8'))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _read_private_json(path: Path, *, max_bytes: int = 64 * 1024, label: str = '配置文件') -> dict[str, Any]:
    if path.is_symlink():
        raise BillingError(f'{label}不能是符号链接：{path}')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError as exc:
        raise BillingError(f'缺少{label}：{path}') from exc
    except OSError as exc:
        raise BillingError(f'无法读取{label}：{exc}') from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            raise BillingError(f'{label}必须为独立普通文件且权限为 0600：{path}')
        if st.st_size > max_bytes:
            raise BillingError(f'{label}超出大小限制')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            raw = stream.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise BillingError(f'{label}超出大小限制')
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BillingError(f'{label} JSON 格式无效：{exc}') from exc
    if not isinstance(doc, dict):
        raise BillingError(f'{label}必须为 JSON 对象')
    return doc


def resolve_upstream_dir(billing_dir: Path, upstream_dir: Path | None = None) -> Path:
    """Resolve directory holding upstream.json (supports isolated billing-private mount)."""
    if upstream_dir is not None:
        return Path(upstream_dir).expanduser().resolve()
    env_vals = {
        os.environ[k].strip()
        for k in ('OPA_BILLING_UPSTREAM_DIR', 'PA_BILLING_UPSTREAM_DIR')
        if os.environ.get(k, '').strip()
    }
    if len(env_vals) > 1:
        raise BillingError('PA_BILLING_UPSTREAM_DIR 与 OPA_BILLING_UPSTREAM_DIR 不一致')
    if env_vals:
        return Path(next(iter(env_vals))).expanduser().resolve()
    return Path(billing_dir).expanduser().resolve()


def save_upstream_config(
    billing_dir: Path,
    *,
    upstream_dir: Path | None = None,
    base_url: str,
    model: str,
    api_key: str,
    currency: str = 'CNY',
    default_input_price_micro: int = DEFAULT_INPUT_PRICE_PER_1M_MICRO,
    default_output_price_micro: int = DEFAULT_OUTPUT_PRICE_PER_1M_MICRO,
    allow_loopback_http: bool = False,
) -> dict[str, Any]:
    bdir = resolve_upstream_dir(billing_dir, upstream_dir)
    canon_base = validate_upstream_base_url(base_url, allow_loopback_http=allow_loopback_http)
    model_clean = str(model or '').strip()
    if not model_clean or len(model_clean) > 160:
        raise BillingError('上游 model 名称不能为空且不超过 160 字符')
    key_clean = str(api_key or '').strip()
    if not key_clean or len(key_clean) > 4096 or not key_clean.isascii() or any(c in key_clean for c in '\r\n\t '):
        raise BillingError('上游 API Key 必须为非空、无空白的 ASCII 字符串')
    curr = validate_currency(currency)
    if type(default_input_price_micro) is not int or default_input_price_micro < 0:
        raise BillingError('默认输入单价无效')
    if type(default_output_price_micro) is not int or default_output_price_micro < 0:
        raise BillingError('默认输出单价无效')
    doc = {
        'version': 1,
        'base_url': canon_base,
        'model': model_clean,
        'api_key': key_clean,
        'currency': curr,
        'default_input_price_per_1m_micro': default_input_price_micro,
        'default_output_price_per_1m_micro': default_output_price_micro,
        'updated_at': utc_now_iso(),
    }
    _atomic_write_private(bdir / 'upstream.json', json.dumps(doc, ensure_ascii=False, indent=2) + '\n', mode=0o600)
    return {
        'ok': True,
        'base_url': canon_base,
        'model': model_clean,
        'currency': curr,
        'default_input_price': microcredits_to_amount(default_input_price_micro),
        'default_output_price': microcredits_to_amount(default_output_price_micro),
    }


def load_upstream_config(
    billing_dir: Path,
    *,
    upstream_dir: Path | None = None,
    allow_loopback_http: bool = False,
) -> dict[str, Any]:
    bdir = resolve_upstream_dir(billing_dir, upstream_dir)
    doc = _read_private_json(bdir / 'upstream.json', label='upstream.json')
    if doc.get('version') != 1:
        raise BillingError('upstream.json 版本无效')
    canon_base = validate_upstream_base_url(doc.get('base_url', ''), allow_loopback_http=allow_loopback_http)
    model_clean = str(doc.get('model') or '').strip()
    key_clean = str(doc.get('api_key') or '').strip()
    if not model_clean or len(model_clean) > 160:
        raise BillingError('upstream.json 缺少有效的 model')
    if not key_clean or not key_clean.isascii() or any(c in key_clean for c in '\r\n\t '):
        raise BillingError('upstream.json 缺少有效的 ASCII api_key')
    curr = validate_currency(doc.get('currency', 'CNY'))
    in_price = int(doc.get('default_input_price_per_1m_micro', DEFAULT_INPUT_PRICE_PER_1M_MICRO))
    out_price = int(doc.get('default_output_price_per_1m_micro', DEFAULT_OUTPUT_PRICE_PER_1M_MICRO))
    if in_price < 0 or out_price < 0:
        raise BillingError('upstream.json 单价不能为负数')
    return {
        'base_url': canon_base,
        'model': model_clean,
        'api_key': key_clean,
        'currency': curr,
        'default_input_price_per_1m_micro': in_price,
        'default_output_price_per_1m_micro': out_price,
    }


class BillingStore:
    """Thread-safe, process-safe SQLite WAL billing ledger with atomic two-phase reservations."""

    def __init__(self, billing_dir: Path, *, clock=utc_now):
        self.dir = Path(billing_dir).expanduser().resolve()
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.db_path = self.dir / 'billing.sqlite3'
        self.clock = clock
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=5000')
        return conn

    @staticmethod
    def _init_v2_payment_tables(conn: sqlite3.Connection) -> None:
        """Create non-cascading payment, receipt, entitlement, and capacity tables (survive tenant purge)."""
        conn.execute('''CREATE TABLE IF NOT EXISTS payment_orders(
            order_id TEXT PRIMARY KEY,
            order_type TEXT NOT NULL CHECK(order_type IN ('new_tenant', 'topup')),
            provider_mode TEXT NOT NULL CHECK(provider_mode IN ('alipay_prod', 'alipay_sandbox', 'manual_qr')),
            provider_env TEXT NOT NULL CHECK(provider_env IN ('prod', 'sandbox', 'manual')),
            status TEXT NOT NULL CHECK(status IN (
                'pending_payment', 'paid_pending_provision', 'provisioning',
                'completed', 'expired', 'cancelled', 'needs_review', 'paid_late_review', 'failed'
            )),
            plan_id TEXT NOT NULL,
            plan_snapshot_json TEXT NOT NULL,
            currency TEXT NOT NULL DEFAULT 'CNY',
            price_cents INTEGER NOT NULL CHECK(price_cents > 0),
            target_tenant_id TEXT NOT NULL DEFAULT '',
            target_instance_id TEXT NOT NULL DEFAULT '',
            order_secret_hash TEXT NOT NULL,
            qr_payload TEXT NOT NULL DEFAULT '',
            provider_trade_no TEXT NOT NULL DEFAULT '',
            paid_amount_cents INTEGER NOT NULL DEFAULT 0,
            paid_at TEXT NOT NULL DEFAULT '',
            confirm_source TEXT NOT NULL DEFAULT '',
            review_reason TEXT NOT NULL DEFAULT '',
            provision_stage TEXT NOT NULL DEFAULT '',
            provision_worker_id TEXT NOT NULL DEFAULT '',
            provision_lease_gen INTEGER NOT NULL DEFAULT 0,
            provision_lease_until TEXT NOT NULL DEFAULT '',
            provision_error TEXT NOT NULL DEFAULT '',
            activation_nonce_b64 TEXT NOT NULL DEFAULT '',
            activation_ciphertext_b64 TEXT NOT NULL DEFAULT '',
            activation_key_version INTEGER NOT NULL DEFAULT 0,
            activation_expires_at TEXT NOT NULL DEFAULT '',
            activation_claimed_at TEXT NOT NULL DEFAULT '',
            activation_mcp_url TEXT NOT NULL DEFAULT '',
            client_ip_hash TEXT NOT NULL DEFAULT '',
            last_query_at TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS payment_receipts(
            provider_mode TEXT NOT NULL,
            provider_trade_no TEXT NOT NULL,
            provider_env TEXT NOT NULL,
            order_id TEXT NOT NULL,
            amount_cents INTEGER NOT NULL,
            source TEXT NOT NULL,
            operator_note TEXT NOT NULL DEFAULT '',
            received_at TEXT NOT NULL,
            PRIMARY KEY (provider_mode, provider_trade_no)
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS entitlement_grants(
            order_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            grant_type TEXT NOT NULL CHECK(grant_type IN ('new_tenant_initial', 'topup')),
            delta_microcredits INTEGER NOT NULL,
            delta_tokens INTEGER NOT NULL DEFAULT 0,
            extend_days INTEGER NOT NULL DEFAULT 0,
            granted_at TEXT NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS capacity_reservations(
            slot_key TEXT PRIMARY KEY,
            kind TEXT NOT NULL CHECK(kind IN ('order', 'manual_create')),
            status TEXT NOT NULL CHECK(status IN ('reserved', 'committed', 'released', 'expired')),
            tenant_id TEXT NOT NULL DEFAULT '',
            instance_id TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        )''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_pay_orders_status_exp ON payment_orders(status, expires_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_pay_orders_type_status ON payment_orders(order_type, status)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_pay_orders_ip_time ON payment_orders(client_ip_hash, created_at)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_cap_res_status ON capacity_reservations(status, kind, expires_at)')
        BillingStore._init_payment_review_tables(conn)

    @staticmethod
    def _init_payment_review_tables(conn: sqlite3.Connection) -> None:
        conn.execute('''CREATE TABLE IF NOT EXISTS payment_review_requests(
            order_id TEXT PRIMARY KEY REFERENCES payment_orders(order_id) ON DELETE CASCADE,
            buyer_note TEXT NOT NULL DEFAULT '',
            requested_at TEXT NOT NULL,
            notify_status TEXT NOT NULL DEFAULT 'pending' CHECK(notify_status IN ('pending', 'queued', 'failed')),
            notify_attempts INTEGER NOT NULL DEFAULT 0,
            notify_next_attempt_at TEXT NOT NULL DEFAULT '',
            notify_lease_worker_id TEXT NOT NULL DEFAULT '',
            notify_lease_gen INTEGER NOT NULL DEFAULT 0,
            notify_lease_until TEXT NOT NULL DEFAULT '',
            notify_owner_id TEXT NOT NULL DEFAULT '',
            notify_last_error TEXT NOT NULL DEFAULT '',
            notified_at TEXT NOT NULL DEFAULT '',
            review_token_salt TEXT NOT NULL DEFAULT '',
            review_token_hash TEXT NOT NULL DEFAULT '',
            review_token_expires_at TEXT NOT NULL DEFAULT '',
            review_token_consumed_at TEXT NOT NULL DEFAULT '',
            review_decision TEXT NOT NULL DEFAULT '' CHECK(review_decision IN ('', 'approved', 'cancelled', 'expired', 'closed')),
            updated_at TEXT NOT NULL
        )''')
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_pay_review_token_hash "
            "ON payment_review_requests(review_token_hash) WHERE review_token_hash != ''"
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_pay_review_due '
            'ON payment_review_requests(notify_status, notify_next_attempt_at, requested_at)'
        )
        BillingStore._init_wechat_bind_tables(conn)

    @staticmethod
    def _init_wechat_bind_tables(conn: sqlite3.Connection) -> None:
        conn.execute('''CREATE TABLE IF NOT EXISTS tenant_auth_hashes(
            tenant_id TEXT PRIMARY KEY,
            instance_id TEXT NOT NULL,
            mcp_token_hash TEXT NOT NULL,
            bind_auth_gen INTEGER NOT NULL DEFAULT 1,
            host_sync_seq INTEGER NOT NULL DEFAULT 0,
            applied INTEGER NOT NULL DEFAULT 0,
            managed_billing INTEGER NOT NULL DEFAULT 1,
            wechat_enabled INTEGER NOT NULL DEFAULT 0,
            wechat_sidecar_running INTEGER NOT NULL DEFAULT 0,
            wechat_disabled_by_admin INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            verified_at TEXT NOT NULL DEFAULT ''
        )''')
        columns = {r[1] for r in conn.execute('PRAGMA table_info(tenant_auth_hashes)')}
        if 'verified_at' not in columns:
            conn.execute("ALTER TABLE tenant_auth_hashes ADD COLUMN verified_at TEXT NOT NULL DEFAULT ''")
        conn.execute('''CREATE TABLE IF NOT EXISTS wechat_auth_full_snapshot(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            host_sync_seq INTEGER NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS wechat_revoked_mcp_hashes(
            tenant_id TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            PRIMARY KEY(tenant_id, instance_id, token_hash)
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS order_wechat_bind_grants(
            order_id TEXT PRIMARY KEY REFERENCES payment_orders(order_id) ON DELETE CASCADE,
            tenant_id TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            bind_auth_gen INTEGER NOT NULL DEFAULT 1,
            expires_at TEXT NOT NULL,
            revoked_at TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS wechat_bind_sessions(
            session_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            order_id TEXT NOT NULL DEFAULT '',
            auth_source TEXT NOT NULL CHECK(auth_source IN ('order_secret', 'mcp_token', 'wechat_bind_token')),
            auth_principal_hash TEXT NOT NULL DEFAULT '',
            bind_auth_gen INTEGER NOT NULL DEFAULT 1,
            session_secret_hash TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN (
                'requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted',
                'committing', 'completed', 'expired', 'failed', 'cancelled'
            )),
            challenge_id TEXT NOT NULL DEFAULT '',
            qr_png_b64 TEXT NOT NULL DEFAULT '',
            pin_ciphertext_b64 TEXT NOT NULL DEFAULT '',
            pin_nonce_b64 TEXT NOT NULL DEFAULT '',
            pin_key_version INTEGER NOT NULL DEFAULT 0,
            pin_attempts INTEGER NOT NULL DEFAULT 0,
            worker_id TEXT NOT NULL DEFAULT '',
            lease_gen INTEGER NOT NULL DEFAULT 0,
            lease_until TEXT NOT NULL DEFAULT '',
            error_code TEXT NOT NULL DEFAULT '',
            error_message TEXT NOT NULL DEFAULT '',
            client_ip_hash TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )''')
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_wechat_bind_active_tenant "
            "ON wechat_bind_sessions(tenant_id) "
            "WHERE status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted', 'committing')"
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_wechat_bind_status_exp '
            'ON wechat_bind_sessions(status, expires_at)'
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_wechat_bind_ip_time '
            'ON wechat_bind_sessions(client_ip_hash, created_at)'
        )

    @staticmethod
    def _ensure_billing_extensions(conn: sqlite3.Connection) -> None:
        """Idempotent additive v2 schema extensions (keeps PRAGMA user_version=2 for rollback safety)."""
        conn.execute('''CREATE TABLE IF NOT EXISTS billing_request_receipts(
            reservation_id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            instance_id TEXT NOT NULL DEFAULT '',
            input_price_per_1m_micro INTEGER NOT NULL,
            output_price_per_1m_micro INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('reserved', 'settled', 'released')),
            reserved_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            settled_at TEXT NOT NULL DEFAULT '',
            usage_event_id TEXT NOT NULL DEFAULT ''
        )''')
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_req_receipts_tenant_status '
            'ON billing_request_receipts(tenant_id, status, reserved_at)'
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_receipt_final_time ON billing_request_receipts(settled_at) '
            "WHERE status IN ('settled','released')"
        )
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_receipt_reserved_exp ON billing_request_receipts(expires_at) '
            "WHERE status='reserved'"
        )
        acct_cols = {r[1] for r in conn.execute('PRAGMA table_info(billing_accounts)')}
        if 'unsettled_deficit_microcredits' not in acct_cols:
            conn.execute(
                'ALTER TABLE billing_accounts ADD COLUMN unsettled_deficit_microcredits INTEGER NOT NULL DEFAULT 0'
            )
        usage_cols = {r[1] for r in conn.execute('PRAGMA table_info(usage_events)')}
        if 'reservation_id' not in usage_cols:
            conn.execute("ALTER TABLE usage_events ADD COLUMN reservation_id TEXT NOT NULL DEFAULT ''")
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_reservation_id "
            "ON usage_events(reservation_id) WHERE reservation_id != ''"
        )
        po_cols = {r[1] for r in conn.execute('PRAGMA table_info(payment_orders)')}
        for col_name, col_ddl in (
            ('payment_channel', "TEXT NOT NULL DEFAULT 'qr'"),
            ('payment_expires_at', "TEXT NOT NULL DEFAULT ''"),
            ('review_expires_at', "TEXT NOT NULL DEFAULT ''"),
            ('wechat_bind_ciphertext_b64', "TEXT NOT NULL DEFAULT ''"),
            ('wechat_bind_nonce_b64', "TEXT NOT NULL DEFAULT ''"),
            ('wechat_bind_key_version', 'INTEGER NOT NULL DEFAULT 0'),
        ):
            if col_name not in po_cols:
                conn.execute(f'ALTER TABLE payment_orders ADD COLUMN {col_name} {col_ddl}')
        tah_cols = {r[1] for r in conn.execute('PRAGMA table_info(tenant_auth_hashes)')}
        if 'wechat_bind_token_hash' not in tah_cols:
            conn.execute("ALTER TABLE tenant_auth_hashes ADD COLUMN wechat_bind_token_hash TEXT NOT NULL DEFAULT ''")
        if 'legacy_mcp_bind_allowed' not in tah_cols:
            conn.execute('ALTER TABLE tenant_auth_hashes ADD COLUMN legacy_mcp_bind_allowed INTEGER NOT NULL DEFAULT 1')
        conn.execute('''CREATE TABLE IF NOT EXISTS wechat_revoked_bind_hashes(
            tenant_id TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            PRIMARY KEY(tenant_id, instance_id, token_hash)
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS payment_audit_events(
            id TEXT PRIMARY KEY,
            order_id TEXT NOT NULL,
            action TEXT NOT NULL,
            detail_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL
        )''')
        conn.execute(
            'CREATE INDEX IF NOT EXISTS idx_pay_audit_order_time '
            'ON payment_audit_events(order_id, created_at)'
        )
        # Upgrade legacy wechat_bind_sessions CHECK constraint to accept 'wechat_bind_token' & auth_principal_hash.
        ddl_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='wechat_bind_sessions'"
        ).fetchone()
        ddl_sql = str(ddl_row['sql'] or '') if ddl_row is not None else ''
        wbs_cols = {r[1] for r in conn.execute('PRAGMA table_info(wechat_bind_sessions)')}
        if ddl_sql and ('wechat_bind_token' not in ddl_sql or 'auth_principal_hash' not in wbs_cols):
            conn.execute('''CREATE TABLE wechat_bind_sessions_v2ext(
                session_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                instance_id TEXT NOT NULL,
                order_id TEXT NOT NULL DEFAULT '',
                auth_source TEXT NOT NULL CHECK(auth_source IN ('order_secret', 'mcp_token', 'wechat_bind_token')),
                auth_principal_hash TEXT NOT NULL DEFAULT '',
                bind_auth_gen INTEGER NOT NULL DEFAULT 1,
                session_secret_hash TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted',
                    'committing', 'completed', 'expired', 'failed', 'cancelled'
                )),
                challenge_id TEXT NOT NULL DEFAULT '',
                qr_png_b64 TEXT NOT NULL DEFAULT '',
                pin_ciphertext_b64 TEXT NOT NULL DEFAULT '',
                pin_nonce_b64 TEXT NOT NULL DEFAULT '',
                pin_key_version INTEGER NOT NULL DEFAULT 0,
                pin_attempts INTEGER NOT NULL DEFAULT 0,
                worker_id TEXT NOT NULL DEFAULT '',
                lease_gen INTEGER NOT NULL DEFAULT 0,
                lease_until TEXT NOT NULL DEFAULT '',
                error_code TEXT NOT NULL DEFAULT '',
                error_message TEXT NOT NULL DEFAULT '',
                client_ip_hash TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )''')
            has_principal = 'auth_principal_hash' in wbs_cols
            principal_expr = 'auth_principal_hash' if has_principal else "''"
            conn.execute(
                f'''INSERT INTO wechat_bind_sessions_v2ext(
                    session_id, tenant_id, instance_id, order_id, auth_source, auth_principal_hash,
                    bind_auth_gen, session_secret_hash, status, challenge_id, qr_png_b64,
                    pin_ciphertext_b64, pin_nonce_b64, pin_key_version, pin_attempts,
                    worker_id, lease_gen, lease_until, error_code, error_message,
                    client_ip_hash, created_at, expires_at, updated_at
                ) SELECT
                    session_id, tenant_id, instance_id, order_id, auth_source, {principal_expr},
                    bind_auth_gen, session_secret_hash, status, challenge_id, qr_png_b64,
                    pin_ciphertext_b64, pin_nonce_b64, pin_key_version, pin_attempts,
                    worker_id, lease_gen, lease_until, error_code, error_message,
                    client_ip_hash, created_at, expires_at, updated_at
                FROM wechat_bind_sessions'''
            )
            conn.execute('DROP TABLE wechat_bind_sessions')
            conn.execute('ALTER TABLE wechat_bind_sessions_v2ext RENAME TO wechat_bind_sessions')
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_wechat_bind_active_tenant "
                "ON wechat_bind_sessions(tenant_id) "
                "WHERE status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted', 'committing')"
            )
            conn.execute(
                'CREATE INDEX IF NOT EXISTS idx_wechat_bind_status_exp '
                'ON wechat_bind_sessions(status, expires_at)'
            )
            conn.execute(
                'CREATE INDEX IF NOT EXISTS idx_wechat_bind_ip_time '
                'ON wechat_bind_sessions(client_ip_hash, created_at)'
            )

    @staticmethod
    def _schema_extensions_ready(conn: sqlite3.Connection) -> bool:
        """Fast read-only check so repeated CLI invocations avoid unnecessary BEGIN IMMEDIATE writes."""
        uv = int(conn.execute('PRAGMA user_version').fetchone()[0])
        if uv != BILLING_SCHEMA_VERSION:
            return False
        tables = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        needed_tables = {
            'billing_accounts', 'billing_reservations', 'topup_ledger', 'usage_events',
            'payment_orders', 'payment_receipts', 'entitlement_grants', 'capacity_reservations',
            'payment_review_requests', 'tenant_auth_hashes', 'wechat_auth_full_snapshot',
            'wechat_revoked_mcp_hashes', 'order_wechat_bind_grants', 'wechat_bind_sessions',
            'billing_request_receipts', 'wechat_revoked_bind_hashes', 'payment_audit_events',
        }
        if not needed_tables.issubset(tables):
            return False
        receipt_indexes = {r[1] for r in conn.execute('PRAGMA index_list(billing_request_receipts)')}
        if not {'idx_receipt_final_time', 'idx_receipt_reserved_exp'}.issubset(receipt_indexes):
            return False
        if 'unsettled_deficit_microcredits' not in {r[1] for r in conn.execute('PRAGMA table_info(billing_accounts)')}:
            return False
        if 'reservation_id' not in {r[1] for r in conn.execute('PRAGMA table_info(usage_events)')}:
            return False
        po_cols = {r[1] for r in conn.execute('PRAGMA table_info(payment_orders)')}
        if not {'payment_channel', 'payment_expires_at', 'review_expires_at', 'wechat_bind_ciphertext_b64'}.issubset(po_cols):
            return False
        tah_cols = {r[1] for r in conn.execute('PRAGMA table_info(tenant_auth_hashes)')}
        if not {'wechat_bind_token_hash', 'legacy_mcp_bind_allowed', 'verified_at'}.issubset(tah_cols):
            return False
        ddl_row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='wechat_bind_sessions'"
        ).fetchone()
        if ddl_row is None or 'wechat_bind_token' not in str(ddl_row['sql'] or ''):
            return False
        if 'auth_principal_hash' not in {r[1] for r in conn.execute('PRAGMA table_info(wechat_bind_sessions)')}:
            return False
        return True

    def _init_db(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            if self.db_path.is_file() and self._schema_extensions_ready(conn):
                return
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('PRAGMA synchronous=NORMAL')
            conn.execute('BEGIN IMMEDIATE')
            try:
                uv = int(conn.execute('PRAGMA user_version').fetchone()[0])
                if uv > BILLING_SCHEMA_VERSION:
                    raise BillingError(f'billing.sqlite3 版本过高（user_version={uv}）')
                if uv == 0:
                    conn.execute('''CREATE TABLE IF NOT EXISTS billing_accounts(
                        tenant_id TEXT PRIMARY KEY,
                        instance_id TEXT NOT NULL DEFAULT '',
                        virtual_key_hash TEXT NOT NULL UNIQUE,
                        status TEXT NOT NULL DEFAULT 'active',
                        currency TEXT NOT NULL DEFAULT 'CNY',
                        balance_microcredits INTEGER NOT NULL DEFAULT 0,
                        token_quota_remaining INTEGER,
                        daily_token_limit INTEGER,
                        rpm_limit INTEGER NOT NULL DEFAULT 20,
                        expires_at TEXT,
                        input_price_per_1m_micro INTEGER NOT NULL DEFAULT 2000000,
                        output_price_per_1m_micro INTEGER NOT NULL DEFAULT 3000000,
                        spent_microcredits_total INTEGER NOT NULL DEFAULT 0,
                        input_tokens_total INTEGER NOT NULL DEFAULT 0,
                        output_tokens_total INTEGER NOT NULL DEFAULT 0,
                        request_count INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )''')
                    conn.execute('''CREATE TABLE IF NOT EXISTS billing_reservations(
                        id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL REFERENCES billing_accounts(tenant_id) ON DELETE CASCADE,
                        reserved_microcredits INTEGER NOT NULL,
                        reserved_tokens INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL
                    )''')
                    conn.execute('''CREATE TABLE IF NOT EXISTS topup_ledger(
                        id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL REFERENCES billing_accounts(tenant_id) ON DELETE CASCADE,
                        delta_microcredits INTEGER NOT NULL,
                        delta_tokens INTEGER NOT NULL DEFAULT 0,
                        note TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL
                    )''')
                    conn.execute('''CREATE TABLE IF NOT EXISTS usage_events(
                        id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL REFERENCES billing_accounts(tenant_id) ON DELETE CASCADE,
                        model TEXT NOT NULL,
                        prompt_tokens INTEGER NOT NULL,
                        completion_tokens INTEGER NOT NULL,
                        total_tokens INTEGER NOT NULL,
                        cost_microcredits INTEGER NOT NULL,
                        status_code INTEGER NOT NULL,
                        created_at TEXT NOT NULL
                    )''')
                    conn.execute('CREATE INDEX IF NOT EXISTS idx_usage_tenant_time ON usage_events(tenant_id, created_at)')
                    conn.execute('CREATE INDEX IF NOT EXISTS idx_res_tenant_exp ON billing_reservations(tenant_id, expires_at)')
                    self._init_v2_payment_tables(conn)
                    self._ensure_billing_extensions(conn)
                    conn.execute(f'PRAGMA user_version={BILLING_SCHEMA_VERSION}')
                elif uv == 1:
                    cols = {r[1] for r in conn.execute('PRAGMA table_info(billing_accounts)').fetchall()}
                    if 'instance_id' not in cols:
                        conn.execute("ALTER TABLE billing_accounts ADD COLUMN instance_id TEXT NOT NULL DEFAULT ''")
                    self._init_v2_payment_tables(conn)
                    self._ensure_billing_extensions(conn)
                    conn.execute(f'PRAGMA user_version={BILLING_SCHEMA_VERSION}')
                else:
                    # Idempotent additive upgrade for existing v2 databases (preserves user_version=2).
                    self._init_payment_review_tables(conn)
                    self._ensure_billing_extensions(conn)
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        if self.db_path.is_file():
            os.chmod(self.db_path, 0o600)

    def _compute_cost_micro(self, acct: sqlite3.Row, prompt_tokens: int, completion_tokens: int) -> int:
        in_cost = (max(0, int(prompt_tokens)) * int(acct['input_price_per_1m_micro']) + 999_999) // 1_000_000
        out_cost = (max(0, int(completion_tokens)) * int(acct['output_price_per_1m_micro']) + 999_999) // 1_000_000
        return in_cost + out_cost

    def _format_account(self, row: sqlite3.Row, *, active_reserved_micro: int = 0, today_tokens: int = 0, month_tokens: int = 0) -> dict[str, Any]:
        bal = int(row['balance_microcredits'])
        deficit = int(row['unsettled_deficit_microcredits']) if 'unsettled_deficit_microcredits' in row.keys() else 0
        return {
            'tenant_id': row['tenant_id'],
            'instance_id': row['instance_id'] if 'instance_id' in row.keys() else '',
            'status': row['status'],
            'currency': row['currency'],
            'balance_microcredits': bal,
            'balance': microcredits_to_amount(bal),
            'reserved_microcredits': active_reserved_micro,
            'available_balance': microcredits_to_amount(max(0, bal - active_reserved_micro - deficit)),
            'unsettled_deficit_microcredits': deficit,
            'unsettled_deficit': microcredits_to_amount(deficit),
            'token_quota_remaining': row['token_quota_remaining'],
            'daily_token_limit': row['daily_token_limit'],
            'rpm_limit': int(row['rpm_limit']),
            'expires_at': row['expires_at'],
            'input_price_per_1m': microcredits_to_amount(int(row['input_price_per_1m_micro'])),
            'output_price_per_1m': microcredits_to_amount(int(row['output_price_per_1m_micro'])),
            'spent_microcredits_total': int(row['spent_microcredits_total']),
            'spent_total': microcredits_to_amount(int(row['spent_microcredits_total'])),
            'input_tokens_total': int(row['input_tokens_total']),
            'output_tokens_total': int(row['output_tokens_total']),
            'total_tokens': int(row['input_tokens_total']) + int(row['output_tokens_total']),
            'today_tokens': today_tokens,
            'month_tokens': month_tokens,
            'request_count': int(row['request_count']),
            'updated_at': row['updated_at'],
        }

    def backfill_instance_ids(self, mapping: dict[str, str]) -> dict[str, Any]:
        """Fill missing `instance_id` on legacy v1 billing accounts without overwriting already bound ones."""
        if not isinstance(mapping, dict):
            raise BillingError('实例代次映射必须为对象')
        cleaned: dict[str, str] = {}
        for k, v in mapping.items():
            tid = validate_tenant_id(k)
            iid = validate_instance_id(v)
            if iid:
                cleaned[tid] = iid
        now_s = utc_now_iso(self.clock())
        updated: list[str] = []
        skipped: list[str] = []
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                for tid, iid in cleaned.items():
                    row = conn.execute('SELECT instance_id FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                    if row is None:
                        continue
                    cur = str(row['instance_id'] or '')
                    if cur == '':
                        conn.execute(
                            'UPDATE billing_accounts SET instance_id=?, updated_at=? WHERE tenant_id=?',
                            (iid, now_s, tid),
                        )
                        updated.append(tid)
                    elif cur != iid:
                        skipped.append(tid)
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return {'ok': True, 'updated': sorted(updated), 'skipped_mismatch': sorted(skipped)}

    def upsert_account(
        self,
        tenant_id: str,
        *,
        virtual_key: str,
        instance_id: str = '',
        grant_order_id: str | None = None,
        keep_existing_key: bool = False,
        currency: str = 'CNY',
        input_price_per_1m_micro: int = DEFAULT_INPUT_PRICE_PER_1M_MICRO,
        output_price_per_1m_micro: int = DEFAULT_OUTPUT_PRICE_PER_1M_MICRO,
        rpm_limit: int = DEFAULT_RPM_LIMIT,
        daily_token_limit: int | None = None,
        expires_at: str | None = None,
        initial_microcredits: int = 0,
        initial_tokens: int | None = None,
        note: str = '开户初始化',
    ) -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        eff_iid = validate_instance_id(instance_id)
        if not keep_existing_key:
            if not isinstance(virtual_key, str) or len(virtual_key) < 32 or not virtual_key.isascii() or any(c.isspace() for c in virtual_key):
                raise BillingError('虚拟密钥格式无效（至少 32 个非空白 ASCII 字符）')
        curr = validate_currency(currency)
        if type(rpm_limit) is not int or not 1 <= rpm_limit <= 600:
            raise BillingError('rpm_limit 必须为 1..600 的整数')
        if daily_token_limit is not None and (type(daily_token_limit) is not int or daily_token_limit <= 0):
            raise BillingError('daily_token_limit 必须为正整数')
        if input_price_per_1m_micro < 0 or output_price_per_1m_micro < 0:
            raise BillingError('单价不能为负数')
        if initial_microcredits < 0:
            raise BillingError('初始充值金额不能为负数')
        if initial_tokens is not None and (type(initial_tokens) is not int or initial_tokens < 0):
            raise BillingError('初始 Token 额度不能为负数')
        exp_iso = utc_now_iso(parse_utc_iso(expires_at)) if expires_at else None
        key_hash = sha256_text(virtual_key) if virtual_key else ''
        now_s = utc_now_iso(self.clock())
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                existing = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if grant_order_id:
                    grant = conn.execute('SELECT tenant_id, instance_id, grant_type FROM entitlement_grants WHERE order_id=?',
                                         (grant_order_id,)).fetchone()
                    if grant is not None:
                        if (existing is None or existing['status'] != 'active' or existing['instance_id'] != eff_iid
                                or tuple(grant) != (tid, eff_iid, 'new_tenant_initial')):
                            raise BillingError('初始赠额已登记且账户状态或实例归属已变更')
                        # The original upsert may have committed before the host published billing.key.
                        if key_hash and not keep_existing_key:
                            conn.execute('UPDATE billing_accounts SET virtual_key_hash=? WHERE tenant_id=?', (key_hash, tid))
                            existing = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                        conn.execute('COMMIT')
                        return self._format_account(existing)
                if existing is None:
                    if not key_hash:
                        raise BillingError('新开户必须提供有效的虚拟密钥')
                    init_bal = initial_microcredits
                    init_tok = initial_tokens
                    conn.execute(
                        '''INSERT INTO billing_accounts(
                            tenant_id, instance_id, virtual_key_hash, status, currency, balance_microcredits,
                            token_quota_remaining, daily_token_limit, rpm_limit, expires_at,
                            input_price_per_1m_micro, output_price_per_1m_micro, created_at, updated_at
                        ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                        (
                            tid, eff_iid, key_hash, curr, init_bal,
                            init_tok, daily_token_limit, rpm_limit, exp_iso,
                            input_price_per_1m_micro, output_price_per_1m_micro, now_s, now_s,
                        ),
                    )
                    if init_bal > 0 or (init_tok is not None and init_tok > 0):
                        conn.execute(
                            'INSERT INTO topup_ledger(id, tenant_id, delta_microcredits, delta_tokens, note, created_at) VALUES (?,?,?,?,?,?)',
                            (secrets.token_hex(12), tid, init_bal, int(init_tok or 0), note[:200], now_s),
                        )
                    if grant_order_id:
                        conn.execute(
                            '''INSERT INTO entitlement_grants(
                                order_id, tenant_id, instance_id, grant_type,
                                delta_microcredits, delta_tokens, extend_days, granted_at
                            ) VALUES (?, ?, ?, 'new_tenant_initial', ?, ?, 0, ?)''',
                            (grant_order_id, tid, eff_iid, init_bal, int(init_tok or 0), now_s),
                        )
                else:
                    existing_iid = str(existing['instance_id'] or '')
                    if eff_iid and existing_iid and not hmac.compare_digest(existing_iid, eff_iid):
                        raise BillingError(f'租户 {tid} 已绑定不同实例代次，拒绝覆盖开户')
                    final_iid = existing_iid or eff_iid
                    final_key_hash = existing['virtual_key_hash'] if keep_existing_key else key_hash
                    if not final_key_hash:
                        raise BillingError('缺少有效的虚拟密钥')
                    conn.execute(
                        '''UPDATE billing_accounts
                           SET instance_id=?, virtual_key_hash=?, status='active', currency=?,
                               input_price_per_1m_micro=?, output_price_per_1m_micro=?,
                               rpm_limit=?, daily_token_limit=COALESCE(?, daily_token_limit),
                               expires_at=COALESCE(?, expires_at), updated_at=?
                           WHERE tenant_id=?''',
                        (
                            final_iid, final_key_hash, curr, input_price_per_1m_micro, output_price_per_1m_micro,
                            rpm_limit, daily_token_limit, exp_iso, now_s, tid,
                        ),
                    )
                    if initial_microcredits > 0 or (initial_tokens is not None and initial_tokens > 0):
                        self._apply_topup_conn(
                            conn, tid, delta_microcredits=initial_microcredits,
                            delta_tokens=int(initial_tokens or 0), note=note,
                        )
                    if grant_order_id:
                        conn.execute(
                            '''INSERT INTO entitlement_grants(
                                order_id, tenant_id, instance_id, grant_type,
                                delta_microcredits, delta_tokens, extend_days, granted_at
                            ) VALUES (?, ?, ?, 'new_tenant_initial', ?, ?, 0, ?)''',
                            (grant_order_id, tid, final_iid, initial_microcredits, int(initial_tokens or 0), now_s),
                        )
                row = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_account(row)
            except sqlite3.IntegrityError as exc:
                conn.execute('ROLLBACK')
                raise BillingError('虚拟密钥哈希或订单入账键与现有记录冲突') from exc
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def _apply_topup_conn(
        self,
        conn: sqlite3.Connection,
        tenant_id: str,
        *,
        delta_microcredits: int = 0,
        delta_tokens: int = 0,
        extend_days: int | None = None,
        upgrade_daily_token_limit: int | None = None,
        upgrade_rpm_limit: int | None = None,
        note: str = '',
        expected_instance_id: str | None = None,
        require_active: bool = False,
        preserve_unlimited: bool = False,
        grant_order_id: str | None = None,
        grant_type: str = 'topup',
        now_dt: datetime | None = None,
    ) -> sqlite3.Row:
        """Apply balance/token/expiry topup (and optional monotonic limit upgrades) inside BEGIN IMMEDIATE."""
        tid = validate_tenant_id(tenant_id)
        if type(delta_microcredits) is not int or delta_microcredits < 0:
            raise BillingError('充值金额不能为负数')
        if type(delta_tokens) is not int or delta_tokens < 0:
            raise BillingError('充值 Token 数不能为负数')
        if extend_days is not None and (type(extend_days) is not int or not 1 <= extend_days <= 3650):
            raise BillingError('续期天数必须为 1..3650 之间的整数')
        if upgrade_daily_token_limit is not None and (type(upgrade_daily_token_limit) is not int or upgrade_daily_token_limit <= 0):
            raise BillingError('upgrade_daily_token_limit 必须为正整数')
        if upgrade_rpm_limit is not None and (type(upgrade_rpm_limit) is not int or not 1 <= upgrade_rpm_limit <= 600):
            raise BillingError('upgrade_rpm_limit 必须为 1..600 的整数')
        if delta_microcredits == 0 and delta_tokens == 0 and extend_days is None:
            raise BillingError('请至少指定充值金额、Token 额度或续期天数之一')
        eff_now = self.clock() if now_dt is None else now_dt
        now_s = utc_now_iso(eff_now)
        row = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
        if row is None:
            raise BillingError(f'租户 {tid} 尚未开通计费账户')
        if require_active and row['status'] != 'active':
            raise BillingError(f'租户 {tid} 计费账户当前非活跃状态（{row["status"]}）')
        if expected_instance_id is not None:
            cur_iid = str(row['instance_id'] or '')
            if not cur_iid or not hmac.compare_digest(cur_iid, expected_instance_id):
                raise BillingError(f'租户 {tid} 实例代次不匹配，拒绝入账')
        if grant_order_id:
            if conn.execute('SELECT 1 FROM entitlement_grants WHERE order_id=?', (grant_order_id,)).fetchone() is not None:
                return row
        cur_deficit = int(row['unsettled_deficit_microcredits']) if 'unsettled_deficit_microcredits' in row.keys() else 0
        offset = min(cur_deficit, delta_microcredits)
        new_deficit = cur_deficit - offset
        new_bal = int(row['balance_microcredits']) + (delta_microcredits - offset)
        new_q = row['token_quota_remaining']
        applied_tokens = 0
        if delta_tokens > 0:
            if preserve_unlimited and new_q is None:
                # Preserve unlimited token mode instead of downgrading NULL to a finite pack.
                applied_tokens = 0
            else:
                new_q = int(new_q or 0) + delta_tokens
                applied_tokens = delta_tokens
        new_exp = row['expires_at']
        applied_days = 0
        if extend_days is not None:
            if preserve_unlimited and new_exp is None:
                # Preserve permanent validity instead of turning NULL into a finite expiry.
                applied_days = 0
            else:
                cur_exp = parse_utc_iso(new_exp)
                base_dt = cur_exp if (cur_exp is not None and cur_exp > eff_now) else eff_now
                new_exp = utc_now_iso(base_dt + timedelta(days=extend_days))
                applied_days = extend_days
        # Monotonic upgrade on renewal plans: never downgrade an existing higher or unlimited quota.
        new_daily = row['daily_token_limit']
        if upgrade_daily_token_limit is not None and new_daily is not None:
            new_daily = max(int(new_daily), int(upgrade_daily_token_limit))
        new_rpm = int(row['rpm_limit'])
        if upgrade_rpm_limit is not None:
            new_rpm = max(new_rpm, int(upgrade_rpm_limit))
        conn.execute(
            '''UPDATE billing_accounts
               SET balance_microcredits=?, unsettled_deficit_microcredits=?,
                   token_quota_remaining=?, expires_at=?,
                   daily_token_limit=?, rpm_limit=?, updated_at=?
               WHERE tenant_id=?''',
            (new_bal, new_deficit, new_q, new_exp, new_daily, new_rpm, now_s, tid),
        )
        conn.execute(
            'INSERT INTO topup_ledger(id, tenant_id, delta_microcredits, delta_tokens, note, created_at) VALUES (?,?,?,?,?,?)',
            (secrets.token_hex(12), tid, delta_microcredits, applied_tokens, str(note or '')[:200], now_s),
        )
        if grant_order_id:
            conn.execute(
                '''INSERT INTO entitlement_grants(
                    order_id, tenant_id, instance_id, grant_type,
                    delta_microcredits, delta_tokens, extend_days, granted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                (
                    grant_order_id,
                    tid,
                    str(row['instance_id'] or ''),
                    grant_type,
                    delta_microcredits,
                    applied_tokens,
                    applied_days,
                    now_s,
                ),
            )
        return conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()

    def topup(
        self,
        tenant_id: str,
        *,
        delta_microcredits: int = 0,
        delta_tokens: int = 0,
        extend_days: int | None = None,
        note: str = '',
    ) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                updated = self._apply_topup_conn(
                    conn,
                    tenant_id,
                    delta_microcredits=delta_microcredits,
                    delta_tokens=delta_tokens,
                    extend_days=extend_days,
                    note=note,
                )
                conn.execute('COMMIT')
                return self._format_account(updated)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def set_plan(
        self,
        tenant_id: str,
        *,
        daily_token_limit: int | None = None,
        clear_daily_limit: bool = False,
        rpm_limit: int | None = None,
        expires_at: str | None = None,
        clear_expires: bool = False,
        input_price_per_1m_micro: int | None = None,
        output_price_per_1m_micro: int | None = None,
        clear_token_quota: bool = False,
    ) -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        now_s = utc_now_iso(self.clock())
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if row is None:
                    raise BillingError(f'租户 {tid} 尚未开通计费账户')
                eff_daily = None if clear_daily_limit else (daily_token_limit if daily_token_limit is not None else row['daily_token_limit'])
                if eff_daily is not None and (type(eff_daily) is not int or eff_daily <= 0):
                    raise BillingError('daily_token_limit 必须为正整数')
                eff_rpm = int(rpm_limit) if rpm_limit is not None else int(row['rpm_limit'])
                if not 1 <= eff_rpm <= 600:
                    raise BillingError('rpm_limit 必须为 1..600 的整数')
                eff_exp = None if clear_expires else (utc_now_iso(parse_utc_iso(expires_at)) if expires_at is not None else row['expires_at'])
                eff_in = int(input_price_per_1m_micro) if input_price_per_1m_micro is not None else int(row['input_price_per_1m_micro'])
                eff_out = int(output_price_per_1m_micro) if output_price_per_1m_micro is not None else int(row['output_price_per_1m_micro'])
                if eff_in < 0 or eff_out < 0:
                    raise BillingError('单价不能为负数')
                eff_q = None if clear_token_quota else row['token_quota_remaining']
                conn.execute(
                    '''UPDATE billing_accounts
                       SET daily_token_limit=?, rpm_limit=?, expires_at=?,
                           input_price_per_1m_micro=?, output_price_per_1m_micro=?,
                           token_quota_remaining=?, updated_at=?
                       WHERE tenant_id=?''',
                    (eff_daily, eff_rpm, eff_exp, eff_in, eff_out, eff_q, now_s, tid),
                )
                updated = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_account(updated)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def set_status(self, tenant_id: str, status: str) -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        if status not in ('active', 'frozen'):
            raise BillingError(f'无效账户状态：{status!r}')
        now_s = utc_now_iso(self.clock())
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if row is None:
                    raise BillingError(f'租户 {tid} 尚未开通计费账户')
                conn.execute('UPDATE billing_accounts SET status=?, updated_at=? WHERE tenant_id=?', (status, now_s, tid))
                if status == 'frozen':
                    conn.execute(
                        "UPDATE order_wechat_bind_grants SET revoked_at=?, updated_at=? WHERE tenant_id=? AND revoked_at=''",
                        (now_s, now_s, tid),
                    )
                    conn.execute(
                        "UPDATE wechat_bind_sessions "
                        "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                        "    worker_id='', lease_until='', error_code='account_frozen', error_message='计费账户已冻结，微信绑定已取消', updated_at=? "
                        "WHERE tenant_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                        (now_s, tid),
                    )
                    conn.execute(
                        "UPDATE tenant_auth_hashes SET bind_auth_gen=bind_auth_gen+1, updated_at=? WHERE tenant_id=?",
                        (now_s, tid),
                    )
                updated = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_account(updated)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def rotate_virtual_key(self, tenant_id: str, new_virtual_key: str) -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        if not isinstance(new_virtual_key, str) or len(new_virtual_key) < 32 or not new_virtual_key.isascii() or any(c.isspace() for c in new_virtual_key):
            raise BillingError('新虚拟密钥格式无效')
        now_s = utc_now_iso(self.clock())
        new_hash = sha256_text(new_virtual_key)
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if row is None:
                    raise BillingError(f'租户 {tid} 尚未开通计费账户')
                conn.execute(
                    'UPDATE billing_accounts SET virtual_key_hash=?, updated_at=? WHERE tenant_id=?',
                    (new_hash, now_s, tid),
                )
                updated = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_account(updated)
            except sqlite3.IntegrityError as exc:
                conn.execute('ROLLBACK')
                raise BillingError('虚拟密钥哈希冲突') from exc
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    @staticmethod
    def _reap_expired_reservations_conn(conn: sqlite3.Connection, now: datetime) -> None:
        conn.execute('DELETE FROM billing_reservations WHERE expires_at <= ?', (utc_now_iso(now),))
        # Use the actual settlement/release time for late responses. Bound both
        # indexed sweeps so a backlog cannot monopolize the SQLite writer.
        cutoff = utc_now_iso(now - RECEIPT_RETENTION)
        conn.execute(
            '''DELETE FROM billing_request_receipts WHERE rowid IN (
                SELECT rowid FROM billing_request_receipts
                WHERE status IN ('settled','released') AND settled_at > '' AND settled_at < ?
                ORDER BY settled_at LIMIT ?
            )''', (cutoff, RECEIPT_REAP_BATCH),
        )
        conn.execute(
            '''DELETE FROM billing_request_receipts WHERE rowid IN (
                SELECT rowid FROM billing_request_receipts
                WHERE status='reserved' AND expires_at < ? AND NOT EXISTS (
                    SELECT 1 FROM billing_reservations WHERE id=billing_request_receipts.reservation_id
                )
                ORDER BY expires_at LIMIT ?
            )''', (cutoff, RECEIPT_REAP_BATCH),
        )

    def reserve_for_request(
        self,
        bearer_key: str,
        *,
        estimated_prompt_tokens: int,
        reserve_output_tokens: int = 1024,
        reserve_ttl_s: int = DEFAULT_RESERVE_TTL_SECONDS,
    ) -> tuple[str, dict[str, Any]]:
        """Atomically authenticate virtual key, enforce freeze/expiry/RPM/daily/quota/balance, and reserve budget."""
        if not isinstance(bearer_key, str) or len(bearer_key) < 32 or not bearer_key.isascii():
            raise QuotaDeniedError('无效的计费访问密钥', status=401, code='invalid_api_key')
        key_hash = sha256_text(bearer_key)
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        exp_res_s = utc_now_iso(now_dt + timedelta(seconds=max(10, int(reserve_ttl_s))))
        one_min_ago = utc_now_iso(now_dt - timedelta(seconds=60))
        day_start = now_dt.strftime('%Y-%m-%dT00:00:00+00:00')

        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                # Reap expired reservations first so crashed requests never permanently lock balance.
                self._reap_expired_reservations_conn(conn, now_dt)
                acct = conn.execute('SELECT * FROM billing_accounts WHERE virtual_key_hash=?', (key_hash,)).fetchone()
                if acct is None or not hmac.compare_digest(acct['virtual_key_hash'], key_hash):
                    raise QuotaDeniedError('计费虚拟密钥无效或已被吊销', status=401, code='invalid_api_key')
                tid = acct['tenant_id']
                if acct['status'] != 'active':
                    raise QuotaDeniedError('当前账号已暂停计费服务，请联系管理员恢复。', status=402, code='account_frozen')
                exp_dt = parse_utc_iso(acct['expires_at'])
                if exp_dt is not None and now_dt >= exp_dt:
                    raise QuotaDeniedError('当前套餐已到期，请联系管理员续费。', status=402, code='subscription_expired')

                # RPM sliding window check (events in last 60s + active inflight reservations).
                rpm_limit = int(acct['rpm_limit'])
                recent_events = int(conn.execute(
                    'SELECT COUNT(*) FROM usage_events WHERE tenant_id=? AND created_at >= ?',
                    (tid, one_min_ago),
                ).fetchone()[0])
                active_res_rows = conn.execute(
                    'SELECT COUNT(*), COALESCE(SUM(reserved_microcredits), 0), COALESCE(SUM(reserved_tokens), 0) '
                    'FROM billing_reservations WHERE tenant_id=?',
                    (tid,),
                ).fetchone()
                active_count = int(active_res_rows[0])
                reserved_micro = int(active_res_rows[1])
                reserved_tokens = int(active_res_rows[2])
                if recent_events + active_count >= rpm_limit:
                    raise QuotaDeniedError('请求过于频繁，请稍后再试。', status=429, code='rate_limit_exceeded')

                # Daily token limit check (if configured).
                est_total_tokens = max(1, int(estimated_prompt_tokens) + max(0, int(reserve_output_tokens)))
                daily_limit = acct['daily_token_limit']
                if daily_limit is not None:
                    today_used = int(conn.execute(
                        'SELECT COALESCE(SUM(total_tokens), 0) FROM usage_events WHERE tenant_id=? AND created_at >= ?',
                        (tid, day_start),
                    ).fetchone()[0])
                    if today_used + reserved_tokens + est_total_tokens > int(daily_limit):
                        raise QuotaDeniedError('今日可用额度已达上限，请明天再试或联系管理员调整限额。', status=402, code='daily_limit_reached')

                # Token pack quota check (if configured).
                tok_quota = acct['token_quota_remaining']
                tok_reserve = est_total_tokens
                if tok_quota is not None:
                    avail_tokens = int(tok_quota) - reserved_tokens
                    if avail_tokens < est_total_tokens:
                        raise QuotaDeniedError('可用 Token 额度已用完，请联系管理员充值续费。', status=402, code='insufficient_quota')

                # Balance microcredits check (skip only when both prices are 0 and token quota is used alone).
                price_in = int(acct['input_price_per_1m_micro'])
                price_out = int(acct['output_price_per_1m_micro'])
                bal = int(acct['balance_microcredits'])
                deficit = int(acct['unsettled_deficit_microcredits']) if 'unsettled_deficit_microcredits' in acct.keys() else 0
                avail_micro = bal - reserved_micro - deficit
                micro_reserve = 0
                if price_in > 0 or price_out > 0:
                    if deficit > 0:
                        raise QuotaDeniedError('模型余额不足（存在待结算欠费），请充值续费。', status=402, code='insufficient_quota')
                    est_cost = self._compute_cost_micro(acct, estimated_prompt_tokens, reserve_output_tokens)
                    needed_min = max(est_cost, DEFAULT_MIN_RESERVE_MICRO)
                    if avail_micro < needed_min:
                        raise QuotaDeniedError('模型余额不足，请联系管理员充值续费。', status=402, code='insufficient_quota')
                    micro_reserve = needed_min

                res_id = secrets.token_hex(12)
                conn.execute(
                    '''INSERT INTO billing_reservations(id, tenant_id, reserved_microcredits, reserved_tokens, created_at, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?)''',
                    (res_id, tid, micro_reserve, tok_reserve, now_s, exp_res_s),
                )
                conn.execute(
                    '''INSERT INTO billing_request_receipts(
                        reservation_id, tenant_id, instance_id,
                        input_price_per_1m_micro, output_price_per_1m_micro,
                        status, reserved_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, 'reserved', ?, ?)''',
                    (res_id, tid, str(acct['instance_id'] or ''), price_in, price_out, now_s, exp_res_s),
                )
                conn.execute('COMMIT')
                return res_id, {
                    'tenant_id': tid,
                    'instance_id': str(acct['instance_id'] or ''),
                    'reserved_microcredits': micro_reserve,
                    'reserved_tokens': tok_reserve,
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def settle_reservation(
        self,
        reservation_id: str,
        *,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        status_code: int = 200,
    ) -> dict[str, Any]:
        """Atomically settle exact integer cost & tokens once per reservation, even if TTL reaped the hold."""
        pt = max(0, int(prompt_tokens))
        ct = max(0, int(completion_tokens))
        tt = pt + ct
        now_s = utc_now_iso(self.clock())
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                receipt = conn.execute(
                    'SELECT * FROM billing_request_receipts WHERE reservation_id=?', (reservation_id,)
                ).fetchone()
                res_row = conn.execute('SELECT * FROM billing_reservations WHERE id=?', (reservation_id,)).fetchone()
                conn.execute('DELETE FROM billing_reservations WHERE id=?', (reservation_id,))

                if receipt is not None and receipt['status'] == 'settled':
                    # Idempotent duplicate settle call: never double-charge or double-record!
                    existing_ev = conn.execute(
                        'SELECT * FROM usage_events WHERE reservation_id=? OR id=?',
                        (reservation_id, receipt['usage_event_id']),
                    ).fetchone()
                    acct_cur = conn.execute(
                        'SELECT instance_id, balance_microcredits FROM billing_accounts WHERE tenant_id=?',
                        (receipt['tenant_id'],),
                    ).fetchone()
                    conn.execute('COMMIT')
                    if acct_cur is None or acct_cur['instance_id'] != receipt['instance_id']:
                        return {'settled': False, 'reason': 'instance_mismatch'}
                    if existing_ev is None:
                        return {'settled': False, 'reason': 'usage_event_missing'}
                    return {
                        'settled': True,
                        'already_settled': True,
                        'tenant_id': receipt['tenant_id'],
                        'cost_microcredits': int(existing_ev['cost_microcredits']),
                        'balance_microcredits': int(acct_cur['balance_microcredits']),
                        'deficit_added_microcredits': 0,
                        'total_tokens': int(existing_ev['total_tokens']),
                    }

                if receipt is not None:
                    if receipt['status'] == 'released':
                        conn.execute('COMMIT')
                        return {'settled': False, 'reason': 'reservation_already_released'}
                    tid = receipt['tenant_id']
                    expected_iid = str(receipt['instance_id'] or '')
                    price_in = int(receipt['input_price_per_1m_micro'])
                    price_out = int(receipt['output_price_per_1m_micro'])
                elif res_row is not None:
                    tid = res_row['tenant_id']
                    expected_iid = ''
                    price_in = None
                    price_out = None
                else:
                    conn.execute('COMMIT')
                    return {'settled': False, 'reason': 'reservation_not_found'}

                acct = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if acct is None:
                    if receipt is not None:
                        conn.execute(
                            "UPDATE billing_request_receipts SET status='released', settled_at=? WHERE reservation_id=?",
                            (now_s, reservation_id),
                        )
                    conn.execute('COMMIT')
                    return {'settled': False, 'reason': 'account_not_found'}

                cur_iid = str(acct['instance_id'] or '')
                if (expected_iid or cur_iid) and not hmac.compare_digest(expected_iid, cur_iid):
                    # Late response from a retired/purged instance MUST NEVER bill a newly created tenant instance.
                    if receipt is not None:
                        conn.execute(
                            "UPDATE billing_request_receipts SET status='released', settled_at=? WHERE reservation_id=?",
                            (now_s, reservation_id),
                        )
                    conn.execute('COMMIT')
                    return {'settled': False, 'reason': 'instance_mismatch'}

                in_rate = int(acct['input_price_per_1m_micro']) if price_in is None else price_in
                out_rate = int(acct['output_price_per_1m_micro']) if price_out is None else price_out
                cost_micro = (
                    (pt * in_rate + 999_999) // 1_000_000
                    + (ct * out_rate + 999_999) // 1_000_000
                )
                cur_bal = int(acct['balance_microcredits'])
                if cur_bal >= cost_micro:
                    new_bal = cur_bal - cost_micro
                    add_deficit = 0
                else:
                    new_bal = 0
                    add_deficit = cost_micro - cur_bal
                new_q = acct['token_quota_remaining']
                if new_q is not None:
                    new_q = max(0, int(new_q) - tt)
                conn.execute(
                    '''UPDATE billing_accounts
                       SET balance_microcredits=?,
                           unsettled_deficit_microcredits=unsettled_deficit_microcredits + ?,
                           token_quota_remaining=?,
                           spent_microcredits_total=spent_microcredits_total + ?,
                           input_tokens_total=input_tokens_total + ?,
                           output_tokens_total=output_tokens_total + ?,
                           request_count=request_count + 1,
                           updated_at=?
                       WHERE tenant_id=?''',
                    (new_bal, add_deficit, new_q, cost_micro, pt, ct, now_s, tid),
                )
                event_id = secrets.token_hex(12)
                conn.execute(
                    '''INSERT INTO usage_events(
                        id, tenant_id, model, prompt_tokens, completion_tokens, total_tokens,
                        cost_microcredits, status_code, created_at, reservation_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (event_id, tid, str(model)[:160], pt, ct, tt, cost_micro, int(status_code), now_s, reservation_id),
                )
                if receipt is not None:
                    conn.execute(
                        "UPDATE billing_request_receipts SET status='settled', settled_at=?, usage_event_id=? WHERE reservation_id=?",
                        (now_s, event_id, reservation_id),
                    )
                conn.execute('COMMIT')
                return {
                    'settled': True,
                    'already_settled': False,
                    'tenant_id': tid,
                    'cost_microcredits': cost_micro,
                    'balance_microcredits': new_bal,
                    'deficit_added_microcredits': add_deficit,
                    'total_tokens': tt,
                    'usage_event_id': event_id,
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def release_reservation(self, reservation_id: str) -> None:
        """Release reservation with ZERO charge when upstream fails or times out."""
        now_s = utc_now_iso(self.clock())
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                conn.execute('DELETE FROM billing_reservations WHERE id=?', (reservation_id,))
                conn.execute(
                    "UPDATE billing_request_receipts SET status='released', settled_at=? "
                    "WHERE reservation_id=? AND status='reserved'",
                    (now_s, reservation_id),
                )
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def check_account_access(self, bearer_key: str, *, require_active: bool = True) -> dict[str, Any]:
        """Authenticate virtual key and verify account status/expiry/quota/balance including active reservations."""
        if not isinstance(bearer_key, str) or len(bearer_key) < 32 or not bearer_key.isascii():
            raise QuotaDeniedError('无效的计费访问密钥', status=401, code='invalid_api_key')
        key_hash = sha256_text(bearer_key)
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        day_start = now_dt.strftime('%Y-%m-%dT00:00:00+00:00')
        month_start = now_dt.strftime('%Y-%m-01T00:00:00+00:00')
        with self._lock, closing(self._connect()) as conn:
            # The portal or another gateway can settle a hold between these reads.
            conn.execute('BEGIN')
            acct = conn.execute('SELECT * FROM billing_accounts WHERE virtual_key_hash=?', (key_hash,)).fetchone()
            if acct is None or not hmac.compare_digest(acct['virtual_key_hash'], key_hash):
                raise QuotaDeniedError('计费虚拟密钥无效或已被吊销', status=401, code='invalid_api_key')
            tid = acct['tenant_id']
            res_row = conn.execute(
                'SELECT COALESCE(SUM(reserved_microcredits), 0), COALESCE(SUM(reserved_tokens), 0) '
                'FROM billing_reservations WHERE tenant_id=? AND expires_at > ?',
                (tid, now_s),
            ).fetchone()
            res_m = int(res_row[0])
            res_tok = int(res_row[1])
            today_tok = int(conn.execute(
                'SELECT COALESCE(SUM(total_tokens), 0) FROM usage_events WHERE tenant_id=? AND created_at >= ?',
                (tid, day_start),
            ).fetchone()[0])
            month_tok = int(conn.execute(
                'SELECT COALESCE(SUM(total_tokens), 0) FROM usage_events WHERE tenant_id=? AND created_at >= ?',
                (tid, month_start),
            ).fetchone()[0])

        deficit = int(acct['unsettled_deficit_microcredits']) if 'unsettled_deficit_microcredits' in acct.keys() else 0
        deny_code = ''
        deny_msg = ''
        if acct['status'] != 'active':
            deny_code, deny_msg = 'account_frozen', '当前账号已暂停计费服务，请联系管理员恢复。'
        elif acct['expires_at']:
            exp_dt = parse_utc_iso(acct['expires_at'])
            if now_dt >= exp_dt:
                deny_code, deny_msg = 'subscription_expired', '账号套餐已到期，请联系管理员续费。'
        if not deny_code and acct['daily_token_limit'] is not None and (today_tok + res_tok) >= int(acct['daily_token_limit']):
            deny_code, deny_msg = 'daily_limit_reached', '今日可用额度已达上限，请明天再试或联系管理员调整限额。'
        if not deny_code and acct['token_quota_remaining'] is not None and (int(acct['token_quota_remaining']) - res_tok) <= 0:
            deny_code, deny_msg = 'insufficient_quota', '可用 Token 额度已用完，请联系管理员充值续费。'
        if not deny_code and (int(acct['input_price_per_1m_micro']) > 0 or int(acct['output_price_per_1m_micro']) > 0):
            if deficit > 0 or int(acct['balance_microcredits']) - res_m - deficit < DEFAULT_MIN_RESERVE_MICRO:
                deny_code, deny_msg = 'insufficient_quota', '模型余额不足，请联系管理员充值续费。'

        if deny_code and require_active:
            raise QuotaDeniedError(deny_msg, status=402, code=deny_code)

        formatted = self._format_account(acct, active_reserved_micro=res_m, today_tokens=today_tok, month_tokens=month_tok)
        return {
            'ok': True,
            'tenant_id': tid,
            'allowed': not bool(deny_code),
            'status': formatted['status'],
            'currency': formatted['currency'],
            'balance': formatted['balance'],
            'available_balance': formatted['available_balance'],
            'unsettled_deficit': formatted['unsettled_deficit'],
            'token_quota_remaining': formatted['token_quota_remaining'],
            'daily_token_limit': formatted['daily_token_limit'],
            'today_tokens': formatted['today_tokens'],
            'reserved_tokens': res_tok,
            'month_tokens': formatted['month_tokens'],
            'expires_at': formatted['expires_at'],
            'spent_total': formatted['spent_total'],
            'total_tokens': formatted['total_tokens'],
            'request_count': formatted['request_count'],
            'deny_code': deny_code or None,
            'deny_message': deny_msg or None,
        }

    def usage_report(self, tenant_id: str | None = None) -> dict[str, Any]:
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        day_start = now_dt.strftime('%Y-%m-%dT00:00:00+00:00')
        month_start = now_dt.strftime('%Y-%m-01T00:00:00+00:00')
        with self._lock, closing(self._connect()) as conn:
            conn.execute('BEGIN')
            if tenant_id is not None:
                tid = validate_tenant_id(tenant_id)
                rows = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchall()
                if not rows:
                    raise BillingError(f'租户 {tid} 尚未开通计费账户')
            else:
                rows = conn.execute('SELECT * FROM billing_accounts ORDER BY tenant_id').fetchall()
            accounts = []
            for row in rows:
                tid = row['tenant_id']
                res_m = int(conn.execute(
                    'SELECT COALESCE(SUM(reserved_microcredits), 0) FROM billing_reservations WHERE tenant_id=? AND expires_at > ?',
                    (tid, now_s),
                ).fetchone()[0])
                today_tok = int(conn.execute(
                    'SELECT COALESCE(SUM(total_tokens), 0) FROM usage_events WHERE tenant_id=? AND created_at >= ?',
                    (tid, day_start),
                ).fetchone()[0])
                month_tok = int(conn.execute(
                    'SELECT COALESCE(SUM(total_tokens), 0) FROM usage_events WHERE tenant_id=? AND created_at >= ?',
                    (tid, month_start),
                ).fetchone()[0])
                topups = [
                    {
                        'amount': microcredits_to_amount(int(r['delta_microcredits'])),
                        'tokens': int(r['delta_tokens']),
                        'note': r['note'],
                        'created_at': r['created_at'],
                    }
                    for r in conn.execute(
                        'SELECT delta_microcredits, delta_tokens, note, created_at FROM topup_ledger WHERE tenant_id=? ORDER BY created_at DESC LIMIT 10',
                        (tid,),
                    ).fetchall()
                ]
                item = self._format_account(row, active_reserved_micro=res_m, today_tokens=today_tok, month_tokens=month_tok)
                item['recent_topups'] = topups
                accounts.append(item)
            return {'accounts': accounts, 'generated_at': now_s}


def _estimate_prompt_tokens(messages: Any) -> int:
    if not isinstance(messages, list):
        return 64
    total_chars = 0
    for msg in messages:
        if isinstance(msg, dict):
            content = msg.get('content')
            if isinstance(content, str):
                total_chars += len(content)
            elif isinstance(content, list):
                for part in content:
                    if isinstance(part, dict) and isinstance(part.get('text'), str):
                        total_chars += len(part['text'])
    # Conservative token estimate (~1.5 chars per token for CJK/mixed text).
    return max(32, int(math.ceil(total_chars / 1.5)) + 32)


def _extract_usage_tokens(resp_doc: dict[str, Any], *, fallback_prompt_tokens: int) -> tuple[int, int]:
    usage = resp_doc.get('usage')
    if isinstance(usage, dict):
        pt = usage.get('prompt_tokens')
        ct = usage.get('completion_tokens')
        if type(pt) is int and pt >= 0 and type(ct) is int and ct >= 0:
            return pt, ct
    # Conservative fallback if upstream omits usage block.
    out_chars = 0
    choices = resp_doc.get('choices')
    if isinstance(choices, list):
        for ch in choices:
            if isinstance(ch, dict):
                msg = ch.get('message')
                if isinstance(msg, dict) and isinstance(msg.get('content'), str):
                    out_chars += len(msg['content'])
    return fallback_prompt_tokens, max(16, int(math.ceil(out_chars / 1.5)))


class BillingGatewayApp:
    """OpenAI-compatible managed billing reverse proxy core."""

    def __init__(
        self,
        billing_dir: Path,
        *,
        upstream_dir: Path | None = None,
        allow_loopback_upstream: bool = False,
        upstream_timeout: float = DEFAULT_UPSTREAM_TIMEOUT,
        upstream_total_deadline: float = DEFAULT_UPSTREAM_TOTAL_DEADLINE,
        reserve_ttl_seconds: int = DEFAULT_RESERVE_TTL_SECONDS,
        max_inflight_per_tenant: int = DEFAULT_MAX_INFLIGHT_PER_TENANT,
        clock=utc_now,
        upstream_transport=None,
    ):
        self.billing_dir = Path(billing_dir).expanduser().resolve()
        self.upstream_dir = resolve_upstream_dir(self.billing_dir, upstream_dir)
        self.allow_loopback_upstream = bool(allow_loopback_upstream)
        self.upstream_timeout = float(upstream_timeout)
        self.reserve_ttl_seconds = max(15, int(reserve_ttl_seconds))
        self.upstream_total_deadline = min(
            max(1.0, float(upstream_total_deadline)),
            max(5.0, float(self.reserve_ttl_seconds) - 5.0),
        )
        self.store = BillingStore(self.billing_dir, clock=clock)
        self.upstream = load_upstream_config(
            self.billing_dir,
            upstream_dir=self.upstream_dir,
            allow_loopback_http=self.allow_loopback_upstream,
        )
        self.upstream_transport = upstream_transport
        self._tenant_limiter = KeyedConcurrencyLimiter(
            max_per_key=max(1, int(max_inflight_per_tenant)),
            max_global=DEFAULT_MAX_GATEWAY_CONNECTIONS,
        )

    def readiness_check(self) -> tuple[bool, dict[str, Any]]:
        """Verify billing SQLite ledger & upstream config without calling upstream LLM."""
        try:
            with self.store._lock, closing(self.store._connect()) as conn:
                conn.execute('SELECT 1 FROM billing_accounts LIMIT 1').fetchone()
            if not self.upstream.get('model') or not self.upstream.get('base_url'):
                raise BillingError('upstream_incomplete')
            return True, {
                'ok': True,
                'service': 'billing-gateway',
                'upstream_configured': True,
                'model': self.upstream['model'],
            }
        except Exception as exc:
            return False, {
                'ok': False,
                'service': 'billing-gateway',
                'upstream_configured': bool(self.upstream.get('model')),
                'error': str(exc)[:120],
            }

    def _call_upstream(self, payload: dict[str, Any], *, total_deadline: float | None = None) -> tuple[int, bytes]:
        up = self.upstream
        url = up['base_url'] if up['base_url'].endswith('/chat/completions') else up['base_url'] + '/chat/completions'
        forward_body = {key: payload[key] for key in ('messages', 'max_tokens', 'temperature', 'response_format') if key in payload}
        # Always pin upstream model to operator-configured model so tenants cannot escalate cost.
        forward_body['model'] = up['model']
        forward_body['stream'] = False
        raw_payload = json.dumps(forward_body, ensure_ascii=False).encode('utf-8')
        headers = {
            'Content-Type': 'application/json',
            'Authorization': 'Bearer ' + up['api_key'],
        }
        deadline = total_deadline if total_deadline is not None else (time.monotonic() + self.upstream_total_deadline)
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError('上游请求总耗时超出截止时间')
        eff_timeout = min(self.upstream_timeout, rem)
        if self.upstream_transport is not None:
            return self.upstream_transport(url, raw_payload, headers, eff_timeout)
        target = resolve_and_validate_target(
            url,
            allow_loopback_http=self.allow_loopback_upstream,
            label='计费网关上游模型地址',
        )
        if deadline - time.monotonic() <= 0:
            raise TimeoutError('上游请求总耗时超出截止时间')
        status, _, body = pinned_request(
            target,
            'POST',
            body=raw_payload,
            headers=headers,
            timeout=eff_timeout,
            total_deadline=deadline,
            max_response_bytes=MAX_UPSTREAM_RESPONSE_BYTES,
            read_body_for_status=200,
        )
        return status, body

    def handle_chat_completions(self, bearer_key: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(payload, dict) or not isinstance(payload.get('messages'), list) or not payload['messages']:
            return 400, {'error': {'code': 'invalid_request', 'type': 'invalid_request_error', 'message': '缺少有效的 messages 数组'}}
        if payload.get('stream') is True:
            return 400, {'error': {'code': 'unsupported', 'type': 'invalid_request_error', 'message': '内部计费网关仅支持非流式 JSON 请求'}}
        limit = payload.get('max_tokens', MAX_OUTPUT_TOKENS)
        messages = payload['messages']
        if (set(payload) - {'model', 'stream', 'messages', 'temperature', 'response_format', 'max_tokens'}
                or type(limit) is not int or not 1 <= limit <= MAX_OUTPUT_TOKENS
                or any(not isinstance(msg, dict) or set(msg) != {'role', 'content'}
                       or msg['role'] not in ('system', 'user', 'assistant') or not isinstance(msg['content'], str)
                       for msg in messages)
                or ('response_format' in payload and payload['response_format'] not in ({'type': 'json_object'}, {'type': 'text'}))
                or ('temperature' in payload and (type(payload['temperature']) not in (int, float) or not 0 <= payload['temperature'] <= 2))):
            return 400, {'error': {'code': 'invalid_request', 'message': '不支持的计费请求参数'}}
        try:
            est_prompt = 32 + sum(16 + len(msg['content'].encode('utf-8')) for msg in messages)
        except UnicodeEncodeError:
            return 400, {'error': {'code': 'invalid_request', 'message': '消息不是有效 UTF-8 文本'}}
        payload = {**payload, 'max_tokens': limit}
        res_id, res_meta = self.store.reserve_for_request(
            bearer_key,
            estimated_prompt_tokens=est_prompt,
            reserve_output_tokens=limit,
            reserve_ttl_s=self.reserve_ttl_seconds,
        )
        tid = str(res_meta.get('tenant_id') or '')
        ok_slot, reason = self._tenant_limiter.try_acquire(tid)
        if not ok_slot:
            self.store.release_reservation(res_id)
            if reason == 'per_key':
                return 429, {'error': {'code': 'tenant_concurrency_limit', 'type': 'rate_limit_error', 'message': '当前账号并发模型请求过多，请稍后再试。'}}
            return 503, {'error': {'code': 'service_overloaded', 'type': 'server_error', 'message': '计费网关当前并发较高，请稍后再试。'}}
        wall_deadline = time.monotonic() + self.upstream_total_deadline
        try:
            try:
                status, raw_body = self._call_upstream(payload, total_deadline=wall_deadline)
            except (http.client.HTTPException, OSError, OverflowError, ValueError):
                self.store.release_reservation(res_id)
                return 502, {'error': {'code': 'upstream_error', 'type': 'server_error', 'message': '上游模型服务暂不可用，请稍后重试。'}}
            except BaseException:
                self.store.release_reservation(res_id)
                raise

            if status != 200:
                self.store.release_reservation(res_id)
                if status in (401, 403):
                    return 502, {'error': {'code': 'upstream_auth_error', 'type': 'server_error', 'message': '上游主账号鉴权失败，请联系管理员检查配置。'}}
                if status == 429:
                    return 429, {'error': {'code': 'upstream_rate_limit', 'type': 'rate_limit_error', 'message': '上游模型服务繁忙，请稍后再试。'}}
                return 502, {'error': {'code': 'upstream_error', 'type': 'server_error', 'message': f'上游模型返回异常状态（HTTP {status}）。'}}

            try:
                resp_doc = json.loads(raw_body.decode('utf-8'))
                choices = resp_doc.get('choices') if isinstance(resp_doc, dict) else None
                if (not isinstance(choices, list) or not choices or not isinstance(choices[0], dict)
                        or not isinstance(choices[0].get('message'), dict)
                        or not isinstance(choices[0]['message'].get('content'), str)):
                    raise ValueError('bad upstream completion')
                # Check the actual wire encoding before charging. JSON decoding
                # alone accepts lone surrogates and non-finite numbers.
                json.dumps(resp_doc, ensure_ascii=False, allow_nan=False).encode('utf-8')
                pt, ct = _extract_usage_tokens(resp_doc, fallback_prompt_tokens=est_prompt)
                settled = self.store.settle_reservation(
                    res_id, model=self.upstream['model'], prompt_tokens=pt, completion_tokens=ct, status_code=200,
                )
            except (ValueError, RecursionError, OverflowError):
                # Unrepresentable usage counts roll back the SQLite settlement.
                self.store.release_reservation(res_id)
                return 502, {'error': {'code': 'upstream_bad_response', 'type': 'server_error', 'message': '上游模型返回格式无效。'}}

            if not settled.get('settled'):
                return 500, {'error': {'code': 'settlement_failed', 'type': 'server_error', 'message': '计费结算失败，已拒绝放行未记账响应。'}}
            return 200, resp_doc
        finally:
            self._tenant_limiter.release(tid)


class _BillingHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 15

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: dict[str, Any], *, ignore_disconnect: bool = False) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            if not ignore_disconnect:
                raise

    def _bearer_token(self) -> str:
        auth = str(self.headers.get('Authorization') or '').strip()
        if not auth.lower().startswith('bearer '):
            return ''
        return auth[7:].strip()

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        raw_path = self.requestline.split()[1].partition('?')[0]
        # Pre-body strict route + method allowlist on port 8790 (NEVER expose /pay* on 8790!).
        if self.command == 'GET':
            if raw_path not in ('/health', '/v1/models', '/v1/account/check', '/v1/account/status'):
                self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return False
        elif self.command == 'POST':
            if raw_path != '/v1/chat/completions':
                self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return False
        else:
            self._send_json(405, {'error': {'code': 'method_not_allowed', 'message': '不支持的请求方法'}})
            return False
        return True

    def do_GET(self) -> None:
        app: BillingGatewayApp = self.server.app  # type: ignore[attr-defined]
        path = urlsplit(self.path).path
        if path == '/health':
            ok, payload = app.readiness_check()
            self._send_json(200 if ok else 503, payload, ignore_disconnect=True)
            return
        if path == '/v1/models':
            tok = self._bearer_token()
            if not tok:
                self._send_json(401, {'error': {'code': 'invalid_api_key', 'message': '缺少计费访问密钥'}})
                return
            key_hash = sha256_text(tok)
            with app.store._lock, closing(app.store._connect()) as conn:
                row = conn.execute('SELECT status FROM billing_accounts WHERE virtual_key_hash=?', (key_hash,)).fetchone()
            if row is None:
                self._send_json(401, {'error': {'code': 'invalid_api_key', 'message': '计费访问密钥无效'}})
                return
            self._send_json(200, {'object': 'list', 'data': [{'id': app.upstream['model'], 'object': 'model'}]})
            return
        if path in ('/v1/account/check', '/v1/account/status'):
            tok = self._bearer_token()
            try:
                info = app.store.check_account_access(tok, require_active=(path == '/v1/account/check'))
            except QuotaDeniedError as exc:
                self._send_json(exc.status, {'error': {'code': exc.code, 'type': exc.code, 'message': str(exc)}})
                return
            except BillingError as exc:
                self._send_json(500, {'error': {'code': 'billing_error', 'message': str(exc)}})
                return
            self._send_json(200, info)
            return
        self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})

    def do_POST(self) -> None:
        app: BillingGatewayApp = self.server.app  # type: ignore[attr-defined]
        path = urlsplit(self.path).path
        if path != '/v1/chat/completions':
            self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
            return
        if self.headers.get_all('Transfer-Encoding'):
            self._send_json(400, {'error': {'code': 'invalid_request', 'message': '不支持分块请求'}})
            return
        cl_vals = [str(v).strip() for v in (self.headers.get_all('Content-Length') or ())]
        if len(cl_vals) != 1 or not cl_vals[0].isascii() or not cl_vals[0].isdecimal():
            self._send_json(400, {'error': {'code': 'invalid_request', 'message': 'Content-Length 无效'}})
            return
        length = int(cl_vals[0])
        if length <= 0 or length > MAX_GATEWAY_BODY_BYTES:
            self._send_json(413 if length > MAX_GATEWAY_BODY_BYTES else 400,
                            {'error': {'code': 'payload_too_large' if length > MAX_GATEWAY_BODY_BYTES else 'invalid_request',
                                       'message': '请求体大小超出限制'}})
            return
        raw = self.rfile.read(length)
        if len(raw) != length:
            self._send_json(400, {'error': {'code': 'invalid_request', 'message': '请求体读取不完整'}})
            return
        try:
            payload = json.loads(raw.decode('utf-8'))
        except (ValueError, RecursionError):
            self._send_json(400, {'error': {'code': 'invalid_json', 'message': 'JSON 格式无效'}})
            return
        try:
            status, body = app.handle_chat_completions(self._bearer_token(), payload)
        except QuotaDeniedError as exc:
            self._send_json(exc.status, {'error': {'code': exc.code, 'type': exc.code, 'message': str(exc)}})
            return
        except BillingError as exc:
            self._send_json(500, {'error': {'code': 'billing_error', 'message': str(exc)}})
            return
        self._send_json(status, body)


class BillingGatewayServer(BoundedThreadingHTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        app: BillingGatewayApp,
        *,
        max_connections: int = DEFAULT_MAX_GATEWAY_CONNECTIONS,
    ):
        self.app = app
        super().__init__(address, _BillingHandler, max_connections=max_connections)


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='个人助手多租户计费与限额网关')
    parser.add_argument('--billing-dir', type=Path, required=True, help='计费网关账本目录（存放 billing.sqlite3 与支付配置）')
    parser.add_argument('--upstream-dir', type=Path, default=None, help='独立上游主模型密钥目录（默认与 --billing-dir 相同）')
    sub = parser.add_subparsers(dest='command', required=True)

    p_srv = sub.add_parser('serve', help='启动内部计费限额网关 HTTP 服务（可选并行启动 8791 支付门户）')
    p_srv.add_argument('--host', default='0.0.0.0')
    p_srv.add_argument('--port', type=int, default=8790)
    p_srv.add_argument('--max-connections', type=int, default=DEFAULT_MAX_GATEWAY_CONNECTIONS)
    p_srv.add_argument('--pay-host', default='0.0.0.0')
    p_srv.add_argument('--pay-port', type=int, default=0, help='公网支付入口端口（0 表示关闭，启用时通常为 8791）')
    p_srv.add_argument('--pay-trusted-cidr', action='append', default=[], help='允许访问支付端口并传递 X-PA-Client-IP 的受信任网关网段')

    p_psrv = sub.add_parser('serve-pay-portal', help='仅启动独立公网支付门户服务（绝不读取 upstream.json）')
    p_psrv.add_argument('--host', default='0.0.0.0')
    p_psrv.add_argument('--port', type=int, default=8791)
    p_psrv.add_argument('--max-connections', type=int, default=20)
    p_psrv.add_argument('--trusted-cidr', action='append', default=[], help='允许访问支付端口并传递 X-PA-Client-IP 的受信任网关网段')
    p_psrv.add_argument('--expected-payment-mode', default='', help='可选：校验支付模式与宿主注册表一致')

    p_init = sub.add_parser('init-upstream', help='写入或更新上游主模型配置（API Key 仅从 stdin 读取）')
    p_init.add_argument('--base-url', required=True)
    p_init.add_argument('--model', required=True)
    p_init.add_argument('--currency', default='CNY')
    p_init.add_argument('--input-price', default='2.0', help='每 100 万输入 Token 单价（默认 2.0）')
    p_init.add_argument('--output-price', default='3.0', help='每 100 万输出 Token 单价（默认 3.0）')

    p_up = sub.add_parser('upsert-account', help='开通或更新租户计费账户（虚拟密钥仅从 stdin 读取）')
    p_up.add_argument('tenant_id')
    p_up.add_argument('--instance-id', default='')
    p_up.add_argument('--grant-order-id', default=None)
    p_up.add_argument('--keep-existing-key', action='store_true')
    p_up.add_argument('--currency', default='CNY')
    p_up.add_argument('--input-price', default=None)
    p_up.add_argument('--output-price', default=None)
    p_up.add_argument('--rpm', type=int, default=DEFAULT_RPM_LIMIT)
    p_up.add_argument('--daily-tokens', type=int, default=None)
    p_up.add_argument('--expires-at', default=None)
    p_up.add_argument('--amount', default='0')
    p_up.add_argument('--amount-microcredits', type=int, default=None)
    p_up.add_argument('--tokens', type=int, default=None)
    p_up.add_argument('--note', default='开户初始化')

    p_tp = sub.add_parser('topup', help='为租户充值金额、Token 包或续期天数')
    p_tp.add_argument('tenant_id')
    p_tp.add_argument('--amount', default='0')
    p_tp.add_argument('--tokens', type=int, default=0)
    p_tp.add_argument('--days', type=int, default=None)
    p_tp.add_argument('--note', default='')

    p_sp = sub.add_parser('set-plan', help='调整租户计费单价、日限额、频控或到期日')
    p_sp.add_argument('tenant_id')
    p_sp.add_argument('--daily-tokens', type=int, default=None)
    p_sp.add_argument('--clear-daily-limit', action='store_true')
    p_sp.add_argument('--rpm', type=int, default=None)
    p_sp.add_argument('--expires-at', default=None)
    p_sp.add_argument('--clear-expires', action='store_true')
    p_sp.add_argument('--input-price', default=None)
    p_sp.add_argument('--output-price', default=None)
    p_sp.add_argument('--clear-token-quota', action='store_true')

    p_fr = sub.add_parser('freeze', help='冻结租户计费账户')
    p_fr.add_argument('tenant_id')

    for action in ('retire-account', 'purge-account', 'revoke-activation'):
        sub.add_parser(action).add_argument('tenant_id')

    p_uf = sub.add_parser('unfreeze', help='解冻租户计费账户')
    p_uf.add_argument('tenant_id')

    p_rk = sub.add_parser('rotate-key', help='替换租户计费虚拟密钥哈希（新密钥仅从 stdin 读取）')
    p_rk.add_argument('tenant_id')

    p_us = sub.add_parser('usage', help='查看租户用量与余额账单')
    p_us.add_argument('tenant_id', nargs='?', default=None)

    # Self-service Alipay & manual QR payment CLI subcommands (zero secrets in argv).
    p_pi = sub.add_parser('pay-init', help='初始化或更新支付宝/个人码收款配置（密钥/二维码从 stdin JSON 读取）')
    p_pi.add_argument('--mode', required=True, choices=('alipay_prod', 'alipay_sandbox', 'manual_qr'))
    p_pi.add_argument('--public-domain', required=True)
    p_pi.add_argument('--app-id', default='')
    p_pi.add_argument('--seller-id', default='')
    p_pi.add_argument('--manual-payee-name', default='')
    p_pi.add_argument('--manual-notice', default='')
    p_pi.add_argument('--wap-enabled', action='store_true', help='仅官方支付宝模式有效：启用手机网站支付（alipay.trade.wap.pay）')

    p_psp = sub.add_parser('pay-set-plan', help='创建或更新自助购买/续费套餐')
    p_psp.add_argument('plan_id')
    p_psp.add_argument('--name', required=True)
    p_psp.add_argument('--description', default='')
    p_psp.add_argument('--order-types', default='new_tenant,topup')
    p_psp.add_argument('--disabled', action='store_true')
    p_psp.add_argument('--currency', default='CNY')
    p_psp.add_argument('--price-cny', required=True, help='实付人民币价格（十进制字符串，如 19.90）')
    p_psp.add_argument('--credit-amount', default='0', help='赠送模型余额（如 10.00）')
    p_psp.add_argument('--grant-tokens', type=int, default=None)
    p_psp.add_argument('--extend-days', type=int, default=0)
    p_psp.add_argument('--daily-tokens', type=int, default=None)
    p_psp.add_argument('--rpm', type=int, default=DEFAULT_RPM_LIMIT)
    p_psp.add_argument('--grants-preset', choices=('chat', 'assistant', 'full'), default='assistant')
    p_psp.add_argument('--sort-order', type=int, default=100)

    sub.add_parser('pay-list-plans', help='列出自助付费套餐')

    p_po = sub.add_parser('pay-orders', help='查询支付订单列表')
    p_po.add_argument('--status', default=None)
    p_po.add_argument('--limit', type=int, default=50)

    p_pa = sub.add_parser('pay-approve', help='核实个人码收款并批准 manual_qr 订单')
    p_pa.add_argument('order_id')
    p_pa.add_argument('--receipt-ref', required=True, help='唯一银行/支付宝实收流水号')
    p_pa.add_argument('--amount-cny', required=True, help='实收金额（十进制字符串，如 19.90）')
    p_pa.add_argument('--note', default='')

    p_pfl = sub.add_parser('pay-fulfill-late', help='对已收款迟付或超时个人码订单重验容量并显式补开通')
    p_pfl.add_argument('order_id')
    p_pfl.add_argument('--receipt-ref', default='', help='已过期个人码订单必填；paid_late_review 可省略或校验一致')
    p_pfl.add_argument('--amount-cny', default='', help='实收金额（已过期个人码订单必填，十进制字符串）')
    p_pfl.add_argument('--note', default='')

    p_pc = sub.add_parser('pay-cancel', help='取消待支付订单并释放容量预留')
    p_pc.add_argument('order_id')
    p_pc.add_argument('--reason', default='operator_cancelled')

    p_pr = sub.add_parser('pay-reconcile', help='清理过期预留/领取件并可选查单对账')
    p_pr.add_argument('--query-limit', type=int, default=20)

    sub.add_parser('pay-sync-capacity', help='同步宿主机容量快照、心跳与旧账户实例代次映射（JSON 从 stdin 读取）')

    p_rs = sub.add_parser('pay-reserve-slot', help='为宿主机手工建户申请容量预留槽位')
    p_rs.add_argument('slot_key')
    p_rs.add_argument('--tenant-id', default='')
    p_rs.add_argument('--commit-instance-id', default=None)
    p_rs.add_argument('--ttl', type=int, default=300)

    p_cs = sub.add_parser('pay-commit-slot', help='提交宿主机手工建户的容量槽位')
    p_cs.add_argument('slot_key')
    p_cs.add_argument('--tenant-id', required=True)
    p_cs.add_argument('--instance-id', default='')

    p_rels = sub.add_parser('pay-release-slot', help='释放宿主机手工建户的容量槽位')
    p_rels.add_argument('slot_key')

    p_cp = sub.add_parser('pay-claim-provision', help='原子领取一条待开通新购订单租约')
    p_cp.add_argument('--worker-id', required=True)
    p_cp.add_argument('--lease-seconds', type=int, default=180)
    p_cp.add_argument('--allow-env', action='append', default=[])

    p_spg = sub.add_parser('pay-save-progress', help='保存订单开通可恢复阶段并续租')
    p_spg.add_argument('order_id')
    p_spg.add_argument('--worker-id', required=True)
    p_spg.add_argument('--lease-gen', type=int, required=True)
    p_spg.add_argument('--stage', required=True)
    p_spg.add_argument('--tenant-id', default=None)
    p_spg.add_argument('--instance-id', default=None)
    p_spg.add_argument('--lease-seconds', type=int, default=180)

    p_comp = sub.add_parser('pay-complete-provision', help='密封一次性 mcp.token（仅从 stdin 读取）并完成订单开通')
    p_comp.add_argument('order_id')
    p_comp.add_argument('--worker-id', required=True)
    p_comp.add_argument('--lease-gen', type=int, required=True)
    p_comp.add_argument('--tenant-id', required=True)
    p_comp.add_argument('--instance-id', required=True)
    p_comp.add_argument('--mcp-url', required=True)

    p_fp = sub.add_parser('pay-fail-provision', help='释放失败租约或标记需人工核查')
    p_fp.add_argument('order_id')
    p_fp.add_argument('--worker-id', required=True)
    p_fp.add_argument('--lease-gen', type=int, required=True)
    p_fp.add_argument('--error', default='provision_failed')
    p_fp.add_argument('--permanent', action='store_true')

    p_crn = sub.add_parser('pay-claim-review-notify', help='原子领取一条待推送微信核款提醒租约')
    p_crn.add_argument('--worker-id', required=True)
    p_crn.add_argument('--lease-seconds', type=int, default=60)

    p_arn = sub.add_parser('pay-ack-review-notify', help='回报微信核款提醒入队或重试状态')
    p_arn.add_argument('order_id')
    p_arn.add_argument('--worker-id', required=True)
    p_arn.add_argument('--lease-gen', type=int, required=True)
    p_arn.add_argument('--outcome', required=True, choices=('queued', 'failed'))
    p_arn.add_argument('--owner-notification-id', default='')
    p_arn.add_argument('--error', default='')
    p_arn.add_argument('--retry-delay-seconds', type=int, default=15)

    sub.add_parser('pay-sync-tenant-auth', help='同步租户 MCP 哈希与微信边车状态快照（JSON 从 stdin 读取）')

    p_wrev = sub.add_parser('pay-wechat-revoke', help='撤销租户微信自助绑定资格与活跃扫码会话')
    p_wrev.add_argument('tenant_id')
    p_wrev.add_argument('--clear-auth', action='store_true')
    p_wrev.add_argument('--disable-by-admin', action='store_true')
    p_wrev.add_argument('--reason', default='auth_revoked')

    p_wcs = sub.add_parser('pay-wechat-claim-session', help='原子领取一条待处理的自助微信扫码绑定会话')
    p_wcs.add_argument('--worker-id', required=True)
    p_wcs.add_argument('--lease-seconds', type=int, default=90)

    p_wus = sub.add_parser('pay-wechat-update-session', help='更新租户微信扫码绑定会话进度与可选 QR PNG（JSON 从 stdin）')
    p_wus.add_argument('session_id')
    p_wus.add_argument('--worker-id', required=True)
    p_wus.add_argument('--lease-gen', type=int, required=True)
    p_wus.add_argument('--status', required=True, choices=('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted'))
    p_wus.add_argument('--challenge-id', default=None)
    p_wus.add_argument('--lease-seconds', type=int, default=90)
    p_wus.add_argument('--read-qr-stdin', action='store_true')

    p_wtp = sub.add_parser('pay-wechat-take-pin', help='原子取出并销毁密封的微信配对验证码')
    p_wtp.add_argument('session_id')
    p_wtp.add_argument('--worker-id', required=True)
    p_wtp.add_argument('--lease-gen', type=int, required=True)

    p_wbc = sub.add_parser('pay-wechat-begin-commit', help='原子竞争进入不可取消的 committing 提交阶段')
    p_wbc.add_argument('session_id')
    p_wbc.add_argument('--worker-id', required=True)
    p_wbc.add_argument('--lease-gen', type=int, required=True)
    p_wbc.add_argument('--lease-seconds', type=int, default=120)

    p_wfs = sub.add_parser('pay-wechat-finish-session', help='写入微信扫码绑定会话最终结果并清理临时数据')
    p_wfs.add_argument('session_id')
    p_wfs.add_argument('--worker-id', required=True)
    p_wfs.add_argument('--lease-gen', type=int, required=True)
    p_wfs.add_argument('--outcome', required=True, choices=('completed', 'failed', 'expired', 'cancelled'))
    p_wfs.add_argument('--error-code', default='')
    p_wfs.add_argument('--error-message', default='')
    p_wfs.add_argument('--force-recover', action='store_true')

    args = parser.parse_args(argv)
    if args.command == 'serve':
        app = BillingGatewayApp(args.billing_dir, upstream_dir=args.upstream_dir)
        srv = BillingGatewayServer((args.host, args.port), app, max_connections=int(args.max_connections))
        pay_srv = None
        pay_thread = None
        if args.pay_port and int(args.pay_port) > 0:
            from server.pay_http import PayPortalApp, PayPortalServer
            from server.payment_store import PaymentStore

            pstore = PaymentStore(app.store)
            trusted = tuple(args.pay_trusted_cidr or ())
            papp = PayPortalApp(
                pstore,
                trusted_proxy_cidrs=trusted,
                enforce_trusted_peer=bool(trusted),
            )
            try:
                pay_srv = PayPortalServer((args.pay_host, int(args.pay_port)), papp)
            except BaseException:
                srv.server_close()
                raise
            pay_thread = threading.Thread(target=pay_srv.serve_forever, daemon=True, name='pay-portal')
            pay_thread.start()
        print('多租户计费限额网关已启动。', flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
            if pay_srv is not None:
                pay_srv.shutdown()
                pay_srv.server_close()
        return 0

    if args.command == 'serve-pay-portal':
        from server.pay_http import PayPortalApp, PayPortalServer
        from server.payment_store import PaymentStore

        store = BillingStore(args.billing_dir)
        pstore = PaymentStore(store)
        trusted = tuple(args.trusted_cidr or ())
        papp = PayPortalApp(
            pstore,
            trusted_proxy_cidrs=trusted,
            enforce_trusted_peer=bool(trusted),
            expected_payment_mode=str(args.expected_payment_mode or '').strip(),
        )
        pay_srv = PayPortalServer((args.host, int(args.port)), papp, max_connections=int(args.max_connections))
        print('多租户公网支付门户已启动。', flush=True)
        try:
            pay_srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            pay_srv.server_close()
        return 0

    if args.command == 'init-upstream':
        api_key = sys.stdin.read(4097).strip()
        res = save_upstream_config(
            args.billing_dir,
            upstream_dir=args.upstream_dir,
            base_url=args.base_url,
            model=args.model,
            api_key=api_key,
            currency=args.currency,
            default_input_price_micro=amount_to_microcredits(args.input_price),
            default_output_price_micro=amount_to_microcredits(args.output_price),
        )
        # Ensure billing.sqlite3 exists cleanly too.
        BillingStore(args.billing_dir)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    store = BillingStore(args.billing_dir)
    if args.command == 'upsert-account':
        vkey = '' if args.keep_existing_key else sys.stdin.read(4097).strip()
        up = load_upstream_config(args.billing_dir, upstream_dir=args.upstream_dir)
        in_p = amount_to_microcredits(args.input_price) if args.input_price is not None else up['default_input_price_per_1m_micro']
        out_p = amount_to_microcredits(args.output_price) if args.output_price is not None else up['default_output_price_per_1m_micro']
        init_micro = int(args.amount_microcredits) if args.amount_microcredits is not None else amount_to_microcredits(args.amount)
        res = store.upsert_account(
            args.tenant_id,
            virtual_key=vkey,
            instance_id=args.instance_id,
            grant_order_id=args.grant_order_id,
            keep_existing_key=bool(args.keep_existing_key),
            currency=args.currency or up['currency'],
            input_price_per_1m_micro=in_p,
            output_price_per_1m_micro=out_p,
            rpm_limit=args.rpm,
            daily_token_limit=args.daily_tokens,
            expires_at=args.expires_at,
            initial_microcredits=init_micro,
            initial_tokens=args.tokens,
            note=args.note,
        )
    elif args.command == 'topup':
        res = store.topup(
            args.tenant_id,
            delta_microcredits=amount_to_microcredits(args.amount),
            delta_tokens=int(args.tokens or 0),
            extend_days=args.days,
            note=args.note,
        )
    elif args.command == 'set-plan':
        res = store.set_plan(
            args.tenant_id,
            daily_token_limit=args.daily_tokens,
            clear_daily_limit=args.clear_daily_limit,
            rpm_limit=args.rpm,
            expires_at=args.expires_at,
            clear_expires=args.clear_expires,
            input_price_per_1m_micro=amount_to_microcredits(args.input_price) if args.input_price is not None else None,
            output_price_per_1m_micro=amount_to_microcredits(args.output_price) if args.output_price is not None else None,
            clear_token_quota=args.clear_token_quota,
        )
    elif args.command in ('retire-account', 'purge-account', 'revoke-activation'):
        tid = validate_tenant_id(args.tenant_id)
        now_s = utc_now_iso()
        with closing(store._connect()) as conn, conn:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute(
                "UPDATE payment_orders SET activation_ciphertext_b64='', activation_nonce_b64='', "
                "wechat_bind_ciphertext_b64='', wechat_bind_nonce_b64='', updated_at=? "
                "WHERE target_tenant_id=? AND (activation_ciphertext_b64!='' OR wechat_bind_ciphertext_b64!='')",
                (now_s, tid),
            )
            conn.execute(
                "UPDATE order_wechat_bind_grants SET revoked_at=?, updated_at=? "
                "WHERE tenant_id=? AND revoked_at=''",
                (now_s, now_s, tid),
            )
            conn.execute(
                "UPDATE wechat_bind_sessions "
                "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                "    error_code='auth_revoked', error_message='授权已撤销', updated_at=? "
                "WHERE tenant_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                (now_s, tid),
            )
            conn.execute(
                "UPDATE tenant_auth_hashes SET applied=0, verified_at='', bind_auth_gen=bind_auth_gen+1, updated_at=? "
                "WHERE tenant_id=?", (now_s, tid),
            )
            if args.command == 'purge-account':
                conn.execute('DELETE FROM billing_reservations WHERE tenant_id=?', (tid,))
                conn.execute(
                    "UPDATE billing_request_receipts SET status='released', settled_at=? "
                    "WHERE tenant_id=? AND status='reserved'",
                    (now_s, tid),
                )
                conn.execute('DELETE FROM billing_accounts WHERE tenant_id=?', (tid,))
            elif args.command == 'retire-account':
                conn.execute("UPDATE billing_accounts SET status='frozen', virtual_key_hash=? WHERE tenant_id=?",
                             (secrets.token_hex(32), tid))
        res = {'ok': True}
    elif args.command == 'freeze':
        res = store.set_status(args.tenant_id, 'frozen')
    elif args.command == 'unfreeze':
        res = store.set_status(args.tenant_id, 'active')
    elif args.command == 'rotate-key':
        vkey = sys.stdin.read(4097).strip()
        res = store.rotate_virtual_key(args.tenant_id, vkey)
    elif args.command == 'usage':
        res = store.usage_report(args.tenant_id)
    elif args.command.startswith('pay-'):
        from server.alipay_client import parse_cny_to_cents, save_alipay_config
        from server.payment_store import (
            PaymentStore,
            ensure_claim_seal_key,
            ensure_default_plans,
            set_plan_definition,
        )

        pstore = PaymentStore(store)
        if args.command == 'pay-init':
            raw_in = sys.stdin.read(262145).strip()
            sec = json.loads(raw_in) if raw_in else {}
            if not isinstance(sec, dict):
                raise BillingError('pay-init stdin 必须为 JSON 对象')
            cfg_res = save_alipay_config(
                args.billing_dir,
                mode=args.mode,
                public_domain=args.public_domain,
                app_id=args.app_id,
                seller_id=args.seller_id,
                app_private_key_pem=str(sec.get('app_private_key_pem') or ''),
                alipay_public_key_pem=str(sec.get('alipay_public_key_pem') or ''),
                manual_qr_payload=str(sec.get('manual_qr_payload') or ''),
                manual_qr_png_b64=str(sec.get('manual_qr_png_b64') or ''),
                manual_payee_name=args.manual_payee_name,
                manual_notice=args.manual_notice,
                wap_enabled=bool(args.wap_enabled),
            )
            ensure_claim_seal_key(args.billing_dir)
            plans = ensure_default_plans(args.billing_dir)
            res = {'ok': True, 'alipay': cfg_res, 'plans_count': len(plans)}
        elif args.command == 'pay-set-plan':
            otypes = [t.strip() for t in str(args.order_types).split(',') if t.strip()]
            plan = set_plan_definition(
                args.billing_dir,
                plan_id=args.plan_id,
                name=args.name,
                description=args.description,
                order_types=otypes,
                enabled=not args.disabled,
                currency=args.currency,
                price_cents=parse_cny_to_cents(args.price_cny),
                credit_microcredits=amount_to_microcredits(args.credit_amount),
                grant_tokens=args.grant_tokens,
                extend_days=args.extend_days,
                daily_token_limit=args.daily_tokens,
                rpm_limit=args.rpm,
                grants_preset=args.grants_preset,
                sort_order=args.sort_order,
            )
            res = {'ok': True, 'plan': plan}
        elif args.command == 'pay-list-plans':
            res = {'ok': True, 'plans': ensure_default_plans(args.billing_dir)}
        elif args.command == 'pay-orders':
            res = pstore.list_orders(status=args.status, limit=args.limit)
        elif args.command == 'pay-approve':
            res = pstore.approve_manual_order(
                args.order_id,
                receipt_ref=args.receipt_ref,
                amount_cents=parse_cny_to_cents(args.amount_cny),
                operator_note=args.note,
            )
        elif args.command == 'pay-fulfill-late':
            amt_c = parse_cny_to_cents(args.amount_cny) if str(args.amount_cny or '').strip() else None
            res = pstore.fulfill_late_order(
                args.order_id,
                receipt_ref=args.receipt_ref,
                amount_cents=amt_c,
                operator_note=args.note,
            )
        elif args.command == 'pay-cancel':
            res = pstore.cancel_order(args.order_id, reason=args.reason)
        elif args.command == 'pay-reconcile':
            res = pstore.reconcile_orders(query_limit=args.query_limit)
        elif args.command == 'pay-sync-capacity':
            raw_in = sys.stdin.read(131073).strip()
            doc = json.loads(raw_in) if raw_in else {}
            if not isinstance(doc, dict):
                raise BillingError('pay-sync-capacity stdin 必须为 JSON 对象')
            res = pstore.sync_capacity(
                max_active_tenants=int(doc['max_active_tenants']),
                current_tenant_ids=list(doc.get('current_tenant_ids') or []),
                headroom_ok=bool(doc.get('headroom_ok', True)),
                ram_available_mib=doc.get('ram_available_mib'),
                disk_free_mib=doc.get('disk_free_mib'),
                provisioner_enabled=bool(doc.get('provisioner_enabled', True)),
                provisioner_heartbeat_at=doc.get('provisioner_heartbeat_at'),
                wechat_worker_heartbeat_at=doc.get('wechat_worker_heartbeat_at'),
                instance_map=doc.get('instance_map'),
                from_locked_registry=doc.get('from_locked_registry') is True,
            )
        elif args.command == 'pay-reserve-slot':
            res = pstore.reserve_manual_slot(args.slot_key, tenant_id=args.tenant_id, ttl_seconds=args.ttl,
                                             commit_instance_id=args.commit_instance_id)
        elif args.command == 'pay-commit-slot':
            res = pstore.commit_manual_slot(args.slot_key, tenant_id=args.tenant_id, instance_id=args.instance_id)
        elif args.command == 'pay-release-slot':
            res = pstore.release_manual_slot(args.slot_key)
        elif args.command == 'pay-claim-provision':
            envs = tuple(args.allow_env) if args.allow_env else None
            res = pstore.claim_provision_lease(
                args.worker_id,
                lease_seconds=args.lease_seconds,
                allowed_provider_envs=envs,
            )
        elif args.command == 'pay-save-progress':
            res = pstore.save_provision_progress(
                args.order_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                stage=args.stage,
                target_tenant_id=args.tenant_id,
                target_instance_id=args.instance_id,
                lease_seconds=args.lease_seconds,
            )
        elif args.command == 'pay-complete-provision':
            raw_in = sys.stdin.read(8193).strip()
            wb_tok = ''
            legacy_mcp = None
            if raw_in.startswith('{'):
                doc = json.loads(raw_in)
                if not isinstance(doc, dict):
                    raise BillingError('pay-complete-provision stdin JSON 必须为对象')
                mcp_tok = str(doc.get('mcp_token') or '').strip()
                wb_tok = str(doc.get('wechat_bind_token') or '').strip()
                if 'legacy_mcp_bind_allowed' in doc:
                    legacy_mcp = bool(doc['legacy_mcp_bind_allowed'])
            else:
                mcp_tok = raw_in
            res = pstore.complete_provision(
                args.order_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                tenant_id=args.tenant_id,
                instance_id=args.instance_id,
                mcp_url=args.mcp_url,
                mcp_token=mcp_tok,
                wechat_bind_token=wb_tok,
                legacy_mcp_bind_allowed=legacy_mcp,
            )
        elif args.command == 'pay-fail-provision':
            res = pstore.fail_provision(
                args.order_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                error_message=args.error,
                permanent=bool(args.permanent),
            )
        elif args.command == 'pay-claim-review-notify':
            res = pstore.claim_review_notification_lease(
                args.worker_id,
                lease_seconds=args.lease_seconds,
            )
        elif args.command == 'pay-ack-review-notify':
            res = pstore.ack_review_notification_lease(
                args.order_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                outcome=args.outcome,
                owner_notification_id=args.owner_notification_id,
                error_message=args.error,
                retry_delay_seconds=args.retry_delay_seconds,
            )
        elif args.command == 'pay-sync-tenant-auth':
            raw_in = sys.stdin.read(262145).strip()
            doc = json.loads(raw_in) if raw_in else {}
            if not isinstance(doc, dict):
                raise BillingError('pay-sync-tenant-auth stdin 必须为 JSON 对象')
            res = pstore.sync_tenant_auth_hashes(
                host_sync_seq=int(doc.get('host_sync_seq') or 0),
                tenants=list(doc.get('tenants') or []),
                full_snapshot=bool(doc.get('full_snapshot', False)),
            )
        elif args.command == 'pay-wechat-revoke':
            res = pstore.revoke_tenant_wechat_bind(
                args.tenant_id,
                clear_auth=bool(args.clear_auth),
                disable_by_admin=bool(args.disable_by_admin),
                reason=args.reason,
            )
        elif args.command == 'pay-wechat-claim-session':
            res = pstore.claim_wechat_bind_session_lease(
                args.worker_id,
                lease_seconds=args.lease_seconds,
            )
        elif args.command == 'pay-wechat-update-session':
            qr_b64 = None
            if args.read_qr_stdin:
                raw_in = sys.stdin.read(131073).strip()
                doc = json.loads(raw_in) if raw_in else {}
                if not isinstance(doc, dict):
                    raise BillingError('pay-wechat-update-session stdin 必须为 JSON 对象')
                qr_b64 = str(doc.get('qr_png_b64') or '')
            res = pstore.update_wechat_bind_session(
                args.session_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                status=args.status,
                challenge_id=args.challenge_id,
                qr_png_b64=qr_b64,
                lease_seconds=args.lease_seconds,
            )
        elif args.command == 'pay-wechat-take-pin':
            res = pstore.take_wechat_bind_pin(
                args.session_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
            )
        elif args.command == 'pay-wechat-begin-commit':
            res = pstore.begin_wechat_bind_commit(
                args.session_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                lease_seconds=args.lease_seconds,
            )
        elif args.command == 'pay-wechat-finish-session':
            res = pstore.finish_wechat_bind_session(
                args.session_id,
                worker_id=args.worker_id,
                lease_gen=args.lease_gen,
                outcome=args.outcome,
                error_code=args.error_code,
                error_message=args.error_message,
                force_recover=bool(args.force_recover),
            )
        else:
            parser.error('未知支付命令')
    else:
        parser.error('未知命令')

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    # PaymentStore imports this module's BillingError and BillingStore by their package name.
    sys.modules.setdefault('server.billing_gateway', sys.modules[__name__])
    try:
        sys.exit(main())
    except (BillingError, OSError, ValueError) as exc:
        safe_msg = redact_review_tokens(str(exc))
        print(f'计费网关操作失败：{safe_msg}', file=sys.stderr)
        sys.exit(1)
