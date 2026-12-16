#!/usr/bin/env python3
"""Atomic payment order ledger, capacity slot reservations, lease provisioner state & one-time AEAD claim.

Security & accounting invariants:
- Uses ONLY Python 3.10+ stdlib + pinned `cryptography` (AESGCM) + `server/billing_gateway.py` + `server/alipay_client.py`.
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Shares `billing.sqlite3` (WAL, `BEGIN IMMEDIATE`) with `BillingStore` so payment confirmation and
  topup entitlement crediting commit atomically in ONE SQLite transaction.
- `payment_orders`, `payment_receipts`, `entitlement_grants`, and `capacity_reservations` have NO
  `ON DELETE CASCADE` to `billing_accounts`, preserving payment proof & dedupe records across purge.
- `order_secret` (256-bit) is returned ONLY on order creation and stored solely as SHA-256 hash.
- One-time activation secret (`mcp.token`) is sealed with AES-256-GCM using unique 96-bit nonce and
  strict AAD binding `(order_id, tenant_id, instance_id, expires_at, key_version)` and atomically
  wiped in SQLite BEFORE returning plaintext on `claim_activation`.
"""
from __future__ import annotations

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
from typing import Any
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.alipay_client import (
    AlipayClient,
    AlipayError,
    MAX_ORDER_CENTS,
    ORDER_ID_RE,
    TRADE_NO_RE,
    cents_to_cny_str,
    is_official_alipay_qr_url,
    load_alipay_config,
    mode_to_provider_env,
    sanitize_alipay_config,
    validate_payment_mode,
)
from server.billing_gateway import (
    BillingError,
    BillingStore,
    _atomic_write_private,
    _read_private_json,
    microcredits_to_amount,
    parse_utc_iso,
    redact_review_tokens,
    sha256_text,
    utc_now,
    utc_now_iso,
    validate_currency,
    validate_instance_id,
    validate_tenant_id,
)

PLAN_ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,31}$')
WORKER_ID_RE = re.compile(r'^[A-Za-z0-9._:-]{3,64}$')
REVIEW_TOKEN_RE = re.compile(r'^rv[0-9a-f]{48}$')
WECHAT_BIND_SESSION_ID_RE = re.compile(r'^wb[0-9a-f]{24}$')
WECHAT_BIND_PIN_RE = re.compile(r'^[0-9]{1,16}$')
VALID_ORDER_TYPES = frozenset({'new_tenant', 'topup'})
SALEABLE_GRANT_PRESETS = frozenset({'chat', 'assistant', 'full'})
WECHAT_BIND_ACTIVE_STATUSES = ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted', 'committing')
WECHAT_BIND_PRECOMMIT_STATUSES = ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')

DEFAULT_ORDER_TTL_SECONDS = 900         # 15 minutes local payment reservation
DEFAULT_REVIEW_GRACE_SECONDS = 86400    # 24 hours independent admin review window after manual_qr notify-paid
DEFAULT_CLAIM_TTL_SECONDS = 1800        # 30 minutes one-time activation claim TTL
DEFAULT_CAPACITY_MAX_AGE_SECONDS = 180
DEFAULT_HEARTBEAT_MAX_AGE_SECONDS = 180
DEFAULT_MAX_PENDING_PER_IP = 3
DEFAULT_MAX_ORDERS_PER_IP_10M = 6
DEFAULT_MAX_GLOBAL_PENDING = 30
DEFAULT_MAX_PENDING_REVIEW_PER_IP = 2
DEFAULT_MAX_GLOBAL_PENDING_REVIEW = 12
VALID_PAYMENT_CHANNELS = frozenset({'qr', 'wap'})
MAX_BUYER_NOTE_CHARS = 80
MAX_REVIEW_NOTIFY_ATTEMPTS = 5
DEFAULT_WECHAT_BIND_TTL_SECONDS = 240
DEFAULT_WECHAT_BIND_MAX_GLOBAL = 3
DEFAULT_WECHAT_BIND_MAX_PER_IP_10M = 6
DEFAULT_WECHAT_BIND_MAX_PIN_ATTEMPTS = 3
WECHAT_SIDECAR_RAM_MIB = 192
NEW_TENANT_BACKEND_RAM_MIB = 384
OWNER_RESERVE_RAM_MIB = 512
MIN_DISK_FREE_MIB = 2048
MAX_QR_PNG_B64_CHARS = 96 * 1024


def _derive_review_token(seal_key: bytes, *, order_id: str, salt: str) -> str:
    """Derive canonical lowercase alphanumeric review token (WeChat auto-link safe, deterministic across retries)."""
    msg = f'pay_review:v1:{order_id}:{salt}'.encode('utf-8')
    digest = hmac.new(seal_key, msg, hashlib.sha256).hexdigest()[:48]
    return f'rv{digest}'


def _sanitize_single_line_text(raw: Any, *, field_name: str, max_chars: int) -> str:
    if raw is None:
        return ''
    if not isinstance(raw, str):
        raise PaymentError(f'{field_name} 必须为字符串', status=400, code='invalid_field')
    if any(unicodedata.category(c) in ('Cc', 'Cs', 'Zl', 'Zp') for c in raw):
        raise PaymentError(f'{field_name} 包含无效字符或换行', status=400, code='invalid_field')
    val = raw.strip()
    if len(val) > max_chars:
        raise PaymentError(f'{field_name} 长度不能超过 {max_chars} 个字符', status=400, code='field_too_long')
    return val

DEFAULT_PLANS: tuple[dict[str, Any], ...] = (
    {
        'id': 'trial-7d',
        'name': '体验版（7 天）',
        'description': '低门槛试用专属微信助手，含 ¥1.9 云端托管 + ¥3 额度（7 天内约 175 轮；余额约合 240 轮，续期不清零）',
        'order_types': ['new_tenant'],
        'enabled': True,
        'version': 1,
        'currency': 'CNY',
        'price_cents': 490,
        'credit_microcredits': 3_000_000,
        'grant_tokens': None,
        'extend_days': 7,
        'daily_token_limit': 150_000,
        'rpm_limit': 20,
        'grants_preset': 'assistant',
        'sort_order': 5,
    },
    {
        'id': 'starter-30d',
        'name': '标准版（30 天）',
        'description': '主力日常方案，含 ¥4.9 云端托管 + ¥10 对话额度（约 800 次日常对话），支持微信直连与远程接入',
        'order_types': ['new_tenant', 'topup'],
        'enabled': True,
        'version': 1,
        'currency': 'CNY',
        'price_cents': 1490,
        'credit_microcredits': 10_000_000,
        'grant_tokens': None,
        'extend_days': 30,
        'daily_token_limit': 300_000,
        'rpm_limit': 20,
        'grants_preset': 'assistant',
        'sort_order': 10,
    },
    {
        'id': 'pro-30d',
        'name': '畅聊版（30 天）',
        'description': '高频深度使用，含 ¥3.9 云端托管（省 ¥1）+ ¥26 额度，约 2,050 轮对话与完整远程权限',
        'order_types': ['new_tenant', 'topup'],
        'enabled': True,
        'version': 1,
        'currency': 'CNY',
        'price_cents': 2990,
        'credit_microcredits': 26_000_000,
        'grant_tokens': None,
        'extend_days': 30,
        'daily_token_limit': 800_000,
        'rpm_limit': 30,
        'grants_preset': 'full',
        'sort_order': 20,
    },
    {
        'id': 'topup-20',
        'name': '余额加油包（¥20）',
        'description': '1:1 全额到账 ¥20 对话余额（约 1,580 次对话），即时生效；仅补余额，不延长有效期',
        'order_types': ['topup'],
        'enabled': True,
        'version': 1,
        'currency': 'CNY',
        'price_cents': 2000,
        'credit_microcredits': 20_000_000,
        'grant_tokens': None,
        'extend_days': 0,
        'daily_token_limit': None,
        'rpm_limit': 20,
        'grants_preset': 'assistant',
        'sort_order': 30,
    },
)


class PaymentError(BillingError):
    """Structured error carrying HTTP status & machine code for payment operations."""

    def __init__(self, message: str, *, status: int = 400, code: str = 'payment_error'):
        super().__init__(message)
        self.status = int(status)
        self.code = str(code)


class PaymentConflictError(PaymentError):
    """Raised on conflicting receipt / duplicate trade_no / invalid lease transition."""

    def __init__(self, message: str, *, code: str = 'payment_conflict'):
        super().__init__(message, status=409, code=code)


class CapacityFullError(PaymentError):
    """Raised when host capacity is exhausted or capacity/provisioner snapshot is stale."""

    def __init__(self, message: str, *, code: str = 'capacity_full'):
        super().__init__(message, status=503, code=code)


class RateLimitError(PaymentError):
    """Raised when public order creation exceeds per-IP or global pending bounds."""

    def __init__(self, message: str, *, code: str = 'rate_limit_exceeded'):
        super().__init__(message, status=429, code=code)


# ---------------------------------------------------------------------------
# Plans & Claim Key & Capacity Snapshot Helpers
# ---------------------------------------------------------------------------
def validate_plan_item(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise PaymentError('套餐定义必须为对象')
    pid = str(raw.get('id') or '').strip()
    if not PLAN_ID_RE.fullmatch(pid):
        raise PaymentError(f'套餐 ID 格式无效：{pid!r}')
    name = str(raw.get('name') or '').strip()
    if not name or len(name) > 60 or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise PaymentError(f'套餐 {pid} 名称无效')
    desc = str(raw.get('description') or '').strip()
    if len(desc) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in desc):
        raise PaymentError(f'套餐 {pid} 说明无效')
    otypes_raw = raw.get('order_types')
    if not isinstance(otypes_raw, list) or not otypes_raw:
        raise PaymentError(f'套餐 {pid} 缺少有效的 order_types')
    otypes = sorted({str(t).strip() for t in otypes_raw})
    if any(t not in VALID_ORDER_TYPES for t in otypes):
        raise PaymentError(f'套餐 {pid} 包含不支持的 order_types：{otypes!r}')
    enabled = raw.get('enabled', True)
    if type(enabled) is not bool:
        raise PaymentError(f'套餐 {pid} enabled 必须为布尔值')
    version = raw.get('version', 1)
    if type(version) is not int or version < 1:
        raise PaymentError(f'套餐 {pid} version 必须为正整数')
    currency = validate_currency(raw.get('currency', 'CNY'))
    price_cents = raw.get('price_cents')
    if type(price_cents) is not int or not 1 <= price_cents <= MAX_ORDER_CENTS:
        raise PaymentError(f'套餐 {pid} price_cents 必须为正整数分')
    credit_micro = raw.get('credit_microcredits', 0)
    if type(credit_micro) is not int or credit_micro < 0:
        raise PaymentError(f'套餐 {pid} credit_microcredits 必须为非负整数')
    grant_tokens = raw.get('grant_tokens')
    if grant_tokens is not None and (type(grant_tokens) is not int or grant_tokens <= 0):
        raise PaymentError(f'套餐 {pid} grant_tokens 必须为 null 或正整数')
    extend_days = raw.get('extend_days', 0)
    if type(extend_days) is not int or not 0 <= extend_days <= 3650:
        raise PaymentError(f'套餐 {pid} extend_days 必须为 0..3650 的整数')
    if credit_micro == 0 and grant_tokens is None and extend_days == 0:
        raise PaymentError(f'套餐 {pid} 必须至少包含额度、Token 包或有效天数之一')
    daily_limit = raw.get('daily_token_limit')
    if daily_limit is not None and (type(daily_limit) is not int or daily_limit <= 0):
        raise PaymentError(f'套餐 {pid} daily_token_limit 必须为 null 或正整数')
    rpm_limit = raw.get('rpm_limit', 20)
    if type(rpm_limit) is not int or not 1 <= rpm_limit <= 600:
        raise PaymentError(f'套餐 {pid} rpm_limit 必须为 1..600 的整数')
    grants_preset = str(raw.get('grants_preset') or 'assistant').strip()
    if grants_preset not in SALEABLE_GRANT_PRESETS:
        raise PaymentError(f'套餐 {pid} grants_preset 无效（仅允许 chat / assistant / full）')
    sort_order = raw.get('sort_order', 100)
    if type(sort_order) is not int or not 0 <= sort_order <= 10000:
        raise PaymentError(f'套餐 {pid} sort_order 无效')
    return {
        'id': pid,
        'name': name,
        'description': desc,
        'order_types': otypes,
        'enabled': enabled,
        'version': version,
        'currency': currency,
        'price_cents': price_cents,
        'credit_microcredits': credit_micro,
        'grant_tokens': grant_tokens,
        'extend_days': extend_days,
        'daily_token_limit': daily_limit,
        'rpm_limit': rpm_limit,
        'grants_preset': grants_preset,
        'sort_order': sort_order,
    }


def save_plans(billing_dir: Path, plans: list[dict[str, Any]], *, clock=utc_now) -> list[dict[str, Any]]:
    bdir = Path(billing_dir).expanduser().resolve()
    seen: set[str] = set()
    validated: list[dict[str, Any]] = []
    for raw in plans:
        item = validate_plan_item(raw)
        if item['id'] in seen:
            raise PaymentError(f'套餐 ID 重复：{item["id"]}')
        seen.add(item['id'])
        validated.append(item)
    validated.sort(key=lambda x: (x['sort_order'], x['id']))
    doc = {'version': 1, 'plans': validated, 'updated_at': utc_now_iso(clock())}
    _atomic_write_private(bdir / 'plans.json', json.dumps(doc, ensure_ascii=False, indent=2) + '\n', mode=0o600)
    return validated


def load_plans(billing_dir: Path) -> list[dict[str, Any]]:
    bdir = Path(billing_dir).expanduser().resolve()
    doc = _read_private_json(bdir / 'plans.json', max_bytes=128 * 1024, label='plans.json')
    if doc.get('version') != 1 or not isinstance(doc.get('plans'), list):
        raise PaymentError('plans.json 格式无效')
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for raw in doc['plans']:
        item = validate_plan_item(raw)
        if item['id'] in seen:
            raise PaymentError(f'plans.json 存在重复套餐 ID：{item["id"]}')
        seen.add(item['id'])
        out.append(item)
    out.sort(key=lambda x: (x['sort_order'], x['id']))
    return out


def ensure_default_plans(billing_dir: Path, *, clock=utc_now) -> list[dict[str, Any]]:
    bdir = Path(billing_dir).expanduser().resolve()
    path = bdir / 'plans.json'
    if path.exists():
        return load_plans(bdir)
    return save_plans(bdir, [dict(p) for p in DEFAULT_PLANS], clock=clock)


def set_plan_definition(
    billing_dir: Path,
    *,
    plan_id: str,
    name: str,
    description: str = '',
    order_types: list[str] | None = None,
    enabled: bool = True,
    currency: str = 'CNY',
    price_cents: int,
    credit_microcredits: int,
    grant_tokens: int | None = None,
    extend_days: int = 0,
    daily_token_limit: int | None = None,
    rpm_limit: int = 20,
    grants_preset: str = 'assistant',
    sort_order: int = 100,
    clock=utc_now,
) -> dict[str, Any]:
    bdir = Path(billing_dir).expanduser().resolve()
    existing = ensure_default_plans(bdir, clock=clock)
    prev_version = 0
    kept: list[dict[str, Any]] = []
    for p in existing:
        if p['id'] == plan_id:
            prev_version = int(p['version'])
        else:
            kept.append(p)
    item = validate_plan_item({
        'id': plan_id,
        'name': name,
        'description': description,
        'order_types': order_types if order_types is not None else ['new_tenant', 'topup'],
        'enabled': enabled,
        'version': prev_version + 1,
        'currency': currency,
        'price_cents': price_cents,
        'credit_microcredits': credit_microcredits,
        'grant_tokens': grant_tokens,
        'extend_days': extend_days,
        'daily_token_limit': daily_token_limit,
        'rpm_limit': rpm_limit,
        'grants_preset': grants_preset,
        'sort_order': sort_order,
    })
    kept.append(item)
    save_plans(bdir, kept, clock=clock)
    return item


def ensure_claim_seal_key(billing_dir: Path, *, clock=utc_now) -> tuple[int, bytes]:
    bdir = Path(billing_dir).expanduser().resolve()
    key_path = bdir / 'claim_seal.key'
    if key_path.exists():
        return load_claim_seal_key(bdir)
    # Serialize the first publication across independent CLI and gateway processes.
    with closing(BillingStore(bdir)._connect()) as conn, conn:
        conn.execute('BEGIN IMMEDIATE')
        return _ensure_claim_seal_key_conn(conn, bdir, clock=clock)


def _ensure_claim_seal_key_conn(conn: sqlite3.Connection, bdir: Path, *, clock) -> tuple[int, bytes]:
    """Load or publish the key while the caller holds the ledger's write transaction."""
    key_path = bdir / 'claim_seal.key'
    if key_path.exists():
        return load_claim_seal_key(bdir)
    if conn.execute(
        "SELECT 1 FROM payment_orders WHERE activation_ciphertext_b64 != '' OR wechat_bind_ciphertext_b64 != '' LIMIT 1"
    ).fetchone():
        raise PaymentError('未领取凭据的密封密钥缺失，请恢复原密钥或先吊销旧领取件')
    if conn.execute(
        "SELECT 1 FROM payment_review_requests WHERE review_token_hash != '' AND review_token_consumed_at = '' LIMIT 1"
    ).fetchone():
        raise PaymentError('待审核订单的密封密钥缺失，请恢复原密钥后再操作')
    if conn.execute(
        "SELECT 1 FROM wechat_bind_sessions WHERE pin_ciphertext_b64 != '' LIMIT 1"
    ).fetchone():
        raise PaymentError('待处理微信验证码的密封密钥缺失，请恢复原密钥后再操作')
    raw_key = secrets.token_bytes(32)
    doc = {
        'version': 1,
        'key_b64': base64.b64encode(raw_key).decode('ascii'),
        'created_at': utc_now_iso(clock()),
    }
    _atomic_write_private(key_path, json.dumps(doc, indent=2) + '\n', mode=0o600)
    return 1, raw_key


def load_claim_seal_key(billing_dir: Path) -> tuple[int, bytes]:
    bdir = Path(billing_dir).expanduser().resolve()
    doc = _read_private_json(bdir / 'claim_seal.key', max_bytes=4096, label='claim_seal.key')
    ver = doc.get('version')
    key_b64 = doc.get('key_b64')
    if type(ver) is not int or ver < 1 or not isinstance(key_b64, str):
        raise PaymentError('claim_seal.key 格式无效')
    try:
        raw = base64.b64decode(key_b64.encode('ascii'), validate=True)
    except Exception as exc:
        raise PaymentError('claim_seal.key 密钥解码失败') from exc
    if len(raw) != 32:
        raise PaymentError('claim_seal.key 密钥长度必须为 32 字节（AES-256）')
    return ver, raw


def _activation_aad(*, order_id: str, tenant_id: str, instance_id: str, expires_at: str, key_version: int) -> bytes:
    return json.dumps(
        {
            'order_id': order_id,
            'tenant_id': tenant_id,
            'instance_id': instance_id,
            'expires_at': expires_at,
            'key_version': int(key_version),
        },
        sort_keys=True,
        separators=(',', ':'),
    ).encode('utf-8')


def _wechat_bind_token_claim_aad(*, order_id: str, tenant_id: str, instance_id: str, expires_at: str, key_version: int) -> bytes:
    return json.dumps(
        {
            'purpose': 'wechat_bind_token_claim',
            'order_id': order_id,
            'tenant_id': tenant_id,
            'instance_id': instance_id,
            'expires_at': expires_at,
            'key_version': int(key_version),
        },
        sort_keys=True,
        separators=(',', ':'),
    ).encode('utf-8')


def _wechat_pin_aad(
    *,
    session_id: str,
    tenant_id: str,
    instance_id: str,
    challenge_id: str,
    expires_at: str,
    key_version: int,
) -> bytes:
    return json.dumps(
        {
            'purpose': 'wechat_bind_pin',
            'session_id': session_id,
            'tenant_id': tenant_id,
            'instance_id': instance_id,
            'challenge_id': challenge_id,
            'expires_at': expires_at,
            'key_version': int(key_version),
        },
        sort_keys=True,
        separators=(',', ':'),
    ).encode('utf-8')


def save_capacity_snapshot(
    billing_dir: Path,
    *,
    max_active_tenants: int,
    current_tenant_ids: list[str],
    headroom_ok: bool = True,
    ram_available_mib: int | None = None,
    disk_free_mib: int | None = None,
    provisioner_enabled: bool = True,
    provisioner_heartbeat_at: str | None = None,
    wechat_worker_heartbeat_at: str | None = None,
    clock=utc_now,
) -> dict[str, Any]:
    bdir = Path(billing_dir).expanduser().resolve()
    if type(max_active_tenants) is not int or not 1 <= max_active_tenants <= 200:
        raise PaymentError('max_active_tenants 必须为 1..200 的整数')
    if not isinstance(current_tenant_ids, list):
        raise PaymentError('current_tenant_ids 必须为列表')
    tids = sorted({validate_tenant_id(t) for t in current_tenant_ids})
    now_s = utc_now_iso(clock())
    hb = utc_now_iso(parse_utc_iso(provisioner_heartbeat_at)) if provisioner_heartbeat_at else (now_s if provisioner_enabled else '')
    whb = utc_now_iso(parse_utc_iso(wechat_worker_heartbeat_at)) if wechat_worker_heartbeat_at else ''
    doc = {
        'version': 1,
        'max_active_tenants': max_active_tenants,
        'current_active_tenants': len(tids),
        'current_tenant_ids': tids,
        'headroom_ok': bool(headroom_ok),
        'ram_available_mib': int(ram_available_mib) if isinstance(ram_available_mib, int) else None,
        'disk_free_mib': int(disk_free_mib) if isinstance(disk_free_mib, int) else None,
        'provisioner_enabled': bool(provisioner_enabled),
        'provisioner_heartbeat_at': hb,
        'wechat_worker_heartbeat_at': whb,
        'updated_at': now_s,
    }
    _atomic_write_private(bdir / 'capacity.json', json.dumps(doc, ensure_ascii=False, indent=2) + '\n', mode=0o600)
    return doc


def load_capacity_snapshot(billing_dir: Path) -> dict[str, Any] | None:
    bdir = Path(billing_dir).expanduser().resolve()
    path = bdir / 'capacity.json'
    if not path.exists():
        return None
    doc = _read_private_json(path, max_bytes=64 * 1024, label='capacity.json')
    if doc.get('version') != 1:
        raise PaymentError('capacity.json 版本无效')
    max_t = doc.get('max_active_tenants')
    tids = doc.get('current_tenant_ids')
    if type(max_t) is not int or not 1 <= max_t <= 200 or not isinstance(tids, list):
        raise PaymentError('capacity.json 字段无效')
    cleaned_tids = sorted({validate_tenant_id(t) for t in tids})
    hb = str(doc.get('provisioner_heartbeat_at') or '')
    return {
        'version': 1,
        'max_active_tenants': max_t,
        'current_active_tenants': max(len(cleaned_tids), int(doc.get('current_active_tenants') or 0)),
        'current_tenant_ids': cleaned_tids,
        'headroom_ok': bool(doc.get('headroom_ok', False)),
        'ram_available_mib': doc.get('ram_available_mib'),
        'disk_free_mib': doc.get('disk_free_mib'),
        'provisioner_enabled': bool(doc.get('provisioner_enabled', True)),
        'provisioner_heartbeat_at': hb,
        'wechat_worker_heartbeat_at': str(doc.get('wechat_worker_heartbeat_at') or ''),
        'updated_at': str(doc.get('updated_at') or ''),
    }


def _public_plan_view(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        'id': plan['id'],
        'name': plan['name'],
        'description': plan['description'],
        'order_types': plan['order_types'],
        'version': plan['version'],
        'currency': plan['currency'],
        'price_cents': plan['price_cents'],
        'price_cny': cents_to_cny_str(plan['price_cents']),
        'credit_amount': microcredits_to_amount(plan['credit_microcredits']),
        'grant_tokens': plan['grant_tokens'],
        'extend_days': plan['extend_days'],
        'daily_token_limit': plan['daily_token_limit'],
        'rpm_limit': plan['rpm_limit'],
        'grants_preset': plan['grants_preset'],
    }


# ---------------------------------------------------------------------------
# PaymentStore
# ---------------------------------------------------------------------------
class PaymentStore:
    """Process-safe SQLite WAL payment order, capacity reservation & one-time activation store."""

    def __init__(
        self,
        billing_store: BillingStore,
        *,
        order_ttl_seconds: int = DEFAULT_ORDER_TTL_SECONDS,
        review_grace_seconds: int = DEFAULT_REVIEW_GRACE_SECONDS,
        claim_ttl_seconds: int = DEFAULT_CLAIM_TTL_SECONDS,
        max_capacity_age_seconds: int = DEFAULT_CAPACITY_MAX_AGE_SECONDS,
        max_heartbeat_age_seconds: int = DEFAULT_HEARTBEAT_MAX_AGE_SECONDS,
        max_pending_per_ip: int = DEFAULT_MAX_PENDING_PER_IP,
        max_orders_per_ip_10m: int = DEFAULT_MAX_ORDERS_PER_IP_10M,
        max_global_pending: int = DEFAULT_MAX_GLOBAL_PENDING,
        max_pending_review_per_ip: int = DEFAULT_MAX_PENDING_REVIEW_PER_IP,
        max_global_pending_review: int = DEFAULT_MAX_GLOBAL_PENDING_REVIEW,
    ):
        self.billing = billing_store
        self.dir = billing_store.dir
        self.clock = billing_store.clock
        self.order_ttl_seconds = max(30, int(order_ttl_seconds))
        self.review_grace_seconds = max(60, int(review_grace_seconds))
        self.claim_ttl_seconds = max(60, int(claim_ttl_seconds))
        self.max_capacity_age_seconds = max(10, int(max_capacity_age_seconds))
        self.max_heartbeat_age_seconds = max(10, int(max_heartbeat_age_seconds))
        self.max_pending_per_ip = max(1, int(max_pending_per_ip))
        self.max_orders_per_ip_10m = max(1, int(max_orders_per_ip_10m))
        self.max_global_pending = max(1, int(max_global_pending))
        self.max_pending_review_per_ip = max(1, int(max_pending_review_per_ip))
        self.max_global_pending_review = max(1, int(max_global_pending_review))

    def _close_review_request_conn(
        self,
        conn: sqlite3.Connection,
        order_id: str,
        *,
        decision: str,
        now_s: str,
    ) -> None:
        conn.execute(
            '''UPDATE payment_review_requests
               SET review_token_consumed_at = CASE WHEN review_token_consumed_at = '' THEN ? ELSE review_token_consumed_at END,
                   review_decision = CASE WHEN review_decision = '' THEN ? ELSE review_decision END,
                   notify_lease_worker_id = '',
                   notify_lease_until = '',
                   updated_at = ?
               WHERE order_id = ?''',
            (now_s, decision, now_s, order_id),
        )

    def _reap_expired_conn(self, conn: sqlite3.Connection, now_s: str) -> dict[str, int]:
        """Expire stale pending orders, manual create reservations, review tokens, and unclaimed activations."""
        expired_orders = conn.execute(
            "SELECT order_id FROM payment_orders WHERE status='pending_payment' AND expires_at <= ?",
            (now_s,),
        ).fetchall()
        for r in expired_orders:
            oid = r['order_id']
            conn.execute(
                "UPDATE payment_orders SET status='expired', updated_at=? WHERE order_id=? AND status='pending_payment'",
                (now_s, oid),
            )
            conn.execute(
                "UPDATE capacity_reservations SET status='expired', updated_at=? WHERE slot_key=? AND status='reserved'",
                (now_s, oid),
            )
            self._close_review_request_conn(conn, oid, decision='expired', now_s=now_s)
        conn.execute(
            '''UPDATE payment_review_requests
               SET review_token_consumed_at = ?,
                   review_decision = CASE WHEN review_decision = '' THEN 'expired' ELSE review_decision END,
                   notify_lease_worker_id = '',
                   notify_lease_until = '',
                   updated_at = ?
               WHERE review_token_consumed_at = ''
                 AND review_token_expires_at != ''
                 AND review_token_expires_at <= ?''',
            (now_s, now_s, now_s),
        )
        cur_manual = conn.execute(
            "UPDATE capacity_reservations SET status='expired', updated_at=? "
            "WHERE status='reserved' AND expires_at != '' AND expires_at <= ?",
            (now_s, now_s),
        )
        cur_act = conn.execute(
            "UPDATE payment_orders SET activation_ciphertext_b64='', activation_nonce_b64='', "
            "wechat_bind_ciphertext_b64='', wechat_bind_nonce_b64='', updated_at=? "
            "WHERE (activation_ciphertext_b64 != '' OR wechat_bind_ciphertext_b64 != '') "
            "AND activation_expires_at != '' AND activation_expires_at <= ?",
            (now_s, now_s),
        )
        # Expire non-committing WeChat bind sessions; NEVER clear an active `committing` session prematurely.
        cur_wx = conn.execute(
            "UPDATE wechat_bind_sessions "
            "SET status='expired', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
            "    worker_id='', lease_until='', error_code='bind_expired', error_message='扫码超时已过期，请重新生成二维码', updated_at=? "
            "WHERE status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted') AND expires_at <= ?",
            (now_s, now_s),
        )
        return {
            'expired_orders': len(expired_orders),
            'expired_reservations': int(cur_manual.rowcount or 0),
            'purged_activations': int(cur_act.rowcount or 0),
            'expired_wechat_binds': int(cur_wx.rowcount or 0),
        }

    def _evaluate_wechat_bind_headroom_conn(
        self,
        conn: sqlite3.Connection,
        now_dt: datetime,
        *,
        need_new_sidecar: bool = True,
    ) -> dict[str, Any]:
        """Evaluate host RAM, disk, and bind-worker heartbeat for WeChat QR binding (independent of new-tenant slot cap)."""
        try:
            snap = load_capacity_snapshot(self.dir)
        except PaymentError as exc:
            return {'available': False, 'reason': str(exc)}
        if snap is None:
            return {'available': False, 'reason': '宿主机容量状态尚未同步，暂无法发起微信扫码绑定'}
        try:
            upd_dt = parse_utc_iso(snap['updated_at'])
        except BillingError:
            upd_dt = None
        if upd_dt is None or not 0 <= (now_dt - upd_dt).total_seconds() <= self.max_capacity_age_seconds:
            return {'available': False, 'reason': '宿主机状态已过期，请稍后重试微信扫码绑定'}
        if not snap['provisioner_enabled']:
            return {'available': False, 'reason': '宿主机自动编排服务未启用，暂不支持网页扫码绑定微信'}
        try:
            whb_dt = parse_utc_iso(snap.get('wechat_worker_heartbeat_at') or '')
        except BillingError:
            whb_dt = None
        if whb_dt is None or not 0 <= (now_dt - whb_dt).total_seconds() <= self.max_heartbeat_age_seconds:
            return {'available': False, 'reason': '宿主机微信扫码工作线程心跳超时，请稍后重试'}
        disk_free = snap.get('disk_free_mib')
        if not snap['headroom_ok']:
            return {'available': False, 'reason': '宿主机可用资源不足，暂无法发起微信扫码绑定'}
        if type(disk_free) is not int or disk_free < MIN_DISK_FREE_MIB:
            return {'available': False, 'reason': '无法确认宿主机有足够的磁盘空间，暂无法发起微信扫码绑定'}
        ram_avail = snap.get('ram_available_mib')
        if type(ram_avail) is not int:
            return {'available': False, 'reason': '宿主机内存读数未知，已安全拒绝发起微信扫码绑定'}

        active_binds, reserved_backends = self._host_reservations_conn(conn)
        if active_binds >= DEFAULT_WECHAT_BIND_MAX_GLOBAL:
            return {'available': False, 'reason': '当前同时扫码绑定人数较多，请稍候片刻再试'}
        # Ephemeral login helper exits before persistent sidecar starts, so one WECHAT_SIDECAR_RAM_MIB slot covers both.
        needed_mib = (
            OWNER_RESERVE_RAM_MIB
            + reserved_backends * NEW_TENANT_BACKEND_RAM_MIB
            + (active_binds + 1) * WECHAT_SIDECAR_RAM_MIB
        )
        if ram_avail < needed_mib:
            return {'available': False, 'reason': '宿主机可用内存暂时紧张，请稍后重试微信扫码绑定'}
        return {'available': True, 'reason': '', 'active_binds': active_binds, 'need_new_sidecar': bool(need_new_sidecar)}

    @staticmethod
    def _host_reservations_conn(conn: sqlite3.Connection) -> tuple[int, int]:
        binds = conn.execute(
            "SELECT COUNT(*) FROM wechat_bind_sessions WHERE status IN "
            "('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted', 'committing')"
        ).fetchone()[0]
        backends = conn.execute(
            "SELECT COUNT(*) FROM capacity_reservations WHERE status='reserved'"
        ).fetchone()[0]
        return binds, backends

    def _evaluate_capacity_conn(self, conn: sqlite3.Connection, now_dt: datetime, *, admitting_tid: str = '') -> dict[str, Any]:
        """Compute authoritative remaining new-tenant slots combining host capacity snapshot & active reservations."""
        try:
            snap = load_capacity_snapshot(self.dir)
        except PaymentError as exc:
            return {'available': False, 'available_slots': 0, 'reason': str(exc)}
        if snap is None:
            return {'available': False, 'available_slots': 0, 'reason': '宿主机容量快照尚未同步，暂暂停新购（已有租户可正常续费）'}
        try:
            upd_dt = parse_utc_iso(snap['updated_at'])
        except BillingError:
            upd_dt = None
        if upd_dt is None or (now_dt - upd_dt).total_seconds() > self.max_capacity_age_seconds:
            return {'available': False, 'available_slots': 0, 'reason': '宿主机容量状态已过期，暂暂停新购（已有租户可正常续费）'}
        if snap['provisioner_enabled']:
            try:
                hb_dt = parse_utc_iso(snap['provisioner_heartbeat_at'])
            except BillingError:
                hb_dt = None
            if hb_dt is None or (now_dt - hb_dt).total_seconds() > self.max_heartbeat_age_seconds:
                return {'available': False, 'available_slots': 0, 'reason': '宿主机自动开通服务心跳超时，暂暂停新购（已有租户可正常续费）'}
        if not snap['headroom_ok']:
            return {'available': False, 'available_slots': 0, 'reason': '宿主机剩余内存或磁盘不足，暂暂停新购（已有租户可正常续费）'}

        known_tids = set(snap['current_tenant_ids'])
        rows = conn.execute(
            "SELECT slot_key, kind, status, tenant_id FROM capacity_reservations WHERE status IN ('reserved', 'committed')"
        ).fetchall()
        allocated_tids = {r['tenant_id'] for r in rows if r['tenant_id']}
        anonymous = sum(1 for r in rows if not r['tenant_id'])
        used = max(snap['current_active_tenants'], len(known_tids)) + len(allocated_tids - known_tids) + anonymous
        # A resume or same-name recreation can already be counted in the last snapshot.
        if admitting_tid in known_tids or any(r['status'] == 'committed' and r['tenant_id'] == admitting_tid for r in rows):
            used -= 1
        avail = max(0, snap['max_active_tenants'] - used)
        active_binds, reserved_backends = self._host_reservations_conn(conn)
        ram = snap.get('ram_available_mib')
        # Enforce actual RAM budget for ALL new-tenant slots whenever host RAM is reported (fixes R6 oversell),
        # and fail-closed whenever active WeChat binds exist with unknown RAM.
        if avail and (active_binds or type(ram) is int):
            spare = ram - OWNER_RESERVE_RAM_MIB - active_binds * WECHAT_SIDECAR_RAM_MIB if type(ram) is int else 0
            backend_slots = spare // NEW_TENANT_BACKEND_RAM_MIB - reserved_backends
            if backend_slots < 1:
                reason = (
                    '微信绑定与在途开通已预留内存，请稍后再试'
                    if active_binds
                    else '宿主机剩余可用内存不足以承接新租户，请稍后再试（已有租户可正常续费）'
                )
                return {'available': False, 'available_slots': 0, 'reason': reason}
            avail = min(avail, backend_slots)
        if avail <= 0:
            return {
                'available': False,
                'available_slots': 0,
                'max_active_tenants': snap['max_active_tenants'],
                'used_slots': used,
                'reason': '当前服务器名额已满，请稍后再试（已有租户可正常续费）',
            }
        return {
            'available': True,
            'available_slots': avail,
            'max_active_tenants': snap['max_active_tenants'],
            'used_slots': used,
            'reason': '',
        }

    def get_public_catalog(self) -> dict[str, Any]:
        cfg = load_alipay_config(self.dir)
        plans = [p for p in load_plans(self.dir) if p['enabled']]
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                self._reap_expired_conn(conn, now_s)
                cap = self._evaluate_capacity_conn(conn, now_dt)
                wx_cap = self._evaluate_wechat_bind_headroom_conn(conn, now_dt)
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return {
            'ok': True,
            'payment_mode': cfg['mode'],
            'provider_env': cfg['provider_env'],
            'public_domain': cfg['public_domain'],
            'wap_enabled': bool(cfg.get('wap_enabled', False)),
            'manual_payee_name': cfg.get('manual_payee_name', ''),
            'manual_notice': cfg.get('manual_notice', ''),
            'new_tenant_available': bool(cap['available']),
            'available_slots': int(cap['available_slots']),
            'capacity_reason': cap.get('reason', ''),
            'topup_available': True,
            'wechat_bind_available': bool(wx_cap['available']),
            'wechat_bind_reason': wx_cap.get('reason', ''),
            'plans': [_public_plan_view(p) for p in plans],
            'order_ttl_seconds': self.order_ttl_seconds,
            'review_grace_seconds': self.review_grace_seconds,
            'claim_ttl_seconds': self.claim_ttl_seconds,
        }

    def _format_order_operator(self, row: sqlite3.Row) -> dict[str, Any]:
        snap = json.loads(row['plan_snapshot_json'])
        keys = row.keys()
        pay_ch = str(row['payment_channel'] or 'qr') if 'payment_channel' in keys else 'qr'
        pay_exp = str(row['payment_expires_at'] or '') if 'payment_expires_at' in keys else ''
        rev_exp = str(row['review_expires_at'] or '') if 'review_expires_at' in keys else ''
        return {
            'order_id': row['order_id'],
            'order_type': row['order_type'],
            'provider_mode': row['provider_mode'],
            'provider_env': row['provider_env'],
            'payment_channel': pay_ch,
            'status': row['status'],
            'plan_id': row['plan_id'],
            'plan_name': snap.get('name', ''),
            'currency': row['currency'],
            'price_cents': int(row['price_cents']),
            'price_cny': cents_to_cny_str(int(row['price_cents'])),
            'target_tenant_id': row['target_tenant_id'],
            'target_instance_id': row['target_instance_id'],
            'provider_trade_no': row['provider_trade_no'],
            'paid_amount_cents': int(row['paid_amount_cents']),
            'paid_at': row['paid_at'],
            'confirm_source': row['confirm_source'],
            'review_reason': row['review_reason'],
            'provision_stage': row['provision_stage'],
            'provision_worker_id': row['provision_worker_id'],
            'provision_lease_gen': int(row['provision_lease_gen']),
            'provision_lease_until': row['provision_lease_until'],
            'provision_error': row['provision_error'],
            'activation_claimable': bool(
                row['order_type'] == 'new_tenant'
                and row['status'] == 'completed'
                and row['activation_ciphertext_b64'] != ''
                and row['activation_claimed_at'] == ''
            ),
            'wechat_bind_token_claimable': bool(
                'wechat_bind_ciphertext_b64' in keys
                and row['order_type'] == 'new_tenant'
                and row['status'] == 'completed'
                and row['wechat_bind_ciphertext_b64'] != ''
            ),
            'activation_claimed_at': row['activation_claimed_at'],
            'activation_expires_at': row['activation_expires_at'],
            'created_at': row['created_at'],
            'payment_expires_at': pay_exp or row['expires_at'],
            'review_expires_at': rev_exp,
            'expires_at': row['expires_at'],
            'updated_at': row['updated_at'],
        }

    def _format_order_client(
        self,
        row: sqlite3.Row,
        now_s: str,
        *,
        review_row: sqlite3.Row | None = None,
        wechat_bind_eligible: bool = False,
        applied_extend_days: int | None = None,
    ) -> dict[str, Any]:
        snap = json.loads(row['plan_snapshot_json'])
        keys = row.keys()
        pay_ch = str(row['payment_channel'] or 'qr') if 'payment_channel' in keys else 'qr'
        pay_exp = (str(row['payment_expires_at'] or '') if 'payment_expires_at' in keys else '') or row['expires_at']
        rev_exp = str(row['review_expires_at'] or '') if 'review_expires_at' in keys else ''
        claimable = bool(
            row['order_type'] == 'new_tenant'
            and row['status'] == 'completed'
            and row['activation_ciphertext_b64'] != ''
            and row['activation_claimed_at'] == ''
            and (not row['activation_expires_at'] or row['activation_expires_at'] > now_s)
        )
        wx_tok_claimable = bool(
            'wechat_bind_ciphertext_b64' in keys
            and row['order_type'] == 'new_tenant'
            and row['status'] == 'completed'
            and row['wechat_bind_ciphertext_b64'] != ''
            and (not row['activation_expires_at'] or row['activation_expires_at'] > now_s)
        )
        qr_val = row['qr_payload'] if row['status'] == 'pending_payment' else ''
        awaiting_review = bool(
            row['status'] == 'pending_payment'
            and row['provider_mode'] == 'manual_qr'
            and review_row is not None
            and str(review_row['review_decision'] or '') == ''
        )
        out: dict[str, Any] = {
            'order_id': row['order_id'],
            'order_type': row['order_type'],
            'provider_mode': row['provider_mode'],
            'provider_env': row['provider_env'],
            'payment_channel': pay_ch,
            'status': row['status'],
            'plan_id': row['plan_id'],
            'plan_name': snap.get('name', ''),
            'currency': row['currency'],
            'price_cents': int(row['price_cents']),
            'price_cny': cents_to_cny_str(int(row['price_cents'])),
            'credit_amount': microcredits_to_amount(int(snap.get('credit_microcredits') or 0)),
            'extend_days': int(snap.get('extend_days') or 0),
            'applied_extend_days': applied_extend_days,
            'qr_payload': qr_val,
            'official_alipay_qr': bool(
                row['provider_mode'] in ('alipay_prod', 'alipay_sandbox')
                and pay_ch == 'qr'
                and is_official_alipay_qr_url(qr_val)
            ),
            'claimable': claimable,
            'wechat_bind_token_claimable': wx_tok_claimable,
            'activation_claimed': bool(row['activation_claimed_at']),
            'activation_expires_at': row['activation_expires_at'] if row['order_type'] == 'new_tenant' else '',
            'wechat_bind_eligible': bool(wechat_bind_eligible),
            'created_at': row['created_at'],
            'payment_expires_at': pay_exp,
            'review_expires_at': rev_exp,
            'expires_at': row['expires_at'],
            'paid_at': row['paid_at'],
            'awaiting_review': awaiting_review,
            'manual_review_requested': bool(review_row is not None),
            'manual_review_status': str(review_row['notify_status']) if review_row is not None else '',
            'manual_review_requested_at': str(review_row['requested_at']) if review_row is not None else '',
        }
        if row['order_type'] == 'topup':
            out['target_tenant_id'] = row['target_tenant_id']
        elif row['status'] == 'completed':
            out['target_tenant_id'] = row['target_tenant_id']
            out['mcp_url'] = row['activation_mcp_url']
        return out

    def _format_review_summary(
        self,
        order_row: sqlite3.Row,
        review_row: sqlite3.Row,
        *,
        actionable: bool,
        include_details: bool,
    ) -> dict[str, Any]:
        """Strictly allowlisted mobile review projection (never leaks secrets, balances, receipts, or worker IDs)."""
        snap = json.loads(order_row['plan_snapshot_json'])
        out: dict[str, Any] = {
            'order_id': order_row['order_id'],
            'order_type': order_row['order_type'],
            'plan_name': snap.get('name', ''),
            'currency': order_row['currency'],
            'price_cents': int(order_row['price_cents']),
            'price_cny': cents_to_cny_str(int(order_row['price_cents'])),
            'status': order_row['status'],
            'review_decision': str(review_row['review_decision'] or ''),
            'actionable': bool(actionable),
            'already_handled': not bool(actionable),
        }
        if order_row['order_type'] == 'topup':
            out['target_tenant_id'] = order_row['target_tenant_id']
        if include_details:
            out['buyer_note'] = str(review_row['buyer_note'] or '')
            out['created_at'] = order_row['created_at']
            out['expires_at'] = order_row['expires_at']
            out['requested_at'] = review_row['requested_at']
        return out

    def create_order(
        self,
        *,
        order_type: str,
        plan_id: str,
        target_tenant_id: str = '',
        payment_channel: str = 'qr',
        client_ip: str = '',
        alipay_client: AlipayClient | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Atomically create a payment order with frozen plan snapshot, capacity slot & 256-bit order_secret."""
        otype = str(order_type or '').strip()
        if otype not in VALID_ORDER_TYPES:
            raise PaymentError('无效订单类型（仅支持 new_tenant / topup）', status=400, code='invalid_order_type')
        pid = str(plan_id or '').strip()
        if not PLAN_ID_RE.fullmatch(pid):
            raise PaymentError('无效套餐 ID', status=400, code='invalid_plan')
        eff_channel = str(payment_channel or 'qr').strip().lower()
        if eff_channel not in VALID_PAYMENT_CHANNELS:
            raise PaymentError('无效的支付渠道（仅支持 qr / wap）', status=400, code='invalid_payment_channel')

        cfg = load_alipay_config(self.dir)
        mode = cfg['mode']
        prov_env = cfg['provider_env']
        if eff_channel == 'wap':
            if mode not in ('alipay_prod', 'alipay_sandbox') or not cfg.get('wap_enabled'):
                raise PaymentError('当前未启用官方支付宝手机网站支付（WAP）', status=400, code='wap_not_enabled')
        plans = {p['id']: p for p in load_plans(self.dir) if p['enabled']}
        plan = plans.get(pid)
        if plan is None or otype not in plan['order_types']:
            raise PaymentError('所选套餐不存在或不支持当前下单类型', status=400, code='plan_unavailable')

        tid = ''
        if otype == 'topup':
            try:
                tid = validate_tenant_id(target_tenant_id)
            except BillingError as exc:
                raise PaymentError('请输入有效的租户 ID', status=400, code='invalid_tenant_id') from exc
        elif target_tenant_id:
            raise PaymentError('新购订单不能指定已有租户 ID', status=400, code='unexpected_tenant_id')

        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        exp_dt = now_dt + timedelta(seconds=self.order_ttl_seconds)
        exp_s = utc_now_iso(exp_dt)
        ten_min_ago = utc_now_iso(now_dt - timedelta(seconds=600))
        ip_hash = sha256_text(client_ip) if client_ip else ''

        order_id = f'PA{now_dt.strftime("%Y%m%d%H%M%S")}{secrets.token_hex(5).upper()}'
        order_secret = secrets.token_urlsafe(32)
        secret_hash = sha256_text(order_secret)
        plan_snapshot = json.dumps(plan, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
        initial_qr = cfg.get('manual_qr_payload', '') if mode == 'manual_qr' else ''

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                self._reap_expired_conn(conn, now_s)

                # Enforce global and per-IP pending & creation rate limits.
                global_pending = int(conn.execute(
                    "SELECT COUNT(*) FROM payment_orders WHERE status='pending_payment'"
                ).fetchone()[0])
                if global_pending >= self.max_global_pending:
                    raise RateLimitError('当前待支付订单较多，请稍后再试')
                if ip_hash:
                    ip_pending = int(conn.execute(
                        "SELECT COUNT(*) FROM payment_orders WHERE client_ip_hash=? AND status='pending_payment'",
                        (ip_hash,),
                    ).fetchone()[0])
                    if ip_pending >= self.max_pending_per_ip:
                        raise RateLimitError('您的待支付订单已达上限，请先完成或等待旧订单超时')
                    ip_recent = int(conn.execute(
                        'SELECT COUNT(*) FROM payment_orders WHERE client_ip_hash=? AND created_at >= ?',
                        (ip_hash, ten_min_ago),
                    ).fetchone()[0])
                    if ip_recent >= self.max_orders_per_ip_10m:
                        raise RateLimitError('下单过于频繁，请稍后再试')

                target_iid = ''
                if otype == 'new_tenant':
                    cap = self._evaluate_capacity_conn(conn, now_dt)
                    if not cap['available']:
                        raise CapacityFullError(cap.get('reason') or '当前名额已满')
                    conn.execute(
                        '''INSERT INTO capacity_reservations(
                            slot_key, kind, status, tenant_id, instance_id, created_at, expires_at, updated_at
                        ) VALUES (?, 'order', 'reserved', '', '', ?, ?, ?)''',
                        (order_id, now_s, exp_s, now_s),
                    )
                else:
                    acct = conn.execute(
                        'SELECT status, instance_id, expires_at FROM billing_accounts WHERE tenant_id=?', (tid,)
                    ).fetchone()
                    if acct is None or acct['status'] != 'active':
                        # Do not leak whether a tenant exists vs frozen.
                        raise PaymentError('无法为该租户创建续费订单，请核对租户 ID 或联系管理员', status=400, code='tenant_unavailable')
                    target_iid = str(acct['instance_id'] or '')
                    if not target_iid:
                        raise PaymentError('该租户尚未完成实例代次绑定，请联系管理员同步后再续费', status=409, code='instance_unmapped')
                    # Block purchasing pure balance packs (extend_days=0) on an already-expired account (fixes R5).
                    if int(plan.get('extend_days') or 0) <= 0 and acct['expires_at'] and str(acct['expires_at']) <= now_s:
                        raise PaymentError(
                            '当前账号套餐已到期，纯余额加油包无法恢复使用；请先选择含有效期的套餐（如 30 天标准版或畅聊版）续费。',
                            status=400,
                            code='renewal_required',
                        )

                conn.execute(
                    '''INSERT INTO payment_orders(
                        order_id, order_type, provider_mode, provider_env, payment_channel, status,
                        plan_id, plan_snapshot_json, currency, price_cents,
                        target_tenant_id, target_instance_id, order_secret_hash, qr_payload,
                        client_ip_hash, created_at, payment_expires_at, review_expires_at, expires_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'pending_payment', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)''',
                    (
                        order_id, otype, mode, prov_env, eff_channel,
                        plan['id'], plan_snapshot, plan['currency'], int(plan['price_cents']),
                        tid, target_iid, secret_hash, initial_qr,
                        ip_hash, now_s, exp_s, exp_s, now_s,
                    ),
                )
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (order_id,)).fetchone()
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise

        # Outbound Alipay precreate executes STRICTLY OUTSIDE any SQLite write transaction!
        # WAP orders use signed browser form redirect (alipay.trade.wap.pay) and NEVER call precreate.
        if mode in ('alipay_prod', 'alipay_sandbox') and eff_channel == 'qr':
            client = alipay_client if alipay_client is not None else AlipayClient(cfg, clock=self.clock)
            subj = f'个人助手-{plan["name"]}'
            try:
                pre = client.precreate(
                    out_trade_no=order_id,
                    amount_cents=int(plan['price_cents']),
                    subject=subj,
                    expires_at=exp_dt,
                    timeout_express=f'{max(1, self.order_ttl_seconds // 60)}m',
                )
            except (AlipayError, OSError, ValueError) as exc:
                # Release capacity slot cleanly if precreate fails.
                fail_s = utc_now_iso(self.clock())
                with self.billing._lock, closing(self.billing._connect()) as conn:
                    conn.execute('BEGIN IMMEDIATE')
                    try:
                        failed = conn.execute(
                            "UPDATE payment_orders SET status='failed', review_reason=?, updated_at=? WHERE order_id=? AND status='pending_payment'",
                            (f'precreate_failed:{str(exc)[:180]}', fail_s, order_id),
                        ).rowcount
                        if failed:
                            conn.execute(
                                "UPDATE capacity_reservations SET status='released', updated_at=? WHERE slot_key=? AND status='reserved'",
                                (fail_s, order_id),
                            )
                        row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (order_id,)).fetchone()
                        conn.execute('COMMIT')
                    except BaseException:
                        conn.execute('ROLLBACK')
                        raise
                if row['paid_at']:
                    return self._format_order_client(row, fail_s), order_secret
                raise PaymentError(f'创建支付宝付款码失败：{exc}', status=502, code='alipay_precreate_failed') from exc

            upd_s = utc_now_iso(self.clock())
            with self.billing._lock, closing(self.billing._connect()) as conn:
                conn.execute('BEGIN IMMEDIATE')
                try:
                    conn.execute(
                        'UPDATE payment_orders SET qr_payload=?, updated_at=? WHERE order_id=?',
                        (pre['qr_code'], upd_s, order_id),
                    )
                    row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (order_id,)).fetchone()
                    conn.execute('COMMIT')
                except BaseException:
                    conn.execute('ROLLBACK')
                    raise

        return self._format_order_client(row, now_s), order_secret

    def _confirm_payment_conn(
        self,
        conn: sqlite3.Connection,
        oid: str,
        *,
        mode: str,
        provider_env: str,
        trade_no: str,
        amount_cents: int,
        src: str,
        note: str,
        now_dt: datetime,
        now_s: str,
        close_review: bool = True,
    ) -> dict[str, Any]:
        """Connection-aware atomic payment settlement; caller owns BEGIN IMMEDIATE & COMMIT/ROLLBACK."""
        # 1. Check receipt uniqueness first (cross-purge dedupe across ALL orders).
        existing_rec = conn.execute(
            'SELECT * FROM payment_receipts WHERE provider_mode=? AND provider_trade_no=?',
            (mode, trade_no),
        ).fetchone()
        if existing_rec is not None:
            if (
                existing_rec['order_id'] == oid
                and int(existing_rec['amount_cents']) == amount_cents
                and existing_rec['provider_env'] == provider_env
            ):
                order_row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                return {
                    'ok': True,
                    'already_confirmed': True,
                    'order': self._format_order_operator(order_row) if order_row else None,
                }
            raise PaymentConflictError(
                f'收款流水 {trade_no} 已被订单 {existing_rec["order_id"]} 登记或金额冲突，拒绝重复入账',
                code='duplicate_receipt_conflict',
            )

        order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
        if order is None:
            raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')
        if order['provider_mode'] != mode or order['provider_env'] != provider_env:
            raise PaymentConflictError(
                f'订单 {oid} 属于 {order["provider_mode"]}/{order["provider_env"]}，拒绝以 {mode}/{provider_env} 确认',
                code='provider_env_mismatch',
            )

        # Record immutable receipt fact inside the same transaction.
        conn.execute(
            '''INSERT INTO payment_receipts(
                provider_mode, provider_trade_no, provider_env, order_id,
                amount_cents, source, operator_note, received_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            (mode, trade_no, provider_env, oid, amount_cents, src, note, now_s),
        )

        # 2. Check amount exact equality (fen integer).
        if amount_cents != int(order['price_cents']):
            reason = f'amount_mismatch:expected={order["price_cents"]},actual={amount_cents}'
            conn.execute(
                '''UPDATE payment_orders
                   SET status='needs_review', review_reason=?, provider_trade_no=?,
                       paid_amount_cents=?, paid_at=?, confirm_source=?, updated_at=?
                   WHERE order_id=?''',
                (reason, trade_no, amount_cents, now_s, src, now_s, oid),
            )
            conn.execute(
                "UPDATE capacity_reservations SET status='released', updated_at=? WHERE slot_key=? AND status='reserved'",
                (now_s, oid),
            )
            if close_review:
                self._close_review_request_conn(conn, oid, decision='closed', now_s=now_s)
            updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
            return {'ok': False, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

        cur_status = order['status']
        # 3. Already paid/completed with a DIFFERENT trade_no -> flag needs_review, NEVER double-credit!
        if cur_status in ('paid_pending_provision', 'provisioning', 'completed'):
            if order['provider_trade_no'] == trade_no:
                return {'ok': True, 'already_confirmed': True, 'order': self._format_order_operator(order)}
            reason = f'duplicate_payment_different_trade_no:{trade_no}'
            conn.execute(
                '''UPDATE payment_orders
                   SET status='needs_review', review_reason=?, updated_at=?
                   WHERE order_id=?''',
                (reason, now_s, oid),
            )
            if close_review:
                self._close_review_request_conn(conn, oid, decision='closed', now_s=now_s)
            updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
            return {'ok': False, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

        # 4. Late payment after expiry/cancel/failure -> record funds fact as paid_late_review, NEVER drop money or oversell!
        is_late = (
            cur_status in ('expired', 'cancelled', 'failed', 'paid_late_review', 'needs_review')
            or (cur_status == 'pending_payment' and order['expires_at'] <= now_s)
        )
        if is_late:
            reason = f'late_payment_after_{cur_status}'
            conn.execute(
                '''UPDATE payment_orders
                   SET status='paid_late_review', review_reason=?, provider_trade_no=?,
                       paid_amount_cents=?, paid_at=?, confirm_source=?, updated_at=?
                   WHERE order_id=?''',
                (reason, trade_no, amount_cents, now_s, src, now_s, oid),
            )
            conn.execute(
                "UPDATE capacity_reservations SET status='expired', updated_at=? WHERE slot_key=? AND status='reserved'",
                (now_s, oid),
            )
            if close_review:
                self._close_review_request_conn(conn, oid, decision='closed', now_s=now_s)
            updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
            return {'ok': True, 'late_payment': True, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

        # 5. Valid unexpired pending_payment order -> apply topup atomically OR mark paid_pending_provision!
        if order['order_type'] == 'topup':
            tid = order['target_tenant_id']
            expected_iid = order['target_instance_id']
            acct = conn.execute('SELECT * FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
            if (
                acct is None
                or acct['status'] != 'active'
                or not str(acct['instance_id'] or '')
                or not expected_iid
                or not hmac.compare_digest(str(acct['instance_id']), expected_iid)
            ):
                reason = 'target_account_mismatch_or_inactive'
                conn.execute(
                    '''UPDATE payment_orders
                       SET status='needs_review', review_reason=?, provider_trade_no=?,
                           paid_amount_cents=?, paid_at=?, confirm_source=?, updated_at=?
                       WHERE order_id=?''',
                    (reason, trade_no, amount_cents, now_s, src, now_s, oid),
                )
                if close_review:
                    self._close_review_request_conn(conn, oid, decision='closed', now_s=now_s)
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                return {'ok': False, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

            plan = json.loads(order['plan_snapshot_json'])
            ext_days = int(plan.get('extend_days') or 0)
            up_daily = plan.get('daily_token_limit') if ext_days > 0 else None
            up_rpm = int(plan['rpm_limit']) if (ext_days > 0 and plan.get('rpm_limit') is not None) else None
            acct_after = self.billing._apply_topup_conn(
                conn,
                tid,
                delta_microcredits=int(plan.get('credit_microcredits') or 0),
                delta_tokens=int(plan.get('grant_tokens') or 0),
                extend_days=ext_days if ext_days > 0 else None,
                upgrade_daily_token_limit=int(up_daily) if up_daily is not None else None,
                upgrade_rpm_limit=up_rpm,
                note=f'自助续费 {oid} ({plan.get("id", "")})',
                expected_instance_id=expected_iid,
                require_active=True,
                preserve_unlimited=True,
                grant_order_id=oid,
                grant_type='topup',
                now_dt=now_dt,
            )
            conn.execute(
                '''UPDATE payment_orders
                   SET status='completed', provider_trade_no=?, paid_amount_cents=?,
                       paid_at=?, confirm_source=?, updated_at=?
                   WHERE order_id=?''',
                (trade_no, amount_cents, now_s, src, now_s, oid),
            )
            if close_review:
                self._close_review_request_conn(conn, oid, decision='approved', now_s=now_s)
            updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
            return {
                'ok': True,
                'already_confirmed': False,
                'order': self._format_order_operator(updated),
                'account': self.billing._format_account(acct_after),
            }

        # New tenant order: verify its reserved slot is still intact before locking it indefinitely.
        cap_row = conn.execute(
            'SELECT status FROM capacity_reservations WHERE slot_key=?', (oid,)
        ).fetchone()
        if cap_row is None or cap_row['status'] != 'reserved':
            reason = 'capacity_reservation_missing_or_expired'
            conn.execute(
                '''UPDATE payment_orders
                   SET status='paid_late_review', review_reason=?, provider_trade_no=?,
                       paid_amount_cents=?, paid_at=?, confirm_source=?, updated_at=?
                   WHERE order_id=?''',
                (reason, trade_no, amount_cents, now_s, src, now_s, oid),
            )
            if close_review:
                self._close_review_request_conn(conn, oid, decision='closed', now_s=now_s)
            updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
            return {'ok': True, 'late_payment': True, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

        conn.execute(
            "UPDATE capacity_reservations SET expires_at='', updated_at=? WHERE slot_key=? AND status='reserved'",
            (now_s, oid),
        )
        conn.execute(
            '''UPDATE payment_orders
               SET status='paid_pending_provision', provider_trade_no=?, paid_amount_cents=?,
                   paid_at=?, confirm_source=?, updated_at=?
               WHERE order_id=?''',
            (trade_no, amount_cents, now_s, src, now_s, oid),
        )
        if close_review:
            self._close_review_request_conn(conn, oid, decision='approved', now_s=now_s)
        updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
        return {
            'ok': True,
            'already_confirmed': False,
            'order': self._format_order_operator(updated),
        }

    def confirm_payment(
        self,
        order_id: str,
        *,
        provider_mode: str,
        provider_env: str,
        provider_trade_no: str,
        amount_cents: int,
        source: str,
        operator_note: str = '',
    ) -> dict[str, Any]:
        """Single atomic payment confirmation entrypoint called by notify, query, and manual approve."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('无效订单号', status=400, code='invalid_order_id')
        mode = validate_payment_mode(provider_mode)
        expected_env = mode_to_provider_env(mode)
        if provider_env != expected_env:
            raise PaymentConflictError('支付模式与环境标识不匹配', code='env_mismatch')
        trade_no = str(provider_trade_no or '').strip()
        if not TRADE_NO_RE.fullmatch(trade_no):
            raise PaymentError('收款流水号格式无效', status=400, code='invalid_trade_no')
        if type(amount_cents) is not int or not 1 <= amount_cents <= MAX_ORDER_CENTS:
            raise PaymentError('实收金额无效', status=400, code='invalid_amount')
        src = str(source or '').strip()[:40]
        if src not in ('alipay_notify', 'alipay_query', 'manual_approve', 'reconcile_query'):
            raise PaymentError('无效的确认来源', status=400, code='invalid_source')
        note = str(operator_note or '').strip()[:200]

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                res = self._confirm_payment_conn(
                    conn,
                    oid,
                    mode=mode,
                    provider_env=provider_env,
                    trade_no=trade_no,
                    amount_cents=amount_cents,
                    src=src,
                    note=note,
                    now_dt=now_dt,
                    now_s=now_s,
                    close_review=True,
                )
                conn.execute('COMMIT')
                return res
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def approve_manual_order(
        self,
        order_id: str,
        *,
        receipt_ref: str,
        amount_cents: int,
        operator_note: str = '',
    ) -> dict[str, Any]:
        """Operator-verified approval for a `manual_qr` order with unique receipt_ref & exact amount."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('无效订单号')
        with self.billing._lock, closing(self.billing._connect()) as conn:
            row = conn.execute('SELECT provider_mode FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
        if row is None:
            raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')
        if row['provider_mode'] != 'manual_qr':
            raise PaymentConflictError('仅 manual_qr 订单允许人工核款批准；官方支付宝订单必须通过支付宝验签确认', code='not_manual_order')
        return self.confirm_payment(
            oid,
            provider_mode='manual_qr',
            provider_env='manual',
            provider_trade_no=receipt_ref,
            amount_cents=amount_cents,
            source='manual_approve',
            operator_note=operator_note,
        )

    def _cancel_order_conn(
        self,
        conn: sqlite3.Connection,
        oid: str,
        *,
        reason: str,
        now_s: str,
        close_review: bool = True,
    ) -> sqlite3.Row:
        row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
        if row is None:
            raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')
        if row['status'] != 'pending_payment':
            raise PaymentConflictError(f'仅待支付订单可取消（当前状态：{row["status"]}）')
        conn.execute(
            "UPDATE payment_orders SET status='cancelled', review_reason=?, updated_at=? WHERE order_id=?",
            (str(reason or '')[:200], now_s, oid),
        )
        conn.execute(
            "UPDATE capacity_reservations SET status='released', updated_at=? WHERE slot_key=? AND status='reserved'",
            (now_s, oid),
        )
        if close_review:
            self._close_review_request_conn(conn, oid, decision='cancelled', now_s=now_s)
        return conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()

    def cancel_order(self, order_id: str, *, reason: str = 'operator_cancelled') -> dict[str, Any]:
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('无效订单号')
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                updated = self._cancel_order_conn(conn, oid, reason=reason, now_s=now_s, close_review=True)
                conn.execute('COMMIT')
                return {'ok': True, 'order': self._format_order_operator(updated)}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def fulfill_late_order(
        self,
        order_id: str,
        *,
        receipt_ref: str = '',
        amount_cents: int | None = None,
        operator_note: str = '',
    ) -> dict[str, Any]:
        """Explicit operator recovery for paid_late_review (or expired manual_qr) orders with strict re-checks."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        clean_ref = str(receipt_ref or '').strip()
        if clean_ref and not TRADE_NO_RE.fullmatch(clean_ref):
            raise PaymentError('收款流水号格式无效', status=400, code='invalid_trade_no')
        clean_note = _sanitize_single_line_text(operator_note, field_name='补开通备注', max_chars=180)
        if amount_cents is not None and (type(amount_cents) is not int or not 1 <= amount_cents <= MAX_ORDER_CENTS):
            raise PaymentError('确认金额格式无效', status=400, code='invalid_amount')

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                self._reap_expired_conn(conn, now_s)

                order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if order is None:
                    raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')

                cur_status = str(order['status'])
                if cur_status not in ('paid_late_review', 'expired'):
                    raise PaymentConflictError(
                        f'仅 paid_late_review 或已过期 manual_qr 订单支持补开通（当前状态：{cur_status}）',
                        code='late_fulfill_status_invalid',
                    )
                if conn.execute('SELECT 1 FROM entitlement_grants WHERE order_id=?', (oid,)).fetchone() is not None:
                    raise PaymentConflictError('该订单已发放权益凭证，拒绝重复补开通', code='already_granted')
                if order['activation_claimed_at'] != '':
                    raise PaymentConflictError('该订单已领取激活凭据，拒绝重复补开通', code='already_claimed')

                expected_cents = int(order['price_cents'])
                mode = str(order['provider_mode'])
                prov_env = str(order['provider_env'])

                if cur_status == 'paid_late_review':
                    existing_trade = str(order['provider_trade_no'] or '').strip()
                    if not existing_trade:
                        raise PaymentConflictError('迟付订单缺少已登记收款流水号，无法补开通', code='missing_receipt')
                    if clean_ref and not hmac.compare_digest(existing_trade, clean_ref):
                        raise PaymentConflictError(
                            '传入的流水号与迟付订单已登记流水不一致，拒绝重复记账',
                            code='receipt_mismatch',
                        )
                    rec = conn.execute(
                        'SELECT * FROM payment_receipts WHERE provider_mode=? AND provider_trade_no=?',
                        (mode, existing_trade),
                    ).fetchone()
                    if rec is None or rec['order_id'] != oid:
                        raise PaymentConflictError('迟付收款流水归属核验失败', code='receipt_mismatch')
                    if int(order['paid_amount_cents']) != expected_cents or int(rec['amount_cents']) != expected_cents:
                        raise PaymentConflictError('迟付实收金额与订单金额不一致，请人工退款核对', code='amount_mismatch')
                    if amount_cents is not None and amount_cents != expected_cents:
                        raise PaymentError('确认金额与订单金额不一致', status=400, code='amount_mismatch')
                    eff_trade = existing_trade
                else:
                    # status == 'expired': ONLY manual_qr can be verified offline with real bank/Alipay receipt.
                    if mode != 'manual_qr' or prov_env != 'manual':
                        raise PaymentConflictError(
                            '官方支付宝已过期订单必须先通过真实签名通知/查单入账至 paid_late_review 后再补开通',
                            code='official_receipt_required',
                        )
                    if not clean_ref:
                        raise PaymentError('补开已过期个人码订单必须提供真实收款流水号 --receipt-ref', status=400, code='receipt_required')
                    if amount_cents is None or amount_cents != expected_cents:
                        raise PaymentError('实收金额必须与订单金额精确一致（分）', status=400, code='amount_mismatch')
                    dup = conn.execute(
                        'SELECT order_id FROM payment_receipts WHERE provider_mode=? AND provider_trade_no=?',
                        (mode, clean_ref),
                    ).fetchone()
                    if dup is not None:
                        raise PaymentConflictError(
                            f'收款流水 {clean_ref} 已被订单 {dup["order_id"]} 登记，拒绝重复入账',
                            code='duplicate_receipt_conflict',
                        )
                    conn.execute(
                        '''INSERT INTO payment_receipts(
                            provider_mode, provider_trade_no, provider_env, order_id,
                            amount_cents, source, operator_note, received_at
                        ) VALUES (?, ?, ?, ?, ?, 'manual_fulfill_late', ?, ?)''',
                        (mode, clean_ref, prov_env, oid, expected_cents, clean_note or 'late_fulfill', now_s),
                    )
                    eff_trade = clean_ref

                audit_detail = {
                    'previous_status': cur_status,
                    'receipt_ref': eff_trade,
                    'amount_cents': expected_cents,
                    'note': clean_note,
                }
                if order['order_type'] == 'topup':
                    tid = str(order['target_tenant_id'])
                    expected_iid = str(order['target_instance_id'])
                    plan = json.loads(order['plan_snapshot_json'])
                    ext_days = int(plan.get('extend_days') or 0)
                    up_daily = plan.get('daily_token_limit') if ext_days > 0 else None
                    up_rpm = int(plan['rpm_limit']) if (ext_days > 0 and plan.get('rpm_limit') is not None) else None
                    acct_after = self.billing._apply_topup_conn(
                        conn,
                        tid,
                        delta_microcredits=int(plan.get('credit_microcredits') or 0),
                        delta_tokens=int(plan.get('grant_tokens') or 0),
                        extend_days=ext_days if ext_days > 0 else None,
                        upgrade_daily_token_limit=int(up_daily) if up_daily is not None else None,
                        upgrade_rpm_limit=up_rpm,
                        note=f'迟付补入账 {oid} ({plan.get("id", "")})',
                        expected_instance_id=expected_iid,
                        require_active=True,
                        preserve_unlimited=True,
                        grant_order_id=oid,
                        grant_type='topup',
                        now_dt=now_dt,
                    )
                    conn.execute(
                        '''UPDATE payment_orders
                           SET status='completed', review_reason='', provider_trade_no=?,
                               paid_amount_cents=?, paid_at=CASE WHEN paid_at='' THEN ? ELSE paid_at END,
                               confirm_source=CASE WHEN confirm_source='' THEN 'manual_fulfill_late' ELSE confirm_source END,
                               updated_at=?
                           WHERE order_id=? AND status IN ('paid_late_review', 'expired')''',
                        (eff_trade, expected_cents, now_s, now_s, oid),
                    )
                    self._close_review_request_conn(conn, oid, decision='approved', now_s=now_s)
                    conn.execute(
                        'INSERT INTO payment_audit_events(id, order_id, action, detail_json, created_at) VALUES (?,?,?,?,?)',
                        (secrets.token_hex(12), oid, 'fulfill_late_topup', json.dumps(audit_detail, ensure_ascii=False), now_s),
                    )
                    updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    conn.execute('COMMIT')
                    return {
                        'ok': True,
                        'fulfilled_late': True,
                        'order': self._format_order_operator(updated),
                        'account': self.billing._format_account(acct_after),
                    }

                # New-tenant late recovery: re-evaluate live capacity atomically and reclaim slot_key=order_id.
                cap = self._evaluate_capacity_conn(conn, now_dt)
                if not cap['available']:
                    raise CapacityFullError(cap.get('reason') or '当前容量名额或内存不足，暂无法补开通新租户')
                conn.execute(
                    '''INSERT INTO capacity_reservations(
                        slot_key, kind, status, tenant_id, instance_id, created_at, expires_at, updated_at
                    ) VALUES (?, 'order', 'reserved', '', '', ?, '', ?)
                    ON CONFLICT(slot_key) DO UPDATE SET
                        status='reserved', tenant_id='', instance_id='', expires_at='', updated_at=excluded.updated_at''',
                    (oid, now_s, now_s),
                )
                changed = conn.execute(
                    '''UPDATE payment_orders
                       SET status='paid_pending_provision', review_reason='',
                           provider_trade_no=?, paid_amount_cents=?,
                           paid_at=CASE WHEN paid_at='' THEN ? ELSE paid_at END,
                           confirm_source=CASE WHEN confirm_source='' THEN 'manual_fulfill_late' ELSE confirm_source END,
                           provision_stage='', provision_worker_id='', provision_lease_until='',
                           provision_error='', updated_at=?
                       WHERE order_id=? AND status IN ('paid_late_review', 'expired')''',
                    (eff_trade, expected_cents, now_s, now_s, oid),
                ).rowcount
                if changed != 1:
                    raise PaymentConflictError('订单状态已变化，拒绝补开通', code='state_race')
                self._close_review_request_conn(conn, oid, decision='approved', now_s=now_s)
                conn.execute(
                    'INSERT INTO payment_audit_events(id, order_id, action, detail_json, created_at) VALUES (?,?,?,?,?)',
                    (secrets.token_hex(12), oid, 'fulfill_late_new_tenant', json.dumps(audit_detail, ensure_ascii=False), now_s),
                )
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'fulfilled_late': True,
                    'order': self._format_order_operator(updated),
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    # -----------------------------------------------------------------------
    # Manual-QR Buyer Review Trigger & One-Tap Mobile Review Token Lifecycle
    # -----------------------------------------------------------------------
    def request_manual_review(
        self,
        order_id: str,
        *,
        order_secret: str,
        buyer_note: str = '',
    ) -> dict[str, Any]:
        """Buyer-triggered review notification request for a pending manual_qr order (opens fixed 24h review grace)."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        if not isinstance(order_secret, str) or len(order_secret) < 16 or not order_secret.isascii():
            raise PaymentError('缺少有效的订单访问密钥', status=403, code='forbidden')
        supplied_hash = sha256_text(order_secret)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if row is None or not hmac.compare_digest(row['order_secret_hash'], supplied_hash):
                    raise PaymentError('订单不存在或访问密钥无效', status=403, code='forbidden')
                if row['provider_mode'] != 'manual_qr' or row['provider_env'] != 'manual':
                    raise PaymentConflictError('仅个人收款码订单支持人工核款提醒', code='not_manual_order')
                existing = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone()
                if existing is not None:
                    if row['status'] != 'pending_payment' or row['expires_at'] <= now_s:
                        raise PaymentConflictError('仅未过期的待支付订单可发起核款提醒', code='order_not_pending')
                    conn.execute('COMMIT')
                    return {
                        'ok': True,
                        'already_requested': True,
                        'order': self._format_order_client(row, now_s, review_row=existing),
                    }

                # First legitimate notify-paid must occur BEFORE the original 15-minute payment cutoff!
                pay_cutoff = str(row['payment_expires_at'] or '') if 'payment_expires_at' in row.keys() else ''
                eff_pay_cutoff = pay_cutoff or str(row['expires_at'])
                if row['status'] != 'pending_payment' or eff_pay_cutoff <= now_s or row['expires_at'] <= now_s:
                    raise PaymentConflictError('仅未过期的待支付订单可发起核款提醒', code='order_not_pending')

                # Bound 24-hour review slot hoarding globally and per buyer IP.
                global_rev = int(conn.execute(
                    "SELECT COUNT(*) FROM payment_review_requests r "
                    "JOIN payment_orders o ON o.order_id = r.order_id "
                    "WHERE o.status='pending_payment' AND r.review_decision='' AND o.expires_at > ?",
                    (now_s,),
                ).fetchone()[0])
                if global_rev >= self.max_global_pending_review:
                    raise RateLimitError('当前待人工核款订单较多，请稍后再试或联系管理员')
                ip_hash = str(row['client_ip_hash'] or '')
                if ip_hash:
                    ip_rev = int(conn.execute(
                        "SELECT COUNT(*) FROM payment_review_requests r "
                        "JOIN payment_orders o ON o.order_id = r.order_id "
                        "WHERE o.client_ip_hash=? AND o.status='pending_payment' AND r.review_decision='' AND o.expires_at > ?",
                        (ip_hash, now_s),
                    ).fetchone()[0])
                    if ip_rev >= self.max_pending_review_per_ip:
                        raise RateLimitError('您已有待核款订单正在处理，请等待管理员确认后再提交新单')

                clean_note = _sanitize_single_line_text(buyer_note, field_name='付款说明', max_chars=MAX_BUYER_NOTE_CHARS)
                _, seal_key = _ensure_claim_seal_key_conn(conn, self.dir, clock=self.clock)
                salt = secrets.token_hex(16)
                token = _derive_review_token(seal_key, order_id=oid, salt=salt)
                token_hash = sha256_text(token)
                # Open fixed 24-hour admin review window decoupled from the original 15-minute payment deadline!
                review_exp_s = utc_now_iso(now_dt + timedelta(seconds=self.review_grace_seconds))
                if review_exp_s < row['expires_at']:
                    review_exp_s = row['expires_at']
                conn.execute(
                    '''UPDATE payment_orders
                       SET payment_expires_at = CASE WHEN payment_expires_at='' THEN expires_at ELSE payment_expires_at END,
                           review_expires_at = ?,
                           expires_at = ?,
                           updated_at = ?
                       WHERE order_id = ? AND status = 'pending_payment' ''',
                    (review_exp_s, review_exp_s, now_s, oid),
                )
                conn.execute(
                    "UPDATE capacity_reservations SET expires_at=?, updated_at=? WHERE slot_key=? AND status='reserved'",
                    (review_exp_s, now_s, oid),
                )
                conn.execute(
                    '''INSERT INTO payment_review_requests(
                        order_id, buyer_note, requested_at, notify_status, notify_attempts,
                        notify_next_attempt_at, notify_lease_worker_id, notify_lease_gen, notify_lease_until,
                        notify_owner_id, notify_last_error, notified_at,
                        review_token_salt, review_token_hash, review_token_expires_at,
                        review_token_consumed_at, review_decision, updated_at
                    ) VALUES (?, ?, ?, 'pending', 0, ?, '', 0, '', '', '', '', ?, ?, ?, '', '', ?)''',
                    (oid, clean_note, now_s, now_s, salt, token_hash, review_exp_s, now_s),
                )
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                rev_row = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'already_requested': False,
                    'order': self._format_order_client(row, now_s, review_row=rev_row),
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def inspect_review_by_token(self, review_token: str) -> dict[str, Any]:
        """Strictly read-only inspection of a manual_qr review token (zero state/DB mutation)."""
        tok = str(review_token or '').strip()
        if not REVIEW_TOKEN_RE.fullmatch(tok):
            raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
        tok_hash = sha256_text(tok)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            # Both reads must see the same snapshot while a separate worker settles the order.
            conn.execute('BEGIN')
            rev = conn.execute('SELECT * FROM payment_review_requests WHERE review_token_hash=?', (tok_hash,)).fetchone()
            if rev is None:
                raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
            order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (rev['order_id'],)).fetchone()
            if order is None:
                raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
            now_s = utc_now_iso(self.clock())
            if rev['review_token_expires_at'] and rev['review_token_expires_at'] <= now_s:
                raise PaymentError('审核链接已过期或订单已关闭', status=410, code='review_expired')
            if order['status'] == 'pending_payment' and order['expires_at'] <= now_s:
                raise PaymentError('审核链接已过期或订单已关闭', status=410, code='review_expired')
            actionable = bool(
                order['provider_mode'] == 'manual_qr'
                and order['provider_env'] == 'manual'
                and order['status'] == 'pending_payment'
                and rev['review_token_consumed_at'] == ''
                and rev['review_decision'] == ''
                and order['expires_at'] > now_s
            )
            return {
                'ok': True,
                'review': self._format_review_summary(
                    order,
                    rev,
                    actionable=actionable,
                    include_details=actionable,
                ),
            }

    def approve_review_by_token(
        self,
        review_token: str,
        *,
        order_id: str,
        amount_cents: int,
        receipt_ref: str = '',
        operator_note: str = '',
        _after_settle_hook=None,
    ) -> dict[str, Any]:
        """Atomically verify single-use review token, settle manual_qr order, and consume token in ONE transaction."""
        tok = str(review_token or '').strip()
        if not REVIEW_TOKEN_RE.fullmatch(tok):
            raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        if type(amount_cents) is not int or not 1 <= amount_cents <= MAX_ORDER_CENTS:
            raise PaymentError('确认金额格式无效', status=400, code='invalid_amount')
        raw_ref = _sanitize_single_line_text(receipt_ref, field_name='收款流水号', max_chars=80)
        is_synthetic = not bool(raw_ref)
        if is_synthetic:
            eff_ref = f'wx-one-tap-{oid}'
        else:
            if not TRADE_NO_RE.fullmatch(raw_ref):
                raise PaymentError('收款流水号格式无效（仅支持 4-80 位字母、数字、._-）', status=400, code='invalid_trade_no')
            eff_ref = raw_ref
        clean_note = _sanitize_single_line_text(operator_note, field_name='核款备注', max_chars=140)
        tag = '[wx-one-tap]' if is_synthetic else '[wx-review]'
        eff_note = f'{tag} {clean_note}'.strip()[:200]
        tok_hash = sha256_text(tok)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                self._reap_expired_conn(conn, now_s)

                rev = conn.execute('SELECT * FROM payment_review_requests WHERE review_token_hash=?', (tok_hash,)).fetchone()
                if rev is None:
                    raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
                order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (rev['order_id'],)).fetchone()
                if order is None:
                    raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')

                if rev['review_token_expires_at'] and rev['review_token_expires_at'] <= now_s:
                    raise PaymentError('审核链接已过期或订单已关闭', status=410, code='review_expired')
                if order['order_id'] != oid:
                    raise PaymentConflictError('订单号与审核链接不匹配', code='review_order_mismatch')
                if order['provider_mode'] != 'manual_qr' or order['provider_env'] != 'manual':
                    raise PaymentConflictError('仅个人收款码订单支持人工审核链接', code='not_manual_order')
                if rev['review_token_consumed_at'] != '' or rev['review_decision'] != '' or order['status'] != 'pending_payment':
                    raise PaymentConflictError('该订单已处理完成，无需重复操作', code='review_already_handled')
                if order['expires_at'] <= now_s:
                    raise PaymentError('审核链接已过期或订单已关闭', status=410, code='review_expired')

                # Validate exact integer fen BEFORE any receipt insertion so rejected requests leave zero receipt.
                if amount_cents != int(order['price_cents']):
                    raise PaymentError('确认金额与订单应付金额不一致，未入账', status=400, code='amount_mismatch')

                # Pre-check receipt uniqueness with sanitized web error (never leaks another order_id).
                dup_rec = conn.execute(
                    'SELECT order_id FROM payment_receipts WHERE provider_mode=? AND provider_trade_no=?',
                    ('manual_qr', eff_ref),
                ).fetchone()
                if dup_rec is not None:
                    raise PaymentConflictError('该收款流水号已被其他订单登记，请核对后重试', code='duplicate_receipt_conflict')

                settle = self._confirm_payment_conn(
                    conn,
                    oid,
                    mode='manual_qr',
                    provider_env='manual',
                    trade_no=eff_ref,
                    amount_cents=amount_cents,
                    src='manual_approve',
                    note=eff_note,
                    now_dt=now_dt,
                    now_s=now_s,
                    close_review=False,
                )
                if callable(_after_settle_hook):
                    _after_settle_hook(conn)
                settled_status = str((settle.get('order') or {}).get('status') or '')
                decision = 'approved' if settled_status in ('completed', 'paid_pending_provision') else 'closed'
                self._close_review_request_conn(conn, oid, decision=decision, now_s=now_s)
                updated_order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                updated_rev = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'decision': decision,
                    'outcome': settled_status,
                    'needs_review': bool(settle.get('needs_review')),
                    'synthetic_receipt': is_synthetic,
                    'review': self._format_review_summary(
                        updated_order,
                        updated_rev,
                        actionable=False,
                        include_details=False,
                    ),
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def cancel_review_by_token(
        self,
        review_token: str,
        *,
        order_id: str,
        reason: str = 'operator_cancelled_web',
        _after_cancel_hook=None,
    ) -> dict[str, Any]:
        """Atomically verify single-use review token, cancel pending manual_qr order, release slot & consume token."""
        tok = str(review_token or '').strip()
        if not REVIEW_TOKEN_RE.fullmatch(tok):
            raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        clean_reason = _sanitize_single_line_text(reason, field_name='取消原因', max_chars=120) or 'operator_cancelled_web'
        tok_hash = sha256_text(tok)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)

                rev = conn.execute('SELECT * FROM payment_review_requests WHERE review_token_hash=?', (tok_hash,)).fetchone()
                if rev is None:
                    raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')
                order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (rev['order_id'],)).fetchone()
                if order is None:
                    raise PaymentError('审核链接无效或已失效', status=404, code='invalid_review_token')

                if rev['review_token_expires_at'] and rev['review_token_expires_at'] <= now_s:
                    raise PaymentError('审核链接已过期或订单已关闭', status=410, code='review_expired')
                if order['order_id'] != oid:
                    raise PaymentConflictError('订单号与审核链接不匹配', code='review_order_mismatch')
                if order['provider_mode'] != 'manual_qr' or order['provider_env'] != 'manual':
                    raise PaymentConflictError('仅个人收款码订单支持人工审核链接', code='not_manual_order')
                if rev['review_token_consumed_at'] != '' or rev['review_decision'] != '' or order['status'] != 'pending_payment':
                    raise PaymentConflictError('该订单已处理完成，无需重复操作', code='review_already_handled')
                if order['expires_at'] <= now_s:
                    raise PaymentError('审核链接已过期或订单已关闭', status=410, code='review_expired')

                self._cancel_order_conn(conn, oid, reason=clean_reason, now_s=now_s, close_review=False)
                if callable(_after_cancel_hook):
                    _after_cancel_hook(conn)
                self._close_review_request_conn(conn, oid, decision='cancelled', now_s=now_s)
                updated_order = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                updated_rev = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'decision': 'cancelled',
                    'outcome': 'cancelled',
                    'review': self._format_review_summary(
                        updated_order,
                        updated_rev,
                        actionable=False,
                        include_details=False,
                    ),
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def claim_review_notification_lease(
        self,
        worker_id: str,
        *,
        lease_seconds: int = 60,
    ) -> dict[str, Any]:
        """Atomically claim one due manual-review notification with lease + fail-closed token re-derivation."""
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        lease_s = max(15, min(300, int(lease_seconds)))
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                until_s = utc_now_iso(now_dt + timedelta(seconds=lease_s))
                self._reap_expired_conn(conn, now_s)

                row = conn.execute(
                    '''SELECT r.*, o.order_type, o.plan_snapshot_json, o.currency, o.price_cents,
                              o.target_tenant_id, o.expires_at AS order_expires_at,
                              o.payment_expires_at AS order_payment_expires_at,
                              o.review_expires_at AS order_review_expires_at,
                              o.created_at AS order_created_at
                       FROM payment_review_requests r
                       JOIN payment_orders o ON o.order_id = r.order_id
                       WHERE o.provider_mode = 'manual_qr'
                         AND o.provider_env = 'manual'
                         AND o.status = 'pending_payment'
                         AND o.expires_at > ?
                         AND r.review_token_consumed_at = ''
                         AND r.review_decision = ''
                         AND r.notify_status = 'pending'
                         AND (r.notify_next_attempt_at = '' OR r.notify_next_attempt_at <= ?)
                         AND (r.notify_lease_until = '' OR r.notify_lease_until <= ?)
                       ORDER BY r.requested_at ASC, r.order_id ASC
                       LIMIT 1''',
                    (now_s, now_s, now_s),
                ).fetchone()
                if row is None:
                    conn.execute('COMMIT')
                    return {'ok': True, 'claimed': False}

                oid = row['order_id']
                if row['notify_attempts'] >= MAX_REVIEW_NOTIFY_ATTEMPTS:
                    # The last worker exited before acknowledging its lease.
                    failure = 'lease_expired'
                else:
                    _, seal_key = load_claim_seal_key(self.dir)
                    derived = _derive_review_token(seal_key, order_id=oid, salt=row['review_token_salt'])
                    failure = '' if hmac.compare_digest(sha256_text(derived), row['review_token_hash']) else 'seal_key_mismatch'
                if failure:
                    conn.execute(
                        '''UPDATE payment_review_requests
                           SET notify_status='failed', notify_last_error=?, notify_next_attempt_at='',
                               notify_lease_worker_id='', notify_lease_until='', updated_at=?
                           WHERE order_id=?''',
                        (failure, now_s, oid),
                    )
                    conn.execute('COMMIT')
                    return {'ok': True, 'claimed': False, 'error': failure, 'order_id': oid}

                cfg = load_alipay_config(self.dir)
                snap = json.loads(row['plan_snapshot_json'])
                new_gen = int(row['notify_lease_gen']) + 1
                new_attempts = int(row['notify_attempts']) + 1
                conn.execute(
                    '''UPDATE payment_review_requests
                       SET notify_lease_worker_id=?, notify_lease_gen=?, notify_lease_until=?,
                           notify_attempts=?, updated_at=?
                       WHERE order_id=?''',
                    (wid, new_gen, until_s, new_attempts, now_s, oid),
                )
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'claimed': True,
                    'notification': {
                        'order_id': oid,
                        'lease_gen': new_gen,
                        'attempts': new_attempts,
                        'max_attempts': MAX_REVIEW_NOTIFY_ATTEMPTS,
                        'order_type': row['order_type'],
                        'plan_name': snap.get('name', ''),
                        'currency': row['currency'],
                        'price_cents': int(row['price_cents']),
                        'price_cny': cents_to_cny_str(int(row['price_cents'])),
                        'target_tenant_id': row['target_tenant_id'] if row['order_type'] == 'topup' else '',
                        'has_buyer_note': bool(row['buyer_note']),
                        'created_at': row['order_created_at'],
                        'payment_expires_at': row['order_payment_expires_at'] or row['order_expires_at'],
                        'review_expires_at': row['order_review_expires_at'] or row['order_expires_at'],
                        'expires_at': row['order_expires_at'],
                        'public_domain': cfg['public_domain'],
                        'review_token': derived,
                    },
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def ack_review_notification_lease(
        self,
        order_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        outcome: str,
        owner_notification_id: str = '',
        error_message: str = '',
        retry_delay_seconds: int = 15,
    ) -> dict[str, Any]:
        """Lease-checked acknowledgment after host dispatches a review notification to owner backend."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('无效订单号')
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        if outcome not in ('queued', 'failed'):
            raise PaymentError('无效通知回报结果（仅支持 queued / failed）')
        safe_err = redact_review_tokens(str(error_message or '')).strip()[:200]
        owner_nid = str(owner_notification_id or '').strip()[:80]

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                row = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone()
                if row is None:
                    raise PaymentError(f'审核记录不存在：{oid}', status=404, code='review_not_found')
                if row['notify_lease_worker_id'] != wid or int(row['notify_lease_gen']) != int(lease_gen):
                    raise PaymentConflictError('审核通知租约已失效或被其他进程接管', code='lease_lost')
                if outcome == 'queued':
                    conn.execute(
                        '''UPDATE payment_review_requests
                           SET notify_status='queued', notify_owner_id=?, notified_at=?,
                               notify_last_error='', notify_next_attempt_at='',
                               notify_lease_worker_id='', notify_lease_until='', updated_at=?
                           WHERE order_id=?''',
                        (owner_nid, now_s, now_s, oid),
                    )
                    new_status = 'queued'
                else:
                    delay_s = max(0, min(600, int(retry_delay_seconds)))
                    if int(row['notify_attempts']) >= MAX_REVIEW_NOTIFY_ATTEMPTS or delay_s == 0:
                        new_status = 'failed'
                        next_at = ''
                    else:
                        new_status = 'pending'
                        next_at = utc_now_iso(now_dt + timedelta(seconds=delay_s))
                    conn.execute(
                        '''UPDATE payment_review_requests
                           SET notify_status=?, notify_last_error=?, notify_next_attempt_at=?,
                               notify_lease_worker_id='', notify_lease_until='', updated_at=?
                           WHERE order_id=?''',
                        (new_status, safe_err or 'dispatch_failed', next_at, now_s, oid),
                    )
                conn.execute('COMMIT')
                return {'ok': True, 'order_id': oid, 'notify_status': new_status}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def get_order_for_client(self, order_id: str, *, order_secret: str) -> dict[str, Any]:
        """Authenticated client status poll (strictly verified against order_secret_hash; zero private leaks)."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        if not isinstance(order_secret, str) or len(order_secret) < 16 or not order_secret.isascii():
            raise PaymentError('缺少有效的订单查询密钥', status=403, code='forbidden')
        supplied_hash = sha256_text(order_secret)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                auth = conn.execute('SELECT order_secret_hash FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if auth is None or not hmac.compare_digest(auth['order_secret_hash'], supplied_hash):
                    raise PaymentError('订单不存在或访问密钥无效', status=403, code='forbidden')
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                rev_row = conn.execute('SELECT * FROM payment_review_requests WHERE order_id=?', (oid,)).fetchone()
                grant_row = conn.execute(
                    'SELECT extend_days FROM entitlement_grants WHERE order_id=?', (oid,)
                ).fetchone()
                applied_days = int(grant_row['extend_days']) if grant_row is not None else None
                wx_eligible = self._is_order_wechat_bind_eligible_conn(conn, row, now_s)
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return self._format_order_client(
            row, now_s, review_row=rev_row, wechat_bind_eligible=wx_eligible,
            applied_extend_days=applied_days,
        )

    def mark_order_queried(self, order_id: str) -> None:
        now_s = utc_now_iso(self.clock())
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                conn.execute('UPDATE payment_orders SET last_query_at=? WHERE order_id=?', (now_s, order_id))
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    # -----------------------------------------------------------------------
    # Host Provisioner Lease & Crash Recovery
    # -----------------------------------------------------------------------
    def claim_provision_lease(
        self,
        worker_id: str,
        *,
        lease_seconds: int = 180,
        allowed_provider_envs: set[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        lease_s = max(15, min(900, int(lease_seconds)))
        if allowed_provider_envs is None:
            cfg = load_alipay_config(self.dir)
            envs = (cfg['provider_env'],)
        else:
            envs = tuple(sorted({str(e).strip() for e in allowed_provider_envs if str(e).strip() in ('prod', 'sandbox', 'manual')}))
            if not envs:
                raise PaymentError('未指定有效的 provider_env')
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        until_s = utc_now_iso(now_dt + timedelta(seconds=lease_s))
        placeholders = ','.join('?' for _ in envs)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                self._reap_expired_conn(conn, now_s)
                row = conn.execute(
                    f'''SELECT * FROM payment_orders
                        WHERE order_type='new_tenant'
                          AND provider_env IN ({placeholders})
                          AND (
                              status='paid_pending_provision'
                              OR (status='provisioning' AND (provision_lease_until = '' OR provision_lease_until <= ?))
                          )
                        ORDER BY created_at ASC
                        LIMIT 1''',
                    (*envs, now_s),
                ).fetchone()
                if row is None:
                    conn.execute('COMMIT')
                    return {'ok': True, 'claimed': False, 'order': None}
                oid = row['order_id']
                next_gen = int(row['provision_lease_gen']) + 1
                conn.execute(
                    '''UPDATE payment_orders
                       SET status='provisioning', provision_worker_id=?,
                           provision_lease_gen=?, provision_lease_until=?, updated_at=?
                       WHERE order_id=?''',
                    (wid, next_gen, until_s, now_s, oid),
                )
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'claimed': True,
                    'order': self._format_order_operator(updated),
                    'plan_snapshot': json.loads(updated['plan_snapshot_json']),
                    'lease_gen': next_gen,
                    'lease_until': until_s,
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def save_provision_progress(
        self,
        order_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        stage: str,
        target_tenant_id: str | None = None,
        target_instance_id: str | None = None,
        lease_seconds: int = 180,
    ) -> dict[str, Any]:
        oid = str(order_id or '').strip()
        wid = str(worker_id or '').strip()
        stg = str(stage or '').strip()[:40]
        if not ORDER_ID_RE.fullmatch(oid) or not WORKER_ID_RE.fullmatch(wid) or not stg:
            raise PaymentError('参数无效')
        tid = validate_tenant_id(target_tenant_id) if target_tenant_id else ''
        iid = validate_instance_id(target_instance_id) if target_instance_id else ''
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        until_s = utc_now_iso(now_dt + timedelta(seconds=max(15, min(900, int(lease_seconds)))))

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if row is None:
                    raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')
                if (
                    row['status'] != 'provisioning'
                    or row['provision_worker_id'] != wid
                    or int(row['provision_lease_gen']) != int(lease_gen)
                    or not row['provision_lease_until']
                    or row['provision_lease_until'] <= now_s
                ):
                    raise PaymentConflictError('开通租约已失效或归属其他工作进程，拒绝推进阶段', code='lease_lost')
                cur_tid = str(row['target_tenant_id'] or '')
                cur_iid = str(row['target_instance_id'] or '')
                if tid and cur_tid and cur_tid != tid:
                    raise PaymentConflictError('订单已绑定其他 tenant_id，禁止修改归属', code='tenant_binding_mismatch')
                if iid and cur_iid and cur_iid != iid:
                    raise PaymentConflictError('订单已绑定其他 instance_id，禁止修改归属', code='instance_binding_mismatch')
                final_tid = cur_tid or tid
                final_iid = cur_iid or iid
                conn.execute(
                    '''UPDATE payment_orders
                       SET provision_stage=?, target_tenant_id=?, target_instance_id=?,
                           provision_lease_until=?, updated_at=?
                       WHERE order_id=?''',
                    (stg, final_tid, final_iid, until_s, now_s, oid),
                )
                if final_tid or final_iid:
                    conn.execute(
                        'UPDATE capacity_reservations SET tenant_id=?, instance_id=?, updated_at=? WHERE slot_key=?',
                        (final_tid, final_iid, now_s, oid),
                    )
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {'ok': True, 'order': self._format_order_operator(updated)}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def complete_provision(
        self,
        order_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        tenant_id: str,
        instance_id: str,
        mcp_url: str,
        mcp_token: str,
        wechat_bind_token: str = '',
        legacy_mcp_bind_allowed: bool | None = None,
    ) -> dict[str, Any]:
        """Seal one-time mcp_token (and optional dedicated wechat_bind_token) with AES-256-GCM + AAD."""
        oid = str(order_id or '').strip()
        wid = str(worker_id or '').strip()
        tid = validate_tenant_id(tenant_id)
        iid = validate_instance_id(instance_id)
        if not ORDER_ID_RE.fullmatch(oid) or not WORKER_ID_RE.fullmatch(wid) or not iid:
            raise PaymentError('完成开通参数无效')
        url_clean = str(mcp_url or '').strip()
        if not url_clean.startswith('https://') or f'/t/{tid}/api/v1/mcp' not in url_clean or len(url_clean) > 300:
            raise PaymentError('无效的租户 MCP URL')
        tok_clean = str(mcp_token or '').strip()
        if len(tok_clean) < 24 or len(tok_clean) > 512 or not tok_clean.isascii() or any(c.isspace() for c in tok_clean):
            raise PaymentError('无效的 MCP Token')
        wb_clean = str(wechat_bind_token or '').strip()
        if wb_clean:
            if len(wb_clean) < 24 or len(wb_clean) > 512 or not wb_clean.isascii() or any(c.isspace() for c in wb_clean):
                raise PaymentError('无效的微信独立重连凭据')
            if hmac.compare_digest(wb_clean, tok_clean):
                raise PaymentError('微信独立重连凭据不能与 MCP 令牌相同')
        eff_legacy_mcp = (not bool(wb_clean)) if legacy_mcp_bind_allowed is None else bool(legacy_mcp_bind_allowed)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if row is None:
                    raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')
                if row['order_type'] != 'new_tenant':
                    raise PaymentConflictError('仅新购订单允许生成一次性领取件')
                if row['activation_claimed_at'] != '':
                    raise PaymentConflictError('该订单领取件已被领取，禁止重新封装复活', code='already_claimed')
                if row['activation_expires_at'] != '' and row['activation_expires_at'] <= now_s:
                    raise PaymentConflictError('该订单领取件已过期，禁止重新封装复活', code='activation_expired')
                if (
                    row['status'] != 'provisioning'
                    or row['provision_worker_id'] != wid
                    or int(row['provision_lease_gen']) != int(lease_gen)
                    or not row['provision_lease_until']
                    or row['provision_lease_until'] <= now_s
                ):
                    raise PaymentConflictError('开通租约已失效或归属其他工作进程，拒绝完成开通', code='lease_lost')
                if row['target_tenant_id'] != tid or row['target_instance_id'] != iid:
                    raise PaymentConflictError('完成开通的租户/实例归属与订单绑定不符', code='binding_mismatch')

                acct = conn.execute('SELECT status, instance_id FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if acct is None or acct['status'] != 'active' or not hmac.compare_digest(str(acct['instance_id'] or ''), iid):
                    raise PaymentConflictError('计费账户缺失或实例代次不匹配，拒绝完成开通', code='billing_account_mismatch')
                grant = conn.execute(
                    "SELECT 1 FROM entitlement_grants WHERE order_id=? AND tenant_id=? "
                    "AND instance_id=? AND grant_type='new_tenant_initial'", (oid, tid, iid),
                ).fetchone()
                if grant is None:
                    raise PaymentConflictError('尚未登记开户初始赠额凭证，拒绝完成开通', code='missing_initial_grant')

                key_ver, key_bytes = load_claim_seal_key(self.dir)
                claim_exp_s = utc_now_iso(now_dt + timedelta(seconds=self.claim_ttl_seconds))
                nonce = secrets.token_bytes(12)
                aad = _activation_aad(
                    order_id=oid, tenant_id=tid, instance_id=iid,
                    expires_at=claim_exp_s, key_version=key_ver,
                )
                ct = AESGCM(key_bytes).encrypt(nonce, tok_clean.encode('utf-8'), aad)
                nonce_b64 = base64.b64encode(nonce).decode('ascii')
                ct_b64 = base64.b64encode(ct).decode('ascii')

                wb_nonce_b64 = ''
                wb_ct_b64 = ''
                wb_key_ver = 0
                wb_hash = ''
                if wb_clean:
                    wb_hash = sha256_text(wb_clean)
                    if self._bind_hash_revoked_conn(conn, tid, iid, wb_hash):
                        raise PaymentConflictError('该实例的微信重连凭据已轮换，拒绝发布旧授权', code='bind_auth_revoked')
                    wb_nonce = secrets.token_bytes(12)
                    wb_aad = _wechat_bind_token_claim_aad(
                        order_id=oid, tenant_id=tid, instance_id=iid,
                        expires_at=claim_exp_s, key_version=key_ver,
                    )
                    wb_ct = AESGCM(key_bytes).encrypt(wb_nonce, wb_clean.encode('utf-8'), wb_aad)
                    wb_nonce_b64 = base64.b64encode(wb_nonce).decode('ascii')
                    wb_ct_b64 = base64.b64encode(wb_ct).decode('ascii')
                    wb_key_ver = key_ver

                conn.execute(
                    '''UPDATE payment_orders
                       SET status='completed', provision_stage='completed', provision_error='',
                           activation_nonce_b64=?, activation_ciphertext_b64=?,
                           activation_key_version=?, activation_expires_at=?,
                           activation_mcp_url=?,
                           wechat_bind_nonce_b64=?, wechat_bind_ciphertext_b64=?,
                           wechat_bind_key_version=?, updated_at=?
                       WHERE order_id=?''',
                    (
                        nonce_b64, ct_b64, key_ver, claim_exp_s, url_clean,
                        wb_nonce_b64, wb_ct_b64, wb_key_ver, now_s, oid,
                    ),
                )
                conn.execute(
                    "UPDATE capacity_reservations SET status='committed', tenant_id=?, instance_id=?, expires_at='', updated_at=? WHERE slot_key=?",
                    (tid, iid, now_s, oid),
                )
                # Publish initial MCP token hash, dedicated wechat_bind hash & fixed-deadline order WeChat bind grant atomically.
                tok_hash = sha256_text(tok_clean)
                if self._mcp_hash_revoked_conn(conn, tid, iid, tok_hash):
                    raise PaymentConflictError('该实例的 MCP 令牌已轮换，拒绝发布旧授权', code='bind_auth_revoked')
                existing_auth = conn.execute(
                    'SELECT bind_auth_gen, host_sync_seq, wechat_enabled, wechat_sidecar_running, wechat_disabled_by_admin '
                    'FROM tenant_auth_hashes WHERE tenant_id=?',
                    (tid,),
                ).fetchone()
                bind_gen = int(existing_auth['bind_auth_gen']) + 1 if existing_auth is not None else 1
                sync_seq = int(existing_auth['host_sync_seq']) if existing_auth is not None else 0
                conn.execute(
                    '''INSERT INTO tenant_auth_hashes(
                           tenant_id, instance_id, mcp_token_hash, wechat_bind_token_hash,
                           legacy_mcp_bind_allowed, bind_auth_gen, host_sync_seq,
                           applied, managed_billing, wechat_enabled, wechat_sidecar_running,
                           wechat_disabled_by_admin, updated_at, verified_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, 0, 0, 0, ?, ?)
                       ON CONFLICT(tenant_id) DO UPDATE SET
                           instance_id=excluded.instance_id,
                           mcp_token_hash=excluded.mcp_token_hash,
                           wechat_bind_token_hash=excluded.wechat_bind_token_hash,
                           legacy_mcp_bind_allowed=excluded.legacy_mcp_bind_allowed,
                           bind_auth_gen=excluded.bind_auth_gen,
                           applied=1,
                           managed_billing=1,
                           wechat_enabled=CASE WHEN tenant_auth_hashes.instance_id=excluded.instance_id
                                               THEN tenant_auth_hashes.wechat_enabled ELSE 0 END,
                           wechat_sidecar_running=CASE WHEN tenant_auth_hashes.instance_id=excluded.instance_id
                                                       THEN tenant_auth_hashes.wechat_sidecar_running ELSE 0 END,
                           wechat_disabled_by_admin=CASE WHEN tenant_auth_hashes.instance_id=excluded.instance_id
                                                         THEN tenant_auth_hashes.wechat_disabled_by_admin ELSE 0 END,
                           verified_at=excluded.verified_at,
                           updated_at=excluded.updated_at''',
                    (tid, iid, tok_hash, wb_hash, 1 if eff_legacy_mcp else 0, bind_gen, sync_seq, now_s, now_s),
                )
                conn.execute(
                    '''INSERT OR REPLACE INTO order_wechat_bind_grants(
                           order_id, tenant_id, instance_id, bind_auth_gen, expires_at, revoked_at, created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, '', ?, ?)''',
                    (oid, tid, iid, bind_gen, claim_exp_s, now_s, now_s),
                )
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {'ok': True, 'order': self._format_order_operator(updated)}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def fail_provision(
        self,
        order_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        error_message: str,
        permanent: bool = False,
    ) -> dict[str, Any]:
        oid = str(order_id or '').strip()
        wid = str(worker_id or '').strip()
        now_s = utc_now_iso(self.clock())
        next_status = 'needs_review' if permanent else 'paid_pending_provision'
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if row is None:
                    raise PaymentError(f'订单不存在：{oid}', status=404, code='order_not_found')
                if (
                    row['status'] != 'provisioning'
                    or row['provision_worker_id'] != wid
                    or int(row['provision_lease_gen']) != int(lease_gen)
                ):
                    raise PaymentConflictError('开通租约已失效，拒绝回退状态', code='lease_lost')
                conn.execute(
                    '''UPDATE payment_orders
                       SET status=?, provision_lease_until='', provision_error=?,
                           review_reason=CASE WHEN ? THEN ? ELSE review_reason END,
                           updated_at=?
                       WHERE order_id=?''',
                    (next_status, str(error_message or '')[:300], 1 if permanent else 0, str(error_message or '')[:200], now_s, oid),
                )
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {'ok': True, 'order': self._format_order_operator(updated)}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def claim_activation(self, order_id: str, *, order_secret: str) -> dict[str, Any]:
        """Atomically verify secret/TTL/instance, decrypt one-time mcp_token, and WIPE ciphertext BEFORE returning."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        if not isinstance(order_secret, str) or len(order_secret) < 16 or not order_secret.isascii():
            raise PaymentError('缺少有效的订单领取密钥', status=403, code='forbidden')
        supplied_hash = sha256_text(order_secret)
        key_ver, key_bytes = load_claim_seal_key(self.dir)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if row is None or not hmac.compare_digest(row['order_secret_hash'], supplied_hash):
                    conn.execute('COMMIT')
                    raise PaymentError('订单不存在或领取密钥无效', status=403, code='forbidden')
                if row['order_type'] != 'new_tenant':
                    conn.execute('COMMIT')
                    raise PaymentError('续费订单不提供凭据领取', status=400, code='not_claimable')
                if row['status'] != 'completed':
                    conn.execute('COMMIT')
                    raise PaymentError('订单尚未完成开通，暂不可领取', status=409, code='not_ready')
                if row['activation_claimed_at'] != '':
                    conn.execute('COMMIT')
                    raise PaymentError('接入凭据已被领取，如需重置请联系管理员轮换令牌', status=410, code='already_claimed')
                if not row['activation_ciphertext_b64'] or not row['activation_nonce_b64']:
                    conn.execute('COMMIT')
                    raise PaymentError('接入凭据已过期或已清除，请联系管理员核实轮换', status=410, code='activation_expired')
                if row['activation_expires_at'] and row['activation_expires_at'] <= now_s:
                    conn.execute(
                        "UPDATE payment_orders SET activation_ciphertext_b64='', activation_nonce_b64='', updated_at=? WHERE order_id=?",
                        (now_s, oid),
                    )
                    conn.execute('COMMIT')
                    raise PaymentError('接入凭据已超过 30 分钟领取期限，请联系管理员核实轮换', status=410, code='activation_expired')

                tid = row['target_tenant_id']
                iid = row['target_instance_id']
                acct = conn.execute('SELECT status, instance_id FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if acct is None or acct['status'] != 'active' or not hmac.compare_digest(str(acct['instance_id'] or ''), iid):
                    conn.execute('COMMIT')
                    raise PaymentError('目标租户实例状态已变更，已拦截领取', status=409, code='instance_changed')

                if int(row['activation_key_version']) != key_ver:
                    conn.execute('COMMIT')
                    raise PaymentError('领取密钥版本不匹配，请联系管理员轮换令牌', status=409, code='key_version_mismatch')
                try:
                    nonce = base64.b64decode(row['activation_nonce_b64'].encode('ascii'), validate=True)
                    ct = base64.b64decode(row['activation_ciphertext_b64'].encode('ascii'), validate=True)
                    aad = _activation_aad(
                        order_id=oid, tenant_id=tid, instance_id=iid,
                        expires_at=row['activation_expires_at'], key_version=key_ver,
                    )
                    plaintext = AESGCM(key_bytes).decrypt(nonce, ct, aad).decode('utf-8')
                except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
                    conn.execute('COMMIT')
                    raise PaymentError('接入凭据完整性校验失败，已拒绝领取', status=500, code='claim_decrypt_failed') from exc

                # Wipe ciphertext and mark claimed BEFORE commit & BEFORE returning plaintext!
                cur = conn.execute(
                    '''UPDATE payment_orders
                       SET activation_ciphertext_b64='', activation_nonce_b64='',
                           activation_claimed_at=?, updated_at=?
                       WHERE order_id=? AND activation_claimed_at='' ''',
                    (now_s, now_s, oid),
                )
                if int(cur.rowcount or 0) != 1:
                    conn.execute('ROLLBACK')
                    raise PaymentError('接入凭据已被领取', status=410, code='already_claimed')
                mcp_url = row['activation_mcp_url']
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'order_id': oid,
                    'tenant_id': tid,
                    'mcp_url': mcp_url,
                    'mcp_token': plaintext,
                    'claimed_at': now_s,
                }
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise

    def claim_wechat_bind_token(self, order_id: str, *, order_secret: str) -> dict[str, Any]:
        """Atomically decrypt & wipe dedicated one-time WeChat reconnect token (independent from MCP token claim)."""
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
        if not isinstance(order_secret, str) or len(order_secret) < 16 or not order_secret.isascii():
            raise PaymentError('缺少有效的订单领取密钥', status=403, code='forbidden')
        supplied_hash = sha256_text(order_secret)
        key_ver, key_bytes = load_claim_seal_key(self.dir)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                if row is None or not hmac.compare_digest(row['order_secret_hash'], supplied_hash):
                    conn.execute('COMMIT')
                    raise PaymentError('订单不存在或领取密钥无效', status=403, code='forbidden')
                if row['order_type'] != 'new_tenant':
                    conn.execute('COMMIT')
                    raise PaymentError('续费订单不提供重连凭据领取', status=400, code='not_claimable')
                if row['status'] != 'completed':
                    conn.execute('COMMIT')
                    raise PaymentError('订单尚未完成开通，暂不可领取', status=409, code='not_ready')
                if not row['wechat_bind_ciphertext_b64'] or not row['wechat_bind_nonce_b64']:
                    conn.execute('COMMIT')
                    raise PaymentError('微信重连凭据已被领取、已过期或未启用', status=410, code='wechat_bind_token_unavailable')
                if row['activation_expires_at'] and row['activation_expires_at'] <= now_s:
                    conn.execute(
                        "UPDATE payment_orders SET wechat_bind_ciphertext_b64='', wechat_bind_nonce_b64='', updated_at=? WHERE order_id=?",
                        (now_s, oid),
                    )
                    conn.execute('COMMIT')
                    raise PaymentError('微信重连凭据已超过领取期限，请联系管理员轮换', status=410, code='activation_expired')

                tid = row['target_tenant_id']
                iid = row['target_instance_id']
                acct = conn.execute('SELECT status, instance_id FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                if acct is None or acct['status'] != 'active' or not hmac.compare_digest(str(acct['instance_id'] or ''), iid):
                    conn.execute('COMMIT')
                    raise PaymentError('目标租户实例状态已变更，已拦截领取', status=409, code='instance_changed')
                if int(row['wechat_bind_key_version']) != key_ver:
                    conn.execute('COMMIT')
                    raise PaymentError('领取密钥版本不匹配，请联系管理员轮换', status=409, code='key_version_mismatch')
                try:
                    nonce = base64.b64decode(row['wechat_bind_nonce_b64'].encode('ascii'), validate=True)
                    ct = base64.b64decode(row['wechat_bind_ciphertext_b64'].encode('ascii'), validate=True)
                    aad = _wechat_bind_token_claim_aad(
                        order_id=oid, tenant_id=tid, instance_id=iid,
                        expires_at=row['activation_expires_at'], key_version=key_ver,
                    )
                    plaintext = AESGCM(key_bytes).decrypt(nonce, ct, aad).decode('utf-8')
                except (InvalidTag, ValueError, UnicodeDecodeError) as exc:
                    conn.execute('COMMIT')
                    raise PaymentError('微信重连凭据完整性校验失败，已拒绝领取', status=500, code='claim_decrypt_failed') from exc

                cur = conn.execute(
                    '''UPDATE payment_orders
                       SET wechat_bind_ciphertext_b64='', wechat_bind_nonce_b64='', updated_at=?
                       WHERE order_id=? AND wechat_bind_ciphertext_b64 != '' ''',
                    (now_s, oid),
                )
                if int(cur.rowcount or 0) != 1:
                    conn.execute('ROLLBACK')
                    raise PaymentError('微信重连凭据已被领取', status=410, code='wechat_bind_token_unavailable')
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'order_id': oid,
                    'tenant_id': tid,
                    'wechat_bind_token': plaintext,
                    'claimed_at': now_s,
                }
            except BaseException:
                if conn.in_transaction:
                    conn.execute('ROLLBACK')
                raise

    # -----------------------------------------------------------------------
    # Manual Host Create Capacity Coordination & Sync & Reconciliation
    # -----------------------------------------------------------------------
    def reserve_manual_slot(self, slot_key: str, *, tenant_id: str = '', ttl_seconds: int = 300,
                            commit_instance_id: str | None = None) -> dict[str, Any]:
        skey = str(slot_key or '').strip()
        if not skey or len(skey) > 80:
            raise PaymentError('无效的容量预留键')
        tid = validate_tenant_id(tenant_id) if tenant_id else ''
        iid = validate_instance_id(commit_instance_id)
        committed = commit_instance_id is not None
        if committed and not tid:
            raise PaymentError('提交槽位必须指定租户')
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        exp_s = '' if committed else utc_now_iso(now_dt + timedelta(seconds=max(30, int(ttl_seconds))))
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                self._reap_expired_conn(conn, now_s)
                cap = self._evaluate_capacity_conn(conn, now_dt, admitting_tid=tid)
                if not cap['available']:
                    raise CapacityFullError(cap.get('reason') or '当前容量名额已满')
                conn.execute(
                    '''INSERT INTO capacity_reservations(
                        slot_key, kind, status, tenant_id, instance_id, created_at, expires_at, updated_at
                    ) VALUES (?, 'manual_create', ?, ?, ?, ?, ?, ?)''',
                    (skey, 'committed' if committed else 'reserved', tid, iid, now_s, exp_s, now_s),
                )
                conn.execute('COMMIT')
                return {'ok': True, 'slot_key': skey, 'expires_at': exp_s}
            except sqlite3.IntegrityError as exc:
                conn.execute('ROLLBACK')
                raise PaymentConflictError('容量预留键冲突') from exc
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def commit_manual_slot(self, slot_key: str, *, tenant_id: str, instance_id: str = '') -> dict[str, Any]:
        tid = validate_tenant_id(tenant_id)
        iid = validate_instance_id(instance_id)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                changed = conn.execute(
                    "UPDATE capacity_reservations SET status='committed', tenant_id=?, instance_id=?, expires_at='', updated_at=? "
                    "WHERE slot_key=? AND kind='manual_create' AND (tenant_id='' OR tenant_id=?) "
                    "AND ((status='reserved' AND expires_at>?) OR (status='committed' AND instance_id=?))",
                    (tid, iid, now_s, slot_key, tid, now_s, iid),
                ).rowcount
                if not changed:
                    raise PaymentConflictError('手工建户槽位不存在、已过期或归属不匹配')
                conn.execute('COMMIT')
                return {'ok': True, 'slot_key': slot_key, 'tenant_id': tid}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def release_manual_slot(self, slot_key: str) -> dict[str, Any]:
        now_s = utc_now_iso(self.clock())
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                conn.execute(
                    "UPDATE capacity_reservations SET status='released', updated_at=? WHERE slot_key=? AND kind='manual_create' AND status='reserved'",
                    (now_s, slot_key),
                )
                conn.execute('COMMIT')
                return {'ok': True, 'slot_key': slot_key}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def sync_capacity(
        self,
        *,
        max_active_tenants: int,
        current_tenant_ids: list[str],
        headroom_ok: bool = True,
        ram_available_mib: int | None = None,
        disk_free_mib: int | None = None,
        provisioner_enabled: bool = True,
        provisioner_heartbeat_at: str | None = None,
        wechat_worker_heartbeat_at: str | None = None,
        instance_map: dict[str, str] | None = None,
        from_locked_registry: bool = False,
    ) -> dict[str, Any]:
        backfill = self.billing.backfill_instance_ids(instance_map) if instance_map else {'updated': [], 'skipped_mismatch': []}
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                snap = save_capacity_snapshot(
                    self.dir,
                    max_active_tenants=max_active_tenants,
                    current_tenant_ids=current_tenant_ids,
                    headroom_ok=headroom_ok,
                    ram_available_mib=ram_available_mib,
                    disk_free_mib=disk_free_mib,
                    provisioner_enabled=provisioner_enabled,
                    provisioner_heartbeat_at=provisioner_heartbeat_at,
                    wechat_worker_heartbeat_at=wechat_worker_heartbeat_at,
                    clock=self.clock,
                )
                reaped = self._reap_expired_conn(conn, now_s)
                # The host holds tenants_lock across enumeration and this transaction.
                # All commitments either appear in its snapshot or have already left the registry.
                if from_locked_registry:
                    conn.execute("UPDATE capacity_reservations SET status='released', updated_at=? WHERE status='committed'",
                                 (now_s,))
                else:
                    conn.executemany(
                        "UPDATE capacity_reservations SET status='released', updated_at=? WHERE status='committed' AND tenant_id=?",
                        ((now_s, tid) for tid in snap['current_tenant_ids']),
                    )
                cap = self._evaluate_capacity_conn(conn, now_dt)
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return {'ok': True, 'snapshot': snap, 'capacity': cap, 'reaped': reaped, 'instance_backfill': backfill}

    def list_orders(self, *, status: str | None = None, limit: int = 50) -> dict[str, Any]:
        lim = max(1, min(200, int(limit)))
        now_s = utc_now_iso(self.clock())
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                self._reap_expired_conn(conn, now_s)
                if status:
                    rows = conn.execute(
                        'SELECT * FROM payment_orders WHERE status=? ORDER BY created_at DESC LIMIT ?',
                        (status, lim),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        'SELECT * FROM payment_orders ORDER BY created_at DESC LIMIT ?',
                        (lim,),
                    ).fetchall()
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return {'ok': True, 'orders': [self._format_order_operator(r) for r in rows]}

    def reconcile_orders(self, *, alipay_client: AlipayClient | None = None, query_limit: int = 20) -> dict[str, Any]:
        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                reaped = self._reap_expired_conn(conn, now_s)
                candidates = conn.execute(
                    '''SELECT order_id, provider_mode, provider_env, status
                       FROM payment_orders
                       WHERE provider_mode IN ('alipay_prod', 'alipay_sandbox')
                         AND status IN ('pending_payment', 'expired')
                       ORDER BY created_at DESC LIMIT ?''',
                    (max(1, min(100, int(query_limit))),),
                ).fetchall()
                counts = {
                    r['status']: int(r['c'])
                    for r in conn.execute('SELECT status, COUNT(*) AS c FROM payment_orders GROUP BY status').fetchall()
                }
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise

        queried = 0
        confirmed: list[str] = []
        errors: list[str] = []
        cfg = load_alipay_config(self.dir) if (self.dir / 'alipay.json').is_file() else None
        if cfg and cfg['mode'] in ('alipay_prod', 'alipay_sandbox'):
            client = alipay_client if alipay_client is not None else AlipayClient(cfg, clock=self.clock)
            for row in candidates:
                if row['provider_mode'] != cfg['mode']:
                    continue
                queried += 1
                try:
                    res = client.query(row['order_id'])
                    self.mark_order_queried(row['order_id'])
                    if res.get('is_paid'):
                        c_res = self.confirm_payment(
                            row['order_id'],
                            provider_mode=res['mode'],
                            provider_env=res['provider_env'],
                            provider_trade_no=res['trade_no'],
                            amount_cents=res['amount_cents'],
                            source='reconcile_query',
                        )
                        if c_res.get('ok'):
                            confirmed.append(row['order_id'])
                except (AlipayError, PaymentError) as exc:
                    errors.append(f'{row["order_id"]}: {exc}')

        return {
            'ok': True,
            'reaped': reaped,
            'queried': queried,
            'confirmed': confirmed,
            'errors': errors,
            'status_counts': counts,
        }

    # -----------------------------------------------------------------------
    # Self-Service Tenant WeChat QR Binding Sessions & Auth Hash Sync
    # -----------------------------------------------------------------------
    @staticmethod
    def _is_account_bind_eligible_conn(conn: sqlite3.Connection, tid: str, expected_iid: str, now_s: str) -> bool:
        """Check active non-expired managed billing account with exact non-empty instance_id (ignores balance/RPM)."""
        if not expected_iid:
            return False
        acct = conn.execute(
            'SELECT status, instance_id, expires_at FROM billing_accounts WHERE tenant_id=?',
            (tid,),
        ).fetchone()
        if acct is None or acct['status'] != 'active':
            return False
        acct_iid = str(acct['instance_id'] or '')
        if not acct_iid or not hmac.compare_digest(acct_iid, expected_iid):
            return False
        exp = acct['expires_at']
        if exp and str(exp) <= now_s:
            return False
        return True

    def _fresh_bind_auth(self, auth: sqlite3.Row, now_s: str) -> bool:
        verified = parse_utc_iso(auth['verified_at'])
        if verified is None:
            return False
        age = (parse_utc_iso(now_s) - verified).total_seconds()
        return 0 <= age <= self.max_capacity_age_seconds

    @staticmethod
    def _mcp_hash_revoked_conn(conn: sqlite3.Connection, tid: str, iid: str, digest: str) -> bool:
        return conn.execute(
            'SELECT 1 FROM wechat_revoked_mcp_hashes WHERE tenant_id=? AND instance_id=? AND token_hash=?',
            (tid, iid, digest),
        ).fetchone() is not None

    @staticmethod
    def _bind_hash_revoked_conn(conn: sqlite3.Connection, tid: str, iid: str, digest: str) -> bool:
        return conn.execute(
            'SELECT 1 FROM wechat_revoked_bind_hashes WHERE tenant_id=? AND instance_id=? AND token_hash=?',
            (tid, iid, digest),
        ).fetchone() is not None

    def _is_order_wechat_bind_eligible_conn(self, conn: sqlite3.Connection, order_row: sqlite3.Row | None, now_s: str) -> bool:
        if order_row is None or order_row['order_type'] != 'new_tenant' or order_row['status'] != 'completed':
            return False
        grant = conn.execute(
            'SELECT * FROM order_wechat_bind_grants WHERE order_id=?',
            (order_row['order_id'],),
        ).fetchone()
        if grant is None or grant['revoked_at'] != '' or grant['expires_at'] <= now_s:
            return False
        tid = str(grant['tenant_id'] or '')
        iid = str(grant['instance_id'] or '')
        if not tid or not iid:
            return False
        if not self._is_account_bind_eligible_conn(conn, tid, iid, now_s):
            return False
        auth = conn.execute('SELECT * FROM tenant_auth_hashes WHERE tenant_id=?', (tid,)).fetchone()
        if auth is None:
            return False
        if (
            not int(auth['applied'])
            or not self._fresh_bind_auth(auth, now_s)
            or not int(auth['managed_billing'])
            or int(auth['wechat_disabled_by_admin'])
            or not hmac.compare_digest(str(auth['instance_id'] or ''), iid)
            or int(auth['bind_auth_gen']) != int(grant['bind_auth_gen'])
        ):
            return False
        return True

    @staticmethod
    def _format_wechat_bind_session(row: sqlite3.Row, *, include_qr: bool = True) -> dict[str, Any]:
        status = str(row['status'])
        out: dict[str, Any] = {
            'session_id': row['session_id'],
            'tenant_id': row['tenant_id'],
            'status': status,
            'need_pin': status == 'need_pin',
            'pin_attempts_remaining': max(0, DEFAULT_WECHAT_BIND_MAX_PIN_ATTEMPTS - int(row['pin_attempts'] or 0)),
            'cancellable': status in WECHAT_BIND_PRECOMMIT_STATUSES,
            'error_code': str(row['error_code'] or ''),
            'error_message': str(row['error_message'] or ''),
            'created_at': row['created_at'],
            'expires_at': row['expires_at'],
            'updated_at': row['updated_at'],
        }
        if include_qr and status in ('qr_ready', 'scanned') and row['qr_png_b64']:
            out['qr_png_base64'] = row['qr_png_b64']
        else:
            out['qr_png_base64'] = ''
        return out

    @staticmethod
    def _discard_rotated_claim(conn, tid, iid, now_s, *, wechat):
        # Never return a retired credential from an unclaimed order. Each
        # credential is independent and scoped to a single tenant generation.
        if wechat:
            fields = "wechat_bind_ciphertext_b64='', wechat_bind_nonce_b64=''"
            ciphertext = 'wechat_bind_ciphertext_b64'
        else:
            fields = "activation_ciphertext_b64='', activation_nonce_b64=''"
            ciphertext = 'activation_ciphertext_b64'
        conn.execute(
            f"UPDATE payment_orders SET {fields}, updated_at=? "
            f"WHERE target_tenant_id=? AND target_instance_id=? AND {ciphertext} != ''",
            (now_s, tid, iid),
        )

    def sync_tenant_auth_hashes(
        self,
        *,
        host_sync_seq: int,
        tenants: list[dict[str, Any]],
        full_snapshot: bool = False,
    ) -> dict[str, Any]:
        """Host-authoritative sync of tenant MCP token SHA-256 hashes & WeChat sidecar state with monotonic sequence guard."""
        if type(host_sync_seq) is not int or host_sync_seq < 0:
            raise PaymentError('host_sync_seq 必须为非负整数')
        if not isinstance(tenants, list):
            raise PaymentError('tenants 必须为列表')
        validated: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in tenants:
            if not isinstance(raw, dict):
                raise PaymentError('tenant 项必须为对象')
            tid = validate_tenant_id(raw.get('tenant_id'))
            if tid in seen:
                raise PaymentError(f'重复的租户 ID：{tid}')
            seen.add(tid)
            iid = validate_instance_id(raw.get('instance_id'))
            if not iid:
                raise PaymentError(f'租户 {tid} 缺少非空 instance_id')
            thash = str(raw.get('mcp_token_hash') or '').strip().lower()
            if not re.fullmatch(r'[0-9a-f]{64}', thash):
                raise PaymentError(f'租户 {tid} 的 mcp_token_hash 格式无效')
            wb_hash = str(raw.get('wechat_bind_token_hash') or '').strip().lower()
            if wb_hash and not re.fullmatch(r'[0-9a-f]{64}', wb_hash):
                raise PaymentError(f'租户 {tid} 的 wechat_bind_token_hash 格式无效')
            if wb_hash and hmac.compare_digest(wb_hash, thash):
                raise PaymentError(f'租户 {tid} 的 wechat_bind_token_hash 不能与 mcp_token_hash 相同')
            legacy_allowed_raw = raw.get('legacy_mcp_bind_allowed')
            if legacy_allowed_raw is not None and type(legacy_allowed_raw) is not bool:
                raise PaymentError(f'租户 {tid} 的 legacy_mcp_bind_allowed 必须为布尔值')
            legacy_allowed = (1 if not wb_hash else 0) if legacy_allowed_raw is None else (1 if legacy_allowed_raw else 0)
            validated.append({
                'tenant_id': tid,
                'instance_id': iid,
                'mcp_token_hash': thash,
                'wechat_bind_token_hash': wb_hash,
                'legacy_mcp_bind_allowed': legacy_allowed,
                'applied': 1 if raw.get('applied') else 0,
                'managed_billing': 1 if raw.get('managed_billing', True) else 0,
                'wechat_enabled': 1 if raw.get('wechat_enabled') else 0,
                'wechat_sidecar_running': 1 if raw.get('wechat_sidecar_running') else 0,
                'wechat_disabled_by_admin': 1 if raw.get('wechat_disabled_by_admin') else 0,
                'revoke_auth': bool(raw.get('revoke_auth', False)),
            })

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                synced = 0
                skipped_stale = 0
                revoked = 0
                last_full = conn.execute('SELECT host_sync_seq FROM wechat_auth_full_snapshot WHERE singleton=1').fetchone()
                if last_full is not None and host_sync_seq <= last_full[0]:
                    conn.execute('COMMIT')
                    return {'ok': True, 'synced': 0, 'skipped_stale': len(validated), 'revoked': 0}
                for item in validated:
                    tid = item['tenant_id']
                    existing = conn.execute(
                        'SELECT * FROM tenant_auth_hashes WHERE tenant_id=?',
                        (tid,),
                    ).fetchone()
                    if existing is not None and host_sync_seq <= int(existing['host_sync_seq']):
                        skipped_stale += 1
                        continue
                    old_wb_hash = str(existing['wechat_bind_token_hash'] or '') if existing is not None else ''
                    changed_secret_or_inst = existing is not None and (
                        not hmac.compare_digest(str(existing['mcp_token_hash']), item['mcp_token_hash'])
                        or not hmac.compare_digest(old_wb_hash, item['wechat_bind_token_hash'])
                        or not hmac.compare_digest(str(existing['instance_id']), item['instance_id'])
                    )
                    if self._mcp_hash_revoked_conn(conn, tid, item['instance_id'], item['mcp_token_hash']):
                        item['applied'] = 0
                    elif (item['wechat_bind_token_hash']
                          and self._bind_hash_revoked_conn(conn, tid, item['instance_id'], item['wechat_bind_token_hash'])):
                        item['applied'] = 0
                    elif (changed_secret_or_inst and existing['instance_id'] == item['instance_id']
                          and item['applied'] and item['managed_billing']):
                        if not hmac.compare_digest(str(existing['mcp_token_hash']), item['mcp_token_hash']):
                            self._discard_rotated_claim(conn, tid, item['instance_id'], now_s, wechat=False)
                            conn.execute(
                                'INSERT OR IGNORE INTO wechat_revoked_mcp_hashes(tenant_id, instance_id, token_hash) '
                                'VALUES (?, ?, ?)', (tid, item['instance_id'], existing['mcp_token_hash']),
                            )
                        if old_wb_hash and not hmac.compare_digest(old_wb_hash, item['wechat_bind_token_hash']):
                            self._discard_rotated_claim(conn, tid, item['instance_id'], now_s, wechat=True)
                            conn.execute(
                                'INSERT OR IGNORE INTO wechat_revoked_bind_hashes(tenant_id, instance_id, token_hash) '
                                'VALUES (?, ?, ?)', (tid, item['instance_id'], old_wb_hash),
                            )
                    need_revoke = bool(
                        item['revoke_auth']
                        or changed_secret_or_inst
                        or item['wechat_disabled_by_admin']
                        or not item['applied']
                        or not item['managed_billing']
                    )
                    if existing is None:
                        bind_gen = 1
                    else:
                        bind_gen = int(existing['bind_auth_gen']) + (1 if need_revoke else 0)
                    conn.execute(
                        '''INSERT INTO tenant_auth_hashes(
                               tenant_id, instance_id, mcp_token_hash, wechat_bind_token_hash,
                               legacy_mcp_bind_allowed, bind_auth_gen, host_sync_seq,
                               applied, managed_billing, wechat_enabled, wechat_sidecar_running,
                               wechat_disabled_by_admin, updated_at, verified_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(tenant_id) DO UPDATE SET
                               instance_id=excluded.instance_id,
                               mcp_token_hash=excluded.mcp_token_hash,
                               wechat_bind_token_hash=excluded.wechat_bind_token_hash,
                               legacy_mcp_bind_allowed=excluded.legacy_mcp_bind_allowed,
                               bind_auth_gen=excluded.bind_auth_gen,
                               host_sync_seq=excluded.host_sync_seq,
                               applied=excluded.applied,
                               managed_billing=excluded.managed_billing,
                               wechat_enabled=excluded.wechat_enabled,
                               wechat_sidecar_running=excluded.wechat_sidecar_running,
                               wechat_disabled_by_admin=excluded.wechat_disabled_by_admin,
                               verified_at=excluded.verified_at,
                               updated_at=excluded.updated_at''',
                        (
                            tid, item['instance_id'], item['mcp_token_hash'], item['wechat_bind_token_hash'],
                            item['legacy_mcp_bind_allowed'], bind_gen, host_sync_seq,
                            item['applied'], item['managed_billing'], item['wechat_enabled'],
                            item['wechat_sidecar_running'], item['wechat_disabled_by_admin'], now_s, now_s,
                        ),
                    )
                    synced += 1
                    # Disabling MCP fallback does not change the token hashes.
                    # Fence leases granted by that credential without revoking
                    # independent order grants or dedicated reconnect sessions.
                    if not item['legacy_mcp_bind_allowed'] and not need_revoke:
                        conn.execute(
                            "UPDATE wechat_bind_sessions SET status='cancelled', qr_png_b64='', "
                            "pin_ciphertext_b64='', pin_nonce_b64='', worker_id='', lease_until='', "
                            "error_code='auth_revoked', error_message='旧版重连授权已关闭', updated_at=? "
                            "WHERE tenant_id=? AND auth_source='mcp_token' "
                            "AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                            (now_s, tid),
                        )
                    if need_revoke:
                        revoked += 1
                        conn.execute(
                            "UPDATE order_wechat_bind_grants SET revoked_at=?, updated_at=? WHERE tenant_id=? AND revoked_at=''",
                            (now_s, now_s, tid),
                        )
                        conn.execute(
                            "UPDATE wechat_bind_sessions "
                            "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                            "    worker_id='', lease_until='', error_code='auth_revoked', error_message='租户授权已变更，请重新验证后绑定', updated_at=? "
                            "WHERE tenant_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                            (now_s, tid),
                        )
                if full_snapshot:
                    # Preserve the watermark for omitted tenants, including those
                    # absent from the ledger at the time of this full snapshot.
                    conn.execute(
                        'INSERT OR REPLACE INTO wechat_auth_full_snapshot(singleton, host_sync_seq) VALUES (1, ?)',
                        (host_sync_seq,),
                    )
                    rows = conn.execute(
                        "SELECT tenant_id, host_sync_seq FROM tenant_auth_hashes WHERE verified_at!='' OR applied!=0"
                    ).fetchall()
                    for row in rows:
                        rtid = row['tenant_id']
                        if rtid not in seen and host_sync_seq >= int(row['host_sync_seq']):
                            conn.execute(
                                "UPDATE tenant_auth_hashes SET host_sync_seq=?, bind_auth_gen=bind_auth_gen+1, "
                                "applied=0, verified_at='', updated_at=? WHERE tenant_id=?", (host_sync_seq, now_s, rtid),
                            )
                            conn.execute(
                                "UPDATE order_wechat_bind_grants SET revoked_at=?, updated_at=? WHERE tenant_id=? AND revoked_at=''",
                                (now_s, now_s, rtid),
                            )
                            conn.execute(
                                "UPDATE wechat_bind_sessions "
                                "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                                "    worker_id='', lease_until='', error_code='auth_revoked', error_message='租户已停用或删除', updated_at=? "
                                "WHERE tenant_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                                (now_s, rtid),
                            )
                conn.execute('COMMIT')
                return {'ok': True, 'synced': synced, 'skipped_stale': skipped_stale, 'revoked': revoked}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def revoke_tenant_wechat_bind(
        self,
        tenant_id: str,
        *,
        clear_auth: bool = False,
        disable_by_admin: bool = False,
        reason: str = 'auth_revoked',
    ) -> dict[str, Any]:
        """Immediately revoke order bind grants, bump bind_auth_gen, and cancel pre-commit WeChat bind sessions."""
        tid = validate_tenant_id(tenant_id)
        safe_reason = _sanitize_single_line_text(reason, field_name='reason', max_chars=80) or 'auth_revoked'
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                cur_g = conn.execute(
                    "UPDATE order_wechat_bind_grants SET revoked_at=?, updated_at=? WHERE tenant_id=? AND revoked_at=''",
                    (now_s, now_s, tid),
                )
                cur_s = conn.execute(
                    "UPDATE wechat_bind_sessions "
                    "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                    "    worker_id='', lease_until='', error_code=?, error_message='绑定授权已撤销', updated_at=? "
                    "WHERE tenant_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                    (safe_reason, now_s, tid),
                )
                if reason in ('mcp_token_rotated', 'wechat_bind_token_rotated'):
                    auth = conn.execute('SELECT instance_id FROM tenant_auth_hashes WHERE tenant_id=?', (tid,)).fetchone()
                    if auth is not None:
                        self._discard_rotated_claim(conn, tid, auth['instance_id'], now_s,
                                                    wechat=reason == 'wechat_bind_token_rotated')
                if reason == 'mcp_token_rotated':
                    conn.execute(
                        "INSERT OR IGNORE INTO wechat_revoked_mcp_hashes(tenant_id, instance_id, token_hash) "
                        "SELECT tenant_id, instance_id, mcp_token_hash FROM tenant_auth_hashes WHERE tenant_id=?",
                        (tid,),
                    )
                if reason == 'wechat_bind_token_rotated':
                    conn.execute(
                        "INSERT OR IGNORE INTO wechat_revoked_bind_hashes(tenant_id, instance_id, token_hash) "
                        "SELECT tenant_id, instance_id, wechat_bind_token_hash FROM tenant_auth_hashes "
                        "WHERE tenant_id=? AND wechat_bind_token_hash != ''",
                        (tid,),
                    )
                conn.execute(
                    "UPDATE tenant_auth_hashes "
                    "SET bind_auth_gen=bind_auth_gen+1, applied=CASE WHEN ? THEN 0 ELSE applied END, "
                    "    wechat_disabled_by_admin=CASE WHEN ? THEN 1 ELSE wechat_disabled_by_admin END, "
                    "    wechat_enabled=CASE WHEN ? THEN 0 ELSE wechat_enabled END, "
                    "    wechat_sidecar_running=CASE WHEN ? THEN 0 ELSE wechat_sidecar_running END, "
                    "    updated_at=? WHERE tenant_id=?",
                    (
                        clear_auth or reason in ('mcp_token_rotated', 'wechat_bind_token_rotated'),
                        disable_by_admin, disable_by_admin, disable_by_admin, now_s, tid,
                    ),
                )
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'tenant_id': tid,
                    'revoked_grants': int(cur_g.rowcount or 0),
                    'cancelled_sessions': int(cur_s.rowcount or 0),
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def create_wechat_bind_session(
        self,
        *,
        auth_mode: str,
        order_id: str = '',
        order_secret: str = '',
        tenant_id: str = '',
        tenant_token: str = '',
        wechat_bind_token: str = '',
        restart: bool = False,
        client_ip: str = '',
        ttl_seconds: int = DEFAULT_WECHAT_BIND_TTL_SECONDS,
    ) -> tuple[dict[str, Any], str]:
        """Atomically authenticate caller, enforce quotas & RAM headroom, and create a self-serve WeChat QR bind session."""
        mode = str(auth_mode or '').strip()
        if mode not in ('order', 'tenant', 'wechat_bind'):
            raise PaymentError('无效的认证方式（仅支持 order / tenant / wechat_bind）', status=400, code='invalid_auth_mode')
        ttl = max(30, min(300, int(ttl_seconds)))
        ip_hash = sha256_text(str(client_ip or 'unknown'))

        if mode == 'order':
            oid = str(order_id or '').strip()
            if not ORDER_ID_RE.fullmatch(oid):
                raise PaymentError('订单号格式无效', status=400, code='invalid_order_id')
            if not isinstance(order_secret, str) or len(order_secret) < 16 or not order_secret.isascii():
                raise PaymentError('缺少有效的订单密钥', status=403, code='forbidden')
            supplied_secret_hash = sha256_text(order_secret)
            supplied_tid = ''
        else:
            oid = ''
            try:
                supplied_tid = validate_tenant_id(tenant_id)
            except BillingError as exc:
                raise PaymentError('租户 ID 格式无效', status=400, code='invalid_tenant_id') from exc
            raw_tok = wechat_bind_token if mode == 'wechat_bind' else tenant_token
            if (
                not isinstance(raw_tok, str)
                or len(raw_tok) < 32
                or len(raw_tok) > 512
                or not raw_tok.isascii()
                or any(ch.isspace() for ch in raw_tok)
            ):
                raise PaymentError('微信重连凭据或租户令牌无效', status=403, code='forbidden')
            supplied_secret_hash = sha256_text(raw_tok)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)

                # 1. Authenticate caller STRICTLY BEFORE reaping or mutating unrelated rows.
                if mode == 'order':
                    ord_row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    if ord_row is None or not hmac.compare_digest(ord_row['order_secret_hash'], supplied_secret_hash):
                        raise PaymentError('订单不存在或访问密钥无效', status=403, code='forbidden')
                    if ord_row['order_type'] != 'new_tenant':
                        raise PaymentConflictError('仅新购独立助手订单支持通过订单密钥绑定微信，已有租户请使用「连接微信」入口', code='not_new_tenant_order')
                    if ord_row['status'] != 'completed':
                        raise PaymentConflictError('订单尚未开通完成，请等待独立实例就绪后再绑定微信', code='order_not_completed')
                    grant = conn.execute('SELECT * FROM order_wechat_bind_grants WHERE order_id=?', (oid,)).fetchone()
                    if grant is None or grant['revoked_at'] != '' or grant['expires_at'] <= now_s:
                        raise PaymentError('该订单的微信快捷绑定窗口已过期或已撤销，请切换至「连接微信」使用助手编号与重连凭据绑定', status=403, code='order_bind_expired')
                    target_tid = str(grant['tenant_id'])
                    target_iid = str(grant['instance_id'])
                    auth_row = conn.execute('SELECT * FROM tenant_auth_hashes WHERE tenant_id=?', (target_tid,)).fetchone()
                    if (
                        auth_row is None
                        or not int(auth_row['applied'])
                        or not self._fresh_bind_auth(auth_row, now_s)
                        or not int(auth_row['managed_billing'])
                        or int(auth_row['wechat_disabled_by_admin'])
                        or not hmac.compare_digest(str(auth_row['instance_id']), target_iid)
                        or int(auth_row['bind_auth_gen']) != int(grant['bind_auth_gen'])
                    ):
                        raise PaymentError('租户微信绑定授权已失效，请使用最新重连凭据重试', status=403, code='bind_auth_revoked')
                    if not self._is_account_bind_eligible_conn(conn, target_tid, target_iid, now_s):
                        raise PaymentError('租户计费账户不可用或已到期，无法绑定微信', status=403, code='account_ineligible')
                    auth_source = 'order_secret'
                    bind_auth_gen = int(auth_row['bind_auth_gen'])
                    need_new_sidecar = not bool(int(auth_row['wechat_sidecar_running']))
                else:
                    auth_row = conn.execute('SELECT * FROM tenant_auth_hashes WHERE tenant_id=?', (supplied_tid,)).fetchone()
                    if auth_row is None:
                        raise PaymentError('助手编号或重连凭据无效', status=403, code='forbidden')
                    wb_hash_stored = str(auth_row['wechat_bind_token_hash'] or '')
                    mcp_hash_stored = str(auth_row['mcp_token_hash'] or '')
                    legacy_mcp_ok = bool(int(auth_row['legacy_mcp_bind_allowed']))
                    matched_source = ''
                    if mode == 'wechat_bind':
                        if wb_hash_stored and hmac.compare_digest(wb_hash_stored, supplied_secret_hash):
                            matched_source = 'wechat_bind_token'
                    else:
                        # mode == 'tenant': prefer dedicated wechat_bind_token; allow legacy MCP token ONLY when explicitly permitted.
                        if wb_hash_stored and hmac.compare_digest(wb_hash_stored, supplied_secret_hash):
                            matched_source = 'wechat_bind_token'
                        elif legacy_mcp_ok and mcp_hash_stored and hmac.compare_digest(mcp_hash_stored, supplied_secret_hash):
                            matched_source = 'mcp_token'
                    if not matched_source:
                        raise PaymentError('助手编号或微信重连凭据无效', status=403, code='forbidden')
                    if int(auth_row['wechat_disabled_by_admin']):
                        raise PaymentError('管理员已暂停该租户的微信通道绑定，请联系管理员恢复', status=403, code='wechat_disabled_by_admin')
                    if not int(auth_row['applied']) or not int(auth_row['managed_billing']) or not self._fresh_bind_auth(auth_row, now_s):
                        raise PaymentError('租户尚未就绪或未启用托管计费，暂不支持网页绑定微信', status=403, code='tenant_not_ready')
                    target_tid = supplied_tid
                    target_iid = str(auth_row['instance_id'] or '')
                    if not self._is_account_bind_eligible_conn(conn, target_tid, target_iid, now_s):
                        raise PaymentError('租户计费账户已被冻结或已过期，请续费或联系管理员后再绑定微信', status=403, code='account_ineligible')
                    auth_source = matched_source
                    bind_auth_gen = int(auth_row['bind_auth_gen'])
                    need_new_sidecar = not bool(int(auth_row['wechat_sidecar_running']))

                principal_hash = sha256_text(f'{auth_source}:{target_tid}:{target_iid}:{supplied_secret_hash}')

                # 2. Reap expired non-committing sessions inside the same transaction.
                self._reap_expired_conn(conn, now_s)

                # 3. Persistent SQLite 10-minute per-IP quota (survives process restarts!).
                cutoff_10m = utc_now_iso(now_dt - timedelta(seconds=600))
                recent_ip = int(conn.execute(
                    'SELECT COUNT(*) FROM wechat_bind_sessions WHERE client_ip_hash=? AND created_at >= ?',
                    (ip_hash, cutoff_10m),
                ).fetchone()[0])
                if recent_ip >= DEFAULT_WECHAT_BIND_MAX_PER_IP_10M:
                    raise RateLimitError('同一来源生成微信二维码过于频繁，请 10 分钟后再试')

                # 4. Enforce single active session per tenant; allow same authenticated principal to restart pre-commit session!
                active_same = conn.execute(
                    "SELECT session_id, status, expires_at, auth_principal_hash, bind_auth_gen FROM wechat_bind_sessions "
                    "WHERE tenant_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted', 'committing')",
                    (target_tid,),
                ).fetchone()
                if active_same is not None:
                    if active_same['status'] == 'committing':
                        raise PaymentConflictError('该租户的微信绑定正在最后生效中，请稍候片刻', code='bind_committing')
                    old_principal = str(active_same['auth_principal_hash'] or '')
                    same_owner_restart = bool(
                        restart
                        and old_principal
                        and hmac.compare_digest(old_principal, principal_hash)
                        and int(active_same['bind_auth_gen']) == bind_auth_gen
                    )
                    if same_owner_restart:
                        conn.execute(
                            "UPDATE wechat_bind_sessions "
                            "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                            "    worker_id='', lease_until='', error_code='restarted_by_owner', "
                            "    error_message='已由同一授权主体重新发起扫码', updated_at=? "
                            "WHERE session_id=? AND status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')",
                            (now_s, active_same['session_id']),
                        )
                    else:
                        exp_dt = parse_utc_iso(str(active_same['expires_at'] or ''))
                        wait_s = max(1, int((exp_dt - now_dt).total_seconds())) if exp_dt is not None else ttl
                        raise PaymentConflictError(
                            f'该租户已有进行中的微信扫码会话（若已刷新页面，可点击重新生成或等待约 {wait_s} 秒）',
                            code='bind_already_active',
                        )

                # 5. Enforce global active limit & host RAM/disk/heartbeat headroom (independent of new-tenant slot cap!).
                headroom = self._evaluate_wechat_bind_headroom_conn(conn, now_dt, need_new_sidecar=need_new_sidecar)
                if not headroom['available']:
                    raise CapacityFullError(headroom.get('reason') or '当前暂无法发起微信扫码绑定')

                # 6. Insert new session with 256-bit random session_secret (only SHA-256 hash stored).
                sid = f'wb{secrets.token_hex(12)}'
                sec = secrets.token_urlsafe(32)
                sec_hash = sha256_text(sec)
                exp_s = utc_now_iso(now_dt + timedelta(seconds=ttl))
                if mode == 'order':
                    exp_s = min(exp_s, grant['expires_at'])
                conn.execute(
                    '''INSERT INTO wechat_bind_sessions(
                           session_id, tenant_id, instance_id, order_id, auth_source, auth_principal_hash, bind_auth_gen,
                           session_secret_hash, status, challenge_id, qr_png_b64,
                           pin_ciphertext_b64, pin_nonce_b64, pin_key_version, pin_attempts,
                           worker_id, lease_gen, lease_until, error_code, error_message,
                           client_ip_hash, created_at, expires_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'requested', '', '', '', '', 0, 0, '', 0, '', '', '', ?, ?, ?, ?)''',
                    (sid, target_tid, target_iid, oid, auth_source, principal_hash, bind_auth_gen, sec_hash, ip_hash, now_s, exp_s, now_s),
                )
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_wechat_bind_session(row, include_qr=True), sec
            except sqlite3.IntegrityError as exc:
                conn.execute('ROLLBACK')
                raise PaymentConflictError('该租户已有进行中的微信扫码会话，请稍后再试', code='bind_already_active') from exc
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def get_wechat_bind_session(self, session_id: str, *, bind_secret: str) -> dict[str, Any]:
        """Authenticated status poll for a WeChat bind session (verifies secret BEFORE reaping/mutating)."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('会话编号格式无效', status=400, code='invalid_session_id')
        if not isinstance(bind_secret, str) or len(bind_secret) < 16 or not bind_secret.isascii():
            raise PaymentError('缺少有效的会话访问密钥', status=403, code='forbidden')
        supplied_hash = sha256_text(bind_secret)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                auth = conn.execute(
                    'SELECT session_secret_hash FROM wechat_bind_sessions WHERE session_id=?',
                    (sid,),
                ).fetchone()
                if auth is None or not hmac.compare_digest(auth['session_secret_hash'], supplied_hash):
                    raise PaymentError('扫码会话不存在或访问密钥无效', status=403, code='forbidden')
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_wechat_bind_session(row, include_qr=True)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def submit_wechat_bind_pin(self, session_id: str, *, bind_secret: str, pin: str) -> dict[str, Any]:
        """Seal user-supplied WeChat verification PIN with AES-256-GCM + domain-separated AAD (never echoes PIN)."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('会话编号格式无效', status=400, code='invalid_session_id')
        if not isinstance(bind_secret, str) or len(bind_secret) < 16 or not bind_secret.isascii():
            raise PaymentError('缺少有效的会话访问密钥', status=403, code='forbidden')
        if not isinstance(pin, str):
            raise PaymentError('验证码必须为 1 到 16 位数字', status=400, code='invalid_pin')
        clean_pin = pin.strip()
        if not WECHAT_BIND_PIN_RE.fullmatch(clean_pin):
            raise PaymentError('验证码必须为 1 到 16 位 ASCII 数字', status=400, code='invalid_pin')
        supplied_hash = sha256_text(bind_secret)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row is None or not hmac.compare_digest(row['session_secret_hash'], supplied_hash):
                    raise PaymentError('扫码会话不存在或访问密钥无效', status=403, code='forbidden')
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row['status'] != 'need_pin':
                    raise PaymentConflictError('当前状态不需要输入安全验证码', code='pin_not_expected')
                if row['expires_at'] <= now_s:
                    raise PaymentError('扫码会话已过期，请重新生成二维码', status=410, code='bind_expired')
                attempts = int(row['pin_attempts'] or 0)
                if attempts >= DEFAULT_WECHAT_BIND_MAX_PIN_ATTEMPTS:
                    raise PaymentConflictError('验证码尝试次数已达上限，请重新生成二维码', code='pin_attempts_exceeded')
                key_ver, key_bytes = _ensure_claim_seal_key_conn(conn, self.dir, clock=self.clock)
                nonce = secrets.token_bytes(12)
                aad = _wechat_pin_aad(
                    session_id=sid,
                    tenant_id=str(row['tenant_id']),
                    instance_id=str(row['instance_id']),
                    challenge_id=str(row['challenge_id']),
                    expires_at=str(row['expires_at']),
                    key_version=key_ver,
                )
                ct = AESGCM(key_bytes).encrypt(nonce, clean_pin.encode('ascii'), aad)
                conn.execute(
                    '''UPDATE wechat_bind_sessions
                       SET status='pin_submitted', qr_png_b64='',
                           pin_ciphertext_b64=?, pin_nonce_b64=?, pin_key_version=?,
                           pin_attempts=?, updated_at=?
                       WHERE session_id=? AND status='need_pin' ''',
                    (
                        base64.b64encode(ct).decode('ascii'),
                        base64.b64encode(nonce).decode('ascii'),
                        key_ver,
                        attempts + 1,
                        now_s,
                        sid,
                    ),
                )
                updated = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_wechat_bind_session(updated, include_qr=False)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def cancel_wechat_bind_session(self, session_id: str, *, bind_secret: str) -> dict[str, Any]:
        """Cancel a pre-commit WeChat bind session atomically (refuses cancellation once committing)."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('会话编号格式无效', status=400, code='invalid_session_id')
        if not isinstance(bind_secret, str) or len(bind_secret) < 16 or not bind_secret.isascii():
            raise PaymentError('缺少有效的会话访问密钥', status=403, code='forbidden')
        supplied_hash = sha256_text(bind_secret)
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row is None or not hmac.compare_digest(row['session_secret_hash'], supplied_hash):
                    raise PaymentError('扫码会话不存在或访问密钥无效', status=403, code='forbidden')
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row['status'] == 'committing':
                    raise PaymentConflictError('微信绑定正在最后生效中，暂不可取消', code='bind_committing')
                if row['status'] in WECHAT_BIND_PRECOMMIT_STATUSES:
                    conn.execute(
                        "UPDATE wechat_bind_sessions "
                        "SET status='cancelled', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='', "
                        "    worker_id='', lease_until='', error_code='user_cancelled', error_message='已取消本次扫码绑定', updated_at=? "
                        "WHERE session_id=?",
                        (now_s, sid),
                    )
                    row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                conn.execute('COMMIT')
                return self._format_wechat_bind_session(row, include_qr=False)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def claim_wechat_bind_session_lease(self, worker_id: str, *, lease_seconds: int = 90) -> dict[str, Any]:
        """Atomically claim one unleased or lease-expired WeChat bind session for host background execution."""
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        lease_s = max(20, min(300, int(lease_seconds)))
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                until_s = utc_now_iso(now_dt + timedelta(seconds=lease_s))
                self._reap_expired_conn(conn, now_s)
                row = conn.execute(
                    '''SELECT * FROM wechat_bind_sessions
                       WHERE status IN ('requested', 'qr_ready', 'scanned', 'need_pin', 'pin_submitted')
                         AND expires_at > ?
                         AND (lease_until = '' OR lease_until <= ?)
                       ORDER BY created_at ASC, session_id ASC
                       LIMIT 1''',
                    (now_s, now_s),
                ).fetchone()
                if row is None:
                    conn.execute('COMMIT')
                    return {'ok': True, 'claimed': False}
                sid = row['session_id']
                new_gen = int(row['lease_gen']) + 1
                conn.execute(
                    '''UPDATE wechat_bind_sessions
                       SET worker_id=?, lease_gen=?, lease_until=?, updated_at=?,
                           status='requested', challenge_id='', qr_png_b64='',
                           pin_ciphertext_b64='', pin_nonce_b64='', pin_key_version=0
                       WHERE session_id=?''',
                    (wid, new_gen, until_s, now_s, sid),
                )
                updated = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'claimed': True,
                    'session': {
                        'session_id': updated['session_id'],
                        'tenant_id': updated['tenant_id'],
                        'instance_id': updated['instance_id'],
                        'order_id': updated['order_id'],
                        'auth_source': updated['auth_source'],
                        'bind_auth_gen': int(updated['bind_auth_gen']),
                        'status': updated['status'],
                        'challenge_id': updated['challenge_id'],
                        'lease_gen': int(updated['lease_gen']),
                        'created_at': updated['created_at'],
                        'expires_at': updated['expires_at'],
                    },
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def update_wechat_bind_session(
        self,
        session_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        status: str,
        challenge_id: str | None = None,
        qr_png_b64: str | None = None,
        lease_seconds: int = 90,
    ) -> dict[str, Any]:
        """Lease-checked state update and optional bounded PNG QR publication for an active WeChat bind session."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('无效会话 ID')
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        if status not in WECHAT_BIND_PRECOMMIT_STATUSES:
            raise PaymentError('无效中间状态')
        if qr_png_b64 is not None and qr_png_b64 != '':
            if not isinstance(qr_png_b64, str) or len(qr_png_b64) > MAX_QR_PNG_B64_CHARS or not qr_png_b64.isascii():
                raise PaymentError('二维码 PNG 编码无效或超长')
            try:
                raw_png = base64.b64decode(qr_png_b64.encode('ascii'), validate=True)
            except Exception as exc:
                raise PaymentError('二维码 PNG Base64 解码失败') from exc
            if not raw_png.startswith(b'\x89PNG\r\n\x1a\n'):
                raise PaymentError('二维码数据不是合法 PNG')
        lease_s = max(20, min(300, int(lease_seconds)))

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                until_s = utc_now_iso(now_dt + timedelta(seconds=lease_s))
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row is None:
                    raise PaymentError('扫码会话不存在', status=404, code='session_not_found')
                if row['status'] not in WECHAT_BIND_PRECOMMIT_STATUSES:
                    raise PaymentConflictError(f'会话已离开可更新状态（当前：{row["status"]}）', code='session_closed')
                if row['worker_id'] != wid or int(row['lease_gen']) != int(lease_gen) or (row['lease_until'] and row['lease_until'] <= now_s):
                    raise PaymentConflictError('扫码会话租约已失效', code='lease_lost')
                eff_status = status
                if status == 'need_pin' and row['status'] == 'pin_submitted' and row['pin_ciphertext_b64']:
                    # Preserve a concurrently submitted PIN while the worker refreshes its lease.
                    eff_status = 'pin_submitted'
                eff_challenge = str(challenge_id if challenge_id is not None else row['challenge_id'])[:64]
                if eff_status in ('need_pin', 'pin_submitted'):
                    eff_qr = ''
                elif qr_png_b64 is not None:
                    eff_qr = qr_png_b64
                else:
                    eff_qr = str(row['qr_png_b64'] or '')
                conn.execute(
                    '''UPDATE wechat_bind_sessions
                       SET status=?, challenge_id=?, qr_png_b64=?, lease_until=?, updated_at=?
                       WHERE session_id=? AND worker_id=? AND lease_gen=?''',
                    (eff_status, eff_challenge, eff_qr, until_s, now_s, sid, wid, int(lease_gen)),
                )
                updated = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'status': updated['status'],
                    'has_pin': bool(updated['pin_ciphertext_b64']),
                    'expires_at': updated['expires_at'],
                }
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def take_wechat_bind_pin(self, session_id: str, *, worker_id: str, lease_gen: int) -> dict[str, Any]:
        """Atomically unseal and wipe the submitted PIN for a leased WeChat bind session (single delivery)."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('无效会话 ID')
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row is None:
                    raise PaymentError('扫码会话不存在', status=404, code='session_not_found')
                if row['status'] not in WECHAT_BIND_PRECOMMIT_STATUSES:
                    raise PaymentConflictError(f'会话已关闭（当前：{row["status"]}）', code='session_closed')
                if row['worker_id'] != wid or int(row['lease_gen']) != int(lease_gen) or (row['lease_until'] and row['lease_until'] <= now_s):
                    raise PaymentConflictError('扫码会话租约已失效', code='lease_lost')
                if not row['pin_ciphertext_b64']:
                    conn.execute('COMMIT')
                    return {'ok': True, 'has_pin': False, 'status': row['status']}
                key_ver, key_bytes = load_claim_seal_key(self.dir)
                if key_ver != int(row['pin_key_version']):
                    raise PaymentError('密封密钥版本不匹配', status=500, code='seal_key_mismatch')
                aad = _wechat_pin_aad(
                    session_id=sid,
                    tenant_id=str(row['tenant_id']),
                    instance_id=str(row['instance_id']),
                    challenge_id=str(row['challenge_id']),
                    expires_at=str(row['expires_at']),
                    key_version=key_ver,
                )
                try:
                    nonce = base64.b64decode(row['pin_nonce_b64'].encode('ascii'), validate=True)
                    ct = base64.b64decode(row['pin_ciphertext_b64'].encode('ascii'), validate=True)
                    pin_plain = AESGCM(key_bytes).decrypt(nonce, ct, aad).decode('ascii')
                except (InvalidTag, ValueError) as exc:
                    raise PaymentError('安全验证码解密校验失败', status=500, code='pin_decrypt_failed') from exc
                # Wipe ciphertext atomically BEFORE returning plaintext so the same PIN can never be auto-replayed!
                conn.execute(
                    "UPDATE wechat_bind_sessions SET pin_ciphertext_b64='', pin_nonce_b64='', updated_at=? WHERE session_id=?",
                    (now_s, sid),
                )
                conn.execute('COMMIT')
                return {'ok': True, 'has_pin': True, 'pin': pin_plain, 'status': row['status']}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def begin_wechat_bind_commit(
        self,
        session_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        lease_seconds: int = 120,
    ) -> dict[str, Any]:
        """Atomically race against user cancel/auth revocation to enter uncancellable `committing` state."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('无效会话 ID')
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        lease_s = max(30, min(300, int(lease_seconds)))

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_dt = self.clock()
                now_s = utc_now_iso(now_dt)
                until_s = utc_now_iso(now_dt + timedelta(seconds=lease_s))
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row is None:
                    raise PaymentError('扫码会话不存在', status=404, code='session_not_found')
                if row['status'] not in WECHAT_BIND_PRECOMMIT_STATUSES:
                    raise PaymentConflictError(f'会话已不可提交（当前：{row["status"]}）', code='session_closed')
                if row['worker_id'] != wid or int(row['lease_gen']) != int(lease_gen) or (row['lease_until'] and row['lease_until'] <= now_s):
                    raise PaymentConflictError('扫码会话租约已失效', code='lease_lost')
                if row['expires_at'] <= now_s:
                    raise PaymentConflictError('扫码会话已超时，拒绝提交', code='bind_expired')

                tid = str(row['tenant_id'])
                iid = str(row['instance_id'])
                auth = conn.execute('SELECT * FROM tenant_auth_hashes WHERE tenant_id=?', (tid,)).fetchone()
                if (
                    auth is None
                    or not int(auth['applied'])
                    or not self._fresh_bind_auth(auth, now_s)
                    or not int(auth['managed_billing'])
                    or int(auth['wechat_disabled_by_admin'])
                    or (row['auth_source'] == 'mcp_token' and not int(auth['legacy_mcp_bind_allowed']))
                    or not hmac.compare_digest(str(auth['instance_id']), iid)
                    or int(auth['bind_auth_gen']) != int(row['bind_auth_gen'])
                    or not self._is_account_bind_eligible_conn(conn, tid, iid, now_s)
                ):
                    raise PaymentConflictError('租户微信绑定授权在扫码期间已变更或撤销，拒绝提交', code='bind_auth_revoked')
                if row['auth_source'] == 'order_secret':
                    grant = conn.execute(
                        'SELECT revoked_at, bind_auth_gen, expires_at FROM order_wechat_bind_grants WHERE order_id=?',
                        (row['order_id'],),
                    ).fetchone()
                    if grant is None or grant['revoked_at'] or grant['expires_at'] <= now_s or int(grant['bind_auth_gen']) != int(row['bind_auth_gen']):
                        raise PaymentConflictError('该订单的微信绑定授权已撤销，拒绝提交', code='bind_auth_revoked')

                conn.execute(
                    '''UPDATE wechat_bind_sessions
                       SET status='committing', qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='',
                           lease_until=?, updated_at=?
                       WHERE session_id=? AND worker_id=? AND lease_gen=?''',
                    (until_s, now_s, sid, wid, int(lease_gen)),
                )
                conn.execute('COMMIT')
                return {'ok': True, 'session_id': sid, 'status': 'committing', 'lease_until': until_s}
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def finish_wechat_bind_session(
        self,
        session_id: str,
        *,
        worker_id: str,
        lease_gen: int,
        outcome: str,
        error_code: str = '',
        error_message: str = '',
        force_recover: bool = False,
    ) -> dict[str, Any]:
        """Mark a WeChat bind session terminal, wiping all QR/PIN material."""
        sid = str(session_id or '').strip()
        if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise PaymentError('无效会话 ID')
        wid = str(worker_id or '').strip()
        if not WORKER_ID_RE.fullmatch(wid):
            raise PaymentError('无效 worker_id')
        if outcome not in ('completed', 'failed', 'expired', 'cancelled'):
            raise PaymentError('无效会话终态')
        safe_code = _sanitize_single_line_text(error_code, field_name='error_code', max_chars=64)
        safe_msg = _sanitize_single_line_text(error_message, field_name='error_message', max_chars=180)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                now_s = utc_now_iso(self.clock())
                row = conn.execute('SELECT * FROM wechat_bind_sessions WHERE session_id=?', (sid,)).fetchone()
                if row is None:
                    raise PaymentError('扫码会话不存在', status=404, code='session_not_found')
                if row['status'] not in WECHAT_BIND_ACTIVE_STATUSES:
                    conn.execute('COMMIT')
                    return {'ok': True, 'already_terminal': True, 'status': row['status']}
                if row['worker_id'] != wid or int(row['lease_gen']) != int(lease_gen):
                    raise PaymentConflictError('扫码会话租约已失效', code='lease_lost')
                if not force_recover and row['lease_until'] <= now_s:
                    raise PaymentConflictError('扫码会话租约已失效', code='lease_lost')
                if outcome == 'completed' and row['status'] != 'committing':
                    raise PaymentConflictError('扫码会话尚未进入提交阶段', code='bind_not_committing')
                conn.execute(
                    '''UPDATE wechat_bind_sessions
                       SET status=?, qr_png_b64='', pin_ciphertext_b64='', pin_nonce_b64='',
                           worker_id='', lease_until='', error_code=?, error_message=?, updated_at=?
                       WHERE session_id=?''',
                    (outcome, safe_code, safe_msg, now_s, sid),
                )
                if outcome == 'completed':
                    conn.execute(
                        'UPDATE tenant_auth_hashes SET wechat_enabled=1, wechat_sidecar_running=1, updated_at=? '
                        'WHERE tenant_id=? AND instance_id=? AND bind_auth_gen=?',
                        (now_s, row['tenant_id'], row['instance_id'], row['bind_auth_gen']),
                    )
                conn.execute('COMMIT')
                return {'ok': True, 'session_id': sid, 'status': outcome}
            except BaseException:
                conn.execute('ROLLBACK')
                raise
