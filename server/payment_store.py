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
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
from typing import Any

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
    sha256_text,
    utc_now,
    utc_now_iso,
    validate_currency,
    validate_instance_id,
    validate_tenant_id,
)

PLAN_ID_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,31}$')
WORKER_ID_RE = re.compile(r'^[A-Za-z0-9._:-]{3,64}$')
VALID_ORDER_TYPES = frozenset({'new_tenant', 'topup'})
SALEABLE_GRANT_PRESETS = frozenset({'chat', 'assistant', 'full'})

DEFAULT_ORDER_TTL_SECONDS = 900         # 15 minutes local payment reservation
DEFAULT_CLAIM_TTL_SECONDS = 1800        # 30 minutes one-time activation claim TTL
DEFAULT_CAPACITY_MAX_AGE_SECONDS = 180
DEFAULT_HEARTBEAT_MAX_AGE_SECONDS = 180
DEFAULT_MAX_PENDING_PER_IP = 3
DEFAULT_MAX_ORDERS_PER_IP_10M = 6
DEFAULT_MAX_GLOBAL_PENDING = 30

DEFAULT_PLANS: tuple[dict[str, Any], ...] = (
    {
        'id': 'starter-30d',
        'name': '入门版（30 天）',
        'description': '含独立隔离个人助手 + Grok Bot 远程 MCP 接入 + ¥10 模型额度',
        'order_types': ['new_tenant', 'topup'],
        'enabled': True,
        'version': 1,
        'currency': 'CNY',
        'price_cents': 1990,
        'credit_microcredits': 10_000_000,
        'grant_tokens': None,
        'extend_days': 30,
        'daily_token_limit': 200_000,
        'rpm_limit': 20,
        'grants_preset': 'assistant',
        'sort_order': 10,
    },
    {
        'id': 'pro-30d',
        'name': '专业版（30 天）',
        'description': '含独立隔离个人助手 + 全功能授权 + ¥30 模型额度与更高日限额',
        'order_types': ['new_tenant', 'topup'],
        'enabled': True,
        'version': 1,
        'currency': 'CNY',
        'price_cents': 4990,
        'credit_microcredits': 30_000_000,
        'grant_tokens': None,
        'extend_days': 30,
        'daily_token_limit': 600_000,
        'rpm_limit': 30,
        'grants_preset': 'full',
        'sort_order': 20,
    },
    {
        'id': 'topup-20',
        'name': '余额加油包（¥20）',
        'description': '已有租户即时到账 ¥20 模型余额，无需重启，立即恢复使用',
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
        if key_path.exists():
            return load_claim_seal_key(bdir)
        if conn.execute("SELECT 1 FROM payment_orders WHERE activation_ciphertext_b64 != '' LIMIT 1").fetchone():
            raise PaymentError('未领取凭据的密封密钥缺失，请恢复原密钥或先吊销旧领取件')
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
    return {
        'version': 1,
        'max_active_tenants': max_t,
        'current_active_tenants': max(len(cleaned_tids), int(doc.get('current_active_tenants') or 0)),
        'current_tenant_ids': cleaned_tids,
        'headroom_ok': bool(doc.get('headroom_ok', False)),
        'ram_available_mib': doc.get('ram_available_mib'),
        'disk_free_mib': doc.get('disk_free_mib'),
        'provisioner_enabled': bool(doc.get('provisioner_enabled', True)),
        'provisioner_heartbeat_at': str(doc.get('provisioner_heartbeat_at') or ''),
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
        claim_ttl_seconds: int = DEFAULT_CLAIM_TTL_SECONDS,
        max_capacity_age_seconds: int = DEFAULT_CAPACITY_MAX_AGE_SECONDS,
        max_heartbeat_age_seconds: int = DEFAULT_HEARTBEAT_MAX_AGE_SECONDS,
        max_pending_per_ip: int = DEFAULT_MAX_PENDING_PER_IP,
        max_orders_per_ip_10m: int = DEFAULT_MAX_ORDERS_PER_IP_10M,
        max_global_pending: int = DEFAULT_MAX_GLOBAL_PENDING,
    ):
        self.billing = billing_store
        self.dir = billing_store.dir
        self.clock = billing_store.clock
        self.order_ttl_seconds = max(30, int(order_ttl_seconds))
        self.claim_ttl_seconds = max(60, int(claim_ttl_seconds))
        self.max_capacity_age_seconds = max(10, int(max_capacity_age_seconds))
        self.max_heartbeat_age_seconds = max(10, int(max_heartbeat_age_seconds))
        self.max_pending_per_ip = max(1, int(max_pending_per_ip))
        self.max_orders_per_ip_10m = max(1, int(max_orders_per_ip_10m))
        self.max_global_pending = max(1, int(max_global_pending))

    def _reap_expired_conn(self, conn: sqlite3.Connection, now_s: str) -> dict[str, int]:
        """Expire stale pending orders, manual create reservations, and unclaimed activation ciphertexts."""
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
        cur_manual = conn.execute(
            "UPDATE capacity_reservations SET status='expired', updated_at=? "
            "WHERE status='reserved' AND expires_at != '' AND expires_at <= ?",
            (now_s, now_s),
        )
        cur_act = conn.execute(
            "UPDATE payment_orders SET activation_ciphertext_b64='', activation_nonce_b64='', updated_at=? "
            "WHERE activation_ciphertext_b64 != '' AND activation_expires_at != '' AND activation_expires_at <= ?",
            (now_s, now_s),
        )
        return {
            'expired_orders': len(expired_orders),
            'expired_reservations': int(cur_manual.rowcount or 0),
            'purged_activations': int(cur_act.rowcount or 0),
        }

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
                self._reap_expired_conn(conn, now_s)
                cap = self._evaluate_capacity_conn(conn, now_dt)
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return {
            'ok': True,
            'payment_mode': cfg['mode'],
            'provider_env': cfg['provider_env'],
            'public_domain': cfg['public_domain'],
            'manual_payee_name': cfg.get('manual_payee_name', ''),
            'manual_notice': cfg.get('manual_notice', ''),
            'new_tenant_available': bool(cap['available']),
            'available_slots': int(cap['available_slots']),
            'capacity_reason': cap.get('reason', ''),
            'topup_available': True,
            'plans': [_public_plan_view(p) for p in plans],
            'order_ttl_seconds': self.order_ttl_seconds,
            'claim_ttl_seconds': self.claim_ttl_seconds,
        }

    def _format_order_operator(self, row: sqlite3.Row) -> dict[str, Any]:
        snap = json.loads(row['plan_snapshot_json'])
        return {
            'order_id': row['order_id'],
            'order_type': row['order_type'],
            'provider_mode': row['provider_mode'],
            'provider_env': row['provider_env'],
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
            'activation_claimed_at': row['activation_claimed_at'],
            'activation_expires_at': row['activation_expires_at'],
            'created_at': row['created_at'],
            'expires_at': row['expires_at'],
            'updated_at': row['updated_at'],
        }

    def _format_order_client(self, row: sqlite3.Row, now_s: str) -> dict[str, Any]:
        snap = json.loads(row['plan_snapshot_json'])
        claimable = bool(
            row['order_type'] == 'new_tenant'
            and row['status'] == 'completed'
            and row['activation_ciphertext_b64'] != ''
            and row['activation_claimed_at'] == ''
            and (not row['activation_expires_at'] or row['activation_expires_at'] > now_s)
        )
        out: dict[str, Any] = {
            'order_id': row['order_id'],
            'order_type': row['order_type'],
            'provider_mode': row['provider_mode'],
            'provider_env': row['provider_env'],
            'status': row['status'],
            'plan_id': row['plan_id'],
            'plan_name': snap.get('name', ''),
            'currency': row['currency'],
            'price_cents': int(row['price_cents']),
            'price_cny': cents_to_cny_str(int(row['price_cents'])),
            'credit_amount': microcredits_to_amount(int(snap.get('credit_microcredits') or 0)),
            'extend_days': int(snap.get('extend_days') or 0),
            'qr_payload': row['qr_payload'] if row['status'] == 'pending_payment' else '',
            'claimable': claimable,
            'activation_claimed': bool(row['activation_claimed_at']),
            'activation_expires_at': row['activation_expires_at'] if row['order_type'] == 'new_tenant' else '',
            'created_at': row['created_at'],
            'expires_at': row['expires_at'],
            'paid_at': row['paid_at'],
        }
        if row['order_type'] == 'topup':
            out['target_tenant_id'] = row['target_tenant_id']
        elif row['status'] == 'completed':
            out['target_tenant_id'] = row['target_tenant_id']
            out['mcp_url'] = row['activation_mcp_url']
        return out

    def create_order(
        self,
        *,
        order_type: str,
        plan_id: str,
        target_tenant_id: str = '',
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

        cfg = load_alipay_config(self.dir)
        mode = cfg['mode']
        prov_env = cfg['provider_env']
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
                    acct = conn.execute('SELECT status, instance_id FROM billing_accounts WHERE tenant_id=?', (tid,)).fetchone()
                    if acct is None or acct['status'] != 'active':
                        # Do not leak whether a tenant exists vs frozen.
                        raise PaymentError('无法为该租户创建续费订单，请核对租户 ID 或联系管理员', status=400, code='tenant_unavailable')
                    target_iid = str(acct['instance_id'] or '')
                    if not target_iid:
                        raise PaymentError('该租户尚未完成实例代次绑定，请联系管理员同步后再续费', status=409, code='instance_unmapped')

                conn.execute(
                    '''INSERT INTO payment_orders(
                        order_id, order_type, provider_mode, provider_env, status,
                        plan_id, plan_snapshot_json, currency, price_cents,
                        target_tenant_id, target_instance_id, order_secret_hash, qr_payload,
                        client_ip_hash, created_at, expires_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'pending_payment', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (
                        order_id, otype, mode, prov_env,
                        plan['id'], plan_snapshot, plan['currency'], int(plan['price_cents']),
                        tid, target_iid, secret_hash, initial_qr,
                        ip_hash, now_s, exp_s, now_s,
                    ),
                )
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (order_id,)).fetchone()
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise

        # Outbound Alipay precreate executes STRICTLY OUTSIDE any SQLite write transaction!
        if mode in ('alipay_prod', 'alipay_sandbox'):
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

        now_dt = self.clock()
        now_s = utc_now_iso(now_dt)

        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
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
                        conn.execute('COMMIT')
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
                    updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    conn.execute('COMMIT')
                    return {'ok': False, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

                cur_status = order['status']
                # 3. Already paid/completed with a DIFFERENT trade_no -> flag needs_review, NEVER double-credit!
                if cur_status in ('paid_pending_provision', 'provisioning', 'completed'):
                    if order['provider_trade_no'] == trade_no:
                        conn.execute('COMMIT')
                        return {'ok': True, 'already_confirmed': True, 'order': self._format_order_operator(order)}
                    reason = f'duplicate_payment_different_trade_no:{trade_no}'
                    conn.execute(
                        '''UPDATE payment_orders
                           SET status='needs_review', review_reason=?, updated_at=?
                           WHERE order_id=?''',
                        (reason, now_s, oid),
                    )
                    updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    conn.execute('COMMIT')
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
                    updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    conn.execute('COMMIT')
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
                        updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                        conn.execute('COMMIT')
                        return {'ok': False, 'needs_review': True, 'reason': reason, 'order': self._format_order_operator(updated)}

                    plan = json.loads(order['plan_snapshot_json'])
                    ext_days = int(plan.get('extend_days') or 0)
                    acct_after = self.billing._apply_topup_conn(
                        conn,
                        tid,
                        delta_microcredits=int(plan.get('credit_microcredits') or 0),
                        delta_tokens=int(plan.get('grant_tokens') or 0),
                        extend_days=ext_days if ext_days > 0 else None,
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
                    updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    conn.execute('COMMIT')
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
                    updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                    conn.execute('COMMIT')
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
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {
                    'ok': True,
                    'already_confirmed': False,
                    'order': self._format_order_operator(updated),
                }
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

    def cancel_order(self, order_id: str, *, reason: str = 'operator_cancelled') -> dict[str, Any]:
        oid = str(order_id or '').strip()
        if not ORDER_ID_RE.fullmatch(oid):
            raise PaymentError('无效订单号')
        now_s = utc_now_iso(self.clock())
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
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
                updated = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
                return {'ok': True, 'order': self._format_order_operator(updated)}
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
        now_s = utc_now_iso(self.clock())
        with self.billing._lock, closing(self.billing._connect()) as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                self._reap_expired_conn(conn, now_s)
                row = conn.execute('SELECT * FROM payment_orders WHERE order_id=?', (oid,)).fetchone()
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        if row is None or not hmac.compare_digest(row['order_secret_hash'], supplied_hash):
            raise PaymentError('订单不存在或访问密钥无效', status=403, code='forbidden')
        return self._format_order_client(row, now_s)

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
    ) -> dict[str, Any]:
        """Seal one-time mcp_token with AES-256-GCM + AAD and mark order completed (cannot resurrect claimed/expired)."""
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

                conn.execute(
                    '''UPDATE payment_orders
                       SET status='completed', provision_stage='completed', provision_error='',
                           activation_nonce_b64=?, activation_ciphertext_b64=?,
                           activation_key_version=?, activation_expires_at=?,
                           activation_mcp_url=?, updated_at=?
                       WHERE order_id=?''',
                    (nonce_b64, ct_b64, key_ver, claim_exp_s, url_clean, now_s, oid),
                )
                conn.execute(
                    "UPDATE capacity_reservations SET status='committed', tenant_id=?, instance_id=?, expires_at='', updated_at=? WHERE slot_key=?",
                    (tid, iid, now_s, oid),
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
