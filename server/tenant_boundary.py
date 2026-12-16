"""Multi-tenant runtime boundary rules: tenant ID validation, env resolution, and strict route allowlist.

Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`) so automated feature
evolution cannot weaken tenant isolation or expand permitted routes.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
from contextlib import ExitStack, closing
from typing import Mapping
from urllib.parse import urlsplit

TENANT_ID_RE = re.compile(r'^[a-z0-9](?!.*--)[a-z0-9-]{1,30}[a-z0-9]$')
TENANT_CONTROL_PLANE_FILES = frozenset({
    'admin.token',
    'mcp.token',
    'mcp_policy.json',
    'billing.key',
    'bridge.token',
    'wechat_bind.token',
})
_PUBLIC_PAY_DOMAIN_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
_DISALLOWED_PAY_DOMAIN_SUFFIXES = ('.local', '.localhost', '.internal', '.invalid', '.example')
RESERVED_TENANT_IDS = frozenset({
    'admin', 'api', 'backend', 'caddy', 'default', 'gateway', 'grafana', 'grokbot',
    'health', 'im', 'mcp', 'metrics', 'moa', 'owner', 'proxy', 'root', 'runner',
    'static', 'system', 't', 'tenant', 'tenants', 'v1', 'wechat',
})
_SEGMENT_RE = r'[A-Za-z0-9._:@-]{1,128}'
_WATCH_TARGET_RE = r'[A-Za-z0-9._:@%+-]{1,256}'
_FORBIDDEN_ENCODED_RE = re.compile(r'%(?:2f|5c|2e|25|3b|[01][0-9a-f]|7f|(?![0-9a-f]{2}))', re.I)

_TENANT_EXACT_ROUTES: dict[str, frozenset[str]] = {
    'GET': frozenset({
        '/health',
        '/api/state',
        '/api/settings/model',
        '/api/settings/proactive',
        '/api/chat/history',
        '/api/memories',
        '/api/reminders',
        '/api/routines',
        '/api/inbox',
        '/api/proactive/state',
        '/api/watch/state',
        '/api/watch/digest',
        '/api/v1/mcp',
        '/api/v1/grokbot/models',
    }),
    'POST': frozenset({
        '/api/pair',
        '/api/settings/model',
        '/api/settings/model/test',
        '/api/settings/proactive',
        '/api/settings/memory',
        '/api/chat',
        '/api/items',
        '/api/memories',
        '/api/routines',
        '/api/inbox',
        '/api/proactive/undo',
        '/api/proactive/run',
        '/api/watch/topics',
        '/api/watch/bootstrap',
        '/api/watch/run',
        '/api/v1/mcp',
        '/api/v1/grokbot/chat/completions',
    }),
    'DELETE': frozenset({
        '/api/v1/mcp',
    }),
}

_TENANT_PATTERN_ROUTES: dict[str, tuple[re.Pattern[str], ...]] = {
    'GET': (
        re.compile(rf'^/api/items/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/inbox/{_SEGMENT_RE}$'),
    ),
    'POST': (
        re.compile(rf'^/api/items/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/memories/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/routines/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/inbox/{_SEGMENT_RE}/(?:analyze|convert)$'),
        re.compile(rf'^/api/proactive/actions/{_SEGMENT_RE}/(?:confirm|dismiss|undo)$'),
        re.compile(rf'^/api/watch/topics/{_WATCH_TARGET_RE}/(?:mute|unmute)$'),
    ),
    'DELETE': (
        re.compile(rf'^/api/memories/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/routines/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/watch/topics/{_WATCH_TARGET_RE}$'),
    ),
}


_TENANT_BRIDGE_EXACT_ROUTES: dict[str, frozenset[str]] = {
    'GET': frozenset({
        '/api/outbox',
    }),
    'POST': frozenset({
        '/api/messages',
        '/api/inbox',
        '/api/wechat/media',
        '/api/wechat/image-turn',
    }),
}

_TENANT_BRIDGE_PATTERN_ROUTES: dict[str, tuple[re.Pattern[str], ...]] = {
    'GET': (
        re.compile(rf'^/api/outbox/{_SEGMENT_RE}$'),
    ),
    'POST': (
        re.compile(rf'^/api/outbox/{_SEGMENT_RE}/result$'),
    ),
}


def validate_tenant_id(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError('tenant_id 必须为字符串')
    cleaned = value.strip()
    if cleaned != value or not TENANT_ID_RE.fullmatch(cleaned) or cleaned in RESERVED_TENANT_IDS:
        raise ValueError('tenant_id 须为 3–32 位小写字母、数字或单短横线，且不得使用保留名称')
    return cleaned


def resolve_tenant_runtime_env(env: Mapping[str, str] | None = None) -> tuple[bool, str | None]:
    """Return `(tenant_mode, expected_tenant_id)` fail-closed from environment."""
    source = os.environ if env is None else env
    def setting(name):
        values = {source[key] for key in ('OPA_' + name, 'PA_' + name) if source.get(key)}
        if len(values) > 1:
            raise ValueError(f'PA_{name} 与 OPA_{name} 不一致')
        return next(iter(values), '')

    raw_mode = setting('TENANT_MODE')
    raw_id = setting('TENANT_ID')
    if raw_mode and raw_mode not in ('0', '1'):
        raise ValueError('PA_TENANT_MODE / OPA_TENANT_MODE 仅支持 0 或 1')
    tenant_mode = raw_mode == '1' or bool(raw_id)
    if not tenant_mode:
        return False, None
    if not raw_id:
        raise ValueError('启用租户模式（PA_TENANT_MODE=1）时必须同时设置合法的 PA_TENANT_ID / OPA_TENANT_ID')
    return True, validate_tenant_id(raw_id)


def resolve_tenant_wechat_env(
    env: Mapping[str, str] | None = None,
    *,
    tenant_mode: bool | None = None,
) -> bool:
    """Return whether opt-in per-tenant isolated WeChat bridge is enabled (fail-closed)."""
    source = os.environ if env is None else env
    values = {source[key] for key in ('OPA_TENANT_WECHAT', 'PA_TENANT_WECHAT') if source.get(key)}
    if len(values) > 1:
        raise ValueError('PA_TENANT_WECHAT 与 OPA_TENANT_WECHAT 不一致')
    raw = next(iter(values), '')
    if raw and raw not in ('0', '1'):
        raise ValueError('PA_TENANT_WECHAT / OPA_TENANT_WECHAT 仅支持 0 或 1')
    enabled = raw == '1'
    if enabled:
        eff_tenant = resolve_tenant_runtime_env(source)[0] if tenant_mode is None else bool(tenant_mode)
        if not eff_tenant:
            raise ValueError('非租户模式禁止启用 PA_TENANT_WECHAT / OPA_TENANT_WECHAT')
    return enabled


MANAGED_BILLING_GATEWAY_URL = 'http://pa-billing-gateway:8790/v1'
_LOOPBACK_BILLING_RE = re.compile(r'^http://127\.0\.0\.1:[1-9][0-9]{0,4}/v1$')


def resolve_tenant_billing_env(
    env: Mapping[str, str] | None = None,
    *,
    tenant_mode: bool | None = None,
    allow_loopback: bool = False,
) -> dict[str, str] | None:
    """Resolve optional trusted managed-billing gateway config strictly from control-plane env."""
    source = os.environ if env is None else env

    def setting(name: str) -> str:
        values = {source[key].strip() for key in ('OPA_' + name, 'PA_' + name) if source.get(key, '').strip()}
        if len(values) > 1:
            raise ValueError(f'PA_{name} 与 OPA_{name} 不一致')
        return next(iter(values), '')

    raw_url = setting('TENANT_BILLING_URL')
    raw_model = setting('TENANT_BILLING_MODEL')
    raw_key_file = setting('TENANT_BILLING_KEY_FILE')
    if not any((raw_url, raw_model, raw_key_file)):
        return None
    eff_tenant = resolve_tenant_runtime_env(source)[0] if tenant_mode is None else bool(tenant_mode)
    if not eff_tenant:
        raise ValueError('非租户模式禁止启用 PA_TENANT_BILLING_*')
    if not all((raw_url, raw_model, raw_key_file)):
        raise ValueError('启用托管计费时必须同时设置 BILLING_URL、BILLING_MODEL 与 BILLING_KEY_FILE')
    canon_url = raw_url.rstrip('/')
    allowed = canon_url == MANAGED_BILLING_GATEWAY_URL or (
        allow_loopback and _LOOPBACK_BILLING_RE.fullmatch(canon_url) is not None
    )
    if not allowed:
        raise ValueError(f'不允许的托管计费网关地址：{raw_url!r}')
    if len(raw_model) > 160 or any(ord(c) < 32 or ord(c) == 127 for c in raw_model):
        raise ValueError('托管计费模型名称无效')
    return {'url': canon_url, 'model': raw_model, 'key_file': raw_key_file}


def resolve_tenant_config_dir_env(
    env: Mapping[str, str] | None = None,
    *,
    tenant_mode: bool | None = None,
) -> Path | None:
    """Resolve optional read-only control-plane config directory strictly from environment."""
    source = os.environ if env is None else env
    values = {source[k].strip() for k in ('OPA_TENANT_CONFIG_DIR', 'PA_TENANT_CONFIG_DIR') if source.get(k, '').strip()}
    if len(values) > 1:
        raise ValueError('PA_TENANT_CONFIG_DIR 与 OPA_TENANT_CONFIG_DIR 不一致')
    raw = next(iter(values), '')
    if not raw:
        return None
    eff_tenant = resolve_tenant_runtime_env(source)[0] if tenant_mode is None else bool(tenant_mode)
    if not eff_tenant:
        raise ValueError('非租户模式禁止启用 PA_TENANT_CONFIG_DIR / OPA_TENANT_CONFIG_DIR')
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError('PA_TENANT_CONFIG_DIR 包含非法控制字符')
    return Path(raw)


def resolve_tenant_public_pay_url_env(
    env: Mapping[str, str] | None = None,
    *,
    tenant_mode: bool | None = None,
) -> str | None:
    """Resolve optional non-secret public self-service renewal URL (`https://<domain>/pay`) strictly."""
    source = os.environ if env is None else env
    values = {source[k].strip() for k in ('OPA_PUBLIC_PAY_URL', 'PA_PUBLIC_PAY_URL') if source.get(k, '').strip()}
    if len(values) > 1:
        raise ValueError('PA_PUBLIC_PAY_URL 与 OPA_PUBLIC_PAY_URL 不一致')
    raw = next(iter(values), '')
    if not raw:
        return None
    eff_tenant = resolve_tenant_runtime_env(source)[0] if tenant_mode is None else bool(tenant_mode)
    if not eff_tenant:
        raise ValueError('非租户模式禁止启用 PA_PUBLIC_PAY_URL / OPA_PUBLIC_PAY_URL')
    if len(raw) > 300 or not raw.isascii() or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError('PA_PUBLIC_PAY_URL 格式无效')
    parsed = urlsplit(raw)
    host = (parsed.hostname or '').lower().rstrip('.')
    if (
        parsed.scheme != 'https'
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query
        or parsed.fragment
        or parsed.path.rstrip('/') != '/pay'
        or not host
        or host == 'localhost'
        or any(host.endswith(s) for s in _DISALLOWED_PAY_DOMAIN_SUFFIXES)
        or not _PUBLIC_PAY_DOMAIN_RE.fullmatch(host)
    ):
        raise ValueError('PA_PUBLIC_PAY_URL / OPA_PUBLIC_PAY_URL 必须为合法公网 HTTPS /pay 地址')
    return f'https://{host}/pay'


def resolve_trusted_proxy_cidrs_env(env: Mapping[str, str] | None = None) -> str:
    """Resolve OPA_TRUSTED_PROXY_CIDRS / PA_TRUSTED_PROXY_CIDRS fail-closed on alias conflict."""
    source = os.environ if env is None else env
    vals = {
        str(source[k]).strip()
        for k in ('OPA_TRUSTED_PROXY_CIDRS', 'PA_TRUSTED_PROXY_CIDRS')
        if str(source.get(k) or '').strip()
    }
    if len(vals) > 1:
        raise ValueError('PA_TRUSTED_PROXY_CIDRS 与 OPA_TRUSTED_PROXY_CIDRS 不一致')
    return next(iter(vals), '')


def _raw_path_is_clean(method: str, raw_path: str) -> bool:
    if not isinstance(method, str) or not isinstance(raw_path, str):
        return False
    if (
        '//' in raw_path
        or '\\' in raw_path
        or '/..' in raw_path
        or '../' in raw_path
        or ';' in raw_path
        or _FORBIDDEN_ENCODED_RE.search(raw_path) is not None
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path)
    ):
        return False
    return True


def is_tenant_bridge_route(method: str, raw_path: str) -> bool:
    """Strict allowlist for the isolated tenant WeChat sidecar (`bridge` role over loopback only)."""
    if not _raw_path_is_clean(method, raw_path):
        return False
    exact = _TENANT_BRIDGE_EXACT_ROUTES.get(method)
    if exact and raw_path in exact:
        return True
    for pat in _TENANT_BRIDGE_PATTERN_ROUTES.get(method, ()):
        if pat.fullmatch(raw_path):
            parts = raw_path.strip('/').split('/')
            if any(p in ('.', '..') for p in parts):
                return False
            return True
    return False


def is_tenant_route_allowed(
    method: str,
    raw_path: str,
    *,
    wechat_enabled: bool = False,
    is_loopback: bool = False,
) -> bool:
    """Strict pre-body, pre-DB method-and-path allowlist for tenant containers."""
    if not _raw_path_is_clean(method, raw_path):
        return False
    exact = _TENANT_EXACT_ROUTES.get(method)
    if exact and raw_path in exact:
        return True
    for pat in _TENANT_PATTERN_ROUTES.get(method, ()):
        if pat.fullmatch(raw_path):
            parts = raw_path.strip('/').split('/')
            if any(p in ('.', '..') for p in parts):
                return False
            return True
    if wechat_enabled and is_loopback and is_tenant_bridge_route(method, raw_path):
        return True
    return False


def preflight_state_dir_tenant(
    state_dir: str | Path,
    expected_tenant_id: str | None,
    *,
    allow_bootstrap: bool = False,
) -> None:
    """Read-only tenant identity preflight BEFORE any chmod, token creation, WAL enable, or writes."""
    if expected_tenant_id is not None:
        expected_tenant_id = validate_tenant_id(expected_tenant_id)
    sdir = Path(state_dir)
    if sdir.is_symlink():
        raise ValueError('state_dir 不能是符号链接')
    db_path = sdir / 'state.sqlite3'
    if db_path.is_symlink():
        raise ValueError('state.sqlite3 不能是符号链接')
    if not db_path.exists():
        if expected_tenant_id is not None and not allow_bootstrap:
            raise ValueError(f'租户 {expected_tenant_id} 尚未初始化数据库（缺少 state.sqlite3），拒绝自动建库')
        return
    if not db_path.is_file():
        raise ValueError('state.sqlite3 必须是普通文件')
    from .store_migrations import verify_tenant_marker

    wal = sdir / 'state.sqlite3-wal'
    shm = sdir / 'state.sqlite3-shm'
    journal = sdir / 'state.sqlite3-journal'
    for sidecar in (wal, shm, journal):
        if sidecar.is_symlink() or (sidecar.exists() and not sidecar.is_file()):
            raise ValueError(f'{sidecar.name} 必须是普通文件')

    try:
        with ExitStack() as stack:
            uri = db_path.resolve().as_uri() + '?mode=ro'
            if not wal.exists() and not journal.exists():
                # A read-only SQLite open can create WAL/SHM for a checkpointed DB.
                uri += '&immutable=1'
            elif wal.exists() and not shm.exists():
                # After an interrupted shutdown the WAL can hold the only committed
                # identity. Let SQLite rebuild its index on a private copy.
                shadow = Path(stack.enter_context(tempfile.TemporaryDirectory())) / db_path.name
                shutil.copyfile(db_path, shadow)
                shutil.copyfile(wal, shadow.with_name(wal.name))
                uri = shadow.as_uri() + '?mode=ro'
            conn = stack.enter_context(closing(sqlite3.connect(uri, uri=True)))
            conn.row_factory = sqlite3.Row
            verify_tenant_marker(conn, expected_tenant_id, allow_bootstrap=allow_bootstrap)
    except (sqlite3.Error, PermissionError) as exc:
        raise ValueError(f'无法在只读预检阶段验证数据库租户标识：{exc}') from exc
