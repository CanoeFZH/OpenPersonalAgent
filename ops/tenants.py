#!/usr/bin/env python3
"""Multi-tenant control plane for the private personal assistant.

Design & security invariants:
- Pure Python 3.10+ stdlib; ZERO imports from `/feature`-editable `server/` modules.
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Each tenant receives:
  * Dedicated runtime state directory (`<tenants_root>/tenants/<id>/runtime`, mode 0700)
  * Dedicated SQLite database bound via `meta.tenant_id = <id>` (schema v4)
  * Dedicated non-overlapping Docker bridge network (`pa-tenant-net-<id>`, `172.30.<idx>.0/24`)
  * Dedicated hardened container (`pa-tenant-<id>`, read-only rootfs, cap_drop ALL, no-new-privileges,
    bounded RAM/CPU/PIDs/tmpfs/logs, zero published ports, metrics disabled, scheduler off by default)
  * Strict pre-normalization Caddy namespace isolation (`/t/<id>/*`) with zero-downtime live reloads
    via container-internal Unix admin socket (`unix//tmp/caddy-admin.sock`) mounted through a directory bind.
- Secrets (API keys, bearer tokens) never appear in CLI argv, generated Compose files, Caddyfile,
  registry.json, applied.json, or command output.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TENANTS_ROOT = Path.home() / 'personal-agent-tenants'
DEFAULT_HTTPS_DATA_DIR = Path.home() / 'personal-agent-state'
DEFAULT_OWNER_PROJECT = 'open-personal-agent'
DEFAULT_OWNER_NETWORK = 'open-personal-agent_default'
DEFAULT_HTTPS_PROJECT = 'personal-agent-https'
DEFAULT_TENANTS_PROJECT = 'personal-agent-tenants'
DEFAULT_CADDY_IMAGE = 'caddy:2.9-alpine'
DEFAULT_BACKEND_IMAGE = 'open-personal-agent:local'
ALLOWED_OWNER_PROJECTS = frozenset({'open-personal-agent', 'personal-agent'})
DEFAULT_OWNER_BACKEND_CONTAINERS = ('open-personal-agent-backend-1', 'personal-agent-backend-1')

OWNER_RESERVE_RAM_MIB = 512
OWNER_RESERVE_DISK_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_MEM_MB = 384
MIN_MEM_MB = 128
MAX_MEM_MB = 2048
DEFAULT_CPUS = '0.50'
MIN_CPUS = 0.10
MAX_CPUS = 4.00
DEFAULT_PIDS_LIMIT = 128
MIN_PIDS_LIMIT = 32
MAX_PIDS_LIMIT = 512

WECHAT_SIDECAR_MEM_MB = 192
WECHAT_SIDECAR_MEMSWAP_MB = 256
WECHAT_SIDECAR_CPUS = '0.25'
WECHAT_SIDECAR_PIDS_LIMIT = 64
WECHAT_STATE_MAX_BYTES = 32 * 1024 * 1024
WECHAT_LOGIN_DEFAULT_TIMEOUT_S = 480
WECHAT_LOGIN_CHALLENGE_ID_RE = re.compile(r'^[0-9a-f]{16,32}$')
WECHAT_BIND_DEFAULT_TIMEOUT_S = 240
WECHAT_BIND_MAX_WORKERS = 2
WECHAT_BIND_SESSION_ID_RE = re.compile(r'^wb[0-9a-f]{24}$')
WECHAT_BIND_PIN_RE = re.compile(r'^[0-9]{1,16}$')
WECHAT_BIND_COMMIT_INTENT_NAME = '.wechat-commit-intent.json'
WECHAT_BIND_HELPER_LABEL_ROLE = 'wechat-bind-helper'
INSTANCE_ID_RE = re.compile(r'^[0-9a-f]{16,64}$')
WECHAT_HOST_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$')

BILLING_SERVICE_NAME = 'billing-gateway'
BILLING_CONTAINER_NAME = 'pa-billing-gateway'
PAY_PORTAL_SERVICE_NAME = 'pay-portal'
PAY_PORTAL_CONTAINER_NAME = 'pa-pay-portal'
BILLING_EGRESS_NETWORK_NAME = 'pa-billing-egress'
BILLING_INGRESS_NETWORK_NAME = 'pa-billing-ingress'
BILLING_PAY_ALIAS = 'pa-billing-pay'
BILLING_PAY_PORT = 8791
DEFAULT_BILLING_INGRESS_SUBNET = '172.29.250.0/24'
DEFAULT_PAY_MAX_ACTIVE_TENANTS = 10
BILLING_GATEWAY_URL = 'http://pa-billing-gateway:8790/v1'
BILLING_UPSTREAM_MOUNT = '/run/billing-upstream'
TENANT_CONFIG_MOUNT = '/run/personal-agent'
TENANT_CONFIG_CONTROL_FILES = (
    'admin.token',
    'mcp.token',
    'mcp_policy.json',
    'billing.key',
    'bridge.token',
    'wechat_bind.token',
)
TENANT_CONFIG_MIGRATION_STATE_NAME = '.config-migration.json'
BILLING_MEM_MB = 128
BILLING_MEMSWAP_MB = 192
BILLING_CPUS = '0.25'
BILLING_PIDS_LIMIT = 64
PAY_PORTAL_MEM_MB = 128
PAY_PORTAL_MEMSWAP_MB = 192
PAY_PORTAL_CPUS = '0.25'
PAY_PORTAL_PIDS_LIMIT = 64
PAY_ORDER_ID_RE = re.compile(r'^[A-Za-z0-9_-]{8,64}$')
VALID_PAY_MODES = frozenset({'alipay_prod', 'alipay_sandbox', 'manual_qr'})

TENANT_ID_RE = re.compile(r'^[a-z0-9](?!.*--)[a-z0-9-]{1,30}[a-z0-9]$')
RESERVED_TENANT_IDS = frozenset({
    'admin', 'api', 'backend', 'caddy', 'default', 'gateway', 'grafana', 'grokbot',
    'health', 'im', 'mcp', 'metrics', 'moa', 'owner', 'pay', 'proxy', 'root', 'runner',
    'static', 'system', 't', 'tenant', 'tenants', 'v1', 'wechat',
})
DOMAIN_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
DISALLOWED_DOMAIN_SUFFIXES = ('.local', '.localhost', '.internal', '.invalid', '.example')
HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
IMAGE_REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:@/-]{1,255}$')
DOCKER_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')

ALL_GRANTS = frozenset({
    'chat',
    'memory:read',
    'memory:write',
    'items:read',
    'items:write',
    'items:write_all',
    'reminders:schedule',
    'inbox:read',
    'proactive:read',
    'watch:read',
    'notify:send',
})

GRANT_PRESETS: dict[str, tuple[str, ...]] = {
    'chat': ('chat',),
    'assistant': (
        'chat', 'memory:read', 'memory:write',
        'items:read', 'items:write', 'inbox:read',
        'proactive:read', 'watch:read',
    ),
    'full': (
        'chat', 'memory:read', 'memory:write',
        'items:read', 'items:write', 'items:write_all',
        'reminders:schedule', 'inbox:read', 'proactive:read', 'watch:read',
    ),
}

# Pre-normalization raw-URI guard (matches ONLY the path portion before '?').
RAW_URI_BAD_REGEX = r'(?i)^[^?]*(?://|\\|%2f|%5c|%2e|%00|;|/\.\.?(?:/|\?|$))'
UNKNOWN_TENANT_REGEX = r'(?i)^/t(?:/|\?|$)'

TENANT_BLOCKED_PATHS = (
    '/metrics', '/metrics/*', '/metrics-ui', '/metrics-ui/*',
    '/api/metrics', '/api/metrics/*', '/grafana', '/grafana/*',
    '/api/feature-runner', '/api/feature-runner/*',
    '/api/moa-runner', '/api/moa-runner/*',
    '/api/feature-coordinator', '/api/feature-coordinator/*',
    '/api/feature-jobs', '/api/feature-jobs/*',
    '/api/feature-diag', '/api/feature-diag/*',
    '/api/settings/feature-dev', '/api/settings/moa',
    '/api/moa-jobs', '/api/moa-jobs/*',
    '/api/harnesses', '/api/harnesses/*',
    '/api/feedback', '/api/feedback/*',
    '/api/messages', '/api/wechat', '/api/wechat/*',
    '/api/outbox', '/api/outbox/*',
    '/api/downloads', '/api/downloads/*',
    '/api/v1/im', '/api/v1/im/*',
    '/api/admin', '/api/admin/*',
)

OWNER_BLOCKED_PATHS = (
    '/metrics', '/metrics/*', '/metrics-ui', '/metrics-ui/*',
    '/api/metrics', '/api/metrics/*', '/grafana', '/grafana/*',
    '/api/feature-runner', '/api/feature-runner/*',
    '/api/moa-runner', '/api/moa-runner/*',
    '/api/feature-coordinator', '/api/feature-coordinator/*',
    '/api/admin', '/api/admin/*',
)

REVIEW_TOKEN_REDACT_RE = re.compile(r'rv[0-9a-f]{48}')


def _redact_review_tokens(text: Any) -> str:
    return REVIEW_TOKEN_REDACT_RE.sub('[REDACTED_REVIEW_TOKEN]', str(text or ''))


class TenantError(RuntimeError):
    """Fail-closed operational or validation error in the multi-tenant control plane."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def validate_tenant_id(value: str) -> str:
    if not isinstance(value, str):
        raise TenantError('tenant_id 必须为字符串')
    cleaned = value.strip()
    if cleaned != value or not TENANT_ID_RE.fullmatch(cleaned) or cleaned in RESERVED_TENANT_IDS:
        raise TenantError('tenant_id 须为 3–32 位小写字母、数字或单短横线，且不得使用保留名称')
    return cleaned


def validate_domain(value: str) -> str:
    if not isinstance(value, str):
        raise TenantError('域名必须为字符串')
    domain = value.strip().lower().rstrip('.')
    if not domain or '://' in domain or '/' in domain or ':' in domain:
        raise TenantError('域名只需主机名本身，不能包含协议、路径或端口')
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise TenantError('公网 HTTPS 域名不支持 IP 字面量')
    if domain == 'localhost' or any(domain.endswith(s) for s in DISALLOWED_DOMAIN_SUFFIXES) or not DOMAIN_RE.fullmatch(domain):
        raise TenantError(f'公网域名格式无效：{value!r}')
    return domain


def validate_image_ref(value: str) -> str:
    if not isinstance(value, str):
        raise TenantError('镜像标识必须为字符串')
    cleaned = value.strip()
    if not cleaned or cleaned != value or not IMAGE_REF_RE.fullmatch(cleaned):
        raise TenantError(f'Docker 镜像标识格式无效：{value!r}')
    return cleaned


def validate_docker_name(value: str, label: str = 'Docker 名称') -> str:
    if not isinstance(value, str) or not DOCKER_NAME_RE.fullmatch(value):
        raise TenantError(f'{label}格式无效：{value!r}')
    return value


def validate_grants(raw_grants: str | list[str] | tuple[str, ...] | None, *, preset: str | None = None) -> list[str]:
    if preset is not None:
        key = str(preset).strip().lower()
        if key not in GRANT_PRESETS:
            raise TenantError(f'未知授权预设 {preset!r}，可选：{", ".join(sorted(GRANT_PRESETS))}')
        items = list(GRANT_PRESETS[key])
    elif raw_grants is None:
        items = ['chat']
    elif isinstance(raw_grants, str):
        items = [part.strip() for part in raw_grants.split(',') if part.strip()]
    elif isinstance(raw_grants, (list, tuple)):
        if not all(isinstance(x, str) for x in raw_grants):
            raise TenantError('grants 必须为字符串列表')
        items = [x.strip() for x in raw_grants if x.strip()]
    else:
        raise TenantError('grants 格式无效')
    unique = sorted(set(items))
    if not unique:
        raise TenantError('grants 不能为空，至少包含一个有效权限（如 chat）')
    unknown = sorted(set(unique) - ALL_GRANTS)
    if unknown:
        raise TenantError(f'包含不支持的 MCP 授权范围：{unknown}')
    return unique


def validate_origin(origin: str) -> str:
    if not isinstance(origin, str) or not origin.strip():
        raise TenantError('Origin 不能为空')
    cleaned = origin.strip()
    if not re.fullmatch(r'https?://(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]+)?/?', cleaned, re.ASCII | re.IGNORECASE):
        raise TenantError(f'Origin 格式无效：{origin!r}')
    parts = urlsplit(cleaned)
    host = (parts.hostname or '').lower()
    try:
        port = parts.port
    except ValueError as exc:
        raise TenantError(f'Origin 端口无效：{origin!r}') from exc
    if '[' in cleaned:
        host = str(ipaddress.IPv6Address(host))
    else:
        dom = host.removesuffix('.')
        if len(dom) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', lbl) for lbl in dom.split('.')):
            raise TenantError(f'Origin 主机名无效：{origin!r}')
    default_port = 443 if parts.scheme == 'https' else 80
    host_fmt = f'[{host}]' if ':' in host else host
    if port is None or port == default_port:
        return f'{parts.scheme}://{host_fmt}'
    return f'{parts.scheme}://{host_fmt}:{port}'


def validate_tenant_model_url(value: str) -> str:
    """Strict tenant model base_url validator: public HTTPS only, no private/loopback literals, no query/fragment."""
    if not isinstance(value, str):
        raise TenantError('base_url 必须为字符串')
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 1024 or not cleaned.isascii() or not cleaned.isprintable() or ' ' in cleaned or '\\' in cleaned:
        raise TenantError('模型地址为空、过长或包含非法空白字符')
    try:
        parsed = urlsplit(cleaned)
        host = (parsed.hostname or '').lower().rstrip('.')
        port = parsed.port
    except ValueError as exc:
        raise TenantError('模型地址格式无效') from exc
    if parsed.scheme != 'https':
        raise TenantError('租户模型服务地址必须使用 HTTPS')
    if not host or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise TenantError('模型地址不能包含凭据、查询参数或片段')
    if not re.fullmatch(r'(?:\[[a-fA-F0-9:.]+\]|[A-Za-z0-9._-]+)(?::[0-9]+)?', parsed.netloc):
        raise TenantError('模型地址主机名格式无效')
    if '/..' in parsed.path or parsed.path.endswith('..'):
        raise TenantError('模型地址路径不能包含上级跳转')
    if port is not None and not 1 <= port <= 65535:
        raise TenantError('模型地址端口无效')
    if host in ('localhost', 'localhost.localdomain') or host.endswith(('.local', '.localhost', '.internal')):
        raise TenantError('租户模型地址禁止指向回环或内网主机名')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        mapped = getattr(ip, 'ipv4_mapped', None)
        check_ip = mapped if mapped is not None else ip
        if (not check_ip.is_global or check_ip.is_multicast or check_ip.is_reserved
                or getattr(check_ip, 'is_site_local', False)):
            raise TenantError('租户模型地址禁止指向私有、回环或链路本地 IP')
    return cleaned.rstrip('/')


def validate_resource_limits(mem_mb: int, cpus: str, pids_limit: int) -> tuple[int, str, int]:
    if type(mem_mb) is not int or not MIN_MEM_MB <= mem_mb <= MAX_MEM_MB:
        raise TenantError(f'mem_mb 必须为 {MIN_MEM_MB}..{MAX_MEM_MB} 之间的整数')
    if not isinstance(cpus, str):
        raise TenantError('cpus 必须为十进制数字字符串（如 "0.50"）')
    cpus_clean = cpus.strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]{1,2})?', cpus_clean):
        raise TenantError('cpus 格式无效（如 "0.50"）')
    cpus_val = float(cpus_clean)
    if not MIN_CPUS <= cpus_val <= MAX_CPUS:
        raise TenantError(f'cpus 必须在 {MIN_CPUS:.2f}..{MAX_CPUS:.2f} 之间')
    if type(pids_limit) is not int or not MIN_PIDS_LIMIT <= pids_limit <= MAX_PIDS_LIMIT:
        raise TenantError(f'pids_limit 必须为 {MIN_PIDS_LIMIT}..{MAX_PIDS_LIMIT} 之间的整数')
    return mem_mb, f'{cpus_val:.2f}', pids_limit


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _check_no_symlink_components(path: Path, label: str) -> None:
    is_macos_host = sys.platform == 'darwin' or (hasattr(os, 'uname') and os.uname().sysname == 'Darwin')
    cur = Path(path.anchor) if path.is_absolute() else Path('.')
    parts = path.parts[1:] if path.is_absolute() else path.parts
    for part in parts:
        cur = cur / part
        if os.path.lexists(cur) and cur.is_symlink():
            if is_macos_host and str(cur) in ('/var', '/tmp', '/etc') and os.lstat(cur).st_uid == 0:
                continue
            raise TenantError(f'{label}路径不能包含符号链接：{cur}')


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.expanduser().resolve()
    rb = b.expanduser().resolve()
    return ra == rb or ra in rb.parents or rb in ra.parents


def _sudo_id(name: str) -> int | None:
    raw = os.environ.get(name, '')
    if os.geteuid() == 0 and re.fullmatch(r'[0-9]{1,10}', raw):
        number = int(raw)
        if 0 < number < 2**32 - 1:
            return number
    return None


def _runtime_identity(uid: int | None, gid: int | None) -> tuple[int, int]:
    if uid is None:
        uid = _sudo_id('SUDO_UID') or os.geteuid()
    if gid is None:
        gid = _sudo_id('SUDO_GID') or os.getegid()
    if any(type(n) is not int or not 0 < n < 2**32 - 1 for n in (uid, gid)):
        raise TenantError('请提供有效的非 root 租户 --uid 和 --gid')
    if os.geteuid() != 0 and (uid != os.geteuid() or gid not in {*os.getgroups(), os.getegid()}):
        raise TenantError('当前账户无法设置指定的租户 UID/GID')
    return uid, gid


def ensure_private_dir(path: Path, label: str, *, mode: int = 0o700) -> Path:
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = (Path.cwd() / p)
    _check_no_symlink_components(p, label)
    try:
        p.mkdir(parents=True, mode=mode)
    except FileExistsError:
        pass
    else:
        parent = p.parent.stat()
        if os.geteuid() == 0 and parent.st_uid == _sudo_id('SUDO_UID'):
            os.chown(p, parent.st_uid, parent.st_gid)
    st = os.lstat(p)
    if not stat.S_ISDIR(st.st_mode):
        raise TenantError(f'{label}必须是普通目录：{p}')
    if st.st_uid not in (os.geteuid(), _sudo_id('SUDO_UID')):
        raise TenantError(f'{label}属主异常（期望 UID {os.geteuid()}，实际 {st.st_uid}）：{p}')
    os.chmod(p, mode)
    return p.resolve()


def atomic_write_private(path: Path, content: str | bytes, *, mode: int = 0o600) -> None:
    parent = path.parent
    if os.path.lexists(path) and path.is_symlink():
        raise TenantError(f'拒绝写入符号链接：{path}')
    data = content.encode('utf-8') if isinstance(content, str) else content
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}-', dir=str(parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            if os.geteuid() == 0:
                owner = parent.stat()
                os.fchown(stream.fileno(), owner.st_uid, owner.st_gid)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
        _fsync_dir(parent)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def read_regular_file_bounded(path: Path, *, max_bytes: int, label: str, mode: int | None = None) -> bytes:
    if path.is_symlink():
        raise TenantError(f'{label}不能是符号链接：{path}')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise TenantError(f'{label}无法安全打开：{path}（{exc}）') from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TenantError(f'{label}必须是普通文件：{path}')
        if mode is not None and (stat.S_IMODE(st.st_mode) != mode or st.st_nlink != 1):
            raise TenantError(f'{label}须为独立文件且权限为 {mode:04o}：{path}')
        if st.st_size > max_bytes:
            raise TenantError(f'{label}超过大小限制（{max_bytes} 字节）：{path}')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise TenantError(f'{label}超过大小限制（{max_bytes} 字节）：{path}')
        return raw
    finally:
        if fd >= 0:
            os.close(fd)


def read_strict_token_file(path: Path, label: str, *, mode: int | None = None) -> str:
    raw = read_regular_file_bounded(path, max_bytes=4096, label=label, mode=mode)
    try:
        tok = raw.decode('utf-8').strip()
    except UnicodeDecodeError as exc:
        raise TenantError(f'{label}编码无效') from exc
    if len(tok) < 32 or not tok.isascii() or not tok.isprintable() or any(ch.isspace() for ch in tok):
        raise TenantError(f'{label}格式无效（至少 32 个非空白 ASCII 字符）')
    return tok


def parse_strict_json(raw: bytes, label: str) -> Any:
    def _reject_const(_val: str) -> None:
        raise ValueError('invalid JSON constant')

    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out = dict(pairs)
        if len(out) != len(pairs):
            raise ValueError('duplicate JSON key')
        return out

    try:
        return json.loads(raw.decode('utf-8'), parse_constant=_reject_const, object_pairs_hook=_unique)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise TenantError(f'{label} JSON 格式无效：{exc}') from exc


def parse_env_file(path: Path) -> dict[str, str]:
    raw = read_regular_file_bounded(path, max_bytes=64 * 1024, label=f'环境文件 {path.name}')
    values: dict[str, str] = {}
    for line in raw.decode('utf-8').splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        if '=' not in stripped:
            continue
        k, v = stripped.split('=', 1)
        value = v.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            quote = value[0]
            value = value[1:-1].replace('\\' + quote, quote)
        values[k.strip()] = value
    return values


@contextmanager
def _readonly_runtime_db(db_path: Path):
    wal = db_path.with_name(db_path.name + '-wal')
    shm = db_path.with_name(db_path.name + '-shm')
    journal = db_path.with_name(db_path.name + '-journal')
    for path in (db_path, wal, shm, journal):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise TenantError(f'数据库文件类型无效：{path}')
    with ExitStack() as stack:
        uri = db_path.resolve().as_uri() + '?mode=ro'
        if not wal.exists() and not journal.exists():
            # Opening a checkpointed WAL-mode file as root otherwise creates
            # root-owned sidecars that the tenant cannot open on its next start.
            uri += '&immutable=1'
        elif wal.exists() and not shm.exists():
            # A stopped database may still have a committed WAL and no index.
            shadow = Path(stack.enter_context(tempfile.TemporaryDirectory())) / db_path.name
            shutil.copyfile(db_path, shadow)
            shutil.copyfile(wal, shadow.with_name(wal.name))
            uri = shadow.as_uri() + '?mode=ro'
        yield stack.enter_context(closing(sqlite3.connect(uri, uri=True)))


def verify_sqlite_tenant_marker(db_path: Path, expected_tenant_id: str) -> dict[str, Any]:
    """Read-only verification of tenant SQLite schema version and `meta.tenant_id` binding."""
    validate_tenant_id(expected_tenant_id)
    if db_path.is_symlink() or not db_path.is_file():
        raise TenantError(f'租户数据库缺失或非普通文件：{db_path}')
    try:
        with _readonly_runtime_db(db_path) as conn:
            uv = int(conn.execute('PRAGMA user_version').fetchone()[0])
            tenants = conn.execute("SELECT value FROM meta WHERE key='tenant_id' LIMIT 2").fetchall()
            owners = conn.execute("SELECT value FROM meta WHERE key='owner' LIMIT 2").fetchall()
    except sqlite3.Error as exc:
        raise TenantError(f'无法校验租户数据库 {db_path}：{exc}') from exc
    if uv != 4:
        raise TenantError(f'租户数据库 schema user_version={uv}，期望 4')
    if owners != [('single-local-owner',)]:
        raise TenantError('租户数据库缺少预期属主标识')
    if tenants != [(expected_tenant_id,)]:
        raise TenantError(f'数据库 tenant_id 未唯一绑定到 {expected_tenant_id}')
    return {'user_version': uv, 'tenant_id': expected_tenant_id}


def _load_qr_render():
    """Load sibling pure-stdlib `qr_render.py` reliably from repo or unpacked release directory."""
    existing = sys.modules.get('ops.qr_render')
    if existing is not None:
        return existing
    qr_path = Path(__file__).resolve().with_name('qr_render.py')
    if qr_path.is_symlink() or not qr_path.is_file():
        raise TenantError(f'缺少二维码渲染模块：{qr_path}')
    spec = importlib.util.spec_from_file_location('ops.qr_render', str(qr_path))
    if spec is None or spec.loader is None:
        raise TenantError(f'无法加载二维码渲染模块：{qr_path}')
    mod = importlib.util.module_from_spec(spec)
    sys.modules['ops.qr_render'] = mod
    spec.loader.exec_module(mod)
    return mod


def _is_official_wechat_host(host: str) -> bool:
    if not host or len(host) > 253 or host.endswith('.') or not WECHAT_HOST_RE.fullmatch(host):
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False
    return host == 'weixin.qq.com' or host.endswith('.weixin.qq.com')


def validate_wechat_qr_url(raw_url: Any) -> str:
    """Strictly validate official WeChat QR login URL while preserving exact raw bytes for encoding."""
    if not isinstance(raw_url, str) or not raw_url:
        raise TenantError('微信二维码 URL 缺失')
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_url):
        raise TenantError('微信二维码 URL 包含空白或控制字符')
    qr_mod = _load_qr_render()
    encoded = raw_url.encode('utf-8')
    if len(encoded) > qr_mod.MAX_QR_BYTES:
        raise TenantError(f'微信二维码 URL 超过容量上限（{len(encoded)} > {qr_mod.MAX_QR_BYTES} 字节）')
    try:
        parsed = urlsplit(raw_url)
        host = (parsed.hostname or '').lower()
        port = parsed.port
    except ValueError as exc:
        raise TenantError('微信二维码 URL 格式无效') from exc
    if parsed.scheme != 'https':
        raise TenantError('微信二维码 URL 必须使用 HTTPS')
    if parsed.username is not None or parsed.password is not None:
        raise TenantError('微信二维码 URL 不能包含用户信息')
    if port not in (None, 443):
        raise TenantError('微信二维码 URL 不能使用非 443 端口')
    if not _is_official_wechat_host(host):
        raise TenantError('微信二维码 URL 必须指向官方 weixin.qq.com 域名')
    return raw_url


def _validate_wechat_api_origin(raw_origin: Any, label: str) -> str:
    if not isinstance(raw_origin, str) or not raw_origin:
        raise TenantError(f'{label} 缺少有效的微信 API origin')
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_origin):
        raise TenantError(f'{label} 的微信 API origin 包含空白或控制字符')
    try:
        parsed = urlsplit(raw_origin)
        host = (parsed.hostname or '').lower()
        port = parsed.port
    except ValueError as exc:
        raise TenantError(f'{label} 的微信 API origin 格式无效') from exc
    if parsed.scheme != 'https' or parsed.username is not None or parsed.password is not None:
        raise TenantError(f'{label} 的微信 API origin 必须为无凭据 HTTPS 地址')
    if port not in (None, 443) or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
        raise TenantError(f'{label} 的微信 API origin 不能包含路径、查询参数或非常规端口')
    if not _is_official_wechat_host(host):
        raise TenantError(f'{label} 的微信 API origin 必须指向官方 weixin.qq.com 域名')
    return raw_origin.rstrip('/')


def _read_db_wechat_sender(db_path: Path) -> str:
    if db_path.is_symlink():
        raise TenantError(f'数据库路径无效：{db_path}')
    if not db_path.exists():
        return ''
    if not db_path.is_file():
        raise TenantError(f'数据库路径无效：{db_path}')
    try:
        with _readonly_runtime_db(db_path) as conn:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'"
            ).fetchone()
            if not has_tbl:
                return ''
            rows = conn.execute("SELECT value FROM meta WHERE key='wechat_sender' LIMIT 2").fetchall()
    except sqlite3.Error as exc:
        raise TenantError(f'读取数据库微信绑定失败（{db_path}）：{exc}') from exc
    if not rows:
        return ''
    if len(rows) > 1:
        raise TenantError(f'数据库存在重复的 wechat_sender 记录：{db_path}')
    return str(rows[0][0] or '').strip()


def _read_db_device_hashes(db_path: Path) -> set[str]:
    if db_path.is_symlink():
        raise TenantError(f'数据库路径无效：{db_path}')
    if not db_path.exists():
        return set()
    if db_path.is_symlink() or not db_path.is_file():
        raise TenantError(f'数据库路径无效：{db_path}')
    try:
        with _readonly_runtime_db(db_path) as conn:
            has_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='devices'"
            ).fetchone()
            if not has_tbl:
                return set()
            return {str(r[0]) for r in conn.execute('SELECT token_hash FROM devices').fetchall() if r[0]}
    except sqlite3.Error as exc:
        raise TenantError(f'读取设备令牌哈希失败（{db_path}）：{exc}') from exc


def _tenant_control_read_path(directory: Path, name: str) -> Path:
    """A v1 registry may outlive partial removal of runtime files after config publication."""
    path = directory / name
    if (directory.name == 'runtime' and not os.path.lexists(path)
            and os.path.lexists(directory.parent / TENANT_CONFIG_MIGRATION_STATE_NAME)):
        path = directory.parent / 'config' / name
        _check_no_symlink_components(path, '租户迁移凭据')
    return path


def _collect_state_dir_credentials(
    runtime_dir: Path,
    *,
    tenant: bool,
    config_dir: Path | None = None,
    peer_hashes: set[str] | None = None,
) -> tuple[set[str], set[str]]:
    """Collect every configured role and device credential before issuing a new token."""
    tokens: set[str] = set()
    hashes: set[str] = set()
    if runtime_dir.is_symlink() or not runtime_dir.is_dir():
        raise TenantError(f'状态目录无效或为符号链接：{runtime_dir}')
    cred_dir = runtime_dir
    if tenant and config_dir is not None:
        if config_dir.is_symlink() or not config_dir.is_dir():
            raise TenantError(f'租户只读配置目录无效或为符号链接：{config_dir}')
        if _paths_overlap(runtime_dir, config_dir):
            raise TenantError('租户配置目录不得与运行目录重叠')
        # Fail closed if any control-plane shadow file lingers in RW runtime/.
        for shadow in TENANT_CONFIG_CONTROL_FILES:
            if os.path.lexists(runtime_dir / shadow):
                raise TenantError(f'租户可写运行目录残留控制面影子文件：{shadow}')
        cred_dir = config_dir
    if tenant:
        check_dirs = (runtime_dir, config_dir) if config_dir is not None else (runtime_dir,)
        for d in check_dirs:
            for name in ('harnesses.json', 'gemini_api.json', 'search_provider.json', 'runner.token', 'metrics.token'):
                if os.path.lexists(d / name):
                    raise TenantError(f'租户目录含有主实例配置：{name}')
    token_files = (
        ('admin.token', 'mcp.token', 'bridge.token', 'billing.key', 'wechat_bind.token')
        if tenant
        else ('admin.token', 'mcp.token', 'bridge.token', 'billing.key', 'wechat_bind.token', 'runner.token', 'metrics.token')
    )
    for fname in token_files:
        fpath = _tenant_control_read_path(cred_dir, fname) if tenant else cred_dir / fname
        try:
            tok = read_strict_token_file(fpath, f'{cred_dir.name}/{fname}', mode=0o600 if tenant else None)
        except FileNotFoundError:
            if tenant and fname in ('admin.token', 'mcp.token'):
                raise TenantError(f'租户缺少凭据文件：{fpath}') from None
            continue
        if tenant and tok in tokens:
            raise TenantError('租户角色凭据重复')
        tokens.add(tok)
    search_hash = None
    if not tenant:
        role_tokens = tokens.copy()
        for config, limit in (('harnesses.json', 256 * 1024), ('gemini_api.json', 64 * 1024)):
            try:
                raw = read_regular_file_bounded(runtime_dir / config, max_bytes=limit, label=config)
            except FileNotFoundError:
                continue
            doc = parse_strict_json(raw, config)
            if not isinstance(doc, dict) or (config == 'harnesses.json' and not isinstance(doc.get('targets'), dict)):
                raise TenantError(f'{config} 服务配置无效')
            specs = doc['targets'].values() if config == 'harnesses.json' else [doc]
            for spec in specs:
                rel = spec.get('token_file') if isinstance(spec, dict) else None
                if not isinstance(rel, str) or not Path(rel).parts or Path(rel).is_absolute() or '..' in Path(rel).parts:
                    raise TenantError(f'{config} 服务凭据路径无效')
                path = runtime_dir / rel
                _check_no_symlink_components(path, '服务凭据')
                try:
                    raw = read_regular_file_bounded(path, max_bytes=4096, label='服务凭据').strip()
                except FileNotFoundError:
                    continue
                if not re.fullmatch(rb'[!-~]{16,4096}', raw):
                    raise TenantError(f'{config} 服务凭据格式无效')
                tokens.add(raw.decode('ascii'))
        sp_path = runtime_dir / 'search_provider.json'
        if os.path.lexists(sp_path):
            sp_raw = read_regular_file_bounded(sp_path, max_bytes=4096, label='search_provider.json', mode=0o600)
            sp_doc = parse_strict_json(sp_raw, 'search_provider.json')
            if not isinstance(sp_doc, dict) or set(sp_doc.keys()) != {'provider', 'key_file'}:
                raise TenantError('search_provider.json 商业搜索配置无效')
            provider = sp_doc['provider']
            key_file = sp_doc['key_file']
            if (not isinstance(provider, str) or provider != provider.strip()
                    or provider not in ('tavily', 'brave', 'serper', 'bocha', 'exa')):
                raise TenantError('search_provider.json 的 provider 不受支持')
            prohibited_search_names = {
                'admin.token', 'metrics.token', 'runner.token', 'mcp.token', 'bridge.token',
                'wechat_bind.token', 'billing.key', 'backup.key', 'claim_seal.key',
                'mcp_policy.json', 'model.json', 'harnesses.json', 'gemini_api.json', 'search_provider.json',
                'upstream.json', 'alipay.json', 'plans.json', 'capacity.json', 'registry.json', 'applied.json',
                'state.sqlite3', 'state.sqlite3-wal', 'state.sqlite3-shm',
                'billing.sqlite3', 'billing.sqlite3-wal', 'billing.sqlite3-shm',
            }
            if (not isinstance(key_file, str)
                    or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', key_file)
                    or key_file.casefold() in prohibited_search_names):
                raise TenantError('search_provider.json 引用的商业搜索密钥路径无效')
            key_path = runtime_dir / key_file
            _check_no_symlink_components(key_path, '商业搜索凭据')
            try:
                raw_skey = read_regular_file_bounded(
                    key_path, max_bytes=4096, label='商业搜索凭据', mode=0o600,
                ).strip()
            except FileNotFoundError as exc:
                raise TenantError(f'search_provider.json 引用的商业搜索密钥缺失：{key_file}') from exc
            if not re.fullmatch(rb'[!-~]{16,512}', raw_skey):
                raise TenantError('search_provider.json 商业搜索凭据格式无效')
            search_key = raw_skey.decode('ascii')
            search_hash = sha256_text(search_key)
            if search_key in role_tokens or (peer_hashes and search_hash in peer_hashes):
                raise TenantError('宿主商业搜索密钥与角色或租户设备凭据冲突')
            tokens.add(search_key)
    hashes.update(sha256_text(token) for token in tokens)
    db_path = runtime_dir / 'state.sqlite3'
    if tenant and not db_path.is_file():
        raise TenantError(f'租户缺少数据库：{db_path}')
    device_hashes = _read_db_device_hashes(db_path)
    if search_hash in device_hashes:
        raise TenantError('宿主商业搜索密钥与已配对设备令牌冲突')
    if tenant and device_hashes & hashes:
        raise TenantError('租户设备与角色凭据重复')
    hashes.update(device_hashes)
    return tokens, hashes


def _resolve_owner_runtime_dir(owner_state_dir: Path | None) -> Path | None:
    if owner_state_dir is None:
        return None
    p = Path(owner_state_dir).expanduser()
    _check_no_symlink_components(p, '主实例状态目录')
    if (p / 'runtime').is_symlink():
        raise TenantError('主实例 runtime 不能是符号链接')
    if (p / 'runtime').is_dir():
        return (p / 'runtime').resolve()
    if (p / 'state.sqlite3').exists() or (p / 'admin.token').exists():
        return p.resolve()
    if p.exists():
        return p.resolve()
    return p.absolute()


def _resolve_owner_wechat_dir(owner_state_dir: Path | None) -> Path | None:
    if owner_state_dir is None:
        return None
    p = Path(owner_state_dir).expanduser()
    _check_no_symlink_components(p, '主实例状态目录')
    direct = p / 'wechat'
    if os.path.lexists(direct):
        if direct.is_symlink() or not direct.is_dir():
            raise TenantError('主实例 wechat 目录不能是符号链接或非目录')
        return direct.resolve()
    if p.name == 'runtime' or (p / 'state.sqlite3').exists() or (p / 'admin.token').exists():
        sibling = p.resolve().parent / 'wechat'
        if os.path.lexists(sibling):
            if sibling.is_symlink() or not sibling.is_dir():
                raise TenantError('主实例 wechat 目录不能是符号链接或非目录')
            return sibling.resolve()
        return sibling
    return (p.resolve() if p.exists() else p.absolute()) / 'wechat'


def _read_wechat_account(
    wechat_dir: Path,
    *,
    label: str,
    required: bool = False,
    strict_mode: bool = True,
    expected_uid: int | None = None,
) -> dict[str, str] | None:
    """Strictly parse `wechat/state.json` account identity; fail closed on corruption/symlink/bad permissions."""
    snapshot = _read_wechat_state_snapshot(
        wechat_dir, label=label, required=required, strict_mode=strict_mode, expected_uid=expected_uid,
    )
    return snapshot[1] if snapshot is not None else None


def _collect_all_wechat_identities(
    tenants_root: Path,
    reg: dict[str, Any],
    *,
    exclude_tenant: str | None = None,
    owner_state_dir: Path | None = None,
) -> tuple[set[str], set[str], set[str], bool]:
    """Collect all owner_id, bot_id, bot_token SHA-256 hashes across owner + active/suspended/disabled/unpurged peers."""
    owner_hashes: set[str] = set()
    bot_hashes: set[str] = set()
    token_hashes: set[str] = set()

    for tid, entry in reg['tenants'].items():
        if tid == exclude_tenant:
            continue
        if entry.get('wechat_owner_id_hash'):
            owner_hashes.add(entry['wechat_owner_id_hash'])
        if entry.get('wechat_bot_id_hash'):
            bot_hashes.add(entry['wechat_bot_id_hash'])
        if entry.get('wechat_bot_token_hash'):
            token_hashes.add(entry['wechat_bot_token_hash'])

    tenants_dir = tenants_root / 'tenants'
    if tenants_dir.is_dir():
        for child in sorted(tenants_dir.iterdir()):
            if child.name.startswith('.'):
                continue
            if not TENANT_ID_RE.fullmatch(child.name) or child.name in RESERVED_TENANT_IDS:
                continue
            tid = child.name
            if tid == exclude_tenant:
                continue
            if child.is_symlink():
                raise TenantError(f'租户目录不能是符号链接：{child}')
            wdir = child / 'wechat'
            acct = _read_wechat_account(wdir, label=f'其他租户 {tid}', required=False, strict_mode=True)
            if acct is not None:
                owner_hashes.add(acct['owner_id_hash'])
                bot_hashes.add(acct['bot_id_hash'])
                token_hashes.add(acct['bot_token_hash'])
            db_sender = _read_db_wechat_sender(child / 'runtime' / 'state.sqlite3')
            if db_sender:
                owner_hashes.add(sha256_text(db_sender))

    owner_checked = False
    if owner_state_dir is not None:
        owner_wdir = _resolve_owner_wechat_dir(owner_state_dir)
        if owner_wdir is not None:
            oacct = _read_wechat_account(owner_wdir, label='主实例', required=False, strict_mode=False)
            if oacct is not None:
                owner_hashes.add(oacct['owner_id_hash'])
                bot_hashes.add(oacct['bot_id_hash'])
                token_hashes.add(oacct['bot_token_hash'])
                owner_checked = True
        owner_rt = _resolve_owner_runtime_dir(owner_state_dir)
        if owner_rt is not None:
            owner_db_sender = _read_db_wechat_sender(owner_rt / 'state.sqlite3')
            if owner_db_sender:
                owner_hashes.add(sha256_text(owner_db_sender))
                owner_checked = True
            elif (owner_rt / 'state.sqlite3').is_file() or (owner_rt / 'admin.token').is_file():
                owner_checked = True

    return owner_hashes, bot_hashes, token_hashes, owner_checked


def _assert_no_wechat_collision(
    candidate: dict[str, str],
    owner_hashes: set[str],
    bot_hashes: set[str],
    token_hashes: set[str],
    *,
    tenant_id: str,
) -> None:
    if candidate['owner_id_hash'] in owner_hashes:
        raise TenantError(f'租户 {tenant_id} 绑定的微信 owner_id 与主实例或其他租户冲突，已拒绝')
    if candidate['bot_id_hash'] in bot_hashes:
        raise TenantError(f'租户 {tenant_id} 绑定的微信 bot_id 与主实例或其他租户冲突，已拒绝')
    if candidate['bot_token_hash'] in token_hashes:
        raise TenantError(f'租户 {tenant_id} 绑定的微信 bot_token 与主实例或其他租户冲突，已拒绝')


def validate_roots_disjoint(
    tenants_root: Path,
    *,
    owner_state_dir: Path | None = None,
    https_data_dir: Path | None = None,
) -> None:
    troot = Path(tenants_root).expanduser()
    if _paths_overlap(troot, REPO_ROOT):
        raise TenantError(f'--tenants-dir 不得与代码仓库目录重叠：{troot} vs {REPO_ROOT}')
    if owner_state_dir is not None:
        if _paths_overlap(troot, owner_state_dir):
            raise TenantError(f'--tenants-dir 不得与主实例状态目录重叠：{troot} vs {owner_state_dir}')
    if https_data_dir is not None:
        if _paths_overlap(troot, https_data_dir):
            raise TenantError(f'--tenants-dir 不得与 HTTPS 数据目录重叠：{troot} vs {https_data_dir}')


@contextmanager
def tenants_lock(tenants_root: Path):
    validate_roots_disjoint(tenants_root, https_data_dir=DEFAULT_HTTPS_DATA_DIR)
    root = ensure_private_dir(tenants_root, '多租户根目录')
    lock_path = root / '.tenants.lock'
    if os.path.lexists(lock_path) and lock_path.is_symlink():
        raise TenantError('多租户互斥锁不能是符号链接')
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise TenantError('多租户互斥锁必须是独立的普通文件')
        if os.geteuid() == 0:
            owner = root.stat()
            os.fchown(fd, owner.st_uid, owner.st_gid)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield root
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _validate_registry_doc(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict) or type(doc.get('version')) is not int or doc['version'] != 1:
        raise TenantError('registry.json 版本或结构无效')
    retired = doc.get('retired_token_hashes', {})
    if not isinstance(retired, dict):
        raise TenantError('registry.json 的退役凭据记录格式无效')
    for tid, hashes in retired.items():
        validate_tenant_id(tid)
        if not isinstance(hashes, list) or any(not isinstance(h, str) or not HEX64_RE.fullmatch(h) for h in hashes):
            raise TenantError(f'租户 {tid} 的退役凭据记录格式无效')
    tenants = doc.get('tenants')
    if not isinstance(tenants, dict):
        raise TenantError('registry.json 缺少 tenants 对象')
    used_subnets: set[int] = set()
    used_wechat_owners: set[str] = set()
    used_wechat_bots: set[str] = set()
    used_wechat_tokens: set[str] = set()
    validated: dict[str, dict[str, Any]] = {}
    for key, entry in tenants.items():
        tid = validate_tenant_id(key)
        if not isinstance(entry, dict) or entry.get('id') != tid:
            raise TenantError(f'registry.json 租户 {tid} 记录损坏')
        status = entry.get('status')
        if status not in ('active', 'suspended', 'provisioning'):
            raise TenantError(f'租户 {tid} 状态无效：{status!r}')
        if not isinstance(entry.get('grants'), list):
            raise TenantError(f'租户 {tid} 缺少有效的 grants 授权列表')
        grants = validate_grants(entry['grants'])
        origins_raw = entry.get('allowed_origins', [])
        if not isinstance(origins_raw, list):
            raise TenantError(f'租户 {tid} allowed_origins 无效')
        origins = sorted({validate_origin(o) for o in origins_raw})
        allow_admin = entry.get('allow_admin_access', False)
        if type(allow_admin) is not bool:
            raise TenantError(f'租户 {tid} allow_admin_access 无效')
        max_conc = entry.get('max_concurrency', 4)
        if type(max_conc) is not int or not 1 <= max_conc <= 16:
            raise TenantError(f'租户 {tid} max_concurrency 无效')
        mem_mb, cpus, pids_limit = validate_resource_limits(
            entry.get('mem_mb', DEFAULT_MEM_MB),
            str(entry.get('cpus', DEFAULT_CPUS)),
            entry.get('pids_limit', DEFAULT_PIDS_LIMIT),
        )
        uid_val = entry.get('uid')
        gid_val = entry.get('gid')
        if type(uid_val) is not int or uid_val <= 0 or type(gid_val) is not int or gid_val <= 0:
            raise TenantError(f'租户 {tid} 的 uid/gid 必须为正整数（禁止 root UID 0）')
        subnet_idx = entry.get('subnet_index')
        if type(subnet_idx) is not int or not 1 <= subnet_idx <= 254 or subnet_idx in used_subnets:
            raise TenantError(f'租户 {tid} 的 subnet_index 无效或重复：{subnet_idx!r}')
        used_subnets.add(subnet_idx)
        image = validate_image_ref(entry.get('image', ''))
        previous_image = entry.get('previous_image', '')
        if not isinstance(previous_image, str):
            raise TenantError(f'租户 {tid} previous_image 无效')
        if previous_image:
            previous_image = validate_image_ref(previous_image)
        instance_id = entry.get('instance_id', '')
        if not isinstance(instance_id, str) or (instance_id and not INSTANCE_ID_RE.fullmatch(instance_id)):
            raise TenantError(f'租户 {tid} instance_id 格式无效')
        sched = entry.get('proactive_scheduler', False)
        if type(sched) is not bool:
            raise TenantError(f'租户 {tid} proactive_scheduler 必须为布尔值')
        model_revision = entry.get('model_revision', 0)
        if type(model_revision) is not int or model_revision < 0:
            raise TenantError(f'租户 {tid} model_revision 无效')
        wechat_enabled = entry.get('wechat_enabled', False)
        if type(wechat_enabled) is not bool:
            raise TenantError(f'租户 {tid} wechat_enabled 必须为布尔值')
        wechat_disabled_by_admin = entry.get('wechat_disabled_by_admin', False)
        if type(wechat_disabled_by_admin) is not bool:
            raise TenantError(f'租户 {tid} wechat_disabled_by_admin 必须为布尔值')
        wechat_revision = entry.get('wechat_revision', 0)
        if type(wechat_revision) is not int or wechat_revision < 0:
            raise TenantError(f'租户 {tid} wechat_revision 无效')
        w_owner = entry.get('wechat_owner_id_hash', '')
        w_bot = entry.get('wechat_bot_id_hash', '')
        w_tok = entry.get('wechat_bot_token_hash', '')
        for fname, fval in (('wechat_owner_id_hash', w_owner), ('wechat_bot_id_hash', w_bot), ('wechat_bot_token_hash', w_tok)):
            if not isinstance(fval, str) or (fval and not HEX64_RE.fullmatch(fval)):
                raise TenantError(f'租户 {tid} {fname} 格式无效')
        if wechat_enabled and (not w_owner or not w_bot):
            raise TenantError(f'租户 {tid} 启用微信时必须登记微信身份指纹')
        if w_owner:
            if w_owner in used_wechat_owners:
                raise TenantError(f'registry.json 中存在重复的微信 owner_id 指纹（租户 {tid}）')
            used_wechat_owners.add(w_owner)
        if w_bot:
            if w_bot in used_wechat_bots:
                raise TenantError(f'registry.json 中存在重复的微信 bot_id 指纹（租户 {tid}）')
            used_wechat_bots.add(w_bot)
        if w_tok:
            if w_tok in used_wechat_tokens:
                raise TenantError(f'registry.json 中存在重复的微信 bot_token 指纹（租户 {tid}）')
            used_wechat_tokens.add(w_tok)
        revoked = entry.get('revoked_token_hashes')
        if not isinstance(revoked, list) or any(not isinstance(h, str) or not HEX64_RE.fullmatch(h) for h in revoked):
            raise TenantError(f'租户 {tid} revoked_token_hashes 格式无效')
        pending_mcp = entry.get('unverified_mcp_hash', '')
        if not isinstance(pending_mcp, str) or (pending_mcp and not HEX64_RE.fullmatch(pending_mcp)):
            raise TenantError(f'租户 {tid} unverified_mcp_hash 格式无效')
        billing_mode = entry.get('billing_mode', 'byok')
        if billing_mode not in ('byok', 'managed'):
            raise TenantError(f'租户 {tid} billing_mode 无效：{billing_mode!r}')
        billing_revision = entry.get('billing_revision', 0)
        if type(billing_revision) is not int or billing_revision < 0:
            raise TenantError(f'租户 {tid} billing_revision 无效')
        provision_order_id = str(entry.get('provision_order_id') or '').strip()
        if provision_order_id and not PAY_ORDER_ID_RE.fullmatch(provision_order_id):
            raise TenantError(f'租户 {tid} provision_order_id 格式无效')
        config_layout_version = entry.get('config_layout_version', 1)
        if type(config_layout_version) is not int or config_layout_version not in (1, 2):
            raise TenantError(f'租户 {tid} config_layout_version 无效')
        keep_legacy_config_layout = entry.get('keep_legacy_config_layout', False)
        if type(keep_legacy_config_layout) is not bool:
            raise TenantError(f'租户 {tid} keep_legacy_config_layout 必须为布尔值')
        legacy_mcp_bind_allowed = entry.get('legacy_mcp_bind_allowed')
        if legacy_mcp_bind_allowed is None:
            legacy_mcp_bind_allowed = (config_layout_version == 1)
        elif type(legacy_mcp_bind_allowed) is not bool:
            raise TenantError(f'租户 {tid} legacy_mcp_bind_allowed 必须为布尔值')
        bridge_token_revision = entry.get('bridge_token_revision', 0)
        if type(bridge_token_revision) is not int or bridge_token_revision < 0:
            raise TenantError(f'租户 {tid} bridge_token_revision 无效')
        wechat_bind_token_revision = entry.get('wechat_bind_token_revision', 0)
        if type(wechat_bind_token_revision) is not int or wechat_bind_token_revision < 0:
            raise TenantError(f'租户 {tid} wechat_bind_token_revision 无效')
        validated[tid] = {
            'id': tid,
            'instance_id': instance_id,
            'status': status,
            'provision_order_id': provision_order_id,
            'created_at': str(entry.get('created_at') or ''),
            'updated_at': str(entry.get('updated_at') or ''),
            'image': image,
            'previous_image': previous_image,
            'uid': uid_val,
            'gid': gid_val,
            'subnet_index': subnet_idx,
            'mem_mb': mem_mb,
            'cpus': cpus,
            'pids_limit': pids_limit,
            'proactive_scheduler': sched,
            'model_revision': model_revision,
            'config_layout_version': config_layout_version,
            'keep_legacy_config_layout': keep_legacy_config_layout,
            'legacy_mcp_bind_allowed': legacy_mcp_bind_allowed,
            'bridge_token_revision': bridge_token_revision,
            'wechat_bind_token_revision': wechat_bind_token_revision,
            'wechat_enabled': wechat_enabled,
            'wechat_disabled_by_admin': wechat_disabled_by_admin,
            'wechat_revision': wechat_revision,
            'wechat_owner_id_hash': w_owner,
            'wechat_bot_id_hash': w_bot,
            'wechat_bot_token_hash': w_tok,
            'billing_mode': billing_mode,
            'billing_revision': billing_revision,
            'grants': grants,
            'allowed_origins': origins,
            'allow_admin_access': allow_admin,
            'max_concurrency': max_conc,
            'revoked_token_hashes': sorted(set(revoked)),
            'unverified_mcp_hash': pending_mcp,
        }
    billing_raw = doc.get('billing')
    billing_val: dict[str, Any] = {}
    if billing_raw is not None:
        if not isinstance(billing_raw, dict):
            raise TenantError('registry.json billing 字段格式无效')
        if billing_raw:
            b_enabled = billing_raw.get('enabled', False)
            if type(b_enabled) is not bool:
                raise TenantError('registry.json billing.enabled 必须为布尔值')
            b_image = validate_image_ref(billing_raw.get('image', '')) if billing_raw.get('image') else ''
            b_prev_image = billing_raw.get('previous_image', '')
            if not isinstance(b_prev_image, str):
                raise TenantError('registry.json billing.previous_image 无效')
            if b_prev_image:
                b_prev_image = validate_image_ref(b_prev_image)
            p_image = billing_raw.get('portal_image', '')
            if not isinstance(p_image, str):
                raise TenantError('registry.json billing.portal_image 无效')
            if p_image:
                p_image = validate_image_ref(p_image)
            p_prev_image = billing_raw.get('portal_previous_image', '')
            if not isinstance(p_prev_image, str):
                raise TenantError('registry.json billing.portal_previous_image 无效')
            if p_prev_image:
                p_prev_image = validate_image_ref(p_prev_image)
            b_uid = billing_raw.get('uid')
            b_gid = billing_raw.get('gid')
            if b_enabled:
                if not b_image:
                    raise TenantError('registry.json billing.image 缺失')
                if type(b_uid) is not int or b_uid <= 0 or type(b_gid) is not int or b_gid <= 0:
                    raise TenantError('registry.json billing.uid/gid 必须为正整数')
            b_model = str(billing_raw.get('model') or '').strip()
            b_curr = str(billing_raw.get('currency') or 'CNY').strip().upper()
            b_rev = billing_raw.get('revision', 0)
            if type(b_rev) is not int or b_rev < 0:
                raise TenantError('registry.json billing.revision 无效')
            pay_enabled = billing_raw.get('pay_enabled', False)
            if type(pay_enabled) is not bool:
                raise TenantError('registry.json billing.pay_enabled 必须为布尔值')
            pay_mode = str(billing_raw.get('pay_mode') or '').strip().lower()
            if pay_mode and pay_mode not in VALID_PAY_MODES:
                raise TenantError(f'registry.json billing.pay_mode 无效：{pay_mode!r}')
            if pay_enabled and not pay_mode:
                raise TenantError('启用自助支付时必须登记 billing.pay_mode')
            pay_domain = str(billing_raw.get('pay_public_domain') or '').strip().lower()
            if pay_domain:
                pay_domain = validate_domain(pay_domain)
            if pay_enabled and not pay_domain:
                raise TenantError('启用自助支付时必须登记 billing.pay_public_domain')
            pay_max = billing_raw.get('pay_max_active_tenants', DEFAULT_PAY_MAX_ACTIVE_TENANTS)
            if type(pay_max) is not int or not 1 <= pay_max <= 200:
                raise TenantError('registry.json billing.pay_max_active_tenants 必须为 1..200 的整数')
            pay_subnet = _validate_pay_ingress_subnet(
                str(billing_raw.get('pay_ingress_subnet') or DEFAULT_BILLING_INGRESS_SUBNET)
            )
            pay_rev = billing_raw.get('pay_revision', 0)
            if type(pay_rev) is not int or pay_rev < 0:
                raise TenantError('registry.json billing.pay_revision 无效')
            pay_wap_enabled = billing_raw.get('pay_wap_enabled', False)
            if type(pay_wap_enabled) is not bool:
                raise TenantError('registry.json billing.pay_wap_enabled 必须为布尔值')
            auth_sync_seq = billing_raw.get('auth_sync_seq', 0)
            if type(auth_sync_seq) is not int or auth_sync_seq < 0:
                raise TenantError('registry.json billing.auth_sync_seq 无效')
            billing_val = {
                'enabled': b_enabled,
                'image': b_image,
                'previous_image': b_prev_image,
                'portal_image': p_image,
                'portal_previous_image': p_prev_image,
                'uid': b_uid if isinstance(b_uid, int) else 0,
                'gid': b_gid if isinstance(b_gid, int) else 0,
                'model': b_model,
                'currency': b_curr,
                'revision': b_rev,
                'pay_enabled': pay_enabled,
                'pay_mode': pay_mode,
                'pay_public_domain': pay_domain,
                'pay_max_active_tenants': pay_max,
                'pay_ingress_subnet': pay_subnet,
                'pay_revision': pay_rev,
                'pay_wap_enabled': pay_wap_enabled,
                'auth_sync_seq': auth_sync_seq,
            }
    out_doc: dict[str, Any] = {'version': 1, 'tenants': validated, 'retired_token_hashes': retired}
    if billing_val:
        out_doc['billing'] = billing_val
    return out_doc


def load_registry(tenants_root: Path) -> dict[str, Any]:
    reg_path = tenants_root / 'registry.json'
    if not os.path.lexists(reg_path):
        return {'version': 1, 'tenants': {}, 'retired_token_hashes': {}}
    raw = read_regular_file_bounded(reg_path, max_bytes=512 * 1024, label='registry.json')
    return _validate_registry_doc(parse_strict_json(raw, 'registry.json'))


def save_registry(tenants_root: Path, reg: dict[str, Any]) -> None:
    validated = _validate_registry_doc(reg)
    raw = (json.dumps(validated, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode('utf-8')
    if len(raw) > 512 * 1024:
        raise TenantError('registry.json 超过 512 KiB 大小限制')
    atomic_write_private(tenants_root / 'registry.json', raw, mode=0o600)


def load_applied(tenants_root: Path) -> dict[str, Any]:
    path = tenants_root / 'applied.json'
    if not os.path.lexists(path):
        return {
            'version': 1,
            'generation': 0,
            'active_tenants': [],
            'managed_networks': [],
            'managed_containers': [],
            'in_progress_generation': None,
        }
    raw = read_regular_file_bounded(path, max_bytes=256 * 1024, label='applied.json')
    doc = parse_strict_json(raw, 'applied.json')
    if not isinstance(doc, dict) or doc.get('version') != 1:
        raise TenantError('applied.json 结构无效')
    return doc


def save_applied(tenants_root: Path, doc: dict[str, Any]) -> None:
    atomic_write_private(
        tenants_root / 'applied.json',
        json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
        mode=0o600,
    )


def tenant_runtime_dir(tenants_root: Path, tenant_id: str) -> Path:
    tid = validate_tenant_id(tenant_id)
    path = tenants_root / 'tenants' / tid / 'runtime'
    _check_no_symlink_components(path, '租户运行目录')
    return path


def tenant_config_dir(tenants_root: Path, tenant_id: str) -> Path:
    tid = validate_tenant_id(tenant_id)
    path = tenants_root / 'tenants' / tid / 'config'
    _check_no_symlink_components(path, '租户只读配置目录')
    return path


def _tenant_uses_split_config(
    tenants_root: Path,
    tid: str,
    entry: dict[str, Any] | None = None,
) -> bool:
    if entry is not None:
        return int(entry.get('config_layout_version') or 1) >= 2
    cdir = tenant_config_dir(tenants_root, tid)
    return os.path.lexists(cdir) and cdir.is_dir()


def _tenant_control_dir(
    tenants_root: Path,
    tid: str,
    entry: dict[str, Any] | None = None,
) -> Path:
    if _tenant_uses_split_config(tenants_root, tid, entry):
        return tenant_config_dir(tenants_root, tid)
    return tenant_runtime_dir(tenants_root, tid)


def tenant_wechat_dir(tenants_root: Path, tenant_id: str) -> Path:
    tid = validate_tenant_id(tenant_id)
    path = tenants_root / 'tenants' / tid / 'wechat'
    _check_no_symlink_components(path, '租户微信目录')
    return path


def billing_state_dir(tenants_root: Path) -> Path:
    path = tenants_root / 'billing'
    _check_no_symlink_components(path, '计费网关状态目录')
    return path


def billing_private_dir(tenants_root: Path) -> Path:
    path = tenants_root / 'billing-private'
    _check_no_symlink_components(path, '计费网关私有上游目录')
    return path


def _effective_portal_image(bcfg: dict[str, Any]) -> str:
    return str(bcfg.get('portal_image') or bcfg.get('image') or '').strip()


def tenant_container_name(tenant_id: str) -> str:
    return f'pa-tenant-{validate_tenant_id(tenant_id)}'


def tenant_service_name(tenant_id: str) -> str:
    return f'tenant-{validate_tenant_id(tenant_id)}'


def tenant_wechat_container_name(tenant_id: str) -> str:
    return f'pa-wechat-tenant-{validate_tenant_id(tenant_id)}'


def tenant_wechat_service_name(tenant_id: str) -> str:
    return f'wechat-tenant-{validate_tenant_id(tenant_id)}'


def tenant_network_name(tenant_id: str) -> str:
    return f'pa-tenant-net-{validate_tenant_id(tenant_id)}'


def tenant_subnet(subnet_index: int) -> str:
    if type(subnet_index) is not int or not 1 <= subnet_index <= 254:
        raise TenantError(f'无效 subnet_index：{subnet_index!r}')
    return f'172.30.{subnet_index}.0/24'


def _validate_pay_ingress_subnet(subnet_cidr: str) -> str:
    try:
        net = ipaddress.ip_network(str(subnet_cidr or '').strip(), strict=True)
    except ValueError as exc:
        raise TenantError(f'支付入口网段无效：{subnet_cidr!r}') from exc
    if not isinstance(net, ipaddress.IPv4Network) or net.prefixlen != 24 or not any(
        net.subnet_of(ipaddress.IPv4Network(block)) for block in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
    ):
        raise TenantError(f'支付入口网段必须为 RFC1918 IPv4 /24 子网：{subnet_cidr!r}')
    if net.overlaps(ipaddress.ip_network('172.30.0.0/16')):
        raise TenantError(f'支付入口网段不得与租户子网池 172.30.0.0/16 重叠：{subnet_cidr!r}')
    return str(net)


def _pay_ingress_ip_from_subnet(subnet_cidr: str) -> str:
    net = ipaddress.ip_network(_validate_pay_ingress_subnet(subnet_cidr), strict=True)
    return str(net.network_address + 10)


def _pay_portal_ingress_ip_from_subnet(subnet_cidr: str) -> str:
    """Dedicated static ingress IP (.11) for standalone pa-pay-portal so legacy .10 gateway cutover never collides."""
    net = ipaddress.ip_network(_validate_pay_ingress_subnet(subnet_cidr), strict=True)
    return str(net.network_address + 11)


def _allocate_subnet_index(reg: dict[str, Any], applied: dict[str, Any]) -> int:
    used = {int(t['subnet_index']) for t in reg['tenants'].values()}
    used.update(applied.get('managed_subnets', {}).values())
    for idx in range(1, 255):
        if idx not in used:
            return idx
    raise TenantError('租户子网池（172.30.1.0/24 – 172.30.254.0/24）已满')


def _collect_all_forbidden_credentials(
    tenants_root: Path,
    reg: dict[str, Any],
    *,
    target_tenant: str | None = None,
    replacing_file: str | None = None,
    exclude_target_credentials: bool = False,
    owner_state_dir: Path | None = None,
) -> tuple[set[str], set[str], bool]:
    """Collect credentials across peers + owner for collision checks."""
    tokens: set[str] = set()
    hashes = {h for retired in reg.get('retired_token_hashes', {}).values() for h in retired}
    # The previous gateway configuration remains live between delete and apply.
    applied = load_applied(tenants_root)
    peer_ids = set(reg['tenants']) | set(applied.get('active_tenants', [])) | set(applied.get('managed_subnets', {}))
    retained_hashes = set()
    for tid in peer_ids:
        rdir = tenant_runtime_dir(tenants_root, tid)
        peer_entry = reg['tenants'].get(tid)
        if tid == target_tenant and exclude_target_credentials:
            hashes.update((peer_entry or {}).get('revoked_token_hashes', ()))
            continue
        cdir = tenant_config_dir(tenants_root, tid) if _tenant_uses_split_config(tenants_root, tid, peer_entry) else None
        ptoks, phashes = _collect_state_dir_credentials(rdir, tenant=True, config_dir=cdir)
        ctrl_dir = cdir if cdir is not None else rdir
        if tid == target_tenant and replacing_file and os.path.lexists(ctrl_dir / replacing_file):
            # The collector already rejected duplicate roles and paired devices in this tenant.
            replaced = read_strict_token_file(ctrl_dir / replacing_file, replacing_file, mode=0o600)
            phashes = phashes - {sha256_text(replaced)}
            ptoks = ptoks - {replaced}
        retained_hashes.update(phashes)
        tokens.update(ptoks)
        hashes.update(phashes)
        hashes.update(reg['tenants'].get(tid, {}).get('revoked_token_hashes', ()))
    owner_checked = False
    owner_rt = _resolve_owner_runtime_dir(owner_state_dir)
    if owner_rt is not None:
        otoks, ohashes = _collect_state_dir_credentials(owner_rt, tenant=False, peer_hashes=retained_hashes)
        tokens.update(otoks)
        hashes.update(ohashes)
        owner_checked = True
    return tokens, hashes, owner_checked


def _generate_unique_token(forbidden_tokens: set[str], forbidden_hashes: set[str], *, prefix: str = '') -> str:
    for _ in range(32):
        cand = prefix + secrets.token_urlsafe(32)
        if cand not in forbidden_tokens and sha256_text(cand) not in forbidden_hashes:
            return cand
    raise TenantError('无法生成全局唯一的随机令牌')


def _docker_cmd(docker_bin: str = 'docker') -> list[str]:
    return [docker_bin]


def _run_cmd(cmd: list[str], *, check: bool = True, input_text: str | None = None, timeout: float = 120.0) -> subprocess.CompletedProcess:
    env = None
    if cmd[1:2] == ['compose']:
        # Retire resources only after ingress switches and the journal verifies ownership.
        env = {**os.environ, 'COMPOSE_REMOVE_ORPHANS': 'false'}
    proc = subprocess.run(
        cmd,
        input=input_text,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout or '').strip()
        raise TenantError(f'命令执行失败（exit={proc.returncode}）：{" ".join(cmd[:6])}\n{err[:600]}')
    return proc


class _WeChatLoginRejected(TenantError):
    """Definite, sanitized upstream login error returned by the bridge CLI."""


def _run_cmd_sanitized(
    cmd: list[str],
    *,
    label: str,
    timeout: float = 60.0,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    """Run a command whose stdout/stderr/stdin may contain QR URLs, PINs, or tokens; NEVER echo raw output on failure."""
    try:
        proc = _run_cmd(cmd, check=False, input_text=input_text, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise TenantError(f'{label}超时（>{int(timeout)}s）') from exc
    if proc.returncode != 0:
        if (proc.returncode == 1 and 'poll' in cmd and '--json-output' in cmd
                and (proc.stdout or '').strip() == '{"error_code":"login_rejected"}'):
            raise _WeChatLoginRejected('微信拒绝本次配对，请重新扫码')
        raise TenantError(f'{label}失败（exit={proc.returncode}）')
    return proc


def _verify_linux_tenant_firewall(*, subnet_cidr: str = '172.30.0.0/16') -> dict[str, Any]:
    """Fail-closed verification that Linux DOCKER-USER / PA_TENANT_EGRESS / INPUT egress rules are active."""
    cidr = str(ipaddress.ip_network(subnet_cidr, strict=True))
    if sys.platform != 'linux':
        raise TenantError(
            '当前平台非 Linux，无法确认宿主机 DOCKER-USER / INPUT 租户出口隔离防火墙规则；'
            '仅在测试环境可显式传入 --skip-firewall-check'
        )
    iptables_bin = shutil.which('iptables') or (
        '/usr/sbin/iptables' if os.path.isfile('/usr/sbin/iptables') else '/sbin/iptables'
    )
    chains: dict[str, list[str]] = {}
    for chain in ('FORWARD', 'DOCKER-USER', 'PA_TENANT_EGRESS', 'INPUT'):
        try:
            proc = _run_cmd([iptables_bin, '-S', chain], check=False, timeout=10.0)
        except OSError as exc:
            raise TenantError(f'无法检查 Linux 出口防火墙链 {chain}（请先以具备权限的账号配置 firewall-rules）：{exc}') from exc
        if proc.returncode != 0:
            raise TenantError(
                f'未检测到生效的租户出口隔离防火墙链 {chain}；请先运行 firewall-rules 并应用后再启用租户微信'
            )
        chains[chain] = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    def ordered_rules(chain):
        return [line.removeprefix(f'-A {chain} ').replace('RELATED,ESTABLISHED', 'ESTABLISHED,RELATED')
                for line in chains[chain] if line.startswith(f'-A {chain} ')]

    required_drops = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10',
                      '169.254.0.0/16', '127.0.0.0/8', '224.0.0.0/4')
    expected = ['-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN',
                *(f'-d {cidr} -p tcp -m physdev --physdev-is-bridged --dport {port} -j RETURN' for port in (8765, 8790)),
                *(f'-d {network} -j DROP' for network in required_drops),
                '-p udp --dport 53 -j RETURN', '-p tcp --dport 53 -j RETURN', '-p tcp --dport 443 -j RETURN', '-j DROP']
    def predicates(rule):
        words = iter(rule.replace(' -m tcp ', ' ').replace(' -m udp ', ' ').split())
        return sorted((word, '' if word == '--physdev-is-bridged' else next(words, '')) for word in words)

    if (ordered_rules('FORWARD')[:1] != ['-j DOCKER-USER']
            or ordered_rules('DOCKER-USER')[:1] != [f'-s {cidr} -j PA_TENANT_EGRESS']
            or ordered_rules('INPUT')[:2] != [f'-s {cidr} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', f'-s {cidr} -j DROP']
            or list(map(predicates, ordered_rules('PA_TENANT_EGRESS'))) != list(map(predicates, expected))):
        raise TenantError(
            '宿主机租户出口防火墙规则不完整（需在 DOCKER-USER 跳转 PA_TENANT_EGRESS、封禁私网/元数据/回环、默认 DROP 且 INPUT 封禁租户网段）；'
            '请先运行 firewall-rules 并应用'
        )
    return {'verified': True, 'subnet': cidr}


def _resolve_pinned_image(image_ref: str, *, docker_bin: str = 'docker', offline: bool = False) -> str:
    cleaned = validate_image_ref(image_ref)
    if offline or re.fullmatch(r'(?:.+@)?sha256:[0-9a-f]{64}', cleaned):
        return cleaned
    proc = _run_cmd(
        _docker_cmd(docker_bin) + ['image', 'inspect', '--format', '{{.Id}}', cleaned],
        check=False,
        timeout=15.0,
    )
    digest = proc.stdout.strip()
    if proc.returncode == 0 and re.fullmatch(r'sha256:[0-9a-f]{64}', digest):
        return digest
    raise TenantError(f'无法取得本地后端镜像摘要，请先构建或拉取镜像：{cleaned}')


def _registry_policy(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        'grants': entry['grants'],
        'allowed_origins': entry['allowed_origins'],
        'allow_admin_access': entry['allow_admin_access'],
        'external_model_target': 'default',
        'max_concurrency': entry['max_concurrency'],
    }


def _verify_activation(
    runtime: Path,
    entry: dict[str, Any],
    *,
    config_dir: Path | None = None,
) -> set[str]:
    tid = entry['id']
    verify_sqlite_tenant_marker(runtime / 'state.sqlite3', tid)
    use_split = int(entry.get('config_layout_version') or 1) >= 2
    if use_split and config_dir is None:
        config_dir = runtime.parent / 'config'
    ctrl_dir = config_dir if use_split else runtime
    assert ctrl_dir is not None
    try:
        _, hashes = _collect_state_dir_credentials(runtime, tenant=True, config_dir=config_dir if use_split else None)
        raw = read_regular_file_bounded(_tenant_control_read_path(ctrl_dir, 'mcp_policy.json'), max_bytes=32768, label='mcp_policy.json', mode=0o600)
    except FileNotFoundError as exc:
        raise TenantError(f'租户 {tid} 缺少 MCP 凭据或策略') from exc
    if entry.get('wechat_enabled'):
        bridge_path = _tenant_control_read_path(ctrl_dir, 'bridge.token')
        if not os.path.lexists(bridge_path):
            raise TenantError(f'租户 {tid} 已启用微信但缺少 bridge.token，请重新完成微信绑定或轮换桥接令牌')
        btok = read_strict_token_file(bridge_path, f'{tid}/bridge.token', mode=0o600)
        if sha256_text(btok) in entry['revoked_token_hashes']:
            raise TenantError(f'租户 {tid} 的微信桥接令牌已吊销，请先轮换 bridge.token')
    if entry.get('billing_mode') == 'managed':
        bkey_path = _tenant_control_read_path(ctrl_dir, 'billing.key')
        if not os.path.lexists(bkey_path):
            raise TenantError(f'租户 {tid} 已启用托管计费但缺少 billing.key，请重新执行 billing enable 或 rotate-key')
        bkey = read_strict_token_file(bkey_path, f'{tid}/billing.key', mode=0o600)
        if sha256_text(bkey) in entry['revoked_token_hashes']:
            raise TenantError(f'租户 {tid} 的托管计费虚拟密钥已吊销，请先轮换 billing.key')
    wb_path = _tenant_control_read_path(ctrl_dir, 'wechat_bind.token')
    if os.path.lexists(wb_path):
        wbtok = read_strict_token_file(wb_path, f'{tid}/wechat_bind.token', mode=0o600)
        if sha256_text(wbtok) in entry['revoked_token_hashes']:
            raise TenantError(f'租户 {tid} 的微信重连凭据已吊销，请先轮换 wechat_bind.token')
    if hashes.intersection(entry['revoked_token_hashes']):
        raise TenantError(f'租户 {tid} 的凭据已吊销，请先轮换令牌')
    policy = parse_strict_json(raw, 'mcp_policy.json')
    expected = _registry_policy(entry)
    if (not isinstance(policy, dict) or type(policy.get('allow_admin_access')) is not bool
            or type(policy.get('max_concurrency')) is not int or policy != expected):
        raise TenantError(f'租户 {tid} 的 MCP 策略与注册表不一致，请先执行 set-policy 同步当前授权')
    return hashes


def _verify_wechat_activation(
    tenants_root: Path,
    entry: dict[str, Any],
    *,
    used_owner_hashes: set[str],
    used_bot_hashes: set[str],
    used_token_hashes: set[str],
) -> dict[str, str]:
    """Verify tenant WeChat state matches registry binding, DB meta.wechat_sender, permissions, and has zero collisions."""
    tid = entry['id']
    wdir = tenant_wechat_dir(tenants_root, tid)
    rdir = tenant_runtime_dir(tenants_root, tid)
    expected_uid = entry['uid'] if os.geteuid() == 0 else None
    acct = _read_wechat_account(wdir, label=f'租户 {tid}', required=True, strict_mode=True, expected_uid=expected_uid)
    assert acct is not None
    if (acct['owner_id_hash'] != entry.get('wechat_owner_id_hash')
            or acct['bot_id_hash'] != entry.get('wechat_bot_id_hash')):
        raise TenantError(f'租户 {tid} 的微信状态身份指纹与注册表绑定不符（疑似目录被替换），已拒绝启动')
    db_sender = _read_db_wechat_sender(rdir / 'state.sqlite3')
    if db_sender and sha256_text(db_sender) != acct['owner_id_hash']:
        raise TenantError(f'租户 {tid} 数据库已绑定的 wechat_sender 与微信状态账号不一致，已拒绝启动')
    _assert_no_wechat_collision(acct, used_owner_hashes, used_bot_hashes, used_token_hashes, tenant_id=tid)
    return acct


def _write_policy_file(
    runtime_dir: Path,
    *,
    grants: list[str],
    allowed_origins: list[str],
    allow_admin_access: bool,
    max_concurrency: int,
) -> dict[str, Any]:
    doc = {
        'grants': validate_grants(grants),
        'allowed_origins': sorted({validate_origin(o) for o in allowed_origins}),
        'allow_admin_access': bool(allow_admin_access),
        'external_model_target': 'default',
        'max_concurrency': int(max_concurrency),
    }
    atomic_write_private(
        runtime_dir / 'mcp_policy.json',
        json.dumps(doc, ensure_ascii=False, indent=2) + '\n',
        mode=0o600,
    )
    return doc


def _bootstrap_offline(
    runtime: Path,
    tid: str,
    grants: list[str],
    uid: int,
    gid: int,
    *,
    config_dir: Path | None = None,
) -> None:
    def initialize(rt_path: Path, cfg_path: Path | None, **identity: Any) -> None:
        cmd = [
            sys.executable, '-I', str(REPO_ROOT / 'ops' / 'cloud_entry.py'), 'init-tenant',
            '--state-dir', str(rt_path), '--tenant-id', tid, '--grants', ','.join(grants),
        ]
        if cfg_path is not None:
            cmd.extend(['--config-dir', str(cfg_path)])
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT), env={'PATH': os.defpath, 'PYTHONIOENCODING': 'utf-8',
                                    'PA_TENANT_MODE': '1', 'PA_TENANT_ID': tid},
            capture_output=True, text=True, timeout=60.0, **identity,
        )
        if proc.returncode:
            raise TenantError(f'离线初始化租户失败：{(proc.stderr or proc.stdout).strip()[:400]}')

    if os.geteuid() != 0:
        initialize(runtime, config_dir)
        return
    # The private control-plane ancestors may belong to root. Give the child its
    # own traversable directory and run repository code with the container IDs.
    with tempfile.TemporaryDirectory(prefix='pa-init-', dir='/tmp') as tmp:
        parent = Path(tmp)
        parent.chmod(0o711)
        scratch_rt = parent / 'runtime'
        scratch_rt.mkdir(mode=0o700)
        os.chown(scratch_rt, uid, gid)
        scratch_cfg: Path | None = None
        if config_dir is not None:
            scratch_cfg = parent / 'config'
            scratch_cfg.mkdir(mode=0o700)
            os.chown(scratch_cfg, uid, gid)
        initialize(scratch_rt, scratch_cfg, user=uid, group=gid, extra_groups=[])
        if (scratch_rt / 'state.sqlite3-wal').is_file() and (scratch_rt / 'state.sqlite3-wal').stat().st_size:
            raise TenantError('离线初始化的数据库尚未完成 WAL checkpoint')
        atomic_write_private(
            runtime / 'state.sqlite3',
            read_regular_file_bounded(scratch_rt / 'state.sqlite3', max_bytes=64 * 1024 * 1024, label='state.sqlite3'),
        )
        os.chown(runtime / 'state.sqlite3', uid, gid)
        src_ctrl = scratch_cfg if scratch_cfg is not None else scratch_rt
        dst_ctrl = config_dir if config_dir is not None else runtime
        for name in ('admin.token', 'mcp.token'):
            atomic_write_private(
                dst_ctrl / name,
                read_regular_file_bounded(src_ctrl / name, max_bytes=4096, label=name),
            )
            os.chown(dst_ctrl / name, uid, gid)
        inbox = runtime / 'inbox-files'
        inbox.mkdir(mode=0o700)
        os.chown(inbox, uid, gid)


def _admit_registry_tenant(root, reg, tid, iid, *, offline, docker_bin):
    """Count this host publication under tenants_lock until the next authoritative snapshot."""
    cfg = reg.get('billing') or {}
    if cfg.get('enabled') and cfg.get('pay_enabled'):
        _run_billing_cli(
            billing_state_dir(root),
            ['pay-reserve-slot', f'manual-{tid}-{secrets.token_hex(6)}',
             '--tenant-id', tid, '--commit-instance-id', iid],
            uid=cfg['uid'], gid=cfg['gid'], image=cfg['image'], offline=offline, docker_bin=docker_bin,
        )


def create_tenant(
    tenants_root: Path,
    tenant_id: str,
    *,
    grants: list[str],
    allowed_origins: list[str] = (),
    allow_admin_access: bool = False,
    max_concurrency: int = 4,
    image: str = DEFAULT_BACKEND_IMAGE,
    uid: int | None = None,
    gid: int | None = None,
    mem_mb: int = DEFAULT_MEM_MB,
    cpus: str = DEFAULT_CPUS,
    pids_limit: int = DEFAULT_PIDS_LIMIT,
    proactive_scheduler: bool = False,
    owner_state_dir: Path | None = None,
    https_data_dir: Path | None = None,
    offline_bootstrap: bool = False,
    docker_bin: str = 'docker',
    initial_status: str = 'active',
    forced_instance_id: str | None = None,
    provision_order_id: str = '',
    skip_capacity_slot: bool = False,
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    if initial_status not in ('active', 'provisioning'):
        raise TenantError(f'无效初始租户状态：{initial_status!r}')
    if forced_instance_id is not None and not INSTANCE_ID_RE.fullmatch(forced_instance_id):
        raise TenantError(f'无效 instance_id：{forced_instance_id!r}')
    if provision_order_id and not PAY_ORDER_ID_RE.fullmatch(provision_order_id):
        raise TenantError(f'无效 provision_order_id：{provision_order_id!r}')
    grants_clean = validate_grants(grants)
    origins_clean = sorted({validate_origin(o) for o in allowed_origins})
    if type(allow_admin_access) is not bool:
        raise TenantError('allow_admin_access 必须为布尔值')
    if type(max_concurrency) is not int or not 1 <= max_concurrency <= 16:
        raise TenantError('max_concurrency 必须为 1..16 的整数')
    mem_mb, cpus_clean, pids_limit = validate_resource_limits(mem_mb, cpus, pids_limit)
    eff_uid, eff_gid = _runtime_identity(uid, gid)
    validate_roots_disjoint(tenants_root, owner_state_dir=owner_state_dir, https_data_dir=https_data_dir or DEFAULT_HTTPS_DATA_DIR)

    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid in reg['tenants']:
            raise TenantError(f'租户 {tid} 已存在')
        tenants_dir = ensure_private_dir(root / 'tenants', '租户集合目录')
        final_tenant_dir = tenants_dir / tid
        if os.path.lexists(tenants_dir / ('.purging-' + tid)):
            raise TenantError(f'租户 {tid} 有未完成的 purge，请先重试清理')
        if os.path.lexists(final_tenant_dir):
            raise TenantError(f'租户目录已存在，拒绝覆盖（如需清理请先明确处理）：{final_tenant_dir}')

        pinned_image = _resolve_pinned_image(image, docker_bin=docker_bin, offline=offline_bootstrap)
        subnet_idx = _allocate_subnet_index(reg, load_applied(root))
        forbidden_tokens, forbidden_hashes, owner_checked = _collect_all_forbidden_credentials(
            root, reg, owner_state_dir=owner_state_dir,
        )

        # Stage in a fresh isolated directory; publish atomically only after full verification!
        stage_parent = Path(tempfile.mkdtemp(prefix=f'.stage-{tid}-', dir=str(tenants_dir)))
        stage_rt = stage_parent / 'runtime'
        stage_cfg = stage_parent / 'config'
        stage_rt.mkdir(mode=0o700)
        stage_cfg.mkdir(mode=0o700)
        try:
            if os.geteuid() == 0 or eff_gid != stage_rt.stat().st_gid:
                os.chown(stage_rt, eff_uid, eff_gid)
                os.chown(stage_cfg, eff_uid, eff_gid)
            if offline_bootstrap:
                _bootstrap_offline(stage_rt, tid, grants_clean, eff_uid, eff_gid, config_dir=stage_cfg)
            else:
                _run_cmd(
                    _docker_cmd(docker_bin) + [
                        'run', '--rm', '--pull=never',
                        '--network=none',
                        '--read-only',
                        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777',
                        '--cap-drop=ALL',
                        '--security-opt', 'no-new-privileges:true',
                        '--user', f'{eff_uid}:{eff_gid}',
                        '-e', 'PA_TENANT_MODE=1', '-e', f'PA_TENANT_ID={tid}',
                        '-v', f'{stage_rt}:/data/runtime',
                        '-v', f'{stage_cfg}:{TENANT_CONFIG_MOUNT}',
                        pinned_image,
                        'python', '-m', 'ops.cloud_entry', 'init-tenant',
                        '--state-dir', '/data/runtime',
                        '--config-dir', TENANT_CONFIG_MOUNT,
                        '--tenant-id', tid,
                        '--grants', ','.join(grants_clean),
                    ],
                    timeout=90.0,
                )

            # Enforce requested policy (origins, allow_admin_access, max_concurrency) in RO config/ and verify DB marker!
            _write_policy_file(
                stage_cfg,
                grants=grants_clean,
                allowed_origins=origins_clean,
                allow_admin_access=allow_admin_access,
                max_concurrency=max_concurrency,
            )
            db_info = verify_sqlite_tenant_marker(stage_rt / 'state.sqlite3', tid)

            # Guarantee brand-new admin.token, mcp.token & wechat_bind.token have zero collisions with peers or owner.
            admin_tok = read_strict_token_file(stage_cfg / 'admin.token', 'admin.token')
            if admin_tok in forbidden_tokens or sha256_text(admin_tok) in forbidden_hashes:
                admin_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes)
                atomic_write_private(stage_cfg / 'admin.token', admin_tok + '\n', mode=0o600)
            forbidden_tokens.add(admin_tok)
            forbidden_hashes.add(sha256_text(admin_tok))

            mcp_tok = read_strict_token_file(stage_cfg / 'mcp.token', 'mcp.token')
            if mcp_tok in forbidden_tokens or sha256_text(mcp_tok) in forbidden_hashes:
                mcp_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes)
                atomic_write_private(stage_cfg / 'mcp.token', mcp_tok + '\n', mode=0o600)
            forbidden_tokens.add(mcp_tok)
            forbidden_hashes.add(sha256_text(mcp_tok))

            wb_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes, prefix='pa-wb-')
            atomic_write_private(stage_cfg / 'wechat_bind.token', wb_tok + '\n', mode=0o600)

            for fname in ('admin.token', 'mcp.token', 'mcp_policy.json', 'wechat_bind.token'):
                fpath = stage_cfg / fname
                os.chmod(fpath, 0o600)
                if os.geteuid() == 0 or fpath.stat().st_gid != eff_gid:
                    os.chown(fpath, eff_uid, eff_gid)
            db_fpath = stage_rt / 'state.sqlite3'
            os.chmod(db_fpath, 0o600)
            if os.geteuid() == 0 or db_fpath.stat().st_gid != eff_gid:
                os.chown(db_fpath, eff_uid, eff_gid)

            # Atomic publish of staged tenant directory
            if os.geteuid() == 0:
                control = tenants_dir.stat()
                os.chown(stage_parent, control.st_uid, control.st_gid)
            os.rename(stage_parent, final_tenant_dir)
            _fsync_dir(tenants_dir)
        except BaseException:
            shutil.rmtree(stage_parent, ignore_errors=True)
            raise

        now_s = utc_now_iso()
        eff_iid = forced_instance_id or secrets.token_hex(16)
        reg['tenants'][tid] = {
            'id': tid,
            'instance_id': eff_iid,
            'status': initial_status,
            'provision_order_id': provision_order_id,
            'created_at': now_s,
            'updated_at': now_s,
            'image': pinned_image,
            'previous_image': '',
            'uid': eff_uid,
            'gid': eff_gid,
            'subnet_index': subnet_idx,
            'mem_mb': mem_mb,
            'cpus': cpus_clean,
            'pids_limit': pids_limit,
            'proactive_scheduler': bool(proactive_scheduler),
            'config_layout_version': 2,
            'keep_legacy_config_layout': False,
            'legacy_mcp_bind_allowed': False,
            'bridge_token_revision': 0,
            'wechat_bind_token_revision': 1,
            'wechat_enabled': False,
            'wechat_revision': 0,
            'wechat_owner_id_hash': '',
            'wechat_bot_id_hash': '',
            'wechat_bot_token_hash': '',
            'billing_mode': 'byok',
            'billing_revision': 0,
            'grants': grants_clean,
            'allowed_origins': origins_clean,
            'allow_admin_access': allow_admin_access,
            'max_concurrency': max_concurrency,
            'revoked_token_hashes': reg['retired_token_hashes'].pop(tid, []),
        }
        try:
            if not skip_capacity_slot:
                _admit_registry_tenant(root, reg, tid, eff_iid, offline=offline_bootstrap, docker_bin=docker_bin)
            save_registry(root, reg)
        except Exception:
            if tid not in load_registry(root)['tenants']:
                shutil.rmtree(final_tenant_dir)
                _fsync_dir(tenants_dir)
            raise
        return {
            'ok': True,
            'tenant_id': tid,
            'instance_id': eff_iid,
            'status': initial_status,
            'config_layout_version': 2,
            'config_dir': str(final_tenant_dir / 'config'),
            'runtime_dir': str(final_tenant_dir / 'runtime'),
            'subnet': tenant_subnet(subnet_idx),
            'image': pinned_image,
            'grants': grants_clean,
            'db_verified': db_info,
            'owner_collision_checked': owner_checked,
            'admin_token_path': str(final_tenant_dir / 'config' / 'admin.token'),
            'mcp_token_path': str(final_tenant_dir / 'config' / 'mcp.token'),
            'wechat_bind_token_path': str(final_tenant_dir / 'config' / 'wechat_bind.token'),
        }


def _config_migration_journal_path(tenants_root: Path, tid: str) -> Path:
    path = tenants_root / 'tenants' / validate_tenant_id(tid) / TENANT_CONFIG_MIGRATION_STATE_NAME
    _check_no_symlink_components(path, '租户配置迁移记录')
    return path


def _read_migration_controls(
    root: Path, entry: dict[str, Any],
) -> tuple[dict[str, bytes], set[str]]:
    """Validate the complete source set before any tenant is migrated, including interrupted copies."""
    tid = entry['id']
    rdir = tenant_runtime_dir(root, tid)
    cdir = tenant_config_dir(root, tid)
    if os.path.lexists(cdir) and (cdir.is_symlink() or not cdir.is_dir()):
        raise TenantError(f'租户 {tid} config 路径不是普通目录：{cdir}')

    # Validate runtime source files (and check byte-equality if config/ already exists from an interrupted migration).
    control_present: dict[str, bytes] = {}
    for fname in TENANT_CONFIG_CONTROL_FILES:
        rt_f = rdir / fname
        cfg_f = cdir / fname
        rt_exists = os.path.lexists(rt_f)
        cfg_exists = os.path.lexists(cfg_f)
        max_b = 32768 if fname == 'mcp_policy.json' else 4096
        if rt_exists and cfg_exists:
            rt_raw = read_regular_file_bounded(rt_f, max_bytes=max_b, label=f'runtime/{fname}', mode=0o600)
            cfg_raw = read_regular_file_bounded(cfg_f, max_bytes=max_b, label=f'config/{fname}', mode=0o600)
            if rt_raw != cfg_raw:
                raise TenantError(
                    f'租户 {tid} 的 runtime/{fname} 与 config/{fname} 内容不一致，拒绝自动选择（请人工核对）'
                )
            control_present[fname] = cfg_raw
        elif cfg_exists:
            control_present[fname] = read_regular_file_bounded(cfg_f, max_bytes=max_b, label=f'config/{fname}', mode=0o600)
        elif rt_exists:
            control_present[fname] = read_regular_file_bounded(rt_f, max_bytes=max_b, label=f'runtime/{fname}', mode=0o600)

    for req_name in ('admin.token', 'mcp.token', 'mcp_policy.json'):
        if req_name not in control_present:
            raise TenantError(f'租户 {tid} 迁移前缺少必要控制面文件：{req_name}')
    if entry.get('billing_mode') == 'managed' and 'billing.key' not in control_present:
        raise TenantError(f'租户 {tid} 已启用托管计费但缺少 billing.key')
    if entry.get('wechat_enabled') and 'bridge.token' not in control_present:
        raise TenantError(f'租户 {tid} 已启用微信但缺少 bridge.token')

    # Verify policy matches registry and tokens pass strict format & revocation/collision checks.
    pol_doc = parse_strict_json(control_present['mcp_policy.json'], 'mcp_policy.json')
    if (not isinstance(pol_doc, dict) or type(pol_doc.get('allow_admin_access')) is not bool
            or type(pol_doc.get('max_concurrency')) is not int or pol_doc != _registry_policy(entry)):
        raise TenantError(f'租户 {tid} 的 mcp_policy.json 与注册表不一致，拒绝迁移')
    revoked = set(entry.get('revoked_token_hashes') or ())
    seen_toks: set[str] = set()
    for tname in ('admin.token', 'mcp.token', 'billing.key', 'bridge.token', 'wechat_bind.token'):
        if tname not in control_present:
            continue
        try:
            tok = control_present[tname].decode('utf-8').strip()
        except UnicodeDecodeError as exc:
            raise TenantError(f'租户 {tid} 控制面令牌 {tname} 编码无效') from exc
        if len(tok) < 32 or not tok.isascii() or not tok.isprintable() or any(ch.isspace() for ch in tok):
            raise TenantError(f'租户 {tid} 控制面令牌 {tname} 格式无效')
        if tok in seen_toks:
            raise TenantError(f'租户 {tid} 角色凭据重复：{tname}')
        if sha256_text(tok) in revoked:
            raise TenantError(f'租户 {tid} 凭据 {tname} 已吊销，请先轮换再迁移')
        seen_toks.add(tok)

    return control_present, seen_toks


def _migrate_tenant_config_locked(
    root: Path,
    reg: dict[str, Any],
    tid: str,
    *,
    owner_state_dir: Path | None = None,
    ensure_wechat_bind_token: bool = True,
) -> dict[str, Any]:
    """Idempotently and crash-safely migrate a legacy v1 tenant's control-plane files from runtime/ into RO config/.

    Preserves exact original admin.token, mcp.token, mcp_policy.json, billing.key, bridge.token (ZERO credential
    churn), rejects any inconsistent duplicate shadow files fail-closed, honors container UID/GID under sudo, and
    preserves the registered legacy MCP reconnect policy.
    """
    if tid not in reg['tenants']:
        raise TenantError(f'租户 {tid} 不存在')
    entry = reg['tenants'][tid]
    rdir = tenant_runtime_dir(root, tid)
    cdir = tenant_config_dir(root, tid)
    tdir = rdir.parent
    jpath = _config_migration_journal_path(root, tid)
    backup_dir = tdir / '.config-legacy-backup'
    verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)

    # Check if already cleanly on v2 with no in-flight migration journal.
    if int(entry.get('config_layout_version') or 1) >= 2 and not os.path.lexists(jpath):
        if not cdir.is_dir() or cdir.is_symlink():
            raise TenantError(f'租户 {tid} 已标记为 v2 只读配置布局但 config 目录缺失：{cdir}')
        for shadow in TENANT_CONFIG_CONTROL_FILES:
            if os.path.lexists(rdir / shadow):
                raise TenantError(f'租户 {tid} 运行目录存在禁止的控制面影子文件：{shadow}')
        if ensure_wechat_bind_token and not os.path.lexists(cdir / 'wechat_bind.token'):
            _ensure_wechat_bind_token_locked(root, reg, tid, owner_state_dir=owner_state_dir, force_rotate=False)
            save_registry(root, reg)
        return {'ok': True, 'tenant_id': tid, 'migrated': False, 'config_layout_version': 2}

    uid, gid = int(entry['uid']), int(entry['gid'])
    control_present, seen_toks = _read_migration_controls(root, entry)
    # Check collisions with peers & owner before publishing config/.
    forbidden_tokens, forbidden_hashes, _ = _collect_all_forbidden_credentials(
        root, reg, target_tenant=tid, exclude_target_credentials=True, owner_state_dir=owner_state_dir,
    )
    own_hashes = {sha256_text(t) for t in seen_toks}
    forbidden_hashes.update(_read_db_device_hashes(rdir / 'state.sqlite3'))
    if own_hashes & forbidden_hashes:
        raise TenantError(f'租户 {tid} 角色凭据与主实例、其他租户、吊销记录或已配对设备令牌冲突')
    if ensure_wechat_bind_token and 'wechat_bind.token' not in control_present:
        wb_tok = _generate_unique_token(forbidden_tokens | seen_toks, forbidden_hashes | own_hashes, prefix='pa-wb-')
        control_present['wechat_bind.token'] = (wb_tok + '\n').encode('utf-8')
        entry['wechat_bind_token_revision'] = max(1, int(entry.get('wechat_bind_token_revision') or 0) + 1)
    elif 'wechat_bind.token' in control_present and not entry.get('wechat_bind_token_revision'):
        # Crash after publishing config/ but before saving the initial revision.
        entry['wechat_bind_token_revision'] = 1

    manifest = {fname: hashlib.sha256(raw).hexdigest() for fname, raw in sorted(control_present.items())}
    journal_doc = {
        'version': 1,
        'tenant_id': tid,
        'instance_id': entry.get('instance_id', ''),
        'stage': 'prepared',
        'files': manifest,
        'updated_at': utc_now_iso(),
    }
    atomic_write_private(jpath, json.dumps(journal_doc, ensure_ascii=False, indent=2) + '\n', mode=0o600)

    # Publish private legacy backup outside runtime/ before removing legacy copies from runtime/.
    if not os.path.lexists(backup_dir):
        backup_stage = Path(tempfile.mkdtemp(prefix='.config-legacy-bk-', dir=str(tdir)))
        os.chmod(backup_stage, 0o700)
        try:
            for fname, raw in sorted(control_present.items()):
                if os.path.lexists(rdir / fname):
                    atomic_write_private(backup_stage / fname, raw, mode=0o600)
            os.rename(backup_stage, backup_dir)
            _fsync_dir(tdir)
        except BaseException:
            shutil.rmtree(backup_stage, ignore_errors=True)
            raise

    # Atomically stage & publish config/ (or top-up missing files if resuming config_published).
    if not os.path.lexists(cdir):
        cfg_stage = Path(tempfile.mkdtemp(prefix='.config-stage-', dir=str(tdir)))
        os.chmod(cfg_stage, 0o700)
        try:
            if os.geteuid() == 0:
                os.chown(cfg_stage, uid, gid)
            for fname, raw in sorted(control_present.items()):
                fpath = cfg_stage / fname
                atomic_write_private(fpath, raw, mode=0o600)
                if os.geteuid() == 0 or fpath.stat().st_gid != gid:
                    os.chown(fpath, uid, gid)
            os.rename(cfg_stage, cdir)
            _fsync_dir(tdir)
        except BaseException:
            shutil.rmtree(cfg_stage, ignore_errors=True)
            raise
    else:
        os.chmod(cdir, 0o700)
        if os.geteuid() == 0:
            os.chown(cdir, uid, gid)
        for fname, raw in sorted(control_present.items()):
            fpath = cdir / fname
            if not os.path.lexists(fpath):
                atomic_write_private(fpath, raw, mode=0o600)
            os.chmod(fpath, 0o600)
            if os.geteuid() == 0 or fpath.stat().st_gid != gid:
                os.chown(fpath, uid, gid)
        _fsync_dir(cdir)

    journal_doc['stage'] = 'config_published'
    journal_doc['updated_at'] = utc_now_iso()
    atomic_write_private(jpath, json.dumps(journal_doc, ensure_ascii=False, indent=2) + '\n', mode=0o600)

    # Verify config/ byte-for-byte before removing legacy runtime copies.
    for fname, expected_sha in manifest.items():
        actual = read_regular_file_bounded(
            cdir / fname, max_bytes=32768 if fname == 'mcp_policy.json' else 4096, label=f'config/{fname}', mode=0o600,
        )
        if hashlib.sha256(actual).hexdigest() != expected_sha:
            raise TenantError(f'租户 {tid} 迁移校验失败：config/{fname} 摘要不匹配')

    # Remove legacy control files from RW runtime/ so v2 backend anti-shadow check passes.
    for fname in TENANT_CONFIG_CONTROL_FILES:
        legacy_f = rdir / fname
        if os.path.lexists(legacy_f):
            current = read_regular_file_bounded(
                legacy_f, max_bytes=32768 if fname == 'mcp_policy.json' else 4096, label=f'runtime/{fname}', mode=0o600,
            )
            if current != control_present.get(fname):
                raise TenantError(f'租户迁移期间 runtime/{fname} 已改变，拒绝删除')
            legacy_f.unlink()
    _fsync_dir(rdir)

    journal_doc['stage'] = 'legacy_removed'
    journal_doc['updated_at'] = utc_now_iso()
    atomic_write_private(jpath, json.dumps(journal_doc, ensure_ascii=False, indent=2) + '\n', mode=0o600)

    # load_registry defaults historical v1 entries to legacy access. An explicit
    # opt-out must survive migration, including rollback followed by re-upgrade.
    entry['config_layout_version'] = 2
    entry['keep_legacy_config_layout'] = False
    entry['updated_at'] = utc_now_iso()
    save_registry(root, reg)

    # Clean up host-side legacy backup & migration journal once registry points to v2.
    if os.path.lexists(backup_dir) and not backup_dir.is_symlink():
        shutil.rmtree(backup_dir, ignore_errors=True)
    jpath.unlink(missing_ok=True)
    _fsync_dir(tdir)
    return {
        'ok': True,
        'tenant_id': tid,
        'migrated': True,
        'config_layout_version': 2,
        'legacy_mcp_bind_allowed': bool(entry['legacy_mcp_bind_allowed']),
        'files': sorted(manifest),
    }


def migrate_tenant_config(
    tenants_root: Path,
    tenant_id: str,
    *,
    owner_state_dir: Path | None = None,
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        return _migrate_tenant_config_locked(root, reg, tid, owner_state_dir=owner_state_dir)


def rollback_tenant_config_layout(tenants_root: Path, tenant_id: str) -> dict[str, Any]:
    """Reconstruct v1 runtime/ layout from CURRENT authoritative config/ for rolling back to an old pre-v2 image.

    Preserves all post-migration token rotations, revocations, SQLite data, and WeChat state.
    """
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        cdir = tenant_config_dir(root, tid)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        if os.path.lexists(_config_migration_journal_path(root, tid)):
            raise TenantError('租户配置迁移尚未完成，请先重试 migrate-config 再回滚')
        already_v1 = int(entry.get('config_layout_version') or 1) < 2
        if already_v1 and (not entry.get('keep_legacy_config_layout') or not os.path.lexists(cdir)):
            return {'ok': True, 'tenant_id': tid, 'rolled_back': False, 'config_layout_version': 1}
        if not cdir.is_dir() or cdir.is_symlink():
            raise TenantError(f'租户 {tid} 缺少当前受信 config 目录，无法回滚布局')
        # Validate every source before publishing any credential. A previous
        # interrupted rollback may have left byte-identical runtime copies.
        controls, _ = _read_migration_controls(root, entry)
        remaining = {f.name for f in cdir.iterdir()}
        if already_v1:
            # A crash after publishing v1 may leave some config/ duplicates.
            # The reader checked equality for every pair. Never discard a sole copy.
            if not remaining.issubset(controls) or any(not (rdir / name).is_file() for name in remaining):
                raise TenantError(f'租户 {tid} 回滚清理时发现未知配置文件或缺少运行目录副本')
        elif set(controls) != remaining:
            raise TenantError(f'租户 {tid} 存在未知配置文件或运行目录影子文件，拒绝回滚')
        copied: list[str] = []
        if not already_v1:
            uid, gid = int(entry['uid']), int(entry['gid'])
            for fname, raw in controls.items():
                dst = rdir / fname
                atomic_write_private(dst, raw, mode=0o600)
                if os.geteuid() == 0 or dst.stat().st_gid != gid:
                    os.chown(dst, uid, gid)
                copied.append(fname)
            _fsync_dir(rdir)
            entry['config_layout_version'] = 1
            entry['keep_legacy_config_layout'] = True
            entry['updated_at'] = utc_now_iso()
            save_registry(root, reg)
        # Retire the old copies only after v1 is authoritative. Future v1
        # rotations must not collide with stale config files on re-migration.
        for fname in sorted(remaining):
            (cdir / fname).unlink()
        cdir.rmdir()
        _fsync_dir(rdir.parent)
        return {
            'ok': True,
            'tenant_id': tid,
            'rolled_back': not already_v1,
            'config_layout_version': 1,
            'copied_files': copied,
            'apply_required': True,
        }


def set_tenant_model(
    tenants_root: Path,
    tenant_id: str,
    *,
    base_url: str,
    model: str,
    api_key: str | None = None,
    restart_if_running: bool = True,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Configure tenant's own model provider & key (never reads key from CLI argv)."""
    tid = validate_tenant_id(tenant_id)
    canon_base = validate_tenant_model_url(base_url)
    model_clean = str(model or '').strip()
    if not model_clean or len(model_clean) > 160:
        raise TenantError('model 名称不能为空且不超过 160 字符')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        if entry.get('billing_mode') == 'managed':
            raise TenantError(f'租户 {tid} 当前处于平台托管计费模式，请先执行 billing disable {tid} 再配置自有模型密钥')
        rdir = tenant_runtime_dir(root, tid)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        container_id = _running_tenant_container(tid, rdir, docker_bin=docker_bin) if restart_if_running else None

        existing: dict[str, Any] = {}
        mpath = rdir / 'model.json'
        if os.path.lexists(mpath):
            existing = parse_strict_json(
                read_regular_file_bounded(mpath, max_bytes=64 * 1024, label='model.json'), 'model.json',
            )
            if not isinstance(existing, dict):
                existing = {}
        prev_base = str(existing.get('base_url') or '').strip().rstrip('/')
        supplied_key = (api_key or '').strip()
        if canon_base != prev_base and not supplied_key:
            raise TenantError('修改模型服务地址时必须重新提供 API Key，避免将旧密钥发送至新地址')
        eff_key = supplied_key or str(existing.get('api_key') or '').strip()
        if not eff_key or len(eff_key) > 4096 or not eff_key.isascii() or any(c in eff_key for c in '\r\n\t '):
            raise TenantError('API Key 必须为非空、无空白的 ASCII 字符串（请确认已替换占位符）')

        data = {
            'base_url': canon_base,
            'model': model_clean,
            'api_key': eff_key,
            'verified': False,
        }
        # Persist a non-secret revision so a deferred change is picked up by Compose.
        entry['model_revision'] += 1
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        atomic_write_private(mpath, json.dumps(data, ensure_ascii=False) + '\n', mode=0o600)

        if container_id:
            _restart_tenant(container_id, docker_bin=docker_bin)
        return {
            'ok': True,
            'tenant_id': tid,
            'base_url': canon_base,
            'model': model_clean,
            'restarted': bool(container_id),
        }


def set_tenant_policy(
    tenants_root: Path,
    tenant_id: str,
    *,
    grants: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    allow_admin_access: bool | None = None,
    max_concurrency: int | None = None,
    restart_if_running: bool = True,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        container_id = _running_tenant_container(tid, rdir, docker_bin=docker_bin) if restart_if_running else None
        new_grants = validate_grants(grants) if grants is not None else entry['grants']
        new_origins = sorted({validate_origin(o) for o in allowed_origins}) if allowed_origins is not None else entry['allowed_origins']
        new_admin = bool(allow_admin_access) if allow_admin_access is not None else entry['allow_admin_access']
        new_conc = int(max_concurrency) if max_concurrency is not None else entry['max_concurrency']
        if not 1 <= new_conc <= 16:
            raise TenantError('max_concurrency 必须为 1..16 的整数')
        entry.update(grants=new_grants, allowed_origins=new_origins, allow_admin_access=new_admin,
                     max_concurrency=new_conc)
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        doc = _write_policy_file(ctrl_dir, grants=new_grants, allowed_origins=new_origins,
                                 allow_admin_access=new_admin, max_concurrency=new_conc)
        if os.geteuid() == 0:
            os.chown(ctrl_dir / 'mcp_policy.json', entry['uid'], entry['gid'])

        if container_id:
            _restart_tenant(container_id, docker_bin=docker_bin)
        return {
            'ok': True,
            'tenant_id': tid,
            'policy': doc,
            'restarted': bool(container_id),
        }


def _container_running(name: str, *, docker_bin: str = 'docker') -> bool:
    proc = _run_cmd(
        _docker_cmd(docker_bin) + ['inspect', '--format', '{{.State.Running}}', name],
        check=False,
        timeout=10.0,
    )
    return proc.returncode == 0 and proc.stdout.strip() == 'true'


def _wait_container_health(
    container_ref: str,
    *,
    require_tenant_wechat: bool = False,
    require_managed_billing: bool = False,
    docker_bin: str = 'docker',
    timeout_s: float = 35.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    wechat_cond = ' and d.get("tenant_wechat") is True' if require_tenant_wechat else ''
    billing_cond = ' and d.get("managed_billing") is True' if require_managed_billing else ''
    probe_py = (
        'import urllib.request, json, sys; '
        'r = urllib.request.urlopen("http://127.0.0.1:8765/health", timeout=2); '
        'd = json.loads(r.read()); '
        f'sys.exit(0 if (r.status == 200 and d.get("ok") is True and d.get("tenant_mode") is True{wechat_cond}{billing_cond}) else 1)'
    )
    while time.monotonic() < deadline:
        try:
            proc = _run_cmd(
                _docker_cmd(docker_bin) + ['exec', container_ref, 'python', '-c', probe_py],
                check=False,
                timeout=10.0,
            )
            if proc.returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.5)
    parts = []
    if require_tenant_wechat:
        parts.append('tenant_wechat=true')
    if require_managed_billing:
        parts.append('managed_billing=true')
    extra = f'（且需 /health 返回 {" 且 ".join(parts)}，若为旧镜像请先 upgrade）' if parts else ''
    raise TenantError(f'租户容器 {container_ref} 在 {timeout_s:.0f}s 内未通过 /health 就绪检查{extra}')


def _running_tenant_container(tenant_id: str, runtime: Path, *, docker_bin: str) -> str | None:
    name = tenant_container_name(tenant_id)
    info = _inspect_resource('container', name, docker_bin=docker_bin)
    if info is None:
        return None
    labels = (info.get('Config') or {}).get('Labels') or {}
    mounts = [m for m in info.get('Mounts', ()) if m.get('Destination') == '/data/runtime']
    container_id = info.get('Id', '')
    if (labels.get('pa.managed_by') != 'pa-tenants' or labels.get('pa.tenant_id') != tenant_id
            or labels.get('pa.tenant_role') not in (None, '', 'backend')
            or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
            or mounts[0].get('Source') != str(runtime.resolve()) or not HEX64_RE.fullmatch(container_id)):
        raise TenantError(f'容器未绑定到目标租户运行目录：{name}')
    return container_id if (info.get('State') or {}).get('Running') is True else None


def _verify_live_isolation(
    entry: dict[str, Any],
    runtime: Path,
    *,
    gateway_name: str,
    docker_bin: str,
    require_cid: bool = False,
    config_dir: Path | None = None,
    expected_network_id: str | None = None,
) -> str:
    tid = entry['id']
    name, network = tenant_container_name(tid), tenant_network_name(tid)
    info = _inspect_resource('container', name, docker_bin=docker_bin) or {}
    config = info.get('Config') or {}
    labels = config.get('Labels') or {}
    host = info.get('HostConfig') or {}
    mounts = [m for m in info.get('Mounts', ()) if (m.get('Type'), m.get('Destination')) != ('tmpfs', '/tmp')]
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}
    cid = str(info.get('Id') or '')
    managed_billing = entry.get('billing_mode') == 'managed'
    use_split = int(entry.get('config_layout_version') or 1) >= 2
    by_dest = {m.get('Destination'): m for m in mounts}
    rt_mount = by_dest.get('/data/runtime') or {}
    if use_split:
        eff_cfg = (config_dir or (runtime.parent / 'config')).resolve()
        cfg_mount = by_dest.get(TENANT_CONFIG_MOUNT) or {}
        expected_mounts_ok = (
            len(mounts) == 2
            and rt_mount.get('Type') == 'bind' and rt_mount.get('RW') is True
            and rt_mount.get('Source') == str(runtime.resolve())
            and cfg_mount.get('Type') == 'bind' and cfg_mount.get('RW') is False
            and cfg_mount.get('Source') == str(eff_cfg)
        )
    else:
        expected_mounts_ok = (
            len(mounts) == (2 if managed_billing else 1)
            and rt_mount.get('Type') == 'bind' and rt_mount.get('RW') is True
            and rt_mount.get('Source') == str(runtime.resolve())
        )
        if managed_billing:
            bk_mount = by_dest.get('/run/personal-agent/billing.key') or {}
            expected_mounts_ok = expected_mounts_ok and (
                bk_mount.get('Type') == 'bind' and bk_mount.get('RW') is False
                and bk_mount.get('Source') == str((runtime / 'billing.key').resolve())
            )
    if not (
        (info.get('State') or {}).get('Running') is True
        and labels.get('pa.managed_by') == 'pa-tenants' and labels.get('pa.tenant_id') == tid
        and labels.get('pa.tenant_role') in (None, '', 'backend')
        and labels.get('com.docker.compose.project') == DEFAULT_TENANTS_PROJECT
        and config.get('User') == f"{entry['uid']}:{entry['gid']}" and config.get('Image') == entry['image']
        and host.get('ReadonlyRootfs') is True and host.get('Privileged') is False
        and 'ALL' in (host.get('CapDrop') or ()) and not host.get('CapAdd')
        and any(opt in ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')
                for opt in (host.get('SecurityOpt') or ()))
        and not host.get('PortBindings') and not host.get('PublishAllPorts')
        and expected_mounts_ok
        and set(nets) == {network} and tenant_service_name(tid) in (nets[network].get('Aliases') or ())
    ):
        raise TenantError(f'运行中的租户容器与登记的隔离配置不符：{name}')
    if require_cid and not HEX64_RE.fullmatch(cid):
        raise TenantError(f'运行中的租户容器缺少有效的不可变容器 ID：{name}')

    bridge = _inspect_resource('network', network, docker_bin=docker_bin) or {}
    allowed_members = {name, gateway_name, BILLING_CONTAINER_NAME} if managed_billing else {name, gateway_name}
    members = _verify_managed_network(
        bridge, network_name=network, logical_key='net_' + tid.replace('-', '_'),
        expected_labels={'pa.managed_by': 'pa-tenants', 'pa.tenant_network': 'true', 'pa.tenant_id': tid},
        expected_subnet=tenant_subnet(entry['subnet_index']), allowed_members=allowed_members,
        expected_id=expected_network_id,
    )
    if name not in members or nets[network].get('NetworkID') != bridge['Id']:
        raise TenantError(f'运行中的租户网桥与登记的隔离配置不符：{network}')
    return cid if HEX64_RE.fullmatch(cid) else name


BILLING_HEALTH_PROBE = '/app/ops/billing_health.sh'


def _billing_health_cmd(pay_host: str | None = None, *, role: str = 'billing') -> list[str]:
    """Build shared lightweight curl+jq probe command for standalone billing-gateway or pay-portal."""
    if role == 'portal':
        return [BILLING_HEALTH_PROBE, '--role', 'portal', str(pay_host or '127.0.0.1'), str(BILLING_PAY_PORT)]
    if role == 'legacy':
        if pay_host:
            return [BILLING_HEALTH_PROBE, str(pay_host), str(BILLING_PAY_PORT)]
        return [BILLING_HEALTH_PROBE]
    return [BILLING_HEALTH_PROBE, '--role', 'billing', '8790']


def _pay_portal_health_cmd(pay_host: str) -> list[str]:
    return _billing_health_cmd(pay_host, role='portal')


def _billing_healthcheck(pay_host: str | None = None) -> dict[str, Any]:
    return {
        'test': ['CMD', *_billing_health_cmd(None, role='billing')], 'interval': '30s',
        'timeout': '10s', 'start_period': '20s', 'retries': 3,
    }


def _pay_portal_healthcheck(pay_host: str) -> dict[str, Any]:
    return {
        'test': ['CMD', *_pay_portal_health_cmd(pay_host)], 'interval': '30s',
        'timeout': '10s', 'start_period': '20s', 'retries': 3,
    }


def _verify_billing_image_has_health_probe(
    image: str,
    *,
    user: str,
    require_role_mode: bool = True,
    docker_bin: str = 'docker',
) -> None:
    """Pre-check that the selected image includes the lightweight probe + curl + jq (+ role mode) BEFORE replacing container."""
    role_check = f' && {BILLING_HEALTH_PROBE} --supports-role' if require_role_mode else ''
    try:
        proc = _run_cmd(
            _docker_cmd(docker_bin) + [
                'run', '--rm', '--pull=never',
                '--network=none', '--read-only', '--user', user,
                '--cap-drop=ALL', '--security-opt', 'no-new-privileges:true',
                '--entrypoint', 'sh', image, '-c',
                f'test -f {BILLING_HEALTH_PROBE} && test -x {BILLING_HEALTH_PROBE} && sh -n {BILLING_HEALTH_PROBE} '
                f'&& curl -q --version >/dev/null && jq -ne true >/dev/null{role_check}',
            ],
            check=False,
            timeout=15.0,
        )
    except subprocess.TimeoutExpired:
        raise TenantError(f'计费/支付镜像 {image} 健康探针预检超时，未替换运行中容器') from None
    if proc.returncode != 0:
        raise TenantError(
            f'选中的计费/支付镜像 {image} 缺少支持分角色模式的 {BILLING_HEALTH_PROBE} 或 curl/jq 依赖；'
            '请先重建并更新镜像后再 apply（未替换当前容器）'
        )


def _wait_billing_gateway_health(
    container_ref: str,
    *,
    pay_host: str | None = None,
    docker_bin: str = 'docker',
    timeout_s: float = 35.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    probe_cmd = _billing_health_cmd(None, role='billing')
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            proc = _run_cmd(
                _docker_cmd(docker_bin) + ['exec', container_ref, *probe_cmd],
                check=False,
                timeout=min(10.0, remaining),
            )
            if proc.returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(max(0.0, min(0.5, deadline - time.monotonic())))
    raise TenantError(f'计费限额网关 {container_ref} 在 {timeout_s:.0f}s 内未通过 /health 就绪检查')


def _wait_pay_portal_health(
    container_ref: str,
    *,
    pay_host: str,
    docker_bin: str = 'docker',
    timeout_s: float = 35.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    probe_cmd = _pay_portal_health_cmd(pay_host)
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            proc = _run_cmd(
                _docker_cmd(docker_bin) + ['exec', container_ref, *probe_cmd],
                check=False,
                timeout=min(10.0, remaining),
            )
            if proc.returncode == 0:
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(max(0.0, min(0.5, deadline - time.monotonic())))
    raise TenantError(f'公网支付门户 {container_ref} 在 {timeout_s:.0f}s 内未通过 /health 就绪检查')


def _billing_serve_command(pay_subnet: str | None = None) -> list[str]:
    """Internal-only billing gateway command (:8790, isolated RO upstream dir, NEVER exposes /pay)."""
    return [
        'python', '-m', 'server.billing_gateway',
        '--billing-dir', '/data/billing',
        '--upstream-dir', BILLING_UPSTREAM_MOUNT,
        'serve', '--host', '0.0.0.0', '--port', '8790',
    ]


def _pay_portal_serve_command(pay_subnet: str) -> list[str]:
    """Public self-service payment portal command (:8791 only, ZERO upstream master key access)."""
    return [
        'python', '-m', 'server.billing_gateway',
        '--billing-dir', '/data/billing',
        'serve-pay-portal',
        '--host', _pay_portal_ingress_ip_from_subnet(pay_subnet),
        '--port', str(BILLING_PAY_PORT),
        '--trusted-cidr', _validate_pay_ingress_subnet(pay_subnet),
    ]


def _verify_pay_ingress_bridge(
    bridge: dict[str, Any],
    subnet: str,
    gateway_name: str,
    *,
    allow_legacy_billing: bool = False,
    expected_id: str | None = None,
) -> set[str]:
    allowed_names = {PAY_PORTAL_CONTAINER_NAME, gateway_name}
    if allow_legacy_billing:
        allowed_names.add(BILLING_CONTAINER_NAME)
    return _verify_managed_network(
        bridge,
        network_name=BILLING_INGRESS_NETWORK_NAME,
        logical_key='billing_ingress',
        expected_labels={
            'pa.managed_by': 'pa-tenants',
            'pa.tenant_network': 'true',
            'pa.tenant_role': 'billing-ingress',
        },
        expected_subnet=subnet,
        allowed_members=allowed_names,
        expected_id=expected_id,
    )


def _billing_container_matches(
    info: dict[str, Any], bdir: Path, upstream_dir: Path | None, *, uid: int, gid: int, image: str,
) -> bool:
    """Common isolation floor for both Compose reuse and CLI execution."""
    config = info.get('Config') or {}
    labels = config.get('Labels') or {}
    host = info.get('HostConfig') or {}
    mounts = [m for m in info.get('Mounts', ()) if (m.get('Type'), m.get('Destination')) != ('tmpfs', '/tmp')]
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}
    cid = str(info.get('Id') or '')
    eff_up_dir = (upstream_dir or (bdir.parent / 'billing-private')).resolve()
    by_dest = {m.get('Destination'): m for m in mounts}
    b_mount = by_dest.get('/data/billing') or {}
    u_mount = by_dest.get(BILLING_UPSTREAM_MOUNT) or {}
    mounts_ok = (
        len(mounts) == 2
        and b_mount.get('Type') == 'bind' and b_mount.get('RW') is True
        and b_mount.get('Source') == str(bdir.resolve())
        and u_mount.get('Type') == 'bind' and u_mount.get('RW') is False
        and u_mount.get('Source') == str(eff_up_dir)
    )
    return (
        HEX64_RE.fullmatch(cid)
        and (info.get('State') or {}).get('Running') is True
        and labels.get('pa.managed_by') == 'pa-tenants'
        and labels.get('pa.tenant_role') == 'billing'
        and labels.get('com.docker.compose.project') == DEFAULT_TENANTS_PROJECT
        and config.get('User') == f'{uid}:{gid}'
        and config.get('Image') == image
        and host.get('ReadonlyRootfs') is True and host.get('Privileged') is False
        and 'ALL' in (host.get('CapDrop') or ()) and not host.get('CapAdd')
        and any(opt in ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')
                for opt in (host.get('SecurityOpt') or ()))
        and not host.get('PortBindings') and not host.get('PublishAllPorts')
        and mounts_ok
        and BILLING_EGRESS_NETWORK_NAME in nets
        and all(n == BILLING_EGRESS_NETWORK_NAME or (
            n.startswith('pa-tenant-net-') and TENANT_ID_RE.fullmatch(n.removeprefix('pa-tenant-net-'))
            and n.removeprefix('pa-tenant-net-') not in RESERVED_TENANT_IDS
        ) for n in nets)
        and config.get('Cmd') == _billing_serve_command()
    )


def _verify_billing_gateway_isolation(
    billing_cfg: dict[str, Any],
    bdir: Path,
    *,
    managed_tenant_ids: list[str],
    upstream_dir: Path | None = None,
    pay_enabled: bool = False,
    docker_bin: str,
) -> str:
    info = _inspect_resource('container', BILLING_CONTAINER_NAME, docker_bin=docker_bin) or {}
    labels = (info.get('Config') or {}).get('Labels') or {}
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}
    expected_nets = {BILLING_EGRESS_NETWORK_NAME} | {tenant_network_name(tid) for tid in managed_tenant_ids}
    if not (
        _billing_container_matches(info, bdir, upstream_dir, uid=billing_cfg['uid'], gid=billing_cfg['gid'],
                                   image=billing_cfg['image'])
        and labels.get('pa.billing_revision') == str(billing_cfg['revision'])
        and labels.get('pa.billing_config_digest') == _billing_config_digest(billing_cfg, managed_tenant_ids)
        and set(nets) == expected_nets
    ):
        raise TenantError(f'运行中的计费限额网关与登记的隔离配置不符：{BILLING_CONTAINER_NAME}')
    return info['Id']


def _verify_pay_portal_isolation(
    billing_cfg: dict[str, Any],
    bdir: Path,
    *,
    docker_bin: str,
) -> str:
    """Verify standalone pa-pay-portal has ZERO upstream.json mount, ZERO tenant networks, and exact IPv4 ingress."""
    info = _inspect_resource('container', PAY_PORTAL_CONTAINER_NAME, docker_bin=docker_bin) or {}
    config = info.get('Config') or {}
    labels = config.get('Labels') or {}
    host = info.get('HostConfig') or {}
    mounts = [m for m in info.get('Mounts', ()) if (m.get('Type'), m.get('Destination')) != ('tmpfs', '/tmp')]
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}
    cid = str(info.get('Id') or '')
    ingress_subnet = billing_cfg.get('pay_ingress_subnet') or DEFAULT_BILLING_INGRESS_SUBNET
    expected_ip = _pay_portal_ingress_ip_from_subnet(ingress_subnet)
    ingress_net = nets.get(BILLING_INGRESS_NETWORK_NAME) or {}
    expected_nets = {BILLING_EGRESS_NETWORK_NAME, BILLING_INGRESS_NETWORK_NAME}
    expected_image = _effective_portal_image(billing_cfg)
    if not (
        HEX64_RE.fullmatch(cid)
        and (info.get('State') or {}).get('Running') is True
        and labels.get('pa.managed_by') == 'pa-tenants'
        and labels.get('pa.tenant_role') == 'pay-portal'
        and labels.get('com.docker.compose.project') == DEFAULT_TENANTS_PROJECT
        and config.get('User') == f"{billing_cfg['uid']}:{billing_cfg['gid']}"
        and labels.get('pa.pay_revision') == str(billing_cfg.get('pay_revision') or 0)
        and labels.get('pa.pay_portal_config_digest') == _pay_portal_config_digest(billing_cfg)
        and config.get('Image') == expected_image
        and host.get('ReadonlyRootfs') is True and host.get('Privileged') is False
        and 'ALL' in (host.get('CapDrop') or ()) and not host.get('CapAdd')
        and any(opt in ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')
                for opt in (host.get('SecurityOpt') or ()))
        and not host.get('PortBindings') and not host.get('PublishAllPorts')
        and len(mounts) == 1
        and mounts[0].get('Type') == 'bind' and mounts[0].get('RW') is True
        and mounts[0].get('Destination') == '/data/billing'
        and mounts[0].get('Source') == str(bdir.resolve())
        and set(nets) == expected_nets
        and ingress_net.get('IPAddress') == expected_ip
        and not ingress_net.get('GlobalIPv6Address')
        and BILLING_PAY_ALIAS in (ingress_net.get('Aliases') or ())
        and config.get('Cmd') == _pay_portal_serve_command(ingress_subnet)
    ):
        raise TenantError(f'运行中的公网支付门户与登记的隔离配置不符：{PAY_PORTAL_CONTAINER_NAME}')
    return cid


def _ensure_private_upstream_locked(root: Path, bcfg: dict[str, Any]) -> Path:
    """Stage and verify the private copy without invalidating a live legacy gateway."""
    pdir = ensure_private_dir(billing_private_dir(root), '计费网关私有上游目录', mode=0o700)
    uid, gid = int(bcfg['uid']), int(bcfg['gid'])
    if os.geteuid() == 0:
        os.chown(pdir, uid, gid)
    legacy = billing_state_dir(root) / 'upstream.json'
    private = pdir / 'upstream.json'
    if not os.path.lexists(private):
        if not os.path.lexists(legacy):
            raise TenantError(f'计费网关缺少上游配置文件：{private}（请先执行 billing init）')
        raw = read_regular_file_bounded(legacy, max_bytes=64 * 1024, label='billing/upstream.json', mode=0o600)
        atomic_write_private(private, raw, mode=0o600)
    _verify_upstream_copies(legacy, private)
    return private


def _verify_upstream_copies(legacy: Path, private: Path) -> bytes:
    raw = read_regular_file_bounded(private, max_bytes=64 * 1024, label='billing-private/upstream.json', mode=0o600)
    if os.path.lexists(legacy):
        old = read_regular_file_bounded(legacy, max_bytes=64 * 1024, label='billing/upstream.json', mode=0o600)
        if old != raw:
            raise TenantError('billing/upstream.json 与 billing-private/upstream.json 内容冲突，拒绝自动覆盖')
    doc = parse_strict_json(raw, 'billing-private/upstream.json')
    if (not isinstance(doc, dict) or doc.get('version') != 1
            or any(not isinstance(doc.get(k), str) or not doc[k].strip() for k in ('base_url', 'model', 'api_key'))):
        raise TenantError('billing-private/upstream.json 上游配置无效')
    return raw


def _retire_legacy_upstream_locked(root: Path) -> None:
    legacy = billing_state_dir(root) / 'upstream.json'
    _verify_upstream_copies(legacy, billing_private_dir(root) / 'upstream.json')
    if os.path.lexists(legacy):
        legacy.unlink()
        _fsync_dir(legacy.parent)


def _find_verified_billing_gateway_cid(
    bdir: Path,
    *,
    upstream_dir: Path | None,
    uid: int,
    gid: int,
    image: str,
    docker_bin: str = 'docker',
) -> str | None:
    """Inspect pa-billing-gateway and return its full immutable CID ONLY if identity, image, user, mounts & nets match."""
    try:
        info = _inspect_resource('container', BILLING_CONTAINER_NAME, docker_bin=docker_bin)
    except (TenantError, OSError, subprocess.TimeoutExpired):
        return None
    if upstream_dir is None or not upstream_dir.is_dir() or upstream_dir.is_symlink():
        return None
    if not info or not _billing_container_matches(info, bdir, upstream_dir, uid=uid, gid=gid, image=image):
        return None
    return info['Id']


def _run_billing_cli(
    bdir: Path,
    cli_args: list[str],
    *,
    uid: int,
    gid: int,
    image: str,
    input_text: str | None = None,
    offline: bool = False,
    docker_bin: str = 'docker',
    network: str = 'none',
    timeout: float = 45.0,
    upstream_dir: Path | None = None,
    upstream_rw: bool = False,
    allow_exec: bool = True,
) -> dict[str, Any]:
    """Execute `server/billing_gateway.py` without importing `server/` or creating root-owned SQLite WAL sidecars.

    Prefers `docker exec -i <verified_CID>` against the running internal `pa-billing-gateway` container for
    high-frequency ledger commands (eliminating idle `docker run --rm` churn), falling back to a hardened
    ephemeral `docker run` ONLY when no verified gateway container is running or when explicit network/RW-upstream
    mounting is needed. NEVER retries an uncertain/failed exec via `docker run` (prevents double-write races).
    """
    eff_upstream_dir = upstream_dir if upstream_dir is not None else (bdir.parent / 'billing-private')
    has_upstream_dir = eff_upstream_dir.is_dir() and not eff_upstream_dir.is_symlink()

    if offline:
        identity: dict[str, Any] = {}
        if os.geteuid() == 0:
            identity = {'user': uid, 'group': gid, 'extra_groups': []}
        cmd_off = [
            sys.executable, '-I', str(REPO_ROOT / 'server' / 'billing_gateway.py'),
            '--billing-dir', str(bdir.resolve()),
        ]
        if has_upstream_dir or upstream_rw:
            cmd_off.extend(['--upstream-dir', str(eff_upstream_dir.resolve())])
        cmd_off.extend(cli_args)
        try:
            proc = subprocess.run(
                cmd_off,
                cwd=str(REPO_ROOT),
                env={'PATH': os.defpath, 'PYTHONIOENCODING': 'utf-8'},
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                **identity,
            )
        except subprocess.TimeoutExpired:
            raise TenantError('计费命令执行超时') from None
        if proc.returncode != 0:
            safe_detail = _redact_review_tokens((proc.stderr or proc.stdout).strip())[:300]
            raise TenantError(f'计费命令执行失败（exit={proc.returncode}）：{safe_detail}')
        return parse_strict_json(proc.stdout.encode('utf-8'), 'billing_gateway 输出')

    subcmd = cli_args[0] if cli_args else ''
    can_exec = (
        allow_exec
        and network == 'none'
        and not upstream_rw
        and subcmd not in ('init-upstream',)
    )
    gateway_cid = (
        _find_verified_billing_gateway_cid(
            bdir,
            upstream_dir=eff_upstream_dir if has_upstream_dir else None,
            uid=uid,
            gid=gid,
            image=image,
            docker_bin=docker_bin,
        )
        if can_exec
        else None
    )

    if gateway_cid is not None:
        exec_cmd = _docker_cmd(docker_bin) + [
            'exec', '-i', gateway_cid,
            'python', '-m', 'server.billing_gateway',
            '--billing-dir', '/data/billing',
        ]
        if has_upstream_dir:
            exec_cmd.extend(['--upstream-dir', BILLING_UPSTREAM_MOUNT])
        exec_cmd.extend(cli_args)
        # Once exec is dispatched, NEVER blindly replay via `docker run` on timeout/error!
        try:
            proc = _run_cmd(exec_cmd, check=False, input_text=input_text, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise TenantError('计费命令执行超时（exec 结果不确定，未重复提交）') from None
        if proc.returncode != 0:
            raise TenantError(f'计费命令执行失败（exit={proc.returncode}）')
        return parse_strict_json(proc.stdout.encode('utf-8'), 'billing_gateway 输出')

    cmd = _docker_cmd(docker_bin) + [
        'run', '--rm', '-i', '--pull=never',
        f'--network={network}',
        '--read-only',
        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777',
        '--cap-drop=ALL',
        '--security-opt', 'no-new-privileges:true',
        '--user', f'{uid}:{gid}',
        '-v', f'{str(bdir.resolve())}:/data/billing',
    ]
    if has_upstream_dir or upstream_rw:
        mount_spec = f'{str(eff_upstream_dir.resolve())}:{BILLING_UPSTREAM_MOUNT}' + ('' if upstream_rw else ':ro')
        cmd.extend(['-v', mount_spec])
    cmd.extend([
        image,
        'python', '-m', 'server.billing_gateway',
        '--billing-dir', '/data/billing',
    ])
    if has_upstream_dir or upstream_rw:
        cmd.extend(['--upstream-dir', BILLING_UPSTREAM_MOUNT])
    cmd.extend(cli_args)
    try:
        proc = _run_cmd(cmd, check=False, input_text=input_text, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise TenantError('计费命令执行超时') from None
    if proc.returncode != 0:
        raise TenantError(f'计费命令执行失败（exit={proc.returncode}）')
    return parse_strict_json(proc.stdout.encode('utf-8'), 'billing_gateway 输出')


def billing_init(
    tenants_root: Path,
    *,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    from_owner_model: bool = False,
    owner_state_dir: Path | None = None,
    currency: str = 'CNY',
    input_price: float = 2.0,
    output_price: float = 3.0,
    image: str = DEFAULT_BACKEND_IMAGE,
    uid: int | None = None,
    gid: int | None = None,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Initialize or update the central managed billing gateway upstream config (stored in portal-inaccessible billing-private/)."""
    validate_roots_disjoint(tenants_root, owner_state_dir=owner_state_dir, https_data_dir=DEFAULT_HTTPS_DATA_DIR)
    if from_owner_model:
        owner_rt = _resolve_owner_runtime_dir(owner_state_dir or DEFAULT_HTTPS_DATA_DIR)
        if owner_rt is None or not (owner_rt / 'model.json').is_file():
            raise TenantError('找不到主实例 runtime/model.json，请指定 --owner-state-dir 或显式传入 --base-url/--model/--api-key-stdin')
        raw_m = read_regular_file_bounded(owner_rt / 'model.json', max_bytes=64 * 1024, label='主实例 model.json')
        mdoc = parse_strict_json(raw_m, '主实例 model.json')
        base_url = str(mdoc.get('base_url') or '').strip()
        model = str(mdoc.get('model') or '').strip()
        api_key = str(mdoc.get('api_key') or '').strip()
    if not base_url or not model or not api_key:
        raise TenantError('请提供 --from-owner-model 或完整的 --base-url、--model 及 --api-key-stdin / --api-key-file')
    canon_base = validate_tenant_model_url(base_url)
    eff_key = api_key.strip()
    if not eff_key or not eff_key.isascii() or any(c in eff_key for c in '\r\n\t '):
        raise TenantError('上游 API Key 必须为非空、无空白的 ASCII 字符串')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        previous = reg.get('billing') or {}
        eff_uid, eff_gid = _runtime_identity(uid if uid is not None else previous.get('uid'),
                                             gid if gid is not None else previous.get('gid'))
        if previous.get('enabled') and (eff_uid, eff_gid) != (previous['uid'], previous['gid']):
            raise TenantError('已有计费账本不允许在线更改 UID/GID，请单独安排离线迁移')
        pinned = _resolve_pinned_image(image, docker_bin=docker_bin, offline=offline)
        bdir = ensure_private_dir(billing_state_dir(root), '计费网关状态目录', mode=0o700)
        pdir = ensure_private_dir(billing_private_dir(root), '计费网关私有上游目录', mode=0o700)
        if os.geteuid() == 0:
            os.chown(bdir, eff_uid, eff_gid)
            os.chown(pdir, eff_uid, eff_gid)
        res = _run_billing_cli(
            bdir,
            [
                'init-upstream',
                '--base-url', canon_base,
                '--model', model.strip(),
                '--currency', str(currency).strip().upper(),
                '--input-price', str(input_price),
                '--output-price', str(output_price),
            ],
            uid=eff_uid, gid=eff_gid, image=pinned,
            input_text=eff_key + '\n',
            offline=offline, docker_bin=docker_bin,
            upstream_dir=pdir, upstream_rw=True, allow_exec=False,
        )
        # Remove any stale legacy upstream.json in billing/ so pa-pay-portal can never see master keys.
        legacy_up = bdir / 'upstream.json'
        if os.path.lexists(legacy_up) and not legacy_up.is_symlink():
            legacy_up.unlink()
            _fsync_dir(bdir)
        prev_rev = int((reg.get('billing') or {}).get('revision') or 0)
        reg['billing'] = {
            **previous,
            'enabled': True,
            'image': pinned,
            'previous_image': previous.get('image', '') if previous.get('image') and previous.get('image') != pinned else previous.get('previous_image', ''),
            'portal_image': (_effective_portal_image(previous) if previous.get('pay_enabled')
                             else previous.get('portal_image') or pinned),
            'uid': eff_uid,
            'gid': eff_gid,
            'model': model.strip(),
            'currency': str(currency).strip().upper(),
            'revision': prev_rev + 1,
        }
        save_registry(root, reg)
        return {
            'ok': True,
            'billing_dir': str(bdir),
            'upstream_dir': str(pdir),
            'image': pinned,
            'upstream': res,
            'apply_required': True,
        }


def billing_upgrade(
    tenants_root: Path,
    *,
    image: str = DEFAULT_BACKEND_IMAGE,
    rollback: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Upgrade or roll back ONLY pa-billing-gateway image without modifying upstream.json, model, prices, or portal."""
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = dict(_require_billing_cfg(reg))
        current = bcfg['image']
        if rollback:
            target = str(bcfg.get('previous_image') or '')
            if not target:
                raise TenantError('计费网关没有可回滚的上一版本镜像记录')
        else:
            target = _resolve_pinned_image(image, docker_bin=docker_bin, offline=offline)
        if target == current:
            return {'ok': True, 'service': BILLING_SERVICE_NAME, 'image': current, 'changed': False, 'apply_required': False}
        # Materialize the legacy effective portal image BEFORE changing billing image so portal upgrades & rollbacks stay independent.
        if bcfg.get('pay_enabled') and not bcfg.get('portal_image'):
            bcfg['portal_image'] = current
        bcfg['previous_image'] = current
        bcfg['image'] = target
        reg['billing'] = bcfg
        save_registry(root, reg)
        return {
            'ok': True,
            'service': BILLING_SERVICE_NAME,
            'previous_image': current,
            'image': target,
            'changed': True,
            'rollback': rollback,
            'apply_required': True,
        }


def pay_upgrade(
    tenants_root: Path,
    *,
    image: str = DEFAULT_BACKEND_IMAGE,
    rollback: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Upgrade or roll back ONLY pa-pay-portal image independently of pa-billing-gateway."""
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = dict(_require_billing_cfg(reg))
        current = _effective_portal_image(bcfg)
        if rollback:
            target = str(bcfg.get('portal_previous_image') or '')
            if not target:
                raise TenantError('支付门户没有可回滚的上一版本镜像记录')
        else:
            target = _resolve_pinned_image(image, docker_bin=docker_bin, offline=offline)
        if target == current:
            if not bcfg.get('portal_image'):
                bcfg['portal_image'] = current
                reg['billing'] = bcfg
                save_registry(root, reg)
            return {'ok': True, 'service': PAY_PORTAL_SERVICE_NAME, 'image': current, 'changed': False, 'apply_required': False}
        bcfg['portal_previous_image'] = current
        bcfg['portal_image'] = target
        reg['billing'] = bcfg
        save_registry(root, reg)
        return {
            'ok': True,
            'service': PAY_PORTAL_SERVICE_NAME,
            'previous_image': current,
            'image': target,
            'changed': True,
            'rollback': rollback,
            'apply_required': True,
        }


def billing_backup(
    tenants_root: Path,
    dest_dir: Path,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Create a consistent SQLite online-backup snapshot of billing.sqlite3, billing configs, upstream.json, registry & applied."""
    dest_raw = Path(dest_dir).expanduser()
    _check_no_symlink_components(dest_raw, '计费备份目标目录')
    if os.path.lexists(dest_raw):
        raise TenantError(f'计费备份目标目录已存在，拒绝覆盖：{dest_raw}')
    with tenants_lock(tenants_root) as root:
        if _paths_overlap(root, dest_raw):
            raise TenantError('计费备份目标目录不得与 --tenants-dir 重叠')
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        bdir = billing_state_dir(root)
        db_src = bdir / 'billing.sqlite3'
        if db_src.is_symlink() or not db_src.is_file():
            raise TenantError(f'计费账本不存在：{db_src}')
        stage = Path(tempfile.mkdtemp(prefix='.billing-backup-', dir=str(dest_raw.parent)))
        os.chmod(stage, 0o700)
        try:
            b_dst = stage / 'billing'
            p_dst = stage / 'billing-private'
            b_dst.mkdir(mode=0o700)
            p_dst.mkdir(mode=0o700)
            # Online SQLite backup API preserves full WAL consistency without copying raw -wal/-shm.
            db_dst = b_dst / 'billing.sqlite3'
            with closing(sqlite3.connect(str(db_src), timeout=15.0)) as src_conn:
                with closing(sqlite3.connect(str(db_dst))) as dst_conn:
                    src_conn.backup(dst_conn)
                    dst_conn.commit()
            os.chmod(db_dst, 0o600)
            # Verify integrity & collect non-secret accounting summary.
            with closing(sqlite3.connect(db_dst.resolve().as_uri() + '?mode=ro', uri=True)) as vconn:
                ic = vconn.execute('PRAGMA integrity_check').fetchone()
                if not ic or ic[0] != 'ok':
                    raise TenantError(f'计费账本备份完整性校验失败：{ic}')
                acct_cnt = vconn.execute('SELECT COUNT(*) FROM billing_accounts').fetchone()[0]
                bal_sum = vconn.execute('SELECT COALESCE(SUM(balance_microcredits), 0) FROM billing_accounts').fetchone()[0]
                order_cnt = vconn.execute('SELECT COUNT(*) FROM payment_orders').fetchone()[0]
                usage_cnt = vconn.execute('SELECT COUNT(*) FROM usage_events').fetchone()[0]

            copied: list[str] = ['billing/billing.sqlite3']
            for fname, limit in (
                ('alipay.json', 256 * 1024),
                ('plans.json', 128 * 1024),
                ('capacity.json', 64 * 1024),
                ('claim_seal.key', 4096),
            ):
                src = bdir / fname
                if bcfg.get('pay_enabled') and fname != 'capacity.json' and not os.path.lexists(src):
                    raise TenantError(f'自助支付缺少必要备份文件：{fname}')
                if os.path.lexists(src):
                    raw = read_regular_file_bounded(src, max_bytes=limit, label=fname, mode=0o600)
                    atomic_write_private(b_dst / fname, raw, mode=0o600)
                    copied.append(f'billing/{fname}')

            # Capture upstream.json from billing-private/ (or legacy billing/ if pre-migration).
            prv_up = billing_private_dir(root) / 'upstream.json'
            leg_up = bdir / 'upstream.json'
            if not os.path.lexists(prv_up) and not os.path.lexists(leg_up):
                raise TenantError('计费备份缺少 upstream.json')
            raw_up = _verify_upstream_copies(leg_up, prv_up if os.path.lexists(prv_up) else leg_up)
            atomic_write_private(p_dst / 'upstream.json', raw_up, mode=0o600)
            copied.append('billing-private/upstream.json')

            for meta_name in ('registry.json', 'applied.json'):
                msrc = root / meta_name
                if os.path.lexists(msrc):
                    mraw = read_regular_file_bounded(msrc, max_bytes=512 * 1024, label=meta_name)
                    atomic_write_private(stage / meta_name, mraw, mode=0o600)
                    copied.append(meta_name)

            manifest = {
                'version': 1,
                'created_at': utc_now_iso(),
                'billing_image': bcfg.get('image', ''),
                'portal_image': _effective_portal_image(bcfg),
                'pay_mode': bcfg.get('pay_mode', ''),
                'model': bcfg.get('model', ''),
                'integrity_check': 'ok',
                'accounts_count': int(acct_cnt),
                'total_balance_microcredits': int(bal_sum),
                'orders_count': int(order_cnt),
                'usage_events_count': int(usage_cnt),
                'files': sorted(copied),
            }
            atomic_write_private(stage / 'manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', mode=0o600)
            os.rename(stage, dest_raw)
            _fsync_dir(dest_raw.parent)
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
        return {'ok': True, 'backup_dir': str(dest_raw.resolve()), 'manifest': manifest}


def _require_billing_cfg(reg: dict[str, Any]) -> dict[str, Any]:
    cfg = reg.get('billing') or {}
    if not cfg.get('enabled'):
        raise TenantError('尚未初始化托管计费网关，请先执行 billing init')
    return cfg


def billing_enable(
    tenants_root: Path,
    tenant_id: str,
    *,
    amount: float = 0.0,
    amount_microcredits: int | None = None,
    tokens: int | None = None,
    daily_tokens: int | None = None,
    rpm: int = 20,
    days: int | None = None,
    input_price: float | None = None,
    output_price: float | None = None,
    note: str = '开户初始化',
    grant_order_id: str | None = None,
    keep_existing_key: bool = False,
    owner_state_dir: Path | None = None,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Switch a tenant to managed billing mode, issuing a revocable per-tenant virtual key (never master key)."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)

        bk_path = ctrl_dir / 'billing.key'
        reuse_key = bool(keep_existing_key and os.path.lexists(bk_path))
        vkey = ''
        forbidden_tokens, forbidden_hashes, _ = _collect_all_forbidden_credentials(
            root, reg, target_tenant=tid, replacing_file=None if reuse_key else 'billing.key',
            owner_state_dir=owner_state_dir,
        )
        if not reuse_key:
            if os.path.lexists(bk_path):
                old_k = read_strict_token_file(bk_path, f'{tid}/billing.key', mode=0o600)
                entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {sha256_text(old_k)})
                forbidden_tokens.add(old_k)
                forbidden_hashes.add(sha256_text(old_k))

            vkey = _generate_unique_token(forbidden_tokens, forbidden_hashes, prefix='pa-vk-')

        args = ['upsert-account', tid, '--currency', bcfg['currency'], '--rpm', str(rpm), '--note', note]
        if entry.get('instance_id'):
            args.extend(['--instance-id', entry['instance_id']])
        if grant_order_id:
            args.extend(['--grant-order-id', grant_order_id])
        if reuse_key:
            args.append('--keep-existing-key')
        if amount_microcredits is not None:
            args.extend(['--amount-microcredits', str(int(amount_microcredits))])
        else:
            args.extend(['--amount', str(amount)])
        if tokens is not None:
            args.extend(['--tokens', str(tokens)])
        if daily_tokens is not None:
            args.extend(['--daily-tokens', str(daily_tokens)])
        if days is not None:
            exp = (datetime.now(timezone.utc) + timedelta(days=int(days))).isoformat(timespec='seconds')
            args.extend(['--expires-at', exp])
        if input_price is not None:
            args.extend(['--input-price', str(input_price)])
        if output_price is not None:
            args.extend(['--output-price', str(output_price)])

        acct = _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            input_text=None if reuse_key else (vkey + '\n'),
            offline=offline, docker_bin=docker_bin,
        )
        if not reuse_key:
            atomic_write_private(bk_path, vkey + '\n', mode=0o600)
            if os.geteuid() == 0:
                os.chown(bk_path, entry['uid'], entry['gid'])
        entry['billing_mode'] = 'managed'
        entry['billing_revision'] = int(entry.get('billing_revision') or 0) + (0 if reuse_key else 1)
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {'ok': True, 'tenant_id': tid, 'billing_mode': 'managed', 'account': acct, 'apply_required': True}


def billing_disable(
    tenants_root: Path,
    tenant_id: str,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        bk_path = ctrl_dir / 'billing.key'
        _billing_lifecycle(root, reg, tid, 'retire-account', offline=offline, docker_bin=docker_bin)
        if os.path.lexists(bk_path):
            old_k = read_strict_token_file(bk_path, f'{tid}/billing.key', mode=0o600)
            entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {sha256_text(old_k)})
            bk_path.unlink()
            _fsync_dir(ctrl_dir)
        entry['billing_mode'] = 'byok'
        entry['billing_revision'] = int(entry.get('billing_revision') or 0) + 1
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {'ok': True, 'tenant_id': tid, 'billing_mode': 'byok', 'apply_required': True}


def billing_topup(
    tenants_root: Path,
    tenant_id: str,
    *,
    amount: float = 0.0,
    tokens: int = 0,
    days: int | None = None,
    note: str = '',
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        args = ['topup', tid, '--amount', str(amount), '--tokens', str(tokens), '--note', note]
        if days is not None:
            args.extend(['--days', str(days)])
        acct = _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )
        return {'ok': True, 'tenant_id': tid, 'account': acct, 'apply_required': False}


def billing_set_plan(
    tenants_root: Path,
    tenant_id: str,
    *,
    daily_tokens: int | None = None,
    clear_daily_limit: bool = False,
    rpm: int | None = None,
    expires_at: str | None = None,
    clear_expires: bool = False,
    input_price: float | None = None,
    output_price: float | None = None,
    clear_token_quota: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        args = ['set-plan', tid]
        if daily_tokens is not None:
            args.extend(['--daily-tokens', str(daily_tokens)])
        if clear_daily_limit:
            args.append('--clear-daily-limit')
        if rpm is not None:
            args.extend(['--rpm', str(rpm)])
        if expires_at is not None:
            args.extend(['--expires-at', expires_at])
        if clear_expires:
            args.append('--clear-expires')
        if input_price is not None:
            args.extend(['--input-price', str(input_price)])
        if output_price is not None:
            args.extend(['--output-price', str(output_price)])
        if clear_token_quota:
            args.append('--clear-token-quota')
        acct = _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )
        return {'ok': True, 'tenant_id': tid, 'account': acct, 'apply_required': False}


def billing_set_status(
    tenants_root: Path,
    tenant_id: str,
    action: str,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    if action not in ('freeze', 'unfreeze'):
        raise TenantError(f'不支持的计费状态动作：{action!r}')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        acct = _run_billing_cli(
            billing_state_dir(root), [action, tid],
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )
        return {'ok': True, 'tenant_id': tid, 'account': acct, 'apply_required': False}


def billing_rotate_key(
    tenants_root: Path,
    tenant_id: str,
    *,
    owner_state_dir: Path | None = None,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        if entry.get('billing_mode') != 'managed':
            raise TenantError(f'租户 {tid} 未启用托管计费')
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        forbidden_tokens, forbidden_hashes, _ = _collect_all_forbidden_credentials(
            root, reg, target_tenant=tid, replacing_file='billing.key', owner_state_dir=owner_state_dir,
        )
        bk_path = ctrl_dir / 'billing.key'
        if os.path.lexists(bk_path):
            old_k = read_strict_token_file(bk_path, f'{tid}/billing.key', mode=0o600)
            forbidden_hashes.add(sha256_text(old_k))
            entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {sha256_text(old_k)})
        new_k = _generate_unique_token(forbidden_tokens, forbidden_hashes, prefix='pa-vk-')
        _run_billing_cli(
            billing_state_dir(root), ['rotate-key', tid],
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            input_text=new_k + '\n', offline=offline, docker_bin=docker_bin,
        )
        atomic_write_private(bk_path, new_k + '\n', mode=0o600)
        if os.geteuid() == 0:
            os.chown(bk_path, entry['uid'], entry['gid'])
        entry['billing_revision'] = int(entry.get('billing_revision') or 0) + 1
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {'ok': True, 'tenant_id': tid, 'key_sha256_prefix': sha256_text(new_k)[:12], 'apply_required': True}


def billing_usage(
    tenants_root: Path,
    tenant_id: str | None = None,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        args = ['usage'] + ([validate_tenant_id(tenant_id)] if tenant_id else [])
        return _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def _verify_wechat_sidecar_isolation(
    entry: dict[str, Any],
    runtime: Path,
    wechat_dir: Path,
    *,
    backend_cid: str,
    docker_bin: str,
    config_dir: Path | None = None,
) -> str:
    """Verify live WeChat sidecar shares ONLY the verified backend CID network, exact 2 mounts, pinned image & hardening."""
    tid = entry['id']
    name = tenant_wechat_container_name(tid)
    info = _inspect_resource('container', name, docker_bin=docker_bin) or {}
    config = info.get('Config') or {}
    labels = config.get('Labels') or {}
    host = info.get('HostConfig') or {}
    mounts = [m for m in info.get('Mounts', ()) if (m.get('Type'), m.get('Destination')) != ('tmpfs', '/tmp')]
    cid = str(info.get('Id') or '')
    by_dest = {m.get('Destination'): m for m in mounts}
    expected_wdir = str(wechat_dir.resolve())
    ctrl_dir = (config_dir or (runtime.parent / 'config')) if int(entry.get('config_layout_version') or 1) >= 2 else runtime
    expected_btok = str((ctrl_dir / 'bridge.token').resolve())
    expected_net = f'container:{backend_cid}'
    w_mount = by_dest.get('/data/wechat') or {}
    t_mount = by_dest.get('/run/personal-agent/bridge.token') or {}
    if not (
        HEX64_RE.fullmatch(cid)
        and (info.get('State') or {}).get('Running') is True
        and labels.get('pa.managed_by') == 'pa-tenants'
        and labels.get('pa.tenant_id') == tid
        and labels.get('pa.tenant_role') == 'wechat'
        and labels.get('com.docker.compose.project') == DEFAULT_TENANTS_PROJECT
        and config.get('User') == f"{entry['uid']}:{entry['gid']}"
        and config.get('Image') == entry['image']
        and host.get('ReadonlyRootfs') is True and host.get('Privileged') is False
        and 'ALL' in (host.get('CapDrop') or ()) and not host.get('CapAdd')
        and any(opt in ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')
                for opt in (host.get('SecurityOpt') or ()))
        and not host.get('PortBindings') and not host.get('PublishAllPorts')
        and host.get('NetworkMode') == expected_net
        and len(mounts) == 2 and set(by_dest) == {'/data/wechat', '/run/personal-agent/bridge.token'}
        and w_mount.get('Type') == 'bind' and w_mount.get('RW') is True and w_mount.get('Source') == expected_wdir
        and t_mount.get('Type') == 'bind' and t_mount.get('RW') is False and t_mount.get('Source') == expected_btok
    ):
        raise TenantError(f'运行中的租户微信边车容器与登记的隔离配置不符：{name}')
    return cid


def _verify_live_bridge_auth(
    sidecar_cid: str,
    bridge_token_path: Path,
    *,
    docker_bin: str = 'docker',
) -> None:
    """Verify inside the sidecar that its mounted bridge.token authenticates against loopback /api/outbox."""
    verify_py = (
        'import json, sys, urllib.request\n'
        'tok = open("/run/personal-agent/bridge.token", "r", encoding="utf-8").read().strip()\n'
        'req = urllib.request.Request("http://127.0.0.1:8765/api/outbox", '
        'headers={"Authorization": "Bearer " + tok})\n'
        'with urllib.request.urlopen(req, timeout=5) as r:\n'
        '    d = json.loads(r.read())\n'
        '    if r.status != 200 or not isinstance(d.get("items"), list):\n'
        '        sys.exit(1)\n'
    )
    # Read locally only to verify the host file still exists & matches 0600 before probing sidecar mount.
    read_strict_token_file(bridge_token_path, 'bridge.token', mode=0o600)
    proc = _run_cmd(
        _docker_cmd(docker_bin) + ['exec', sidecar_cid, 'python', '-c', verify_py],
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise TenantError('租户微信边车挂载的 bridge.token 未通过回环鉴权自检（请重新 apply 以刷新单文件挂载）')


def _restart_tenant(container_id: str, *, docker_bin: str) -> None:
    _run_cmd([docker_bin, 'restart', container_id], timeout=45.0)
    _wait_container_health(container_id, docker_bin=docker_bin)


def _verify_live_mcp_rotation(
    container_name: str,
    *,
    old_token: str | None,
    new_token: str,
    docker_bin: str = 'docker',
) -> None:
    """Verify inside the running tenant container that old token fails and new token works (passes tokens via stdin, never argv)."""
    verify_py = (
        'import json, sys, urllib.error, urllib.request\n'
        'cfg = json.loads(sys.stdin.read())\n'
        'body = json.dumps({"jsonrpc":"2.0","id":1,"method":"ping","params":{}}).encode()\n'
        'def call(tok):\n'
        '    req = urllib.request.Request("http://127.0.0.1:8765/api/v1/mcp", data=body,\n'
        '        headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json", "Accept": "application/json"})\n'
        '    try:\n'
        '        with urllib.request.urlopen(req, timeout=5) as r:\n'
        '            return r.status\n'
        '    except urllib.error.HTTPError as e:\n'
        '        return e.code\n'
        'if cfg.get("old"):\n'
        '    st_old = call(cfg["old"])\n'
        '    if st_old not in (401, 403):\n'
        '        sys.exit(f"old token still accepted: {st_old}")\n'
        'st_new = call(cfg["new"])\n'
        'if st_new != 200:\n'
        '    sys.exit(f"new token rejected: {st_new}")\n'
    )
    payload = json.dumps({'old': old_token or '', 'new': new_token})
    _run_cmd(
        _docker_cmd(docker_bin) + ['exec', '-i', container_name, 'python', '-c', verify_py],
        input_text=payload,
        timeout=20.0,
    )


def _ensure_bridge_token_locked(
    root: Path,
    reg: dict[str, Any],
    tid: str,
    *,
    owner_state_dir: Path | None = None,
    force_rotate: bool = False,
) -> tuple[str, bool, bool]:
    """Ensure tenant has a globally unique 0600 `config/bridge.token` (or legacy `runtime/bridge.token`). Caller holds `tenants_lock`."""
    entry = reg['tenants'][tid]
    ctrl_dir = _tenant_control_dir(root, tid, entry)
    forbidden_tokens, forbidden_hashes, owner_checked = _collect_all_forbidden_credentials(
        root, reg, target_tenant=tid, replacing_file='bridge.token', owner_state_dir=owner_state_dir,
    )
    bpath = ctrl_dir / 'bridge.token'
    if os.path.lexists(bpath):
        existing_tok = read_strict_token_file(bpath, f'{tid}/bridge.token', mode=0o600)
        old_hash = sha256_text(existing_tok)
        if not force_rotate and old_hash not in forbidden_hashes:
            return existing_tok, False, owner_checked
        forbidden_tokens.add(existing_tok)
        forbidden_hashes.add(old_hash)
        entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {old_hash})

    new_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes)
    atomic_write_private(bpath, new_tok + '\n', mode=0o600)
    if os.geteuid() == 0:
        os.chown(bpath, entry['uid'], entry['gid'])
    entry['bridge_token_revision'] = int(entry.get('bridge_token_revision') or 0) + 1
    return new_tok, True, owner_checked


def _ensure_wechat_bind_token_locked(
    root: Path,
    reg: dict[str, Any],
    tid: str,
    *,
    owner_state_dir: Path | None = None,
    force_rotate: bool = False,
) -> tuple[str, bool, bool]:
    """Ensure tenant has a dedicated globally unique 0600 `wechat_bind.token` decoupled from MCP credentials."""
    entry = reg['tenants'][tid]
    ctrl_dir = _tenant_control_dir(root, tid, entry)
    forbidden_tokens, forbidden_hashes, owner_checked = _collect_all_forbidden_credentials(
        root, reg, target_tenant=tid, replacing_file='wechat_bind.token', owner_state_dir=owner_state_dir,
    )
    wb_path = ctrl_dir / 'wechat_bind.token'
    if os.path.lexists(wb_path):
        existing_tok = read_strict_token_file(wb_path, f'{tid}/wechat_bind.token', mode=0o600)
        old_hash = sha256_text(existing_tok)
        if not force_rotate and old_hash not in forbidden_hashes:
            return existing_tok, False, owner_checked
        forbidden_tokens.add(existing_tok)
        forbidden_hashes.add(old_hash)
        entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {old_hash})

    new_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes, prefix='pa-wb-')
    atomic_write_private(wb_path, new_tok + '\n', mode=0o600)
    if os.geteuid() == 0:
        os.chown(wb_path, entry['uid'], entry['gid'])
    entry['wechat_bind_token_revision'] = int(entry.get('wechat_bind_token_revision') or 0) + 1
    return new_tok, True, owner_checked


def rotate_tenant_wechat_bind_token(
    tenants_root: Path,
    tenant_id: str,
    *,
    owner_state_dir: Path | None = None,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Rotate dedicated wechat_bind.token, revoke old hash in registry & billing DB, and sync immediately (zero container restart)."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        verify_sqlite_tenant_marker(tenant_runtime_dir(root, tid) / 'state.sqlite3', tid)
        if entry.get('billing_mode') == 'managed':
            _billing_wechat_revoke(
                root, reg, tid,
                clear_auth=False,
                reason='wechat_bind_token_rotated',
                offline=offline,
                docker_bin=docker_bin,
            )
        new_tok, _, owner_checked = _ensure_wechat_bind_token_locked(
            root, reg, tid, owner_state_dir=owner_state_dir, force_rotate=True,
        )
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        bcfg = reg.get('billing') or {}
        auth_synced = False
        if bcfg.get('enabled') and bcfg.get('pay_enabled') and entry.get('billing_mode') == 'managed' and entry.get('status') == 'active':
            try:
                _sync_tenant_auth_locked(root, reg, bcfg, offline=offline, docker_bin=docker_bin)
                auth_synced = True
            except TenantError:
                pass
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        return {
            'ok': True,
            'tenant_id': tid,
            'wechat_bind_token_path': str(ctrl_dir / 'wechat_bind.token'),
            'token_sha256_prefix': sha256_text(new_tok)[:12],
            'revoked_count': len(entry['revoked_token_hashes']),
            'owner_collision_checked': owner_checked,
            'auth_synced': auth_synced,
            'apply_required': False,
        }


def set_tenant_legacy_mcp_bind(
    tenants_root: Path,
    tenant_id: str,
    *,
    allowed: bool,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Explicitly enable/disable legacy mcp.token WeChat reconnect fallback for a migrated tenant."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        entry['legacy_mcp_bind_allowed'] = bool(allowed)
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        bcfg = reg.get('billing') or {}
        auth_synced = False
        if bcfg.get('enabled') and bcfg.get('pay_enabled') and entry.get('billing_mode') == 'managed' and entry.get('status') == 'active':
            try:
                _sync_tenant_auth_locked(root, reg, bcfg, offline=offline, docker_bin=docker_bin)
                auth_synced = True
            except TenantError:
                pass
        return {
            'ok': True,
            'tenant_id': tid,
            'legacy_mcp_bind_allowed': bool(allowed),
            'auth_synced': auth_synced,
        }


def rotate_tenant_bridge_token(
    tenants_root: Path,
    tenant_id: str,
    *,
    owner_state_dir: Path | None = None,
) -> dict[str, Any]:
    """Rotate tenant's dedicated WeChat bridge.token, revoke old hash, and require apply to recreate containers."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        if not entry.get('wechat_enabled'):
            raise TenantError(f'租户 {tid} 未启用微信，无法轮换 bridge.token')
        new_tok, _, owner_checked = _ensure_bridge_token_locked(
            root, reg, tid, owner_state_dir=owner_state_dir, force_rotate=True,
        )
        entry['wechat_revision'] = int(entry.get('wechat_revision') or 0) + 1
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {
            'ok': True,
            'tenant_id': tid,
            'bridge_token_path': str(ctrl_dir / 'bridge.token'),
            'token_sha256_prefix': sha256_text(new_tok)[:12],
            'revoked_count': len(entry['revoked_token_hashes']),
            'owner_collision_checked': owner_checked,
            'apply_required': True,
            'message': '已轮换租户微信 bridge.token 并吊销旧令牌；请执行 apply 重建后端与边车容器以刷新挂载并验证生效',
        }


def upgrade_tenant(
    tenants_root: Path,
    tenant_id: str,
    *,
    image: str = DEFAULT_BACKEND_IMAGE,
    rollback: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Explicitly pin a new local image digest for a single tenant (with one-step rollback support)."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        verify_sqlite_tenant_marker(tenant_runtime_dir(root, tid) / 'state.sqlite3', tid)
        current = entry['image']
        if rollback:
            target = entry.get('previous_image', '')
            if not target:
                raise TenantError(f'租户 {tid} 没有可回滚的上一版本镜像记录')
        else:
            target = _resolve_pinned_image(image, docker_bin=docker_bin, offline=offline)
        if target == current:
            return {
                'ok': True,
                'tenant_id': tid,
                'image': current,
                'changed': False,
                'apply_required': False,
            }
        entry['previous_image'] = current
        entry['image'] = target
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {
            'ok': True,
            'tenant_id': tid,
            'previous_image': current,
            'image': target,
            'changed': True,
            'rollback': rollback,
            'apply_required': True,
        }


def disable_tenant_wechat(
    tenants_root: Path,
    tenant_id: str,
    *,
    block_self_serve: bool = True,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Disable tenant WeChat in registry, revoke bridge.token & self-serve bind auth; sidecar stops on next apply."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        if entry.get('billing_mode') == 'managed' or entry.get('provision_order_id'):
            _billing_wechat_revoke(
                root, reg, tid,
                disable_by_admin=bool(block_self_serve),
                reason='wechat_disabled',
                offline=offline,
                docker_bin=docker_bin,
            )
        bpath = ctrl_dir / 'bridge.token'
        revoked = False
        if os.path.lexists(bpath):
            tok = read_strict_token_file(bpath, f'{tid}/bridge.token', mode=0o600)
            entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {sha256_text(tok)})
            bpath.unlink()
            _fsync_dir(ctrl_dir)
            revoked = True
        was_enabled = bool(entry.get('wechat_enabled'))
        entry['wechat_enabled'] = False
        entry['wechat_disabled_by_admin'] = bool(block_self_serve)
        entry['wechat_revision'] = int(entry.get('wechat_revision') or 0) + 1
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {
            'ok': True,
            'tenant_id': tid,
            'was_enabled': was_enabled,
            'wechat_enabled': False,
            'wechat_disabled_by_admin': bool(block_self_serve),
            'bridge_token_revoked': revoked,
            'apply_required': True,
            'message': '已停用租户微信登记并吊销 bridge.token；待执行 apply 后才会停止并移除当前运行的边车容器',
        }


def _probe_backend_wechat_support(backend_cid: str, *, tenant_id: str, docker_bin: str) -> None:
    probe_py = (
        'import bridge.wechat_bridge as wb, inspect, server.tenant_boundary as tb, sys; '
        'sig = inspect.signature(wb.Bridge.poll_login); '
        'ok = (hasattr(tb, "resolve_tenant_wechat_env") and hasattr(wb, "TENANT_MEDIA_NOTICE") '
        'and hasattr(wb.Bridge, "VALID_LOGIN_STATUSES") and "allow_unseeded_binded_redirect" in sig.parameters '
        'and "--pin-stdin" in inspect.getsource(wb.main)); '
        'sys.exit(0 if ok else 1)'
    )
    proc = _run_cmd(
        _docker_cmd(docker_bin) + ['exec', backend_cid, 'python', '-c', probe_py],
        check=False,
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise TenantError(
            f'租户 {tenant_id} 当前运行镜像不支持新版独立微信边车与安全扫码协议（--pin-stdin），请先执行 upgrade {tenant_id} 并 apply 升级后再扫码'
        )


def _cleanup_wechat_bind_helper_containers(
    *,
    tenant_id: str | None = None,
    session_id: str | None = None,
    challenge_id: str | None = None,
    exclude_session_ids: set[str] | None = None,
    exclude_lease_gen: int | None = None,
    require_confirmation: bool = False,
    docker_bin: str = 'docker',
) -> int:
    """Verify and forcefully remove orphaned ephemeral wechat-bind-helper containers before stage cleanup."""
    cmd = _docker_cmd(docker_bin) + [
        'ps', '-aq',
        '--filter', 'label=pa.managed_by=pa-tenants',
        '--filter', f'label=pa.tenant_role={WECHAT_BIND_HELPER_LABEL_ROLE}',
    ]
    if tenant_id:
        cmd.extend(['--filter', f'label=pa.tenant_id={validate_tenant_id(tenant_id)}'])
    if session_id:
        cmd.extend(['--filter', f'label=pa.bind_session_id={session_id}'])
    if challenge_id:
        cmd.extend(['--filter', f'label=pa.bind_challenge_id={challenge_id}'])
    try:
        proc = _run_cmd(cmd, check=False, timeout=15.0)
    except (TenantError, OSError, subprocess.TimeoutExpired) as exc:
        if require_confirmation:
            raise TenantError('无法核实扫码临时容器状态，保留私有暂存目录以待重试') from exc
        return 0
    if proc.returncode != 0:
        if require_confirmation:
            raise TenantError('无法核实扫码临时容器状态，保留私有暂存目录以待重试')
        return 0
    removed = 0
    for raw_cid in proc.stdout.splitlines():
        cid = raw_cid.strip()
        if not cid:
            continue
        info = _inspect_resource('container', cid, docker_bin=docker_bin)
        if info is None:
            continue
        labels = (info.get('Config') or {}).get('Labels') or {}
        if (
            labels.get('pa.managed_by') != 'pa-tenants'
            or labels.get('pa.tenant_role') != WECHAT_BIND_HELPER_LABEL_ROLE
        ):
            continue
        if tenant_id and labels.get('pa.tenant_id') != tenant_id:
            continue
        if session_id and labels.get('pa.bind_session_id') != session_id:
            continue
        if challenge_id and labels.get('pa.bind_challenge_id') != challenge_id:
            continue
        if exclude_session_ids and labels.get('pa.bind_session_id') in exclude_session_ids:
            continue
        if exclude_lease_gen is not None and labels.get('pa.bind_lease_gen') == str(exclude_lease_gen):
            continue
        full_cid = str(info.get('Id') or '')
        target = full_cid if HEX64_RE.fullmatch(full_cid) else cid
        rm_proc = _run_cmd(_docker_cmd(docker_bin) + ['rm', '-f', target], check=False, timeout=20.0)
        if rm_proc.returncode == 0:
            removed += 1
        elif require_confirmation and _inspect_resource('container', target, docker_bin=docker_bin) is not None:
            raise TenantError('无法回收扫码临时容器，稍后重试')
    return removed


def _cleanup_expired_login_stages(
    tenant_dir: Path,
    *,
    now_epoch: float | None = None,
    active_challenges: set[str] | None = None,
    docker_bin: str | None = None,
) -> None:
    now_ts = time.time() if now_epoch is None else now_epoch
    if not tenant_dir.is_dir():
        return
    for child in tenant_dir.iterdir():
        if not child.name.startswith('.wechat-login-') or child.is_symlink() or not child.is_dir():
            continue
        cid_suffix = child.name.removeprefix('.wechat-login-')
        if active_challenges and cid_suffix in active_challenges:
            continue
        meta_path = child / '.challenge.json'
        expired = False
        if not WECHAT_LOGIN_CHALLENGE_ID_RE.fullmatch(cid_suffix):
            continue
        if meta_path.is_file() and not meta_path.is_symlink():
            try:
                meta = parse_strict_json(read_regular_file_bounded(meta_path, max_bytes=4096, label='challenge'), 'challenge')
                exp = meta.get('expires_at_epoch') if isinstance(meta, dict) else None
                if isinstance(exp, (int, float)) and now_ts > float(exp) + 120:
                    expired = True
            except TenantError:
                expired = True
        else:
            try:
                if now_ts - child.stat().st_mtime > 900:
                    expired = True
            except OSError:
                pass
        if expired:
            if docker_bin:
                _cleanup_wechat_bind_helper_containers(
                    tenant_id=tenant_dir.name, challenge_id=cid_suffix, docker_bin=docker_bin, require_confirmation=True,
                )
            shutil.rmtree(child, ignore_errors=True)


def _run_ephemeral_wechat_bridge(
    bridge_args: list[str],
    *,
    stage_dir: Path,
    backend_cid: str,
    image: str,
    uid: int,
    gid: int,
    docker_bin: str,
    timeout: float,
    label: str,
    input_text: str | None = None,
    extra_labels: dict[str, str] | None = None,
    container_name: str | None = None,
) -> dict[str, Any]:
    cmd = _docker_cmd(docker_bin) + ['run', '--rm']
    if input_text is not None:
        cmd.append('-i')
    cmd.extend([
        '--pull=never',
        '--network', f'container:{backend_cid}',
        '--read-only',
        '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777',
        '--cap-drop=ALL',
        '--security-opt', 'no-new-privileges:true',
        '--user', f'{uid}:{gid}',
        '--memory', f'{WECHAT_SIDECAR_MEM_MB}m',
        '--memory-swap', f'{WECHAT_SIDECAR_MEMSWAP_MB}m',
        '--cpus', WECHAT_SIDECAR_CPUS,
        '--pids-limit', str(WECHAT_SIDECAR_PIDS_LIMIT),
        '--label', 'pa.managed_by=pa-tenants',
        '--label', f'pa.tenant_role={WECHAT_BIND_HELPER_LABEL_ROLE}',
    ])
    challenge = (extra_labels or {}).get('pa.bind_challenge_id', '')
    if not container_name and WECHAT_LOGIN_CHALLENGE_ID_RE.fullmatch(challenge):
        # A timeout can kill the Docker client while its helper is still exiting.
        # Docker enforces one live container per challenge across retries.
        container_name = 'pa-wx-login-' + challenge
    if container_name:
        validate_docker_name(container_name, '微信扫码临时容器名')
        cmd.extend(['--name', container_name])
    if extra_labels:
        for k in sorted(extra_labels):
            cmd.extend(['--label', f'{k}={extra_labels[k]}'])
    cmd.extend([
        '-e', 'PA_TENANT_MODE=1',
        '-e', 'OPA_TENANT_MODE=1',
        '-e', 'PYTHONUNBUFFERED=1',
        '-v', f'{str(stage_dir.resolve())}:/data/wechat',
        image,
        'python', '-m', 'bridge.wechat_bridge',
        '--tenant-mode',
        '--state-dir', '/data/wechat',
        *bridge_args,
    ])
    try:
        proc = _run_cmd_sanitized(cmd, label=label, timeout=timeout, input_text=input_text)
    except TenantError as exc:
        if isinstance(exc.__cause__, subprocess.TimeoutExpired) and challenge and extra_labels:
            _cleanup_wechat_bind_helper_containers(
                tenant_id=extra_labels['pa.tenant_id'], session_id=extra_labels.get('pa.bind_session_id'),
                challenge_id=challenge, docker_bin=docker_bin, require_confirmation=True,
            )
        raise
    raw = (proc.stdout or '').encode('utf-8')
    if len(raw) > 64 * 1024:
        raise TenantError(f'{label}输出超过安全大小上限')
    # Pick the last non-empty JSON line in case bridge emits informational lines before JSON.
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        raise TenantError(f'{label}未返回有效 JSON 状态')
    doc = parse_strict_json(lines[-1].encode('utf-8'), label)
    if not isinstance(doc, dict):
        raise TenantError(f'{label}返回结构无效')
    return doc


def _read_wechat_state_snapshot(
    wechat_dir: Path,
    *,
    label: str,
    required: bool = True,
    strict_mode: bool = True,
    expected_uid: int | None = None,
) -> tuple[dict[str, Any], dict[str, str]] | None:
    """Read & validate `state.json` ONCE so validation and commit operate on the exact same snapshot."""
    if os.path.lexists(wechat_dir) and wechat_dir.is_symlink():
        raise TenantError(f'{label} 微信目录不能是符号链接：{wechat_dir}')
    if not wechat_dir.exists():
        if required:
            raise TenantError(f'{label} 缺少微信状态目录：{wechat_dir}')
        return None
    if not wechat_dir.is_dir():
        raise TenantError(f'{label} 微信路径不是普通目录：{wechat_dir}')
    state_path = wechat_dir / 'state.json'
    if not os.path.lexists(state_path):
        if required:
            raise TenantError(f'{label} 缺少微信状态文件：{state_path}')
        return None
    if state_path.is_symlink():
        raise TenantError(f'{label} 微信状态文件不能是符号链接：{state_path}')
    if expected_uid is not None:
        st = os.lstat(state_path)
        if st.st_uid != expected_uid:
            raise TenantError(f'{label} 微信状态文件属主异常（期望 UID {expected_uid}，实际 {st.st_uid}）')
    raw = read_regular_file_bounded(
        state_path,
        max_bytes=WECHAT_STATE_MAX_BYTES,
        label=f'{label} state.json',
        mode=0o600 if strict_mode else None,
    )
    doc = parse_strict_json(raw, f'{label} state.json')
    if not isinstance(doc, dict) or doc.get('version') != 1:
        raise TenantError(f'{label} 微信状态文件版本或结构无效')
    account = doc.get('account')
    if account is None or account == {}:
        if required:
            raise TenantError(f'{label} 尚未完成微信账号绑定')
        return None
    if not isinstance(account, dict):
        raise TenantError(f'{label} 微信 account 字段格式无效')
    parsed: dict[str, str] = {}
    for field in ('owner_id', 'bot_id', 'bot_token'):
        val = account.get(field)
        if not isinstance(val, str) or not val.strip() or len(val) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in val):
            raise TenantError(f'{label} 微信账号缺少有效的 {field}')
        parsed[field] = val.strip()
    baseurl = account.get('baseurl')
    if baseurl is None:
        baseurl = doc.get('baseurl')
    if baseurl is not None and baseurl != '':
        parsed['baseurl'] = _validate_wechat_api_origin(baseurl, label)
    parsed['owner_id_hash'] = sha256_text(parsed['owner_id'])
    parsed['bot_id_hash'] = sha256_text(parsed['bot_id'])
    parsed['bot_token_hash'] = sha256_text(parsed['bot_token'])
    return doc, parsed


def _stop_verified_tenant_wechat_sidecar(
    tenant_id: str,
    *,
    wdir: Path,
    docker_bin: str = 'docker',
) -> bool:
    """Stop and remove ONLY the verified target tenant's running WeChat sidecar before mutating state.json."""
    tid = validate_tenant_id(tenant_id)
    wname = tenant_wechat_container_name(tid)
    info = _inspect_resource('container', wname, docker_bin=docker_bin)
    if info is None:
        return False
    labels = (info.get('Config') or {}).get('Labels') or {}
    if (
        labels.get('pa.managed_by') != 'pa-tenants'
        or labels.get('pa.tenant_role') != 'wechat'
        or labels.get('pa.tenant_id') != tid
    ):
        raise TenantError(f'拒绝停止非目标租户归属的微信边车容器：{wname}')
    mounts = info.get('Mounts') or []
    w_mount = next((m for m in mounts if isinstance(m, dict) and m.get('Destination') == '/data/wechat'), None)
    if w_mount is None or str(w_mount.get('Source') or '') != str(wdir.resolve()):
        raise TenantError(f'运行中的微信边车容器挂载目录与租户 {tid} 不匹配，拒绝停止')
    _cleanup_owned_container(wname, docker_bin=docker_bin)
    return True


@contextmanager
def _wechat_state_lock(wechat_dir: Path, *, uid: int, gid: int):
    """Acquire bridge.lock (fcntl.LOCK_EX) on the tenant's wechat dir to serialize writes against any bridge process."""
    lock_path = wechat_dir / 'bridge.lock'
    if os.path.lexists(lock_path) and lock_path.is_symlink():
        raise TenantError(f'拒绝使用符号链接锁文件：{lock_path}')
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        lock_stat = os.fstat(fd)
        if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_nlink != 1:
            raise TenantError('微信状态锁必须是独立普通文件')
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise TenantError('微信状态锁正被其他进程持有，请稍后重试') from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _commit_wechat_binding_locked(
    root: Path,
    reg: dict[str, Any],
    tid: str,
    *,
    expected_instance_id: str,
    expected_wechat_revision: int,
    confirmed_status: str,
    stage_dir: Path,
    eff_owner_state_dir: Path | None,
    require_owner_check: bool = False,
    clear_admin_block: bool = False,
    docker_bin: str = 'docker',
    before_disk_mutate_fn: Any = None,
    after_state_write_fn: Any = None,
) -> dict[str, Any]:
    """Validate identity/collisions on a single staged snapshot, stop old sidecar, merge under bridge.lock & save registry."""
    if tid not in reg['tenants']:
        raise TenantError(f'扫码等待期间租户 {tid} 已被删除，已废弃本次登录结果')
    entry = reg['tenants'][tid]
    if entry['status'] != 'active':
        raise TenantError(f'扫码等待期间租户 {tid} 状态已变更为 {entry["status"]}，已废弃本次登录结果')
    if entry.get('instance_id') != expected_instance_id:
        raise TenantError(f'扫码等待期间租户 {tid} 已被重建（代次不一致），已废弃本次登录结果')
    if entry['wechat_revision'] != expected_wechat_revision:
        raise TenantError('扫码等待期间微信配置已变更，已废弃本次登录结果')

    rdir = tenant_runtime_dir(root, tid)
    wdir = tenant_wechat_dir(root, tid)
    verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
    expected_uid = entry['uid'] if os.geteuid() == 0 else None

    if confirmed_status == 'binded_redirect':
        existing_snap = _read_wechat_state_snapshot(
            wdir, label=f'租户 {tid}', required=True, strict_mode=True, expected_uid=expected_uid,
        )
        assert existing_snap is not None
        _, acct = existing_snap
        if (
            acct['owner_id_hash'] != entry.get('wechat_owner_id_hash')
            or acct['bot_id_hash'] != entry.get('wechat_bot_id_hash')
            or acct['bot_token_hash'] != entry.get('wechat_bot_token_hash')
        ):
            raise TenantError(f'微信返回 binded_redirect，但租户 {tid} 本地不存在已验证的同一绑定，已拒绝')
        validated_account: dict[str, str] | None = None
    else:
        staged_snap = _read_wechat_state_snapshot(
            stage_dir, label=f'租户 {tid} 扫码暂存', required=True, strict_mode=True, expected_uid=expected_uid,
        )
        assert staged_snap is not None
        _, acct = staged_snap
        validated_account = {
            'owner_id': acct['owner_id'],
            'bot_id': acct['bot_id'],
            'bot_token': acct['bot_token'],
        }
        if 'baseurl' in acct:
            validated_account['baseurl'] = acct['baseurl']

    # 1. Cross-account collision check FIRST (owner + all active/suspended/disabled/unpurged peers).
    owner_h, bot_h, tok_h, owner_wechat_checked = _collect_all_wechat_identities(
        root, reg, exclude_tenant=tid, owner_state_dir=eff_owner_state_dir,
    )
    if require_owner_check and not owner_wechat_checked:
        raise TenantError('未配置可核实的主实例状态目录，无法执行主实例微信防碰撞校验，已拒绝提交')
    _assert_no_wechat_collision(acct, owner_h, bot_h, tok_h, tenant_id=tid)

    # 2. Strict identity immutability for this tenant (registered owner/bot, DB wechat_sender & on-disk state.json).
    reg_owner_h = str(entry.get('wechat_owner_id_hash') or '')
    reg_bot_h = str(entry.get('wechat_bot_id_hash') or '')
    if (reg_owner_h and reg_owner_h != acct['owner_id_hash']) or (reg_bot_h and reg_bot_h != acct['bot_id_hash']):
        raise TenantError(f'扫码微信账号与租户 {tid} 已登记的微信身份（owner/bot）不一致，已拒绝替换并保留原绑定')

    db_sender = _read_db_wechat_sender(rdir / 'state.sqlite3')
    if db_sender and sha256_text(db_sender) != acct['owner_id_hash']:
        raise TenantError(f'扫码微信账号与租户 {tid} 数据库已绑定的 wechat_sender 不一致，已拒绝并保留原状态')

    if os.path.lexists(wdir / 'state.json'):
        prev_snap = _read_wechat_state_snapshot(
            wdir, label=f'租户 {tid} 现有状态', required=False, strict_mode=True, expected_uid=expected_uid,
        )
        if prev_snap is not None:
            _, prev_acct = prev_snap
            if (
                prev_acct['owner_id_hash'] != acct['owner_id_hash']
                or prev_acct['bot_id_hash'] != acct['bot_id_hash']
            ):
                raise TenantError(f'扫码微信账号与租户 {tid} 本地已有微信身份不一致，已拒绝替换并保留原绑定')

    # 3. Optional pre-mutation hook (e.g. atomic SQLite `committing` boundary + `.wechat-commit-intent.json` write).
    if callable(before_disk_mutate_fn):
        before_disk_mutate_fn(entry, acct)

    # 4. Stop ONLY verified target old sidecar, lock `bridge.lock`, re-read latest state & merge validated account ONLY.
    if validated_account is not None:
        final_wdir = ensure_private_dir(wdir, f'租户 {tid} 微信目录', mode=0o700)
        if os.geteuid() == 0:
            os.chown(final_wdir, entry['uid'], entry['gid'])
        _stop_verified_tenant_wechat_sidecar(tid, wdir=final_wdir, docker_bin=docker_bin)
        final_state_path = final_wdir / 'state.json'
        with _wechat_state_lock(final_wdir, uid=entry['uid'], gid=entry['gid']):
            commit_doc: dict[str, Any] = {
                'version': 1,
                'cursor': '',
                'account': dict(validated_account),
                'login': None,
                'pause_until': 0,
                'contexts': {},
                'inbox': {},
                'outbox': {},
            }
            if os.path.lexists(final_state_path):
                latest_snap = _read_wechat_state_snapshot(
                    final_wdir, label=f'租户 {tid} 最新状态', required=False, strict_mode=True, expected_uid=expected_uid,
                )
                if latest_snap is not None:
                    prev_doc, prev_acct = latest_snap
                    if (
                        prev_acct['owner_id_hash'] != acct['owner_id_hash']
                        or prev_acct['bot_id_hash'] != acct['bot_id_hash']
                    ):
                        raise TenantError(f'锁后复核发现租户 {tid} 本地微信身份不匹配，已拒绝覆盖')
                    merged = dict(prev_doc)
                    merged['account'] = dict(validated_account)
                    merged['login'] = None
                    merged['pause_until'] = 0
                    commit_doc = merged
            atomic_write_private(
                final_state_path,
                json.dumps(commit_doc, ensure_ascii=False, indent=2) + '\n',
                mode=0o600,
            )
            if os.geteuid() == 0:
                os.chown(final_state_path, entry['uid'], entry['gid'])
        if callable(after_state_write_fn):
            after_state_write_fn(entry, acct)

    _, bridge_rotated, _ = _ensure_bridge_token_locked(
        root, reg, tid, owner_state_dir=eff_owner_state_dir, force_rotate=False,
    )
    entry['wechat_enabled'] = True
    if clear_admin_block:
        entry['wechat_disabled_by_admin'] = False
    entry['wechat_owner_id_hash'] = acct['owner_id_hash']
    entry['wechat_bot_id_hash'] = acct['bot_id_hash']
    entry['wechat_bot_token_hash'] = acct['bot_token_hash']
    entry['wechat_revision'] = int(entry.get('wechat_revision') or 0) + 1
    entry['updated_at'] = utc_now_iso()
    save_registry(root, reg)
    return {
        'acct': acct,
        'db_sender': db_sender,
        'owner_wechat_checked': owner_wechat_checked,
        'bridge_rotated': bridge_rotated,
        'new_wechat_revision': entry['wechat_revision'],
    }


def wechat_login_tenant(
    tenants_root: Path,
    tenant_id: str,
    *,
    qr_png: Path | None = None,
    wait: bool = False,
    continue_challenge: str | None = None,
    timeout_s: int = WECHAT_LOGIN_DEFAULT_TIMEOUT_S,
    apply_after: bool = False,
    https_env_file: Path | None = None,
    owner_state_dir: Path | None = None,
    base_https_compose: Path | None = None,
    owner_network: str | None = None,
    gateway_container: str = 'personal-agent-https-https-gateway-1',
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    render_terminal: bool = True,
    invert_terminal_qr: bool = False,
    scale: int = 8,
    pin_code: str | None = None,
    skip_firewall_check: bool = False,
    skip_admission_check: bool = False,
    on_qr_ready: Any = None,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Staged scan-to-chat QR login for a single isolated tenant (never holds global lock while waiting)."""
    tid = validate_tenant_id(tenant_id)
    if type(timeout_s) is not int or not 10 <= timeout_s <= 600:
        raise TenantError('timeout_s 必须为 10..600 秒的整数')
    clean_pin: str | None = None
    if pin_code is not None:
        if not isinstance(pin_code, str) or not WECHAT_BIND_PIN_RE.fullmatch(pin_code.strip()):
            raise TenantError('安全验证码必须为 1 到 16 位 ASCII 数字')
        clean_pin = pin_code.strip()
    if continue_challenge is not None:
        if not isinstance(continue_challenge, str) or not WECHAT_LOGIN_CHALLENGE_ID_RE.fullmatch(continue_challenge):
            raise TenantError('challenge_id 格式无效')
        if not wait:
            raise TenantError('--continue-challenge 需要配合 --wait 使用')
    if apply_after and not wait:
        raise TenantError('--apply 需要配合 --wait 使用，等待扫码确认并校验通过后再应用')

    eff_owner_state_dir = owner_state_dir
    env_parent: Path | None = None
    if https_env_file is not None:
        env_path = Path(https_env_file).expanduser()
        if not env_path.is_file():
            raise TenantError(f'缺少 HTTPS 配置文件：{env_path}')
        env_parent = env_path.resolve().parent
        env_vals = parse_env_file(env_path)
        data_dir_raw = env_vals.get('PA_DATA_DIR', '')
        if data_dir_raw:
            dd = Path(data_dir_raw).expanduser()
            if eff_owner_state_dir is None and dd.is_absolute():
                eff_owner_state_dir = dd
    validate_roots_disjoint(tenants_root, owner_state_dir=eff_owner_state_dir, https_data_dir=DEFAULT_HTTPS_DATA_DIR)

    if not skip_firewall_check:
        _verify_linux_tenant_firewall()

    # Phase 1 (short lock): validate live tenant backend, image capability, and create/resume private staging dir.
    challenge_expires_epoch: float | None = None
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        if entry['status'] != 'active':
            raise TenantError(f'租户 {tid} 当前状态为 {entry["status"]}，请先恢复并 apply 后再扫码登录')
        if not entry.get('instance_id'):
            entry['instance_id'] = secrets.token_hex(16)
            entry['updated_at'] = utc_now_iso()
            save_registry(root, reg)
        expected_instance_id = entry['instance_id']
        expected_wechat_revision = entry['wechat_revision']
        uid, gid, image = entry['uid'], entry['gid'], entry['image']
        rdir = tenant_runtime_dir(root, tid)
        tenant_dir = rdir.parent
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)

        backend_cid = _verify_live_isolation(
            entry, rdir, gateway_name=gateway_container, docker_bin=docker_bin, require_cid=True,
        )
        _probe_backend_wechat_support(backend_cid, tenant_id=tid, docker_bin=docker_bin)
        _cleanup_expired_login_stages(tenant_dir, docker_bin=docker_bin)

        if continue_challenge is not None:
            challenge_id = continue_challenge
            stage_dir = tenant_dir / f'.wechat-login-{challenge_id}'
            if stage_dir.is_symlink() or not stage_dir.is_dir():
                raise TenantError(f'未找到租户 {tid} 的扫码挑战 {challenge_id}（可能已过期或已清理）')
            meta_path = stage_dir / '.challenge.json'
            meta = parse_strict_json(
                read_regular_file_bounded(meta_path, max_bytes=4096, label='.challenge.json'),
                '.challenge.json',
            )
            if (not isinstance(meta, dict)
                    or meta.get('tenant_id') != tid
                    or meta.get('instance_id') != expected_instance_id
                    or meta.get('wechat_revision') != expected_wechat_revision
                    or meta.get('challenge_id') != challenge_id):
                raise TenantError('扫码挑战元数据与当前租户实例不匹配，已拒绝继续')
            challenge_expires_epoch = float(meta.get('expires_at_epoch') or 0)
            if time.time() > challenge_expires_epoch:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise TenantError('该扫码挑战已过期，请重新生成二维码')
        else:
            challenge_id = secrets.token_hex(12)
            stage_dir = tenant_dir / f'.wechat-login-{challenge_id}'
            stage_dir.mkdir(mode=0o700)
            if os.geteuid() == 0:
                os.chown(stage_dir, uid, gid)
            challenge_expires_epoch = int(time.time()) + timeout_s
            meta = {
                'tenant_id': tid,
                'instance_id': expected_instance_id,
                'wechat_revision': expected_wechat_revision,
                'challenge_id': challenge_id,
                'created_at': utc_now_iso(),
                'expires_at_epoch': challenge_expires_epoch,
            }
            meta_path = stage_dir / '.challenge.json'
            atomic_write_private(meta_path, json.dumps(meta, ensure_ascii=False) + '\n', mode=0o600)
            if os.geteuid() == 0:
                os.chown(meta_path, uid, gid)

        root_resolved = root

    helper_labels = {'pa.tenant_id': tid, 'pa.bind_challenge_id': challenge_id}

    # Phase 2 (UNLOCKED): request QR & optionally poll for scan confirmation inside ephemeral hardened container.
    written_png: Path | None = None
    terminal_qr: str | None = None
    if continue_challenge is None:
        try:
            login_resp = _run_ephemeral_wechat_bridge(
                ['login', '--json-output'],
                stage_dir=stage_dir,
                backend_cid=backend_cid,
                image=image,
                uid=uid,
                gid=gid,
                docker_bin=docker_bin,
                timeout=45.0,
                label='租户微信二维码申请',
                extra_labels=helper_labels,
            )
            qr_url = validate_wechat_qr_url(login_resp.get('qr_url'))
            qr_mod = _load_qr_render()
            forbidden_qr_roots = tuple(
                p for p in (REPO_ROOT, root_resolved, tenant_dir, eff_owner_state_dir, DEFAULT_HTTPS_DATA_DIR, env_parent)
                if p is not None
            )
            if qr_png is not None:
                try:
                    written_png = qr_mod.write_qr_png(qr_png, qr_url, scale=scale, forbidden_roots=forbidden_qr_roots)
                except ValueError as exc:
                    raise TenantError(str(exc)) from exc
            if render_terminal:
                terminal_qr = qr_mod.render_terminal_qr(qr_url, invert=invert_terminal_qr)
        except BaseException:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise

        if not wait:
            return {
                'ok': True,
                'tenant_id': tid,
                'challenge_id': challenge_id,
                'status': 'wait',
                'scan_confirmed': False,
                'wechat_bound': False,
                'sidecar_ready': False,
                'qr_png': str(written_png) if written_png is not None else None,
                'terminal_qr': terminal_qr,
                'next_step': f'请让好友用微信扫描二维码后执行 wechat-login {tid} --continue-challenge {challenge_id} --wait --apply',
            }
        if callable(on_qr_ready):
            on_qr_ready({'tenant_id': tid, 'challenge_id': challenge_id, 'qr_png': str(written_png) if written_png else None, 'terminal_qr': terminal_qr})

    assert challenge_expires_epoch is not None
    remaining_wall = max(0.0, challenge_expires_epoch - time.time())
    deadline = time.monotonic() + min(float(timeout_s), remaining_wall)
    confirmed_status = ''
    pending_pin = clean_pin
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise TenantError(f'等待租户 {tid} 微信扫码超时（>{timeout_s}s），已取消本次挑战')
        poll_args = ['poll', '--login', '--json-output', '--allow-unseeded-binded-redirect']
        pin_stdin_payload: str | None = None
        if pending_pin is not None:
            poll_args.append('--pin-stdin')
            pin_stdin_payload = pending_pin + '\n'
            # Single delivery: NEVER auto-resend the same PIN if this poll has an uncertain outcome.
            pending_pin = None
        try:
            poll_resp = _run_ephemeral_wechat_bridge(
                poll_args,
                stage_dir=stage_dir,
                backend_cid=backend_cid,
                image=image,
                uid=uid,
                gid=gid,
                docker_bin=docker_bin,
                timeout=max(5.0, min(50.0, remaining + 5.0)),
                label='租户微信扫码状态轮询',
                input_text=pin_stdin_payload,
                extra_labels=helper_labels,
            )
        except _WeChatLoginRejected:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise
        except TenantError:
            if time.monotonic() + 2.0 < deadline:
                time.sleep(1.5)
                continue
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise
        status = str(poll_resp.get('status') or '')
        if status == 'confirmed':
            confirmed_status = 'confirmed'
            break
        if status == 'binded_redirect':
            confirmed_status = 'binded_redirect'
            break
        if status in ('wait', 'scaned', 'scaned_but_redirect'):
            if time.monotonic() >= deadline:
                shutil.rmtree(stage_dir, ignore_errors=True)
                raise TenantError(f'等待租户 {tid} 微信扫码超时（>{timeout_s}s），已取消本次挑战')
            time.sleep(1.0)
            continue
        if status == 'need_verifycode':
            raise TenantError(
                f'微信要求输入安全验证码；请执行 wechat-login {tid} --continue-challenge {challenge_id} --wait --pin-stdin'
            )
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise TenantError(f'租户 {tid} 微信扫码登录未完成（状态：{status or "unknown"}），请重新生成二维码')

    # Phase 3 (short lock): re-verify tenant identity, cross-account uniqueness & DB binding, then commit atomically.
    with tenants_lock(tenants_root) as root:
        try:
            if time.monotonic() >= deadline:
                raise TenantError('微信扫码挑战已过期，请重新生成二维码')
            if os.path.lexists(_wechat_commit_intent_path(root, tid)):
                raise TenantError('租户存在待恢复的微信提交，请稍后重试')
            reg = load_registry(root)
            commit_res = _commit_wechat_binding_locked(
                root,
                reg,
                tid,
                expected_instance_id=expected_instance_id,
                expected_wechat_revision=expected_wechat_revision,
                confirmed_status=confirmed_status,
                stage_dir=stage_dir,
                eff_owner_state_dir=eff_owner_state_dir,
                require_owner_check=False,
                clear_admin_block=True,
                docker_bin=docker_bin,
            )
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)

    # Phase 4 (UNLOCKED): reconcile ONLY target tenant WeChat sidecar (and target backend if first enable) without touching peers/Caddy/portal.
    apply_result = None
    if apply_after:
        apply_result = apply_single_tenant_wechat(
            tenants_root,
            tid,
            expected_instance_id=expected_instance_id,
            expected_wechat_revision=commit_res['new_wechat_revision'],
            https_env_file=https_env_file,
            owner_state_dir=eff_owner_state_dir,
            gateway_container=gateway_container,
            docker_bin=docker_bin,
            skip_admission_check=skip_admission_check,
            skip_firewall_check=skip_firewall_check,
        )

    return {
        'ok': True,
        'tenant_id': tid,
        'challenge_id': challenge_id,
        'status': confirmed_status,
        'scan_confirmed': True,
        'wechat_bound': True,
        'sidecar_ready': bool(apply_result and tid in (apply_result.get('active_wechat_tenants') or ())),
        'first_message_bound': bool(commit_res['db_sender']),
        'owner_wechat_collision_checked': commit_res['owner_wechat_checked'],
        'bridge_token_issued': commit_res['bridge_rotated'],
        'qr_png': str(written_png) if written_png is not None else None,
        'apply_required': not apply_after,
        'apply_result': apply_result,
    }


def rotate_tenant_mcp_token(
    tenants_root: Path,
    tenant_id: str,
    *,
    owner_state_dir: Path | None = None,
    restart_if_running: bool = True,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        ctrl_dir = _tenant_control_dir(root, tid, entry)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        container_id = _running_tenant_container(tid, rdir, docker_bin=docker_bin) if restart_if_running else None
        forbidden_tokens, forbidden_hashes, owner_checked = _collect_all_forbidden_credentials(
            root, reg, target_tenant=tid, replacing_file='mcp.token', owner_state_dir=owner_state_dir,
        )
        mpath = ctrl_dir / 'mcp.token'
        old_token = read_strict_token_file(mpath, 'mcp.token') if os.path.lexists(mpath) else None
        if old_token:
            old_hash = sha256_text(old_token)
            forbidden_tokens.add(old_token)
            forbidden_hashes.add(old_hash)
        else:
            old_hash = None

        new_token = _generate_unique_token(forbidden_tokens, forbidden_hashes)
        # Revoke old activation & WeChat bind grants/sessions BEFORE writing the new mcp.token!
        if entry.get('billing_mode') == 'managed':
            _billing_wechat_revoke(
                root, reg, tid,
                clear_auth=False,
                reason='mcp_token_rotated',
                offline=offline,
                docker_bin=docker_bin,
            )
        if entry.get('provision_order_id'):
            _billing_lifecycle(root, reg, tid, 'revoke-activation', offline=offline, docker_bin=docker_bin)
        if old_hash and old_hash not in entry['revoked_token_hashes']:
            entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {old_hash})
        entry['unverified_mcp_hash'] = sha256_text(new_token)
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        atomic_write_private(mpath, new_token + '\n', mode=0o600)
        if os.geteuid() == 0:
            os.chown(mpath, entry['uid'], entry['gid'])

        live_verified = False
        if container_id:
            _restart_tenant(container_id, docker_bin=docker_bin)
            _verify_live_mcp_rotation(container_id, old_token=old_token, new_token=new_token, docker_bin=docker_bin)
            live_verified = True
            entry['unverified_mcp_hash'] = ''
            save_registry(root, reg)
        bcfg = reg.get('billing') or {}
        if (live_verified and bcfg.get('enabled') and bcfg.get('pay_enabled')
                and entry.get('billing_mode') == 'managed' and entry.get('status') == 'active'):
            # The daemon will publish a deferred rotation once live authentication succeeds.
            try:
                _sync_tenant_auth_locked(root, reg, bcfg, offline=offline, docker_bin=docker_bin)
            except TenantError:
                pass
        return {
            'ok': True,
            'tenant_id': tid,
            'mcp_token_path': str(mpath),
            'token_sha256_prefix': sha256_text(new_token)[:12],
            'revoked_count': len(entry['revoked_token_hashes']),
            'owner_collision_checked': owner_checked,
            'restarted': bool(container_id),
            'live_verified': live_verified,
        }


def set_tenant_status(
    tenants_root: Path,
    tenant_id: str,
    new_status: str,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    if new_status not in ('active', 'suspended'):
        raise TenantError(f'无效租户状态：{new_status!r}')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        if new_status == 'active':
            verify_sqlite_tenant_marker(tenant_runtime_dir(root, tid) / 'state.sqlite3', tid)
            entry = reg['tenants'][tid]
            if entry['status'] == 'provisioning':
                raise TenantError('租户仍在开通中，请由开通流程完成就绪核验')
            if entry['status'] == 'suspended':
                _admit_registry_tenant(root, reg, tid, entry['instance_id'], offline=offline, docker_bin=docker_bin)
        else:
            entry = reg['tenants'][tid]
            if entry.get('provision_order_id'):
                _billing_lifecycle(root, reg, tid, 'revoke-activation', offline=offline, docker_bin=docker_bin)
            if entry.get('billing_mode') == 'managed' or entry.get('provision_order_id'):
                _billing_wechat_revoke(
                    root, reg, tid,
                    clear_auth=True,
                    reason='tenant_suspended',
                    offline=offline,
                    docker_bin=docker_bin,
                )
        reg['tenants'][tid]['status'] = new_status
        reg['tenants'][tid]['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {'ok': True, 'tenant_id': tid, 'status': new_status, 'apply_required': True}


def _billing_lifecycle(root, reg, tid, action, *, offline, docker_bin):
    cfg = reg.get('billing') or {}
    if cfg.get('enabled'):
        _run_billing_cli(billing_state_dir(root), [action, tid], uid=cfg['uid'], gid=cfg['gid'],
                         image=cfg['image'], offline=offline, docker_bin=docker_bin)


def _billing_wechat_revoke(
    root: Path,
    reg: dict[str, Any],
    tid: str,
    *,
    clear_auth: bool = False,
    disable_by_admin: bool = False,
    reason: str = 'auth_revoked',
    offline: bool = False,
    docker_bin: str = 'docker',
) -> None:
    cfg = reg.get('billing') or {}
    if not (cfg.get('enabled') and cfg.get('pay_enabled')):
        return
    cli = ['pay-wechat-revoke', tid, '--reason', reason]
    if clear_auth:
        cli.append('--clear-auth')
    if disable_by_admin:
        cli.append('--disable-by-admin')
    _run_billing_cli(
        billing_state_dir(root),
        cli,
        uid=cfg['uid'],
        gid=cfg['gid'],
        image=cfg['image'],
        offline=offline,
        docker_bin=docker_bin,
    )


def delete_tenant(tenants_root: Path, tenant_id: str, *, offline=False, docker_bin='docker') -> dict[str, Any]:
    """Remove tenant from desired registry while retaining runtime data on disk (explicit purge deletes data)."""
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        # Older applied manifests did not record subnets. Preserve the live
        # allocation before removing the desired entry, until apply retires it.
        applied = load_applied(root)
        if tid in applied.get('active_tenants', []) or tenant_network_name(tid) in applied.get('managed_networks', []):
            applied.setdefault('managed_subnets', {})[tid] = reg['tenants'][tid]['subnet_index']
            save_applied(root, applied)
        _billing_lifecycle(root, reg, tid, 'retire-account', offline=offline, docker_bin=docker_bin)
        entry = reg['tenants'].pop(tid)
        reg['retired_token_hashes'][tid] = entry['revoked_token_hashes']
        save_registry(root, reg)
        return {
            'ok': True,
            'tenant_id': tid,
            'removed_from_registry': True,
            'data_retained': True,
            'runtime_dir': str(tenant_runtime_dir(root, tid)),
            'apply_required': True,
        }


def purge_tenant_data(tenants_root: Path, tenant_id: str, *, confirm_tenant_id: str, offline=False, docker_bin='docker') -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    if confirm_tenant_id != tid:
        raise TenantError('请通过 --confirm-purge 精确输入租户 ID 确认永久清除数据')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        applied = load_applied(root)
        if tid in reg['tenants']:
            raise TenantError(f'租户 {tid} 仍在 registry 中，请先执行 delete 并 apply 停用路由与容器')
        managed_c = applied.get('managed_containers') or []
        if (tid in (applied.get('active_tenants') or [])
                or tenant_container_name(tid) in managed_c
                or tenant_wechat_container_name(tid) in managed_c
                or tenant_network_name(tid) in (applied.get('managed_networks') or [])):
            raise TenantError(f'租户 {tid} 仍处于已应用状态，请先执行 apply 下线容器后再 purge')
        tdir = tenant_runtime_dir(root, tid).parent
        retiring = tdir.with_name('.purging-' + tid)
        if tid in reg['retired_token_hashes']:
            _billing_lifecycle(root, reg, tid, 'purge-account', offline=offline, docker_bin=docker_bin)
        if os.path.lexists(retiring):
            if retiring.is_symlink() or not retiring.is_dir() or os.path.lexists(tdir) or tid not in reg['retired_token_hashes']:
                raise TenantError(f'未完成的租户清理目录与登记状态不匹配：{retiring}')
            shutil.rmtree(retiring)
            _fsync_dir(tdir.parent)
            return {'ok': True, 'tenant_id': tid, 'purged': True}
        if not os.path.lexists(tdir):
            return {'ok': True, 'tenant_id': tid, 'purged': False, 'reason': 'already_absent'}
        if tdir.is_symlink():
            raise TenantError(f'拒绝删除符号链接：{tdir}')
        # Preserve credential revocation across an explicit purge and later ID reuse.
        runtime = tenant_runtime_dir(root, tid)
        cdir = tenant_config_dir(root, tid) if (os.path.lexists(tenant_config_dir(root, tid)) and tenant_config_dir(root, tid).is_dir()) else None
        verify_sqlite_tenant_marker(runtime / 'state.sqlite3', tid)
        _, hashes = _collect_state_dir_credentials(runtime, tenant=True, config_dir=cdir)
        wdir = tenant_wechat_dir(root, tid)
        if os.path.lexists(wdir):
            acct = _read_wechat_account(wdir, label=f'待清理租户 {tid}', required=False, strict_mode=True)
            if acct is not None:
                hashes.add(acct['bot_token_hash'])
        retired = reg['retired_token_hashes']
        hashes.update(retired.get(tid, ()))
        retired[tid] = sorted(hashes)
        save_registry(root, reg)
        os.rename(tdir, retiring)
        _fsync_dir(tdir.parent)
        shutil.rmtree(retiring)
        _fsync_dir(tdir.parent)
        return {'ok': True, 'tenant_id': tid, 'purged': True}


def issue_tenant_pair_code(
    tenants_root: Path,
    tenant_id: str,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> str:
    tid = validate_tenant_id(tenant_id)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root, tid)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        cname = tenant_container_name(tid)
        container_id = None if offline else _running_tenant_container(tid, rdir, docker_bin=docker_bin)
        if container_id:
            exec_cmd = [
                'exec', container_id, 'python', '-m', 'ops.cloud_entry', 'pair', '--state-dir', '/data/runtime',
            ]
            if int(entry.get('config_layout_version') or 1) >= 2:
                exec_cmd.extend(['--config-dir', TENANT_CONFIG_MOUNT])
            proc = _run_cmd(
                _docker_cmd(docker_bin) + exec_cmd,
                timeout=20.0,
            )
            return proc.stdout.strip()
        if not offline:
            raise TenantError(f'租户容器 {cname} 未运行；请先执行 apply，或显式传入 --offline')
        env = {
            'PATH': os.environ.get('PATH', os.defpath),
            'PYTHONIOENCODING': 'utf-8',
            'PA_TENANT_MODE': '1',
            'OPA_TENANT_MODE': '1',
            'PA_TENANT_ID': tid,
            'OPA_TENANT_ID': tid,
        }
        identity = {}
        permission_hint = '离线配对需要租户运行账户能够访问运行目录和后端程序。请在容器启动后执行 pair 并省略 --offline。'
        if os.geteuid() == 0:
            identity = {'user': entry['uid'], 'group': entry['gid'], 'extra_groups': []}
        elif (os.geteuid(), os.getegid()) != (entry['uid'], entry['gid']):
            raise TenantError(permission_hint)
        pair_cmd = [sys.executable, '-I', str(REPO_ROOT / 'ops' / 'cloud_entry.py'), 'pair', '--state-dir', str(rdir)]
        if int(entry.get('config_layout_version') or 1) >= 2:
            cdir = tenant_config_dir(root, tid)
            pair_cmd.extend(['--config-dir', str(cdir)])
            env['PA_TENANT_CONFIG_DIR'] = str(cdir)
            env['OPA_TENANT_CONFIG_DIR'] = str(cdir)
        try:
            proc = subprocess.run(
                pair_cmd,
                cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30.0, **identity,
            )
        except PermissionError as exc:
            raise TenantError(permission_hint) from exc
        if proc.returncode != 0:
            if 'Permission denied' in proc.stderr or 'Operation not permitted' in proc.stderr:
                raise TenantError(permission_hint)
            raise TenantError(f'生成配对码失败：{(proc.stderr or proc.stdout).strip()[:300]}')
        return proc.stdout.strip()


# ---------------------------------------------------------------------------
# Deterministic rendering: Caddyfile + compose.tenants.yaml + compose.https.tenants.yaml
# ---------------------------------------------------------------------------
def render_caddyfile(
    active_tenants: list[dict[str, Any]],
    *,
    pay_enabled: bool = False,
    pay_upstream: str = BILLING_PAY_ALIAS,
    admin_socket: str = '/tmp/caddy-admin.sock',
) -> str:
    """Render strict pre-normalization multi-tenant Caddyfile preserving 100% owner compatibility."""
    tenant_ids = sorted(validate_tenant_id(entry['id']) for entry in active_tenants)
    inbox_paths = ' '.join(['/api/inbox', *(f'/t/{tid}/api/inbox' for tid in tenant_ids)])
    lines = [
        '# Auto-generated by ops/tenants.py — DO NOT EDIT MANUALLY.',
        '{',
        f'\tadmin unix/{admin_socket}',
        '}',
        '',
        '{$PA_PUBLIC_DOMAIN} {',
        '\theader {',
        '\t\tStrict-Transport-Security "max-age=31536000; includeSubDomains"',
        '\t\tX-Content-Type-Options "nosniff"',
        '\t\tReferrer-Policy "no-referrer"',
        '\t\tX-Frame-Options "DENY"',
        '\t\t-Server',
        '\t}',
        '',
        '\t@inbox_upload {',
        '\t\tmethod POST',
        f'\t\tpath {inbox_paths}',
        '\t}',
        '\trequest_body @inbox_upload {',
        '\t\tmax_size 24MB',
        '\t}',
        '',
        '\t@not_inbox_upload {',
        '\t\tnot {',
        '\t\t\tmethod POST',
        f'\t\t\tpath {inbox_paths}',
        '\t\t}',
        '\t}',
        '\trequest_body @not_inbox_upload {',
        '\t\tmax_size 12MB',
        '\t}',
        '',
    ]
    # A Caddy route preserves literal handler order across matcher types.
    handlers = [
        '\t# Pre-normalization raw-URI guard BEFORE any payment, tenant, or owner dispatch.',
        '\t@bad_uri expression `{http.request.orig_uri}.matches("' + RAW_URI_BAD_REGEX.replace('\\', '\\\\') + '")`',
        '\thandle @bad_uri {',
        '\t\trespond "Not Found" 404',
        '\t}',
        '',
    ]

    if pay_enabled:
        eff_pay_upstream = validate_docker_name(pay_upstream, '支付门户上游别名')
        handlers.extend([
            f'\t# Public self-service Alipay payment portal & callback (strictly isolated to {eff_pay_upstream}:8791).',
            '\t@pay_portal {',
            '\t\tpath /pay /pay/*',
            '\t}',
            '\thandle @pay_portal {',
            f'\t\treverse_proxy {eff_pay_upstream}:{BILLING_PAY_PORT} {{',
            '\t\t\theader_up -X-Forwarded-For',
            '\t\t\theader_up -X-Real-IP',
            '\t\t\theader_up -X-PA-Client-IP',
            '\t\t\theader_up X-PA-Client-IP {remote_host}',
            '\t\t\theader_up -Cookie',
            '\t\t\theader_down -Set-Cookie',
            '\t\t\theader_down -Alt-Svc',
            '\t\t\theader_down -Location',
            '\t\t\theader_down -Clear-Site-Data',
            '\t\t\theader_down -Service-Worker-Allowed',
            '\t\t\theader_down -Link',
            '\t\t\theader_down -Refresh',
            '\t\t\tflush_interval -1',
            '\t\t}',
            '\t}',
            '',
        ])

    blocked_tenant_str = ' '.join(TENANT_BLOCKED_PATHS)
    for tid in tenant_ids:
        safe = tid.replace('-', '_')
        svc = tenant_service_name(tid)
        handlers.extend([
            f'\t@tenant_{safe} expression `{{http.request.orig_uri}}.startsWith("/t/{tid}/")`',
            f'\thandle @tenant_{safe} {{',
            f'\t\turi strip_prefix /t/{tid}',
            f'\t\t@tenant_{safe}_blocked {{',
            f'\t\t\tpath {blocked_tenant_str}',
            '\t\t}',
            f'\t\thandle @tenant_{safe}_blocked {{',
            '\t\t\trespond "Not Found" 404',
            '\t\t}',
            f'\t\t@tenant_{safe}_api {{',
            '\t\t\tpath /health /api/*',
            '\t\t}',
            f'\t\thandle @tenant_{safe}_api {{',
            f'\t\t\treverse_proxy {svc}:8765 {{',
            '\t\t\t\theader_up -X-Forwarded-For',
            '\t\t\t\theader_up -X-Real-IP',
            '\t\t\t\theader_up -X-PA-Client-IP',
            '\t\t\t\theader_up X-PA-Client-IP {remote_host}',
            '\t\t\t\theader_up -Cookie',
            '\t\t\t\theader_down -Set-Cookie',
            '\t\t\t\theader_down -Alt-Svc',
            '\t\t\t\theader_down -Location',
            '\t\t\t\theader_down -Clear-Site-Data',
            '\t\t\t\theader_down -Service-Worker-Allowed',
            '\t\t\t\theader_down -Link',
            '\t\t\t\theader_down -Refresh',
            '\t\t\t\theader_down Content-Security-Policy "default-src \'none\'; frame-ancestors \'none\'"',
            '\t\t\t\theader_down X-Content-Type-Options "nosniff"',
            '\t\t\t\theader_down X-Frame-Options "DENY"',
            '\t\t\t\tflush_interval -1',
            '\t\t\t}',
            '\t\t}',
            '\t\thandle {',
            '\t\t\trespond "Not Found" 404',
            '\t\t}',
            '\t}',
            '',
        ])

    owner_blocked_str = ' '.join(OWNER_BLOCKED_PATHS)
    handlers.extend([
        '\t# Terminal catch-all for bare, unknown, suspended, or mixed-case /t namespace BEFORE owner routes.',
        '\t@unknown_tenant expression `{http.request.orig_uri}.matches("' + UNKNOWN_TENANT_REGEX.replace('\\', '\\\\') + '")`',
        '\thandle @unknown_tenant {',
        '\t\trespond "Not Found" 404',
        '\t}',
        '',
        '\t# Owner single-tenant routes (unchanged).',
        '\t@blocked_metrics {',
        f'\t\tpath {owner_blocked_str}',
        '\t}',
        '\thandle @blocked_metrics {',
        '\t\trespond "Not Found" 404',
        '\t}',
        '',
        '\t@api {',
        '\t\tpath /health /api/*',
        '\t}',
        '\thandle @api {',
        '\t\treverse_proxy backend:8765 {',
        '\t\t\tflush_interval -1',
        '\t\t}',
        '\t}',
        '',
        '\thandle {',
        '\t\trespond "Not Found" 404',
        '\t}',
    ])
    lines.append('\troute {')
    lines.extend('\t' + line if line else '' for line in handlers)
    lines.extend(['\t}', '}', ''])
    return '\n'.join(lines)


def _yaml_quote(value: str) -> str:
    return json.dumps(str(value), ensure_ascii=False)


def _access_revision(entry: dict[str, Any], billing_cfg: dict[str, Any] | None = None) -> str:
    """Backend startup-config digest (deliberately excludes ordinary WeChat reconnect bot_token churn)."""
    managed = entry.get('billing_mode') == 'managed'
    bcfg = billing_cfg or {}
    pay_domain = str(bcfg.get('pay_public_domain') or '') if (managed and bcfg.get('pay_enabled')) else ''
    return sha256_text(json.dumps([
        _registry_policy(entry),
        entry['revoked_token_hashes'],
        int(entry.get('config_layout_version') or 1),
        bool(entry.get('wechat_enabled')),
        int(entry.get('bridge_token_revision') or 0),
        str(entry.get('billing_mode') or 'byok'),
        int(entry.get('billing_revision') or 0),
        str(bcfg.get('model') or '') if managed else '',
        int(bcfg.get('revision') or 0) if managed else 0,
        pay_domain,
    ], sort_keys=True))


def _sidecar_access_revision(entry: dict[str, Any], billing_cfg: dict[str, Any] | None = None) -> str:
    """WeChat sidecar startup-config digest (changes on WeChat rebind, bridge token rotation, or backend revision)."""
    return sha256_text(json.dumps([
        bool(entry.get('wechat_enabled')),
        int(entry.get('wechat_revision') or 0),
        int(entry.get('bridge_token_revision') or 0),
        int(entry.get('config_layout_version') or 1),
        str(entry.get('wechat_owner_id_hash') or ''),
        str(entry.get('wechat_bot_id_hash') or ''),
        str(entry.get('wechat_bot_token_hash') or ''),
    ], sort_keys=True))


def _billing_config_digest(billing_cfg: dict[str, Any], managed_ids: list[str]) -> str:
    """Internal billing-gateway digest (excludes pay-portal settings so pay edits never recreate :8790)."""
    return sha256_text(json.dumps([
        int(billing_cfg.get('revision') or 0),
        str(billing_cfg.get('model') or ''),
        str(billing_cfg.get('image') or ''),
        sorted(managed_ids),
    ], sort_keys=True))


def _pay_portal_config_digest(billing_cfg: dict[str, Any]) -> str:
    """Public pay-portal digest (STRICTLY excludes tenant list & upstream billing edits so tenant add/remove never recreates /pay!)."""
    return sha256_text(json.dumps([
        bool(billing_cfg.get('pay_enabled')),
        str(billing_cfg.get('pay_mode') or ''),
        int(billing_cfg.get('pay_revision') or 0),
        str(billing_cfg.get('pay_public_domain') or ''),
        str(billing_cfg.get('pay_ingress_subnet') or DEFAULT_BILLING_INGRESS_SUBNET),
        bool(billing_cfg.get('pay_wap_enabled', False)),
        _effective_portal_image(billing_cfg),
    ], sort_keys=True))


def render_tenants_compose(
    tenants_root: Path,
    active_tenants: list[dict[str, Any]],
    *,
    billing_cfg: dict[str, Any] | None = None,
    external_networks: frozenset[str] | set[str] = frozenset(),
) -> str:
    """Render standalone `compose.tenants.yaml` (JSON-subset YAML, zero third-party deps, zero secrets)."""
    services: dict[str, Any] = {}
    networks: dict[str, Any] = {}
    seen_containers: set[str] = set()
    managed_ids: list[str] = []
    bcfg = billing_cfg or {}
    pay_enabled = bool(bcfg.get('enabled') and bcfg.get('pay_enabled'))
    public_pay_url = f"https://{bcfg['pay_public_domain']}/pay" if (pay_enabled and bcfg.get('pay_public_domain')) else ''
    for entry in sorted(active_tenants, key=lambda x: x['id']):
        tid = validate_tenant_id(entry['id'])
        net_key = 'net_' + tid.replace('-', '_')
        net_name = tenant_network_name(tid)
        svc_name = tenant_service_name(tid)
        cname = tenant_container_name(tid)
        if svc_name in services or cname in seen_containers:
            raise TenantError(f'Compose 服务或容器名称冲突：{svc_name} / {cname}')
        seen_containers.add(cname)

        rdir_path = tenant_runtime_dir(tenants_root, tid).resolve()
        rdir = str(rdir_path)
        use_split = int(entry.get('config_layout_version') or 1) >= 2
        cdir_path = tenant_config_dir(tenants_root, tid).resolve() if use_split else rdir_path
        cdir = str(cdir_path)
        mem_mb = int(entry['mem_mb'])
        sched_flag = '1' if entry.get('proactive_scheduler') else '0'
        wechat_enabled = bool(entry.get('wechat_enabled'))
        wechat_flag = '1' if wechat_enabled else '0'
        managed_billing = entry.get('billing_mode') == 'managed'
        if managed_billing:
            if not bcfg.get('enabled'):
                raise TenantError(f'租户 {tid} 已启用托管计费，但未配置计费网关（请先执行 billing init）')
            managed_ids.append(tid)
        access_rev = _access_revision(entry, bcfg)
        sidecar_rev = _sidecar_access_revision(entry, bcfg)
        t_subnet = tenant_subnet(int(entry['subnet_index']))

        env_map: dict[str, str] = {
            'PA_TENANT_MODE': '1',
            'OPA_TENANT_MODE': '1',
            'PA_TENANT_ID': tid,
            'OPA_TENANT_ID': tid,
            'PA_PROACTIVE_SCHEDULER': sched_flag,
            'OPA_PROACTIVE_SCHEDULER': sched_flag,
            'PA_TENANT_WECHAT': wechat_flag,
            'OPA_TENANT_WECHAT': wechat_flag,
            'PA_TRUSTED_PROXY_CIDRS': t_subnet,
            'OPA_TRUSTED_PROXY_CIDRS': t_subnet,
            'PYTHONUNBUFFERED': '1',
            'TZ': 'Asia/Shanghai',
        }
        vols: list[dict[str, Any]] = [{
            'type': 'bind',
            'source': rdir.replace('$', '$$'),
            'target': '/data/runtime',
            'bind': {'create_host_path': False},
        }]
        if use_split:
            env_map['PA_TENANT_CONFIG_DIR'] = TENANT_CONFIG_MOUNT
            env_map['OPA_TENANT_CONFIG_DIR'] = TENANT_CONFIG_MOUNT
            vols.append({
                'type': 'bind',
                'source': cdir.replace('$', '$$'),
                'target': TENANT_CONFIG_MOUNT,
                'read_only': True,
                'bind': {'create_host_path': False},
            })
        if managed_billing:
            env_map.update({
                'PA_TENANT_BILLING_URL': BILLING_GATEWAY_URL,
                'OPA_TENANT_BILLING_URL': BILLING_GATEWAY_URL,
                'PA_TENANT_BILLING_MODEL': str(bcfg['model']),
                'OPA_TENANT_BILLING_MODEL': str(bcfg['model']),
                'PA_TENANT_BILLING_KEY_FILE': f'{TENANT_CONFIG_MOUNT}/billing.key',
                'OPA_TENANT_BILLING_KEY_FILE': f'{TENANT_CONFIG_MOUNT}/billing.key',
            })
            if public_pay_url:
                env_map['PA_PUBLIC_PAY_URL'] = public_pay_url
                env_map['OPA_PUBLIC_PAY_URL'] = public_pay_url
            if not use_split:
                bkey = str((rdir_path / 'billing.key').resolve())
                vols.append({
                    'type': 'bind',
                    'source': bkey.replace('$', '$$'),
                    'target': f'{TENANT_CONFIG_MOUNT}/billing.key',
                    'read_only': True,
                    'bind': {'create_host_path': False},
                })

        serve_cmd = [
            'python', '-m', 'ops.cloud_entry', 'serve',
            '--state-dir', '/data/runtime',
            '--host', '0.0.0.0',
            '--port', '8765',
            '--metrics-port', '0',
        ]
        if use_split:
            serve_cmd.extend(['--config-dir', TENANT_CONFIG_MOUNT])

        services[svc_name] = {
            'container_name': cname,
            'image': entry['image'],
            'pull_policy': 'never',
            'restart': 'unless-stopped',
            'init': True,
            'user': f"{entry['uid']}:{entry['gid']}",
            'read_only': True,
            'tmpfs': ['/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777'],
            'cap_drop': ['ALL'],
            'security_opt': ['no-new-privileges:true'],
            'mem_limit': f'{mem_mb}m',
            'memswap_limit': f'{mem_mb + 128}m',
            'cpus': str(entry['cpus']),
            'pids_limit': int(entry['pids_limit']),
            'environment': env_map,
            'command': serve_cmd,
            'healthcheck': {
                'test': [
                    'CMD', 'python', '-c',
                    'import json,urllib.request,sys; '
                    'r=urllib.request.urlopen("http://127.0.0.1:8765/health",timeout=2); '
                    'd=json.loads(r.read()); '
                    'sys.exit(0 if r.status==200 and d.get("ok") is True and d.get("tenant_mode") is True else 1)',
                ],
                'interval': '10s',
                'timeout': '5s',
                'retries': 3,
            },
            'volumes': vols,
            'networks': [net_key],
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_id': tid,
                'pa.tenant_role': 'backend',
                **({'pa.model_revision': str(entry['model_revision'])} if entry.get('model_revision') else {}),
                'pa.access_revision': access_rev,
            },
            'logging': {
                'driver': 'local',
                'options': {'max-size': '5m', 'max-file': '2'},
            },
        }
        networks[net_key] = {
            'name': net_name,
            'driver': 'bridge',
            'enable_ipv6': False,
            'ipam': {'config': [{'subnet': t_subnet}]},
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_network': 'true',
                'pa.tenant_id': tid,
            },
        }

        if wechat_enabled:
            w_svc = tenant_wechat_service_name(tid)
            w_cname = tenant_wechat_container_name(tid)
            if w_svc in services or w_cname in seen_containers:
                raise TenantError(f'Compose 微信边车服务或容器名称冲突：{w_svc} / {w_cname}')
            seen_containers.add(w_cname)
            wdir = str(tenant_wechat_dir(tenants_root, tid).resolve())
            btok = str((cdir_path / 'bridge.token').resolve())
            services[w_svc] = {
                'container_name': w_cname,
                'image': entry['image'],
                'pull_policy': 'never',
                'restart': 'unless-stopped',
                'init': True,
                'user': f"{entry['uid']}:{entry['gid']}",
                'read_only': True,
                'tmpfs': ['/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777'],
                'cap_drop': ['ALL'],
                'security_opt': ['no-new-privileges:true'],
                'mem_limit': f'{WECHAT_SIDECAR_MEM_MB}m',
                'memswap_limit': f'{WECHAT_SIDECAR_MEMSWAP_MB}m',
                'cpus': WECHAT_SIDECAR_CPUS,
                'pids_limit': WECHAT_SIDECAR_PIDS_LIMIT,
                'network_mode': f'service:{svc_name}',
                'depends_on': {svc_name: {'condition': 'service_healthy'}},
                'environment': {
                    'PA_TENANT_MODE': '1',
                    'OPA_TENANT_MODE': '1',
                    'PYTHONUNBUFFERED': '1',
                    'TZ': 'Asia/Shanghai',
                },
                'command': [
                    'python', '-m', 'bridge.wechat_bridge',
                    '--tenant-mode',
                    '--state-dir', '/data/wechat',
                    '--api-url', 'http://127.0.0.1:8765',
                    '--api-token-file', '/run/personal-agent/bridge.token',
                    'run',
                ],
                'volumes': [
                    {
                        'type': 'bind',
                        'source': wdir.replace('$', '$$'),
                        'target': '/data/wechat',
                        'bind': {'create_host_path': False},
                    },
                    {
                        'type': 'bind',
                        'source': btok.replace('$', '$$'),
                        'target': '/run/personal-agent/bridge.token',
                        'read_only': True,
                        'bind': {'create_host_path': False},
                    },
                ],
                'labels': {
                    'pa.managed_by': 'pa-tenants',
                    'pa.tenant_id': tid,
                    'pa.tenant_role': 'wechat',
                    'pa.access_revision': sidecar_rev,
                },
                'logging': {
                    'driver': 'local',
                    'options': {'max-size': '5m', 'max-file': '2'},
                },
            }

    need_billing_gateway = bool(managed_ids) or pay_enabled
    if need_billing_gateway:
        if not bcfg.get('enabled'):
            raise TenantError('尚未初始化托管计费网关，无法生成计费网关服务')
        bdir = str(billing_state_dir(tenants_root).resolve())
        pdir = str(billing_private_dir(tenants_root).resolve())
        bg_networks: dict[str, Any] = {'billing_egress': {}}
        for tid in managed_ids:
            bg_networks['net_' + tid.replace('-', '_')] = {'aliases': [BILLING_CONTAINER_NAME]}
        services[BILLING_SERVICE_NAME] = {
            'container_name': BILLING_CONTAINER_NAME,
            'image': bcfg['image'],
            'pull_policy': 'never',
            'restart': 'unless-stopped',
            'init': True,
            'user': f"{bcfg['uid']}:{bcfg['gid']}",
            'read_only': True,
            'tmpfs': ['/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777'],
            'cap_drop': ['ALL'],
            'security_opt': ['no-new-privileges:true'],
            'mem_limit': f'{BILLING_MEM_MB}m',
            'memswap_limit': f'{BILLING_MEMSWAP_MB}m',
            'cpus': BILLING_CPUS,
            'pids_limit': BILLING_PIDS_LIMIT,
            'environment': {
                'PYTHONUNBUFFERED': '1',
                'TZ': 'Asia/Shanghai',
            },
            'command': _billing_serve_command(),
            'healthcheck': _billing_healthcheck(),
            'volumes': [
                {
                    'type': 'bind',
                    'source': bdir.replace('$', '$$'),
                    'target': '/data/billing',
                    'bind': {'create_host_path': False},
                },
                {
                    'type': 'bind',
                    'source': pdir.replace('$', '$$'),
                    'target': BILLING_UPSTREAM_MOUNT,
                    'read_only': True,
                    'bind': {'create_host_path': False},
                },
            ],
            'networks': bg_networks,
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_role': 'billing',
                'pa.billing_revision': str(bcfg['revision']),
                'pa.billing_config_digest': _billing_config_digest(bcfg, managed_ids),
            },
            'logging': {
                'driver': 'local',
                'options': {'max-size': '5m', 'max-file': '2'},
            },
        }
        networks['billing_egress'] = {
            'name': BILLING_EGRESS_NETWORK_NAME,
            'driver': 'bridge',
            'enable_ipv6': False,
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_network': 'true',
                'pa.tenant_role': 'billing',
            },
        }
        if pay_enabled:
            ingress_subnet = _validate_pay_ingress_subnet(
                str(bcfg.get('pay_ingress_subnet') or DEFAULT_BILLING_INGRESS_SUBNET)
            )
            pay_ip = _pay_portal_ingress_ip_from_subnet(ingress_subnet)
            portal_image = _effective_portal_image(bcfg)
            services[PAY_PORTAL_SERVICE_NAME] = {
                'container_name': PAY_PORTAL_CONTAINER_NAME,
                'image': portal_image,
                'pull_policy': 'never',
                'restart': 'unless-stopped',
                'init': True,
                'user': f"{bcfg['uid']}:{bcfg['gid']}",
                'read_only': True,
                'tmpfs': ['/tmp:rw,nosuid,nodev,noexec,size=32m,mode=1777'],
                'cap_drop': ['ALL'],
                'security_opt': ['no-new-privileges:true'],
                'mem_limit': f'{PAY_PORTAL_MEM_MB}m',
                'memswap_limit': f'{PAY_PORTAL_MEMSWAP_MB}m',
                'cpus': PAY_PORTAL_CPUS,
                'pids_limit': PAY_PORTAL_PIDS_LIMIT,
                'environment': {
                    'PYTHONUNBUFFERED': '1',
                    'TZ': 'Asia/Shanghai',
                },
                'command': _pay_portal_serve_command(ingress_subnet),
                'healthcheck': _pay_portal_healthcheck(pay_ip),
                'volumes': [{
                    'type': 'bind',
                    'source': bdir.replace('$', '$$'),
                    'target': '/data/billing',
                    'bind': {'create_host_path': False},
                }],
                'networks': {
                    'billing_egress': {},
                    'billing_ingress': {
                        'aliases': [PAY_PORTAL_CONTAINER_NAME, BILLING_PAY_ALIAS],
                        'ipv4_address': pay_ip,
                    },
                },
                'labels': {
                    'pa.managed_by': 'pa-tenants',
                    'pa.tenant_role': 'pay-portal',
                    'pa.pay_revision': str(bcfg.get('pay_revision') or 0),
                    'pa.pay_portal_config_digest': _pay_portal_config_digest(bcfg),
                },
                'logging': {
                    'driver': 'local',
                    'options': {'max-size': '5m', 'max-file': '2'},
                },
            }
            networks['billing_ingress'] = {
                'name': BILLING_INGRESS_NETWORK_NAME,
                'driver': 'bridge',
                'enable_ipv6': False,
                'ipam': {'config': [{'subnet': ingress_subnet}]},
                'labels': {
                    'pa.managed_by': 'pa-tenants',
                    'pa.tenant_network': 'true',
                    'pa.tenant_role': 'billing-ingress',
                },
            }

    ext = frozenset(external_networks)
    if ext:
        known_names = {spec['name'] for spec in networks.values()}
        if not ext <= known_names:
            raise TenantError('存在未声明的外部租户网络')
        for key, spec in list(networks.items()):
            if spec['name'] in ext:
                networks[key] = {
                    'name': spec['name'],
                    'external': True,
                }

    doc = {
        'name': DEFAULT_TENANTS_PROJECT,
        'services': services,
        'networks': networks,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + '\n'


def render_https_override_compose(
    generated_dir: Path,
    active_tenants: list[dict[str, Any]],
    *,
    owner_network: str = DEFAULT_OWNER_NETWORK,
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    pay_enabled: bool = False,
) -> str:
    """Render Caddy Compose override mounting `<tenants_root>/generated` directory for live reload persistence."""
    validate_docker_name(owner_network, '主实例 Docker 网络名')
    gw_networks = ['assistant']
    net_defs: dict[str, Any] = {
        'assistant': {'external': True, 'name': owner_network},
    }
    if pay_enabled:
        gw_networks.append('billing_ingress')
        net_defs['billing_ingress'] = {
            'external': True,
            'name': BILLING_INGRESS_NETWORK_NAME,
        }
    for entry in sorted(active_tenants, key=lambda x: x['id']):
        tid = validate_tenant_id(entry['id'])
        net_key = 'net_' + tid.replace('-', '_')
        gw_networks.append(net_key)
        net_defs[net_key] = {
            'external': True,
            'name': tenant_network_name(tid),
        }
    doc = {
        'services': {
            'https-gateway': {
                'image': validate_image_ref(caddy_image),
                'command': [
                    'caddy', 'run',
                    '--config', '/etc/caddy/generated/Caddyfile',
                    '--adapter', 'caddyfile',
                ],
                'volumes': [{
                    'type': 'bind',
                    'source': str(generated_dir.resolve()).replace('$', '$$'),
                    'target': '/etc/caddy/generated',
                    'read_only': True,
                    'bind': {'create_host_path': False},
                }],
                'networks': gw_networks,
                'labels': {
                    'pa.multitenant_gateway': 'true',
                },
            },
        },
        'networks': net_defs,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + '\n'


def render_all(
    tenants_root: Path,
    *,
    owner_network: str = DEFAULT_OWNER_NETWORK,
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        active = [t for t in reg['tenants'].values() if t['status'] == 'active']
        bcfg = reg.get('billing') or {}
        pay_enabled = bool(bcfg.get('enabled') and bcfg.get('pay_enabled'))
        for t in active:
            verify_sqlite_tenant_marker(tenant_runtime_dir(root, t['id']) / 'state.sqlite3', t['id'])
        # A preview must never change the configuration a running gateway reads on restart.
        gen_dir = ensure_private_dir(root / 'rendered', '预览配置目录', mode=0o755)
        caddy_text = render_caddyfile(active, pay_enabled=pay_enabled)
        tenants_compose_text = render_tenants_compose(root, active, billing_cfg=bcfg)
        https_override_text = render_https_override_compose(
            gen_dir, active, owner_network=owner_network, pay_enabled=pay_enabled,
        )
        # Mode 0644 inside 0755 generated dir so non-root caddy container can read cleanly; zero secrets in generated files!
        atomic_write_private(gen_dir / 'Caddyfile', caddy_text, mode=0o644)
        atomic_write_private(gen_dir / 'compose.tenants.yaml', tenants_compose_text, mode=0o600)
        atomic_write_private(gen_dir / 'compose.https.tenants.yaml', https_override_text, mode=0o600)
        return {
            'ok': True,
            'active_tenants': sorted(t['id'] for t in active),
            'active_wechat_tenants': sorted(t['id'] for t in active if t.get('wechat_enabled')),
            'managed_billing_tenants': sorted(t['id'] for t in active if t.get('billing_mode') == 'managed'),
            'pay_enabled': pay_enabled,
            'generated_dir': str(gen_dir),
            'caddyfile': str(gen_dir / 'Caddyfile'),
            'tenants_compose': str(gen_dir / 'compose.tenants.yaml'),
            'https_override': str(gen_dir / 'compose.https.tenants.yaml'),
        }


# ---------------------------------------------------------------------------
# Admission checks & zero-downtime live apply
# ---------------------------------------------------------------------------
def _available_host_ram_mib() -> int | None:
    meminfo = Path('/proc/meminfo')
    if not meminfo.is_file():
        return None
    try:
        for line in meminfo.read_text(encoding='utf-8').splitlines():
            if line.startswith('MemAvailable:'):
                kb = int(line.split()[1])
                return kb // 1024
    except (OSError, ValueError):
        return None
    return None


def check_admission_headroom(
    tenants_root: Path,
    active_tenants: list[dict[str, Any]],
    *,
    running_tenant_ids: set[str] = frozenset(),
    running_wechat_ids: set[str] = frozenset(),
    need_billing_gateway: bool = False,
    billing_gateway_running: bool = False,
    need_pay_portal: bool = False,
    pay_portal_running: bool = False,
    reserve_ram_mib: int = OWNER_RESERVE_RAM_MIB,
    reserve_disk_bytes: int = OWNER_RESERVE_DISK_BYTES,
) -> dict[str, Any]:
    """Ensure host retains reserved RAM + disk headroom for owner, new backends, sidecars, billing gateway & pay portal."""
    new_tenants = [t for t in active_tenants if t['id'] not in running_tenant_ids]
    new_wechats = [t for t in active_tenants if t.get('wechat_enabled') and t['id'] not in running_wechat_ids]
    new_billing = bool(need_billing_gateway and not billing_gateway_running)
    new_portal = bool(need_pay_portal and not pay_portal_running)
    disk_free = shutil.disk_usage(tenants_root).free
    # An existing shortfall must not prevent an operator from retiring tenants.
    if (new_tenants or new_wechats or new_billing or new_portal) and disk_free < reserve_disk_bytes:
        raise TenantError(
            f'宿主机剩余磁盘不足（可用 {disk_free // (1024 * 1024)} MiB < 主实例预留 {reserve_disk_bytes // (1024 * 1024)} MiB）'
        )
    avail_ram = _available_host_ram_mib()
    # Account for full configured tenant backend RAM (aligned with payment_store.py), WeChat sidecars, billing gateway & portal.
    needed_ram = (
        sum(int(t['mem_mb']) for t in new_tenants)
        + len(new_wechats) * WECHAT_SIDECAR_MEM_MB
        + (BILLING_MEM_MB if new_billing else 0)
        + (PAY_PORTAL_MEM_MB if new_portal else 0)
    )
    if (new_tenants or new_wechats or new_billing or new_portal) and avail_ram is not None and (avail_ram - needed_ram) < reserve_ram_mib:
        raise TenantError(
            f'宿主机可用内存不足（可用 {avail_ram} MiB，新增租户/边车/计费/支付服务预计需 {needed_ram} MiB，需为主实例预留 {reserve_ram_mib} MiB）'
        )
    return {
        'disk_free_mib': disk_free // (1024 * 1024),
        'ram_available_mib': avail_ram,
        'new_tenant_count': len(new_tenants),
        'new_wechat_sidecar_count': len(new_wechats),
        'new_billing_gateway': new_billing,
        'new_pay_portal': new_portal,
    }


def _is_missing_resource_stderr(kind: str, name: str, stderr: str) -> bool:
    # A second diagnostic, partial name, or differently cased name is not proof of absence.
    target = re.escape(name)
    return re.fullmatch(
        rf'(?i:error(?: response from daemon)?: )?'
        rf'(?:(?i:no such (?:{kind}:?|object:)) {target}|{kind} {target} not found)',
        (stderr or '').strip(),
    ) is not None


def _inspect_resource(kind: str, name: str, *, docker_bin: str) -> dict[str, Any] | None:
    try:
        proc = _run_cmd([docker_bin, kind, 'inspect', name], check=False, timeout=15.0)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if kind != 'network':
            raise
        raise TenantError(f'无法检查 Docker {kind} {name}') from exc
    if proc.returncode:
        if proc.returncode == 1 and proc.stdout.strip() in ('', '[]') and _is_missing_resource_stderr(kind, name, proc.stderr):
            return None
        raise TenantError(f'无法检查 Docker {kind} {name}：{proc.stderr.strip()[:300]}')
    doc = parse_strict_json(proc.stdout.encode(), f'Docker {kind} inspect')
    if not isinstance(doc, list) or len(doc) != 1 or not isinstance(doc[0], dict):
        raise TenantError(f'Docker {kind} inspect 响应无效')
    return doc[0]


def _verify_managed_network(
    info: dict[str, Any],
    *,
    network_name: str,
    logical_key: str,
    expected_labels: dict[str, str],
    expected_subnet: str | None,
    allowed_members: set[str],
    expected_id: str | None = None,
) -> set[str]:
    """Validate a live bridge before reuse and after startup, including its attached endpoints."""
    if not isinstance(info, dict) or not info:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（检查结果为空）：{network_name}')
    if info.get('Name') != network_name:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（名称期望 {network_name}，实际 {info.get("Name")!r}）')
    nid = info.get('Id')
    if not isinstance(nid, str) or not HEX64_RE.fullmatch(nid) or (expected_id is not None and nid != expected_id):
        raise TenantError(f'现有 Docker 网络与隔离配置不符（网络 ID 无效或已变化）：{network_name}')
    if info.get('Driver') != 'bridge':
        raise TenantError(f'现有 Docker 网络与隔离配置不符（驱动期望 bridge）：{network_name}')
    if info.get('EnableIPv6') is not False:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（EnableIPv6 必须为 false）：{network_name}')
    if info.get('Internal') is not False:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（Internal 必须为 false）：{network_name}')
    if 'EnableIPv4' in info and info.get('EnableIPv4') is not True:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（EnableIPv4 必须为 true）：{network_name}')
    labels = info.get('Labels')
    if not isinstance(labels, dict):
        raise TenantError(f'现有 Docker 网络与隔离配置不符（缺少标签）：{network_name}')
    if labels.get('com.docker.compose.project') != DEFAULT_TENANTS_PROJECT:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（不属于 {DEFAULT_TENANTS_PROJECT} 项目）：{network_name}')
    if labels.get('com.docker.compose.network') != logical_key:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（逻辑名标签期望 {logical_key}）：{network_name}')
    for lk, lv in expected_labels.items():
        if labels.get(lk) != lv:
            raise TenantError(f'现有 Docker 网络与隔离配置不符（隔离标签 {lk} 不匹配）：{network_name}')
    ipam = info.get('IPAM')
    if not isinstance(ipam, dict):
        raise TenantError(f'现有 Docker 网络与隔离配置不符（缺少 IPAM 配置）：{network_name}')
    configs = ipam.get('Config')
    # Compose may normalize an external declaration to ipam: {}. A live IPv4 bridge
    # must show an actual allocation even if Docker picked the egress subnet.
    if not isinstance(configs, list) or not configs:
        raise TenantError(f'现有 Docker 网络与隔离配置不符（IPAM.Config 无效）：{network_name}')
    subnets: list[str] = []
    for item in configs:
        if not isinstance(item, dict) or not isinstance(item.get('Subnet'), str):
            raise TenantError(f'现有 Docker 网络与隔离配置不符（IPAM 子网条目无效）：{network_name}')
        subnets.append(item['Subnet'])
    if expected_subnet is not None:
        if subnets != [expected_subnet]:
            raise TenantError(f'现有 Docker 网络与隔离配置不符（子网期望 {expected_subnet}，实际 {subnets!r}）：{network_name}')
    else:
        for s in subnets:
            try:
                net_obj = ipaddress.ip_network(s, strict=True)
            except ValueError as exc:
                raise TenantError(f'现有 Docker 网络与隔离配置不符（子网格式无效 {s!r}）：{network_name}') from exc
            if net_obj.version != 4 or '/' not in s:
                raise TenantError(f'现有 Docker 网络与隔离配置不符（包含非 IPv4 子网 {s!r}）：{network_name}')
    endpoints = info.get('Containers')
    if not isinstance(endpoints, dict):
        raise TenantError(f'现有 Docker 网络与隔离配置不符（缺少端点信息）：{network_name}')
    members = set()
    for ep in endpoints.values():
        if (not isinstance(ep, dict) or not isinstance(ep.get('Name'), str)
                or ep['Name'] not in allowed_members or ep.get('IPv6Address')):
            raise TenantError(f'现有 Docker 网络与隔离配置不符（端点异常）：{network_name}')
        members.add(ep['Name'])
    return members


def _inspect_managed_networks(
    network_specs: dict[str, dict[str, Any]],
    *,
    docker_bin: str,
    gateway_name: str,
    billing_tenants: set[str],
    previous: dict[str, dict[str, Any]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Capture verified bridges by physical name. Recheck the plan after Compose resolution."""
    verified = {}
    for logical_key, spec in network_specs.items():
        net_name = str(spec.get('name') or '')
        if not net_name:
            raise TenantError(f'托管网络缺少物理名称：{logical_key}')
        info = _inspect_resource('network', net_name, docker_bin=docker_bin)
        if previous is not None and (info is not None) != (net_name in previous):
            raise TenantError(f'预检期间 Docker 网络状态发生变化，请重试：{net_name}')
        if info is None:
            continue
        ipam_cfg = ((spec.get('ipam') or {}).get('config') or [])
        expected_subnet = str(ipam_cfg[0]['subnet']) if ipam_cfg else None
        expected_labels = dict(spec.get('labels') or {})
        if logical_key == 'billing_egress':
            allowed = {BILLING_CONTAINER_NAME, PAY_PORTAL_CONTAINER_NAME}
        elif logical_key == 'billing_ingress':
            # A legacy dual listener is checked against the running gateway before cutover.
            allowed = {BILLING_CONTAINER_NAME, PAY_PORTAL_CONTAINER_NAME, gateway_name}
        else:
            tid = expected_labels['pa.tenant_id']
            allowed = {tenant_container_name(tid), gateway_name}
            if tid in billing_tenants:
                allowed.add(BILLING_CONTAINER_NAME)
        _verify_managed_network(
            info,
            network_name=net_name,
            logical_key=logical_key,
            expected_labels=expected_labels,
            expected_subnet=expected_subnet,
            allowed_members=allowed,
            expected_id=previous[net_name]['Id'] if previous is not None else None,
        )
        verified[net_name] = info
    return verified


def _is_empty_resolved_ipam(ipam: Any) -> bool:
    if ipam is None:
        return True
    if not isinstance(ipam, dict):
        return False
    for k, v in ipam.items():
        if k == 'config':
            if v not in (None, []):
                return False
        elif k == 'driver':
            if v not in (None, ''):
                return False
        elif k == 'options':
            if v not in (None, {}):
                return False
        else:
            return False
    return True


def _validate_compose_networks_block(
    nets: dict[str, Any],
    expected_specs: dict[str, dict[str, Any]],
    *,
    external_networks: frozenset[str] = frozenset(),
) -> None:
    if not isinstance(nets, dict) or set(nets) != set(expected_specs):
        raise ValueError('networks mismatch')
    for net_key, canonical in expected_specs.items():
        actual = nets.get(net_key)
        if not isinstance(actual, dict):
            raise ValueError(f'network spec invalid: {net_key}')
        net_name = canonical['name']
        if actual.get('name') != net_name:
            raise ValueError(f'network name mismatch: {net_key}')
        if net_name in external_networks:
            if actual.get('external') is not True:
                raise ValueError(f'expected external network: {net_key}')
            extra_keys = set(actual) - {'name', 'external', 'ipam'}
            if extra_keys or ('ipam' in actual and not _is_empty_resolved_ipam(actual.get('ipam'))):
                raise ValueError(f'unexpected attributes on external network: {net_key}')
        else:
            if actual.get('external', False) is not False:
                raise ValueError(f'unauthorized external network: {net_key}')
            if (actual.get('driver') != 'bridge' or actual.get('enable_ipv6') is not False
                    or actual.get('enable_ipv4', True) is not True or actual.get('internal', False) is not False
                    or actual.get('driver_opts')):
                raise ValueError(f'network driver or isolation mismatch: {net_key}')
            if actual.get('labels') != canonical.get('labels'):
                raise ValueError(f'network labels mismatch: {net_key}')
            ipam = actual.get('ipam')
            if 'ipam' in canonical:
                if not isinstance(ipam, dict) or ipam.get('config') != canonical['ipam']['config']:
                    raise ValueError(f'network subnet mismatch: {net_key}')
                ipam = {k: v for k, v in ipam.items() if k != 'config'}
            if not _is_empty_resolved_ipam(ipam):
                raise ValueError(f'network IPAM mismatch: {net_key}')


def _service_network_keys(svc: dict[str, Any]) -> set[str]:
    snets = svc.get('networks')
    if isinstance(snets, dict):
        return set(snets.keys())
    if isinstance(snets, list):
        return {str(k) for k in snets}
    return set()


def _service_is_restricted(svc: dict[str, Any]) -> bool:
    return (
        svc.get('read_only') is True and svc.get('cap_drop') == ['ALL']
        and not any(svc.get(key) for key in ('cap_add', 'privileged', 'ports', 'volumes_from'))
        and any(opt in ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')
                for opt in (svc.get('security_opt') or ()))
    )


def _validate_tenant_services(
    services: dict[str, Any], tenants_root: Path, entry: dict[str, Any],
) -> None:
    """Apply the same resolved service and bind-mount checks to full and targeted starts."""
    tid = entry['id']
    svc_name = tenant_service_name(tid)
    rdir = tenant_runtime_dir(tenants_root, tid).resolve()
    use_split = int(entry.get('config_layout_version') or 1) >= 2
    cdir = tenant_config_dir(tenants_root, tid).resolve() if use_split else rdir

    def check_service(name: str, container: str, mounts: dict[str, tuple[Path, bool]]) -> None:
        svc = services[name]
        volumes = svc.get('volumes') or []
        if (svc.get('container_name') != container
                or svc.get('image') != entry['image']
                or svc.get('user') != f"{entry['uid']}:{entry['gid']}"
                or not _service_is_restricted(svc)
                or len(volumes) != len(mounts) or {v['target'] for v in volumes} != set(mounts)):
            raise ValueError(f'tenant service mismatch: {name}')
        for volume in volumes:
            source, read_only = mounts[volume['target']]
            if (volume.get('type') != 'bind'
                    or Path(volume['source']).resolve() != source
                    or volume.get('read_only', False) is not read_only):
                raise ValueError(f'tenant bind mount mismatch: {name}')

    backend_mounts = {'/data/runtime': (rdir, False)}
    if use_split:
        backend_mounts[TENANT_CONFIG_MOUNT] = (cdir, True)
    elif entry.get('billing_mode') == 'managed':
        backend_mounts[f'{TENANT_CONFIG_MOUNT}/billing.key'] = ((rdir / 'billing.key').resolve(), True)
    check_service(svc_name, tenant_container_name(tid), backend_mounts)
    backend = services[svc_name]
    if backend.get('network_mode') or _service_network_keys(backend) != {'net_' + tid.replace('-', '_')}:
        raise ValueError(f'backend network mismatch: {svc_name}')
    if entry.get('wechat_enabled'):
        sidecar_name = tenant_wechat_service_name(tid)
        check_service(sidecar_name, tenant_wechat_container_name(tid), {
            '/data/wechat': (tenant_wechat_dir(tenants_root, tid).resolve(), False),
            '/run/personal-agent/bridge.token': ((cdir / 'bridge.token').resolve(), True),
        })
        sidecar = services[sidecar_name]
        if sidecar.get('networks') or sidecar.get('network_mode') != f'service:{svc_name}':
            raise ValueError(f'sidecar network mismatch: {sidecar_name}')


def _validate_tenants_compose_model(
    raw: str,
    *,
    tenants_root: Path,
    active_tenants: list[dict[str, Any]],
    billing_cfg: dict[str, Any] | None = None,
    external_networks: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Validate Compose's resolved JSON for `compose.tenants.yaml` before launching any backend, sidecar or billing gateway."""
    model = parse_strict_json(raw.encode(), 'Tenants Compose')
    expected_services: set[str] = set()
    expected_net_specs: dict[str, dict[str, Any]] = {}
    managed_ids: list[str] = []
    bcfg = billing_cfg or {}
    pay_enabled = bool(bcfg.get('enabled') and bcfg.get('pay_enabled'))
    for entry in active_tenants:
        tid = entry['id']
        expected_services.add(tenant_service_name(tid))
        if entry.get('wechat_enabled'):
            expected_services.add(tenant_wechat_service_name(tid))
        if entry.get('billing_mode') == 'managed':
            managed_ids.append(tid)
        expected_net_specs['net_' + tid.replace('-', '_')] = {
            'name': tenant_network_name(tid),
            'driver': 'bridge',
            'enable_ipv6': False,
            'ipam': {'config': [{'subnet': tenant_subnet(entry['subnet_index'])}]},
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_network': 'true',
                'pa.tenant_id': tid,
            },
        }
    need_billing_gateway = bool(managed_ids) or pay_enabled
    ingress_subnet = _validate_pay_ingress_subnet(
        str(bcfg.get('pay_ingress_subnet') or DEFAULT_BILLING_INGRESS_SUBNET)
    ) if pay_enabled else ''
    if need_billing_gateway:
        expected_services.add(BILLING_SERVICE_NAME)
        expected_net_specs['billing_egress'] = {
            'name': BILLING_EGRESS_NETWORK_NAME,
            'driver': 'bridge',
            'enable_ipv6': False,
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_network': 'true',
                'pa.tenant_role': 'billing',
            },
        }
        if pay_enabled:
            expected_services.add(PAY_PORTAL_SERVICE_NAME)
            expected_net_specs['billing_ingress'] = {
                'name': BILLING_INGRESS_NETWORK_NAME,
                'driver': 'bridge',
                'enable_ipv6': False,
                'ipam': {'config': [{'subnet': ingress_subnet}]},
                'labels': {
                    'pa.managed_by': 'pa-tenants',
                    'pa.tenant_network': 'true',
                    'pa.tenant_role': 'billing-ingress',
                },
            }
    try:
        if model['name'] != DEFAULT_TENANTS_PROJECT or set(model['services']) != expected_services:
            raise ValueError('services mismatch')
        _validate_compose_networks_block(
            model.get('networks') or {},
            expected_net_specs,
            external_networks=frozenset(external_networks),
        )
        for entry in active_tenants:
            _validate_tenant_services(model['services'], tenants_root, entry)
        if need_billing_gateway:
            bsvc = model['services'][BILLING_SERVICE_NAME]
            bdir = billing_state_dir(tenants_root).resolve()
            pdir = billing_private_dir(tenants_root).resolve()
            bvols = bsvc.get('volumes') or []
            bvmap = {v.get('target'): v for v in bvols}
            bnets = bsvc.get('networks') or {}
            expected_bnet_keys = {'billing_egress'} | {'net_' + tid.replace('-', '_') for tid in managed_ids}
            healthcheck = bsvc.get('healthcheck') or {}
            expected_healthcheck = _billing_healthcheck()
            if healthcheck.get('disable') or any(
                healthcheck.get(field) != value for field, value in expected_healthcheck.items()
            ):
                raise ValueError('billing-gateway healthcheck mismatch')
            if (bsvc.get('container_name') != BILLING_CONTAINER_NAME
                    or bsvc.get('image') != bcfg.get('image')
                    or bsvc.get('user') != f"{bcfg.get('uid')}:{bcfg.get('gid')}"
                    or not _service_is_restricted(bsvc) or bsvc.get('network_mode')
                    or set(bnets) != expected_bnet_keys
                    or any((bnets['net_' + tid.replace('-', '_')] or {}).get('aliases') != [BILLING_CONTAINER_NAME]
                           for tid in managed_ids)
                    or bsvc.get('command') != _billing_serve_command()
                    or len(bvols) != 2 or set(bvmap) != {'/data/billing', BILLING_UPSTREAM_MOUNT}
                    or bvmap['/data/billing'].get('type') != 'bind'
                    or Path(bvmap['/data/billing']['source']).resolve() != bdir
                    or bvmap['/data/billing'].get('read_only', False) is not False
                    or bvmap[BILLING_UPSTREAM_MOUNT].get('type') != 'bind'
                    or Path(bvmap[BILLING_UPSTREAM_MOUNT]['source']).resolve() != pdir
                    or bvmap[BILLING_UPSTREAM_MOUNT].get('read_only', False) is not True):
                raise ValueError('billing-gateway service mismatch')
            if pay_enabled:
                psvc = model['services'][PAY_PORTAL_SERVICE_NAME]
                pvols = psvc.get('volumes') or []
                pnets = psvc.get('networks') or {}
                pay_ip = _pay_portal_ingress_ip_from_subnet(ingress_subnet)
                phealth = psvc.get('healthcheck') or {}
                expected_phealth = _pay_portal_healthcheck(pay_ip)
                if phealth.get('disable') or any(
                    phealth.get(field) != value for field, value in expected_phealth.items()
                ):
                    raise ValueError('pay-portal healthcheck mismatch')
                pi = pnets.get('billing_ingress') or {}
                p_aliases = pi.get('aliases')
                if (psvc.get('container_name') != PAY_PORTAL_CONTAINER_NAME
                        or psvc.get('image') != _effective_portal_image(bcfg)
                        or psvc.get('user') != f"{bcfg.get('uid')}:{bcfg.get('gid')}"
                        or not _service_is_restricted(psvc) or psvc.get('network_mode')
                        or set(pnets) != {'billing_egress', 'billing_ingress'}
                        or len(pvols) != 1 or pvols[0].get('type') != 'bind'
                        or pvols[0].get('target') != '/data/billing'
                        or Path(pvols[0]['source']).resolve() != bdir
                        or pvols[0].get('read_only', False) is not False
                        or pi.get('ipv4_address') != pay_ip
                        or not isinstance(p_aliases, list) or set(p_aliases) != {PAY_PORTAL_CONTAINER_NAME, BILLING_PAY_ALIAS}
                        or psvc.get('command') != _pay_portal_serve_command(ingress_subnet)):
                    raise ValueError('pay-portal service mismatch')
    except (KeyError, AttributeError, TypeError, ValueError) as exc:
        raise TenantError(f'解析后的租户 Compose 配置不符合隔离规范：{exc}') from exc
    return model


def _validate_gateway_model(
    raw: str, *, generated_dir: Path, data_dir: Path, domain: str, owner_network: str,
    active_ids: list[str], caddy_image: str, gateway_container: str, base_caddyfile: Path,
    pay_enabled: bool = False,
) -> dict[str, Any]:
    """Check Compose's resolved JSON, including interpolated values and merged lists."""
    model = parse_strict_json(raw.encode(), 'HTTPS Compose')
    expected_nets = {'assistant': owner_network}
    if pay_enabled:
        expected_nets['billing_ingress'] = BILLING_INGRESS_NETWORK_NAME
    expected_nets.update({'net_' + tid.replace('-', '_'): tenant_network_name(tid) for tid in active_ids})
    required_mounts = {
        '/etc/caddy/generated': (generated_dir, True),
        '/etc/caddy/Caddyfile': (base_caddyfile, True),
        '/data': (data_dir / 'caddy-data', False),
        '/config': (data_dir / 'caddy-config', False),
    }
    try:
        gw = model['services']['https-gateway']
        volumes = gw['volumes']
        mounts = {v['target']: v for v in volumes}
        ports = [(str(p['published']), p['target'], p.get('protocol', 'tcp')) for p in gw['ports']]
        definitions = model['networks']
        valid = (
            model['name'] == DEFAULT_HTTPS_PROJECT and set(model['services']) == {'https-gateway'}
            and (gw.get('container_name') or model['name'] + '-https-gateway-1') == gateway_container
            and gw['image'] == caddy_image
            and gw['command'] == ['caddy', 'run', '--config', '/etc/caddy/generated/Caddyfile', '--adapter', 'caddyfile']
            and gw['environment']['PA_PUBLIC_DOMAIN'] == domain
            and len(volumes) == len(mounts) and mounts.keys() == required_mounts.keys()
            and all(mounts[target]['type'] == 'bind' and Path(mounts[target]['source']).resolve() == source.resolve()
                    and mounts[target].get('read_only', False) is read_only
                    for target, (source, read_only) in required_mounts.items())
            and sorted(ports) == [('443', 443, 'tcp'), ('80', 80, 'tcp')]
            and all(not p.get('host_ip') or not ipaddress.ip_address(p['host_ip']).is_loopback for p in gw['ports'])
            and set(gw['networks']) == expected_nets.keys() == definitions.keys()
            and all(definitions[key]['name'] == name and definitions[key]['external'] is True
                    for key, name in expected_nets.items())
        )
    except (KeyError, AttributeError, TypeError, ValueError):
        valid = False
    if not valid:
        raise TenantError('合并后的 HTTPS Compose 网关镜像、命令、域名、挂载、端口或网络不符合部署配置')
    return gw


def _gateway_can_reload(
    info: dict[str, Any] | None, service: dict[str, Any], *, owner_network: str,
    managed_networks: set[str],
) -> bool:
    if not info or (info.get('State') or {}).get('Running') is not True:
        return False
    config = info.get('Config') or {}
    nets = set((info.get('NetworkSettings') or {}).get('Networks') or {})
    mounts = {v['Destination']: v for v in info.get('Mounts') or []}
    bindings = (info.get('HostConfig') or {}).get('PortBindings') or {}
    expected_bindings = {
        f"{port['target']}/tcp": [(port.get('host_ip') or '', str(port['published']))]
        for port in service['ports']
    }
    published = {
        key: [(addr.get('HostIp') or '', addr.get('HostPort')) for addr in addresses]
        for key, addresses in bindings.items() if addresses
    }
    expected_env = 'PA_PUBLIC_DOMAIN=' + service['environment']['PA_PUBLIC_DOMAIN']
    return (
        config.get('Image') == service['image'] and config.get('Cmd') == service['command']
        and published == expected_bindings
        and expected_env in (config.get('Env') or [])
        and owner_network in nets and nets <= (managed_networks | {owner_network})
        and all(mounts.get(v['target'], {}).get('Type') == 'bind'
                and Path(mounts[v['target']]['Source']).resolve() == Path(v['source']).resolve()
                and mounts[v['target']].get('RW') is (not v.get('read_only', False))
                for v in service['volumes'] if v['target'] in ('/etc/caddy/generated', '/data', '/config'))
    )


def _validate_caddyfile_in_docker(
    generated_dir: Path,
    *,
    domain: str,
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    docker_bin: str = 'docker',
) -> None:
    validate_domain(domain)
    _run_cmd(
        _docker_cmd(docker_bin) + [
            'run', '--rm', '--network=none',
            '-e', f'PA_PUBLIC_DOMAIN={domain}',
            '-v', f'{generated_dir.resolve()}:/etc/caddy/generated:ro',
            caddy_image,
            'caddy', 'validate',
            '--config', '/etc/caddy/generated/Caddyfile',
            '--adapter', 'caddyfile',
        ],
        timeout=30.0,
    )


def _reload_gateway(name: str, filename: str, *, docker_bin: str, wait_for_start: bool = False) -> None:
    command = [docker_bin, 'exec', name, 'caddy', 'reload',
               '--config', f'/etc/caddy/generated/{filename}', '--adapter', 'caddyfile',
               '--address', 'unix//tmp/caddy-admin.sock']
    deadline = time.monotonic() + 20.0
    while True:
        result = _run_cmd(command, check=False, timeout=30.0)
        if result.returncode == 0:
            return
        if not wait_for_start or time.monotonic() >= deadline:
            raise TenantError(f'Caddy 网关未接受配置：{result.stderr.strip()[:300]}')
        time.sleep(0.5)


def _cleanup_owned_container(container_name: str, *, docker_bin: str = 'docker') -> None:
    info = _inspect_resource('container', container_name, docker_bin=docker_bin)
    if info is None:
        return
    labels = (info.get('Config') or {}).get('Labels') or {}
    if labels.get('pa.managed_by') != 'pa-tenants':
        raise TenantError(f'拒绝移除非 pa-tenants 托管的容器：{container_name}')
    proj = labels.get('com.docker.compose.project')
    if proj is not None and proj != DEFAULT_TENANTS_PROJECT:
        raise TenantError(f'拒绝移除非多租户项目的容器：{container_name}')
    role = labels.get('pa.tenant_role')
    if role == 'billing' and container_name == BILLING_CONTAINER_NAME:
        valid = True
    elif role == 'pay-portal' and container_name == PAY_PORTAL_CONTAINER_NAME:
        valid = True
    else:
        raw_tid = labels.get('pa.tenant_id')
        expected_backend = tenant_container_name(raw_tid)
        expected_wechat = tenant_wechat_container_name(raw_tid)
        valid_backend = container_name == expected_backend and role in (None, '', 'backend')
        valid_wechat = container_name == expected_wechat and role == 'wechat'
        valid = valid_backend or valid_wechat
    if not valid:
        raise TenantError(f'拒绝移除角色或名称不匹配的托管容器：{container_name}')
    cid = str(info.get('Id') or '')
    target = cid if HEX64_RE.fullmatch(cid) else container_name
    _run_cmd([docker_bin, 'rm', '-f', target], timeout=30.0)


def _cleanup_owned_network(network_name: str, *, docker_bin: str = 'docker') -> None:
    info = _inspect_resource('network', network_name, docker_bin=docker_bin)
    if info is None:
        return
    if info.get('Name') != network_name:
        raise TenantError(f'拒绝移除名称不匹配的托管网络：{network_name}')
    labels = info.get('Labels')
    if not isinstance(labels, dict):
        raise TenantError(f'拒绝移除缺少标签的托管网络：{network_name}')
    if network_name == BILLING_EGRESS_NETWORK_NAME:
        logical_key = 'billing_egress'
        owned = labels.get('pa.tenant_role') == 'billing'
    elif network_name == BILLING_INGRESS_NETWORK_NAME:
        logical_key = 'billing_ingress'
        owned = labels.get('pa.tenant_role') == 'billing-ingress'
    else:
        tid = validate_tenant_id(labels.get('pa.tenant_id'))
        logical_key = 'net_' + tid.replace('-', '_')
        owned = tenant_network_name(tid) == network_name
    if (not owned or labels.get('pa.managed_by') != 'pa-tenants'
            or labels.get('pa.tenant_network') != 'true'
            or labels.get('com.docker.compose.project') != DEFAULT_TENANTS_PROJECT
            or labels.get('com.docker.compose.network') != logical_key):
        raise TenantError(f'拒绝移除非 pa-tenants 托管的网络：{network_name}')
    if info.get('Containers') != {}:
        raise TenantError(f'拒绝移除仍有活跃端点或端点状态未知的托管网络：{network_name}')
    nid = info.get('Id')
    if not isinstance(nid, str) or not HEX64_RE.fullmatch(nid):
        raise TenantError(f'拒绝移除缺少有效 ID 的托管网络：{network_name}')
    _run_cmd([docker_bin, 'network', 'rm', nid], timeout=20.0)


def _wechat_commit_intent_path(tenants_root: Path, tenant_id: str) -> Path:
    tid = validate_tenant_id(tenant_id)
    path = tenants_root / 'tenants' / tid / WECHAT_BIND_COMMIT_INTENT_NAME
    _check_no_symlink_components(path, '微信提交意图文件')
    return path


def _read_wechat_commit_intent(path: Path) -> dict[str, Any] | None:
    if not os.path.lexists(path):
        return None
    if path.is_symlink() or not path.is_file():
        raise TenantError(f'微信提交意图路径无效：{path}')
    raw = read_regular_file_bounded(path, max_bytes=16 * 1024, label=WECHAT_BIND_COMMIT_INTENT_NAME, mode=0o600)
    doc = parse_strict_json(raw, WECHAT_BIND_COMMIT_INTENT_NAME)
    if not isinstance(doc, dict) or doc.get('version') != 1:
        raise TenantError(f'微信提交意图文件结构无效：{path}')
    return doc


def _write_wechat_commit_intent(path: Path, intent: dict[str, Any]) -> None:
    atomic_write_private(path, json.dumps(intent, ensure_ascii=False, indent=2) + '\n', mode=0o600)


def _iter_wechat_commit_intents(tenants_root: Path) -> list[Path]:
    tbase = tenants_root / 'tenants'
    if not tbase.is_dir():
        return []
    found: list[Path] = []
    for child in sorted(tbase.iterdir()):
        if child.name.startswith('.') or child.is_symlink() or not child.is_dir():
            continue
        if not TENANT_ID_RE.fullmatch(child.name) or child.name in RESERVED_TENANT_IDS:
            continue
        ipath = child / WECHAT_BIND_COMMIT_INTENT_NAME
        if os.path.lexists(ipath):
            found.append(ipath)
    return found


def _finish_wechat_bind_session_best_effort(
    root: Path,
    bcfg: dict[str, Any],
    *,
    session_id: str,
    worker_id: str,
    lease_gen: int,
    outcome: str,
    error_code: str = '',
    error_message: str = '',
    force_recover: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> bool:
    if not bcfg.get('enabled'):
        return False
    cli = [
        'pay-wechat-finish-session', session_id,
        '--worker-id', worker_id,
        '--lease-gen', str(lease_gen),
        '--outcome', outcome,
    ]
    if error_code:
        cli.extend(['--error-code', error_code[:64]])
    if error_message:
        cli.extend(['--error-message', error_message[:180]])
    if force_recover:
        cli.append('--force-recover')
    try:
        _run_billing_cli(
            billing_state_dir(root),
            cli,
            uid=bcfg['uid'],
            gid=bcfg['gid'],
            image=bcfg['image'],
            offline=offline,
            docker_bin=docker_bin,
        )
        return True
    except (TenantError, OSError, subprocess.TimeoutExpired):
        return False


def _reconcile_commit_intents_before_apply_locked(
    root: Path,
    reg: dict[str, Any],
    bcfg: dict[str, Any],
    *,
    offline_billing: bool = False,
    docker_bin: str = 'docker',
) -> list[tuple[Path, dict[str, Any]]]:
    """Resolve uncommitted/stale WeChat commit intents BEFORE apply; return post-registry intents to finalize AFTER apply."""
    pending_post_apply: list[tuple[Path, dict[str, Any]]] = []
    for ipath in _iter_wechat_commit_intents(root):
        try:
            intent = _read_wechat_commit_intent(ipath)
        except TenantError as exc:
            raise TenantError('微信提交意图无法校验，需要检查恢复记录') from exc
        if intent is None:
            continue
        sid = str(intent.get('session_id') or '')
        tid = str(intent.get('tenant_id') or '')
        iid = str(intent.get('instance_id') or '')
        wid = str(intent.get('worker_id') or 'recover-host')
        lgen = int(intent.get('lease_gen') or 0)
        from_rev = int(intent.get('from_wechat_revision') or 0)
        target_rev = int(intent.get('target_wechat_revision') or 0)
        if ipath.parent.name != tid or target_rev != from_rev + 1 or not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
            raise TenantError('微信提交意图与其路径或修订不符')
        entry = reg['tenants'].get(tid)
        status_changed = entry is None or entry.get('instance_id') != iid or entry.get('status') != 'active'
        if status_changed:
            error_code, error_message = 'tenant_changed', '租户状态已变更，微信绑定已中止'
        else:
            cur_rev = int(entry.get('wechat_revision') or 0)
            if intent.get('rollback_first_bind') and (
                cur_rev == target_rev or (cur_rev == target_rev + 1 and not entry.get('wechat_enabled'))
            ):
                wdir = tenant_wechat_dir(root, tid)
                _stop_verified_tenant_wechat_sidecar(tid, wdir=wdir, docker_bin=docker_bin)
                wstate = wdir / 'state.json'
                bpath = _tenant_control_dir(root, tid, entry) / 'bridge.token'
                if cur_rev == target_rev:
                    if not intent.get('had_bridge_token') and bpath.exists():
                        btok = read_strict_token_file(bpath, f'{tid}/bridge.token', mode=0o600)
                        entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {sha256_text(btok)})
                    entry.update(wechat_enabled=False, wechat_owner_id_hash='', wechat_bot_id_hash='',
                                 wechat_bot_token_hash='', wechat_revision=target_rev + 1, updated_at=utc_now_iso())
                    save_registry(root, reg)
                if not intent.get('had_bridge_token'):
                    bpath.unlink(missing_ok=True)
                if not intent.get('had_wechat_state'):
                    wstate.unlink(missing_ok=True)
                cur_rev = target_rev + 1
                error_code, error_message = 'apply_failed', '微信边车启动校验失败，请稍后重试或联系管理员'
            elif cur_rev == from_rev:
                wdir = tenant_wechat_dir(root, tid)
                wstate = wdir / 'state.json'
                # Reconnect can install a fresh upstream token before committing its registry revision.
                # Roll forward only the exact owner/bot/token validated before the durable mutation boundary.
                if intent.get('prev_wechat_enabled') and intent.get('mutation_started'):
                    acct = _read_wechat_account(wdir, label=f'租户 {tid} 提交恢复', required=True, strict_mode=True)
                    assert acct is not None
                    if (acct['owner_id_hash'] != entry.get('wechat_owner_id_hash')
                            or acct['bot_id_hash'] != entry.get('wechat_bot_id_hash')):
                        raise TenantError('恢复微信提交时发现已有账号身份不符')
                    if acct['bot_token_hash'] == intent.get('target_bot_token_hash'):
                        entry['wechat_bot_token_hash'] = acct['bot_token_hash']
                        entry['wechat_revision'] = target_rev
                        entry['updated_at'] = utc_now_iso()
                        save_registry(root, reg)
                        cur_rev = target_rev
                    elif acct['bot_token_hash'] == entry.get('wechat_bot_token_hash'):
                        # The old sidecar may have been stopped. Reapply and verify it before reporting failure.
                        pending_post_apply.append((ipath, {**intent, 'restore_previous': True}))
                        continue
                    else:
                        raise TenantError('恢复微信提交时发现已有凭据指纹不符')
                elif not intent.get('prev_wechat_enabled') and not intent.get('prev_wechat_owner_id_hash'):
                    if intent.get('mutation_started', True) and not intent.get('had_wechat_state') and not wstate.is_symlink():
                        wstate.unlink(missing_ok=True)
                    if intent.get('had_bridge_token') is False:
                        bridge_token = _tenant_control_dir(root, tid, entry) / 'bridge.token'
                        if not bridge_token.is_symlink():
                            bridge_token.unlink(missing_ok=True)
                error_code, error_message = 'commit_interrupted', '提交过程被中断，请重新扫码绑定'
            else:
                error_code, error_message = 'superseded', '微信配置已被后续操作更新，请重新确认状态'
            if cur_rev == target_rev and entry.get('wechat_enabled'):
                pending_post_apply.append((ipath, intent))
                continue
        if _finish_wechat_bind_session_best_effort(
            root, bcfg, session_id=sid, worker_id=wid, lease_gen=lgen,
            outcome='failed', error_code=error_code, error_message=error_message,
            force_recover=True, offline=offline_billing, docker_bin=docker_bin,
        ):
            ipath.unlink(missing_ok=True)
            _fsync_dir(ipath.parent)
    return pending_post_apply


def _finalize_commit_intents_after_apply_locked(
    root: Path,
    bcfg: dict[str, Any],
    pending_intents: list[tuple[Path, dict[str, Any]]],
    *,
    active_wechat_ids: list[str],
    offline_billing: bool = False,
    docker_bin: str = 'docker',
) -> None:
    active_set = set(active_wechat_ids)
    for ipath, intent in pending_intents:
        tid = str(intent.get('tenant_id') or '')
        if tid not in active_set:
            continue
        ok = _finish_wechat_bind_session_best_effort(
            root, bcfg,
            session_id=str(intent['session_id']),
            worker_id=str(intent.get('worker_id') or 'recover-host'),
            lease_gen=int(intent.get('lease_gen') or 0),
            outcome='failed' if intent.get('restore_previous') else 'completed',
            error_code='commit_interrupted' if intent.get('restore_previous') else '',
            error_message='提交过程被中断，请重新扫码绑定' if intent.get('restore_previous') else '',
            force_recover=True,
            offline=offline_billing,
            docker_bin=docker_bin,
        )
        if ok:
            ipath.unlink(missing_ok=True)
            _fsync_dir(ipath.parent)


def _backfill_missing_instance_ids_locked(root: Path, reg: dict[str, Any]) -> bool:
    """Assign persistent instance_id to active/suspended legacy tenants missing one after verifying SQLite marker."""
    changed = False
    for tid, entry in sorted(reg['tenants'].items()):
        if entry['status'] not in ('active', 'suspended') or entry.get('instance_id'):
            continue
        try:
            verify_sqlite_tenant_marker(tenant_runtime_dir(root, tid) / 'state.sqlite3', tid)
        except (TenantError, OSError):
            continue
        entry['instance_id'] = secrets.token_hex(16)
        entry['updated_at'] = utc_now_iso()
        changed = True
    if changed:
        save_registry(root, reg)
    return changed


def _verify_apply_credentials(
    root: Path, reg: dict[str, Any], active: list[dict[str, Any]], eff_owner_state_dir: Path,
    migration_ids: set[str],
) -> None:
    unavailable = {h for entry in reg['tenants'].values() for h in entry['revoked_token_hashes']}
    unavailable.update(h for hashes in reg['retired_token_hashes'].values() for h in hashes)
    if active:
        owner_rt = _resolve_owner_runtime_dir(eff_owner_state_dir)
        _, owner_hashes = _collect_state_dir_credentials(owner_rt, tenant=False)
        unavailable.update(owner_hashes)
    for entry in active:
        cdir = tenant_config_dir(root, entry['id']) if int(entry.get('config_layout_version') or 1) >= 2 else None
        credentials = _verify_activation(tenant_runtime_dir(root, entry['id']), entry, config_dir=cdir)
        if entry['id'] in migration_ids:
            _, tokens = _read_migration_controls(root, entry)
            credentials.update(sha256_text(tok) for tok in tokens)
            _, forbidden, _ = _collect_all_forbidden_credentials(
                root, reg, target_tenant=entry['id'], exclude_target_credentials=True, owner_state_dir=eff_owner_state_dir,
            )
            if forbidden & credentials:
                raise TenantError(f"租户 {entry['id']} 的迁移凭据与主实例、其他租户或吊销记录冲突")
        if unavailable & credentials:
            raise TenantError(f"租户 {entry['id']} 的凭据与主实例、其他租户或吊销记录冲突")
        unavailable.update(credentials)


def apply_tenants(
    tenants_root: Path,
    *,
    https_env_file: Path | None = None,
    owner_state_dir: Path | None = None,
    base_https_compose: Path | None = None,
    owner_network: str | None = None,
    gateway_container: str = 'personal-agent-https-https-gateway-1',
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    docker_bin: str = 'docker',
    skip_admission_check: bool = False,
    skip_firewall_check: bool = False,
    offline_billing: bool = False,
    _provision_target: tuple[str, str, str] | None = None,
) -> dict[str, Any]:
    """Validate candidates, reconcile billing gateway, tenant backends/sidecars/networks, and live-reload Caddy."""
    base_compose = Path(base_https_compose) if base_https_compose else (REPO_ROOT / 'ops' / 'compose.https.yaml')
    if not base_compose.is_file():
        raise TenantError(f'缺少基础 HTTPS Compose 文件：{base_compose}')
    validate_docker_name(gateway_container, 'HTTPS 网关容器名')

    # Validate operator paths before the lock can create files or change permissions.
    env_path = Path(https_env_file).expanduser() if https_env_file else (DEFAULT_HTTPS_DATA_DIR / 'https.env')
    if not env_path.is_file():
        raise TenantError(f'缺少 HTTPS 配置文件：{env_path}（请通过 --https-env 指定）')
    env_vals = parse_env_file(env_path)
    domain = validate_domain(env_vals.get('PA_PUBLIC_DOMAIN', ''))
    data_dir = Path(env_vals.get('PA_DATA_DIR', '')).expanduser()
    if not data_dir.is_absolute():
        raise TenantError('https.env 的 PA_DATA_DIR 必须是绝对路径')
    validate_roots_disjoint(tenants_root, owner_state_dir=owner_state_dir, https_data_dir=data_dir)

    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        applied = load_applied(root)
        # Check firewall unconditionally BEFORE any mutation/recovery whenever tenants, payment, or provisioning is active (I-2).
        bcfg_initial: dict[str, Any] = reg.get('billing') or {}
        initial_pay_enabled = bool(bcfg_initial.get('enabled') and bcfg_initial.get('pay_enabled'))
        eff_owner_state_dir = owner_state_dir or data_dir
        candidate_ids = {tid for tid, entry in reg['tenants'].items() if entry['status'] == 'active'}
        if _provision_target:
            candidate_ids.add(_provision_target[0])
        if (candidate_ids or initial_pay_enabled or _provision_target) and not skip_firewall_check:
            _verify_linux_tenant_firewall()
        if candidate_ids:
            owner_rt = _resolve_owner_runtime_dir(eff_owner_state_dir)
            if os.path.lexists(owner_rt / 'search_provider.json'):
                peer_hashes = set()
                for tid in candidate_ids:
                    t_entry = reg['tenants'].get(tid)
                    t_cdir = tenant_config_dir(root, tid) if _tenant_uses_split_config(root, tid, t_entry) else None
                    _, hashes = _collect_state_dir_credentials(tenant_runtime_dir(root, tid), tenant=True, config_dir=t_cdir)
                    peer_hashes.update(hashes)
                _collect_state_dir_credentials(owner_rt, tenant=False, peer_hashes=peer_hashes)
        _backfill_missing_instance_ids_locked(root, reg)
        pending_commit_intents = _reconcile_commit_intents_before_apply_locked(
            root, reg, bcfg_initial, offline_billing=offline_billing, docker_bin=docker_bin,
        )
        active = [t for t in reg['tenants'].values() if t['status'] == 'active']
        staged = None
        if _provision_target is not None:
            tid, iid, oid = _provision_target
            entry = reg['tenants'].get(tid)
            if (entry is None or entry['instance_id'] != iid or entry.get('provision_order_id') != oid
                    or entry['status'] not in ('provisioning', 'active')):
                raise _PermanentProvisionError('待开通租户的归属或状态已变更')
            if entry['status'] == 'provisioning':
                staged = entry
                active.append(staged)
        active.sort(key=lambda entry: entry['id'])
        migration_ids = {
            e['id'] for e in active if not e.get('keep_legacy_config_layout') and (
                int(e.get('config_layout_version') or 1) < 2
                or os.path.lexists(_config_migration_journal_path(root, e['id']))
            )
        }
        active_ids = [t['id'] for t in active]
        wechat_active = [t for t in active if t.get('wechat_enabled')]
        wechat_active_ids = [t['id'] for t in wechat_active]
        managed_active = [t for t in active if t.get('billing_mode') == 'managed']
        managed_active_ids = [t['id'] for t in managed_active]
        bcfg: dict[str, Any] = reg.get('billing') or {}
        pay_enabled = bool(bcfg.get('enabled') and bcfg.get('pay_enabled'))
        need_billing_gateway = bool(managed_active) or pay_enabled
        if need_billing_gateway:
            bcfg = _require_billing_cfg(reg)
            bdir = billing_state_dir(root)
            _ensure_private_upstream_locked(root, bcfg)
            db_path = bdir / 'billing.sqlite3'
            if not db_path.is_file() or db_path.is_symlink():
                raise TenantError(f'计费网关缺少账本数据库：{db_path}（请先执行 billing init）')
            if pay_enabled:
                for pfname, lim in (('alipay.json', 256 * 1024), ('plans.json', 128 * 1024), ('claim_seal.key', 4096)):
                    pfpath = bdir / pfname
                    if not pfpath.is_file() or pfpath.is_symlink():
                        raise TenantError(f'自助支付缺少配置文件：{pfpath}（请先执行 pay init）')
                    read_regular_file_bounded(pfpath, max_bytes=lim, label=pfname, mode=0o600)

        _verify_apply_credentials(root, reg, active, eff_owner_state_dir, migration_ids)

        if wechat_active:
            # Verify each active WeChat tenant against host owner, non-active peers (suspended/disabled/unpurged), and each other.
            used_owner_h: set[str] = set()
            used_bot_h: set[str] = set()
            used_tok_h: set[str] = set()
            for entry in wechat_active:
                tid = entry['id']
                peer_o, peer_b, peer_t, _ = _collect_all_wechat_identities(
                    root, reg, exclude_tenant=tid, owner_state_dir=eff_owner_state_dir,
                )
                acct = _verify_wechat_activation(
                    root, entry,
                    used_owner_hashes=used_owner_h | peer_o,
                    used_bot_hashes=used_bot_h | peer_b,
                    used_token_hashes=used_tok_h | peer_t,
                )
                used_owner_h.add(acct['owner_id_hash'])
                used_bot_h.add(acct['bot_id_hash'])
                used_tok_h.add(acct['bot_token_hash'])

        env_net_vals = {
            v.strip()
            for v in (env_vals.get('OPA_DOCKER_NETWORK'), env_vals.get('PA_DOCKER_NETWORK'))
            if isinstance(v, str) and v.strip()
        }
        if len(env_net_vals) > 1:
            raise TenantError('PA_DOCKER_NETWORK 与 OPA_DOCKER_NETWORK 不一致')
        eff_owner_net = (
            owner_network
            or next(iter(env_net_vals), None)
            or applied.get('owner_network')
            or DEFAULT_OWNER_NETWORK
        )
        validate_docker_name(eff_owner_net, '主实例 Docker 网络名')

        if eff_owner_net.startswith('pa-tenant-net-') or eff_owner_net in (BILLING_EGRESS_NETWORK_NAME, BILLING_INGRESS_NETWORK_NAME):
            raise TenantError('主实例网络不能使用租户或计费网络')

        running_ids = {tid for tid in active_ids if _container_running(tenant_container_name(tid), docker_bin=docker_bin)}
        running_wechat_ids = {
            tid for tid in wechat_active_ids
            if _container_running(tenant_wechat_container_name(tid), docker_bin=docker_bin)
        }
        billing_running = bool(need_billing_gateway and _container_running(BILLING_CONTAINER_NAME, docker_bin=docker_bin))
        portal_running = bool(pay_enabled and _container_running(PAY_PORTAL_CONTAINER_NAME, docker_bin=docker_bin))
        admission = None
        if not skip_admission_check:
            admission = check_admission_headroom(
                root, active,
                running_tenant_ids=running_ids,
                running_wechat_ids=running_wechat_ids,
                need_billing_gateway=need_billing_gateway,
                billing_gateway_running=billing_running,
                need_pay_portal=pay_enabled,
                pay_portal_running=portal_running,
            )

        # Offline bootstrap can record a local tag. Pin it before the first deployment.
        pinned_new_image = False
        for entry in active:
            pinned = _resolve_pinned_image(entry['image'], docker_bin=docker_bin)
            if pinned != entry['image']:
                entry['image'] = pinned
                pinned_new_image = True
        if need_billing_gateway:
            pinned_b = _resolve_pinned_image(bcfg['image'], docker_bin=docker_bin)
            _verify_billing_image_has_health_probe(
                pinned_b, user=f"{bcfg['uid']}:{bcfg['gid']}", require_role_mode=True, docker_bin=docker_bin,
            )
            if pinned_b != bcfg['image']:
                bcfg['image'] = pinned_b
                reg['billing'] = bcfg
                pinned_new_image = True
            if pay_enabled:
                raw_portal_img = _effective_portal_image(bcfg)
                pinned_p = _resolve_pinned_image(raw_portal_img, docker_bin=docker_bin)
                if pinned_p != pinned_b:
                    _verify_billing_image_has_health_probe(
                        pinned_p, user=f"{bcfg['uid']}:{bcfg['gid']}", require_role_mode=True, docker_bin=docker_bin,
                    )
                if pinned_p != bcfg.get('portal_image'):
                    bcfg['portal_image'] = pinned_p
                    reg['billing'] = bcfg
                    pinned_new_image = True

        # Render candidate files into staging-validated generated directory
        gen_dir = ensure_private_dir(root / 'generated', '生成配置目录', mode=0o755)
        caddy_text = render_caddyfile(active, pay_enabled=pay_enabled)
        # Validate the final mount layout without publishing config/ or mutating the registry.
        planned_active = [
            dict(e, config_layout_version=2) if e['id'] in migration_ids else e for e in active
        ]
        desired_compose_text = render_tenants_compose(root, planned_active, billing_cfg=bcfg)
        desired_doc = parse_strict_json(desired_compose_text.encode('utf-8'), 'Desired Tenants Compose')
        # Inspect any already-existing managed bridges fail-closed; verified live bridges attach as external
        # so Compose v2 never attempts destructive config-hash network removal across rolling upgrades.
        # A billing gateway may still be connected while managed billing is being disabled.
        billing_members = set(managed_active_ids) | set(applied.get('managed_billing_tenants') or ())
        inspected = _inspect_managed_networks(
            desired_doc['networks'], docker_bin=docker_bin, gateway_name=gateway_container,
            billing_tenants=billing_members,
        )
        external_networks = frozenset(inspected)
        tenants_compose_text = render_tenants_compose(
            root, planned_active, billing_cfg=bcfg, external_networks=external_networks,
        )
        https_override_text = render_https_override_compose(
            gen_dir, active, owner_network=eff_owner_net, caddy_image=caddy_image, pay_enabled=pay_enabled,
        )

        # Validate candidate Caddyfile in an isolated temp dir BEFORE replacing live generated/Caddyfile!
        val_dir = Path(tempfile.mkdtemp(prefix='.caddy-validate-', dir=str(root)))
        os.chmod(val_dir, 0o755)
        try:
            atomic_write_private(val_dir / 'Caddyfile', caddy_text, mode=0o644)
            _validate_caddyfile_in_docker(val_dir, domain=domain, caddy_image=caddy_image, docker_bin=docker_bin)
        finally:
            shutil.rmtree(val_dir, ignore_errors=True)

        # Write verified generated configs
        atomic_write_private(gen_dir / 'compose.tenants.yaml', tenants_compose_text, mode=0o600)
        atomic_write_private(gen_dir / 'compose.https.tenants.yaml', https_override_text, mode=0o600)

        # Validate merged HTTPS Compose model before touching gateway
        https_compose = [docker_bin, 'compose', '-p', DEFAULT_HTTPS_PROJECT,
                         '-f', str(base_compose), '-f', str(gen_dir / 'compose.https.tenants.yaml'),
                         '--env-file', str(env_path)]
        result = _run_cmd(https_compose + ['config', '--format', 'json'], timeout=30.0)
        gateway = _validate_gateway_model(
            result.stdout, generated_dir=gen_dir, data_dir=data_dir, domain=domain,
            owner_network=eff_owner_net, active_ids=active_ids, caddy_image=caddy_image,
            gateway_container=gateway_container, base_caddyfile=base_compose.parent / 'Caddyfile',
            pay_enabled=pay_enabled,
        )
        gw_info = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
        if gw_info is not None:
            labels = (gw_info.get('Config') or {}).get('Labels') or {}
            if (labels.get('com.docker.compose.project') != DEFAULT_HTTPS_PROJECT
                    or labels.get('com.docker.compose.service') != 'https-gateway'):
                raise TenantError('现有 HTTPS 网关容器与指定的 Compose 项目或服务不匹配')

        # Validate resolved Tenants Compose model BEFORE starting any billing gateway, pay portal, backend or WeChat sidecar!
        tenants_compose_cmd = _docker_cmd(docker_bin) + [
            'compose', '-p', DEFAULT_TENANTS_PROJECT, '-f', str(gen_dir / 'compose.tenants.yaml'),
        ]
        if active or need_billing_gateway:
            tcfg = _run_cmd(tenants_compose_cmd + ['config', '--format', 'json'], timeout=30.0)
            _validate_tenants_compose_model(
                tcfg.stdout,
                tenants_root=root,
                active_tenants=planned_active,
                billing_cfg=bcfg,
                external_networks=external_networks,
            )
            inspected = _inspect_managed_networks(
                desired_doc['networks'], docker_bin=docker_bin, gateway_name=gateway_container,
                billing_tenants=billing_members, previous=inspected,
            )

        if need_billing_gateway:
            existing_billing_info = _inspect_resource('container', BILLING_CONTAINER_NAME, docker_bin=docker_bin) or {}
            existing_billing_nets = ((existing_billing_info.get('NetworkSettings') or {}).get('Networks')) or {}
            legacy_dual_listener = bool(
                (existing_billing_info.get('State') or {}).get('Running') is True
                and BILLING_INGRESS_NETWORK_NAME in existing_billing_nets
            )
            if pay_enabled:
                subnet = bcfg['pay_ingress_subnet']
                pay_ip_check = _pay_portal_ingress_ip_from_subnet(subnet)
                bridge = inspected.get(BILLING_INGRESS_NETWORK_NAME)
                ingress_id = bridge['Id'] if bridge else None
                ingress_members = _verify_pay_ingress_bridge(
                    bridge, subnet, gateway_container, allow_legacy_billing=legacy_dual_listener,
                ) if bridge else set()

        if pinned_new_image:
            save_registry(root, reg)
        # Hash the canonical desired Compose spec so initial creation and subsequent externalized re-applies share one digest.
        inputs = [gateway, gateway_container, eff_owner_net, caddy_text, desired_compose_text]
        digest = sha256_text(json.dumps(inputs, sort_keys=True))
        generation = int(applied.get('generation') or 0)
        next_gen = applied.get('in_progress_generation')
        if next_gen is None or (next_gen == generation and applied.get('config_digest') != digest):
            next_gen = generation if applied.get('config_digest') == digest else generation + 1
        prev_containers = set(applied.get('managed_containers') or [])
        prev_networks = set(applied.get('managed_networks') or [])
        prev_gateway_networks = {
            n for n in prev_networks if n.startswith('pa-tenant-net-') or n == BILLING_INGRESS_NETWORK_NAME
        }
        desired_containers = (
            {tenant_container_name(tid) for tid in active_ids}
            | {tenant_wechat_container_name(tid) for tid in wechat_active_ids}
            | ({BILLING_CONTAINER_NAME} if need_billing_gateway else set())
            | ({PAY_PORTAL_CONTAINER_NAME} if pay_enabled else set())
        )
        desired_tenant_networks = {tenant_network_name(tid) for tid in active_ids}
        desired_gateway_networks = set(desired_tenant_networks) | ({BILLING_INGRESS_NETWORK_NAME} if pay_enabled else set())
        desired_networks = (
            set(desired_tenant_networks)
            | ({BILLING_EGRESS_NETWORK_NAME} if need_billing_gateway else set())
            | ({BILLING_INGRESS_NETWORK_NAME} if pay_enabled else set())
        )
        desired_subnets = {t['id']: t['subnet_index'] for t in active}

        # Keep reservations and cleanup ownership across interruptions and desired-state edits.
        journal = dict(applied)
        journal['in_progress_generation'] = next_gen
        journal['managed_subnets'] = {**applied.get('managed_subnets', {}), **desired_subnets}
        journal['managed_containers'] = sorted(prev_containers | desired_containers)
        journal['managed_networks'] = sorted(prev_networks | desired_networks)
        save_applied(root, journal)

        # Only now can we retire files still needed by v1 containers.
        if migration_ids:
            for tid in sorted(migration_ids):
                _migrate_tenant_config_locked(root, reg, tid, owner_state_dir=eff_owner_state_dir)
            _verify_apply_credentials(root, reg, active, eff_owner_state_dir, set())
            if render_tenants_compose(root, active, billing_cfg=bcfg) != desired_compose_text:
                raise TenantError('迁移后的租户 Compose 与预检布局不一致，拒绝启动')

        # If any active tenant is disabling WeChat, retire its sidecar FIRST before recreating its backend.
        early_retired_containers: set[str] = set()
        for tid in active_ids:
            wname = tenant_wechat_container_name(tid)
            if wname in prev_containers and wname not in desired_containers:
                _cleanup_owned_container(wname, docker_bin=docker_bin)
                early_retired_containers.add(wname)

        # Phase 0: Start / update standalone pa-pay-portal (if enabled) and internal pa-billing-gateway.
        # Handles zero-downtime live transition when legacy single-container pa-billing-gateway still holds .10 on pa-billing-ingress!
        if need_billing_gateway:
            _retire_legacy_upstream_locked(root)
            egress_id = inspected.get(BILLING_EGRESS_NETWORK_NAME, {}).get('Id')

            def verify_egress(*, require_billing: bool) -> str:
                info = _inspect_resource('network', BILLING_EGRESS_NETWORK_NAME, docker_bin=docker_bin) or {}
                members = _verify_managed_network(
                    info, network_name=BILLING_EGRESS_NETWORK_NAME, logical_key='billing_egress',
                    expected_labels=desired_doc['networks']['billing_egress']['labels'],
                    expected_subnet=None, expected_id=egress_id,
                    allowed_members={BILLING_CONTAINER_NAME, PAY_PORTAL_CONTAINER_NAME},
                )
                if ((require_billing and BILLING_CONTAINER_NAME not in members)
                        or (pay_enabled and PAY_PORTAL_CONTAINER_NAME not in members)):
                    raise TenantError('计费网关或支付门户未接入已核验的出口网桥')
                return info['Id']

            if pay_enabled:
                # Reuse already-running pa-pay-portal untouched when its verified spec matches (adding/removing tenants NEVER recreates it!).
                portal_cid = None
                try:
                    existing_portal_cid = _verify_pay_portal_isolation(bcfg, billing_state_dir(root), docker_bin=docker_bin)
                    if PAY_PORTAL_CONTAINER_NAME in ingress_members:
                        portal_cid = existing_portal_cid
                except TenantError:
                    portal_cid = None
                if portal_cid is None:
                    _run_cmd(tenants_compose_cmd + ['up', '-d', '--no-deps', PAY_PORTAL_SERVICE_NAME], timeout=120.0)
                    bridge = _inspect_resource('network', BILLING_INGRESS_NETWORK_NAME, docker_bin=docker_bin) or {}
                    ingress_members = _verify_pay_ingress_bridge(
                        bridge, subnet, gateway_container, allow_legacy_billing=legacy_dual_listener,
                        expected_id=ingress_id,
                    )
                    ingress_id = bridge['Id']
                    if PAY_PORTAL_CONTAINER_NAME not in ingress_members:
                        raise TenantError('公网支付门户未接入已核验的入口网桥')
                    portal_cid = _verify_pay_portal_isolation(bcfg, billing_state_dir(root), docker_bin=docker_bin)
                _wait_pay_portal_health(portal_cid, pay_host=pay_ip_check, docker_bin=docker_bin)
                # Zero-downtime legacy cutover: shift Caddy /pay traffic to unique pa-pay-portal alias BEFORE replacing legacy gateway!
                if legacy_dual_listener:
                    egress_id = verify_egress(require_billing=False)
                    cur_gw = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
                    if _gateway_can_reload(cur_gw, gateway, owner_network=eff_owner_net,
                                           managed_networks=prev_gateway_networks | desired_gateway_networks):
                        cur_gw_nets = set(cur_gw['NetworkSettings']['Networks'])
                        if BILLING_INGRESS_NETWORK_NAME not in cur_gw_nets:
                            _run_cmd([docker_bin, 'network', 'connect', BILLING_INGRESS_NETWORK_NAME, gateway_container], timeout=20.0)
                        # Restrict intermediate cutover routing strictly to already-live still-authorized tenants;
                        # brand-new tenants are only routed after Phase A verifies their backend isolation & health!
                        prev_active_ids = set(applied.get('active_tenants') or ())
                        cutover_active = [e for e in active if e['id'] in prev_active_ids]
                        cutover_caddy = render_caddyfile(cutover_active, pay_enabled=True, pay_upstream=PAY_PORTAL_CONTAINER_NAME)
                        cutover_file = gen_dir / 'Caddyfile.cutover'
                        atomic_write_private(cutover_file, cutover_caddy, mode=0o644)
                        try:
                            _reload_gateway(gateway_container, cutover_file.name, docker_bin=docker_bin)
                        finally:
                            cutover_file.unlink(missing_ok=True)

            # Portal-only updates must never send an unnecessary up to the internal gateway.
            def verified_billing_cid() -> str:
                return _verify_billing_gateway_isolation(
                    bcfg, billing_state_dir(root), upstream_dir=billing_private_dir(root),
                    managed_tenant_ids=managed_active_ids, pay_enabled=pay_enabled, docker_bin=docker_bin,
                )

            try:
                billing_cid = verified_billing_cid()
            except TenantError:
                _run_cmd(tenants_compose_cmd + ['up', '-d', '--no-deps', BILLING_SERVICE_NAME], timeout=120.0)
                billing_cid = verified_billing_cid()
            _wait_billing_gateway_health(billing_cid, docker_bin=docker_bin)
            verify_egress(require_billing=True)
            if pay_enabled:
                # Final strict check: legacy pa-billing-gateway MUST now be gone from pa-billing-ingress!
                bridge = _inspect_resource('network', BILLING_INGRESS_NETWORK_NAME, docker_bin=docker_bin) or {}
                if PAY_PORTAL_CONTAINER_NAME not in _verify_pay_ingress_bridge(
                    bridge, subnet, gateway_container, expected_id=ingress_id,
                ):
                    raise TenantError('公网支付门户未接入已核验的入口网桥')
        elif active and BILLING_CONTAINER_NAME in prev_containers:
            old_gateway = _inspect_resource('container', BILLING_CONTAINER_NAME, docker_bin=docker_bin) or {}
            attached = (old_gateway.get('NetworkSettings') or {}).get('Networks') or {}
            if desired_tenant_networks.intersection(attached):
                _cleanup_owned_container(BILLING_CONTAINER_NAME, docker_bin=docker_bin)
                early_retired_containers.add(BILLING_CONTAINER_NAME)

        # Phase A: Start / update active tenant BACKENDS ONLY and verify isolation + health BEFORE starting sidecars!
        backend_cids: dict[str, str] = {}
        if active:
            backend_svcs = [tenant_service_name(tid) for tid in active_ids]
            _run_cmd(tenants_compose_cmd + ['up', '-d', '--no-deps', *backend_svcs], timeout=120.0)
            for entry in active:
                tid = entry['id']
                cdir = tenant_config_dir(root, tid) if int(entry.get('config_layout_version') or 1) >= 2 else None
                bcid = _verify_live_isolation(
                    entry, tenant_runtime_dir(root, tid),
                    config_dir=cdir,
                    gateway_name=gateway_container, docker_bin=docker_bin,
                    require_cid=bool(entry.get('wechat_enabled')),
                    expected_network_id=inspected.get(tenant_network_name(tid), {}).get('Id'),
                )
                backend_cids[tid] = bcid
                _wait_container_health(
                    bcid,
                    require_tenant_wechat=bool(entry.get('wechat_enabled')),
                    require_managed_billing=(entry.get('billing_mode') == 'managed'),
                    docker_bin=docker_bin,
                )

        # Phase B: Start WeChat sidecars ONLY after all backends and bridges pass isolation + health checks!
        newly_started_sidecars: list[str] = []
        try:
            if wechat_active:
                # If a backend was recreated with a new CID, force-recreate its sidecar so network_mode & token inode refresh.
                stale_sidecars: list[str] = []
                for entry in wechat_active:
                    tid = entry['id']
                    wname = tenant_wechat_container_name(tid)
                    winfo = _inspect_resource('container', wname, docker_bin=docker_bin)
                    if winfo is not None:
                        net_mode = ((winfo.get('HostConfig') or {}).get('NetworkMode') or '')
                        w_rev = ((winfo.get('Config') or {}).get('Labels') or {}).get('pa.access_revision')
                        if net_mode != f'container:{backend_cids[tid]}' or w_rev != _sidecar_access_revision(entry, bcfg):
                            stale_sidecars.append(wname)
                for wname in stale_sidecars:
                    _cleanup_owned_container(wname, docker_bin=docker_bin)

                wechat_svcs = [tenant_wechat_service_name(tid) for tid in wechat_active_ids]
                _run_cmd(tenants_compose_cmd + ['up', '-d', '--no-deps', *wechat_svcs], timeout=120.0)
                for entry in wechat_active:
                    tid = entry['id']
                    wname = tenant_wechat_container_name(tid)
                    if tid not in running_wechat_ids or wname in stale_sidecars:
                        newly_started_sidecars.append(wname)
                for entry in wechat_active:
                    tid = entry['id']
                    rdir = tenant_runtime_dir(root, tid)
                    cdir = tenant_config_dir(root, tid) if int(entry.get('config_layout_version') or 1) >= 2 else None
                    ctrl_dir = cdir if cdir is not None else rdir
                    wdir = tenant_wechat_dir(root, tid)
                    scid = _verify_wechat_sidecar_isolation(
                        entry, rdir, wdir,
                        config_dir=cdir,
                        backend_cid=backend_cids[tid],
                        docker_bin=docker_bin,
                    )
                    _verify_live_bridge_auth(scid, ctrl_dir / 'bridge.token', docker_bin=docker_bin)

            # Phase C: Switch Caddy ingress (zero-downtime live_reload or initial_handover).
            # Caddy attaches ONLY to owner_network + desired_gateway_networks (NEVER pa-billing-egress).
            live_file = gen_dir / 'Caddyfile'
            candidate = gen_dir / 'Caddyfile.next'
            gw_info = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
            if _gateway_can_reload(gw_info, gateway, owner_network=eff_owner_net,
                                   managed_networks=prev_gateway_networks | desired_gateway_networks):
                current_gw_nets = set(gw_info['NetworkSettings']['Networks'])
                for net_name in sorted(desired_gateway_networks - current_gw_nets):
                    _run_cmd([docker_bin, 'network', 'connect', net_name, gateway_container], timeout=20.0)
                atomic_write_private(candidate, caddy_text, mode=0o644)
                _reload_gateway(gateway_container, candidate.name, docker_bin=docker_bin)
                os.replace(candidate, live_file)
                _fsync_dir(gen_dir)
                for net_name in sorted((current_gw_nets & prev_gateway_networks) - desired_gateway_networks):
                    _run_cmd([docker_bin, 'network', 'disconnect', net_name, gateway_container], timeout=20.0)
                handover_mode = 'live_reload'
            else:
                atomic_write_private(live_file, caddy_text, mode=0o644)
                _run_cmd(https_compose + ['up', '-d', '--force-recreate', 'https-gateway'], timeout=90.0)
                info = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
                if (not _gateway_can_reload(info, gateway, owner_network=eff_owner_net, managed_networks=desired_gateway_networks)
                        or set(info['NetworkSettings']['Networks']) != desired_gateway_networks | {eff_owner_net}):
                    raise TenantError('HTTPS 网关交接后未按预期配置运行')
                _reload_gateway(gateway_container, live_file.name, docker_bin=docker_bin, wait_for_start=True)
                handover_mode = 'initial_handover'
        except BaseException:
            # Never leave newly started WeChat sidecars polling after an isolation or gateway failure!
            for wname in newly_started_sidecars:
                try:
                    _cleanup_owned_container(wname, docker_bin=docker_bin)
                except TenantError:
                    pass
            raise

        # Phase D: Prune retired containers (sidecars FIRST, backends SECOND, billing-gateway THIRD, pay-portal FOURTH) & networks.
        remaining_retired = (prev_containers - desired_containers) - early_retired_containers
        retired_sidecars = sorted(c for c in remaining_retired if c.startswith('pa-wechat-tenant-'))
        retired_backends = sorted(
            c for c in remaining_retired
            if not c.startswith('pa-wechat-tenant-') and c not in (BILLING_CONTAINER_NAME, PAY_PORTAL_CONTAINER_NAME)
        )
        retired_billing = [BILLING_CONTAINER_NAME] if BILLING_CONTAINER_NAME in remaining_retired else []
        retired_portal = [PAY_PORTAL_CONTAINER_NAME] if PAY_PORTAL_CONTAINER_NAME in remaining_retired else []
        for old_c in retired_sidecars + retired_backends + retired_billing + retired_portal:
            _cleanup_owned_container(old_c, docker_bin=docker_bin)
        for old_n in sorted(prev_networks - desired_networks):
            _cleanup_owned_network(old_n, docker_bin=docker_bin)

        # Phase E: Commit applied generation
        final_applied = {
            'version': 1,
            'generation': next_gen,
            'applied_at': utc_now_iso(),
            'config_digest': digest,
            'wechat_bind_revisions': {
                e['id']: [e['instance_id'], _sidecar_access_revision(e, bcfg)] for e in wechat_active
            },
            'managed_subnets': desired_subnets,
            'domain': domain,
            'owner_network': eff_owner_net,
            'gateway_container': gateway_container,
            'handover_mode': handover_mode,
            'active_tenants': active_ids,
            'active_wechat_tenants': wechat_active_ids,
            'managed_billing_tenants': managed_active_ids,
            'pay_enabled': pay_enabled,
            'managed_containers': sorted(desired_containers),
            'managed_networks': sorted(desired_networks),
            'in_progress_generation': None,
        }
        save_applied(root, final_applied)
        if staged is not None:
            staged['status'] = 'active'
            staged['updated_at'] = utc_now_iso()
            save_registry(root, reg)
        if pending_commit_intents:
            _finalize_commit_intents_after_apply_locked(
                root, bcfg, pending_commit_intents,
                active_wechat_ids=wechat_active_ids,
                offline_billing=offline_billing,
                docker_bin=docker_bin,
            )
        return {
            'ok': True,
            'generation': next_gen,
            'domain': domain,
            'handover_mode': handover_mode,
            'active_tenants': active_ids,
            'active_wechat_tenants': wechat_active_ids,
            'managed_billing_tenants': managed_active_ids,
            'pay_enabled': pay_enabled,
            'retired_containers': sorted(prev_containers - desired_containers),
            'retired_networks': sorted(prev_networks - desired_networks),
            'admission': admission,
        }


def apply_single_tenant_wechat(
    tenants_root: Path,
    tenant_id: str,
    *,
    expected_instance_id: str | None = None,
    expected_wechat_revision: int | None = None,
    https_env_file: Path | None = None,
    owner_state_dir: Path | None = None,
    gateway_container: str = 'personal-agent-https-https-gateway-1',
    docker_bin: str = 'docker',
    skip_admission_check: bool = False,
    skip_firewall_check: bool = False,
    offline_billing: bool = False,
) -> dict[str, Any]:
    """Targeted single-tenant WeChat reconciliation: touches ONLY the target tenant (and ONLY its sidecar on reconnect).

    Never touches other tenants (including pending un-applied registry changes for peers), Caddy,
    pa-billing-gateway, or pa-pay-portal.
    """
    tid = validate_tenant_id(tenant_id)
    validate_docker_name(gateway_container, 'HTTPS 网关容器名')
    eff_owner_state_dir = owner_state_dir
    if https_env_file is not None:
        env_path = Path(https_env_file).expanduser()
        if not env_path.is_file():
            raise TenantError(f'缺少 HTTPS 配置文件：{env_path}')
        env_vals = parse_env_file(env_path)
        data_dir_raw = env_vals.get('PA_DATA_DIR', '')
        if data_dir_raw:
            dd = Path(data_dir_raw).expanduser()
            if eff_owner_state_dir is None and dd.is_absolute():
                eff_owner_state_dir = dd
    validate_roots_disjoint(tenants_root, owner_state_dir=eff_owner_state_dir, https_data_dir=DEFAULT_HTTPS_DATA_DIR)

    with tenants_lock(tenants_root) as root:
        if not skip_firewall_check:
            _verify_linux_tenant_firewall()
        reg = load_registry(root)
        applied = load_applied(root)
        if applied.get('in_progress_generation') is not None:
            raise TenantError('存在未完成的全量 apply 事务，请先完成全量 apply 再定向生效微信')
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        entry = reg['tenants'][tid]
        if entry['status'] != 'active' or not entry.get('wechat_enabled'):
            raise TenantError(f'租户 {tid} 未处于可定向启用微信的活跃状态')
        if tid not in (applied.get('active_tenants') or ()):
            raise TenantError(f'租户 {tid} 尚未完成全量 apply 上线，无法仅定向启动微信边车')
        if expected_instance_id and entry.get('instance_id') != expected_instance_id:
            raise TenantError(f'租户 {tid} 实例代次不匹配，拒绝定向生效')
        if expected_wechat_revision is not None and int(entry.get('wechat_revision') or 0) != int(expected_wechat_revision):
            raise TenantError(f'租户 {tid} 微信修订版本已变化，拒绝定向生效')

        bcfg: dict[str, Any] = reg.get('billing') or {}
        rdir = tenant_runtime_dir(root, tid)
        use_split = int(entry.get('config_layout_version') or 1) >= 2
        cdir = tenant_config_dir(root, tid) if use_split else None
        ctrl_dir = cdir if cdir is not None else rdir
        wdir = tenant_wechat_dir(root, tid)

        # Verify target activation & cross-account WeChat uniqueness against owner + all peers.
        target_credentials = _verify_activation(rdir, entry, config_dir=cdir)
        _, forbidden, _ = _collect_all_forbidden_credentials(
            root, reg, target_tenant=tid, exclude_target_credentials=True, owner_state_dir=eff_owner_state_dir,
        )
        if target_credentials & forbidden:
            raise TenantError(f'租户 {tid} 的凭据与主实例、其他租户或吊销记录冲突')
        peer_o, peer_b, peer_t, _ = _collect_all_wechat_identities(
            root, reg, exclude_tenant=tid, owner_state_dir=eff_owner_state_dir,
        )
        _verify_wechat_activation(
            root, entry,
            used_owner_hashes=peer_o, used_bot_hashes=peer_b, used_token_hashes=peer_t,
        )

        # Verify existing target backend container & decide whether backend needs recreation (first WeChat enable or bridge token change).
        bname = tenant_container_name(tid)
        wname = tenant_wechat_container_name(tid)
        binfo = _inspect_resource('container', bname, docker_bin=docker_bin) or {}
        blabels = ((binfo.get('Config') or {}).get('Labels')) or {}
        desired_backend_rev = _access_revision(entry, bcfg)
        desired_sidecar_rev = _sidecar_access_revision(entry, bcfg)
        backend_needs_update = (
            (binfo.get('State') or {}).get('Running') is not True
            or blabels.get('pa.access_revision') != desired_backend_rev
            or (binfo.get('Config') or {}).get('Image') != entry['image']
        )
        sidecar_running = _container_running(wname, docker_bin=docker_bin)
        if not skip_admission_check:
            check_admission_headroom(
                root, [entry],
                running_tenant_ids=set() if backend_needs_update else {tid},
                running_wechat_ids={tid} if sidecar_running else set(),
                need_billing_gateway=False,
                billing_gateway_running=True,
                need_pay_portal=False,
                pay_portal_running=True,
            )

        # Render an isolated target-only compose fragment (ZERO peer services, ZERO billing/portal, ZERO Caddy edits!).
        gen_dir = ensure_private_dir(root / 'generated', '生成配置目录', mode=0o755)
        full_single_json = parse_strict_json(
            render_tenants_compose(root, [entry], billing_cfg=bcfg).encode('utf-8'),
            'Single Tenant Compose',
        )
        svc_name = tenant_service_name(tid)
        w_svc_name = tenant_wechat_service_name(tid)
        net_key = 'net_' + tid.replace('-', '_')
        net_spec = full_single_json['networks'][net_key]
        net_name = net_spec['name']
        # Fail-closed verification of ONLY this tenant's bridge before touching any sidecar or journal.
        billing_members = {tid} if entry.get('billing_mode') == 'managed' else set()
        inspected = _inspect_managed_networks(
            {net_key: net_spec}, docker_bin=docker_bin, gateway_name=gateway_container,
            billing_tenants=billing_members,
        )
        if net_name not in inspected:
            raise TenantError(f'租户网络 {net_name} 不存在，请先执行完整 apply 重建网络与网关连接')
        single_compose_doc = {
            'name': DEFAULT_TENANTS_PROJECT,
            'services': {
                svc_name: full_single_json['services'][svc_name],
                w_svc_name: full_single_json['services'][w_svc_name],
            },
            'networks': {
                net_key: {'name': net_name, 'external': True},
            },
        }
        single_compose_path = gen_dir / f'compose.wechat-{tid}.yaml'
        atomic_write_private(
            single_compose_path,
            json.dumps(single_compose_doc, ensure_ascii=False, indent=2) + '\n',
            mode=0o600,
        )
        single_cmd = _docker_cmd(docker_bin) + [
            'compose', '-p', DEFAULT_TENANTS_PROJECT, '-f', str(single_compose_path),
        ]
        try:
            scfg = _run_cmd(single_cmd + ['config', '--format', 'json'], timeout=30.0)
            smodel = parse_strict_json(scfg.stdout.encode('utf-8'), 'Single Tenant Compose')
            try:
                if (smodel.get('name') != DEFAULT_TENANTS_PROJECT
                        or set(smodel.get('services') or {}) != {svc_name, w_svc_name}):
                    raise ValueError('single-tenant services mismatch')
                _validate_tenant_services(smodel['services'], root, entry)
                _validate_compose_networks_block(
                    smodel.get('networks') or {}, {net_key: net_spec}, external_networks=frozenset(inspected),
                )
            except (KeyError, AttributeError, TypeError, ValueError) as exc:
                raise TenantError(f'解析后的单租户微信 Compose 配置不符合隔离规范：{exc}') from exc
            def verify_backend() -> str:
                return _verify_live_isolation(
                    entry, rdir, config_dir=cdir, gateway_name=gateway_container,
                    docker_bin=docker_bin, require_cid=True, expected_network_id=inspected[net_name]['Id'],
                )

            if backend_needs_update:
                _inspect_managed_networks(
                    {net_key: net_spec}, docker_bin=docker_bin, gateway_name=gateway_container,
                    billing_tenants=billing_members, previous=inspected,
                )
            else:
                # Reject a stale attachment on a reused backend before removing a working poller.
                backend_cid = verify_backend()

            # Record ownership before Compose can start a poller, including when
            # its reply is lost. Removing an old sidecar invalidates its live proof.
            pending = dict(applied)
            pending['managed_containers'] = sorted(set(applied.get('managed_containers') or ()) | {wname})
            pending['active_wechat_tenants'] = sorted(set(applied.get('active_wechat_tenants') or ()) - {tid})
            pending['wechat_bind_revisions'] = dict(applied.get('wechat_bind_revisions') or {})
            pending['wechat_bind_revisions'].pop(tid, None)
            _cleanup_owned_container(wname, docker_bin=docker_bin)
            save_applied(root, pending)
            try:
                if backend_needs_update:
                    _run_cmd(single_cmd + ['up', '-d', '--no-deps', svc_name], timeout=120.0)
                    backend_cid = verify_backend()
                _wait_container_health(
                    backend_cid, require_tenant_wechat=True,
                    require_managed_billing=(entry.get('billing_mode') == 'managed'),
                    docker_bin=docker_bin,
                )
                _run_cmd(single_cmd + ['up', '-d', '--no-deps', w_svc_name], timeout=120.0)
                scid = _verify_wechat_sidecar_isolation(
                    entry, rdir, wdir, config_dir=cdir, backend_cid=backend_cid, docker_bin=docker_bin,
                )
                _verify_live_bridge_auth(scid, ctrl_dir / 'bridge.token', docker_bin=docker_bin)
            except BaseException:
                try:
                    _cleanup_owned_container(wname, docker_bin=docker_bin)
                except (TenantError, OSError, subprocess.TimeoutExpired):
                    pass  # Uncertain cleanup: retain ownership for full apply.
                else:
                    pending['managed_containers'].remove(wname)
                    save_applied(root, pending)
                raise
        finally:
            single_compose_path.unlink(missing_ok=True)

        # Publish only after both the backend health and sidecar auth checks.
        updated_applied = dict(pending)
        updated_applied['active_wechat_tenants'] = sorted(set(pending['active_wechat_tenants']) | {tid})
        wb_revs = dict(updated_applied.get('wechat_bind_revisions') or {})
        wb_revs[tid] = [entry['instance_id'], desired_sidecar_rev]
        updated_applied['wechat_bind_revisions'] = wb_revs
        save_applied(root, updated_applied)

        # Finalize ONLY this tenant's commit intent (if present).
        ipath = _wechat_commit_intent_path(root, tid)
        intent = _read_wechat_commit_intent(ipath)
        if intent is not None and intent.get('tenant_id') == tid and intent.get('instance_id') == entry['instance_id']:
            _finalize_commit_intents_after_apply_locked(
                root, bcfg, [(ipath, intent)],
                active_wechat_ids=[tid],
                offline_billing=offline_billing,
                docker_bin=docker_bin,
            )

        return {
            'ok': True,
            'tenant_id': tid,
            'targeted': True,
            'backend_recreated': backend_needs_update,
            'backend_cid': backend_cid,
            'sidecar_cid': scid,
            'active_wechat_tenants': updated_applied['active_wechat_tenants'],
        }


def render_firewall_rules(*, subnet_cidr: str = '172.30.0.0/16') -> str:
    """Emit Linux DOCKER-USER iptables rules isolating tenant containers from host, metadata, RFC1918 & non-443 egress."""
    net = ipaddress.ip_network(subnet_cidr, strict=True)
    cidr = str(net)
    return '\n'.join([
        f'# Host-side egress containment for personal-agent tenant subnet pool ({cidr}).',
        '# Apply on Linux Docker hosts (e.g. via systemd oneshot or iptables-persistent).',
        'set -euo pipefail',
        '',
        '# Dedicated subchain referenced from DOCKER-USER for idempotent updates',
        'iptables -N PA_TENANT_EGRESS 2>/dev/null || iptables -F PA_TENANT_EGRESS',
        f'iptables -C DOCKER-USER -s {cidr} -j PA_TENANT_EGRESS 2>/dev/null || iptables -I DOCKER-USER 1 -s {cidr} -j PA_TENANT_EGRESS',
        '',
        '# 1. Allow return traffic for established gateway/egress connections',
        'iptables -A PA_TENANT_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN',
        '# Allow Caddy to reach the backend on the same isolated L2 bridge.',
        f'iptables -A PA_TENANT_EGRESS -m physdev --physdev-is-bridged -d {cidr} -p tcp --dport 8765 -j RETURN',
        '# Allow managed tenant backends to reach pa-billing-gateway on their own isolated L2 bridge.',
        f'iptables -A PA_TENANT_EGRESS -m physdev --physdev-is-bridged -d {cidr} -p tcp --dport 8790 -j RETURN',
        '# 2. Block all tenant traffic to private, CGNAT, loopback, link-local, cloud metadata & multicast ranges',
        'for blocked in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 127.0.0.0/8 224.0.0.0/4; do',
        '    iptables -A PA_TENANT_EGRESS -d "$blocked" -j DROP',
        'done',
        '# 3. Allow DNS (UDP/TCP 53) and outbound public HTTPS (TCP 443) only',
        'iptables -A PA_TENANT_EGRESS -p udp --dport 53 -j RETURN',
        'iptables -A PA_TENANT_EGRESS -p tcp --dport 53 -j RETURN',
        'iptables -A PA_TENANT_EGRESS -p tcp --dport 443 -j RETURN',
        '# 4. Default-deny all other outbound ports/protocols from tenant containers',
        'iptables -A PA_TENANT_EGRESS -j DROP',
        '',
        '# Block tenant -> host-local services on INPUT (except DNS if host runs local resolver)',
        f'iptables -C INPUT -s {cidr} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -s {cidr} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT',
        f'iptables -C INPUT -s {cidr} -j DROP 2>/dev/null || iptables -I INPUT 2 -s {cidr} -j DROP',
        '',
    ])


# ---------------------------------------------------------------------------
# Self-Service Alipay & Manual QR Payment Control Plane + Host Provisioner
# ---------------------------------------------------------------------------
class _PermanentProvisionError(TenantError):
    """Unrecoverable ownership or policy mismatch requiring operator review."""


def _read_optional_secret_file(path: Path | None, *, max_bytes: int = 16384, label: str) -> str:
    if path is None:
        return ''
    raw = read_regular_file_bounded(Path(path).expanduser(), max_bytes=max_bytes, label=label, mode=0o600)
    return raw.decode('utf-8').strip()


def _verify_tenant_mcp_ready(
    tid: str,
    rdir: Path,
    *,
    config_dir: Path | None = None,
    docker_bin: str = 'docker',
) -> None:
    """Verify tenant container's live `/api/v1/mcp` accepts JSON-RPC `initialize` with its own mcp.token."""
    ctrl_dir = config_dir if config_dir is not None else (
        rdir.parent / 'config' if (rdir.parent / 'config' / 'mcp.token').is_file() else rdir
    )
    mcp_tok = read_strict_token_file(ctrl_dir / 'mcp.token', f'{tid}/mcp.token', mode=0o600)
    probe_py = (
        'import json, sys, urllib.request; '
        'tok = sys.stdin.read().strip(); '
        'body = json.dumps({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pa-provisioner","version":"1"}}}).encode(); '
        'req = urllib.request.Request("http://127.0.0.1:8765/api/v1/mcp", data=body, headers={"Authorization":"Bearer "+tok,"Content-Type":"application/json"}, method="POST"); '
        'r = urllib.request.urlopen(req, timeout=5); '
        'd = json.loads(r.read()); '
        'ok = (r.status == 200 and isinstance(d.get("result"), dict) and bool(d["result"].get("protocolVersion"))); '
        'sys.exit(0 if ok else 1)'
    )
    proc = _run_cmd(
        _docker_cmd(docker_bin) + ['exec', '-i', tenant_container_name(tid), 'python', '-c', probe_py],
        check=False,
        input_text=mcp_tok + '\n',
        timeout=15.0,
    )
    if proc.returncode != 0:
        raise TenantError(f'新开通租户 {tid} 的 /api/v1/mcp 实时初始化探针未通过')


def pay_init(
    tenants_root: Path,
    *,
    mode: str,
    public_domain: str,
    app_id: str = '',
    seller_id: str = '',
    app_private_key_pem: str = '',
    alipay_public_key_pem: str = '',
    manual_qr_payload: str = '',
    manual_qr_png_b64: str = '',
    manual_payee_name: str = '',
    manual_notice: str = '',
    max_active_tenants: int = DEFAULT_PAY_MAX_ACTIVE_TENANTS,
    ingress_subnet: str = DEFAULT_BILLING_INGRESS_SUBNET,
    wap_enabled: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Enable & configure Alipay/manual_qr self-service payments (requires `billing init` first)."""
    mode_clean = str(mode or '').strip().lower()
    if mode_clean not in VALID_PAY_MODES:
        raise TenantError(f'无效支付模式：{mode!r}（仅支持 alipay_prod / alipay_sandbox / manual_qr）')
    domain = validate_domain(public_domain)
    if type(max_active_tenants) is not int or not 1 <= max_active_tenants <= 200:
        raise TenantError('max_active_tenants 必须为 1..200 的整数')
    subnet_clean = _validate_pay_ingress_subnet(ingress_subnet)
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        bdir = billing_state_dir(root)
        sec_doc = {
            'app_private_key_pem': app_private_key_pem,
            'alipay_public_key_pem': alipay_public_key_pem,
            'manual_qr_payload': manual_qr_payload,
            'manual_qr_png_b64': manual_qr_png_b64,
        }
        cli_args = [
            'pay-init',
            '--mode', mode_clean,
            '--public-domain', domain,
            '--app-id', str(app_id or '').strip(),
            '--seller-id', str(seller_id or '').strip(),
            '--manual-payee-name', str(manual_payee_name or '').strip(),
            '--manual-notice', str(manual_notice or '').strip(),
        ]
        if wap_enabled:
            cli_args.append('--wap-enabled')
        res = _run_billing_cli(
            bdir, cli_args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            input_text=json.dumps(sec_doc, ensure_ascii=False) + '\n',
            offline=offline, docker_bin=docker_bin,
        )
        bcfg = dict(bcfg)
        bcfg['pay_enabled'] = True
        bcfg['pay_mode'] = mode_clean
        bcfg['pay_public_domain'] = domain
        bcfg['pay_max_active_tenants'] = max_active_tenants
        bcfg['pay_ingress_subnet'] = subnet_clean
        bcfg['pay_wap_enabled'] = bool(wap_enabled)
        bcfg['portal_image'] = bcfg.get('portal_image') or bcfg['image']
        bcfg['pay_revision'] = int(bcfg.get('pay_revision') or 0) + 1
        reg['billing'] = bcfg
        save_registry(root, reg)
    cap_res = pay_sync_capacity(tenants_root, provisioner_enabled=True, offline=offline, docker_bin=docker_bin)
    return {
        'ok': True,
        'pay': res,
        'capacity': cap_res,
        'pay_url': f'https://{domain}/pay',
        'apply_required': True,
    }


def pay_disable(tenants_root: Path) -> dict[str, Any]:
    """Disable public payment portal while keeping existing managed `/v1` billing untouched."""
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        bcfg = dict(bcfg)
        bcfg['pay_enabled'] = False
        bcfg['pay_revision'] = int(bcfg.get('pay_revision') or 0) + 1
        reg['billing'] = bcfg
        save_registry(root, reg)
        return {'ok': True, 'pay_enabled': False, 'apply_required': True}


def pay_set_plan(
    tenants_root: Path,
    plan_id: str,
    *,
    name: str,
    description: str = '',
    order_types: str = 'new_tenant,topup',
    disabled: bool = False,
    currency: str = 'CNY',
    price_cny: str,
    credit_amount: str = '0',
    grant_tokens: int | None = None,
    extend_days: int = 0,
    daily_tokens: int | None = None,
    rpm: int = 20,
    grants_preset: str = 'assistant',
    sort_order: int = 100,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        args = [
            'pay-set-plan', plan_id,
            '--name', name,
            '--description', description,
            '--order-types', order_types,
            '--currency', currency,
            '--price-cny', str(price_cny),
            '--credit-amount', str(credit_amount),
            '--extend-days', str(extend_days),
            '--rpm', str(rpm),
            '--grants-preset', grants_preset,
            '--sort-order', str(sort_order),
        ]
        if disabled:
            args.append('--disabled')
        if grant_tokens is not None:
            args.extend(['--grant-tokens', str(grant_tokens)])
        if daily_tokens is not None:
            args.extend(['--daily-tokens', str(daily_tokens)])
        return _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def pay_list_plans(tenants_root: Path, *, offline: bool = False, docker_bin: str = 'docker') -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        return _run_billing_cli(
            billing_state_dir(root), ['pay-list-plans'],
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def pay_orders(
    tenants_root: Path,
    *,
    status: str | None = None,
    limit: int = 50,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        args = ['pay-orders', '--limit', str(limit)]
        if status:
            args.extend(['--status', status])
        return _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def pay_approve(
    tenants_root: Path,
    order_id: str,
    *,
    receipt_ref: str,
    amount_cny: str,
    note: str = '',
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        args = [
            'pay-approve', order_id,
            '--receipt-ref', receipt_ref,
            '--amount-cny', str(amount_cny),
            '--note', note,
        ]
        return _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def pay_fulfill_late(
    tenants_root: Path,
    order_id: str,
    *,
    receipt_ref: str,
    amount_cny: str,
    note: str = '',
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Explicit admin-only late fulfillment for an expired or paid_late_review order after verifying receipt & capacity."""
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        args = [
            'pay-fulfill-late', order_id,
            '--receipt-ref', receipt_ref,
            '--amount-cny', str(amount_cny),
            '--note', note,
        ]
        return _run_billing_cli(
            billing_state_dir(root), args,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def pay_cancel(
    tenants_root: Path,
    order_id: str,
    *,
    reason: str = 'operator_cancelled',
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        return _run_billing_cli(
            billing_state_dir(root), ['pay-cancel', order_id, '--reason', reason],
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )


def pay_reconcile(
    tenants_root: Path,
    *,
    query_limit: int = 20,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        official = bcfg.get('pay_mode') in ('alipay_prod', 'alipay_sandbox')
    limit = max(1, min(100, int(query_limit)))
    return _run_billing_cli(
        billing_state_dir(root), ['pay-reconcile', '--query-limit', str(limit)],
        uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
        offline=offline, docker_bin=docker_bin,
        network=BILLING_EGRESS_NETWORK_NAME if official else 'none',
        timeout=45.0 + 20.0 * limit if official else 45.0,
    )


def _sync_tenant_auth_locked(
    root: Path,
    reg: dict[str, Any],
    bcfg: dict[str, Any],
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Host-authoritative sync of active managed tenants' MCP token SHA-256 hashes & WeChat sidecar state."""
    _backfill_missing_instance_ids_locked(root, reg)
    applied = load_applied(root)
    applied_active = set(applied.get('active_tenants') or ()) & set(applied.get('managed_billing_tenants') or ())
    applied_wechat = set(applied.get('active_wechat_tenants') or ())
    items: list[dict[str, Any]] = []
    read_errors: list[str] = []
    for tid in sorted(reg['tenants']):
        entry = reg['tenants'][tid]
        if entry['status'] != 'active' or entry.get('billing_mode') != 'managed':
            continue
        iid = str(entry.get('instance_id') or '')
        if not iid:
            read_errors.append(f'{tid}: missing instance_id')
            continue
        try:
            rdir = tenant_runtime_dir(root, tid)
            ctrl_dir = _tenant_control_dir(root, tid, entry)
            mcp_tok = read_strict_token_file(ctrl_dir / 'mcp.token', f'{tid}/mcp.token', mode=0o600)
            token_hash = sha256_text(mcp_tok)
            if token_hash in entry['revoked_token_hashes']:
                raise TenantError('租户令牌已吊销')
            if entry.get('unverified_mcp_hash'):
                if entry['unverified_mcp_hash'] != token_hash or tid not in applied_active or offline:
                    raise TenantError('轮换后的租户令牌尚未通过在线校验')
                cid = _running_tenant_container(tid, rdir, docker_bin=docker_bin)
                if not cid:
                    raise TenantError('租户后端尚未启动')
                _verify_live_mcp_rotation(cid, old_token=None, new_token=mcp_tok, docker_bin=docker_bin)
                entry['unverified_mcp_hash'] = ''
            wb_hash = ''
            wb_path = ctrl_dir / 'wechat_bind.token'
            if os.path.lexists(wb_path):
                wb_tok = read_strict_token_file(wb_path, f'{tid}/wechat_bind.token', mode=0o600)
                cand_wb_hash = sha256_text(wb_tok)
                if cand_wb_hash in entry['revoked_token_hashes']:
                    raise TenantError('租户微信重连凭据已吊销')
                wb_hash = cand_wb_hash
        except (TenantError, OSError, subprocess.TimeoutExpired) as exc:
            # Isolate per-tenant token read errors (e.g. explicit different UID) so other tenants & heartbeats continue.
            read_errors.append(f'{tid}: {type(exc).__name__}')
            continue
        wechat_enabled = bool(entry.get('wechat_enabled'))
        if wechat_enabled:
            sidecar_running = (
                (tid in applied_wechat)
                if offline
                else _container_running(tenant_wechat_container_name(tid), docker_bin=docker_bin)
            )
        else:
            sidecar_running = False
        items.append({
            'tenant_id': tid,
            'instance_id': iid,
            'mcp_token_hash': token_hash,
            'wechat_bind_token_hash': wb_hash,
            'legacy_mcp_bind_allowed': bool(entry.get('legacy_mcp_bind_allowed', False)),
            'applied': tid in applied_active,
            'managed_billing': True,
            'wechat_enabled': wechat_enabled,
            'wechat_sidecar_running': bool(sidecar_running),
            'wechat_disabled_by_admin': bool(entry.get('wechat_disabled_by_admin', False)),
        })
    next_seq = int(bcfg.get('auth_sync_seq') or 0) + 1
    bcfg['auth_sync_seq'] = next_seq
    reg['billing'] = bcfg
    save_registry(root, reg)
    res = _run_billing_cli(
        billing_state_dir(root),
        ['pay-sync-tenant-auth'],
        uid=bcfg['uid'],
        gid=bcfg['gid'],
        image=bcfg['image'],
        input_text=json.dumps(
            {'host_sync_seq': next_seq, 'tenants': items, 'full_snapshot': True},
            ensure_ascii=False,
        ) + '\n',
        offline=offline,
        docker_bin=docker_bin,
    )
    res['host_sync_seq'] = next_seq
    res['read_errors'] = read_errors
    return res


def sync_tenant_auth_to_billing(
    tenants_root: Path,
    *,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Acquire tenants_lock, backfill legacy empty instance_ids, and sync tenant MCP token SHA-256 hashes to billing DB."""
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        return _sync_tenant_auth_locked(root, reg, bcfg, offline=offline, docker_bin=docker_bin)


def pay_sync_capacity(
    tenants_root: Path,
    *,
    provisioner_enabled: bool = True,
    wechat_worker_enabled: bool = False,
    sync_auth: bool = True,
    max_active_tenants: int | None = None,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Sync host capacity, RAM/disk headroom, provisioner & WeChat worker heartbeats, instance backfill & auth hashes."""
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        _backfill_missing_instance_ids_locked(root, reg)
        current_ids = sorted(
            tid for tid, entry in reg['tenants'].items()
            if entry['status'] in ('active', 'provisioning')
        )
        instance_map = {
            tid: entry['instance_id']
            for tid, entry in reg['tenants'].items()
            if entry.get('instance_id')
        }
        eff_max = max_active_tenants if max_active_tenants is not None else int(
            bcfg.get('pay_max_active_tenants') or DEFAULT_PAY_MAX_ACTIVE_TENANTS
        )
        disk_free = shutil.disk_usage(root).free
        avail_ram = _available_host_ram_mib()
        headroom_ok = disk_free >= OWNER_RESERVE_DISK_BYTES and (
            avail_ram is None or (avail_ram - DEFAULT_MEM_MB) >= OWNER_RESERVE_RAM_MIB
        )
        now_s = utc_now_iso()
        payload = {
            'max_active_tenants': eff_max,
            'current_tenant_ids': current_ids,
            'from_locked_registry': True,
            'headroom_ok': headroom_ok,
            'ram_available_mib': avail_ram,
            'disk_free_mib': disk_free // (1024 * 1024),
            'provisioner_enabled': bool(provisioner_enabled),
            'provisioner_heartbeat_at': now_s if provisioner_enabled else '',
            'wechat_worker_heartbeat_at': now_s if wechat_worker_enabled else '',
            'instance_map': instance_map,
        }
        cap_res = _run_billing_cli(
            billing_state_dir(root), ['pay-sync-capacity'],
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            input_text=json.dumps(payload, ensure_ascii=False) + '\n',
            offline=offline, docker_bin=docker_bin,
        )
        if sync_auth:
            try:
                cap_res['auth_sync'] = _sync_tenant_auth_locked(
                    root, reg, bcfg, offline=offline, docker_bin=docker_bin,
                )
            except (TenantError, OSError) as exc:
                cap_res['auth_sync_error'] = _redact_review_tokens(str(exc))[:180]
        return cap_res


def provision_one_pending_order(
    tenants_root: Path,
    *,
    https_env_file: Path | None = None,
    owner_state_dir: Path | None = None,
    base_https_compose: Path | None = None,
    owner_network: str | None = None,
    gateway_container: str = 'personal-agent-https-https-gateway-1',
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    worker_id: str | None = None,
    lease_seconds: int = 180,
    allow_sandbox: bool = False,
    skip_admission_check: bool = False,
    skip_firewall_check: bool = False,
    wechat_worker_enabled: bool = False,
    sync_auth: bool = True,
    sync_capacity_on_idle: bool = True,
    offline: bool = False,
    docker_bin: str = 'docker',
    post_stage_hook: Any = None,
    verify_mcp_fn: Any = None,
) -> dict[str, Any]:
    """Claim one paid new_tenant order lease and perform crash-safe, idempotent end-to-end provisioning."""
    wid = worker_id or f'host-{os.getpid()}-{secrets.token_hex(3)}'
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = _require_billing_cfg(reg)
        bdir = billing_state_dir(root)
        pay_mode = str(bcfg.get('pay_mode') or '')
        pay_domain = str(bcfg.get('pay_public_domain') or '')
    if not pay_domain and https_env_file is not None:
        env_vals = parse_env_file(Path(https_env_file).expanduser())
        pay_domain = validate_domain(env_vals.get('PA_PUBLIC_DOMAIN', ''))
    if not pay_domain:
        raise TenantError('无法确定公网域名，请先执行 pay init 或传入 --https-env')

    claim_args = ['pay-claim-provision', '--worker-id', wid, '--lease-seconds', str(lease_seconds)]
    if pay_mode == 'alipay_sandbox' or allow_sandbox:
        # Strict sandbox isolation: sandbox orders are ONLY claimed when running in sandbox mode or explicitly opted in.
        if pay_mode == 'alipay_sandbox':
            claim_args.extend(['--allow-env', 'sandbox'])
        else:
            claim_args.extend(['--allow-env', 'prod', '--allow-env', 'manual', '--allow-env', 'sandbox'])
    claim_res = _run_billing_cli(
        bdir, claim_args,
        uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
        offline=offline, docker_bin=docker_bin,
    )
    if not claim_res.get('claimed'):
        if sync_capacity_on_idle:
            pay_sync_capacity(
                tenants_root,
                provisioner_enabled=True,
                wechat_worker_enabled=wechat_worker_enabled,
                sync_auth=sync_auth,
                offline=offline,
                docker_bin=docker_bin,
            )
        return {'ok': True, 'provisioned': False, 'worker_id': wid}

    order = claim_res['order']
    plan = claim_res['plan_snapshot']
    oid = order['order_id']
    lease_gen = int(claim_res['lease_gen'])
    tid = str(order.get('target_tenant_id') or '')
    iid = str(order.get('target_instance_id') or '')

    def _save_stage(stage: str, *, new_tid: str | None = None, new_iid: str | None = None) -> None:
        sargs = [
            'pay-save-progress', oid,
            '--worker-id', wid,
            '--lease-gen', str(lease_gen),
            '--stage', stage,
            '--lease-seconds', str(lease_seconds),
        ]
        if new_tid:
            sargs.extend(['--tenant-id', new_tid])
        if new_iid:
            sargs.extend(['--instance-id', new_iid])
        _run_billing_cli(
            bdir, sargs,
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )
        if callable(post_stage_hook):
            post_stage_hook(stage, oid, new_tid or tid, new_iid or iid)

    try:
        # Stage 1: Allocate or resume deterministic host-assigned (tenant_id, instance_id) BEFORE creating dir!
        if not tid or not iid:
            with tenants_lock(tenants_root) as root:
                reg = load_registry(root)
                tenants_dir = ensure_private_dir(root / 'tenants', '租户集合目录')
                for _ in range(32):
                    cand = f'u-{secrets.token_hex(4)}'
                    if cand not in reg['tenants'] and not os.path.lexists(tenants_dir / cand):
                        tid = cand
                        break
                else:
                    raise TenantError('无法分配唯一的新租户 ID')
                iid = secrets.token_hex(16)
            _save_stage('id_allocated', new_tid=tid, new_iid=iid)

        # Stage 2: Create staged tenant directory with status='provisioning' (invisible to normal apply until ready!).
        need_create = False
        with tenants_lock(tenants_root) as root:
            reg = load_registry(root)
            existing_entry = reg['tenants'].get(tid)
            tdir = root / 'tenants' / tid
            if existing_entry is not None:
                if existing_entry.get('instance_id') != iid or existing_entry.get('provision_order_id') != oid:
                    raise _PermanentProvisionError(f'租户 {tid} 已存在且归属不匹配订单 {oid}，已停止开通')
                if existing_entry['status'] == 'suspended':
                    raise _PermanentProvisionError(f'租户 {tid} 已由管理员暂停开通')
                if existing_entry['status'] == 'active' and tid not in load_applied(root)['active_tenants']:
                    existing_entry['status'] = 'provisioning'
                    save_registry(root, reg)
            elif tid in reg['retired_token_hashes']:
                raise _PermanentProvisionError(f'租户 {tid} 已由管理员退役')
            elif os.path.lexists(tdir):
                raise _PermanentProvisionError(f'目录 {tdir} 已存在但未登记归属，拒绝复用并已转人工核查')
            else:
                need_create = True

        grants_preset = str(plan.get('grants_preset') or 'assistant')
        if grants_preset not in GRANT_PRESETS:
            raise _PermanentProvisionError(f'套餐授权预设非法：{grants_preset!r}')
        plan_grants = list(GRANT_PRESETS[grants_preset])

        if need_create:
            create_tenant(
                tenants_root,
                tid,
                grants=plan_grants,
                allow_admin_access=False,
                image=bcfg['image'],
                uid=bcfg['uid'],
                gid=bcfg['gid'],
                owner_state_dir=owner_state_dir,
                offline_bootstrap=offline,
                docker_bin=docker_bin,
                initial_status='provisioning',
                forced_instance_id=iid,
                provision_order_id=oid,
                skip_capacity_slot=True,
            )
        _save_stage('tenant_created')

        # Stage 3: Idempotently enable managed billing (keep existing key on retry; unique grant_order_id prevents double grant!).
        ext_days = int(plan.get('extend_days') or 0)
        billing_enable(
            tenants_root,
            tid,
            amount_microcredits=int(plan.get('credit_microcredits') or 0),
            tokens=plan.get('grant_tokens'),
            daily_tokens=plan.get('daily_token_limit'),
            rpm=int(plan.get('rpm_limit') or 20),
            days=ext_days if ext_days > 0 else None,
            note=f'自助购单 {oid}',
            grant_order_id=oid,
            keep_existing_key=True,
            owner_state_dir=owner_state_dir,
            offline=offline,
            docker_bin=docker_bin,
        )
        _save_stage('billing_enabled')

        # Stage 4: include this one staged tenant only in the provisioner's candidate.
        # A normal apply (including after process death) reads the last committed registry.
        apply_tenants(
            tenants_root,
            https_env_file=https_env_file,
            owner_state_dir=owner_state_dir,
            base_https_compose=base_https_compose,
            owner_network=owner_network,
            gateway_container=gateway_container,
            caddy_image=caddy_image,
            docker_bin=docker_bin,
            _provision_target=(tid, iid, oid),
            skip_admission_check=skip_admission_check,
            skip_firewall_check=skip_firewall_check,
        )
        _save_stage('applied')

        # Stage 5: Verify target tenant MCP route/endpoint readiness BEFORE sealing one-time claim!
        root_res = Path(tenants_root).expanduser().resolve()
        rdir = tenant_runtime_dir(root_res, tid)
        cdir = tenant_config_dir(root_res, tid) if (tenant_config_dir(root_res, tid) / 'mcp.token').is_file() else None
        if callable(verify_mcp_fn):
            verify_mcp_fn(tid, rdir)
        elif not offline:
            _verify_tenant_mcp_ready(tid, rdir, config_dir=cdir, docker_bin=docker_bin)
        _save_stage('verified')

        # Stage 6: Re-verify host ownership, read mcp.token & dedicated wechat_bind.token, and seal one-time activation via stdin!
        with tenants_lock(tenants_root) as root:
            reg = load_registry(root)
            entry = reg['tenants'].get(tid)
            if (
                entry is None
                or entry['status'] != 'active'
                or entry.get('instance_id') != iid
                or entry.get('provision_order_id') != oid
            ):
                raise _PermanentProvisionError(f'密封领取件前租户 {tid} 归属校验失败')
            ctrl_dir = _tenant_control_dir(root, tid, entry)
            mcp_tok = read_strict_token_file(ctrl_dir / 'mcp.token', f'{tid}/mcp.token', mode=0o600)
            wb_path = ctrl_dir / 'wechat_bind.token'
            wb_tok = read_strict_token_file(wb_path, f'{tid}/wechat_bind.token', mode=0o600) if os.path.lexists(wb_path) else ''
            seal_stdin = (
                json.dumps({'mcp_token': mcp_tok, 'wechat_bind_token': wb_tok}, ensure_ascii=False) + '\n'
                if wb_tok
                else (mcp_tok + '\n')
            )

            mcp_url = f'https://{pay_domain}/t/{tid}/api/v1/mcp'
            comp_res = _run_billing_cli(
                bdir,
                [
                    'pay-complete-provision', oid,
                    '--worker-id', wid,
                    '--lease-gen', str(lease_gen),
                    '--tenant-id', tid,
                    '--instance-id', iid,
                    '--mcp-url', mcp_url,
                ],
                uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
                input_text=seal_stdin,
                offline=offline, docker_bin=docker_bin,
            )
        pay_sync_capacity(
            tenants_root,
            provisioner_enabled=True,
            wechat_worker_enabled=wechat_worker_enabled,
            sync_auth=True,
            offline=offline,
            docker_bin=docker_bin,
        )
        return {
            'ok': True,
            'provisioned': True,
            'order_id': oid,
            'tenant_id': tid,
            'instance_id': iid,
            'mcp_url': mcp_url,
            'order': comp_res.get('order'),
        }
    except BaseException as exc:
        permanent = isinstance(exc, _PermanentProvisionError)
        try:
            fargs = [
                'pay-fail-provision', oid,
                '--worker-id', wid,
                '--lease-gen', str(lease_gen),
                '--error', str(exc)[:250],
            ]
            if permanent:
                fargs.append('--permanent')
            _run_billing_cli(
                bdir, fargs,
                uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
                offline=offline, docker_bin=docker_bin,
            )
        except TenantError:
            pass
        raise


def _resolve_verified_owner_backend_cid(
    owner_state_dir: Path,
    *,
    docker_bin: str = 'docker',
    container_name: str | None = None,
) -> str:
    """Resolve and strictly verify the running owner backend container before in-namespace loopback IPC."""
    owner_rt = _resolve_owner_runtime_dir(owner_state_dir)
    if owner_rt is None or not owner_rt.is_dir():
        raise TenantError('主实例 runtime 状态目录不存在，无法发送微信核款提醒')
    # Verify host admin.token file exists and is private 0600 (read inside container at runtime, never argv).
    read_regular_file_bounded(owner_rt / 'admin.token', max_bytes=4096, label='主实例 admin.token', mode=0o600)
    expected_src = str(owner_rt.resolve())
    candidates = (container_name,) if container_name else DEFAULT_OWNER_BACKEND_CONTAINERS
    matched_cids: list[str] = []
    saw_any_candidate = False
    for cand in candidates:
        proc = _run_cmd(
            _docker_cmd(docker_bin) + ['inspect', '--type', 'container', cand],
            check=False,
            timeout=15.0,
        )
        if proc.returncode != 0:
            continue
        saw_any_candidate = True
        try:
            items = json.loads(proc.stdout)
        except ValueError as exc:
            raise TenantError('主实例后端容器 inspect 输出无效') from exc
        if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
            raise TenantError('主实例后端容器 inspect 结果异常')
        info = items[0]
        cid = str(info.get('Id') or '')
        labels = ((info.get('Config') or {}).get('Labels')) or {}
        mounts = info.get('Mounts') or []
        rt_mount = next((m for m in mounts if isinstance(m, dict) and m.get('Destination') == '/data/runtime'), None)
        if (
            HEX64_RE.fullmatch(cid)
            and (info.get('State') or {}).get('Running') is True
            and labels.get('com.docker.compose.project') in ALLOWED_OWNER_PROJECTS
            and (container_name is not None or cand == f"{labels.get('com.docker.compose.project')}-backend-1")
            and labels.get('com.docker.compose.service') == 'backend'
            and isinstance(rt_mount, dict)
            and rt_mount.get('Type') == 'bind'
            and rt_mount.get('RW') is True
            and str(rt_mount.get('Source') or '') == expected_src
        ):
            if cid not in matched_cids:
                matched_cids.append(cid)
    if not saw_any_candidate:
        raise TenantError(f'无法定位主实例后端容器：{", ".join(candidates)}')
    if len(matched_cids) > 1:
        raise TenantError('检测到多个同时运行的主实例后端容器，拒绝发送通知，请显式指定容器名')
    if not matched_cids:
        raise TenantError('运行中的主实例后端容器与预期 Compose 身份或 runtime 挂载不符，拒绝发送通知')
    return matched_cids[0]


# Executed inside the verified owner container. HTTPConnection connects directly to
# this socket and does not consult proxy settings or follow HTTP redirects.
_OWNER_REVIEW_HELPER = r"""
import http.client
import json
import re
import sys

def deliver():
    payload = sys.stdin.buffer.read(8193)
    with open("/data/runtime/admin.token", "rb") as token_file:
        raw_token = token_file.read(4097)
    if len(payload) > 8192 or len(raw_token) > 4096:
        raise ValueError()
    token = raw_token.decode("ascii").strip()
    if len(token) < 32 or not all(33 <= ord(c) <= 126 for c in token):
        raise ValueError()
    conn = http.client.HTTPConnection("127.0.0.1", 8765, timeout=8)
    try:
        conn.request("POST", "/api/admin/system-notifications", body=payload,
                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read(8193)
        if len(raw) > 8192:
            raise ValueError()
        if resp.status != 200:
            code = "http_" + str(resp.status)
            if resp.status == 409:
                error = (json.loads(raw).get("error") or {}).get("code")
                if error in ("wechat_unlinked", "dedupe_conflict"):
                    code = error
            return {"ok": False, "error_code": code}
        body = json.loads(raw)
        nid = body.get("notification_id")
        status = body.get("status")
        if body.get("ok") is not True or not isinstance(nid, str) or not re.fullmatch(r"sn-[a-f0-9]{32}", nid):
            raise ValueError()
        if status in ("failed", "blocked", "uncertain"):
            return {"ok": False, "error_code": "owner_notification_" + status}
        if status not in ("queued", "sent"):
            raise ValueError()
        return {"ok": True, "notification_id": nid, "status": status, "replayed": body.get("replayed") is True}
    finally:
        conn.close()

try:
    result = deliver()
except Exception:
    result = {"ok": False, "error_code": "loopback_io_error"}
print(json.dumps(result))
sys.exit(0 if result["ok"] else 2)
"""


def _send_owner_review_notification(
    owner_state_dir: Path | None,
    *,
    order_id: str,
    text: str,
    docker_bin: str = 'docker',
    offline_sender: Any = None,
) -> dict[str, Any]:
    """Deliver a manual-review alert to the verified owner backend over genuine container loopback."""
    if callable(offline_sender):
        res = offline_sender(order_id=order_id, text=text)
        if not isinstance(res, dict) or not res.get('ok'):
            err = _redact_review_tokens((res or {}).get('error') if isinstance(res, dict) else 'sender_failed')
            raise TenantError(err or 'sender_failed')
        return res
    if owner_state_dir is None:
        raise TenantError('未配置 --owner-state-dir，无法向主实例微信推送核款提醒')
    payload = json.dumps({'source_type': 'payment_review', 'source_id': order_id, 'text': text}, ensure_ascii=False)
    try:
        cid = _resolve_verified_owner_backend_cid(owner_state_dir, docker_bin=docker_bin)
        proc = _run_cmd(
            _docker_cmd(docker_bin) + ['exec', '-i', cid, 'python', '-I', '-c', _OWNER_REVIEW_HELPER],
            check=False, input_text=payload, timeout=20.0,
        )
    except subprocess.TimeoutExpired:
        raise TenantError('owner_notify_timeout') from None
    try:
        out = json.loads(proc.stdout or '{}')
    except ValueError:
        out = {}
    if proc.returncode != 0:
        code = out.get('error_code') if isinstance(out, dict) else None
        if isinstance(code, str) and re.fullmatch(
            r'http_[1-5][0-9]{2}|wechat_unlinked|dedupe_conflict|loopback_io_error|owner_notification_(?:blocked|failed|uncertain)', code,
        ):
            raise TenantError(code)
        raise TenantError(f'owner_notify_exec_exit_{proc.returncode}')
    if not isinstance(out, dict) or out.get('ok') is not True or out.get('status') not in ('queued', 'sent'):
        raise TenantError('owner_notify_rejected')
    nid = out.get('notification_id')
    if not isinstance(nid, str) or not re.fullmatch(r'sn-[0-9a-f]{32}', nid):
        raise TenantError('owner_notify_rejected')
    return {'ok': True, 'notification_id': nid, 'status': out['status'], 'replayed': out.get('replayed') is True}


def _format_manual_review_wechat_text(notif: dict[str, Any], *, canonical_domain: str) -> str:
    """Build fixed-template owner WeChat message with ZERO untrusted buyer text and EXACTLY ONE review link."""
    dom = validate_domain(canonical_domain)
    oid = str(notif['order_id']).strip()
    token = str(notif['review_token']).strip()
    if not re.fullmatch(r'rv[0-9a-f]{48}', token):
        raise TenantError('review_token_format_invalid')
    otype = str(notif.get('order_type') or '')
    tid = str(notif.get('target_tenant_id') or '').strip()
    type_line = f'已有租户续费（租户 {tid}）' if otype == 'topup' and tid else '新购独立助手'
    plan_name = str(notif.get('plan_name') or '').replace('\r', ' ').replace('\n', ' ').strip()[:60]
    # Names may be operator-configured URLs. Keep clickable addresses out of the description.
    if any(not (c.isalnum() or c in ' -_（）()') for c in plan_name):
        plan_name = '请在核实页查看'
    price_cny = str(notif.get('price_cny') or '').strip()
    def _fmt_bj(raw_ts: Any) -> str:
        s = str(raw_ts or '').strip()
        if not s:
            return ''
        try:
            dt = datetime.fromisoformat(s.replace('Z', '+00:00'))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            bj = dt.astimezone(timezone(timedelta(hours=8)))
            return bj.strftime('%Y-%m-%d %H:%M:%S') + '（北京时间）'
        except ValueError:
            return s

    pay_exp_display = _fmt_bj(notif.get('payment_expires_at'))
    rev_exp_display = _fmt_bj(notif.get('review_expires_at') or notif.get('expires_at'))
    lines = [
        '个人支付宝收款待核实',
        f'订单号：{oid}',
        f'类型：{type_line}',
        f'套餐：{plan_name}',
        f'应付金额：¥{price_cny}',
    ]
    if notif.get('has_buyer_note'):
        lines.append('买家备注：已填写（请在核实页查看纯文本说明）')
    if pay_exp_display and pay_exp_display != rev_exp_display:
        lines.append(f'原付款截止：{pay_exp_display}')
        lines.append(f'核款截止：{rev_exp_display}')
    else:
        lines.append(f'截止时间：{rev_exp_display}')
    lines.extend([
        '',
        '请先在支付宝核对到账金额与备注订单号，再点此一键确认：',
        f'https://{dom}/pay/review/{token}',
    ])
    return '\n'.join(lines)


def dispatch_pending_review_notifications(
    tenants_root: Path,
    *,
    owner_state_dir: Path | None = None,
    worker_id: str | None = None,
    max_batch: int = 5,
    offline: bool = False,
    docker_bin: str = 'docker',
    offline_sender: Any = None,
) -> dict[str, Any]:
    """Host-side bounded dispatcher that queues pending manual_qr review alerts to the owner's WeChat outbox."""
    if offline and not callable(offline_sender):
        return {'ok': True, 'dispatched': 0, 'failed': 0, 'skipped': 'offline_sender_unavailable'}
    wid = str(worker_id or f'prov-{os.getpid()}').strip()
    batch_lim = max(1, min(20, int(max_batch)))
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        bcfg = reg.get('billing') or {}
        if not (bcfg.get('enabled') and bcfg.get('pay_enabled') and bcfg.get('pay_mode') == 'manual_qr'):
            return {'ok': True, 'dispatched': 0, 'failed': 0}
        bdir = billing_state_dir(root)
        applied = load_applied(root)
        applied_domain = str(applied.get('domain') or '').strip()
        cfg_domain = str(bcfg.get('pay_public_domain') or '').strip()

    dispatched = 0
    failed = 0
    for _ in range(batch_lim):
        claim = _run_billing_cli(
            bdir,
            ['pay-claim-review-notify', '--worker-id', wid, '--lease-seconds', '60'],
            uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
            offline=offline, docker_bin=docker_bin,
        )
        if not claim.get('claimed'):
            if claim.get('error') in ('seal_key_mismatch', 'lease_expired'):
                failed += 1
                print(f"人工核款提醒领取失败：{claim['error']}", file=sys.stderr, flush=True)
                continue
            break
        notif = claim['notification']
        oid = str(notif['order_id'])
        lease_gen = int(notif['lease_gen'])
        attempts = int(notif.get('attempts') or 1)
        try:
            # The registry is authoritative even before the first successful apply.
            if (notif.get('public_domain') != cfg_domain
                    or (applied_domain and validate_domain(applied_domain) != cfg_domain)):
                raise TenantError('domain_mismatch')
            msg_text = _format_manual_review_wechat_text(notif, canonical_domain=cfg_domain)
            send_res = _send_owner_review_notification(
                owner_state_dir,
                order_id=oid,
                text=msg_text,
                docker_bin=docker_bin,
                offline_sender=offline_sender,
            )
            _run_billing_cli(
                bdir,
                [
                    'pay-ack-review-notify', oid,
                    '--worker-id', wid,
                    '--lease-gen', str(lease_gen),
                    '--outcome', 'queued',
                    '--owner-notification-id', str(send_res.get('notification_id') or ''),
                ],
                uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
                offline=offline, docker_bin=docker_bin,
            )
            dispatched += 1
        except (TenantError, OSError, ValueError) as exc:
            failed += 1
            safe_err = _redact_review_tokens(str(exc))[:180]
            non_retryable = safe_err in (
                'domain_mismatch', 'dedupe_conflict', 'review_token_format_invalid',
                'owner_notification_blocked', 'owner_notification_failed', 'owner_notification_uncertain',
            )
            delay = 0 if non_retryable else min(120, 10 * (2 ** max(0, attempts - 1)))
            try:
                _run_billing_cli(
                    bdir,
                    [
                        'pay-ack-review-notify', oid,
                        '--worker-id', wid,
                        '--lease-gen', str(lease_gen),
                        '--outcome', 'failed',
                        '--error', safe_err,
                        '--retry-delay-seconds', str(delay),
                    ],
                    uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
                    offline=offline, docker_bin=docker_bin,
                )
            except TenantError:
                pass
    return {'ok': True, 'dispatched': dispatched, 'failed': failed}


class _BindSessionClosed(TenantError):
    """Internal signal that a WeChat bind session was cancelled, expired, or lost its lease."""


def _parse_utc_iso_epoch(raw: str) -> float:
    cleaned = str(raw or '').strip()
    if not cleaned:
        raise TenantError('缺少时间戳')
    try:
        dt = datetime.fromisoformat(cleaned.replace('Z', '+00:00'))
    except ValueError as exc:
        raise TenantError('时间戳格式无效') from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _check_wechat_bind_host_headroom(tenants_root: Path) -> None:
    """Fail-closed live host RAM/disk check before launching an ephemeral WeChat login helper or committing."""
    disk_free = shutil.disk_usage(tenants_root).free
    if disk_free < OWNER_RESERVE_DISK_BYTES:
        raise TenantError('宿主机磁盘剩余空间不足（低于 2 GiB 保留线），暂拒绝微信扫码绑定')
    avail_ram = _available_host_ram_mib()
    if avail_ram is None:
        raise TenantError('无法读取宿主机可用内存，暂拒绝微信扫码绑定')
    if avail_ram < OWNER_RESERVE_RAM_MIB + WECHAT_SIDECAR_MEM_MB:
        raise TenantError('宿主机可用内存紧张，暂无法启动微信扫码临时容器')


def recover_wechat_commit_intents(
    tenants_root: Path,
    *,
    https_env_file: Path | None = None,
    owner_state_dir: Path | None = None,
    base_https_compose: Path | None = None,
    owner_network: str | None = None,
    gateway_container: str = 'personal-agent-https-https-gateway-1',
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    skip_admission_check: bool = False,
    skip_firewall_check: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
) -> dict[str, Any]:
    """Recover stranded `.wechat-commit-intent.json` files deterministically across crashes without duplicate apply."""
    completed_directly = 0
    applied_intents = 0
    need_apply = False
    with tenants_lock(tenants_root) as root:
        if not _iter_wechat_commit_intents(root):
            return {'ok': True, 'recovered': 0, 'applied': False}
        reg = load_registry(root)
        applied = load_applied(root)
        bcfg: dict[str, Any] = reg.get('billing') or {}
        pending = _reconcile_commit_intents_before_apply_locked(
            root, reg, bcfg, offline_billing=offline, docker_bin=docker_bin,
        )
        applied_wechat = set(applied.get('active_wechat_tenants') or ())
        applied_active = set(applied.get('active_tenants') or ())
        targeted_tids: list[tuple[str, str, int]] = []
        for ipath, intent in pending:
            tid = str(intent.get('tenant_id') or '')
            entry = reg['tenants'].get(tid)
            already_live = False
            proof = (applied.get('wechat_bind_revisions') or {}).get(tid)
            if (entry is not None and tid in applied_wechat and not intent.get('restore_previous')
                    and applied.get('in_progress_generation') is None
                    and proof == [entry['instance_id'], _sidecar_access_revision(entry, bcfg)]):
                if offline:
                    already_live = True
                else:
                    try:
                        runtime = tenant_runtime_dir(root, tid)
                        cdir = tenant_config_dir(root, tid) if int(entry.get('config_layout_version') or 1) >= 2 else None
                        ctrl_dir = cdir if cdir is not None else runtime
                        backend_cid = _verify_live_isolation(
                            entry, runtime, config_dir=cdir, gateway_name=gateway_container,
                            docker_bin=docker_bin, require_cid=True,
                        )
                        scid = _verify_wechat_sidecar_isolation(
                            entry, runtime, tenant_wechat_dir(root, tid), config_dir=cdir,
                            backend_cid=backend_cid, docker_bin=docker_bin,
                        )
                        winfo = _inspect_resource('container', scid, docker_bin=docker_bin) or {}
                        labels = (winfo.get('Config') or {}).get('Labels') or {}
                        if labels.get('pa.access_revision') == proof[1]:
                            _verify_live_bridge_auth(scid, ctrl_dir / 'bridge.token', docker_bin=docker_bin)
                            already_live = True
                    except TenantError:
                        pass  # Targeted or full apply will verify and reconcile runtime drift.
            if already_live:
                ok = _finish_wechat_bind_session_best_effort(
                    root, bcfg,
                    session_id=str(intent['session_id']),
                    worker_id=str(intent.get('worker_id') or 'recover-host'),
                    lease_gen=int(intent.get('lease_gen') or 0),
                    outcome='completed',
                    force_recover=True,
                    offline=offline,
                    docker_bin=docker_bin,
                )
                if ok:
                    ipath.unlink(missing_ok=True)
                    _fsync_dir(ipath.parent)
                    completed_directly += 1
            else:
                if (entry is not None and tid in applied_active
                        and entry.get('status') == 'active' and entry.get('wechat_enabled')
                        and applied.get('in_progress_generation') is None):
                    targeted_tids.append((tid, entry['instance_id'], int(entry.get('wechat_revision') or 0)))
                else:
                    need_apply = True
                applied_intents += 1

    applied_any = False
    if targeted_tids and not need_apply:
        for tid, iid, wrev in targeted_tids:
            apply_single_tenant_wechat(
                tenants_root,
                tid,
                expected_instance_id=iid,
                expected_wechat_revision=wrev,
                https_env_file=https_env_file,
                owner_state_dir=owner_state_dir,
                gateway_container=gateway_container,
                docker_bin=docker_bin,
                skip_admission_check=skip_admission_check,
                skip_firewall_check=skip_firewall_check,
                offline_billing=offline,
            )
            applied_any = True
    elif need_apply:
        apply_tenants(
            tenants_root,
            https_env_file=https_env_file,
            owner_state_dir=owner_state_dir,
            base_https_compose=base_https_compose,
            owner_network=owner_network,
            gateway_container=gateway_container,
            caddy_image=caddy_image,
            docker_bin=docker_bin,
            skip_admission_check=skip_admission_check,
            skip_firewall_check=skip_firewall_check,
            offline_billing=offline,
        )
        applied_any = True
    return {
        'ok': True,
        'recovered': completed_directly + applied_intents,
        'completed_directly': completed_directly,
        'applied': applied_any,
    }


def _classify_bind_error(exc: Exception) -> tuple[str, str]:
    msg = str(exc)
    if isinstance(exc, _WeChatLoginRejected):
        return 'login_rejected', '微信拒绝本次配对，请重新扫码'
    if '冲突' in msg:
        return 'wechat_identity_collision', '该微信账号已被其他实例使用，请使用您本人的独立微信号扫码'
    if '已登记的微信身份' in msg or '已有微信身份' in msg or 'wechat_sender' in msg:
        return 'wechat_identity_mismatch', '请使用该租户原已绑定的同一微信账号扫码重连（不支持更换他人微信）'
    if 'pin-stdin' in msg or '当前运行镜像不支持' in msg:
        return 'image_upgrade_required', '当前租户镜像版本过旧，请联系管理员执行 upgrade + apply 升级后再扫码'
    if '内存' in msg or '磁盘' in msg:
        return 'host_headroom_low', '宿主机当前资源紧张，请稍后重试微信扫码绑定'
    if 'binded_redirect' in msg:
        return 'binded_redirect_unverified', '微信返回历史已绑定跳转，但本地缺少已校验的旧凭据，请重新发起绑定'
    if '防碰撞校验' in msg:
        return 'owner_check_unavailable', '宿主机主实例防碰撞校验未就绪，请联系管理员检查配置'
    return 'bind_failed', '微信扫码绑定未完成，请稍后重新生成二维码'


def process_wechat_bind_session(
    tenants_root: Path,
    session: dict[str, Any],
    *,
    worker_id: str,
    https_env_file: Path | None = None,
    owner_state_dir: Path | None = None,
    base_https_compose: Path | None = None,
    owner_network: str | None = None,
    gateway_container: str = 'personal-agent-https-https-gateway-1',
    caddy_image: str = DEFAULT_CADDY_IMAGE,
    skip_admission_check: bool = False,
    skip_firewall_check: bool = False,
    offline: bool = False,
    docker_bin: str = 'docker',
    stop_event: threading.Event | None = None,
    test_hooks: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one claimed self-serve WeChat QR binding session end-to-end without holding tenants_lock while polling."""
    sid = str(session['session_id']).strip()
    if not WECHAT_BIND_SESSION_ID_RE.fullmatch(sid):
        raise TenantError('无效微信绑定会话 ID')
    tid = validate_tenant_id(session['tenant_id'])
    iid = str(session.get('instance_id') or '').strip()
    lease_gen = int(session['lease_gen'])
    hooks = test_hooks or {}
    expires_epoch = _parse_utc_iso_epoch(str(session.get('expires_at') or ''))
    deadline_mono = time.monotonic() + max(0.0, expires_epoch - time.time())

    eff_owner_state_dir = owner_state_dir
    if https_env_file is not None:
        env_path = Path(https_env_file).expanduser()
        if not env_path.is_file():
            raise TenantError(f'缺少 HTTPS 配置文件：{env_path}')
        env_vals = parse_env_file(env_path)
        data_dir_raw = env_vals.get('PA_DATA_DIR', '')
        if data_dir_raw:
            dd = Path(data_dir_raw).expanduser()
            if eff_owner_state_dir is None and dd.is_absolute():
                eff_owner_state_dir = dd
    validate_roots_disjoint(tenants_root, owner_state_dir=eff_owner_state_dir, https_data_dir=DEFAULT_HTTPS_DATA_DIR)

    stage_dir: Path | None = None
    challenge_id = ''
    root_resolved = Path(tenants_root).expanduser().resolve()
    bcfg: dict[str, Any] = {}
    bdir = billing_state_dir(root_resolved)
    entered_committing = False
    intent_path: Path | None = None
    prev_wechat_enabled = False
    prev_owner_h = ''
    prev_bot_h = ''
    prev_tok_h = ''

    def _run_session_cli(cli_args: list[str], *, input_text: str | None = None) -> dict[str, Any]:
        try:
            return _run_billing_cli(
                bdir, cli_args,
                uid=bcfg['uid'], gid=bcfg['gid'], image=bcfg['image'],
                input_text=input_text, offline=offline, docker_bin=docker_bin,
            )
        except TenantError as exc:
            msg = str(exc)
            if any(marker in msg for marker in ('已离开可更新状态', '已关闭', '已不可提交', '租约已失效', '会话不存在', '已变更或撤销', '已撤销')):
                raise _BindSessionClosed(msg) from exc
            raise

    def _sleep_interruptible(seconds: float) -> None:
        dur = max(0.0, seconds)
        if dur <= 0:
            return
        if stop_event is not None:
            stop_event.wait(dur)
        else:
            time.sleep(dur)

    try:
        # Phase 1 (short lock): verify target tenant, isolation, bridge --pin-stdin capability & live host headroom.
        with tenants_lock(tenants_root) as root:
            root_resolved = root
            reg = load_registry(root)
            bcfg = _require_billing_cfg(reg)
            bdir = billing_state_dir(root)
            if not skip_firewall_check:
                _verify_linux_tenant_firewall()
            if tid not in reg['tenants']:
                raise TenantError(f'租户 {tid} 不存在')
            entry = reg['tenants'][tid]
            if entry['status'] != 'active' or entry.get('billing_mode') != 'managed':
                raise TenantError(f'租户 {tid} 当前状态不支持自助微信绑定')
            if entry.get('wechat_disabled_by_admin'):
                raise TenantError(f'管理员已禁用租户 {tid} 的自助微信绑定')
            if not iid or entry.get('instance_id') != iid:
                raise TenantError(f'租户 {tid} 实例代次不匹配')
            if eff_owner_state_dir is None:
                raise TenantError('未配置可核实的主实例状态目录，无法执行主实例微信防碰撞校验')
            if not skip_admission_check:
                _check_wechat_bind_host_headroom(root)

            rdir = tenant_runtime_dir(root, tid)
            tenant_dir = rdir.parent
            verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
            backend_cid = _verify_live_isolation(
                entry, rdir, gateway_name=gateway_container, docker_bin=docker_bin, require_cid=True,
            )
            _probe_backend_wechat_support(backend_cid, tenant_id=tid, docker_bin=docker_bin)
            _cleanup_expired_login_stages(tenant_dir, docker_bin=docker_bin)

            expected_wechat_revision = int(entry.get('wechat_revision') or 0)
            prev_wechat_enabled = bool(entry.get('wechat_enabled'))
            prev_owner_h = str(entry.get('wechat_owner_id_hash') or '')
            prev_bot_h = str(entry.get('wechat_bot_id_hash') or '')
            prev_tok_h = str(entry.get('wechat_bot_token_hash') or '')
            uid, gid, image = entry['uid'], entry['gid'], entry['image']

            challenge_id = secrets.token_hex(12)
            stage_dir = tenant_dir / f'.wechat-login-{challenge_id}'
            stage_dir.mkdir(mode=0o700)
            if os.geteuid() == 0:
                os.chown(stage_dir, uid, gid)
            meta = {
                'tenant_id': tid,
                'instance_id': iid,
                'wechat_revision': expected_wechat_revision,
                'challenge_id': challenge_id,
                'session_id': sid,
                'lease_gen': lease_gen,
                'created_at': utc_now_iso(),
                'expires_at_epoch': int(expires_epoch),
            }
            meta_path = stage_dir / '.challenge.json'
            atomic_write_private(meta_path, json.dumps(meta, ensure_ascii=False) + '\n', mode=0o600)
            if os.geteuid() == 0:
                os.chown(meta_path, uid, gid)

        helper_labels = {
            'pa.tenant_id': tid,
            'pa.bind_session_id': sid,
            'pa.bind_lease_gen': str(lease_gen),
            'pa.bind_challenge_id': challenge_id,
        }

        # Phase 2 (UNLOCKED): request official QR, render PNG locally, publish via private stdin & poll until confirmed.
        if deadline_mono - time.monotonic() <= 0:
            _finish_wechat_bind_session_best_effort(
                root_resolved, bcfg,
                session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                outcome='expired', error_code='bind_expired', error_message='二维码已超时，请重新生成',
                offline=offline, docker_bin=docker_bin,
            )
            return {'ok': True, 'session_id': sid, 'outcome': 'expired'}

        login_resp = _run_ephemeral_wechat_bridge(
            ['login', '--json-output'],
            stage_dir=stage_dir,
            backend_cid=backend_cid,
            image=image,
            uid=uid,
            gid=gid,
            docker_bin=docker_bin,
            timeout=min(45.0, max(5.0, deadline_mono - time.monotonic())),
            label='自助微信二维码申请',
            extra_labels=helper_labels,
        )
        qr_url = validate_wechat_qr_url(login_resp.get('qr_url'))
        qr_png_bytes = _load_qr_render().render_png_bytes(qr_url, scale=6, quiet_zone=4)
        qr_b64 = base64.b64encode(qr_png_bytes).decode('ascii')

        _run_session_cli(
            [
                'pay-wechat-update-session', sid,
                '--worker-id', worker_id,
                '--lease-gen', str(lease_gen),
                '--status', 'qr_ready',
                '--challenge-id', challenge_id,
                '--lease-seconds', '90',
                '--read-qr-stdin',
            ],
            input_text=json.dumps({'qr_png_b64': qr_b64}, ensure_ascii=False) + '\n',
        )

        current_status = 'qr_ready'
        lease_renew_at = time.monotonic() + 25.0
        confirmed_status = ''

        while True:
            if stop_event is not None and stop_event.is_set():
                return {'ok': True, 'session_id': sid, 'outcome': 'stopped'}
            remaining = deadline_mono - time.monotonic()
            if remaining <= 0:
                _finish_wechat_bind_session_best_effort(
                    root_resolved, bcfg,
                    session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                    outcome='expired', error_code='bind_expired', error_message='二维码已超时，请重新生成',
                    offline=offline, docker_bin=docker_bin,
                )
                return {'ok': True, 'session_id': sid, 'outcome': 'expired'}

            if not skip_admission_check:
                _check_wechat_bind_host_headroom(root_resolved)
            poll_resp: dict[str, Any] | None = None
            if current_status == 'need_pin':
                pin_res = _run_session_cli([
                    'pay-wechat-take-pin', sid,
                    '--worker-id', worker_id,
                    '--lease-gen', str(lease_gen),
                ])
                if not pin_res.get('has_pin'):
                    if time.monotonic() >= lease_renew_at:
                        _run_session_cli([
                            'pay-wechat-update-session', sid,
                            '--worker-id', worker_id,
                            '--lease-gen', str(lease_gen),
                            '--status', 'need_pin',
                            '--lease-seconds', '90',
                        ])
                        lease_renew_at = time.monotonic() + 25.0
                    _sleep_interruptible(min(1.5, remaining))
                    continue
                # Single-delivery PIN: ciphertext is already wiped in SQLite; pass ONLY via private stdin.
                pin_value = str(pin_res.get('pin') or '').strip()
                pin_res.clear()
                if not WECHAT_BIND_PIN_RE.fullmatch(pin_value):
                    _run_session_cli([
                        'pay-wechat-update-session', sid,
                        '--worker-id', worker_id,
                        '--lease-gen', str(lease_gen),
                        '--status', 'need_pin',
                        '--lease-seconds', '90',
                    ])
                    lease_renew_at = time.monotonic() + 25.0
                    continue
                try:
                    poll_resp = _run_ephemeral_wechat_bridge(
                        ['poll', '--login', '--json-output', '--pin-stdin', '--allow-unseeded-binded-redirect'],
                        stage_dir=stage_dir,
                        backend_cid=backend_cid,
                        image=image,
                        uid=uid,
                        gid=gid,
                        docker_bin=docker_bin,
                        timeout=max(5.0, min(50.0, remaining + 5.0)),
                        label='自助微信验证码提交轮询',
                        input_text=pin_value + '\n',
                        extra_labels=helper_labels,
                    )
                except _WeChatLoginRejected:
                    raise
                except TenantError:
                    # Uncertain PIN delivery outcome: NEVER auto-resend same PIN; switch to plain poll to check status!
                    current_status = 'pin_submitted'
                    _sleep_interruptible(min(1.5, max(0.0, deadline_mono - time.monotonic())))
                    continue
                finally:
                    pin_value = ''
            else:
                try:
                    poll_resp = _run_ephemeral_wechat_bridge(
                        ['poll', '--login', '--json-output', '--allow-unseeded-binded-redirect'],
                        stage_dir=stage_dir,
                        backend_cid=backend_cid,
                        image=image,
                        uid=uid,
                        gid=gid,
                        docker_bin=docker_bin,
                        timeout=max(5.0, min(50.0, remaining + 5.0)),
                        label='自助微信扫码状态轮询',
                        extra_labels=helper_labels,
                    )
                except _WeChatLoginRejected:
                    raise
                except TenantError:
                    if time.monotonic() + 2.0 < deadline_mono:
                        if time.monotonic() >= lease_renew_at:
                            _run_session_cli([
                                'pay-wechat-update-session', sid,
                                '--worker-id', worker_id,
                                '--lease-gen', str(lease_gen),
                                '--status', current_status,
                                '--lease-seconds', '90',
                            ])
                            lease_renew_at = time.monotonic() + 25.0
                        _sleep_interruptible(1.5)
                        continue
                    raise

            status = str((poll_resp or {}).get('status') or '')
            if status in ('confirmed', 'binded_redirect'):
                confirmed_status = status
                break
            if status in ('scaned', 'scaned_but_redirect'):
                if current_status != 'scanned' or time.monotonic() >= lease_renew_at:
                    _run_session_cli([
                        'pay-wechat-update-session', sid,
                        '--worker-id', worker_id,
                        '--lease-gen', str(lease_gen),
                        '--status', 'scanned',
                        '--lease-seconds', '90',
                    ])
                    current_status = 'scanned'
                    lease_renew_at = time.monotonic() + 25.0
                _sleep_interruptible(min(1.0, max(0.0, deadline_mono - time.monotonic())))
                continue
            if status == 'wait':
                if current_status != 'qr_ready' or time.monotonic() >= lease_renew_at:
                    _run_session_cli([
                        'pay-wechat-update-session', sid,
                        '--worker-id', worker_id,
                        '--lease-gen', str(lease_gen),
                        '--status', 'qr_ready',
                        '--lease-seconds', '90',
                    ])
                    current_status = 'qr_ready'
                    lease_renew_at = time.monotonic() + 25.0
                _sleep_interruptible(min(1.0, max(0.0, deadline_mono - time.monotonic())))
                continue
            if status == 'need_verifycode':
                _run_session_cli([
                    'pay-wechat-update-session', sid,
                    '--worker-id', worker_id,
                    '--lease-gen', str(lease_gen),
                    '--status', 'need_pin',
                    '--lease-seconds', '90',
                ])
                current_status = 'need_pin'
                lease_renew_at = time.monotonic() + 25.0
                continue
            if status == 'expired':
                _finish_wechat_bind_session_best_effort(
                    root_resolved, bcfg,
                    session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                    outcome='expired', error_code='wechat_qr_expired', error_message='微信登录二维码已过期，请重新生成',
                    offline=offline, docker_bin=docker_bin,
                )
                return {'ok': True, 'session_id': sid, 'outcome': 'expired'}
            if status == 'verify_code_blocked':
                _finish_wechat_bind_session_best_effort(
                    root_resolved, bcfg,
                    session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                    outcome='failed', error_code='verify_code_blocked', error_message='微信安全验证码校验受限，请稍后重新生成二维码',
                    offline=offline, docker_bin=docker_bin,
                )
                return {'ok': True, 'session_id': sid, 'outcome': 'failed'}
            _finish_wechat_bind_session_best_effort(
                root_resolved, bcfg,
                session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                outcome='failed', error_code='bridge_unexpected_status', error_message='微信扫码状态异常，请重新生成二维码',
                offline=offline, docker_bin=docker_bin,
            )
            return {'ok': True, 'session_id': sid, 'outcome': 'failed'}

        if callable(hooks.get('after_stage_confirmed')):
            hooks['after_stage_confirmed'](sid, tid, stage_dir)

        # Phase 3 (short lock): re-verify, atomically enter uncancellable `committing`, persist intent & write state/registry.
        if deadline_mono - time.monotonic() <= 0:
            _finish_wechat_bind_session_best_effort(
                root_resolved, bcfg,
                session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                outcome='expired', error_code='bind_expired', error_message='二维码已超时，请重新生成',
                offline=offline, docker_bin=docker_bin,
            )
            return {'ok': True, 'session_id': sid, 'outcome': 'expired'}

        with tenants_lock(tenants_root) as root:
            reg = load_registry(root)
            if not skip_admission_check:
                _check_wechat_bind_host_headroom(root)
            ipath = _wechat_commit_intent_path(root, tid)

            def _enter_commit_boundary(entry_obj: dict[str, Any], acct_obj: dict[str, str]) -> None:
                nonlocal entered_committing, intent_path
                if entry_obj.get('wechat_disabled_by_admin'):
                    raise TenantError(f'管理员已禁用租户 {tid} 的自助微信绑定')
                if os.path.lexists(ipath):
                    raise TenantError('租户存在待恢复的微信提交，请稍后重试')
                if backend_cid != _verify_live_isolation(
                    entry_obj, tenant_runtime_dir(root, tid), gateway_name=gateway_container,
                    docker_bin=docker_bin, require_cid=True,
                ):
                    raise TenantError('扫码期间租户后端已更换，请重新扫码')
                # Persist durable commit intent BEFORE entering SQLite `committing` so a SIGKILL right after
                # `begin-commit` can NEVER strand a `committing` row without an on-disk recovery record!
                intent_doc = {
                    'version': 1,
                    'session_id': sid,
                    'tenant_id': tid,
                    'instance_id': iid,
                    'worker_id': worker_id,
                    'lease_gen': lease_gen,
                    'from_wechat_revision': expected_wechat_revision,
                    'target_wechat_revision': expected_wechat_revision + 1,
                    'prev_wechat_enabled': prev_wechat_enabled,
                    'prev_wechat_owner_id_hash': prev_owner_h,
                    'prev_wechat_bot_id_hash': prev_bot_h,
                    'prev_wechat_bot_token_hash': prev_tok_h,
                    'target_bot_token_hash': acct_obj['bot_token_hash'],
                    'had_bridge_token': (_tenant_control_dir(root, tid, entry_obj) / 'bridge.token').exists(),
                    'had_wechat_state': (tenant_wechat_dir(root, tid) / 'state.json').exists(),
                    'mutation_started': False,
                    'created_at': utc_now_iso(),
                }
                _write_wechat_commit_intent(ipath, intent_doc)
                entered_committing = True
                intent_path = ipath
                try:
                    _run_session_cli([
                        'pay-wechat-begin-commit', sid,
                        '--worker-id', worker_id,
                        '--lease-gen', str(lease_gen),
                        '--lease-seconds', '120',
                    ])
                except _BindSessionClosed:
                    ipath.unlink(missing_ok=True)
                    _fsync_dir(ipath.parent)
                    raise
                # An ambiguous CLI acknowledgment must leave the durable intent for recovery.
                intent_doc['mutation_started'] = True
                _write_wechat_commit_intent(ipath, intent_doc)

            assert stage_dir is not None
            _commit_wechat_binding_locked(
                root,
                reg,
                tid,
                expected_instance_id=iid,
                expected_wechat_revision=expected_wechat_revision,
                confirmed_status=confirmed_status,
                stage_dir=stage_dir,
                eff_owner_state_dir=eff_owner_state_dir,
                require_owner_check=True,
                clear_admin_block=False,
                docker_bin=docker_bin,
                before_disk_mutate_fn=_enter_commit_boundary,
                after_state_write_fn=hooks.get('after_state_write'),
            )
            shutil.rmtree(stage_dir, ignore_errors=True)
            stage_dir = None

        if callable(hooks.get('after_registry_save')):
            hooks['after_registry_save'](sid, tid, intent_path)

        # Phase 4 (UNLOCKED): targeted single-tenant WeChat apply reconciles ONLY target tenant & finalizes commit intent!
        try:
            apply_res = apply_single_tenant_wechat(
                tenants_root,
                tid,
                expected_instance_id=iid,
                expected_wechat_revision=expected_wechat_revision + 1,
                https_env_file=https_env_file,
                owner_state_dir=eff_owner_state_dir,
                gateway_container=gateway_container,
                docker_bin=docker_bin,
                skip_admission_check=skip_admission_check,
                skip_firewall_check=skip_firewall_check,
                offline_billing=offline,
            )
        except (TenantError, OSError, subprocess.TimeoutExpired):
            # A reconnect already installed the verified account. Leave it committing and retry apply.
            if prev_wechat_enabled or prev_owner_h:
                return {'ok': False, 'session_id': sid, 'outcome': 'committing'}
            with tenants_lock(tenants_root) as root:
                reg = load_registry(root)
                entry = reg['tenants'].get(tid)
                intent = _read_wechat_commit_intent(ipath)
                if intent and intent.get('session_id') == sid and entry and entry.get('instance_id') == iid:
                    if int(entry.get('wechat_revision') or 0) == expected_wechat_revision + 1:
                        intent['rollback_first_bind'] = True
                        _write_wechat_commit_intent(ipath, intent)
                    _reconcile_commit_intents_before_apply_locked(root, reg, bcfg, offline_billing=offline, docker_bin=docker_bin)
            raise

        if callable(hooks.get('after_apply_before_finish')):
            hooks['after_apply_before_finish'](sid, tid, apply_res)

        # apply owns journal finalization under the host lock. A failed billing ACK leaves it retryable.
        with tenants_lock(tenants_root) as root:
            remaining_intent = _read_wechat_commit_intent(ipath)
            if remaining_intent and remaining_intent.get('session_id') == sid:
                return {'ok': False, 'session_id': sid, 'outcome': 'committing'}
            entry = load_registry(root)['tenants'].get(tid)
            ready = (entry is not None and entry.get('instance_id') == iid
                     and entry.get('wechat_revision') == expected_wechat_revision + 1
                     and tid in (apply_res.get('active_wechat_tenants') or ()))
        return {
            'ok': ready, 'session_id': sid, 'tenant_id': tid,
            'outcome': 'completed' if ready else 'closed', 'sidecar_ready': ready,
        }
    except _BindSessionClosed:
        return {'ok': True, 'session_id': sid, 'outcome': 'closed'}
    except (TenantError, OSError, ValueError) as exc:
        if entered_committing and intent_path is not None and intent_path.exists():
            return {'ok': False, 'session_id': sid, 'outcome': 'committing'}
        if not entered_committing and bcfg.get('enabled'):
            err_code, err_msg = _classify_bind_error(exc)
            _finish_wechat_bind_session_best_effort(
                root_resolved, bcfg,
                session_id=sid, worker_id=worker_id, lease_gen=lease_gen,
                outcome='failed', error_code=err_code, error_message=err_msg,
                offline=offline, docker_bin=docker_bin,
            )
        return {'ok': False, 'session_id': sid, 'outcome': 'failed', 'error': _redact_review_tokens(str(exc))[:180]}
    finally:
        if challenge_id:
            _cleanup_wechat_bind_helper_containers(
                tenant_id=tid, session_id=sid, challenge_id=challenge_id, docker_bin=docker_bin,
                require_confirmation=True,
            )
        if stage_dir is not None and os.path.lexists(stage_dir):
            shutil.rmtree(stage_dir, ignore_errors=True)


class _WeChatBindWorkerPool:
    """Bounded background thread pool so long-polling WeChat QR logins never starve provision_loop."""

    def __init__(self, *, max_workers: int = WECHAT_BIND_MAX_WORKERS, stop_event: threading.Event | None = None):
        self.max_workers = max(1, min(4, int(max_workers)))
        self.stop_event = stop_event or threading.Event()
        self._lock = threading.Lock()
        self._threads: dict[tuple[str, int], threading.Thread] = {}
        self.dispatched_count = 0

    def active_session_ids(self) -> set[str]:
        with self._lock:
            dead = [sid for sid, t in self._threads.items() if not t.is_alive()]
            for sid in dead:
                self._threads.pop(sid, None)
            return {sid for sid, _ in self._threads}

    def dispatch_available(
        self,
        tenants_root: Path,
        *,
        worker_id: str,
        https_env_file: Path | None = None,
        owner_state_dir: Path | None = None,
        base_https_compose: Path | None = None,
        owner_network: str | None = None,
        gateway_container: str = 'personal-agent-https-https-gateway-1',
        caddy_image: str = DEFAULT_CADDY_IMAGE,
        skip_admission_check: bool = False,
        skip_firewall_check: bool = False,
        offline: bool = False,
        docker_bin: str = 'docker',
    ) -> int:
        launched = 0
        with tenants_lock(tenants_root) as root:
            reg = load_registry(root)
            bcfg = reg.get('billing') or {}
            if not (bcfg.get('enabled') and bcfg.get('pay_enabled')):
                return 0
            bdir = billing_state_dir(root)

        while True:
            with self._lock:
                dead = [sid for sid, t in self._threads.items() if not t.is_alive()]
                for sid in dead:
                    self._threads.pop(sid, None)
                if len(self._threads) >= self.max_workers:
                    break
            claim = _run_billing_cli(
                bdir,
                ['pay-wechat-claim-session', '--worker-id', worker_id, '--lease-seconds', '90'],
                uid=bcfg['uid'],
                gid=bcfg['gid'],
                image=bcfg['image'],
                offline=offline,
                docker_bin=docker_bin,
            )
            if not claim.get('claimed') or not isinstance(claim.get('session'), dict):
                break
            sess = claim['session']
            sid = str(sess['session_id'])

            def _run_one(target_sess: dict[str, Any] = sess) -> None:
                try:
                    process_wechat_bind_session(
                        tenants_root,
                        target_sess,
                        worker_id=worker_id,
                        https_env_file=https_env_file,
                        owner_state_dir=owner_state_dir,
                        base_https_compose=base_https_compose,
                        owner_network=owner_network,
                        gateway_container=gateway_container,
                        caddy_image=caddy_image,
                        skip_admission_check=skip_admission_check,
                        skip_firewall_check=skip_firewall_check,
                        offline=offline,
                        docker_bin=docker_bin,
                        stop_event=self.stop_event,
                    )
                except Exception as exc:
                    print(f'自助微信扫码后台处理异常：{_redact_review_tokens(exc)}', file=sys.stderr, flush=True)

            t = threading.Thread(target=_run_one, name=f'pa-wx-bind-{sid[:10]}', daemon=True)
            with self._lock:
                self._threads[sid, int(sess['lease_gen'])] = t
                self.dispatched_count += 1
            t.start()
            launched += 1
        return launched

    def wait_all(self, timeout: float = 5.0) -> None:
        with self._lock:
            threads = list(self._threads.values())
        end = time.monotonic() + max(0.0, timeout)
        for t in threads:
            rem = end - time.monotonic()
            if rem <= 0:
                break
            t.join(timeout=rem)


def provision_loop(
    tenants_root: Path,
    *,
    interval_seconds: float = 2.0,
    capacity_sync_interval: float = 30.0,
    auth_sync_interval: float = 45.0,
    max_iterations: int | None = None,
    stop_event: threading.Event | None = None,
    enable_wechat_bind_worker: bool = True,
    **kwargs: Any,
) -> dict[str, Any]:
    """Host-side provisioning daemon loop with split fast (1-2s queues) & slow (30-45s capacity/auth/recovery) cadences."""
    interval = max(1.0, min(60.0, float(interval_seconds)))
    cap_interval = max(5.0, min(120.0, float(capacity_sync_interval)))
    auth_interval = max(10.0, min(120.0, float(auth_sync_interval)))
    iterations = 0
    provisioned_count = 0
    dispatched_reviews = 0
    failed_reviews = 0
    dispatched_wechat_binds = 0
    loop_stop = stop_event or threading.Event()
    wid = str(kwargs.get('worker_id') or f'prov-{os.getpid()}-{secrets.token_hex(3)}').strip()
    review_kwargs = {
        k: kwargs[k]
        for k in ('owner_state_dir', 'worker_id', 'offline', 'docker_bin', 'offline_sender')
        if k in kwargs
    }
    review_kwargs.setdefault('worker_id', wid)
    prov_kwargs = {k: v for k, v in kwargs.items() if k != 'offline_sender'}
    prov_kwargs.setdefault('worker_id', wid)
    prov_kwargs['wechat_worker_enabled'] = bool(enable_wechat_bind_worker)
    prov_kwargs['sync_capacity_on_idle'] = False
    wx_kwargs = {
        k: kwargs[k]
        for k in (
            'https_env_file', 'owner_state_dir', 'base_https_compose', 'owner_network',
            'gateway_container', 'caddy_image', 'skip_admission_check', 'skip_firewall_check',
            'offline', 'docker_bin',
        )
        if k in kwargs
    }
    cap_kwargs = {
        k: kwargs[k]
        for k in ('offline', 'docker_bin')
        if k in kwargs
    }
    wechat_pool = _WeChatBindWorkerPool(max_workers=WECHAT_BIND_MAX_WORKERS, stop_event=loop_stop)

    next_recovery = 0.0
    next_capacity_sync = 0.0
    next_auth_sync = 0.0

    try:
        while max_iterations is None or iterations < max_iterations:
            if loop_stop.is_set():
                break
            iterations += 1
            now_mono = time.monotonic()
            if enable_wechat_bind_worker and now_mono >= next_recovery:
                next_recovery = now_mono + 30.0
                try:
                    with tenants_lock(tenants_root) as root:
                        for tid in load_registry(root)['tenants']:
                            _cleanup_expired_login_stages(
                                tenant_runtime_dir(root, tid).parent, docker_bin=str(wx_kwargs.get('docker_bin') or 'docker'),
                            )
                    recover_wechat_commit_intents(tenants_root, **wx_kwargs)
                except (TenantError, OSError, subprocess.TimeoutExpired) as exc:
                    print(f'微信提交与暂存目录恢复异常：{_redact_review_tokens(exc)}', file=sys.stderr, flush=True)
            did_provision = False
            try:
                res = provision_one_pending_order(tenants_root, **prov_kwargs)
                if res.get('provisioned'):
                    provisioned_count += 1
                    did_provision = True
                    # Provisioning already pushed a fresh capacity + auth snapshot.
                    now_done = time.monotonic()
                    next_capacity_sync = now_done + cap_interval
                    next_auth_sync = now_done + auth_interval
            except (TenantError, OSError) as exc:
                print(f'自动开通巡检异常：{_redact_review_tokens(exc)}', file=sys.stderr, flush=True)
            if not did_provision and time.monotonic() >= next_capacity_sync:
                due_auth = time.monotonic() >= next_auth_sync
                try:
                    pay_sync_capacity(
                        tenants_root,
                        provisioner_enabled=True,
                        wechat_worker_enabled=bool(enable_wechat_bind_worker),
                        sync_auth=due_auth,
                        **cap_kwargs,
                    )
                    now_synced = time.monotonic()
                    next_capacity_sync = now_synced + cap_interval
                    if due_auth:
                        next_auth_sync = now_synced + auth_interval
                except (TenantError, OSError) as exc:
                    print(f'宿主机容量心跳同步异常：{_redact_review_tokens(exc)}', file=sys.stderr, flush=True)
            try:
                rev_res = dispatch_pending_review_notifications(tenants_root, **review_kwargs)
                dispatched_reviews += int(rev_res.get('dispatched') or 0)
                failed_reviews += int(rev_res.get('failed') or 0)
            except (TenantError, OSError) as exc:
                print(f'人工核款提醒巡检异常：{_redact_review_tokens(exc)}', file=sys.stderr, flush=True)
            if enable_wechat_bind_worker:
                try:
                    dispatched_wechat_binds += wechat_pool.dispatch_available(
                        tenants_root, worker_id=wid, **wx_kwargs,
                    )
                except (TenantError, OSError) as exc:
                    print(f'自助微信扫码派发异常：{_redact_review_tokens(exc)}', file=sys.stderr, flush=True)
            if did_provision and (max_iterations is None or iterations < max_iterations):
                continue
            if max_iterations is not None and iterations >= max_iterations:
                break
            loop_stop.wait(interval)
    finally:
        if max_iterations is None:
            loop_stop.set()
            wechat_pool.wait_all(timeout=5.0)
    return {
        'ok': True,
        'iterations': iterations,
        'provisioned_count': provisioned_count,
        'dispatched_reviews': dispatched_reviews,
        'failed_reviews': failed_reviews,
        'dispatched_wechat_binds': dispatched_wechat_binds,
    }


def list_tenants_summary(tenants_root: Path) -> dict[str, Any]:
    root = Path(tenants_root).expanduser()
    if not os.path.lexists(root):
        return {'tenants': [], 'applied_generation': 0}
    reg = load_registry(root.resolve())
    applied = load_applied(root.resolve())
    active_applied = set(applied.get('active_tenants') or [])
    wechat_applied = set(applied.get('active_wechat_tenants') or [])
    billing_applied = set(applied.get('managed_billing_tenants') or [])
    bcfg = reg.get('billing') or {}
    rows = []
    for tid in sorted(reg['tenants']):
        t = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root.resolve(), tid)
        rows.append({
            'id': tid,
            'instance_id': t.get('instance_id', ''),
            'status': t['status'],
            'applied': tid in active_applied,
            'subnet': tenant_subnet(int(t['subnet_index'])),
            'grants': t['grants'],
            'model_configured': (rdir / 'model.json').is_file() or t.get('billing_mode') == 'managed',
            'billing_mode': t.get('billing_mode', 'byok'),
            'billing_applied': tid in billing_applied,
            'proactive_scheduler': t['proactive_scheduler'],
            'wechat_enabled': bool(t.get('wechat_enabled')),
            'wechat_applied': tid in wechat_applied,
            'config_layout_version': int(t.get('config_layout_version') or 1),
            'legacy_mcp_bind_allowed': bool(t.get('legacy_mcp_bind_allowed', False)),
            'mem_mb': t['mem_mb'],
            'cpus': t['cpus'],
            'image': t['image'],
            'previous_image': t.get('previous_image', ''),
        })
    return {
        'tenants': rows,
        'billing': {
            'enabled': bool(bcfg.get('enabled')),
            'model': bcfg.get('model', ''),
            'currency': bcfg.get('currency', ''),
            'image': bcfg.get('image', ''),
            'previous_image': bcfg.get('previous_image', ''),
            'portal_image': _effective_portal_image(bcfg),
            'portal_previous_image': bcfg.get('portal_previous_image', ''),
            'revision': int(bcfg.get('revision') or 0),
            'pay_enabled': bool(bcfg.get('pay_enabled')),
            'pay_mode': bcfg.get('pay_mode', ''),
            'pay_wap_enabled': bool(bcfg.get('pay_wap_enabled', False)),
            'pay_public_domain': bcfg.get('pay_public_domain', ''),
            'pay_max_active_tenants': int(bcfg.get('pay_max_active_tenants') or DEFAULT_PAY_MAX_ACTIVE_TENANTS),
            'pay_revision': int(bcfg.get('pay_revision') or 0),
        } if bcfg.get('enabled') else {'enabled': False},
        'applied_generation': applied.get('generation', 0),
        'pay_applied': bool(applied.get('pay_enabled')),
        'domain': applied.get('domain'),
        'in_progress_generation': applied.get('in_progress_generation'),
    }


def _read_api_key_arg(api_key_file: Path | None, api_key_stdin: bool) -> str | None:
    if api_key_file and api_key_stdin:
        raise TenantError('--api-key-file 与 --api-key-stdin 不能同时使用')
    if api_key_file is not None:
        raw = read_regular_file_bounded(Path(api_key_file).expanduser(), max_bytes=4096, label='API Key 文件', mode=0o600)
        return raw.decode('utf-8').strip()
    if api_key_stdin:
        return sys.stdin.read(4097).strip()
    return None


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='个人助手物理隔离多租户管理 CLI')
    parser.add_argument('--tenants-dir', type=Path, default=DEFAULT_TENANTS_ROOT, help='多租户数据与配置根目录（禁止位于代码仓库内）')
    parser.add_argument('--owner-state-dir', type=Path, default=None, help='主实例状态目录（用于凭据防碰撞与路径防重叠校验）')
    parser.add_argument('--docker-bin', default='docker', help='Docker 可执行文件路径')

    sub = parser.add_subparsers(dest='command', required=True)

    p_cr = sub.add_parser('create', help='创建并初始化新的物理隔离租户')
    p_cr.add_argument('tenant_id', help='租户标识（3–32 位小写字母/数字/单短横线）')
    p_cr.add_argument('--grants', default=None, help='逗号分隔的 MCP 授权范围（默认 chat）')
    p_cr.add_argument('--preset', choices=sorted(GRANT_PRESETS), default=None, help='授权预设（chat / assistant / full）')
    p_cr.add_argument('--allowed-origin', action='append', default=[], help='允许的浏览器 Origin（可多次指定）')
    p_cr.add_argument('--allow-admin-access', action='store_true', help='允许该租户 admin.token 访问 MCP/GrokBot 接口')
    p_cr.add_argument('--max-concurrency', type=int, default=4)
    p_cr.add_argument('--image', default=DEFAULT_BACKEND_IMAGE, help='固定的后端镜像标识（建议 sha256 摘要）')
    p_cr.add_argument('--uid', type=int, default=None)
    p_cr.add_argument('--gid', type=int, default=None)
    p_cr.add_argument('--mem-mb', type=int, default=DEFAULT_MEM_MB)
    p_cr.add_argument('--cpus', default=DEFAULT_CPUS)
    p_cr.add_argument('--pids-limit', type=int, default=DEFAULT_PIDS_LIMIT)
    p_cr.add_argument('--proactive-scheduler', action='store_true', help='显式为该租户开启后台主动调度（默认关闭）')
    p_cr.add_argument('--offline-bootstrap', action='store_true', help='无 Docker 环境下的本地子进程初始化')

    p_md = sub.add_parser('set-model', help='为租户配置其自有模型服务与 API Key（密钥仅从文件或 stdin 读取）')
    p_md.add_argument('tenant_id')
    p_md.add_argument('--base-url', required=True, help='公网 HTTPS 模型服务地址')
    p_md.add_argument('--model', required=True, help='模型名称')
    p_md.add_argument('--api-key-file', type=Path, default=None, help='包含租户自有 API Key 的 0600 文件路径')
    p_md.add_argument('--api-key-stdin', action='store_true', help='从标准输入读取租户自有 API Key')
    p_md.add_argument('--no-restart', action='store_true')

    p_pl = sub.add_parser('set-policy', help='调整租户 MCP/GrokBot 能力授权策略')
    p_pl.add_argument('tenant_id')
    p_pl.add_argument('--grants', default=None)
    p_pl.add_argument('--preset', choices=sorted(GRANT_PRESETS), default=None)
    p_pl.add_argument('--allowed-origin', action='append', default=None)
    p_pl.add_argument('--allow-admin-access', choices=('true', 'false'), default=None)
    p_pl.add_argument('--max-concurrency', type=int, default=None)
    p_pl.add_argument('--no-restart', action='store_true')

    p_rt = sub.add_parser('rotate-mcp-token', help='真正轮换租户 mcp.token、拉黑旧哈希并实测生效')
    p_rt.add_argument('tenant_id')
    p_rt.add_argument('--no-restart', action='store_true')

    p_rb = sub.add_parser('rotate-bridge-token', help='轮换租户微信边车专用 bridge.token（需 apply 重建刷新挂载）')
    p_rb.add_argument('tenant_id')

    p_rwb = sub.add_parser('rotate-wechat-bind-token', help='轮换租户独立微信重连凭据 wechat_bind.token（立即生效，无需重启容器）')
    p_rwb.add_argument('tenant_id')
    p_rwb.add_argument('--offline', action='store_true')

    p_slmb = sub.add_parser('set-legacy-mcp-bind', help='显式开关存量迁移租户的旧版 mcp.token 微信重连兼容入口')
    p_slmb.add_argument('tenant_id')
    p_slmb.add_argument('--allow', choices=('true', 'false'), required=True)
    p_slmb.add_argument('--offline', action='store_true')

    p_mc = sub.add_parser('migrate-config', help='将存量租户控制面文件无损迁移至只读 config/ 目录（或回滚为旧布局）')
    p_mc.add_argument('tenant_id')
    p_mc.add_argument('--rollback', action='store_true', help='基于当前有效凭据重构旧布局以回退至旧镜像')

    p_up = sub.add_parser('upgrade', help='为单个租户显式升级或回滚固定镜像摘要（需 apply 生效）')
    p_up.add_argument('tenant_id')
    p_up.add_argument('--image', default=DEFAULT_BACKEND_IMAGE, help='目标本地镜像标签或 sha256 摘要')
    p_up.add_argument('--rollback', action='store_true', help='回滚到升级前记录的 previous_image')
    p_up.add_argument('--offline', action='store_true')

    p_wl = sub.add_parser('wechat-login', help='为隔离租户生成微信扫码二维码，并在扫码确认校验通过后启用独立边车')
    p_wl.add_argument('tenant_id')
    p_wl.add_argument('--qr-png', type=Path, default=None, help='输出独占 0600 微信扫码二维码 PNG 路径')
    p_wl.add_argument('--wait', action='store_true', help='阻塞等待扫码确认并完成跨账号隔离校验')
    p_wl.add_argument('--continue-challenge', default=None, help='继续之前的扫码挑战 ID（配合 --wait）')
    p_wl.add_argument('--timeout', type=int, default=WECHAT_LOGIN_DEFAULT_TIMEOUT_S, help='最长等待扫码秒数（10–600）')
    p_wl.add_argument('--pin', default=None, help='微信要求二次校验时传入的验证码（建议使用 --pin-stdin 避免出现在命令行参数中）')
    p_wl.add_argument('--pin-stdin', action='store_true', help='从标准输入私有读取微信二次校验数字验证码（1–16 位）')
    p_wl.add_argument('--apply', action='store_true', help='扫码确认后立即执行 apply 启动边车容器（配合 --wait）')
    p_wl.add_argument('--https-env', type=Path, default=None, help='https.env 路径（用于 --apply 及主实例防碰撞校验）')
    p_wl.add_argument('--base-https-compose', type=Path, default=None)
    p_wl.add_argument('--owner-network', default=None)
    p_wl.add_argument('--gateway-container', default='personal-agent-https-https-gateway-1')
    p_wl.add_argument('--caddy-image', default=DEFAULT_CADDY_IMAGE)
    p_wl.add_argument('--no-terminal-qr', action='store_true', help='不生成终端字符二维码')
    p_wl.add_argument('--invert-terminal-qr', action='store_true', help='浅色终端反转黑白模块')
    p_wl.add_argument('--scale', type=int, default=8, help='PNG 单模块像素缩放（1–16，默认 8）')
    p_wl.add_argument('--skip-firewall-check', action='store_true', help='仅限非 Linux 测试环境跳过防火墙检查')
    p_wl.add_argument('--skip-admission-check', action='store_true')

    p_dw = sub.add_parser('disable-wechat', help='停用租户微信通道并吊销 bridge.token（需 apply 停止并移除边车）')
    p_dw.add_argument('tenant_id')
    p_dw.add_argument('--allow-self-serve', action='store_true', help='停用当前边车但允许租户稍后通过网页自助重绑微信')
    p_dw.add_argument('--offline', action='store_true')

    p_pr = sub.add_parser('pair', help='为指定租户签发 10 分钟一次性设备配对码')
    p_pr.add_argument('tenant_id')
    p_pr.add_argument('--offline', action='store_true')

    p_sp = sub.add_parser('suspend', help='暂停租户（保留全部数据，apply 后停容器并 404）')
    p_sp.add_argument('tenant_id')

    p_rs = sub.add_parser('resume', help='恢复已暂停的租户')
    p_rs.add_argument('tenant_id')

    p_dl = sub.add_parser('delete', help='从注册表移除租户（默认保留磁盘数据，需 apply 下线）')
    p_dl.add_argument('tenant_id')

    p_pg = sub.add_parser('purge', help='永久删除已下线租户的磁盘数据目录')
    p_pg.add_argument('tenant_id')
    p_pg.add_argument('--confirm-purge', required=True, help='再次输入租户 ID 确认不可逆删除')

    p_rn = sub.add_parser('render', help='生成 Caddyfile 与 Compose 配置（不改动运行中服务）')
    p_rn.add_argument('--owner-network', default=DEFAULT_OWNER_NETWORK)

    p_ap = sub.add_parser('apply', help='校验配置、启动隔离租户并无中断热重载 Caddy 网关')
    p_ap.add_argument('--https-env', type=Path, default=None, help='https.env 路径（包含 PA_PUBLIC_DOMAIN 与 PA_DATA_DIR）')
    p_ap.add_argument('--base-https-compose', type=Path, default=None)
    p_ap.add_argument('--owner-network', default=None)
    p_ap.add_argument('--gateway-container', default='personal-agent-https-https-gateway-1')
    p_ap.add_argument('--caddy-image', default=DEFAULT_CADDY_IMAGE)
    p_ap.add_argument('--skip-admission-check', action='store_true')
    p_ap.add_argument('--skip-firewall-check', action='store_true', help='仅限非 Linux 测试环境跳过防火墙核验')

    sub.add_parser('list', help='列出所有租户与已应用状态')
    p_fw = sub.add_parser('firewall-rules', help='输出 Linux DOCKER-USER 宿主机出口隔离防火墙脚本')
    p_fw.add_argument('--subnet', default='172.30.0.0/16')

    p_bl = sub.add_parser('billing', help='管理平台托管计费与限额网关（主密钥不进入租户容器）')
    bl_sub = p_bl.add_subparsers(dest='billing_command', required=True)

    p_bi = bl_sub.add_parser('init', help='初始化或更新计费网关的上游主模型配置')
    p_bi.add_argument('--from-owner-model', action='store_true', help='直接复用主实例 runtime/model.json 的上游配置')
    p_bi.add_argument('--base-url', default=None, help='公网 HTTPS 模型服务地址')
    p_bi.add_argument('--model', default=None, help='上游模型名称')
    p_bi.add_argument('--api-key-file', type=Path, default=None, help='包含上游主 API Key 的 0600 文件路径')
    p_bi.add_argument('--api-key-stdin', action='store_true', help='从标准输入读取上游主 API Key')
    p_bi.add_argument('--currency', default='CNY', help='计费币种代码（默认 CNY）')
    p_bi.add_argument('--input-price', type=float, default=2.0, help='每 100 万输入 Token 单价（默认 2.0）')
    p_bi.add_argument('--output-price', type=float, default=3.0, help='每 100 万输出 Token 单价（默认 3.0）')
    p_bi.add_argument('--image', default=DEFAULT_BACKEND_IMAGE, help='计费网关本地镜像标签或 sha256 摘要')
    p_bi.add_argument('--uid', type=int, default=None)
    p_bi.add_argument('--gid', type=int, default=None)
    p_bi.add_argument('--offline', action='store_true')

    p_be = bl_sub.add_parser('enable', help='为租户启用托管计费并签发可吊销虚拟密钥（需 apply 生效）')
    p_be.add_argument('tenant_id')
    p_be.add_argument('--amount', type=float, default=0.0, help='开户充值余额（如 10.0）')
    p_be.add_argument('--tokens', type=int, default=None, help='可选 Token 总额度包上限')
    p_be.add_argument('--daily-tokens', type=int, default=None, help='可选每日 Token 限额')
    p_be.add_argument('--rpm', type=int, default=20, help='每分钟请求频控上限（默认 20）')
    p_be.add_argument('--days', type=int, default=None, help='可选有效天数（到期自动拒单）')
    p_be.add_argument('--input-price', type=float, default=None, help='覆盖该租户输入单价（每 1M tokens）')
    p_be.add_argument('--output-price', type=float, default=None, help='覆盖该租户输出单价（每 1M tokens）')
    p_be.add_argument('--note', default='开户初始化')
    p_be.add_argument('--offline', action='store_true')

    p_bd = bl_sub.add_parser('disable', help='关闭租户托管计费并吊销虚拟密钥（需 apply 生效）')
    p_bd.add_argument('tenant_id')
    p_bd.add_argument('--offline', action='store_true')

    p_bt = bl_sub.add_parser('topup', help='实时为租户充值余额、追加 Token 包或续期天数（无需重启）')
    p_bt.add_argument('tenant_id')
    p_bt.add_argument('--amount', type=float, default=0.0, help='充值金额（正数）')
    p_bt.add_argument('--tokens', type=int, default=0, help='追加 Token 额度包（正整数）')
    p_bt.add_argument('--days', type=int, default=None, help='延长有效天数')
    p_bt.add_argument('--note', default='')
    p_bt.add_argument('--offline', action='store_true')

    p_bp = bl_sub.add_parser('set-plan', help='实时调整租户限额、频控、单价或有效期（无需重启）')
    p_bp.add_argument('tenant_id')
    p_bp.add_argument('--daily-tokens', type=int, default=None)
    p_bp.add_argument('--clear-daily-limit', action='store_true')
    p_bp.add_argument('--rpm', type=int, default=None)
    p_bp.add_argument('--expires-at', default=None)
    p_bp.add_argument('--clear-expires', action='store_true')
    p_bp.add_argument('--input-price', type=float, default=None)
    p_bp.add_argument('--output-price', type=float, default=None)
    p_bp.add_argument('--clear-token-quota', action='store_true')
    p_bp.add_argument('--offline', action='store_true')

    p_bf = bl_sub.add_parser('freeze', help='立即冻结租户计费调用（无需重启）')
    p_bf.add_argument('tenant_id')
    p_bf.add_argument('--offline', action='store_true')

    p_bu = bl_sub.add_parser('unfreeze', help='立即解冻租户计费调用（无需重启）')
    p_bu.add_argument('tenant_id')
    p_bu.add_argument('--offline', action='store_true')

    p_br = bl_sub.add_parser('rotate-key', help='轮换租户虚拟计费密钥并吊销旧哈希（需 apply 刷新挂载）')
    p_br.add_argument('tenant_id')
    p_br.add_argument('--offline', action='store_true')

    p_bg = bl_sub.add_parser('usage', help='查询租户实时余额、Token 消耗与账单汇总')
    p_bg.add_argument('tenant_id', nargs='?', default=None)
    p_bg.add_argument('--offline', action='store_true')

    p_bup = bl_sub.add_parser('upgrade', help='单独升级或回滚 pa-billing-gateway 镜像（不改动上游模型、密钥与单价）')
    p_bup.add_argument('--image', default=DEFAULT_BACKEND_IMAGE)
    p_bup.add_argument('--rollback', action='store_true')
    p_bup.add_argument('--offline', action='store_true')

    p_bbk = bl_sub.add_parser('backup', help='使用 SQLite 在线备份 API 创建一致的计费账本与私有配置快照')
    p_bbk.add_argument('dest_dir', type=Path, help='全新的私有目标目录（禁止与 --tenants-dir 重叠）')
    p_bbk.add_argument('--offline', action='store_true')

    p_py = sub.add_parser('pay', help='管理支付宝当面付 / 个人收款码自助开通与续费')
    py_sub = p_py.add_subparsers(dest='pay_command', required=True)

    p_pi = py_sub.add_parser('init', help='初始化或更新自助支付配置（密钥从 0600 文件读取，不进入 argv）')
    p_pi.add_argument('--mode', required=True, choices=('alipay_prod', 'alipay_sandbox', 'manual_qr'))
    p_pi.add_argument('--public-domain', required=True, help='公网 HTTPS 域名（用于生成 notify_url 与 MCP 链接）')
    p_pi.add_argument('--app-id', default='', help='支付宝开放平台 AppID')
    p_pi.add_argument('--seller-id', default='', help='可选商户 seller_id（PID）')
    p_pi.add_argument('--app-private-key-file', type=Path, default=None, help='0600 支付宝应用 RSA2 私钥 PEM 文件')
    p_pi.add_argument('--alipay-public-key-file', type=Path, default=None, help='0600 支付宝平台 RSA2 公钥 PEM 文件')
    p_pi.add_argument('--manual-qr-payload', default='', help='个人收款码二维码原始链接（<=362 UTF-8 字节）')
    p_pi.add_argument('--manual-qr-png', type=Path, default=None, help='个人收款码静态 PNG 文件（<=128 KiB，0600）')
    p_pi.add_argument('--manual-payee-name', default='', help='个人收款人展示名（可选）')
    p_pi.add_argument('--manual-notice', default='', help='个人收款核款提示文案（可选）')
    p_pi.add_argument('--max-active-tenants', type=int, default=DEFAULT_PAY_MAX_ACTIVE_TENANTS)
    p_pi.add_argument('--ingress-subnet', default=DEFAULT_BILLING_INGRESS_SUBNET)
    p_pi.add_argument('--wap-enabled', action='store_true', help='仅限已签约支付宝手机网站支付（alipay.trade.wap.pay）的商户显式开启')
    p_pi.add_argument('--offline', action='store_true')

    py_sub.add_parser('disable', help='关闭公网自助支付入口（保留已有托管 /v1 计费）')

    p_pup = py_sub.add_parser('upgrade', help='单独升级或回滚公网 pa-pay-portal 镜像（不影响内网计费网关）')
    p_pup.add_argument('--image', default=DEFAULT_BACKEND_IMAGE)
    p_pup.add_argument('--rollback', action='store_true')
    p_pup.add_argument('--offline', action='store_true')

    p_psp = py_sub.add_parser('set-plan', help='创建或修改自助购买/续费套餐')
    p_psp.add_argument('plan_id')
    p_psp.add_argument('--name', required=True)
    p_psp.add_argument('--description', default='')
    p_psp.add_argument('--order-types', default='new_tenant,topup')
    p_psp.add_argument('--disabled', action='store_true')
    p_psp.add_argument('--currency', default='CNY')
    p_psp.add_argument('--price-cny', required=True)
    p_psp.add_argument('--credit-amount', default='0')
    p_psp.add_argument('--grant-tokens', type=int, default=None)
    p_psp.add_argument('--extend-days', type=int, default=0)
    p_psp.add_argument('--daily-tokens', type=int, default=None)
    p_psp.add_argument('--rpm', type=int, default=20)
    p_psp.add_argument('--grants-preset', choices=sorted(GRANT_PRESETS), default='assistant')
    p_psp.add_argument('--sort-order', type=int, default=100)
    p_psp.add_argument('--offline', action='store_true')

    p_plp = py_sub.add_parser('list-plans', help='列出自助付费套餐')
    p_plp.add_argument('--offline', action='store_true')

    p_po = py_sub.add_parser('orders', help='查看自助支付订单与核查状态')
    p_po.add_argument('--status', default=None)
    p_po.add_argument('--limit', type=int, default=50)
    p_po.add_argument('--offline', action='store_true')

    p_pa = py_sub.add_parser('approve', help='管理员核实到账后批准 manual_qr 订单')
    p_pa.add_argument('order_id')
    p_pa.add_argument('--receipt-ref', required=True, help='唯一银行/支付宝转账流水号')
    p_pa.add_argument('--amount-cny', required=True, help='实收人民币金额（十进制字符串，如 19.90）')
    p_pa.add_argument('--note', default='')
    p_pa.add_argument('--offline', action='store_true')

    p_pfl = py_sub.add_parser('fulfill-late', help='管理员核验真实流水与容量后为过期或迟付订单显式补开通/补续费')
    p_pfl.add_argument('order_id')
    p_pfl.add_argument('--receipt-ref', required=True, help='唯一银行/支付宝收款流水号（已有迟付流水须传原流水）')
    p_pfl.add_argument('--amount-cny', required=True, help='实收人民币金额（十进制字符串，如 14.90）')
    p_pfl.add_argument('--note', default='')
    p_pfl.add_argument('--offline', action='store_true')

    p_pc = py_sub.add_parser('cancel', help='取消待支付订单并释放容量槽位')
    p_pc.add_argument('order_id')
    p_pc.add_argument('--reason', default='operator_cancelled')
    p_pc.add_argument('--offline', action='store_true')

    p_pr = py_sub.add_parser('reconcile', help='清理过期预留/领取件并主动查单对账')
    p_pr.add_argument('--query-limit', type=int, default=20)
    p_pr.add_argument('--offline', action='store_true')

    p_psc = py_sub.add_parser('sync-capacity', help='同步宿主机容量、内存/磁盘余量、心跳与实例代次映射')
    p_psc.add_argument('--max-active-tenants', type=int, default=None)
    p_psc.add_argument('--no-provisioner', action='store_true')
    p_psc.add_argument('--wechat-worker', action='store_true')
    p_psc.add_argument('--offline', action='store_true')

    p_psta = py_sub.add_parser('sync-tenant-auth', help='同步活跃托管计费租户的 MCP 令牌哈希与微信边车状态到计费库')
    p_psta.add_argument('--offline', action='store_true')

    for p_name, p_help in (
        ('provision-pending', '执行一次宿主机待开通订单领取与自动开通'),
        ('provision-loop', '持续运行的宿主机自动开通与容量心跳守护循环'),
    ):
        p_pv = py_sub.add_parser(p_name, help=p_help)
        p_pv.add_argument('--https-env', type=Path, default=None)
        p_pv.add_argument('--base-https-compose', type=Path, default=None)
        p_pv.add_argument('--owner-network', default=None)
        p_pv.add_argument('--gateway-container', default='personal-agent-https-https-gateway-1')
        p_pv.add_argument('--caddy-image', default=DEFAULT_CADDY_IMAGE)
        p_pv.add_argument('--worker-id', default=None)
        p_pv.add_argument('--lease-seconds', type=int, default=180)
        p_pv.add_argument('--allow-sandbox', action='store_true')
        p_pv.add_argument('--skip-admission-check', action='store_true')
        p_pv.add_argument('--skip-firewall-check', action='store_true')
        p_pv.add_argument('--offline', action='store_true')
        if p_name == 'provision-loop':
            p_pv.add_argument('--interval', type=float, default=2.0)
            p_pv.add_argument('--max-iterations', type=int, default=None)

    args = parser.parse_args(argv)

    validate_roots_disjoint(args.tenants_dir, owner_state_dir=args.owner_state_dir, https_data_dir=DEFAULT_HTTPS_DATA_DIR)
    if args.command == 'create':
        grants = validate_grants(args.grants, preset=args.preset)
        res = create_tenant(
            args.tenants_dir, args.tenant_id,
            grants=grants,
            allowed_origins=args.allowed_origin,
            allow_admin_access=args.allow_admin_access,
            max_concurrency=args.max_concurrency,
            image=args.image,
            uid=args.uid,
            gid=args.gid,
            mem_mb=args.mem_mb,
            cpus=args.cpus,
            pids_limit=args.pids_limit,
            proactive_scheduler=args.proactive_scheduler,
            owner_state_dir=args.owner_state_dir,
            offline_bootstrap=args.offline_bootstrap,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'set-model':
        api_key = _read_api_key_arg(args.api_key_file, args.api_key_stdin)
        res = set_tenant_model(
            args.tenants_dir, args.tenant_id,
            base_url=args.base_url,
            model=args.model,
            api_key=api_key,
            restart_if_running=not args.no_restart,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'set-policy':
        grants = validate_grants(args.grants, preset=args.preset) if (args.grants is not None or args.preset is not None) else None
        allow_admin = None if args.allow_admin_access is None else (args.allow_admin_access == 'true')
        res = set_tenant_policy(
            args.tenants_dir, args.tenant_id,
            grants=grants,
            allowed_origins=args.allowed_origin,
            allow_admin_access=allow_admin,
            max_concurrency=args.max_concurrency,
            restart_if_running=not args.no_restart,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'rotate-mcp-token':
        res = rotate_tenant_mcp_token(
            args.tenants_dir, args.tenant_id,
            owner_state_dir=args.owner_state_dir,
            restart_if_running=not args.no_restart,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'rotate-bridge-token':
        res = rotate_tenant_bridge_token(
            args.tenants_dir, args.tenant_id,
            owner_state_dir=args.owner_state_dir,
        )
    elif args.command == 'rotate-wechat-bind-token':
        res = rotate_tenant_wechat_bind_token(
            args.tenants_dir, args.tenant_id,
            owner_state_dir=args.owner_state_dir,
            offline=args.offline,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'set-legacy-mcp-bind':
        res = set_tenant_legacy_mcp_bind(
            args.tenants_dir, args.tenant_id,
            allowed=(args.allow == 'true'),
            offline=args.offline,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'migrate-config':
        if args.rollback:
            res = rollback_tenant_config_layout(args.tenants_dir, args.tenant_id)
        else:
            res = migrate_tenant_config(
                args.tenants_dir, args.tenant_id,
                owner_state_dir=args.owner_state_dir,
            )
    elif args.command == 'upgrade':
        res = upgrade_tenant(
            args.tenants_dir, args.tenant_id,
            image=args.image,
            rollback=args.rollback,
            offline=args.offline,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'wechat-login':
        def _emit_qr_stderr(info: dict[str, Any]) -> None:
            if info.get('qr_png'):
                print(f'微信扫码二维码 PNG 已生成：{info["qr_png"]}', file=sys.stderr, flush=True)
            if info.get('terminal_qr'):
                print(info['terminal_qr'], file=sys.stderr, flush=True)
            print(f'挑战 ID：{info["challenge_id"]}，等待好友使用微信扫码确认…', file=sys.stderr, flush=True)

        if args.pin and args.pin_stdin:
            raise TenantError('--pin 与 --pin-stdin 不能同时使用')
        eff_pin = args.pin
        if args.pin_stdin:
            eff_pin = sys.stdin.read(65).strip()
            if not WECHAT_BIND_PIN_RE.fullmatch(eff_pin):
                raise TenantError('从标准输入读取的微信安全验证码必须为 1 到 16 位 ASCII 数字')
        res = wechat_login_tenant(
            args.tenants_dir, args.tenant_id,
            qr_png=args.qr_png,
            wait=args.wait,
            continue_challenge=args.continue_challenge,
            timeout_s=args.timeout,
            apply_after=args.apply,
            https_env_file=args.https_env,
            owner_state_dir=args.owner_state_dir,
            base_https_compose=args.base_https_compose,
            owner_network=args.owner_network,
            gateway_container=args.gateway_container,
            caddy_image=args.caddy_image,
            render_terminal=not args.no_terminal_qr,
            invert_terminal_qr=args.invert_terminal_qr,
            scale=args.scale,
            pin_code=eff_pin,
            skip_firewall_check=args.skip_firewall_check,
            skip_admission_check=args.skip_admission_check,
            on_qr_ready=_emit_qr_stderr if args.wait else None,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'disable-wechat':
        res = disable_tenant_wechat(
            args.tenants_dir,
            args.tenant_id,
            block_self_serve=not args.allow_self_serve,
            offline=args.offline,
            docker_bin=args.docker_bin,
        )
    elif args.command == 'pair':
        print(issue_tenant_pair_code(args.tenants_dir, args.tenant_id, offline=args.offline, docker_bin=args.docker_bin))
        return 0
    elif args.command == 'suspend':
        res = set_tenant_status(args.tenants_dir, args.tenant_id, 'suspended', docker_bin=args.docker_bin)
    elif args.command == 'resume':
        res = set_tenant_status(args.tenants_dir, args.tenant_id, 'active', docker_bin=args.docker_bin)
    elif args.command == 'delete':
        res = delete_tenant(args.tenants_dir, args.tenant_id, docker_bin=args.docker_bin)
    elif args.command == 'purge':
        res = purge_tenant_data(args.tenants_dir, args.tenant_id, confirm_tenant_id=args.confirm_purge, docker_bin=args.docker_bin)
    elif args.command == 'render':
        res = render_all(args.tenants_dir, owner_network=args.owner_network)
    elif args.command == 'apply':
        res = apply_tenants(
            args.tenants_dir,
            https_env_file=args.https_env,
            owner_state_dir=args.owner_state_dir,
            base_https_compose=args.base_https_compose,
            owner_network=args.owner_network,
            gateway_container=args.gateway_container,
            caddy_image=args.caddy_image,
            docker_bin=args.docker_bin,
            skip_admission_check=args.skip_admission_check,
            skip_firewall_check=args.skip_firewall_check,
        )
        if res.get('pay_enabled'):
            try:
                res['tenant_auth_sync'] = sync_tenant_auth_to_billing(
                    args.tenants_dir, docker_bin=args.docker_bin,
                )
            except TenantError as exc:
                res['tenant_auth_sync_error'] = _redact_review_tokens(str(exc))[:180]
    elif args.command == 'list':
        res = list_tenants_summary(args.tenants_dir)
    elif args.command == 'firewall-rules':
        print(render_firewall_rules(subnet_cidr=args.subnet))
        return 0
    elif args.command == 'billing':
        bc = args.billing_command
        if bc == 'init':
            api_key = _read_api_key_arg(args.api_key_file, args.api_key_stdin)
            res = billing_init(
                args.tenants_dir,
                base_url=args.base_url,
                model=args.model,
                api_key=api_key,
                from_owner_model=args.from_owner_model,
                owner_state_dir=args.owner_state_dir,
                currency=args.currency,
                input_price=args.input_price,
                output_price=args.output_price,
                image=args.image,
                uid=args.uid,
                gid=args.gid,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'enable':
            res = billing_enable(
                args.tenants_dir,
                args.tenant_id,
                amount=args.amount,
                tokens=args.tokens,
                daily_tokens=args.daily_tokens,
                rpm=args.rpm,
                days=args.days,
                input_price=args.input_price,
                output_price=args.output_price,
                note=args.note,
                owner_state_dir=args.owner_state_dir,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'disable':
            res = billing_disable(
                args.tenants_dir,
                args.tenant_id,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'topup':
            res = billing_topup(
                args.tenants_dir,
                args.tenant_id,
                amount=args.amount,
                tokens=args.tokens,
                days=args.days,
                note=args.note,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'set-plan':
            res = billing_set_plan(
                args.tenants_dir,
                args.tenant_id,
                daily_tokens=args.daily_tokens,
                clear_daily_limit=args.clear_daily_limit,
                rpm=args.rpm,
                expires_at=args.expires_at,
                clear_expires=args.clear_expires,
                input_price=args.input_price,
                output_price=args.output_price,
                clear_token_quota=args.clear_token_quota,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc in ('freeze', 'unfreeze'):
            res = billing_set_status(
                args.tenants_dir,
                args.tenant_id,
                bc,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'rotate-key':
            res = billing_rotate_key(
                args.tenants_dir,
                args.tenant_id,
                owner_state_dir=args.owner_state_dir,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'usage':
            res = billing_usage(
                args.tenants_dir,
                args.tenant_id,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'upgrade':
            res = billing_upgrade(
                args.tenants_dir,
                image=args.image,
                rollback=args.rollback,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif bc == 'backup':
            res = billing_backup(
                args.tenants_dir,
                args.dest_dir,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        else:
            parser.error('未知计费命令')
    elif args.command == 'pay':
        pc = args.pay_command
        if pc == 'init':
            priv_pem = _read_optional_secret_file(args.app_private_key_file, label='支付宝应用私钥 PEM')
            pub_pem = _read_optional_secret_file(args.alipay_public_key_file, label='支付宝平台公钥 PEM')
            png_b64 = ''
            if args.manual_qr_png is not None:
                raw_png = read_regular_file_bounded(
                    Path(args.manual_qr_png).expanduser(), max_bytes=128 * 1024, label='个人收款码 PNG', mode=0o600,
                )
                png_b64 = base64.b64encode(raw_png).decode('ascii')
            res = pay_init(
                args.tenants_dir,
                mode=args.mode,
                public_domain=args.public_domain,
                app_id=args.app_id,
                seller_id=args.seller_id,
                app_private_key_pem=priv_pem,
                alipay_public_key_pem=pub_pem,
                manual_qr_payload=args.manual_qr_payload,
                manual_qr_png_b64=png_b64,
                manual_payee_name=args.manual_payee_name,
                manual_notice=args.manual_notice,
                max_active_tenants=args.max_active_tenants,
                ingress_subnet=args.ingress_subnet,
                wap_enabled=args.wap_enabled,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'disable':
            res = pay_disable(args.tenants_dir)
        elif pc == 'upgrade':
            res = pay_upgrade(
                args.tenants_dir,
                image=args.image,
                rollback=args.rollback,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'set-plan':
            res = pay_set_plan(
                args.tenants_dir,
                args.plan_id,
                name=args.name,
                description=args.description,
                order_types=args.order_types,
                disabled=args.disabled,
                currency=args.currency,
                price_cny=args.price_cny,
                credit_amount=args.credit_amount,
                grant_tokens=args.grant_tokens,
                extend_days=args.extend_days,
                daily_tokens=args.daily_tokens,
                rpm=args.rpm,
                grants_preset=args.grants_preset,
                sort_order=args.sort_order,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'list-plans':
            res = pay_list_plans(args.tenants_dir, offline=args.offline, docker_bin=args.docker_bin)
        elif pc == 'orders':
            res = pay_orders(
                args.tenants_dir,
                status=args.status,
                limit=args.limit,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'approve':
            res = pay_approve(
                args.tenants_dir,
                args.order_id,
                receipt_ref=args.receipt_ref,
                amount_cny=args.amount_cny,
                note=args.note,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'fulfill-late':
            res = pay_fulfill_late(
                args.tenants_dir,
                args.order_id,
                receipt_ref=args.receipt_ref,
                amount_cny=args.amount_cny,
                note=args.note,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'cancel':
            res = pay_cancel(
                args.tenants_dir,
                args.order_id,
                reason=args.reason,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'reconcile':
            res = pay_reconcile(
                args.tenants_dir,
                query_limit=args.query_limit,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'sync-capacity':
            res = pay_sync_capacity(
                args.tenants_dir,
                provisioner_enabled=not args.no_provisioner,
                wechat_worker_enabled=bool(args.wechat_worker),
                max_active_tenants=args.max_active_tenants,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'sync-tenant-auth':
            res = sync_tenant_auth_to_billing(
                args.tenants_dir,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'provision-pending':
            res = provision_one_pending_order(
                args.tenants_dir,
                https_env_file=args.https_env,
                owner_state_dir=args.owner_state_dir,
                base_https_compose=args.base_https_compose,
                owner_network=args.owner_network,
                gateway_container=args.gateway_container,
                caddy_image=args.caddy_image,
                worker_id=args.worker_id,
                lease_seconds=args.lease_seconds,
                allow_sandbox=args.allow_sandbox,
                skip_admission_check=args.skip_admission_check,
                skip_firewall_check=args.skip_firewall_check,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        elif pc == 'provision-loop':
            res = provision_loop(
                args.tenants_dir,
                interval_seconds=args.interval,
                max_iterations=args.max_iterations,
                https_env_file=args.https_env,
                owner_state_dir=args.owner_state_dir,
                base_https_compose=args.base_https_compose,
                owner_network=args.owner_network,
                gateway_container=args.gateway_container,
                caddy_image=args.caddy_image,
                worker_id=args.worker_id,
                lease_seconds=args.lease_seconds,
                allow_sandbox=args.allow_sandbox,
                skip_admission_check=args.skip_admission_check,
                skip_firewall_check=args.skip_firewall_check,
                offline=args.offline,
                docker_bin=args.docker_bin,
            )
        else:
            parser.error('未知支付命令')
    else:
        parser.error('未知命令')

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (TenantError, OSError, ValueError) as exc:
        print(f'多租户操作失败：{_redact_review_tokens(exc)}', file=sys.stderr)
        sys.exit(1)
