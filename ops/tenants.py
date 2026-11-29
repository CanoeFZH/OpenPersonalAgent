#!/usr/bin/env python3
"""Multi-tenant control plane for OpenPersonalAgent (physical per-tenant container & data isolation).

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
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime, timezone
import fcntl
import hashlib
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
import time
from typing import Any
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TENANTS_ROOT = Path.home() / '.open-personal-agent' / 'tenants'
DEFAULT_HTTPS_DATA_DIR = Path.home() / '.open-personal-agent' / 'https'
DEFAULT_OWNER_PROJECT = 'open-personal-agent'
DEFAULT_OWNER_NETWORK = 'open-personal-agent_default'
DEFAULT_HTTPS_PROJECT = 'personal-agent-https'
DEFAULT_TENANTS_PROJECT = 'personal-agent-tenants'
DEFAULT_CADDY_IMAGE = 'caddy:2.9-alpine'
DEFAULT_BACKEND_IMAGE = 'open-personal-agent:local'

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

TENANT_ID_RE = re.compile(r'^[a-z0-9](?!.*--)[a-z0-9-]{1,30}[a-z0-9]$')
RESERVED_TENANT_IDS = frozenset({
    'admin', 'api', 'backend', 'caddy', 'default', 'gateway', 'grafana', 'grokbot',
    'health', 'im', 'mcp', 'metrics', 'moa', 'owner', 'proxy', 'root', 'runner',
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
    '/api/v1/im', '/api/v1/im/*',
)

OWNER_BLOCKED_PATHS = (
    '/metrics', '/metrics/*', '/metrics-ui', '/metrics-ui/*',
    '/api/metrics', '/api/metrics/*', '/grafana', '/grafana/*',
    '/api/feature-runner', '/api/feature-runner/*',
    '/api/moa-runner', '/api/moa-runner/*',
    '/api/feature-coordinator', '/api/feature-coordinator/*',
)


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
    cur = Path(path.anchor) if path.is_absolute() else Path('.')
    parts = path.parts[1:] if path.is_absolute() else path.parts
    for part in parts:
        cur = cur / part
        if os.path.lexists(cur) and cur.is_symlink():
            if sys.platform == 'darwin' and str(cur) in ('/var', '/tmp', '/etc') and os.lstat(cur).st_uid == 0:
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


def _collect_state_dir_credentials(runtime_dir: Path, *, tenant: bool) -> tuple[set[str], set[str]]:
    """Collect every configured role and device credential before issuing a new token."""
    tokens: set[str] = set()
    hashes: set[str] = set()
    if runtime_dir.is_symlink() or not runtime_dir.is_dir():
        raise TenantError(f'状态目录无效或为符号链接：{runtime_dir}')
    if tenant:
        for name in ('harnesses.json', 'gemini_api.json', 'runner.token', 'metrics.token'):
            if os.path.lexists(runtime_dir / name):
                raise TenantError(f'租户运行目录含有主实例配置：{name}')
    for fname in ('admin.token', 'mcp.token', 'runner.token', 'metrics.token'):
        fpath = runtime_dir / fname
        try:
            tok = read_strict_token_file(fpath, f'{runtime_dir.name}/{fname}', mode=0o600 if tenant else None)
        except FileNotFoundError:
            if tenant and fname in ('admin.token', 'mcp.token'):
                raise TenantError(f'租户缺少凭据文件：{fpath}') from None
            continue
        if tenant and tok in tokens:
            raise TenantError('租户角色凭据重复')
        tokens.add(tok)
    if not tenant:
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
    hashes.update(sha256_text(token) for token in tokens)
    db_path = runtime_dir / 'state.sqlite3'
    if tenant and not db_path.is_file():
        raise TenantError(f'租户缺少数据库：{db_path}')
    device_hashes = _read_db_device_hashes(db_path)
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
    validated: dict[str, dict[str, Any]] = {}
    for key, entry in tenants.items():
        tid = validate_tenant_id(key)
        if not isinstance(entry, dict) or entry.get('id') != tid:
            raise TenantError(f'registry.json 租户 {tid} 记录损坏')
        status = entry.get('status')
        if status not in ('active', 'suspended'):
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
        sched = entry.get('proactive_scheduler', False)
        if type(sched) is not bool:
            raise TenantError(f'租户 {tid} proactive_scheduler 必须为布尔值')
        model_revision = entry.get('model_revision', 0)
        if type(model_revision) is not int or model_revision < 0:
            raise TenantError(f'租户 {tid} model_revision 无效')
        revoked = entry.get('revoked_token_hashes')
        if not isinstance(revoked, list) or any(not isinstance(h, str) or not HEX64_RE.fullmatch(h) for h in revoked):
            raise TenantError(f'租户 {tid} revoked_token_hashes 格式无效')
        validated[tid] = {
            'id': tid,
            'status': status,
            'created_at': str(entry.get('created_at') or ''),
            'updated_at': str(entry.get('updated_at') or ''),
            'image': image,
            'uid': uid_val,
            'gid': gid_val,
            'subnet_index': subnet_idx,
            'mem_mb': mem_mb,
            'cpus': cpus,
            'pids_limit': pids_limit,
            'proactive_scheduler': sched,
            'model_revision': model_revision,
            'grants': grants,
            'allowed_origins': origins,
            'allow_admin_access': allow_admin,
            'max_concurrency': max_conc,
            'revoked_token_hashes': sorted(set(revoked)),
        }
    return {'version': 1, 'tenants': validated, 'retired_token_hashes': retired}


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


def tenant_container_name(tenant_id: str) -> str:
    return f'pa-tenant-{validate_tenant_id(tenant_id)}'


def tenant_service_name(tenant_id: str) -> str:
    return f'tenant-{validate_tenant_id(tenant_id)}'


def tenant_network_name(tenant_id: str) -> str:
    return f'pa-tenant-net-{validate_tenant_id(tenant_id)}'


def tenant_subnet(subnet_index: int) -> str:
    if type(subnet_index) is not int or not 1 <= subnet_index <= 254:
        raise TenantError(f'无效 subnet_index：{subnet_index!r}')
    return f'172.30.{subnet_index}.0/24'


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
    exclude_tenant: str | None = None,
    owner_state_dir: Path | None = None,
) -> tuple[set[str], set[str], bool]:
    """Collect credentials across peers + owner for collision checks."""
    tokens: set[str] = set()
    hashes = {h for retired in reg.get('retired_token_hashes', {}).values() for h in retired}
    # The previous gateway configuration remains live between delete and apply.
    applied = load_applied(tenants_root)
    peer_ids = set(reg['tenants']) | set(applied.get('active_tenants', [])) | set(applied.get('managed_subnets', {}))
    for tid in peer_ids:
        if tid == exclude_tenant:
            continue
        rdir = tenant_runtime_dir(tenants_root, tid)
        ptoks, phashes = _collect_state_dir_credentials(rdir, tenant=True)
        tokens.update(ptoks)
        hashes.update(phashes)
        hashes.update(reg['tenants'].get(tid, {}).get('revoked_token_hashes', ()))
    owner_checked = False
    owner_rt = _resolve_owner_runtime_dir(owner_state_dir)
    if owner_rt is not None:
        otoks, ohashes = _collect_state_dir_credentials(owner_rt, tenant=False)
        tokens.update(otoks)
        hashes.update(ohashes)
        owner_checked = True
    return tokens, hashes, owner_checked


def _generate_unique_token(forbidden_tokens: set[str], forbidden_hashes: set[str]) -> str:
    for _ in range(32):
        cand = secrets.token_urlsafe(32)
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


def _verify_activation(runtime: Path, entry: dict[str, Any]) -> set[str]:
    tid = entry['id']
    verify_sqlite_tenant_marker(runtime / 'state.sqlite3', tid)
    try:
        _, hashes = _collect_state_dir_credentials(runtime, tenant=True)
        raw = read_regular_file_bounded(runtime / 'mcp_policy.json', max_bytes=32768, label='mcp_policy.json', mode=0o600)
    except FileNotFoundError as exc:
        raise TenantError(f'租户 {tid} 缺少 MCP 凭据或策略') from exc
    if hashes.intersection(entry['revoked_token_hashes']):
        raise TenantError(f'租户 {tid} 的 MCP 凭据已吊销，请先轮换令牌')
    policy = parse_strict_json(raw, 'mcp_policy.json')
    expected = _registry_policy(entry)
    if (not isinstance(policy, dict) or type(policy.get('allow_admin_access')) is not bool
            or type(policy.get('max_concurrency')) is not int or policy != expected):
        raise TenantError(f'租户 {tid} 的 MCP 策略与注册表不一致，请先执行 set-policy 同步当前授权')
    return hashes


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


def _bootstrap_offline(runtime: Path, tid: str, grants: list[str], uid: int, gid: int) -> None:
    def initialize(path: Path, **identity: Any) -> None:
        proc = subprocess.run(
            [sys.executable, '-I', str(REPO_ROOT / 'ops' / 'cloud_entry.py'), 'init-tenant',
             '--state-dir', str(path), '--tenant-id', tid, '--grants', ','.join(grants)],
            cwd=str(REPO_ROOT), env={'PATH': os.defpath, 'PYTHONIOENCODING': 'utf-8'},
            capture_output=True, text=True, timeout=60.0, **identity,
        )
        if proc.returncode:
            raise TenantError(f'离线初始化租户失败：{(proc.stderr or proc.stdout).strip()[:400]}')

    if os.geteuid() != 0:
        initialize(runtime)
        return
    # The private control-plane ancestors may belong to root. Give the child its
    # own traversable directory and run repository code with the container IDs.
    with tempfile.TemporaryDirectory(prefix='pa-init-', dir='/tmp') as tmp:
        parent = Path(tmp)
        parent.chmod(0o711)
        scratch = parent / 'runtime'
        scratch.mkdir(mode=0o700)
        os.chown(scratch, uid, gid)
        initialize(scratch, user=uid, group=gid, extra_groups=[])
        if (scratch / 'state.sqlite3-wal').is_file() and (scratch / 'state.sqlite3-wal').stat().st_size:
            raise TenantError('离线初始化的数据库尚未完成 WAL checkpoint')
        for name, limit in (('state.sqlite3', 64 * 1024 * 1024), ('admin.token', 4096), ('mcp.token', 4096)):
            atomic_write_private(runtime / name, read_regular_file_bounded(scratch / name, max_bytes=limit, label=name))
        inbox = runtime / 'inbox-files'
        inbox.mkdir(mode=0o700)
        os.chown(inbox, uid, gid)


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
) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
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
        stage_rt.mkdir(mode=0o700)
        try:
            if os.geteuid() == 0 or eff_gid != stage_rt.stat().st_gid:
                os.chown(stage_rt, eff_uid, eff_gid)
            if offline_bootstrap:
                _bootstrap_offline(stage_rt, tid, grants_clean, eff_uid, eff_gid)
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
                        '-v', f'{stage_rt}:/data/runtime',
                        pinned_image,
                        'python', '-m', 'ops.cloud_entry', 'init-tenant',
                        '--state-dir', '/data/runtime',
                        '--tenant-id', tid,
                        '--grants', ','.join(grants_clean),
                    ],
                    timeout=90.0,
                )

            # Enforce requested policy (origins, allow_admin_access, max_concurrency) and verify DB marker!
            _write_policy_file(
                stage_rt,
                grants=grants_clean,
                allowed_origins=origins_clean,
                allow_admin_access=allow_admin_access,
                max_concurrency=max_concurrency,
            )
            db_info = verify_sqlite_tenant_marker(stage_rt / 'state.sqlite3', tid)

            # Guarantee brand-new admin.token & mcp.token have zero collisions with peers or owner.
            admin_tok = read_strict_token_file(stage_rt / 'admin.token', 'admin.token')
            if admin_tok in forbidden_tokens or sha256_text(admin_tok) in forbidden_hashes:
                admin_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes)
                atomic_write_private(stage_rt / 'admin.token', admin_tok + '\n', mode=0o600)
            forbidden_tokens.add(admin_tok)
            forbidden_hashes.add(sha256_text(admin_tok))

            mcp_tok = read_strict_token_file(stage_rt / 'mcp.token', 'mcp.token')
            if mcp_tok in forbidden_tokens or sha256_text(mcp_tok) in forbidden_hashes:
                mcp_tok = _generate_unique_token(forbidden_tokens, forbidden_hashes)
                atomic_write_private(stage_rt / 'mcp.token', mcp_tok + '\n', mode=0o600)

            for fname in ('admin.token', 'mcp.token', 'mcp_policy.json', 'state.sqlite3'):
                fpath = stage_rt / fname
                os.chmod(fpath, 0o600)
                if os.geteuid() == 0 or fpath.stat().st_gid != eff_gid:
                    os.chown(fpath, eff_uid, eff_gid)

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
        reg['tenants'][tid] = {
            'id': tid,
            'status': 'active',
            'created_at': now_s,
            'updated_at': now_s,
            'image': pinned_image,
            'uid': eff_uid,
            'gid': eff_gid,
            'subnet_index': subnet_idx,
            'mem_mb': mem_mb,
            'cpus': cpus_clean,
            'pids_limit': pids_limit,
            'proactive_scheduler': bool(proactive_scheduler),
            'grants': grants_clean,
            'allowed_origins': origins_clean,
            'allow_admin_access': allow_admin_access,
            'max_concurrency': max_concurrency,
            'revoked_token_hashes': reg['retired_token_hashes'].pop(tid, []),
        }
        try:
            save_registry(root, reg)
        except Exception:
            if tid not in load_registry(root)['tenants']:
                shutil.rmtree(final_tenant_dir)
                _fsync_dir(tenants_dir)
            raise
        return {
            'ok': True,
            'tenant_id': tid,
            'status': 'active',
            'runtime_dir': str(final_tenant_dir / 'runtime'),
            'subnet': tenant_subnet(subnet_idx),
            'image': pinned_image,
            'grants': grants_clean,
            'db_verified': db_info,
            'owner_collision_checked': owner_checked,
            'admin_token_path': str(final_tenant_dir / 'runtime' / 'admin.token'),
            'mcp_token_path': str(final_tenant_dir / 'runtime' / 'mcp.token'),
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
        if not eff_key or len(eff_key) > 4096 or any(c in eff_key for c in '\r\n'):
            raise TenantError('API Key 不能为空且不能包含换行符')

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
        doc = _write_policy_file(rdir, grants=new_grants, allowed_origins=new_origins,
                                 allow_admin_access=new_admin, max_concurrency=new_conc)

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


def _wait_container_health(container_name: str, *, docker_bin: str = 'docker', timeout_s: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_s
    probe_py = (
        'import urllib.request, json, sys; '
        'r = urllib.request.urlopen("http://127.0.0.1:8765/health", timeout=2); '
        'd = json.loads(r.read()); '
        'sys.exit(0 if (r.status == 200 and d.get("ok") is True and d.get("tenant_mode") is True) else 1)'
    )
    while time.monotonic() < deadline:
        proc = _run_cmd(
            _docker_cmd(docker_bin) + ['exec', container_name, 'python', '-c', probe_py],
            check=False,
            timeout=5.0,
        )
        if proc.returncode == 0:
            return
        time.sleep(0.5)
    raise TenantError(f'租户容器 {container_name} 在 {timeout_s:.0f}s 内未通过 /health 就绪检查')


def _running_tenant_container(tenant_id: str, runtime: Path, *, docker_bin: str) -> str | None:
    name = tenant_container_name(tenant_id)
    info = _inspect_resource('container', name, docker_bin=docker_bin)
    if info is None:
        return None
    labels = (info.get('Config') or {}).get('Labels') or {}
    mounts = [m for m in info.get('Mounts', ()) if m.get('Destination') == '/data/runtime']
    container_id = info.get('Id', '')
    if (labels.get('pa.managed_by') != 'pa-tenants' or labels.get('pa.tenant_id') != tenant_id
            or len(mounts) != 1 or mounts[0].get('Type') != 'bind'
            or mounts[0].get('Source') != str(runtime.resolve()) or not HEX64_RE.fullmatch(container_id)):
        raise TenantError(f'容器未绑定到目标租户运行目录：{name}')
    return container_id if (info.get('State') or {}).get('Running') is True else None


def _verify_live_isolation(entry: dict[str, Any], runtime: Path, *, gateway_name: str, docker_bin: str) -> None:
    tid = entry['id']
    name, network = tenant_container_name(tid), tenant_network_name(tid)
    info = _inspect_resource('container', name, docker_bin=docker_bin) or {}
    config = info.get('Config') or {}
    labels = config.get('Labels') or {}
    host = info.get('HostConfig') or {}
    mounts = [m for m in info.get('Mounts', ()) if (m.get('Type'), m.get('Destination')) != ('tmpfs', '/tmp')]
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}
    if not (
        (info.get('State') or {}).get('Running') is True
        and labels.get('pa.managed_by') == 'pa-tenants' and labels.get('pa.tenant_id') == tid
        and labels.get('com.docker.compose.project') == DEFAULT_TENANTS_PROJECT
        and config.get('User') == f"{entry['uid']}:{entry['gid']}" and config.get('Image') == entry['image']
        and host.get('ReadonlyRootfs') is True and host.get('Privileged') is False
        and 'ALL' in (host.get('CapDrop') or ()) and not host.get('CapAdd')
        and any(opt in ('no-new-privileges', 'no-new-privileges:true', 'no-new-privileges=true')
                for opt in (host.get('SecurityOpt') or ()))
        and not host.get('PortBindings') and not host.get('PublishAllPorts')
        and len(mounts) == 1 and mounts[0].get('Type') == 'bind' and mounts[0].get('RW') is True
        and mounts[0].get('Destination') == '/data/runtime' and mounts[0].get('Source') == str(runtime.resolve())
        and set(nets) == {network} and tenant_service_name(tid) in (nets[network].get('Aliases') or ())
    ):
        raise TenantError(f'运行中的租户容器与登记的隔离配置不符：{name}')

    bridge = _inspect_resource('network', network, docker_bin=docker_bin) or {}
    labels = bridge.get('Labels') or {}
    subnets = [item.get('Subnet') for item in (bridge.get('IPAM') or {}).get('Config') or ()]
    members = {c.get('Name') for c in (bridge.get('Containers') or {}).values()}
    if not (bridge.get('Driver') == 'bridge' and not bridge.get('EnableIPv6')
            and labels.get('pa.managed_by') == 'pa-tenants' and labels.get('pa.tenant_id') == tid
            and labels.get('pa.tenant_network') == 'true' and subnets == [tenant_subnet(entry['subnet_index'])]
            and name in members and members <= {name, gateway_name}):
        raise TenantError(f'运行中的租户网桥与登记的隔离配置不符：{network}')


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


def rotate_tenant_mcp_token(
    tenants_root: Path,
    tenant_id: str,
    *,
    owner_state_dir: Path | None = None,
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
        forbidden_tokens, forbidden_hashes, owner_checked = _collect_all_forbidden_credentials(
            root, reg, exclude_tenant=tid, owner_state_dir=owner_state_dir,
        )
        # Also exclude same-tenant admin.token, paired device hashes, and existing mcp.token!
        self_tokens, self_hashes = _collect_state_dir_credentials(rdir, tenant=True)
        forbidden_tokens.update(self_tokens)
        forbidden_hashes.update(self_hashes)
        forbidden_hashes.update(entry.get('revoked_token_hashes', ()))

        mpath = rdir / 'mcp.token'
        old_token = read_strict_token_file(mpath, 'mcp.token') if os.path.lexists(mpath) else None
        if old_token:
            old_hash = sha256_text(old_token)
            forbidden_tokens.add(old_token)
            forbidden_hashes.add(old_hash)
        else:
            old_hash = None

        new_token = _generate_unique_token(forbidden_tokens, forbidden_hashes)
        if old_hash and old_hash not in entry['revoked_token_hashes']:
            entry['revoked_token_hashes'] = sorted(set(entry['revoked_token_hashes']) | {old_hash})
        entry['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        atomic_write_private(mpath, new_token + '\n', mode=0o600)

        live_verified = False
        if container_id:
            _restart_tenant(container_id, docker_bin=docker_bin)
            _verify_live_mcp_rotation(container_id, old_token=old_token, new_token=new_token, docker_bin=docker_bin)
            live_verified = True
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


def set_tenant_status(tenants_root: Path, tenant_id: str, new_status: str) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    if new_status not in ('active', 'suspended'):
        raise TenantError(f'无效租户状态：{new_status!r}')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        if tid not in reg['tenants']:
            raise TenantError(f'租户 {tid} 不存在')
        if new_status == 'active':
            verify_sqlite_tenant_marker(tenant_runtime_dir(root, tid) / 'state.sqlite3', tid)
        reg['tenants'][tid]['status'] = new_status
        reg['tenants'][tid]['updated_at'] = utc_now_iso()
        save_registry(root, reg)
        return {'ok': True, 'tenant_id': tid, 'status': new_status, 'apply_required': True}


def delete_tenant(tenants_root: Path, tenant_id: str) -> dict[str, Any]:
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


def purge_tenant_data(tenants_root: Path, tenant_id: str, *, confirm_tenant_id: str) -> dict[str, Any]:
    tid = validate_tenant_id(tenant_id)
    if confirm_tenant_id != tid:
        raise TenantError('请通过 --confirm-purge 精确输入租户 ID 确认永久清除数据')
    with tenants_lock(tenants_root) as root:
        reg = load_registry(root)
        applied = load_applied(root)
        if tid in reg['tenants']:
            raise TenantError(f'租户 {tid} 仍在 registry 中，请先执行 delete 并 apply 停用路由与容器')
        if (tid in (applied.get('active_tenants') or [])
                or tenant_container_name(tid) in (applied.get('managed_containers') or [])
                or tenant_network_name(tid) in (applied.get('managed_networks') or [])):
            raise TenantError(f'租户 {tid} 仍处于已应用状态，请先执行 apply 下线容器后再 purge')
        tdir = tenant_runtime_dir(root, tid).parent
        retiring = tdir.with_name('.purging-' + tid)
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
        verify_sqlite_tenant_marker(runtime / 'state.sqlite3', tid)
        _, hashes = _collect_state_dir_credentials(runtime, tenant=True)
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
        rdir = tenant_runtime_dir(root, tid)
        verify_sqlite_tenant_marker(rdir / 'state.sqlite3', tid)
        cname = tenant_container_name(tid)
        container_id = None if offline else _running_tenant_container(tid, rdir, docker_bin=docker_bin)
        if container_id:
            proc = _run_cmd(
                _docker_cmd(docker_bin) + [
                    'exec', container_id, 'python', '-m', 'ops.cloud_entry', 'pair', '--state-dir', '/data/runtime',
                ],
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
        entry = reg['tenants'][tid]
        if os.geteuid() == 0:
            identity = {'user': entry['uid'], 'group': entry['gid'], 'extra_groups': []}
        elif (os.geteuid(), os.getegid()) != (entry['uid'], entry['gid']):
            raise TenantError(permission_hint)
        try:
            proc = subprocess.run(
                [sys.executable, '-I', str(REPO_ROOT / 'ops' / 'cloud_entry.py'), 'pair', '--state-dir', str(rdir)],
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
def render_caddyfile(active_tenants: list[dict[str, Any]], *, admin_socket: str = '/tmp/caddy-admin.sock') -> str:
    """Render strict pre-normalization multi-tenant Caddyfile preserving 100% owner compatibility."""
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
        '\trequest_body {',
        '\t\tmax_size 12MB',
        '\t}',
        '',
    ]
    # A Caddy route preserves literal handler order across matcher types.
    handlers = [
        '\t# Pre-normalization raw-URI guard BEFORE any tenant or owner dispatch.',
        '\t@bad_uri expression `{http.request.orig_uri}.matches("' + RAW_URI_BAD_REGEX.replace('\\', '\\\\') + '")`',
        '\thandle @bad_uri {',
        '\t\trespond "Not Found" 404',
        '\t}',
        '',
    ]

    blocked_tenant_str = ' '.join(TENANT_BLOCKED_PATHS)
    for entry in sorted(active_tenants, key=lambda x: x['id']):
        tid = validate_tenant_id(entry['id'])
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
        '\t\treverse_proxy backend:8765',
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


def render_tenants_compose(tenants_root: Path, active_tenants: list[dict[str, Any]]) -> str:
    """Render standalone `compose.tenants.yaml` (JSON-subset YAML, zero third-party deps, zero secrets)."""
    services: dict[str, Any] = {}
    networks: dict[str, Any] = {}
    for entry in sorted(active_tenants, key=lambda x: x['id']):
        tid = validate_tenant_id(entry['id'])
        net_key = 'net_' + tid.replace('-', '_')
        net_name = tenant_network_name(tid)
        svc_name = tenant_service_name(tid)
        cname = tenant_container_name(tid)
        rdir = str(tenant_runtime_dir(tenants_root, tid).resolve())
        mem_mb = int(entry['mem_mb'])
        sched_flag = '1' if entry.get('proactive_scheduler') else '0'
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
            'environment': {
                'PA_TENANT_MODE': '1',
                'OPA_TENANT_MODE': '1',
                'PA_TENANT_ID': tid,
                'OPA_TENANT_ID': tid,
                'PA_PROACTIVE_SCHEDULER': sched_flag,
                'OPA_PROACTIVE_SCHEDULER': sched_flag,
                'PYTHONUNBUFFERED': '1',
                'TZ': 'Asia/Shanghai',
            },
            'command': [
                'python', '-m', 'ops.cloud_entry', 'serve',
                '--state-dir', '/data/runtime',
                '--host', '0.0.0.0',
                '--port', '8765',
                '--metrics-port', '0',
            ],
            'volumes': [{
                'type': 'bind',
                'source': rdir.replace('$', '$$'),
                'target': '/data/runtime',
                'bind': {'create_host_path': False},
            }],
            'networks': [net_key],
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_id': tid,
                **({'pa.model_revision': str(entry['model_revision'])} if entry.get('model_revision') else {}),
                # The backend loads these settings at startup. Let Compose detect deferred changes.
                'pa.access_revision': sha256_text(json.dumps(
                    [_registry_policy(entry), entry['revoked_token_hashes']], sort_keys=True,
                )),
            },
            'logging': {
                'driver': 'local',
                'options': {'max-size': '5m', 'max-file': '2'},
            },
        }
        networks[net_key] = {
            'name': net_name,
            'driver': 'bridge',
            'ipam': {'config': [{'subnet': tenant_subnet(int(entry['subnet_index']))}]},
            'labels': {
                'pa.managed_by': 'pa-tenants',
                'pa.tenant_network': 'true',
                'pa.tenant_id': tid,
            },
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
) -> str:
    """Render Caddy Compose override mounting `<tenants_root>/generated` directory for live reload persistence."""
    validate_docker_name(owner_network, '主实例 Docker 网络名')
    gw_networks = ['assistant']
    net_defs: dict[str, Any] = {
        'assistant': {'external': True, 'name': owner_network},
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
        for t in active:
            verify_sqlite_tenant_marker(tenant_runtime_dir(root, t['id']) / 'state.sqlite3', t['id'])
        # A preview must never change the configuration a running gateway reads on restart.
        gen_dir = ensure_private_dir(root / 'rendered', '预览配置目录', mode=0o755)
        caddy_text = render_caddyfile(active)
        tenants_compose_text = render_tenants_compose(root, active)
        https_override_text = render_https_override_compose(gen_dir, active, owner_network=owner_network)
        # Mode 0644 inside 0755 generated dir so non-root caddy container can read cleanly; zero secrets in generated files!
        atomic_write_private(gen_dir / 'Caddyfile', caddy_text, mode=0o644)
        atomic_write_private(gen_dir / 'compose.tenants.yaml', tenants_compose_text, mode=0o600)
        atomic_write_private(gen_dir / 'compose.https.tenants.yaml', https_override_text, mode=0o600)
        return {
            'ok': True,
            'active_tenants': sorted(t['id'] for t in active),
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
    reserve_ram_mib: int = OWNER_RESERVE_RAM_MIB,
    reserve_disk_bytes: int = OWNER_RESERVE_DISK_BYTES,
) -> dict[str, Any]:
    """Ensure host retains reserved RAM + disk headroom for the owner instance and backups."""
    new_tenants = [t for t in active_tenants if t['id'] not in running_tenant_ids]
    disk_free = shutil.disk_usage(tenants_root).free
    # An existing shortfall must not prevent an operator from retiring tenants.
    if new_tenants and disk_free < reserve_disk_bytes:
        raise TenantError(
            f'宿主机剩余磁盘不足（可用 {disk_free // (1024 * 1024)} MiB < 主实例预留 {reserve_disk_bytes // (1024 * 1024)} MiB）'
        )
    avail_ram = _available_host_ram_mib()
    # Estimate conservative steady-state working set (~96 MiB per new tenant container) against MemAvailable.
    needed_ram = sum(min(int(t['mem_mb']), 128) for t in new_tenants)
    if new_tenants and avail_ram is not None and (avail_ram - needed_ram) < reserve_ram_mib:
        raise TenantError(
            f'宿主机可用内存不足（可用 {avail_ram} MiB，新增租户预计需 {needed_ram} MiB，需为主实例预留 {reserve_ram_mib} MiB）'
        )
    return {
        'disk_free_mib': disk_free // (1024 * 1024),
        'ram_available_mib': avail_ram,
        'new_tenant_count': len(new_tenants),
    }


def _inspect_resource(kind: str, name: str, *, docker_bin: str) -> dict[str, Any] | None:
    proc = _run_cmd([docker_bin, kind, 'inspect', name], check=False, timeout=15.0)
    if proc.returncode:
        message = proc.stderr.strip().lower()
        if f'no such {kind}' in message or message.endswith(f'{kind} {name.lower()} not found'):
            return None
        raise TenantError(f'无法检查 Docker {kind} {name}：{proc.stderr.strip()[:300]}')
    doc = parse_strict_json(proc.stdout.encode(), f'Docker {kind} inspect')
    if not isinstance(doc, list) or len(doc) != 1 or not isinstance(doc[0], dict):
        raise TenantError(f'Docker {kind} inspect 响应无效')
    return doc[0]


def _validate_gateway_model(
    raw: str, *, generated_dir: Path, data_dir: Path, domain: str, owner_network: str,
    active_ids: list[str], caddy_image: str, gateway_container: str, base_caddyfile: Path,
) -> dict[str, Any]:
    """Check Compose's resolved JSON, including interpolated values and merged lists."""
    model = parse_strict_json(raw.encode(), 'HTTPS Compose')
    expected_nets = {'assistant': owner_network}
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
    if labels.get('pa.managed_by') != 'pa-tenants' or tenant_container_name(labels.get('pa.tenant_id')) != container_name:
        raise TenantError(f'拒绝移除非 pa-tenants 托管的容器：{container_name}')
    _run_cmd([docker_bin, 'rm', '-f', container_name], timeout=30.0)


def _cleanup_owned_network(network_name: str, *, docker_bin: str = 'docker') -> None:
    info = _inspect_resource('network', network_name, docker_bin=docker_bin)
    if info is None:
        return
    labels = info.get('Labels') or {}
    if (labels.get('pa.managed_by') != 'pa-tenants' or labels.get('pa.tenant_network') != 'true'
            or tenant_network_name(labels.get('pa.tenant_id')) != network_name):
        raise TenantError(f'拒绝移除非 pa-tenants 托管的网络：{network_name}')
    _run_cmd([docker_bin, 'network', 'rm', network_name], timeout=20.0)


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
) -> dict[str, Any]:
    """Validate candidates, reconcile tenant containers/networks, and live-reload Caddy with zero owner downtime."""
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
        active = sorted((t for t in reg['tenants'].values() if t['status'] == 'active'), key=lambda x: x['id'])
        active_ids = [t['id'] for t in active]
        unavailable = {h for entry in reg['tenants'].values() for h in entry['revoked_token_hashes']}
        unavailable.update(h for hashes in reg['retired_token_hashes'].values() for h in hashes)
        if active:
            owner_rt = _resolve_owner_runtime_dir(owner_state_dir or data_dir)
            _, owner_hashes = _collect_state_dir_credentials(owner_rt, tenant=False)
            unavailable.update(owner_hashes)
        for entry in active:
            credentials = _verify_activation(tenant_runtime_dir(root, entry['id']), entry)
            if unavailable & credentials:
                raise TenantError(f"租户 {entry['id']} 的凭据与主实例、其他租户或吊销记录冲突")
            unavailable.update(credentials)
        eff_owner_net = (
            owner_network
            or env_vals.get('PA_DOCKER_NETWORK')
            or env_vals.get('OPA_DOCKER_NETWORK')
            or DEFAULT_OWNER_NETWORK
        )
        validate_docker_name(eff_owner_net, '主实例 Docker 网络名')

        if eff_owner_net.startswith('pa-tenant-net-'):
            raise TenantError('主实例网络不能使用租户网络')

        running_ids = {tid for tid in active_ids if _container_running(tenant_container_name(tid), docker_bin=docker_bin)}
        admission = None
        if not skip_admission_check:
            admission = check_admission_headroom(root, active, running_tenant_ids=running_ids)

        # Offline bootstrap can record a local tag. Pin it before the first deployment.
        pinned_new_image = False
        for entry in active:
            pinned = _resolve_pinned_image(entry['image'], docker_bin=docker_bin)
            if pinned != entry['image']:
                entry['image'] = pinned
                pinned_new_image = True

        # Render candidate files into staging-validated generated directory
        gen_dir = ensure_private_dir(root / 'generated', '生成配置目录', mode=0o755)
        caddy_text = render_caddyfile(active)
        tenants_compose_text = render_tenants_compose(root, active)
        https_override_text = render_https_override_compose(gen_dir, active, owner_network=eff_owner_net, caddy_image=caddy_image)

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
        )
        gw_info = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
        if gw_info is not None:
            labels = (gw_info.get('Config') or {}).get('Labels') or {}
            if (labels.get('com.docker.compose.project') != DEFAULT_HTTPS_PROJECT
                    or labels.get('com.docker.compose.service') != 'https-gateway'):
                raise TenantError('现有 HTTPS 网关容器与指定的 Compose 项目或服务不匹配')
        if pinned_new_image:
            save_registry(root, reg)
        inputs = [gateway, gateway_container, eff_owner_net, caddy_text, tenants_compose_text]
        digest = sha256_text(json.dumps(inputs, sort_keys=True))
        generation = int(applied.get('generation') or 0)
        next_gen = applied.get('in_progress_generation')
        if next_gen is None or (next_gen == generation and applied.get('config_digest') != digest):
            next_gen = generation if applied.get('config_digest') == digest else generation + 1
        prev_containers = set(applied.get('managed_containers') or [])
        prev_networks = set(applied.get('managed_networks') or [])
        desired_containers = {tenant_container_name(tid) for tid in active_ids}
        desired_networks = {tenant_network_name(tid) for tid in active_ids}
        desired_subnets = {t['id']: t['subnet_index'] for t in active}

        # Keep reservations and cleanup ownership across interruptions and desired-state edits.
        journal = dict(applied)
        journal['in_progress_generation'] = next_gen
        journal['managed_subnets'] = {**applied.get('managed_subnets', {}), **desired_subnets}
        journal['managed_containers'] = sorted(prev_containers | desired_containers)
        journal['managed_networks'] = sorted(prev_networks | desired_networks)
        save_applied(root, journal)

        # Step 1: Start / update active tenant containers & networks FIRST (without removing old ones yet!)
        if active:
            _run_cmd(
                _docker_cmd(docker_bin) + [
                    'compose', '-p', DEFAULT_TENANTS_PROJECT, '-f', str(gen_dir / 'compose.tenants.yaml'),
                    'up', '-d',
                ],
                timeout=120.0,
            )
            for entry in active:
                tid = entry['id']
                _verify_live_isolation(entry, tenant_runtime_dir(root, tid),
                                       gateway_name=gateway_container, docker_bin=docker_bin)
                _wait_container_health(tenant_container_name(tid), docker_bin=docker_bin)

        # A live reload reads a staged file. Until Caddy accepts it, a restart must
        # continue reading the previous Caddyfile. Both files share a directory bind.
        live_file = gen_dir / 'Caddyfile'
        candidate = gen_dir / 'Caddyfile.next'
        gw_info = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
        if _gateway_can_reload(gw_info, gateway, owner_network=eff_owner_net,
                               managed_networks=prev_networks | desired_networks):
            current_gw_nets = set(gw_info['NetworkSettings']['Networks'])
            for net_name in sorted(desired_networks - current_gw_nets):
                _run_cmd([docker_bin, 'network', 'connect', net_name, gateway_container], timeout=20.0)
            atomic_write_private(candidate, caddy_text, mode=0o644)
            _reload_gateway(gateway_container, candidate.name, docker_bin=docker_bin)
            os.replace(candidate, live_file)
            _fsync_dir(gen_dir)
            for net_name in sorted((current_gw_nets & prev_networks) - desired_networks):
                _run_cmd([docker_bin, 'network', 'disconnect', net_name, gateway_container], timeout=20.0)
            handover_mode = 'live_reload'
        else:
            atomic_write_private(live_file, caddy_text, mode=0o644)
            _run_cmd(https_compose + ['up', '-d', '--force-recreate', 'https-gateway'], timeout=90.0)
            info = _inspect_resource('container', gateway_container, docker_bin=docker_bin)
            if (not _gateway_can_reload(info, gateway, owner_network=eff_owner_net, managed_networks=desired_networks)
                    or set(info['NetworkSettings']['Networks']) != desired_networks | {eff_owner_net}):
                raise TenantError('HTTPS 网关交接后未按预期配置运行')
            _reload_gateway(gateway_container, live_file.name, docker_bin=docker_bin, wait_for_start=True)
            handover_mode = 'initial_handover'

        # Step 3: Prune retired tenant containers & networks (strictly label-verified!)
        for old_c in sorted(prev_containers - desired_containers):
            _cleanup_owned_container(old_c, docker_bin=docker_bin)
        for old_n in sorted(prev_networks - desired_networks):
            _cleanup_owned_network(old_n, docker_bin=docker_bin)

        # Step 4: Commit applied generation
        final_applied = {
            'version': 1,
            'generation': next_gen,
            'applied_at': utc_now_iso(),
            'config_digest': digest,
            'managed_subnets': desired_subnets,
            'domain': domain,
            'owner_network': eff_owner_net,
            'gateway_container': gateway_container,
            'handover_mode': handover_mode,
            'active_tenants': active_ids,
            'managed_containers': sorted(desired_containers),
            'managed_networks': sorted(desired_networks),
            'in_progress_generation': None,
        }
        save_applied(root, final_applied)
        return {
            'ok': True,
            'generation': next_gen,
            'domain': domain,
            'handover_mode': handover_mode,
            'active_tenants': active_ids,
            'retired_containers': sorted(prev_containers - desired_containers),
            'retired_networks': sorted(prev_networks - desired_networks),
            'admission': admission,
        }


def render_firewall_rules(*, subnet_cidr: str = '172.30.0.0/16') -> str:
    """Emit Linux DOCKER-USER iptables rules isolating tenant containers from host, metadata, RFC1918 & non-443 egress."""
    net = ipaddress.ip_network(subnet_cidr, strict=True)
    cidr = str(net)
    return '\n'.join([
        f'# Host-side egress containment for OpenPersonalAgent tenant subnet pool ({cidr}).',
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


def list_tenants_summary(tenants_root: Path) -> dict[str, Any]:
    root = Path(tenants_root).expanduser()
    if not os.path.lexists(root):
        return {'tenants': [], 'applied_generation': 0}
    reg = load_registry(root.resolve())
    applied = load_applied(root.resolve())
    active_applied = set(applied.get('active_tenants') or [])
    rows = []
    for tid in sorted(reg['tenants']):
        t = reg['tenants'][tid]
        rdir = tenant_runtime_dir(root.resolve(), tid)
        rows.append({
            'id': tid,
            'status': t['status'],
            'applied': tid in active_applied,
            'subnet': tenant_subnet(int(t['subnet_index'])),
            'grants': t['grants'],
            'model_configured': (rdir / 'model.json').is_file(),
            'proactive_scheduler': t['proactive_scheduler'],
            'mem_mb': t['mem_mb'],
            'cpus': t['cpus'],
            'image': t['image'],
        })
    return {
        'tenants': rows,
        'applied_generation': applied.get('generation', 0),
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
    parser = argparse.ArgumentParser(description='OpenPersonalAgent 物理隔离多租户管理 CLI')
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

    sub.add_parser('list', help='列出所有租户与已应用状态')
    p_fw = sub.add_parser('firewall-rules', help='输出 Linux DOCKER-USER 宿主机出口隔离防火墙脚本')
    p_fw.add_argument('--subnet', default='172.30.0.0/16')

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
    elif args.command == 'pair':
        print(issue_tenant_pair_code(args.tenants_dir, args.tenant_id, offline=args.offline, docker_bin=args.docker_bin))
        return 0
    elif args.command == 'suspend':
        res = set_tenant_status(args.tenants_dir, args.tenant_id, 'suspended')
    elif args.command == 'resume':
        res = set_tenant_status(args.tenants_dir, args.tenant_id, 'active')
    elif args.command == 'delete':
        res = delete_tenant(args.tenants_dir, args.tenant_id)
    elif args.command == 'purge':
        res = purge_tenant_data(args.tenants_dir, args.tenant_id, confirm_tenant_id=args.confirm_purge)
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
        )
    elif args.command == 'list':
        res = list_tenants_summary(args.tenants_dir)
    elif args.command == 'firewall-rules':
        print(render_firewall_rules(subnet_cidr=args.subnet))
        return 0
    else:
        parser.error('未知命令')

    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (TenantError, OSError, ValueError) as exc:
        print(f'多租户操作失败：{exc}', file=sys.stderr)
        sys.exit(1)
