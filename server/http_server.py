"""Run: python3 -m server.http_server --state-dir ./runtime --demo
Issue a new pairing code: python3 -m server.http_server pair --state-dir ./runtime
"""
import argparse
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import copy
from datetime import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import stat
import sys
import threading
import time
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse
import urllib.error
import urllib.request
from .agent import Agent, ModelError, _public_chat_result, public_item, validate_model_url
from .gemini_api_client import GeminiAPIClient
from .store import Store, UNSET, iso, now_iso, string, strings, uid
from .store_base import chat_text
from .inbox import Inbox
from .service_tokens import read_service_token
from .sse import DEFAULT_HEARTBEAT_SECONDS, accepts_sse, stream_sse_response
from .harnesses import Harnesses, HarnessError, PUBLIC_HEALTH_REASONS, TARGETS

MAX_LONG_TURN_CONCURRENCY = 8
from . import help_commands
from . import managed_billing
from . import memory as personal
from .proactive_commands import normalize_action_id
from .proactive_engine import ProactiveEngine
from .async_downloads import AsyncDownloadManager
from .rsi_engine import RsiEngine
from .watch_presets import MAX_WATCH_TARGET_CHARS
from .watch_radar import WatchRadarEngine
from .web_access import WebAccess
from .search_providers import load_commercial_search_config
from .wechat_media import WechatMedia
from .im_gateway import IMGateway, reminder_due_lag
from .mcp_server import MAX_MCP_BODY, McpServer, load_mcp_policy, parse_config_json
from .grokbot_compat import GrokBotCompatHandler, MAX_COMPAT_BODY, openai_error
from .media_payload import MAX_MEDIA_BODY
from .tenant_boundary import (
    TENANT_CONTROL_PLANE_FILES,
    is_tenant_bridge_route,
    is_tenant_route_allowed,
    preflight_state_dir_tenant,
    resolve_tenant_billing_env,
    resolve_tenant_config_dir_env,
    resolve_tenant_public_pay_url_env,
    resolve_tenant_runtime_env,
    resolve_tenant_wechat_env,
    resolve_trusted_proxy_cidrs_env,
    validate_tenant_id,
)
from .telemetry import (
    MetricsRegistry,
    normalize_route,
    render_prometheus,
    sanitize_snapshot,
    status_class,
)

VERSION = '0.9.0'
MAX_BODY = 65536
MAX_UPLOAD_BODY = 24 * 1024 * 1024
MAX_WATCH_TARGET_CHARS = 200
OWNER = 'single-local-owner'
OWNER_NOTIFICATION_PATH = '/api/admin/system-notifications'


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class ForbiddenError(Exception):
    """Raised when an authenticated principal lacks permission for a route or lease."""


def _validate_role_token(token, name):
    if len(token) < 32 or not token.isascii() or not token.isprintable() or any(ch.isspace() for ch in token):
        raise ValueError(f'{name} 无效，至少需要 32 个非空白 ASCII 字符')
    return token


def _validate_runner_token(token):
    return _validate_role_token(token, 'runner.token')


def _read_strict_role_token(path, name):
    if path.is_symlink():
        raise ValueError(f'{name} 不能是符号链接')
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 4096:
            raise ValueError(f'{name} 必须是权限为 0600 且不超过 4 KiB 的普通文件')
        with open(fd, encoding='utf-8', closefd=False) as source:
            raw = source.read(4097)
        if len(raw) > 4096:
            raise ValueError(f'{name} 超过 4 KiB 上限')
        return _validate_role_token(raw.strip(), name)
    finally:
        os.close(fd)


def _read_runner_token(path):
    return _read_strict_role_token(path, 'runner.token')


def _read_optional_service_config(path, limit, *, require_private=False):
    # Only ENOENT means unconfigured. Check both the open descriptor and the bytes
    # actually read, since a regular file can grow between fstat and read.
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        if path.is_symlink():
            raise ValueError(f'{path.name} 不能是符号链接')
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f'{path.name} 无法安全打开') from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError(f'{path.name} 必须是大小受限的普通文件')
        if require_private and stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError(f'{path.name} 权限必须为 0600')
        with open(fd, 'rb', closefd=False) as source:
            raw = source.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f'{path.name} 超过大小上限')
        doc = parse_config_json(raw)
        if not isinstance(doc, dict):
            raise ValueError('expected object')
        return doc
    except (ValueError, OSError, RecursionError) as exc:
        raise ValueError(f'{path.name} 配置文件无效或不可读') from exc
    finally:
        os.close(fd)


def _referenced_service_tokens(state_dir, role_file, *, tenant_mode=False):
    directory = Path(state_dir).resolve()
    if tenant_mode:
        for forbidden in ('harnesses.json', 'gemini_api.json', 'search_provider.json'):
            if os.path.lexists(directory / forbidden):
                raise ValueError(f'租户模式禁止存在宿主服务配置文件 {forbidden}')
        return set()
    harnesses = _read_optional_service_config(directory / 'harnesses.json', 256 * 1024)
    gemini = _read_optional_service_config(directory / 'gemini_api.json', 64 * 1024)
    specs = []
    if harnesses is not None:
        targets = harnesses.get('targets')
        if not isinstance(targets, dict):
            raise ValueError('harnesses.json 的 targets 必须为对象')
        specs.extend(targets.values())
    if gemini is not None:
        specs.append(gemini)
    tokens = set()
    for spec in specs:
        if not isinstance(spec, dict) or not isinstance(spec.get('token_file'), str):
            raise ValueError('服务配置缺少有效的 token_file')
        name = spec['token_file']
        if role_file == 'mcp.token' and Path(name.strip()).name.casefold() == 'mcp.token':
            raise ValueError(
                '迁移冲突：harnesses.json 或 gemini_api.json 正在将 mcp.token 用作外部服务令牌；'
                '请先将其改名（如 custom-harness.token）后再启用 MCP 角色令牌。'
            )
        try:
            tokens.add(read_service_token(directory, name))
        except FileNotFoundError:
            continue  # The operator may provision the credential after registering the service.
        except (OSError, ValueError, RuntimeError) as exc:
            raise ValueError('服务令牌文件无效、无法安全读取或与角色令牌冲突') from exc
    return tokens


def _paired_device_uses_token(state_dir, token):
    db_path = state_dir / 'state.sqlite3'
    if db_path.is_symlink():
        raise ValueError('state.sqlite3 不能是符号链接')
    if not db_path.exists():
        return False
    with closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='devices'").fetchone():
            return False
        return bool(db.execute('SELECT 1 FROM devices WHERE token_hash=?', (digest(token),)).fetchone())


def _collect_other_tokens(state_dir, exclude_name, *, tenant_mode=False, search_config=UNSET, state_dir_for_db=None):
    sdir = Path(state_dir)
    db_dir = Path(state_dir_for_db) if state_dir_for_db is not None else sdir
    others = set()
    for name in ('admin.token', 'metrics.token', 'runner.token', 'mcp.token', 'bridge.token', 'billing.key', 'wechat_bind.token'):
        if name == exclude_name:
            continue
        path = sdir / name
        if path.is_symlink():
            raise ValueError(f'{name} 不能是符号链接')
        if path.exists():
            if not path.is_file():
                raise ValueError(f'{name} 必须是普通文件')
            others.add(path.read_text(encoding='utf-8').strip())
    service_tokens = _referenced_service_tokens(db_dir, exclude_name, tenant_mode=tenant_mode)
    if search_config is UNSET:
        search_config = load_commercial_search_config(state_dir=db_dir, tenant_mode=tenant_mode, check_role_tokens=False)
    if search_config is not None:
        key = search_config['api_key']
        if key in others:
            raise ValueError('商业搜索密钥与其他角色令牌冲突')
        if _paired_device_uses_token(db_dir, key):
            raise ValueError('商业搜索密钥与已配对设备令牌冲突')
        service_tokens.add(key)
    others.update(service_tokens)
    return others


def _fsync_directory(path):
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


def _provision_scoped_role_token(state_dir, filename, *, extra_forbidden_tokens=(), tenant_mode=False, state_dir_for_db=None):
    sdir = Path(state_dir)
    db_dir = Path(state_dir_for_db) if state_dir_for_db is not None else sdir
    if sdir.is_symlink() or not sdir.is_dir():
        raise ValueError('state_dir 不存在或为符号链接')
    sdir.chmod(0o700)
    other_tokens = _collect_other_tokens(sdir, filename, tenant_mode=tenant_mode, state_dir_for_db=db_dir)
    other_tokens.update(tok.strip() for tok in extra_forbidden_tokens if isinstance(tok, str) and tok.strip())
    tpath = sdir / filename
    for _ in range(16):
        existing = _read_strict_role_token(tpath, filename)
        if existing is not None:
            if existing in other_tokens or _paired_device_uses_token(db_dir, existing):
                raise ValueError(f'现有 {filename} 与其他角色、服务或已配对设备令牌冲突')
            return tpath, existing, False
        candidate = secrets.token_urlsafe(32)
        if candidate in other_tokens or _paired_device_uses_token(db_dir, candidate):
            continue
        with tempfile.NamedTemporaryFile(dir=sdir, prefix=f'.{filename}-', mode='w', encoding='utf-8') as tmp:
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(candidate + '\n')
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, tpath)
            except FileExistsError:
                continue
            _fsync_directory(sdir)
            return tpath, candidate, True
    raise RuntimeError(f'无法生成唯一 {filename}')


def provision_runner_token(state_dir):
    """Provision only runtime/runner.token, without creating or migrating a database."""
    preflight_state_dir_tenant(state_dir, None)
    return _provision_scoped_role_token(state_dir, 'runner.token')


def provision_mcp_token(state_dir, *, extra_forbidden_tokens=(), tenant_mode=False, state_dir_for_db=None):
    """Provision only mcp.token (inside config_dir or runtime/), without creating or migrating a database."""
    return _provision_scoped_role_token(
        state_dir, 'mcp.token', extra_forbidden_tokens=extra_forbidden_tokens,
        tenant_mode=tenant_mode, state_dir_for_db=state_dir_for_db,
    )


def rotate_mcp_token(state_dir, *, extra_forbidden_tokens=(), tenant_mode=False, state_dir_for_db=None):
    """Atomically rotate mcp.token to a brand-new credential distinct from old, role, peer, and device tokens."""
    sdir = Path(state_dir)
    db_dir = Path(state_dir_for_db) if state_dir_for_db is not None else sdir
    if sdir.is_symlink() or not sdir.is_dir():
        raise ValueError('state_dir 不存在或为符号链接')
    sdir.chmod(0o700)
    tpath = sdir / 'mcp.token'
    if tpath.is_symlink():
        raise ValueError('mcp.token 不能是符号链接')
    forbidden = _collect_other_tokens(sdir, 'mcp.token', tenant_mode=tenant_mode, state_dir_for_db=db_dir)
    forbidden.update(tok.strip() for tok in extra_forbidden_tokens if isinstance(tok, str) and tok.strip())
    existing = _read_strict_role_token(tpath, 'mcp.token') if os.path.lexists(tpath) else None
    if existing:
        forbidden.add(existing)
    for _ in range(16):
        candidate = secrets.token_urlsafe(32)
        if candidate in forbidden or _paired_device_uses_token(db_dir, candidate):
            continue
        fd, temporary = tempfile.mkstemp(prefix='.mcp.token-', dir=str(sdir))
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(candidate + '\n')
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, tpath)
            _fsync_directory(sdir)
            return tpath, candidate, existing
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    raise RuntimeError('无法生成新的唯一 mcp.token')


class Application:
    def __init__(self, state_dir, demo=False, now=None, *, media_target='deepseekharness-local',
                 metrics_token=None, runner_token=None, mcp_token=None, bridge_token=None, proxy_metrics=None,
                 tenant_id=None, tenant_mode=None, tenant_wechat_enabled=None, tenant_billing=None,
                 config_dir=None, public_pay_url=None, trusted_proxy_cidrs=None,
                 pair_rate_limit_max=None, pair_rate_limit_window=600,
                 allow_tenant_bootstrap=False):
        if tenant_mode is None and tenant_id is None:
            self.tenant_mode, self.tenant_id = resolve_tenant_runtime_env()
        else:
            self.tenant_mode = bool(tenant_mode) or (tenant_id is not None)
            if self.tenant_mode:
                if not tenant_id:
                    raise ValueError('启用租户模式时必须提供合法的 tenant_id')
                self.tenant_id = validate_tenant_id(tenant_id)
            else:
                self.tenant_id = None
        if tenant_wechat_enabled is None:
            self.tenant_wechat_enabled = resolve_tenant_wechat_env(tenant_mode=self.tenant_mode)
        else:
            self.tenant_wechat_enabled = bool(tenant_wechat_enabled)
            if self.tenant_wechat_enabled and not self.tenant_mode:
                raise ValueError('非租户模式禁止启用 tenant_wechat_enabled')
        if tenant_billing is None:
            self.tenant_billing = resolve_tenant_billing_env(tenant_mode=self.tenant_mode)
        else:
            if not self.tenant_mode:
                raise ValueError('非租户模式禁止启用 tenant_billing')
            self.tenant_billing = dict(tenant_billing)
        self.state_dir = Path(state_dir)
        if config_dir is not None:
            if not self.tenant_mode:
                raise ValueError('非租户模式禁止指定独立 config_dir')
            self.config_dir = Path(config_dir)
        elif self.tenant_mode:
            env_cfg_dir = resolve_tenant_config_dir_env(tenant_mode=True)
            self.config_dir = env_cfg_dir if env_cfg_dir is not None else self.state_dir
        else:
            self.config_dir = self.state_dir
        if public_pay_url is not None:
            if not self.tenant_mode:
                raise ValueError('非租户模式禁止指定 public_pay_url')
            self.public_pay_url = resolve_tenant_public_pay_url_env(
                {'PA_PUBLIC_PAY_URL': str(public_pay_url)}, tenant_mode=True,
            )
        elif self.tenant_mode:
            self.public_pay_url = resolve_tenant_public_pay_url_env(tenant_mode=True)
        else:
            self.public_pay_url = None
        # Strict read-only DB identity preflight BEFORE any mkdir, chmod, token creation, WAL, or migrations.
        preflight_state_dir_tenant(
            self.state_dir, self.tenant_id, allow_bootstrap=bool(allow_tenant_bootstrap),
        )
        if self.config_dir.is_symlink():
            raise ValueError('config_dir 不能是符号链接')
        self._split_config = bool(
            self.tenant_mode and self.config_dir.resolve() != self.state_dir.resolve()
        )
        if self.tenant_mode:
            if self._split_config:
                if allow_tenant_bootstrap:
                    self.config_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
                    self.config_dir.chmod(0o700)
                elif not self.config_dir.is_dir():
                    raise ValueError(f'租户只读控制面配置目录不存在或无效：{self.config_dir}')
                # Fail-closed anti-shadowing: RW state_dir MUST NOT hold any control-plane copy!
                for ctrl_name in sorted(TENANT_CONTROL_PLANE_FILES):
                    if os.path.lexists(self.state_dir / ctrl_name):
                        raise ValueError(f'租户可写运行目录禁止残留控制面文件：{ctrl_name}')
            for name in ('model.json', 'inbox-files', '.dispatch-locks'):
                if (self.state_dir / name).is_symlink():
                    raise ValueError(f'{name} 不能是符号链接')
            for name in ('admin.token', 'mcp.token', 'mcp_policy.json', 'bridge.token', 'billing.key', 'wechat_bind.token'):
                if (self.config_dir / name).is_symlink():
                    raise ValueError(f'{name} 不能是符号链接')
            for forbidden_file in ('harnesses.json', 'gemini_api.json', 'search_provider.json', 'runner.token', 'metrics.token'):
                if os.path.lexists(self.state_dir / forbidden_file) or os.path.lexists(self.config_dir / forbidden_file):
                    raise ValueError(f'租户模式禁止存在宿主配置文件或令牌：{forbidden_file}')
            if not self.tenant_wechat_enabled and os.path.lexists(self.config_dir / 'bridge.token'):
                raise ValueError('未启用租户微信桥接时禁止存在 bridge.token')
            if runner_token is not None or metrics_token is not None:
                raise ValueError('租户模式禁止启用 runner_token 或 metrics_token')
            if mcp_token is not None:
                raise ValueError('租户 MCP 凭据必须从配置目录的 mcp.token 加载')
            if bridge_token is not None:
                raise ValueError('租户微信桥接凭据必须从配置目录的 bridge.token 加载')
        else:
            if bridge_token is not None:
                raise ValueError('非租户模式禁止启用 bridge_token')
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.chmod(0o700)
        self.commercial_search_config = load_commercial_search_config(
            state_dir=self.state_dir, tenant_mode=self.tenant_mode,
        )
        token_path = self.config_dir / 'admin.token'
        if self.tenant_mode:
            if allow_tenant_bootstrap:
                _, self.admin_token, _ = _provision_scoped_role_token(
                    self.config_dir, 'admin.token', tenant_mode=True,
                    state_dir_for_db=self.state_dir,
                )
            else:
                self.admin_token = _read_strict_role_token(token_path, 'admin.token')
                if self.admin_token is None:
                    raise ValueError('租户缺少 admin.token')
        else:
            if token_path.is_symlink():
                raise ValueError('admin.token 不能是符号链接')
            try:
                fd = os.open(str(token_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, 'w') as stream:
                    stream.write(secrets.token_urlsafe(32))
            token_path.chmod(0o600)
            self.admin_token = token_path.read_text().strip()
            if len(self.admin_token) < 32:
                raise ValueError('admin.token 无效，请恢复安全的管理令牌')
        self.metrics_token = None if self.tenant_mode else self._load_metrics_token(metrics_token)
        self.runner_token = None if self.tenant_mode else self._load_runner_token(runner_token)
        self.mcp_policy = load_mcp_policy(self.config_dir, tenant_mode=self.tenant_mode)
        if self.tenant_mode and self.mcp_policy.external_model_target != 'default':
            raise ValueError('租户模式仅支持 external_model_target=default')
        self.mcp_token = self._load_mcp_token(mcp_token)
        if self.tenant_mode and not allow_tenant_bootstrap and self.mcp_token is None:
            raise ValueError('租户缺少 mcp.token')
        self.bridge_token = None
        if self.tenant_mode and self.tenant_wechat_enabled:
            btok = _read_strict_role_token(self.config_dir / 'bridge.token', 'bridge.token')
            if btok is None:
                raise ValueError('启用租户微信桥接时缺少 bridge.token')
            if hmac.compare_digest(btok, self.admin_token):
                raise ValueError('bridge.token 不能与 admin.token 相同')
            if self.mcp_token and hmac.compare_digest(btok, self.mcp_token):
                raise ValueError('bridge.token 不能与 mcp.token 相同')
            self.bridge_token = btok
        self._wechat_bind_token_collision_guard = None
        if self.tenant_mode and os.path.lexists(self.config_dir / 'wechat_bind.token'):
            wbtok = _read_strict_role_token(self.config_dir / 'wechat_bind.token', 'wechat_bind.token')
            if wbtok:
                for role_tok in (self.admin_token, self.mcp_token, self.bridge_token):
                    if role_tok and hmac.compare_digest(wbtok, role_tok):
                        raise ValueError('wechat_bind.token 不能与其他角色令牌相同')
                self._wechat_bind_token_collision_guard = wbtok
        self.metrics = MetricsRegistry('backend')
        self._remote_metrics_lock = threading.Lock()
        self._remote_metrics = {}
        self._metrics_refresh_ttl = 5.0
        self._metrics_last_refresh = float('-inf')
        self._refresh_in_progress = False
        self.proxy_metrics = None if self.tenant_mode else proxy_metrics
        self._status_cache_lock = threading.Lock()
        self._status_cache_ttl = 5.0
        self._status_cache = None
        self._pair_rl_lock = threading.Lock()
        self._pair_rl_buckets = {}
        self._pair_rl_window = max(30, int(pair_rate_limit_window))
        self._pair_rl_max = None if pair_rate_limit_max is None else max(1, int(pair_rate_limit_max))
        raw_trusted = trusted_proxy_cidrs
        if raw_trusted is None:
            env_cidrs = resolve_trusted_proxy_cidrs_env()
            raw_trusted = [c.strip() for c in env_cidrs.split(',') if c.strip()] if env_cidrs else []
        self._trusted_proxy_nets = tuple(
            ipaddress.ip_network(str(c).strip(), strict=False) for c in raw_trusted if str(c).strip()
        )
        managed_billing_cfg = None
        if self.tenant_mode and self.tenant_billing is not None and not allow_tenant_bootstrap:
            bkey = self.tenant_billing.get('key')
            if not bkey:
                kpath = Path(self.tenant_billing['key_file'])
                bkey = _read_strict_role_token(kpath, 'billing.key')
                if not bkey:
                    raise ValueError(f'启用托管计费时缺少有效虚拟密钥文件：{kpath}')
            for role_tok in (self.admin_token, self.mcp_token, self.bridge_token, self._wechat_bind_token_collision_guard):
                if role_tok and hmac.compare_digest(bkey, role_tok):
                    raise ValueError('billing.key 不能与其他角色令牌相同')
            managed_billing_cfg = {
                'url': self.tenant_billing['url'],
                'model': self.tenant_billing['model'],
                'key': bkey,
            }
        self._managed_billing_cfg = managed_billing_cfg
        self._managed_denials = OrderedDict()
        self._managed_denials_lock = threading.Lock()
        self.store = Store(
            self.state_dir / 'state.sqlite3', OWNER,
            expected_tenant_id=self.tenant_id,
            allow_tenant_bootstrap=bool(allow_tenant_bootstrap),
            tenant_mode=self.tenant_mode,
        )
        self.agent = Agent(
            self.store, demo=demo, now=now, metrics=self.metrics,
            tenant_mode=self.tenant_mode, managed_billing=managed_billing_cfg,
        )
        self.agent.tenant_wechat_enabled = self.tenant_wechat_enabled
        if self.tenant_mode:
            self.harnesses = None
            self.gemini_api = None
        else:
            self.harnesses = Harnesses(
                self.state_dir, self.meta_get, self.meta_set,
                transaction=self.store.transaction,
                read_connection=self.store.read_connection,
                on_change=self._clear_status_cache,
            )
            self.gemini_api = GeminiAPIClient(self.state_dir)
        self.agent.harnesses = self.harnesses
        self.agent.gemini_api = self.gemini_api
        self.model_verified = bool(managed_billing_cfg is not None)
        self._model_revision = 0
        self.model_path = self.state_dir / 'model.json'
        if managed_billing_cfg is None:
            try:
                saved = None
                if self.tenant_mode:
                    saved = _read_optional_service_config(self.model_path, 65536, require_private=True)
                elif self.model_path.is_file():
                    saved = json.loads(self.model_path.read_text())
                    if not isinstance(saved, dict):
                        raise ValueError('模型配置必须为对象')
                if saved is not None:
                    self.agent.base = validate_model_url(saved['base_url'], allow_loopback_http=not self.tenant_mode)
                    self.agent.model = string(saved['model'], 'model', 160)
                    self.agent.key = string(saved['api_key'], 'api_key', 4096)
                    if self.tenant_mode and any(c in saved['api_key'] for c in '\r\n'):
                        raise ValueError('API Key 不能包含换行')
                    self.agent.mode = 'model'
                    self.model_verified = saved.get('verified') is True
                    if not self.tenant_mode:
                        self.model_path.chmod(0o600)
                        self.agent.set_saved_host_model_config(
                            self.agent.base, self.agent.model, self.agent.key,
                        )
            except (ValueError, KeyError, TypeError, OSError):
                self.store.close()
                raise ValueError('本机模型配置文件无效，请检查 model.json') from None
        self.store.db.execute('CREATE TABLE IF NOT EXISTS devices(token_hash TEXT PRIMARY KEY,created_at TEXT NOT NULL)')
        try:
            active_roles = (
                ('admin', self.admin_token),
                ('metrics', self.metrics_token),
                ('runner', self.runner_token),
                ('mcp', self.mcp_token),
                ('bridge', self.bridge_token),
            )
            for role, token in active_roles:
                if token:
                    self._reject_paired_token(role, token)
            if self._wechat_bind_token_collision_guard:
                self._reject_paired_token('wechat_bind.token', self._wechat_bind_token_collision_guard)
            if managed_billing_cfg:
                self._reject_paired_token('billing.key', managed_billing_cfg['key'])
            if self.commercial_search_config is not None:
                skey = self.commercial_search_config['api_key']
                for role, token in active_roles:
                    if token and hmac.compare_digest(skey, token):
                        raise ValueError(f'{role}.token 不能与商业搜索密钥使用相同凭据')
                self._reject_paired_token('商业搜索密钥', skey)
        except Exception:
            self.store.close()
            raise
        self.agent.configure_external_concurrency(self.mcp_policy.max_concurrency)
        self.inbox = Inbox(self)
        self.agent.inbox = self.inbox
        if self.tenant_mode:
            self.wechat_media = None
            self.agent.wechat_media = None
            self.im_gateway = None
            tenant_web = WebAccess(timeout=10, strict_tenant_egress=True)
            self.agent.web = tenant_web
            proactive_web = tenant_web
            watch_web = tenant_web
            if self.tenant_wechat_enabled:
                route_resolver = lambda action, delivery: ('wechat' if (self.meta_get('wechat_sender') or '').strip() else None)
            else:
                route_resolver = lambda action, delivery: None
        else:
            self.wechat_media = WechatMedia(
                self.store, self.harnesses, media_target,
                metrics=self.metrics, agent=self.agent, gemini_api=self.gemini_api,
            )
            self.agent.wechat_media = self.wechat_media
            self.im_gateway = IMGateway(self)
            self.agent.web = WebAccess(timeout=10, search_config=self.commercial_search_config)
            proactive_web = WebAccess(search_config=self.commercial_search_config)
            watch_web = WebAccess(search_config=None)
            route_resolver = self.im_gateway._proactive_route_resolver
        self.mcp_server = McpServer(self, server_version=VERSION)
        self.grokbot_compat = GrokBotCompatHandler(self)
        billing_checker = (
            (lambda: self.query_managed_billing_account(require_active=True))
            if managed_billing_cfg is not None
            else None
        )
        self.proactive = ProactiveEngine(
            self.store,
            agent=self.agent,
            web=proactive_web,
            harnesses=self.harnesses,
            gemini_api=self.gemini_api,
            now=self.agent.now,
            metrics=self.metrics,
            billing_access_checker=billing_checker,
        )
        self.watch = WatchRadarEngine(
            self.store,
            proactive_engine=self.proactive,
            web=watch_web,
            harnesses=self.harnesses,
            gemini_api=self.gemini_api,
            now=self.agent.now,
            metrics=self.metrics,
            route_resolver=route_resolver,
            agent=self.agent,
            billing_access_checker=billing_checker,
        )
        self.proactive.watch = self.watch
        self.agent.proactive = self.proactive
        self.agent.watch = self.watch
        self.agent.watch_push_capability = self._watch_push_capability
        self.rsi = (
            None if self.tenant_mode else RsiEngine(
                self.store, metrics=self.metrics, clock=self.agent.now,
            )
        )
        self.proactive.rsi = self.rsi
        self.agent.rsi = self.rsi
        self.downloads = AsyncDownloadManager(
            self.store,
            self.inbox,
            self.state_dir,
            web_factory=lambda: WebAccess(
                timeout=15, strict_tenant_egress=self.tenant_mode, search_config=None,
            ),
            summarizer=self.agent.summarize_downloaded_document,
            tenant_mode=self.tenant_mode,
            tenant_wechat_enabled=self.tenant_wechat_enabled,
            billing_access_checker=billing_checker,
            metrics=self.metrics,
        )
        self.agent.downloads = self.downloads

    def _load_metrics_token(self, explicit=None):
        if explicit is not None:
            tok = str(explicit).strip()
        else:
            path = self.state_dir / 'metrics.token'
            if not path.exists() and not path.is_symlink():
                return None
            if path.is_symlink() or not path.is_file():
                raise ValueError('metrics.token 必须是普通文件')
            path.chmod(0o600)
            tok = path.read_text().strip()
        if len(tok) < 32:
            raise ValueError('metrics.token 无效，至少需要 32 个字符')
        if tok in (self.admin_token, getattr(self, 'runner_token', None), getattr(self, 'mcp_token', None)):
            raise ValueError('metrics.token 必须独立于 admin.token、runner.token 与 mcp.token')
        return tok

    def _reject_paired_token(self, role, token):
        with self.store.read_connection() as conn:
            paired = conn.execute('SELECT 1 FROM devices WHERE token_hash=?', (digest(token),)).fetchone()
        if paired:
            label = role if (role.endswith(('.token', '.key')) or role == '商业搜索密钥') else f'{role}.token'
            raise ValueError(f'{label} 与已配对设备令牌冲突')

    def _search_forbidden_tokens(self):
        return (self.commercial_search_config['api_key'],) if self.commercial_search_config else ()

    def ensure_metrics_token(self):
        if self.tenant_mode:
            raise ValueError('租户模式禁用 metrics.token')
        if self.metrics_token:
            return self.metrics_token
        path = self.state_dir / 'metrics.token'
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'w') as stream:
                stream.write(secrets.token_urlsafe(32))
        token = self._load_metrics_token()
        self._reject_paired_token('metrics', token)
        self.metrics_token = token
        return self.metrics_token

    def _load_runner_token(self, explicit=None):
        if explicit is not None:
            tok = _validate_runner_token(str(explicit).strip())
        else:
            tok = _read_runner_token(self.state_dir / 'runner.token')
            if tok is None:
                return None
        if hmac.compare_digest(tok, self.admin_token):
            raise ValueError('runner.token 不能与 admin.token 相同')
        if self.metrics_token and hmac.compare_digest(tok, self.metrics_token):
            raise ValueError('runner.token 不能与 metrics.token 相同')
        if getattr(self, 'mcp_token', None) and hmac.compare_digest(tok, self.mcp_token):
            raise ValueError('runner.token 不能与 mcp.token 相同')
        return tok

    def ensure_runner_token(self):
        if self.tenant_mode:
            raise ValueError('租户模式禁用 runner.token')
        if self.runner_token:
            return self.runner_token
        _, tok, _ = provision_runner_token(self.state_dir)
        self.runner_token = self._load_runner_token(tok)
        return self.runner_token

    def _load_mcp_token(self, explicit=None):
        path = self.config_dir / 'mcp.token'
        if explicit is None and not os.path.lexists(path):
            return None
        service_tokens = _referenced_service_tokens(self.state_dir, 'mcp.token', tenant_mode=self.tenant_mode)
        if explicit is not None:
            tok = _validate_role_token(str(explicit).strip(), 'mcp.token')
        else:
            tok = _read_strict_role_token(path, 'mcp.token')
            if tok is None:
                return None
        if hmac.compare_digest(tok, self.admin_token):
            raise ValueError('mcp.token 不能与 admin.token 相同')
        if self.metrics_token and hmac.compare_digest(tok, self.metrics_token):
            raise ValueError('mcp.token 不能与 metrics.token 相同')
        if self.runner_token and hmac.compare_digest(tok, self.runner_token):
            raise ValueError('mcp.token 不能与 runner.token 相同')
        if tok in service_tokens:
            raise ValueError('mcp.token 不能与服务令牌使用相同凭据')
        return tok

    def ensure_mcp_token(self):
        if self.mcp_token:
            return self.mcp_token
        _, tok, _ = provision_mcp_token(
            self.config_dir, tenant_mode=self.tenant_mode, state_dir_for_db=self.state_dir,
        )
        self.mcp_token = self._load_mcp_token(tok)
        return self.mcp_token

    def external_integration_enabled(self):
        return bool(self.mcp_token or self.mcp_policy.allow_admin_access)

    def _clear_status_cache(self):
        with self._status_cache_lock:
            self._status_cache = None

    def health(self):
        data = {'ok': True, 'mode': self.agent.mode, 'version': VERSION}
        if self.tenant_mode:
            data['tenant_mode'] = True
            if self.tenant_wechat_enabled:
                data['tenant_wechat'] = True
            if self.agent.managed_billing:
                data['managed_billing'] = True
        return data

    def check_pair_rate_limit(self, client_ip, *, is_loopback=True):
        """Enforce bounded per-IP sliding-window limit on POST /api/pair BEFORE body read or pair-code attempt."""
        if self._pair_rl_max is not None:
            limit = self._pair_rl_max
        elif self.tenant_mode and not is_loopback:
            limit = 3
        elif not is_loopback:
            limit = 6
        else:
            limit = 20
        key = str(client_ip or 'unknown').strip()[:64]
        now_m = time.monotonic()
        cutoff = now_m - self._pair_rl_window
        with self._pair_rl_lock:
            if len(self._pair_rl_buckets) >= 1024 and key not in self._pair_rl_buckets:
                stale = [k for k, ts_list in self._pair_rl_buckets.items() if not ts_list or ts_list[-1] <= cutoff]
                for k in stale:
                    del self._pair_rl_buckets[k]
                if len(self._pair_rl_buckets) >= 1024:
                    oldest_k = min(self._pair_rl_buckets, key=lambda k: self._pair_rl_buckets[k][-1])
                    del self._pair_rl_buckets[oldest_k]
            hits = [t for t in self._pair_rl_buckets.get(key, ()) if t > cutoff]
            if len(hits) >= limit:
                retry_after = max(1, int(hits[0] + self._pair_rl_window - now_m) + 1)
                self._pair_rl_buckets[key] = hits
                return False, retry_after
            hits.append(now_m)
            self._pair_rl_buckets[key] = hits
            return True, 0

    def query_managed_billing_account(self, *, require_active=True, timeout=3.0):
        """Query internal pa-billing-gateway for account paywall enforcement or read-only balance status."""
        cfg = self._managed_billing_cfg
        if not cfg:
            if self.agent.managed_billing:
                raise ModelError('计费网关未配置。', kind='provider_bad_response', http_status=503,
                                 billing_code='billing_unavailable')
            return None
        endpoint = '/account/check' if require_active else '/account/status'
        url = cfg['url'].rstrip('/') + endpoint

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        req = urllib.request.Request(
            url,
            headers={'Authorization': 'Bearer ' + cfg['key'], 'Accept': 'application/json'},
            method='GET',
        )
        try:
            with opener.open(req, timeout=float(timeout)) as resp:
                raw = resp.read(32768)
                doc = json.loads(raw.decode('utf-8'))
                if (not isinstance(doc, dict) or doc.get('ok') is not True
                        or not self.tenant_id or doc.get('tenant_id') != self.tenant_id):
                    raise ModelError('计费网关返回格式异常，请稍后重试。', stage='model', kind='provider_bad_response',
                                     http_status=503, billing_code='billing_unavailable')
                if require_active and doc.get('allowed') is not True:
                    deny_code = str(doc.get('deny_code') or 'insufficient_quota')
                    deny_msg = str(doc.get('deny_message') or '当前账号模型额度已用完或套餐已到期，请联系管理员充值续费。')
                    raise ModelError(
                        deny_msg,
                        stage='model', kind='billing_exhausted', http_status=402,
                        billing_code=deny_code,
                    )
                return doc
        except urllib.error.HTTPError as exc:
            detail = ''
            err_code = ''
            try:
                err_doc = json.loads(exc.read(4096).decode('utf-8', errors='replace'))
                if isinstance(err_doc, dict) and isinstance(err_doc.get('error'), dict):
                    detail = str(err_doc['error'].get('message') or '').strip()[:200]
                    err_code = str(err_doc['error'].get('code') or err_doc['error'].get('type') or '').strip()[:64]
            except Exception:
                detail = ''
            finally:
                exc.close()
            if exc.code == 402:
                raise ModelError(
                    detail or '当前账号模型额度已用完或套餐已到期，请联系管理员充值续费。',
                    stage='model', kind='billing_exhausted', http_status=402,
                    billing_code=err_code,
                ) from None
            if exc.code == 401:
                raise ModelError(
                    '计费虚拟密钥无效或已被吊销，请联系管理员处理。',
                    stage='model', kind='billing_exhausted', http_status=402,
                    billing_code='invalid_api_key',
                ) from None
            if exc.code == 429:
                raise ModelError(
                    detail or '请求过于频繁，请稍后再试。',
                    stage='model', kind='provider_quota', http_status=429,
                    billing_code=err_code or 'rate_limit_exceeded',
                ) from None
            raise ModelError(
                '计费网关暂不可用，请稍后重试。',
                stage='model', kind='provider_overloaded', http_status=503, billing_code='billing_unavailable',
            ) from None
        except ModelError:
            raise
        except Exception:
            raise ModelError(
                '计费网关暂不可用，请稍后重试。',
                stage='model', kind='provider_overloaded', http_status=503, billing_code='billing_unavailable',
            ) from None

    def model_settings(self):
        with self.agent.lock:
            if self.agent.managed_billing:
                return {'base_url': 'managed-billing', 'model': self.agent.model,
                        'configured': True, 'verified': True, 'managed_billing': True}
            return {'base_url': self.agent.base, 'model': self.agent.model,
                    'configured': bool(self.agent.base and self.agent.model and self.agent.key),
                    'verified': self.model_verified}

    def select_harness(self, payload):
        if self.tenant_mode or self.harnesses is None:
            raise ForbiddenError('当前租户环境未开放宿主 Harness 切换')
        if not isinstance(payload, dict) or set(payload) != {'target'}:
            raise ValueError('请选择一个已知 Harness。')
        target = payload['target']
        try:
            # Perform network /health check and DB commit outside agent.lock so agent.lock and store.lock never nest.
            self.harnesses.check(target)
            self.harnesses.select_checked(target)
        except HarnessError:
            self.metrics.inc('pa_harness_switch_total', {'target': str(target), 'result': 'error'})
            raise
        self.metrics.inc('pa_harness_switch_total', {'target': str(target), 'result': 'ok'})
        with self._status_cache_lock:
            self._status_cache = None
        return self.harnesses.describe()

    def _persist_model(self, base, model, key, verified):
        data = {'base_url': base, 'model': model, 'api_key': key, 'verified': verified}
        fd, temporary = tempfile.mkstemp(prefix='.model-', dir=str(self.state_dir))
        try:
            with os.fdopen(fd, 'w') as stream:
                json.dump(data, stream, ensure_ascii=False)
                stream.flush(); os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.model_path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def save_model_settings(self, payload):
        if self.agent.managed_billing:
            raise ForbiddenError('当前实例使用平台托管计费模型，无需自行配置模型密钥')
        if set(payload) - {'base_url', 'model', 'api_key'}:
            raise ValueError('模型配置字段不支持')
        with self.agent.lock:
            base = validate_model_url(
                payload.get('base_url', self.agent.base),
                allow_loopback_http=not self.tenant_mode,
            )
            model = string(payload.get('model', self.agent.model), 'model', 160)
            supplied = payload.get('api_key')
            if supplied is not None and not isinstance(supplied, str):
                raise ValueError('api_key 必须为文本')
            supplied_present = bool(supplied and supplied.strip())
            if self.tenant_mode and self.agent.base and base != self.agent.base and not supplied_present:
                raise ValueError('修改模型服务地址时必须重新提供 API Key，避免将旧密钥发送至新地址')
            key = string(supplied, 'api_key', 4096) if supplied_present else self.agent.key
            if not key:
                raise ValueError('请先填写 API Key')
            if any(c in key for c in '\r\n') or not key.isascii():
                raise ValueError('API Key 必须为无换行的 ASCII 字符')
            changed = (base, model, key) != (self.agent.base, self.agent.model, self.agent.key)
            verified = self.model_verified and not changed
            self._persist_model(base, model, key, verified)
            self.agent.base, self.agent.model, self.agent.key = base, model, key
            self.agent.mode = 'model'
            if not self.tenant_mode and not self.agent.managed_billing:
                self.agent.set_saved_host_model_config(base, model, key)
            self.model_verified = verified
            if changed:
                self._model_revision += 1
            return self.model_settings()

    def test_model_settings(self):
        with self.agent.lock:
            rev = self._model_revision
            snapshot = (self.agent.base, self.agent.model, self.agent.key)
            managed = self.agent.managed_billing
            if not managed:
                self.model_verified = False

        def persist_verification(verified):
            # An environment-only probe cannot promote credentials to Tier 4.
            # Check under the commit lock in case the same settings were saved during the probe.
            if self.tenant_mode or self.agent._tier4_default_model_snapshot() is not None:
                self._persist_model(*snapshot, verified)

        try:
            self.agent.probe(config_override=snapshot)
        except ModelError:
            with self.agent.lock:
                if (not managed and self._model_revision == rev
                        and (self.agent.base, self.agent.model, self.agent.key) == snapshot
                        and all(snapshot)):
                    self.model_verified = False
                    persist_verification(False)
            raise
        with self.agent.lock:
            if (self._model_revision == rev
                    and (self.agent.base, self.agent.model, self.agent.key) == snapshot):
                self.model_verified = True
                if not managed and all(snapshot):
                    persist_verification(True)
                return {'ok': True, 'verified': True, 'model': snapshot[1]}
            return {'ok': True, 'verified': False, 'stale': True, 'model': snapshot[1]}

    def close(self):
        if getattr(self, 'downloads', None) is not None:
            self.downloads.stop()
        if getattr(self, 'proactive', None) is not None:
            self.proactive.stop_scheduler()
        if getattr(self, 'watch', None) is not None:
            self.watch.stop_worker()
        self.store.close()

    def meta_get(self, key):
        with self.store.read_connection() as conn:
            row = conn.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            return row['value'] if row else None

    def meta_set(self, key, value):
        with self.store.transaction():
            self.store.db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, value))
            if key == 'wechat_sender' and value:
                self.store.sync_legacy_wechat_connector(value)

    def issue_pair(self):
        code = str(secrets.randbelow(10 ** 10)).zfill(10)
        self.meta_set('pair', json.dumps({'hash': digest(code), 'expires': time.time() + 600, 'attempts': 0, 'used': False}))
        return code

    def pair(self, code):
        invalid = False
        token = None
        with self.store.transaction():
            state = json.loads(self.meta_get('pair') or '{}')
            if not state or state.get('used') or state.get('expires', 0) < time.time() or state.get('attempts', 0) >= 5:
                invalid = True
            else:
                state['attempts'] += 1
                if isinstance(code, str) and hmac.compare_digest(digest(code), state['hash']):
                    role_tokens = {self.admin_token, self.metrics_token, self.runner_token, self.mcp_token, self.bridge_token}
                    role_tokens.update(self._search_forbidden_tokens())
                    if self._managed_billing_cfg:
                        role_tokens.add(self._managed_billing_cfg['key'])
                    if self.tenant_mode:
                        role_tokens.add(self._wechat_bind_token_collision_guard)
                        role_tokens.add(_read_strict_role_token(self.config_dir / 'wechat_bind.token', 'wechat_bind.token'))
                    for _ in range(16):
                        token = secrets.token_urlsafe(32)
                        if token not in role_tokens and self.store.db.execute(
                            'INSERT OR IGNORE INTO devices VALUES (?,?)', (digest(token), now_iso()),
                        ).rowcount:
                            break
                    else:
                        raise RuntimeError('无法生成唯一设备令牌')
                    state['used'] = True
                else:
                    invalid = True
                self.meta_set('pair', json.dumps(state))
        if invalid:
            raise PermissionError('配对码无效、已过期或尝试次数过多，请重新生成')
        return {'token': token, 'mode': self.agent.mode, 'timezone': 'Asia/Shanghai'}

    def authenticate(self, header):
        if not header.isascii() or not header.startswith('Bearer '):
            raise PermissionError('需要配对后访问')
        token = header[7:]
        if hmac.compare_digest(token, self.admin_token):
            return 'admin'
        if self.runner_token and hmac.compare_digest(token, self.runner_token):
            return 'runner'
        if self.mcp_token and hmac.compare_digest(token, self.mcp_token):
            return 'mcp'
        if self.bridge_token and hmac.compare_digest(token, self.bridge_token):
            return 'bridge'
        with self.store.read_connection() as conn:
            if conn.execute('SELECT 1 FROM devices WHERE token_hash=?', (digest(token),)).fetchone():
                return 'device'
        raise PermissionError('访问令牌无效')

    def is_bridge_header(self, header):
        return bool(
            self.bridge_token
            and isinstance(header, str)
            and header.startswith('Bearer ')
            and header.isascii()
            and hmac.compare_digest(header[7:], self.bridge_token)
        )

    def is_runner_header(self, header):
        return bool(
            self.runner_token
            and isinstance(header, str)
            and header.startswith('Bearer ')
            and header.isascii()
            and hmac.compare_digest(header[7:], self.runner_token)
        )

    def is_mcp_header(self, header):
        return bool(
            self.mcp_token
            and isinstance(header, str)
            and header.startswith('Bearer ')
            and header.isascii()
            and hmac.compare_digest(header[7:], self.mcp_token)
        )

    def authenticate_metrics(self, header):
        if not header.startswith('Bearer '):
            raise PermissionError('需要监控访问令牌')
        token = header[7:]
        if hmac.compare_digest(token, self.admin_token):
            return 'admin'
        if self.metrics_token and hmac.compare_digest(token, self.metrics_token):
            return 'metrics'
        if self.runner_token and hmac.compare_digest(token, self.runner_token):
            return 'runner'
        if self.mcp_token and hmac.compare_digest(token, self.mcp_token):
            return 'mcp'
        with self.store.read_connection() as conn:
            if conn.execute('SELECT 1 FROM devices WHERE token_hash=?', (digest(token),)).fetchone():
                return 'device'
        raise PermissionError('访问令牌无效')

    def record_bridge_metrics(self, payload):
        snap = sanitize_snapshot(payload, default_source='bridge')
        now = time.time()
        with self._remote_metrics_lock:
            self._remote_metrics['bridge'] = {'snapshot': snap, 'last_ok_at': round(now, 3), 'stale': False}

    def _fetch_proxy_metrics(self):
        if not self.proxy_metrics:
            return None
        origin, token = self.proxy_metrics
        req = urllib.request.Request(
            origin.rstrip('/') + '/metrics',
            headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'},
        )
        with self.harnesses.client.open(req, timeout=2) as response:
            raw = response.read(262145)
        if len(raw) > 262144:
            raise ValueError('proxy metrics too large')
        return json.loads(raw)

    def refresh_remote_metrics(self, force=False):
        with self._remote_metrics_lock:
            if self._refresh_in_progress:
                return
            if not force and time.monotonic() - self._metrics_last_refresh < self._metrics_refresh_ttl:
                return
            self._refresh_in_progress = True
        try:
            self._collect_remote_metrics()
        finally:
            with self._remote_metrics_lock:
                self._metrics_last_refresh = time.monotonic()
                self._refresh_in_progress = False

    def _collect_remote_metrics(self):
        if self.harnesses is None:
            configured = ()
        else:
            try:
                configured = self.harnesses.registry()
            except HarnessError:
                configured = None
        jobs = [(target, lambda t=target: self.harnesses.fetch_metrics(t)) for target in (configured or ())]
        if self.proxy_metrics:
            jobs.append(('gemini_proxy', self._fetch_proxy_metrics))

        def _run_job(item):
            source_name, fn = item
            try:
                raw = fn()
                return source_name, sanitize_snapshot(raw, default_source=source_name), True
            except Exception:
                return source_name, None, False

        results = []
        if jobs:
            with ThreadPoolExecutor(max_workers=min(4, len(jobs))) as pool:
                results = list(pool.map(_run_job, jobs))
        now_wall = round(time.time(), 3)
        with self._remote_metrics_lock:
            for worker in self._remote_metrics.keys() & TARGETS.keys():
                if configured is None:
                    self._remote_metrics[worker]['stale'] = True
                elif worker not in configured:
                    del self._remote_metrics[worker]
            for source_name, snap, ok in results:
                prev = self._remote_metrics.get(source_name, {})
                if ok and snap is not None:
                    self._remote_metrics[source_name] = {
                        'snapshot': snap,
                        'last_ok_at': now_wall,
                        'stale': False,
                    }
                else:
                    self._remote_metrics[source_name] = {
                        'snapshot': prev.get('snapshot'),
                        'last_ok_at': prev.get('last_ok_at', 0.0),
                        'stale': True,
                    }

    def aggregated_metrics(self, refresh=True):
        if refresh:
            self.refresh_remote_metrics()
        now_wall = time.time()
        sources = {
            'backend': {
                'snapshot': self.metrics.snapshot(),
                'last_ok_at': round(now_wall, 3),
                'stale': False,
            }
        }
        with self._remote_metrics_lock:
            for source_name, meta in self._remote_metrics.items():
                entry = dict(meta)
                if source_name == 'bridge' and entry.get('last_ok_at', 0.0) > 0:
                    if (now_wall - float(entry['last_ok_at'])) > 120.0:
                        entry['stale'] = True
                sources[source_name] = entry
        return sources

    def connection(self):
        if self.im_gateway is None:
            if self.tenant_mode and not self.tenant_wechat_enabled:
                return {
                    'wechat_linked': False,
                    'last_message_at': None,
                    'primary_connector': None,
                    'connectors': [],
                }
            with self.store.read_connection():
                info = {
                    'wechat_linked': bool(self.meta_get('wechat_sender')),
                    'last_message_at': self.meta_get('wechat_last_message_at'),
                    'primary_connector': None,
                    'connectors': [],
                }
                if self.tenant_mode:
                    info['tenant_wechat_enabled'] = True
                return info
        im_info = self.im_gateway.list_connectors()
        return {
            'wechat_linked': bool(self.meta_get('wechat_sender')),
            'last_message_at': self.meta_get('wechat_last_message_at'),
            'primary_connector': im_info['primary_connector'],
            'connectors': im_info['connectors'],
        }

    def public_memories(self):
        with self.store.read_connection() as conn:
            rows = conn.execute("""
                SELECT m.id, m.text, m.kind, m.topic, m.importance, m.tags, m.access_count,
                       m.created_at, m.updated_at, s.text AS source_text,
                       CASE
                         WHEN s.channel LIKE 'wechat:%' THEN 'wechat'
                         WHEN s.channel LIKE 'im:%' THEN substr(s.channel, 4, instr(substr(s.channel, 4), ':') - 1)
                         ELSE 'assistant'
                       END AS source_channel
                FROM memories AS m LEFT JOIN messages AS s ON s.id = m.source_message_id
                WHERE m.superseded = '0'
                ORDER BY COALESCE(m.importance, 3) DESC, COALESCE(m.updated_at, m.created_at) DESC, m.rowid DESC
            """)
            out = []
            for row in rows:
                d = dict(row)
                raw_tags = d.get('tags')
                if isinstance(raw_tags, str):
                    try:
                        parsed = json.loads(raw_tags)
                        d['tags'] = parsed if isinstance(parsed, list) else []
                    except ValueError:
                        d['tags'] = []
                elif not isinstance(raw_tags, list):
                    d['tags'] = []
                try:
                    d['importance'] = int(d.get('importance') if d.get('importance') is not None else 3)
                except (TypeError, ValueError):
                    d['importance'] = 3
                try:
                    d['access_count'] = int(d.get('access_count') if d.get('access_count') is not None else 0)
                except (TypeError, ValueError):
                    d['access_count'] = 0
                out.append(d)
            return out

    def memory_state(self):
        with self.store.read_connection():
            return {'memories': self.public_memories(), 'memory_enabled': self.store.memory_enabled()}

    def state(self):
        if self.tenant_mode:
            return {
                'mode': self.agent.mode,
                'timezone': 'Asia/Shanghai',
                'tenant_mode': True,
                'harnesses_enabled': False,
                'items': [public_item(i) for i in self.store.list_items()],
                **self.memory_state(),
                'feature_dev_enabled': False,
                'feature_auto_log_check': False,
                'moa_enabled': False,
                'moa_auto_route': False,
                'deliveries': [self.public_delivery(d) for d in self.store.list_outbox()],
                'connection': self.connection(),
            }
        return {'mode': self.agent.mode, 'timezone': 'Asia/Shanghai', 'items': [public_item(i) for i in self.store.list_items()],
                **self.memory_state(), **self.store.feature_dev_config(), **self.store.moa_config(),
                'deliveries': [self.public_delivery(d) for d in self.store.list_outbox()], 'connection': self.connection()}

    @staticmethod
    def public_delivery(delivery):
        return {**{k: delivery[k] for k in ('id', 'item_id', 'scheduled_for', 'error')}, 'state': delivery['status']}

    @staticmethod
    def _validate_receive_payload(payload):
        if not isinstance(payload, dict):
            raise ValueError('消息请求必须为 JSON 对象')
        if payload.get('channel') != 'wechat':
            raise ValueError('桥接消息必须来自 wechat 通道')
        allowed = {'channel', 'sender_id', 'message_id', 'text', 'received_at',
                   'standalone_text', 'input_modality', 'standalone_voice',
                   'case_quote_verified', 'pending_file_import'}
        if set(payload) - allowed:
            raise ValueError('消息包含不支持的字段')
        sender = string(payload.get('sender_id'), 'sender_id', 200)
        message_id = string(payload.get('message_id'), 'message_id', 200)
        text = chat_text(payload.get('text'))
        standalone = payload.get('standalone_text', False)
        if type(standalone) is not bool:
            raise ValueError('standalone_text 必须为布尔值')
        modality = payload.get('input_modality', 'text')
        if modality not in ('text', 'voice'):
            raise ValueError('input_modality 仅支持 text 或 voice')
        standalone_voice = payload.get('standalone_voice', False)
        if type(standalone_voice) is not bool:
            raise ValueError('standalone_voice 必须为布尔值')
        case_quote_verified = payload.get('case_quote_verified', False)
        if type(case_quote_verified) is not bool:
            raise ValueError('case_quote_verified 必须为布尔值')
        pending_file_import = payload.get('pending_file_import', False)
        if type(pending_file_import) is not bool:
            raise ValueError('pending_file_import 必须为布尔值')
        if modality == 'voice':
            if standalone or not standalone_voice:
                raise ValueError('可执行语音消息必须声明 standalone_voice=true 且 standalone_text=false')
            if case_quote_verified:
                raise ValueError('语音消息不支持引用助手回复抓 case 标记')
        elif standalone_voice:
            raise ValueError('文字消息不能声明 standalone_voice=true')
        if standalone and case_quote_verified:
            raise ValueError('引用消息不能声明 standalone_text=true')
        return sender, message_id, text, standalone, modality, standalone_voice, case_quote_verified, pending_file_import

    def evaluate_managed_message_policy(
        self,
        *,
        text,
        sender,
        bound_sender,
        message_id,
        is_automation=False,
        standalone_text=False,
        modality='text',
        mode_snapshot=None,
        connector_id=None,
        channel=None,
    ):
        """Shared managed-billing admission & read-only command policy for WeChat and multi-IM.

        Runs BEFORE connector registration, sender binding, timestamp touch, or message ingestion.
        Returns a ready public reply dict to short-circuit with zero DB writes, or None to proceed.
        """
        if not self.agent.managed_billing:
            return None
        if mode_snapshot is None:
            mode_snapshot = self.agent.mode

        def _wrap(doc):
            out = _public_chat_result(doc, channel=channel)
            if connector_id is not None:
                out['connector_id'] = connector_id
            return out

        if is_automation:
            try:
                self.query_managed_billing_account(require_active=True)
            except ModelError as exc:
                if exc.http_status != 402:
                    raise
                return _wrap({
                    'reply': '当前账号模型额度不足或服务已暂停，暂不可执行自动对话，请联系管理员处理。',
                    'mode': mode_snapshot, 'items': [], 'replayed': False,
                })
            return None

        if bound_sender not in (None, '', sender):
            raise PermissionError(
                f'连接器 {connector_id} 已绑定其他主人身份，拒绝外部消息'
                if connector_id is not None else '该服务已绑定其他微信身份'
            )

        # Caller holds the message guard. Honor durable results before the
        # account can change status, without holding a DB lock across HTTP.
        with self.store.read_connection() as conn:
            prior = conn.execute(
                'SELECT text, result FROM messages WHERE channel=? AND external_id=?', (channel, message_id),
            ).fetchone()
        if prior is not None:
            if prior['text'] != text:
                raise ValueError('相同 message_id 不能用于不同内容')
            if prior['result'] is not None:
                self.metrics.inc('pa_agent_replays_total')
                out = _public_chat_result(json.loads(prior['result']), replayed=True)
                if connector_id is not None:
                    out['connector_id'] = connector_id
                return out

        # Read-only denials must not create a message row. Remember only the
        # command digest and static refusal so retries cannot elevate flags.
        key = (channel, message_id)
        with self._managed_denials_lock:
            denied = self._managed_denials.get(key)
        if denied is not None:
            if denied[0] != digest(text):
                raise ValueError('相同 message_id 不能用于不同内容')
            return {**_wrap(denied[1]), 'replayed': True}

        def deny_control(reply, control):
            doc = {'reply': reply, 'mode': mode_snapshot, 'items': [],
                   'control_turn': control, 'modality': modality}
            with self._managed_denials_lock:
                self._managed_denials[key] = (digest(text), doc)
                if len(self._managed_denials) > 2048:
                    self._managed_denials.popitem(last=False)
            return _wrap(doc)

        acct_cmd = managed_billing.parse_account_command(text)
        if acct_cmd is not None:
            if bound_sender != sender or not standalone_text or modality != 'text':
                return deny_control(managed_billing.UNAUTHORIZED_ACCOUNT_REPLY, 'account_status')
            if acct_cmd == 'invalid_syntax':
                return _wrap({
                    'reply': managed_billing.INVALID_ACCOUNT_SYNTAX_REPLY,
                    'mode': mode_snapshot, 'items': [], 'replayed': False,
                    'control_turn': 'account_status', 'modality': modality,
                })
            info = self.query_managed_billing_account(require_active=False)
            reply_txt = managed_billing.format_account_status_reply(
                info or {},
                tenant_id=self.tenant_id or str((info or {}).get('tenant_id') or ''),
                public_pay_url=self.public_pay_url,
            )
            return _wrap({
                'reply': reply_txt,
                'mode': mode_snapshot, 'items': [], 'replayed': False,
                'control_turn': 'account_status', 'modality': modality,
            })

        spec_pre = help_commands.parse_help_command(text)
        try:
            self.query_managed_billing_account(require_active=True)
        except ModelError as exc:
            if exc.http_status != 402:
                raise
            if spec_pre is not None:
                if bound_sender == sender and standalone_text and modality == 'text':
                    help_reply = help_commands.format_help_reply(
                        spec_pre, tenant_mode=bool(self.tenant_mode),
                        has_harnesses=bool(self.harnesses), managed_billing=True,
                    )
                else:
                    return deny_control(help_commands.UNAUTHORIZED_HELP_REPLY, 'help')
                return _wrap({
                    'reply': help_reply, 'mode': mode_snapshot, 'items': [], 'replayed': False,
                    'control_turn': 'help', 'modality': modality,
                })
            return _wrap({
                'reply': managed_billing.format_actionable_402_reply(
                    code=exc.billing_code,
                    detail=str(exc),
                    tenant_id=self.tenant_id,
                    public_pay_url=self.public_pay_url,
                ),
                'mode': mode_snapshot, 'items': [], 'replayed': False,
            })
        return None

    def receive(self, payload, *, deadline=None, progress_cb=None):
        sender, message_id, text, standalone, modality, standalone_voice, case_quote_verified, pending_file_import = (
            self._validate_receive_payload(payload)
        )
        mode_snapshot = self.agent.mode
        channel = 'wechat:' + digest(sender)
        budget_s = self.agent._turn_budget_seconds()
        now_m = time.monotonic()
        turn_deadline = min(float(deadline), now_m + budget_s) if deadline is not None else (now_m + budget_s)
        spec = help_commands.parse_help_command(text)
        if callable(progress_cb):
            try:
                progress_cb('dedup_wait')
            except Exception:
                pass
        with self.agent._message_guard((channel, message_id)):
            if self.agent.managed_billing:
                blocked = self.evaluate_managed_message_policy(
                    text=text, message_id=message_id,
                    sender=sender,
                    bound_sender=self.meta_get('wechat_sender'),
                    is_automation=False,
                    standalone_text=standalone,
                    modality=modality,
                    mode_snapshot=mode_snapshot,
                    channel=channel,
                )
                if blocked is not None:
                    return blocked
            with self.store.transaction():
                previous = self.meta_get('wechat_sender')
                if previous and previous != sender:
                    raise PermissionError('该服务已绑定其他微信身份')
                prior = self.store.db.execute(
                    'SELECT text, result FROM messages WHERE channel=? AND external_id=?',
                    (channel, message_id),
                ).fetchone()
                if prior is not None:
                    if prior['text'] != text:
                        raise ValueError('相同 message_id 不能用于不同内容')
                    if prior['result'] is not None:
                        self.metrics.inc('pa_agent_replays_total')
                        return _public_chat_result(json.loads(prior['result']), replayed=True)

                bound = previous == sender
                if spec is not None:
                    allowed = bound and standalone and modality == 'text'
                    result = self.agent.commit_help_turn(
                        channel=channel, message_id=message_id, text=text, spec=spec,
                        allowed=allowed, verified_owner=allowed, is_standalone=standalone,
                        modality=modality, mode_snapshot=mode_snapshot,
                    )
                    if prior is not None or (not bound and not standalone):
                        return result
                elif not bound and (modality == 'voice' or (self.tenant_mode and not standalone)):
                    raw, _ = self.store.ingest(channel, message_id, text)
                    result = {
                        'reply': '首次绑定请先发送一条独立文字消息（例如“你好”），绑定完成后即可直接发语音或转发内容交流。',
                        'mode': mode_snapshot, 'items': [], 'replayed': False,
                        'control_turn': 'bind_required', 'modality': modality,
                    }
                    self.store.mark_memory_turn(raw['id'])
                    self.store.finish(raw['id'], result)
                    return _public_chat_result(result)
                if not bound:
                    self.meta_set('wechat_sender', sender)
                self.meta_set('wechat_last_message_at', now_iso())
                self.store.bind_im_connector_sender('wechat', sender, touch_message=True)
                if spec is not None:
                    return result
                if not bound:
                    self.store.ingest(channel, message_id, text)

            # Hold only the message guard while a normal turn may wait on a model.
            try:
                return self.agent.chat(
                    text, message_id, channel=channel,
                    standalone_text=standalone and bound,
                    input_modality=modality,
                    standalone_voice=standalone_voice and bound,
                    case_quote_verified=case_quote_verified and bound,
                    pending_file_import=pending_file_import and bound,
                    allow_proactive_run=(standalone and modality == 'text' and bound and not pending_file_import),
                    deadline=turn_deadline,
                    progress_cb=progress_cb,
                )
            except ModelError as exc:
                if exc.kind == 'billing_exhausted' or exc.http_status == 402:
                    return _public_chat_result({
                        'reply': str(exc) if not self.agent.managed_billing else managed_billing.format_actionable_402_reply(
                            code=exc.billing_code,
                            detail=str(exc),
                            tenant_id=self.tenant_id,
                            public_pay_url=self.public_pay_url,
                        ),
                        'mode': mode_snapshot, 'items': [], 'replayed': False,
                    })
                raise

    def complete_image_turn(self, payload):
        """PA-076 admin-only Stage 2 parent-message completion for WeChat image / image+caption turns."""
        if not isinstance(payload, dict):
            raise ValueError('图片回合请求格式无效')
        if payload.get('channel') != 'wechat':
            raise ValueError('图片回合必须来自 wechat 通道')
        allowed = {'channel', 'sender_id', 'message_id', 'image_attachments',
                   'caption', 'caption_trusted', 'received_at'}
        if set(payload) - allowed:
            raise ValueError('图片回合请求包含不支持的字段')
        sender = string(payload.get('sender_id'), 'sender_id', 200)
        message_id = string(payload.get('message_id'), 'message_id', 200)
        caption = payload.get('caption', '')
        if not isinstance(caption, str) or len(caption) > 12000:
            raise ValueError('caption 必须为不超过 12000 字符的文本')
        caption = caption.strip()
        caption_trusted = payload.get('caption_trusted', False)
        if type(caption_trusted) is not bool:
            raise ValueError('caption_trusted 必须为布尔值')
        if not caption:
            caption_trusted = False
        attachments = payload.get('image_attachments')
        if not isinstance(attachments, list) or not 1 <= len(attachments) <= 8:
            raise ValueError('image_attachments 必须包含 1 到 8 个图片附件引用')
        seen_seqs = set()
        seen_ids = set()
        ordered = []
        for entry in attachments:
            if not isinstance(entry, dict) or set(entry) != {'request_id', 'seq'}:
                raise ValueError('image_attachments 项必须仅包含 request_id 与 seq')
            seq = entry['seq']
            req_id = entry['request_id']
            if type(seq) is not int or not 0 <= seq < 64 or seq in seen_seqs:
                raise ValueError('图片附件序号无效或重复')
            if not isinstance(req_id, str) or req_id in seen_ids:
                raise ValueError('图片附件标识无效或重复')
            expected_id = 'wechat-media-' + digest(message_id + '/' + str(seq))
            if req_id != expected_id:
                raise ValueError('图片附件标识与父消息序号不匹配')
            seen_seqs.add(seq)
            seen_ids.add(req_id)
            ordered.append((seq, req_id))
        ordered.sort(key=lambda pair: pair[0])
        existing_owner = self.meta_get('wechat_sender')
        if existing_owner and existing_owner != sender:
            raise PermissionError('该服务已绑定其他微信身份')
        extracted_items = []
        for seq, req_id in ordered:
            obj = self.wechat_media.get_extracted_object(req_id)
            if obj is None:
                raise ValueError('图片尚未完成阶段一结构化提取')
            extracted_items.append({'seq': seq, **obj})
        with self.store.transaction():
            previous = self.meta_get('wechat_sender')
            if previous and previous != sender:
                raise PermissionError('该服务已绑定其他微信身份')
            bound = (previous == sender)
            if bound:
                self.meta_set('wechat_last_message_at', now_iso())
                self.store.sync_legacy_wechat_connector(sender)
                self.store.bind_im_connector_sender('wechat', sender, touch_message=True)
        if not bound:
            # Unbound image never auto-binds sender or calls Stage 2 model; return persisted Stage 1 description.
            fallback = '\n\n'.join('【图片内容】\n' + item['analysis'] for item in extracted_items)[:5800]
            return {'reply': fallback, 'mode': self.agent.mode, 'items': [], 'replayed': False}
        channel = 'wechat:' + digest(sender)
        return self.agent.image_turn(
            channel=channel,
            message_id=message_id,
            extracted_items=extracted_items,
            caption=caption,
            caption_trusted=caption_trusted,
        )

    def harness_statuses(self, *, force_refresh=False):
        described = self.harnesses.describe()
        with self.agent.lock:
            default_mode = self.agent.default_mode
        configured_ids = tuple(opt['id'] for opt in described['options'] if opt['id'] != 'default' and opt['configured'])
        cache_key = (described['target'], default_mode, configured_ids)
        now_mono = time.monotonic()
        with self._status_cache_lock:
            cached = self._status_cache
            if (not force_refresh and cached is not None
                    and cached[1] == cache_key
                    and (now_mono - cached[0]) < self._status_cache_ttl):
                return copy.deepcopy(cached[2])
        probed = {}

        def _probe_one(tid):
            try:
                health = self.harnesses.request(tid, '/health', timeout=4)
                ready = health.get('ready') is True and health.get('kind') == TARGETS[tid][0]
                reason = health.get('reason', '')
                if not ready and reason not in PUBLIC_HEALTH_REASONS:
                    reason = '服务尚未就绪'
                return tid, {'ready': ready, 'reason': reason or ('已就绪' if ready else '服务尚未就绪'),
                             'provider': str(health.get('provider') or '')}
            except HarnessError as exc:
                return tid, {'ready': False, 'reason': str(exc), 'provider': ''}

        if configured_ids:
            with ThreadPoolExecutor(max_workers=min(4, len(configured_ids))) as pool:
                for tid, info in pool.map(_probe_one, configured_ids):
                    probed[tid] = info
        statuses = []
        for option in described['options']:
            row = {'id': option['id'], 'label': option['label'], 'configured': option['configured']}
            if option['id'] == 'default':
                row.update(ready=True, reason='默认规则／模型可用', provider=default_mode)
            elif not option['configured']:
                row.update(ready=False, reason='尚未在服务端配置', provider='')
            else:
                row.update(probed[option['id']])
            statuses.append(row)
        result = {'target': described['target'], 'statuses': statuses}
        with self._status_cache_lock:
            self._status_cache = (time.monotonic(), cache_key, result)
        return copy.deepcopy(result)

    def item_detail(self, item_id):
        mode = self.agent.mode
        with self.store.read_connection() as conn:
            item = self.store.get_item(item_id)
            history, sources, seen = [], [], set()
            for event in item['history']:
                source = conn.execute('SELECT text,created_at FROM messages WHERE id=?', (event['source_message_id'],)).fetchone()
                history.append({'id': event['id'], 'text': event['text'], 'at': event['created_at'], 'source_text': source['text']})
                if event['source_message_id'] not in seen:
                    sources.append({'text': source['text'], 'at': source['created_at']}); seen.add(event['source_message_id'])
            deliveries = [self.public_delivery(d) for d in self.store.item_deliveries(item_id)]
            return {'item': public_item(item), 'history': history, 'sources': sources,
                    'deliveries': deliveries, 'mode': mode, 'connection': self.connection()}

    def create_item(self, payload):
        allowed = {'title', 'kind', 'next_action', 'due_at', 'next_followup', 'status', 'facts'}
        if not isinstance(payload, dict) or not payload or set(payload) - allowed:
            raise ValueError('新建事项字段不支持')
        title = string(payload.get('title'), '标题', 160)
        kind = payload.get('kind', 'task')
        status = payload.get('status', 'open')
        if status not in {'open', 'waiting'}:
            raise ValueError('新建事项状态仅支持 open 或 waiting')
        next_action = string(payload.get('next_action', ''), '下一步', 1000, True)
        due_at = iso(payload.get('due_at')) if payload.get('due_at') is not None else None
        next_followup = iso(payload.get('next_followup')) if payload.get('next_followup') is not None else None
        facts = strings(payload.get('facts', []), '事实')
        source_text = '用户在管理面板新建事项：' + title
        with self.store.transaction():
            raw, _ = self.store.ingest('dashboard', uid(), source_text)
            item = self.store.create_item(
                raw['id'], title, type=kind, facts=facts or [title], suggestions=[],
                next_action=next_action, status=status, due_at=due_at, next_followup=next_followup,
            )
            return {'item': public_item(item)}

    def edit_item(self, item_id, payload):
        allowed = {'title', 'status', 'next_followup', 'progress', 'next_action', 'due_at'}
        if not payload or set(payload) - allowed:
            raise ValueError('事项更新字段不支持')
        data = dict(payload)
        progress = data.pop('progress', None)
        if progress is None:
            labels = {'title': '标题', 'status': '状态', 'next_followup': '跟进时间', 'next_action': '下一步', 'due_at': '截止时间'}
            progress = '用户在事项页修改：' + '；'.join(labels[k] + '=' + str(v) for k, v in data.items())
        string(progress, 'progress', 4000)
        with self.store.transaction():
            self.store.get_item(item_id)
            raw, _ = self.store.ingest('dashboard', uid(), progress)
            item = self.store.update_item(item_id, raw['id'], progress, **data)
            return {'item': public_item(item)}

    def add_memory(self, payload):
        if not isinstance(payload, dict) or not {'text'} <= set(payload) or set(payload) - {'text', 'topic'}:
            raise ValueError('请只提交要记住的内容')
        text = string(payload.get('text'), '记忆内容', 2000)
        topic = payload.get('topic')
        if topic is not None and (not isinstance(topic, str) or topic not in personal.VALID_TOPICS):
            raise ValueError('记忆分类不支持')
        if personal.contains_secret(text):
            raise ValueError('请避免把密码、密钥或敏感号码保存为长期记忆')
        with self.store.transaction():
            raw, _ = self.store.ingest('dashboard', uid(), '用户在记忆页添加：' + text)
            self.store.mark_memory_turn(raw['id'])
            self.store.add_memory(raw['id'], text, kind='explicit', topic=topic)
            return self.memory_state()

    def reminders(self):
        now_stamp = iso(self.agent.now().isoformat())
        items = self.store.list_items()
        by_id = {item['id']: item for item in items}
        active = [item for item in items if item['status'] in {'open', 'waiting'} and item['next_followup']]
        overdue = sorted([public_item(i) for i in active if i['next_followup'] <= now_stamp],
                         key=lambda x: x['next_followup'])
        upcoming = sorted([public_item(i) for i in active if i['next_followup'] > now_stamp],
                          key=lambda x: x['next_followup'])
        deliveries = self.store.list_outbox()
        alerts, seen_items = [], set()
        for d in deliveries:
            item = by_id.get(d['item_id'])
            if (d['status'] in {'failed', 'blocked', 'uncertain'} and item
                    and item['status'] in {'open', 'waiting'} and d['item_id'] not in seen_items):
                seen_items.add(d['item_id'])
                alerts.append({**self.public_delivery(d), 'item_title': item['title'], 'next_followup': item['next_followup']})
        recent = []
        for d in deliveries[:20]:
            item = by_id.get(d['item_id'])
            recent.append({**self.public_delivery(d), 'item_title': item['title'] if item else '已删除事项', 'kind': 'item'})
        routines = self.store.list_routines()
        routine_map = {r['id']: r for r in routines}
        for rd in self.store.list_routine_deliveries()[:15]:
            rt = routine_map.get(rd['routine_id'])
            recent.append({'id': rd['id'], 'item_id': rd['routine_id'], 'item_title': rt['title'] if rt else '例行提醒',
                           'scheduled_for': rd['scheduled_for'], 'state': rd['status'], 'error': rd['error'], 'kind': 'routine'})
        recent.sort(key=lambda x: str(x['scheduled_for']), reverse=True)
        return {'overdue': overdue, 'upcoming': upcoming, 'alerts': alerts, 'recent_deliveries': recent[:25],
                'routines': routines, 'connection': self.connection(), 'mode': self.agent.mode}

    def create_routine(self, payload):
        allowed = {'kind', 'title', 'schedule', 'time_hm', 'weekday', 'day_of_month', 'enabled'}
        if not isinstance(payload, dict) or not payload or set(payload) - allowed:
            raise ValueError('例行提醒字段不支持')
        kind = payload.get('kind', 'reminder')
        title = string(payload.get('title'), '标题', 160)
        schedule = payload.get('schedule', 'daily')
        time_hm = payload.get('time_hm', '')
        weekday = payload.get('weekday')
        day_of_month = payload.get('day_of_month')
        enabled = payload.get('enabled', True)
        if type(enabled) is not bool:
            raise ValueError('enabled 必须为布尔值')
        with self.store.transaction():
            raw, _ = self.store.ingest('dashboard', uid(), f'用户在管理面板新建例行提醒：{title}')
            routine = self.store.create_routine(
                raw['id'], kind, title, schedule, time_hm,
                weekday=weekday, day_of_month=day_of_month, enabled=enabled,
            )
            return {'routine': routine}

    def edit_routine(self, routine_id, payload):
        allowed = {'title', 'schedule', 'time_hm', 'weekday', 'day_of_month', 'enabled'}
        if not isinstance(payload, dict) or not payload or set(payload) - allowed:
            raise ValueError('例行提醒更新字段不支持')
        if 'enabled' in payload and type(payload['enabled']) is not bool:
            raise ValueError('enabled 必须为布尔值')
        routine = self.store.update_routine(
            routine_id,
            title=payload.get('title', UNSET),
            schedule=payload.get('schedule', UNSET),
            time_hm=payload.get('time_hm', UNSET),
            weekday=payload.get('weekday', UNSET),
            day_of_month=payload.get('day_of_month', UNSET),
            enabled=payload.get('enabled', UNSET),
        )
        return {'routine': routine}

    def enqueue_payment_review_notification(self, payload):
        if set(payload) != {'source_type', 'source_id', 'text'}:
            raise ValueError('仅支持 source_type、source_id、text 字段')
        if not isinstance(payload['source_type'], str) or payload['source_type'].strip() != 'payment_review':
            raise ValueError('不支持的通知来源类型')
        source_id = string(payload['source_id'], 'source_id', 80)
        if not re.fullmatch(r'PA[0-9]{14}[0-9A-F]{10,16}', source_id):
            raise ValueError('source_id 格式无效')
        raw_text = payload['text']
        if not isinstance(raw_text, str) or '\x00' in raw_text:
            raise ValueError('通知正文无效')
        text = string(raw_text, '通知正文', 1600)
        dedupe_key = f'payment_review:{source_id}'
        with self.store.transaction():
            if not (self.meta_get('wechat_sender') or '').strip():
                return 409, {'error': {'code': 'wechat_unlinked', 'message': '尚未绑定微信接收者'}}
            existing = self.store.db.execute(
                'SELECT id, source_type, source_id, text, status FROM system_notifications WHERE dedupe_key=?',
                (dedupe_key,),
            ).fetchone()
            if existing is None:
                notification = self.store.enqueue_system_notification(
                    'payment_review', source_id, text, dedupe_key=dedupe_key,
                )
            else:
                if (existing['source_type'], existing['source_id'], existing['text']) != ('payment_review', source_id, text):
                    return 409, {'error': {'code': 'dedupe_conflict', 'message': '通知去重键与已有记录内容不一致'}}
                notification = existing
            return 200, {'ok': True, 'replayed': existing is not None,
                         'notification_id': notification['id'], 'status': notification['status']}

    def _watch_push_capability(self):
        """Report live push-channel capability for Watch alerts across host multi-IM and tenant WeChat modes."""
        if self.tenant_mode:
            bound = bool(self.tenant_wechat_enabled and (self.meta_get('wechat_sender') or '').strip())
            return {
                'mode': 'tenant',
                'has_push': bound,
                'primary_connector': 'wechat' if bound else '',
                'primary_platform': 'wechat' if bound else '',
                'push_count': 1 if bound else 0,
            }
        if self.im_gateway is not None:
            return self.im_gateway.watch_push_capability()
        bound = bool((self.meta_get('wechat_sender') or '').strip())
        return {
            'mode': 'host',
            'has_push': bound,
            'primary_connector': 'wechat' if bound else '',
            'primary_platform': 'wechat' if bound else '',
            'push_count': 1 if bound else 0,
        }

    def outbox(self):
        """Legacy WeChat outbox: delegates to IMGateway for owner; uses single-WeChat store path in tenant mode."""
        if self.im_gateway is not None:
            batch = self.im_gateway.outbox(connector_id='wechat')
            return {'items': batch['items']}
        if self.agent.managed_billing:
            try:
                self.query_managed_billing_account(require_active=True)
            except ModelError:
                self.metrics.set_gauge('pa_reminders_due_lag_seconds', 0)
                return {'items': []}
        self.store.queue_due()
        sender = self.meta_get('wechat_sender')
        if not sender:
            if not self.tenant_mode:
                with self.store.transaction():
                    sender = self.meta_get('wechat_sender')
                    if not sender:
                        for delivery in self.store.list_outbox('queued') + self.store.list_system_notifications('queued'):
                            self.store.mark_delivery(delivery['id'], 'blocked', '尚未绑定微信接收者')
                        for delivery in self.store.list_routine_deliveries('queued'):
                            try:
                                rt = self.store.get_routine(delivery['routine_id'])
                            except KeyError:
                                continue
                            if self.store.routine_delivery_slot_eligible(delivery, rt, conn=self.store.db):
                                self.store.mark_delivery(delivery['id'], 'blocked', '尚未绑定微信接收者')
            if not sender:
                self.metrics.set_gauge('pa_reminders_due_lag_seconds', 0)
                return {'items': []}
        queued = self.store.list_outbox('queued')
        routine_queued = self.store.list_routine_deliveries('queued')
        sys_queued = self.store.list_system_notifications('queued')
        result = []
        reminder_times = []
        for delivery in queued:
            try:
                detail = self.outbox_item(delivery['id'])
            except KeyError:
                continue
            if detail['active']:
                detail.pop('active')
                detail['item_id'] = delivery['item_id']
                result.append(detail)
                reminder_times.append(detail['scheduled_for'])
        for delivery in routine_queued:
            try:
                detail = self.outbox_item(delivery['id'])
            except KeyError:
                continue
            if detail['active']:
                detail.pop('active')
                detail['routine_id'] = delivery['routine_id']
                result.append(detail)
                reminder_times.append(detail['scheduled_for'])
        for delivery in sys_queued:
            try:
                detail = self.outbox_item(delivery['id'])
            except KeyError:
                continue
            if detail['active']:
                detail.pop('active')
                detail['source_type'] = delivery['source_type']
                detail['source_id'] = delivery['source_id']
                result.append(detail)
        for pdel in self.store.list_proactive_deliveries_for_outbox(now=self.agent.now()):
            result.append({
                'id': pdel['id'],
                'text': pdel['text'],
                'recipient_id': sender,
                'authorized': True,
                'scheduled_for': pdel.get('reserved_at') or pdel['created_at'],
                'source_type': 'proactive_action',
                'source_id': pdel['action_id'],
            })
        self.metrics.set_gauge('pa_reminders_due_lag_seconds', reminder_due_lag(reminder_times))
        return {'items': result}

    def outbox_item(self, delivery_id):
        if self.im_gateway is not None:
            return self.im_gateway.outbox_item(delivery_id, connector_id='wechat')
        if self.agent.managed_billing:
            try:
                self.query_managed_billing_account(require_active=True)
            except ModelError:
                return {
                    'id': str(delivery_id),
                    'retryable': True,
                    'active': False,
                    'text': '',
                    'recipient_id': '',
                    'authorized': False,
                    'scheduled_for': '',
                }
        if isinstance(delivery_id, str) and delivery_id.startswith('proact-'):
            sender = self.meta_get('wechat_sender')
            auth = self.store.authorize_proactive_delivery(delivery_id, now=self.agent.now(), reserve=bool(sender))
            if auth is None:
                raise KeyError('发送记录不存在')
            pdel = auth['delivery']
            active = bool(sender and auth['active'])
            return {
                'id': pdel['id'],
                'active': active,
                'text': pdel['text'] if active else '',
                'recipient_id': sender if active else '',
                'authorized': active,
                'scheduled_for': pdel.get('reserved_at') or pdel['created_at'],
                'source_type': 'proactive_action',
                'source_id': pdel['action_id'],
            }
        with self.store.read_connection() as conn:
            row = conn.execute('SELECT * FROM outbox WHERE id=?', (delivery_id,)).fetchone()
            if row is not None:
                item = self.store.get_item(row['item_id'])
                sender = self.meta_get('wechat_sender')
                active = bool(sender and row['status'] == 'queued' and item['status'] in {'open', 'waiting'} and item['next_followup'] == row['scheduled_for'])
                return {'id': row['id'], 'active': active, 'text': row['text'], 'recipient_id': sender,
                        'authorized': active, 'scheduled_for': row['scheduled_for']}
            rrow = conn.execute('SELECT * FROM routine_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if rrow is not None:
                routine = self.store.get_routine(rrow['routine_id'])
                sender = self.meta_get('wechat_sender')
                active = bool(
                    sender and rrow['status'] == 'queued' and routine['enabled']
                    and self.store.routine_delivery_slot_eligible(rrow, routine, conn=conn)
                )
                return {'id': rrow['id'], 'active': active, 'text': rrow['text'] if active else '',
                        'recipient_id': sender if active else '',
                        'authorized': active, 'scheduled_for': rrow['scheduled_for']}
            srow = conn.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone()
            if srow is None:
                raise KeyError('发送记录不存在')
            sender = self.meta_get('wechat_sender')
            active = bool(sender and srow['status'] == 'queued')
            return {'id': srow['id'], 'active': active, 'text': srow['text'], 'recipient_id': sender,
                    'authorized': active, 'scheduled_for': srow['scheduled_for']}

    def mark_wechat_delivery(self, delivery_id, state, error=None, *, attempt_id=None):
        if self.im_gateway is None:
            self.store.mark_delivery(delivery_id, state, error)
            return
        payload = {'state': state, 'connector_id': 'wechat'}
        if error is not None:
            payload['error'] = error
        if attempt_id:
            payload['attempt_id'] = attempt_id
        self.im_gateway.ack_outbox(delivery_id, payload)


def _header_values(headers, name):
    if hasattr(headers, 'get_all'):
        return list(headers.get_all(name) or [])
    if isinstance(headers, dict):
        low = name.lower()
        values = []
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == low and value is not None:
                if isinstance(value, (list, tuple)):
                    values.extend(value)
                else:
                    values.append(value)
        return values
    val = headers.get(name) if headers is not None else None
    return [val] if val is not None else []


def _single_header(headers, name, default=None, *, error=ValueError):
    values = _header_values(headers, name)
    if len(values) > 1:
        raise error(f'不允许重复的 {name} 请求头')
    return values[0] if values else default


class Handler(BaseHTTPRequestHandler):
    server_version = 'PersonalAgent/0.4'
    timeout = 15

    def _is_loopback_peer(self):
        addr = getattr(self, 'client_address', None)
        return isinstance(addr, tuple) and bool(addr) and addr[0] in ('127.0.0.1', '::1')

    def _resolve_client_ip_and_loopback(self, app):
        addr = getattr(self, 'client_address', None)
        peer_ip = str(addr[0]) if (isinstance(addr, tuple) and addr) else ''
        is_loop = peer_ip in ('127.0.0.1', '::1')
        trusted_nets = getattr(app, '_trusted_proxy_nets', ())
        if peer_ip and trusted_nets:
            try:
                peer_obj = ipaddress.ip_address(peer_ip)
            except ValueError:
                peer_obj = None
            if peer_obj is not None and any(peer_obj in net for net in trusted_nets):
                hdr_vals = self.headers.get_all('X-PA-Client-IP') or []
                if len(hdr_vals) == 1:
                    raw_ip = str(hdr_vals[0]).strip()
                    try:
                        ipaddress.ip_address(raw_ip)
                        return raw_ip, False
                    except ValueError:
                        pass
        return peer_ip or 'unknown', is_loop

    def parse_request(self):
        if not super().parse_request():
            return False
        auth_headers = _header_values(self.headers, 'Authorization')
        if len(auth_headers) > 1:
            self.json_response(401, {'error': {'code': 'unauthorized', 'message': '不允许重复的 Authorization 请求头'}})
            return False
        auth_header = auth_headers[0] if auth_headers else ''
        # Unknown verbs never enter dispatch. Enforce the tenant/runner/mcp/bridge boundary before
        # BaseHTTPRequestHandler selects a do_* method (or returns its HTML 501).
        raw_path = self.requestline.split()[1].partition('?')[0]
        is_loopback = self._is_loopback_peer()
        if self.server.app.tenant_mode:
            if not is_tenant_route_allowed(
                self.command, raw_path,
                wechat_enabled=self.server.app.tenant_wechat_enabled,
                is_loopback=is_loopback,
            ):
                self.json_response(403, {'error': {'code': 'forbidden', 'message': '当前租户环境未开放该接口'}})
                return False
            if self.server.app.is_bridge_header(auth_header):
                if not is_loopback or not is_tenant_bridge_route(self.command, raw_path):
                    self.json_response(403, {'error': {'code': 'forbidden', 'message': 'bridge 令牌仅允许从本机访问租户微信桥接接口'}})
                    return False
                if self.command == 'POST' and raw_path in ('/api/wechat/media', '/api/wechat/image-turn'):
                    self.json_response(501, {'error': {'code': 'unsupported', 'message': '当前隔离租户暂未开放图片/语音分析，请发文字或文档'}})
                    return False
        if self.command not in ('GET', 'POST', 'DELETE'):
            if raw_path == OWNER_NOTIFICATION_PATH:
                # Apply the same role and peer checks before the default 501 for unknown verbs.
                self.dispatch()
                return False
            if self.server.app.is_runner_header(auth_header):
                self.json_response(403, {'error': {'code': 'forbidden', 'message': 'runner 令牌无权使用该方法'}})
                return False
            if self.server.app.is_mcp_header(auth_header):
                self.json_response(403, {'error': {'code': 'forbidden', 'message': 'mcp 令牌无权使用该方法'}})
                return False
        return True

    def log_message(self, format, *args):
        # Do not log paths containing IDs, Authorization headers, messages, or pairing codes.
        pass

    def raw_response(self, status, headers, data):
        if getattr(self, '_response_started', False):
            return
        self._response_started = True
        self._last_status = status
        payload = data or b''
        self.send_response(status)
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        if self.command != 'HEAD' and payload:
            self.wfile.write(payload)

    def raw_body(self, limit):
        if _header_values(self.headers, 'Transfer-Encoding'):
            raise ValueError('不支持分块请求')
        size = _single_header(self.headers, 'Content-Length', '0')
        if not size.isascii() or not size.isdecimal():
            raise ValueError('请求长度无效')
        length = int(size)
        if length > limit:
            raise OverflowError(f'请求体超过 {limit} 字节上限')
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError('请求体不完整')
        return raw

    def json_response(self, status, value):
        if getattr(self, '_response_started', False):
            return
        self._response_started = True
        self._last_status = status
        data = json.dumps(value, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def _map_sse_error(self, exc):
        if isinstance(exc, ForbiddenError):
            return {'status': 403, 'error': {'code': 'forbidden', 'message': str(exc)}}
        if isinstance(exc, PermissionError):
            return {'status': 401, 'error': {'code': 'unauthorized', 'message': str(exc)}}
        if isinstance(exc, KeyError):
            return {'status': 404, 'error': {'code': 'not_found', 'message': str(exc).strip("'")}}
        if isinstance(exc, OverflowError):
            return {'status': 413, 'error': {'code': 'too_large', 'message': str(exc)}}
        if isinstance(exc, ModelError):
            self.server.app.metrics.inc('pa_model_errors_total', {
                'stage': exc.stage, 'kind': exc.kind, 'status': exc.upstream_status,
            })
            err = {
                'code': 'model_error', 'message': str(exc),
                'stage': exc.stage, 'kind': exc.kind, 'upstream_status': exc.upstream_status,
                'failover_state': exc.failover_state,
            }
            if exc.retry_after_seconds is not None:
                err['retry_after_seconds'] = exc.retry_after_seconds
            if exc.billing_code:
                err['billing_code'] = exc.billing_code
            if exc.kind == 'billing_exhausted' or exc.http_status == 402:
                status_out = 402
            elif exc.http_status == 429:
                status_out = 429
            elif exc.http_status == 503:
                status_out = 503
            else:
                status_out = 502
            return {'status': status_out, 'error': err}
        if isinstance(exc, HarnessError):
            err = {
                'code': 'harness_error', 'message': str(exc),
                'stage': exc.stage, 'kind': exc.kind, 'upstream_status': exc.upstream_status,
            }
            if exc.retry_after_seconds is not None:
                err['retry_after_seconds'] = exc.retry_after_seconds
            return {'status': 400, 'error': err}
        if isinstance(exc, (ValueError, TypeError)):
            return {'status': 400, 'error': {'code': 'invalid_request', 'message': str(exc)}}
        return {'status': 500, 'error': {'code': 'internal_error', 'message': '服务处理失败，请稍后重试'}}

    def _run_foreground_turn(self, app, run_fn, *, thread_name='pa-chat-sse'):
        """Enforce shared non-blocking long-turn admission and optional host-only SSE streaming."""
        slots = getattr(self.server, 'long_turn_slots', None)
        if slots is not None and not slots.acquire(blocking=False):
            app.metrics.inc('pa_http_conn_rejected_total')
            self.raw_response(
                429,
                {'Content-Type': 'application/json; charset=utf-8', 'Retry-After': '5'},
                json.dumps({
                    'error': {
                        'code': 'server_busy',
                        'message': '当前处理中的对话请求已达上限，请稍后重试',
                        'stage': 'backend',
                        'kind': 'server_busy',
                        'retry_after_seconds': 5,
                    }
                }, ensure_ascii=False).encode('utf-8'),
            )
            return True, None
        release_slot = (lambda: slots.release()) if slots is not None else None
        wants_sse = (not app.tenant_mode) and accepts_sse(self.headers.get('Accept'))
        if wants_sse:
            def _worker(progress_cb):
                res = run_fn(progress_cb)
                return ('result', res)

            self._response_started = True
            self._last_status = 200
            hb = getattr(self.server, 'sse_heartbeat_interval', DEFAULT_HEARTBEAT_SECONDS)
            outcome = stream_sse_response(
                self,
                _worker,
                heartbeat_interval=hb,
                initial_stage='queued',
                extra_headers={'X-Content-Type-Options': 'nosniff'},
                error_mapper=self._map_sse_error,
                on_complete=release_slot,
                thread_name=thread_name,
            )
            if outcome.get('disconnected'):
                self._last_status = 499
            return True, None
        try:
            return False, run_fn(None)
        finally:
            if release_slot is not None:
                release_slot()

    def body(self, limit=MAX_BODY):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('请求长度无效')
        if length < 0 or length > limit:
            raise OverflowError('上传请求超过24 MiB' if limit == MAX_UPLOAD_BODY else '请求超过64 KiB')
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('不支持分块请求')
        try:
            value = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
        except (ValueError, UnicodeDecodeError):
            raise ValueError('请求必须为 JSON')
        if not isinstance(value, dict):
            raise ValueError('请求必须为 JSON 对象')
        return value

    def static(self, path):
        allowed = {'/': ('index.html', 'text/html'), '/app.js': ('app.js', 'application/javascript'), '/app.css': ('app.css', 'text/css'), '/inbox.js': ('inbox.js', 'application/javascript'), '/memory.js': ('memory.js', 'application/javascript')}
        if path not in allowed:
            return False
        name, mime = allowed[path]
        target = Path(__file__).resolve().parent.parent / 'web' / name
        if not target.is_file():
            self.json_response(404, {'error': {'code': 'not_found', 'message': '本机预览文件尚未安装'}})
            return True
        data = target.read_bytes()
        self._last_status = 200
        self.send_response(200)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
        self.end_headers(); self.wfile.write(data)
        return True

    def _extract_runner_lease(self, payload=None, *, query=None):
        if query and 'claim_token' in query:
            raise ValueError('租约令牌不得通过 URL 查询参数传递，请使用 X-Runner-Lease 请求头')
        hdr = (self.headers.get('X-Runner-Lease') or '').strip()
        body_tok = ''
        if isinstance(payload, dict) and payload.get('claim_token') is not None:
            if not isinstance(payload['claim_token'], str):
                raise ValueError('claim_token 必须为字符串')
            body_tok = payload['claim_token'].strip()
        if hdr and body_tok and not hmac.compare_digest(hdr, body_tok):
            raise ForbiddenError('请求头 X-Runner-Lease 与请求体 claim_token 不一致')
        return hdr or body_tok or None

    def handle_route(self):
        app = self.server.app
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query = parse_qs(parsed_url.query)
        auth_headers = self.headers.get_all('Authorization') or []
        if len(auth_headers) > 1:
            raise PermissionError('不允许重复的 Authorization 请求头')
        auth_header = auth_headers[0] if auth_headers else ''
        raw_path = self.requestline.split()[1].partition('?')[0]
        if app.is_runner_header(auth_header):
            # BaseHTTPRequestHandler collapses leading slashes and urlparse strips path params.
            # Validate the raw request target BEFORE reading body or touching DB.
            runner_ok = (
                (self.command == 'GET' and raw_path in ('/health', '/api/settings/feature-dev'))
                or (self.command == 'GET' and re.fullmatch(
                    r'/api/(?:feature-runner/jobs/F|moa-runner/jobs/M)-[0-9]{3,}', raw_path,
                ))
                or (self.command == 'POST' and raw_path in (
                    '/api/feature-runner/claim', '/api/feature-runner/recover',
                    '/api/feature-runner/diag/claim', '/api/moa-runner/claim', '/api/moa-runner/recover',
                ))
                or (self.command == 'POST' and re.fullmatch(
                    r'/api/(?:feature-runner/jobs/F-[0-9]{3,}/update|moa-runner/jobs/M-[0-9]{3,}/update'
                    r'|feature-runner/diag/diag-[a-f0-9]{12}/finish)', raw_path,
                ))
            )
            if not runner_ok:
                raise ForbiddenError('runner 令牌无权访问该接口')
        if app.is_mcp_header(auth_header):
            mcp_ok = (
                (self.command in ('GET', 'POST', 'DELETE') and raw_path == '/api/v1/mcp')
                or (self.command == 'GET' and raw_path == '/api/v1/grokbot/models')
                or (self.command == 'POST' and raw_path == '/api/v1/grokbot/chat/completions')
            )
            if not mcp_ok:
                raise ForbiddenError('mcp 令牌无权访问该接口')
        client_ip, is_loopback_internal = self._resolve_client_ip_and_loopback(app)
        if self.command == 'GET' and path == '/health':
            if app.tenant_mode and not is_loopback_internal:
                self.json_response(200, {'ok': True}); return
            self.json_response(200, app.health()); return
        if self.command == 'GET' and self.static(path):
            return
        if self.command == 'POST' and path == '/api/pair':
            ok_rl, retry_after = app.check_pair_rate_limit(client_ip, is_loopback=is_loopback_internal)
            if not ok_rl:
                raw_rl = json.dumps(
                    {'error': {'code': 'rate_limit_exceeded', 'message': '配对尝试过于频繁，请稍后再试'}},
                    ensure_ascii=False,
                ).encode('utf-8')
                self.raw_response(
                    429,
                    {
                        'Content-Type': 'application/json; charset=utf-8',
                        'Retry-After': str(retry_after),
                        'Cache-Control': 'no-store',
                    },
                    raw_rl,
                )
                return
            payload = self.body()
            self.json_response(200, app.pair(payload.get('code'))); return
        role = app.authenticate(auth_header)

        # Scoped external MCP & GrokBot custom-backend endpoints (explicit activation + strict RBAC)
        if path in ('/api/v1/mcp', '/api/v1/grokbot/models', '/api/v1/grokbot/chat/completions'):
            if not app.external_integration_enabled():
                self.json_response(404, {'error': {'code': 'not_found', 'message': '外部 MCP / GrokBot 接入尚未启用'}}); return
            if role == 'admin' and not app.mcp_policy.allow_admin_access:
                raise ForbiddenError('管理员访问外部 MCP / GrokBot 接口需显式开启 allow_admin_access')
            if role not in ('mcp', 'admin'):
                raise ForbiddenError('当前令牌无权访问外部 MCP / GrokBot 接口')
            if raw_path != path:
                raise ForbiddenError('请求路径不规范')
            origin = _single_header(self.headers, 'Origin', error=ForbiddenError)
            if not app.mcp_policy.origin_allowed(origin):
                raise ForbiddenError('Origin 未在允许列表中')
            content_type = _single_header(self.headers, 'Content-Type', '')
            hop_header = _single_header(self.headers, 'X-OPA-Hop', '0')
            if not re.fullmatch(r'[0-9]+', hop_header):
                raise ValueError('X-OPA-Hop 必须为非负整数')
            hop = int(hop_header)
            principal_fp = digest(auth_header[7:])[:32]
            if path == '/api/v1/mcp':
                if self.command in ('GET', 'DELETE'):
                    self.raw_response(
                        405,
                        {'Allow': 'POST', 'Content-Type': 'application/json; charset=utf-8'},
                        json.dumps({'error': {'code': 'method_not_allowed', 'message': 'MCP 端点仅支持 POST'}}, ensure_ascii=False).encode('utf-8'),
                    )
                    return
                if self.command != 'POST':
                    raise ForbiddenError('MCP 端点仅支持 POST')
                st, hdrs, raw_out = app.mcp_server.handle_http(
                    self.raw_body(MAX_MCP_BODY),
                    content_type=content_type,
                    accept=', '.join(_header_values(self.headers, 'Accept')),
                    origin=origin,
                    principal_id=f'{role}-{principal_fp}',
                    hop=hop,
                )
                self.raw_response(st, hdrs, raw_out)
                return
            if not app.mcp_policy.has_grant('chat'):
                self.raw_response(*openai_error(
                    403, 'Caller credential does not grant chat access', err_type='permission_error', code='forbidden',
                ))
                return
            if path == '/api/v1/grokbot/models':
                if self.command != 'GET':
                    self.raw_response(
                        405,
                        {'Allow': 'GET', 'Content-Type': 'application/json; charset=utf-8'},
                        json.dumps({'error': {'message': 'Method not allowed', 'type': 'invalid_request_error', 'code': 'method_not_allowed'}}).encode('utf-8'),
                    )
                    return
                st, hdrs, raw_out = app.grokbot_compat.list_models()
                self.raw_response(st, hdrs, raw_out)
                return
            if self.command != 'POST':
                self.raw_response(
                    405,
                    {'Allow': 'POST', 'Content-Type': 'application/json; charset=utf-8'},
                    json.dumps({'error': {'message': 'Method not allowed', 'type': 'invalid_request_error', 'code': 'method_not_allowed'}}).encode('utf-8'),
                )
                return
            idempotency_key = _single_header(self.headers, 'Idempotency-Key')
            st, hdrs, raw_out = app.grokbot_compat.chat_completions(
                self.raw_body(MAX_COMPAT_BODY),
                content_type=content_type,
                principal_fp=principal_fp,
                idempotency_key=idempotency_key,
                hop=hop,
            )
            self.raw_response(st, hdrs, raw_out)
            return

        if role == 'mcp':
            raise ForbiddenError('mcp 令牌无权访问该接口')
        im_readonly = (
            self.command == 'GET'
            and (
                path in (
                    '/api/v1/im/schema', '/api/v1/im/connectors', '/api/v1/im/routing',
                    '/api/v1/im/moa/settings', '/api/v1/im/moa/jobs',
                    '/api/v1/im/proactive/settings', '/api/v1/im/proactive/state',
                    '/api/v1/im/watch/state', '/api/v1/im/watch/digest',
                )
                or (path.startswith('/api/v1/im/moa/jobs/') and path.count('/') == 6)
            )
        )
        is_loopback = self._is_loopback_peer()
        wechat_bridge_route = (
            path in ('/api/messages', '/api/wechat/media', '/api/wechat/image-turn', '/api/outbox')
            or path.startswith('/api/outbox/')
        )
        if role == 'bridge':
            if not (app.tenant_mode and app.tenant_wechat_enabled and is_loopback and is_tenant_bridge_route(self.command, path)):
                self.json_response(403, {'error': {'code': 'forbidden', 'message': 'bridge 令牌无权访问该接口'}}); return
        if app.tenant_mode and wechat_bridge_route:
            if not (app.tenant_wechat_enabled and is_loopback and role == 'bridge'):
                self.json_response(403, {'error': {'code': 'forbidden', 'message': '租户微信桥接接口仅允许本机隔离 bridge 令牌访问'}}); return
            if self.command == 'POST' and path in ('/api/wechat/media', '/api/wechat/image-turn'):
                self.json_response(501, {'error': {'code': 'unsupported', 'message': '当前隔离租户暂未开放图片/语音分析，请发文字或文档'}}); return
        runner_route = (
            path.startswith('/api/feature-runner/')
            or path.startswith('/api/moa-runner/')
        )
        coordinator_route = path.startswith('/api/feature-coordinator/')
        if path.startswith('/api/admin/'):
            if app.tenant_mode or role != 'admin' or not is_loopback or raw_path != path:
                self.json_response(403, {'error': {'code': 'forbidden', 'message': '该接口仅允许主实例本机回环管理员访问'}}); return
        admin_only_route = (
            (wechat_bridge_route and not app.tenant_mode)
            or path in ('/api/proactive/run', '/api/watch/bootstrap', '/api/watch/run')
            or (self.command == 'POST' and path == '/api/watch/topics')
            or (self.command in ('POST', 'DELETE') and path.startswith('/api/watch/topics/'))
            or coordinator_route
            or (path.startswith('/api/v1/im/') and not im_readonly)
        )
        if admin_only_route and role != 'admin':
            self.json_response(403, {'error': {'code': 'forbidden', 'message': '该接口仅允许管理员或桥接服务访问'}}); return
        if runner_route and role not in ('admin', 'runner'):
            self.json_response(403, {'error': {'code': 'forbidden', 'message': '该接口仅允许运行器或管理员访问'}}); return
        if role == 'runner' and not (runner_route or (self.command == 'GET' and path == '/api/settings/feature-dev')):
            self.json_response(403, {'error': {'code': 'forbidden', 'message': 'runner 令牌无权访问该接口'}}); return
        # Unified managed-billing gate for ALL non-read tenant business routes BEFORE body parse or DB writes.
        if app.tenant_mode and app.agent.managed_billing and managed_billing.is_tenant_billing_guarded_route(self.command, path):
            app.query_managed_billing_account(require_active=True)
        parts = path.strip('/').split('/')
        if self.command == 'POST' and path == '/api/inbox':
            allow_bridge_ctx = (
                bool(app.tenant_wechat_enabled and is_loopback and role == 'bridge')
                if app.tenant_mode
                else (role == 'admin')
            )
            result = app.inbox.upload(self.body(MAX_UPLOAD_BODY), role=role, allow_bridge_context=allow_bridge_ctx)
        elif self.command == 'GET' and path == '/api/inbox':
            result = app.inbox.list()
        elif self.command == 'GET' and path == '/api/downloads':
            qs = parse_qs(urlparse(self.path).query)
            raw_lim = (qs.get('limit') or ['20'])[0]
            if not str(raw_lim).isdecimal():
                raise ValueError('limit 必须为正整数')
            active_only = ((qs.get('active') or ['0'])[0] in ('1', 'true', 'yes'))
            ch_filter = (qs.get('channel') or [None])[0]
            if role != 'admin':
                if ch_filter is not None and ch_filter != 'debug':
                    raise ForbiddenError('当前令牌仅允许查看调试会话的下载任务')
                ch_filter = 'debug'
            result = {
                'enabled': app.downloads.enabled,
                'items': app.downloads.public_list(
                    channel=ch_filter, limit=int(raw_lim), active_only=active_only,
                ),
                'max_active': app.downloads.max_active,
                'ddl_seconds': app.downloads.ddl_seconds,
            }
        elif self.command == 'GET' and len(parts) == 3 and parts[:2] == ['api', 'downloads']:
            job_doc = dict(app.downloads.get(parts[2], channel=('debug' if role != 'admin' else None)))
            job_doc.pop('part_relpath', None)
            job_doc.pop('request_key', None)
            result = {'job': job_doc}
        elif self.command == 'GET' and len(parts) == 3 and parts[:2] == ['api', 'inbox']:
            result = {'entry': app.inbox.get(parts[2])}
        elif self.command == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'inbox'] and parts[3] == 'analyze':
            if self.body():
                raise ValueError('分析请求不需要额外内容')
            result = app.inbox.analyze(parts[2])
        elif self.command == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'inbox'] and parts[3] == 'convert':
            result = app.inbox.convert(parts[2], self.body())
        elif self.command == 'GET' and path == '/api/harnesses':
            result = app.harnesses.describe()
        elif self.command == 'GET' and path == '/api/harnesses/status':
            result = app.harness_statuses()
        elif self.command == 'POST' and path == '/api/harnesses':
            result = app.select_harness(self.body())
        elif self.command == 'GET' and path == '/api/reminders':
            result = app.reminders()
        elif self.command == 'GET' and path == '/api/routines':
            result = {'routines': app.store.list_routines()}
        elif self.command == 'POST' and path == '/api/routines':
            result = app.create_routine(self.body())
        elif len(parts) == 3 and parts[:2] == ['api', 'routines'] and self.command == 'POST':
            result = app.edit_routine(parts[2], self.body())
        elif len(parts) == 3 and parts[:2] == ['api', 'routines'] and self.command == 'DELETE':
            app.store.delete_routine(parts[2])
            result = {'ok': True}
        elif self.command == 'GET' and path == '/api/feedback':
            result = {'items': app.store.list_feedback()}
        elif len(parts) == 3 and parts[:2] == ['api', 'feedback'] and self.command == 'GET':
            result = {'feedback': app.store.get_feedback(parts[2])}
        elif self.command == 'POST' and path == '/api/feedback':
            payload = self.body()
            if set(payload) != {'note'}:
                raise ValueError('反馈只接受 note 字段')
            note = string(payload.get('note'), '反馈内容', 500)
            if personal.SECRET.search(note):
                raise ValueError('请避免在反馈中包含密码、密钥、邮箱或个人号码')
            with app.store.transaction():
                raw, _ = app.store.ingest('dashboard', uid(), '用户在面板提交自进化反馈：' + note)
                app.store.mark_memory_turn(raw['id'])
                fb = app.store.add_feedback(raw['id'], note, harness=app.harnesses.active)
                result = {'feedback': fb}
        elif len(parts) == 3 and parts[:2] == ['api', 'feedback'] and self.command == 'DELETE':
            app.store.delete_feedback(parts[2])
            result = {'ok': True}
        elif self.command == 'GET' and path == '/api/settings/model':
            result = app.model_settings()
        elif self.command == 'POST' and path == '/api/settings/model':
            result = app.save_model_settings(self.body())
        elif self.command == 'POST' and path == '/api/settings/model/test':
            if self.body():
                raise ValueError('连接测试不需要发送任何用户数据')
            result = app.test_model_settings()
        elif self.command == 'GET' and path == '/api/state':
            result = app.state()
        elif self.command == 'GET' and path == '/api/chat/history':
            result = {'messages': [{'role': m['role'], 'text': m['text'], 'at': m['created_at']} for m in app.store.history()]}
        elif self.command == 'POST' and path == '/api/chat':
            payload = self.body()
            if set(payload) - {'message_id', 'text', 'item_id'}:
                raise ValueError('聊天请求字段不支持')
            raw_text = payload.get('text')
            if isinstance(raw_text, str) and personal.X_CREDENTIAL_PASTE.search(raw_text):
                result = {
                    'reply': '检测到消息包含疑似 X 登录凭据（auth_token / ct0），已在写入前拦截且未保存。请勿在聊天框粘贴 Cookie 或登录凭据，并建议尽快在 X 退出重登。',
                    'mode': app.agent.mode, 'items': [], 'replayed': False, 'history_visible': False,
                }
            else:
                checked_text = chat_text(raw_text)
                checked_mid = string(payload.get('message_id'), 'message_id', 200)
                item_id = payload.get('item_id')
                if item_id is not None:
                    item_id = string(item_id, 'item_id', 200)
                turn_deadline = time.monotonic() + app.agent._turn_budget_seconds()
                handled, result = self._run_foreground_turn(
                    app,
                    lambda progress_cb: app.agent.chat(
                        checked_text, checked_mid, item_id=item_id,
                        allow_proactive_run=(role == 'admin'),
                        deadline=turn_deadline,
                        progress_cb=progress_cb,
                    ),
                    thread_name='pa-chat-sse',
                )
                if handled:
                    return
        elif self.command == 'POST' and path == '/api/messages':
            payload = self.body()
            raw_text = payload.get('text')
            if isinstance(raw_text, str) and personal.X_CREDENTIAL_PASTE.search(raw_text):
                result = {
                    'reply': '检测到消息包含疑似 X 登录凭据（auth_token / ct0），已在写入前拦截且未保存。请勿在聊天框粘贴 Cookie 或登录凭据，并建议尽快在 X 退出重登。',
                    'mode': app.agent.mode, 'items': [], 'replayed': False,
                }
            else:
                app._validate_receive_payload(payload)
                turn_deadline = time.monotonic() + app.agent._turn_budget_seconds()
                handled, result = self._run_foreground_turn(
                    app,
                    lambda progress_cb: app.receive(
                        payload, deadline=turn_deadline, progress_cb=progress_cb,
                    ),
                    thread_name='pa-messages-sse',
                )
                if handled:
                    return
        elif self.command == 'POST' and path == '/api/wechat/media':
            result = app.wechat_media.analyze(self.body(MAX_MEDIA_BODY))
        elif self.command == 'POST' and path == '/api/wechat/image-turn':
            result = app.complete_image_turn(self.body())
        elif self.command == 'POST' and path == '/api/items':
            result = app.create_item(self.body())
        elif len(parts) == 3 and parts[:2] == ['api', 'items'] and self.command in {'GET', 'POST'}:
            result = app.item_detail(parts[2]) if self.command == 'GET' else app.edit_item(parts[2], self.body())
        elif self.command == 'GET' and path == '/api/memories':
            result = app.memory_state()
        elif self.command == 'POST' and path == '/api/memories':
            result = app.add_memory(self.body())
        elif self.command == 'POST' and path == '/api/settings/memory':
            payload = self.body()
            if set(payload) != {'enabled'} or not isinstance(payload['enabled'], bool):
                raise ValueError('请指定是否启用记忆')
            app.store.set_memory_enabled(payload['enabled'])
            result = app.memory_state()
        elif self.command == 'POST' and len(parts) == 3 and parts[:2] == ['api', 'memories']:
            payload = self.body()
            if set(payload) != {'text'}:
                raise ValueError('请只提交修正后的记忆内容')
            app.store.update_memory(parts[2], string(payload['text'], '记忆内容', 2000))
            result = {'ok': True}
        elif self.command == 'DELETE' and len(parts) == 3 and parts[:2] == ['api', 'memories']:
            app.store.delete_memory(parts[2])
            result = {'ok': True}
        elif self.command == 'GET' and path == '/api/settings/feature-dev':
            result = app.store.feature_dev_config()
        elif self.command == 'POST' and path == '/api/settings/feature-dev':
            payload = self.body()
            allowed_cfg = {'enabled', 'auto_log_check'}
            if not payload or set(payload) - allowed_cfg:
                raise ValueError('请指定要修改的开发者高级配置（enabled 或 auto_log_check）')
            if 'enabled' in payload:
                app.store.set_feature_dev_enabled(payload['enabled'])
            if 'auto_log_check' in payload:
                app.store.set_feature_auto_log_check(payload['auto_log_check'])
            result = app.store.feature_dev_config()
        elif self.command == 'GET' and path == '/api/feature-jobs':
            result = {
                **app.store.feature_dev_config(),
                'latest_diag': app.store.latest_diag_request(),
                'jobs': app.store.list_feature_jobs(),
            }
        elif self.command == 'GET' and len(parts) == 3 and parts[:2] == ['api', 'feature-jobs']:
            result = {'job': app.store.get_feature_job(parts[2])}
        elif self.command == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'feature-jobs'] and parts[3] == 'deploy':
            if not app.store.feature_dev_enabled():
                raise ValueError('开发者高级功能已关闭，请先开启后再确认上线')
            job, state = app.store.request_deploy_feature_job(parts[2])
            result = {'job': job, 'state': state}
        elif self.command == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'feature-jobs'] and parts[3] == 'cancel':
            job, state = app.store.request_cancel_feature_job(parts[2])
            result = {'job': job, 'state': state}
        elif self.command == 'POST' and path == '/api/feature-diag/request':
            payload = self.body()
            if set(payload) - {'job_id'}:
                raise ValueError('日志巡检请求仅支持 job_id 字段')
            diag, reused = app.store.create_diag_request(payload.get('job_id') or '')
            result = {'diag': diag, 'reused': reused}
        elif self.command == 'POST' and path == '/api/feature-runner/claim':
            result = {'job': app.store.claim_next_feature_job(caller_role=role)}
        elif self.command == 'POST' and path == '/api/feature-runner/diag/claim':
            result = {'diag': app.store.claim_next_diag_request()}
        elif self.command == 'POST' and len(parts) == 5 and parts[:3] == ['api', 'feature-runner', 'diag'] and parts[4] == 'finish':
            payload = self.body()
            if set(payload) - {'result_text', 'notify_wechat', 'claim_token'}:
                raise ValueError('日志巡检结果字段不支持')
            lease = self._extract_runner_lease(payload, query=query)
            try:
                diag = app.store.finish_diag_request(
                    parts[3], payload.get('result_text'),
                    notify_wechat=payload.get('notify_wechat', True),
                    caller_role=role,
                    claim_token=lease,
                )
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'diag': diag}
        elif self.command == 'POST' and path == '/api/feature-runner/recover':
            payload = self.body()
            reason = payload.get('reason') if isinstance(payload, dict) else None
            inc_deploy = (role == 'admin')
            recovered = (
                app.store.recover_stale_feature_jobs(reason, include_deploying=inc_deploy, caller_role=role)
                if isinstance(reason, str) and reason.strip()
                else app.store.recover_stale_feature_jobs(include_deploying=inc_deploy, caller_role=role)
            )
            diag_recovered = app.store.recover_stale_diag_requests(caller_role=role)
            result = {'recovered': recovered, 'diag_recovered': diag_recovered}
        elif self.command == 'GET' and len(parts) == 4 and parts[:3] == ['api', 'feature-runner', 'jobs']:
            lease = self._extract_runner_lease(query=query)
            if role == 'runner':
                try:
                    result = {'job': app.store.get_feature_job_for_runner(parts[3], lease)}
                except PermissionError as exc:
                    raise ForbiddenError(str(exc)) from None
            else:
                result = {'job': app.store.get_feature_job(parts[3])}
        elif self.command == 'POST' and len(parts) == 5 and parts[:3] == ['api', 'feature-runner', 'jobs'] and parts[4] == 'update':
            payload = self.body()
            allowed_keys = {
                'status', 'stage', 'branch_name', 'base_sha', 'head_sha',
                'pr_number', 'pr_url', 'summary', 'changed_files', 'diff_stat',
                'regression_summary', 'deploy_result', 'error', 'diagnostic_log',
                'notify_text', 'notify_key', 'claim_token',
            }
            if set(payload) - allowed_keys:
                raise ValueError('迭代任务更新字段不支持')
            lease = self._extract_runner_lease(payload, query=query)
            try:
                job = app.store.update_feature_job(
                    parts[3],
                    status=payload.get('status', UNSET),
                    stage=payload.get('stage', UNSET),
                    branch_name=payload.get('branch_name', UNSET),
                    base_sha=payload.get('base_sha', UNSET),
                    head_sha=payload.get('head_sha', UNSET),
                    pr_number=payload.get('pr_number', UNSET),
                    pr_url=payload.get('pr_url', UNSET),
                    summary=payload.get('summary', UNSET),
                    changed_files=payload.get('changed_files', UNSET),
                    diff_stat=payload.get('diff_stat', UNSET),
                    regression_summary=payload.get('regression_summary', UNSET),
                    deploy_result=payload.get('deploy_result', UNSET),
                    error=payload.get('error', UNSET),
                    diagnostic_log=payload.get('diagnostic_log', UNSET),
                    notify_text=payload.get('notify_text'),
                    notify_key=payload.get('notify_key'),
                    caller_role=role,
                    claim_token=lease,
                )
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'job': job}
        elif self.command == 'POST' and path in (
                '/api/feature-coordinator/prepare-deploy', '/api/feature-coordinator/redeem-deploy'):
            payload = self.body()
            prepare_only = path.endswith('/prepare-deploy')
            allowed = {'job_id', 'expected_pr', 'expected_head_sha'}
            if not prepare_only:
                allowed.update(('pending_grant_id', 'resume_grant_id'))
            if 'job_id' not in payload or set(payload) - allowed:
                raise ValueError('兑现上线授权缺少任务编号或含非法字段')
            try:
                job = app.store.redeem_feature_deploy_grant(**payload, prepare_only=prepare_only)
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'job': job}
        elif self.command == 'POST' and path == '/api/feature-coordinator/finalize-deploy':
            payload = self.body()
            allowed_fin = {'job_id', 'deploy_grant_id', 'status', 'merge_sha', 'deploy_result', 'error', 'diagnostic_log'}
            if not payload or set(payload) - allowed_fin or not {'job_id', 'deploy_grant_id', 'status'}.issubset(payload):
                raise ValueError('提交部署终态缺少必填字段或含非法字段')
            try:
                job = app.store.finalize_feature_deploy(
                    payload['job_id'],
                    deploy_grant_id=payload['deploy_grant_id'],
                    status=payload['status'],
                    merge_sha=payload.get('merge_sha', ''),
                    deploy_result=payload.get('deploy_result', ''),
                    error=payload.get('error', ''),
                    diagnostic_log=payload.get('diagnostic_log', ''),
                )
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'job': job}
        elif self.command == 'GET' and path in ('/api/settings/moa', '/api/v1/im/moa/settings'):
            result = app.store.moa_config()
        elif self.command == 'POST' and path in ('/api/settings/moa', '/api/v1/im/moa/settings'):
            payload = self.body()
            allowed_moa_cfg = {'enabled', 'auto_route', 'mode', 'engine'}
            if not payload or set(payload) - allowed_moa_cfg:
                raise ValueError('请指定要修改的 MOA 配置（enabled、auto_route、mode 或 engine）')
            result = app.store.update_moa_config(
                enabled=payload['enabled'] if 'enabled' in payload else UNSET,
                auto_route=payload['auto_route'] if 'auto_route' in payload else UNSET,
                mode=payload['mode'] if 'mode' in payload else UNSET,
                engine=payload['engine'] if 'engine' in payload else UNSET,
            )
        elif self.command == 'GET' and path in ('/api/moa-jobs', '/api/v1/im/moa/jobs'):
            result = {
                **app.store.moa_config(),
                'jobs': app.store.list_moa_jobs(),
            }
        elif self.command == 'GET' and (
            (len(parts) == 3 and parts[:2] == ['api', 'moa-jobs'])
            or (len(parts) == 6 and parts[:5] == ['api', 'v1', 'im', 'moa', 'jobs'])
        ):
            jid = parts[2] if len(parts) == 3 else parts[5]
            result = {'job': app.store.get_moa_job(jid)}
        elif self.command == 'POST' and (
            (len(parts) == 4 and parts[:2] == ['api', 'moa-jobs'] and parts[3] == 'cancel')
            or (len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'moa', 'jobs'] and parts[6] == 'cancel')
        ):
            jid = parts[2] if len(parts) == 4 else parts[5]
            job, state = app.store.request_cancel_moa_job(jid)
            result = {'job': job, 'state': state}
        elif self.command == 'POST' and path == '/api/moa-runner/claim':
            result = {'job': app.store.claim_next_moa_job()}
        elif self.command == 'POST' and path == '/api/moa-runner/recover':
            payload = self.body()
            reason = payload.get('reason') if isinstance(payload, dict) else None
            min_age = 360 if payload.get('stale_only') is True else None
            recovered = (
                app.store.recover_stale_moa_jobs(reason, caller_role=role, min_age_seconds=min_age)
                if isinstance(reason, str) and reason.strip()
                else app.store.recover_stale_moa_jobs(caller_role=role, min_age_seconds=min_age)
            )
            result = {'recovered': recovered}
        elif self.command == 'GET' and len(parts) == 4 and parts[:3] == ['api', 'moa-runner', 'jobs']:
            lease = self._extract_runner_lease(query=query)
            if role == 'runner':
                try:
                    result = {'job': app.store.get_moa_job_for_runner(parts[3], lease)}
                except PermissionError as exc:
                    raise ForbiddenError(str(exc)) from None
            else:
                result = {'job': app.store.get_moa_job(parts[3])}
        elif self.command == 'POST' and len(parts) == 5 and parts[:3] == ['api', 'moa-runner', 'jobs'] and parts[4] == 'update':
            payload = self.body()
            allowed_keys = {
                'status', 'stage', 'fast_reply', 'delegated_agents',
                'final_reply', 'duration_seconds', 'error',
                'notify_text', 'notify_key', 'record_history', 'claim_token',
            }
            if set(payload) - allowed_keys:
                raise ValueError('MOA 任务更新字段不支持')
            lease = self._extract_runner_lease(payload, query=query)
            try:
                job = app.store.update_moa_job(
                    parts[3],
                    status=payload.get('status', UNSET),
                    stage=payload.get('stage', UNSET),
                    fast_reply=payload.get('fast_reply', UNSET),
                    delegated_agents=payload.get('delegated_agents', UNSET),
                    final_reply=payload.get('final_reply', UNSET),
                    duration_seconds=payload.get('duration_seconds', UNSET),
                    error=payload.get('error', UNSET),
                    notify_text=payload.get('notify_text'),
                    notify_key=payload.get('notify_key'),
                    record_history=bool(payload.get('record_history', False)),
                    claim_token=lease,
                    caller_role=role,
                )
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'job': job}
        elif self.command == 'GET' and path in ('/api/settings/proactive', '/api/v1/im/proactive/settings'):
            result = app.store.proactive_config()
        elif self.command == 'POST' and path in ('/api/settings/proactive', '/api/v1/im/proactive/settings'):
            payload = self.body()
            allowed_pro_cfg = {'level', 'memory_mode', 'max_l2_per_day', 'quiet_hours', 'interval_minutes'}
            if not payload or set(payload) - allowed_pro_cfg:
                raise ValueError('请指定要修改的主动配置（level、memory_mode、max_l2_per_day、quiet_hours 或 interval_minutes）')
            result = app.store.update_proactive_config(
                level=payload.get('level', UNSET),
                memory_mode=payload.get('memory_mode', UNSET),
                max_l2_per_day=payload.get('max_l2_per_day', UNSET),
                quiet_hours=payload.get('quiet_hours', UNSET),
                interval_minutes=payload.get('interval_minutes', UNSET),
            )
        elif self.command == 'GET' and path in ('/api/proactive/state', '/api/v1/im/proactive/state'):
            result = app.store.proactive_state(
                now=app.agent.now(),
                scheduler_active=app.proactive.scheduler_running(),
            )
        elif self.command == 'POST' and (
            (len(parts) == 5 and parts[:3] == ['api', 'proactive', 'actions'] and parts[4] == 'confirm')
            or (len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'proactive', 'actions'] and parts[6] == 'confirm')
        ):
            if self.body():
                raise ValueError('确认请求不需要额外字段')
            aid = parts[3] if len(parts) == 5 else parts[5]
            if role != 'admin' and app.store.get_proactive_action(aid)['kind'] == 'watch_suggest':
                self.json_response(403, {'error': {'code': 'forbidden', 'message': '开启盯盘仅允许管理员确认'}})
                return
            result = app.store.confirm_proactive_action(aid, now_iso=app.agent.utc_now_iso())
        elif self.command == 'POST' and (
            (len(parts) == 5 and parts[:3] == ['api', 'proactive', 'actions'] and parts[4] == 'dismiss')
            or (len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'proactive', 'actions'] and parts[6] == 'dismiss')
        ):
            if self.body():
                raise ValueError('忽略请求不需要额外字段')
            aid = parts[3] if len(parts) == 5 else parts[5]
            result = app.store.dismiss_proactive_action(aid, now_iso=app.agent.utc_now_iso())
        elif self.command == 'POST' and (
            path in ('/api/proactive/undo', '/api/v1/im/proactive/undo')
            or (len(parts) == 5 and parts[:3] == ['api', 'proactive', 'actions'] and parts[4] == 'undo')
            or (len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'proactive', 'actions'] and parts[6] == 'undo')
        ):
            payload = self.body()
            if set(payload) - {'action_id', 'idempotency_key'}:
                raise ValueError('撤销请求仅支持 action_id 与 idempotency_key 字段')
            aid_val = payload.get('action_id')
            if parts[-3] == 'actions':
                path_aid = unquote(parts[-2])
                if 'action_id' in payload and (
                    normalize_action_id(string(aid_val, 'action_id', 40)) != normalize_action_id(path_aid)
                ):
                    raise ValueError('路径与请求体中的 action_id 不一致')
                aid_val = path_aid
            result = app.store.undo_proactive_memory(
                action_id=string(aid_val, 'action_id', 40) if aid_val is not None else None,
                idempotency_key=string(payload['idempotency_key'], 'idempotency_key', 120)
                if 'idempotency_key' in payload else None,
                now_iso=app.agent.utc_now_iso(),
            )
        elif self.command == 'POST' and path in ('/api/proactive/run', '/api/v1/im/proactive/run'):
            payload = self.body()
            if set(payload) - {'force'}:
                raise ValueError('运行请求仅支持可选布尔字段 force')
            force = payload.get('force', True)
            if type(force) is not bool:
                raise ValueError('force 必须为布尔值')
            result = app.proactive.run_cycle(trigger='http', force_ignore_interval=force)
        elif self.command == 'GET' and path in ('/api/watch/state', '/api/v1/im/watch/state'):
            result = app.store.watch_state(
                now=app.agent.now(),
                editorial_available=app.watch.editorial_available(),
            )
        elif self.command == 'GET' and path in ('/api/watch/digest', '/api/v1/im/watch/digest'):
            topic_q = (query.get('topic') or [''])[0]
            try:
                lim = int((query.get('limit') or ['10'])[0])
            except ValueError:
                raise ValueError('limit 必须为整数')
            result = {'events': app.store.list_watch_digest_events(topic_query=topic_q, limit=lim)}
        elif self.command == 'POST' and path in ('/api/watch/topics', '/api/v1/im/watch/topics'):
            payload = self.body()
            if not payload or set(payload) - {'spec', 'query', 'topic'}:
                raise ValueError('添加盯盘仅支持 spec、query 或 topic 字段')
            raw_spec = payload.get('spec') or payload.get('topic') or payload.get('query') or ''
            result = app.store.add_watch_topic(raw_spec, auth_origin='explicit', now_iso=app.agent.utc_now_iso())
        elif self.command == 'POST' and (
            (len(parts) >= 5 and parts[:3] == ['api', 'watch', 'topics'] and parts[-1] in ('mute', 'unmute'))
            or (len(parts) >= 7 and parts[:5] == ['api', 'v1', 'im', 'watch', 'topics'] and parts[-1] in ('mute', 'unmute'))
        ):
            op = parts[-1]
            target = unquote('/'.join(parts[3:-1] if parts[1] == 'watch' else parts[5:-1]))
            payload = self.body()
            if op == 'mute':
                if set(payload) - {'days'}:
                    raise ValueError('静默请求仅支持可选整数字段 days')
                days = payload.get('days', 7)
                if type(days) is not int or not 1 <= days <= 365:
                    raise ValueError('days 必须为 1 到 365 的整数')
                result = app.store.mute_watch_topic(target, days=days, now=app.agent.now())
            else:
                if payload:
                    raise ValueError('解除静默请求不需要额外字段')
                result = app.store.unmute_watch_topic(target, now_iso=app.agent.utc_now_iso())
        elif self.command == 'DELETE' and (
            (len(parts) >= 4 and parts[:3] == ['api', 'watch', 'topics'])
            or (len(parts) >= 6 and parts[:5] == ['api', 'v1', 'im', 'watch', 'topics'])
        ):
            target = unquote('/'.join(parts[3:] if parts[1] == 'watch' else parts[5:]))
            result = app.store.remove_watch_topic(target, now_iso=app.agent.utc_now_iso())
        elif self.command == 'POST' and path in (
            '/api/watch/bootstrap', '/api/watch/run', '/api/v1/im/watch/bootstrap', '/api/v1/im/watch/run',
        ):
            mode = parts[-1]
            payload = self.body()
            fields = {'sync', 'topic_key', 'max_sources'}
            if mode == 'run':
                fields.add('force')
            if set(payload) - fields:
                raise ValueError('盯盘同步仅支持 ' + '、'.join(sorted(fields)))
            sync = payload.get('sync', False)
            force = payload.get('force', True)
            if type(sync) is not bool or type(force) is not bool:
                raise ValueError('sync 与 force 必须为布尔值')
            tkey = payload.get('topic_key')
            if tkey is not None and (not isinstance(tkey, str) or not tkey.strip() or len(tkey) > MAX_WATCH_TARGET_CHARS):
                raise ValueError('topic_key 格式无效')
            max_src = payload.get('max_sources')
            upper_bound = 40 if mode == 'bootstrap' else 24
            if max_src is not None and (type(max_src) is not int or not 1 <= max_src <= upper_bound):
                raise ValueError(f'max_sources 必须为 1 到 {upper_bound} 的整数')
            options = dict(mode=mode, trigger='http', topic_key=tkey, force_ignore_interval=force, max_sources=max_src)
            if sync:
                result = app.watch.run_cycle(**options)
            else:
                self.json_response(202, app.watch.enqueue_run(**options))
                return
        elif self.command == 'GET' and path == '/api/outbox':
            result = app.outbox()
        elif self.command == 'GET' and len(parts) == 3 and parts[:2] == ['api', 'outbox']:
            result = app.outbox_item(parts[2])
        elif self.command == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'outbox'] and parts[3] == 'result':
            payload = self.body()
            if set(payload) - {'state', 'error', 'attempt_id'}:
                raise ValueError('发送结果字段不支持')
            app.mark_wechat_delivery(
                parts[2], payload.get('state'), payload.get('error'),
                attempt_id=payload.get('attempt_id'),
            )
            result = {'ok': True}
        elif self.command == 'GET' and path == '/api/v1/im/schema':
            result = app.im_gateway.schema()
        elif self.command == 'POST' and path == '/api/v1/im/connectors/register':
            result = app.im_gateway.register_connector(self.body())
        elif self.command == 'GET' and path == '/api/v1/im/connectors':
            result = app.im_gateway.list_connectors()
        elif self.command == 'DELETE' and len(parts) == 5 and parts[:4] == ['api', 'v1', 'im', 'connectors']:
            result = app.im_gateway.delete_connector(parts[4])
        elif self.command == 'POST' and len(parts) == 6 and parts[:4] == ['api', 'v1', 'im', 'connectors'] and parts[5] == 'push':
            result = app.im_gateway.push_webhook_outbox(parts[4])
        elif self.command == 'GET' and path == '/api/v1/im/routing':
            result = app.im_gateway.routing_status()
        elif self.command == 'POST' and path == '/api/v1/im/routing':
            result = app.im_gateway.set_routing(self.body())
        elif self.command == 'POST' and path == '/api/v1/im/messages':
            payload = self.body()
            connector_id, *_ = app.im_gateway.validate_receive_message_payload(payload)
            if personal.X_CREDENTIAL_PASTE.search(payload['text']):
                result = {
                    'reply': '检测到消息包含疑似 X 登录凭据（auth_token / ct0），已在写入前拦截且未保存。请勿在聊天框粘贴 Cookie 或登录凭据，并建议尽快在 X 退出重登。',
                    'mode': app.agent.mode, 'items': [], 'replayed': False, 'connector_id': connector_id,
                }
            else:
                turn_deadline = time.monotonic() + app.agent._turn_budget_seconds()
                handled, result = self._run_foreground_turn(
                    app,
                    lambda progress_cb: app.im_gateway.receive_message(
                        payload, deadline=turn_deadline, progress_cb=progress_cb,
                    ),
                    thread_name='pa-im-messages-sse',
                )
                if handled:
                    return
        elif self.command == 'POST' and path == '/api/v1/im/media':
            result = app.im_gateway.analyze_media(self.body(MAX_MEDIA_BODY))
        elif self.command == 'POST' and path == '/api/v1/im/image-turn':
            result = app.im_gateway.complete_image_turn(self.body())
        elif self.command == 'POST' and path == '/api/v1/im/files':
            result = app.im_gateway.upload_file(self.body(MAX_UPLOAD_BODY), role=role)
        elif self.command == 'GET' and path == '/api/v1/im/outbox':
            cid_param = (query.get('connector_id') or [''])[0].strip() or None
            result = app.im_gateway.outbox(connector_id=cid_param)
        elif self.command == 'GET' and len(parts) == 5 and parts[:4] == ['api', 'v1', 'im', 'outbox']:
            cid_param = (query.get('connector_id') or [''])[0].strip() or None
            result = app.im_gateway.outbox_item(parts[4], connector_id=cid_param)
        elif self.command == 'POST' and len(parts) == 6 and parts[:4] == ['api', 'v1', 'im', 'outbox'] and parts[5] == 'ack':
            result = app.im_gateway.ack_outbox(parts[4], self.body())
        elif path == '/api/admin/rsi/status' and self.command == 'GET':
            result = app.store.rsi_status()
        elif path == '/api/admin/rsi/revisions' and self.command == 'GET':
            qs = parse_qs(urlparse(self.path).query)
            raw_lim = (qs.get('limit') or ['20'])[0]
            if not str(raw_lim).isdecimal() or int(raw_lim) <= 0:
                raise ValueError('limit 必须为正整数')
            result = {'revisions': app.store.list_rsi_revisions(limit=int(raw_lim))}
        elif path == '/api/admin/rsi/cases' and self.command == 'GET':
            qs = parse_qs(urlparse(self.path).query)
            raw_lim = (qs.get('limit') or ['20'])[0]
            if not str(raw_lim).isdecimal() or int(raw_lim) <= 0:
                raise ValueError('limit 必须为正整数')
            fmt = (qs.get('format') or ['json'])[0].strip().lower()
            if fmt not in ('json', 'jsonl'):
                raise ValueError('format 仅支持 json 或 jsonl')
            if fmt == 'jsonl':
                body = app.store.export_rsi_synthetic_cases_jsonl(limit=int(raw_lim)).encode('utf-8')
                self.raw_response(
                    200,
                    {'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store'},
                    body,
                )
                return
            result = {'cases': app.store.list_rsi_synthetic_cases(limit=int(raw_lim))}
        elif path == '/api/admin/rsi/run' and self.command == 'POST':
            payload = self.body()
            if set(payload) - {'force'}:
                raise ValueError('RSI 运行参数仅支持 force（布尔值）')
            force_flag = payload.get('force', True)
            if not isinstance(force_flag, bool):
                raise ValueError('force 必须是布尔值')
            if getattr(app, 'rsi', None) is None:
                raise ForbiddenError('当前实例未启用宿主机 RSI 引擎')
            result = app.rsi.run_cycle(trigger='admin_api', force=force_flag)
        elif path == '/api/admin/rsi/apply' and self.command == 'POST':
            payload = self.body()
            if set(payload) - {'revision_id'}:
                raise ValueError('RSI 应用参数仅支持 revision_id')
            revision_id = payload.get('revision_id')
            if revision_id is not None and not isinstance(revision_id, str):
                raise ValueError('revision_id 必须是字符串或 null')
            try:
                rev = app.store.apply_rsi_revision(revision_id)
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'revision': rev}
        elif path == '/api/admin/rsi/rollback' and self.command == 'POST':
            payload = self.body()
            if set(payload) - {'target'}:
                raise ValueError('RSI 回滚参数仅支持 target')
            target = payload.get('target')
            if target is not None and not isinstance(target, str):
                raise ValueError('target 必须是字符串或 null')
            try:
                rb = app.store.rollback_rsi_revision(target)
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = rb
        elif path == '/api/admin/rsi/config' and self.command == 'POST':
            payload = self.body()
            if not payload or set(payload) - {'mode', 'auto_escalate_l3'}:
                raise ValueError('RSI 配置仅支持 mode 与 auto_escalate_l3 字段')
            try:
                cfg = app.store.update_rsi_config(
                    mode=payload.get('mode'),
                    auto_escalate_l3=payload.get('auto_escalate_l3'),
                )
            except PermissionError as exc:
                raise ForbiddenError(str(exc)) from None
            result = {'config': cfg}
        elif path == OWNER_NOTIFICATION_PATH:
            if self.command != 'POST':
                self.raw_response(405, {'Allow': 'POST', 'Content-Type': 'application/json; charset=utf-8'},
                                  b'{"error":{"code":"method_not_allowed","message":"POST required"}}')
                return
            status, result = app.enqueue_payment_review_notification(self.body(8192))
            self.json_response(status, result)
            return
        else:
            self.json_response(404, {'error': {'code': 'not_found', 'message': '接口不存在'}}); return
        self.json_response(200, result)

    def dispatch(self):
        t0 = time.monotonic()
        self._last_status = 500
        route = normalize_route(urlparse(self.path).path)
        try:
            self.handle_route()
        except ForbiddenError as exc:
            self.json_response(403, {'error': {'code': 'forbidden', 'message': str(exc)}})
        except PermissionError as exc:
            self.json_response(401, {'error': {'code': 'unauthorized', 'message': str(exc)}})
        except KeyError as exc:
            self.json_response(404, {'error': {'code': 'not_found', 'message': str(exc).strip("'")}})
        except OverflowError as exc:
            self.json_response(413, {'error': {'code': 'too_large', 'message': str(exc)}})
        except ModelError as exc:
            self.server.app.metrics.inc('pa_model_errors_total', {
                'stage': exc.stage, 'kind': exc.kind, 'status': exc.upstream_status,
            })
            err = {
                'code': 'model_error', 'message': str(exc),
                'stage': exc.stage, 'kind': exc.kind, 'upstream_status': exc.upstream_status,
                'failover_state': exc.failover_state,
            }
            if exc.retry_after_seconds is not None:
                err['retry_after_seconds'] = exc.retry_after_seconds
            if exc.billing_code:
                err['billing_code'] = exc.billing_code
            if exc.kind == 'billing_exhausted' or exc.http_status == 402:
                status_out = 402
            elif exc.http_status == 429:
                status_out = 429
            elif exc.http_status == 503:
                status_out = 503
            else:
                status_out = 502
            self.json_response(status_out, {'error': err})
        except HarnessError as exc:
            err = {
                'code': 'harness_error', 'message': str(exc),
                'stage': exc.stage, 'kind': exc.kind, 'upstream_status': exc.upstream_status,
            }
            if exc.retry_after_seconds is not None:
                err['retry_after_seconds'] = exc.retry_after_seconds
            self.json_response(400, {'error': err})
        except (ValueError, TypeError) as exc:
            self.json_response(400, {'error': {'code': 'invalid_request', 'message': str(exc)}})
        except (BrokenPipeError, ConnectionResetError):
            self._last_status = 499
        except Exception:
            self.json_response(500, {'error': {'code': 'internal_error', 'message': '服务处理失败，请稍后重试'}})
        finally:
            self.server.app.metrics.inc('pa_http_requests_total', {
                'route': route, 'method': self.command,
                'status': str(self._last_status), 'status_class': status_class(self._last_status),
            })
            self.server.app.metrics.observe('pa_http_request_duration_seconds', time.monotonic() - t0, {
                'route': route, 'method': self.command,
            })

    do_GET = dispatch
    do_POST = dispatch
    do_DELETE = dispatch


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, app, *, max_connections=24, max_long_turns=None):
        self.app = app
        self.connections = threading.BoundedSemaphore(max_connections)
        long_cap = (
            max(1, int(max_long_turns))
            if max_long_turns is not None
            else min(MAX_LONG_TURN_CONCURRENCY, max(1, max_connections // 3))
        )
        self.long_turn_slots = threading.BoundedSemaphore(long_cap)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.app.metrics.inc('pa_http_conn_rejected_total')
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


class MetricsHandler(BaseHTTPRequestHandler):
    """Dedicated private observability endpoint; never exposed on the public Caddy proxy."""
    server_version = 'PersonalAgentMetrics/0.1'
    timeout = 10

    def parse_request(self):
        if not super().parse_request():
            return False
        auth_headers = _header_values(self.headers, 'Authorization')
        if len(auth_headers) > 1:
            self._json(401, {'error': {'code': 'unauthorized', 'message': '不允许重复的 Authorization 请求头'}})
            return False
        auth_header = auth_headers[0] if auth_headers else ''
        if self.server.app.is_runner_header(auth_header):
            self._json(403, {'error': {'code': 'forbidden', 'message': 'runner 令牌无权访问观测端点'}})
            return False
        if self.server.app.is_mcp_header(auth_header):
            self._json(403, {'error': {'code': 'forbidden', 'message': 'mcp 令牌无权访问观测端点'}})
            return False
        return True

    def log_message(self, format, *args):
        pass

    def _send(self, status, content_type, data, extra_headers=None):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def _json(self, status, value):
        self._send(status, 'application/json; charset=utf-8', json.dumps(value, ensure_ascii=False).encode('utf-8'))

    def _body(self, limit=256 * 1024):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('请求长度无效')
        if length < 0 or length > limit:
            raise OverflowError('请求体超过限制')
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('不支持分块请求')
        value = json.loads(self.rfile.read(length).decode('utf-8')) if length else {}
        if not isinstance(value, dict):
            raise ValueError('请求必须为 JSON 对象')
        return value

    def _dispatch(self):
        app = self.server.app
        path = urlparse(self.path).path
        try:
            if self.command == 'GET' and path == '/metrics-ui':
                target = Path(__file__).resolve().parent.parent / 'web' / 'metrics.html'
                if not target.is_file():
                    self._json(404, {'error': {'code': 'not_found', 'message': '观测面板未安装'}})
                    return
                self._send(
                    200, 'text/html; charset=utf-8', target.read_bytes(),
                    extra_headers={'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"},
                )
                return
            if self.command not in ('GET', 'POST') or path not in ('/metrics', '/api/metrics', '/api/metrics/bridge'):
                self._json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return
            role = app.authenticate_metrics(self.headers.get('Authorization', ''))
            if self.command == 'GET' and path == '/metrics':
                if role not in ('admin', 'metrics'):
                    self._json(403, {'error': {'code': 'forbidden', 'message': '仅允许监控只读令牌或管理员访问'}})
                    return
                text = render_prometheus(app.aggregated_metrics())
                self._send(200, 'text/plain; version=0.0.4; charset=utf-8', text.encode('utf-8'))
            elif self.command == 'GET' and path == '/api/metrics':
                if role not in ('admin', 'metrics'):
                    self._json(403, {'error': {'code': 'forbidden', 'message': '仅允许监控只读令牌或管理员访问'}})
                    return
                self._json(200, {'sources': app.aggregated_metrics()})
            elif self.command == 'POST' and path == '/api/metrics/bridge':
                if role != 'admin':
                    self._json(403, {'error': {'code': 'forbidden', 'message': '仅允许桥接管理员令牌上报指标'}})
                    return
                app.record_bridge_metrics(self._body())
                self._json(200, {'ok': True})
            else:
                self._json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
        except PermissionError as exc:
            self._json(401, {'error': {'code': 'unauthorized', 'message': str(exc)}})
        except OverflowError as exc:
            self._json(413, {'error': {'code': 'too_large', 'message': str(exc)}})
        except (ValueError, TypeError) as exc:
            self._json(400, {'error': {'code': 'invalid_request', 'message': str(exc)}})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            self._json(500, {'error': {'code': 'internal_error', 'message': '观测服务处理失败'}})

    do_GET = _dispatch
    do_POST = _dispatch
    do_DELETE = _dispatch
    do_PUT = _dispatch
    do_HEAD = _dispatch


class MetricsServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, app, *, max_connections=12):
        self.app = app
        self.connections = threading.BoundedSemaphore(max_connections)
        super().__init__(address, MetricsHandler)

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', nargs='?', choices=['pair', 'metrics-token'])
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--metrics-port', type=int, default=0,
                        help='可选独立私有观测端口（仅绑定 127.0.0.1，0 表示不启用）')
    parser.add_argument('--demo', action='store_true')
    args = parser.parse_args(argv)
    tenant_mode, tenant_id = resolve_tenant_runtime_env()
    tenant_wechat_enabled = resolve_tenant_wechat_env(tenant_mode=tenant_mode)
    if tenant_mode and args.command in ('metrics-token', 'runner-token'):
        raise SystemExit('租户模式禁用 metrics-token 与 runner-token')
    if args.command == 'runner-token':
        rpath, tok, created = provision_runner_token(args.state_dir)
        action = '已新建' if created else '已校验现有'
        print(f'隔离 runner 令牌{action}并保存在 {rpath}（0600，长度 {len(tok)}）', flush=True)
        return
    app = Application(
        args.state_dir, demo=args.demo, tenant_mode=tenant_mode, tenant_id=tenant_id,
        tenant_wechat_enabled=tenant_wechat_enabled,
    )
    if args.command == 'metrics-token':
        tok = app.ensure_metrics_token()
        print('私有监控只读令牌已保存在 %s（0600，长度 %d）' % (app.state_dir / 'metrics.token', len(tok)), flush=True)
        app.close(); return
    code = app.issue_pair()
    print('一次性配对码：%s（10分钟有效，最多5次尝试）' % code, flush=True)
    if args.command == 'pair':
        app.close(); return
    print('Personal Agent %s | mode=%s | http://%s:%s' % (VERSION, app.agent.mode, args.host, args.port), flush=True)
    metrics_server = None
    effective_metrics_port = 0 if app.tenant_mode else args.metrics_port
    if effective_metrics_port:
        metrics_server = MetricsServer(('127.0.0.1', effective_metrics_port), app)
        threading.Thread(target=metrics_server.serve_forever, daemon=True).start()
        print('私有观测端点：http://127.0.0.1:%s/metrics-ui' % effective_metrics_port, flush=True)
    server = Server((args.host, args.port), app)
    try:
        if getattr(app, 'downloads', None) is not None and app.downloads.enabled:
            app.downloads.start()
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if metrics_server is not None:
            metrics_server.shutdown(); metrics_server.server_close()
        server.server_close(); app.close()


if __name__ == '__main__':
    main()
