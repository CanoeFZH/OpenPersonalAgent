"""Streamable HTTP MCP server (protocol 2025-03-26) exposing scoped personal-assistant tools.

Security invariants:
- Independent bounded JSON-RPC parser (256 KiB cap, single object or batch <= 10 items).
- Explicit per-capability operator grants enforced identically on discovery AND execution.
- Present `Origin` headers must match an explicit operator-configured exact `scheme://host[:port]`
  allowlist (machine clients omitting `Origin` are permitted; untrusted browser origins return 403).
- `chat` delegates exclusively to `Agent.external_chat()` (zero owner-context leak, zero writes).
- `notify_owner` namespaces dedupe keys by `(principal, operation, caller_key)`, binds a SHA-256
  payload fingerprint, enforces durable pending/daily quotas, and routes strictly to a human IM target.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
from typing import Any
from urllib.parse import urlsplit

from . import memory as personal
from .store import iso, now_iso, string, uid
from .store_memory import ExternalMemoryDuplicate

MCP_PROTOCOL_VERSION = '2025-03-26'
SUPPORTED_PROTOCOL_VERSIONS = frozenset({'2025-03-26'})
MAX_MCP_BODY = 256 * 1024
MAX_MCP_BATCH = 10
MAX_POLICY_BYTES = 32 * 1024
MAX_NOTIFY_CHARS = 800
MAX_PENDING_NOTIFICATIONS = 5
MAX_DAILY_NOTIFICATIONS = 10
DEDUPE_KEY_RE = re.compile(r'^[A-Za-z0-9._:-]{1,96}$')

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
DEFAULT_GRANTS = frozenset({'chat'})


def normalize_origin(origin: str) -> str:
    """Validate and canonicalize an exact `scheme://host[:port]` origin string."""
    if not isinstance(origin, str) or not origin.strip():
        raise ValueError('Origin 不能为空')
    cleaned = origin.strip()
    if not re.fullmatch(r'https?://(?:\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::[0-9]+)?/?',
                        cleaned, flags=re.I | re.ASCII):
        raise ValueError('Origin 必须为合法的 scheme://host[:port]')
    parts = urlsplit(cleaned)
    host = parts.hostname.lower()
    if '[' in cleaned:
        host = str(ipaddress.IPv6Address(host))
    else:
        domain = host.removesuffix('.')
        if len(domain) > 253 or any(
            not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in domain.split('.')
        ):
            raise ValueError('Origin 主机名无效')
    default_port = 443 if parts.scheme == 'https' else 80
    try:
        port = parts.port
    except ValueError:
        raise ValueError('Origin 端口无效') from None
    host_fmt = f'[{host}]' if ':' in host else host
    if port is None or port == default_port:
        return f'{parts.scheme}://{host_fmt}'
    return f'{parts.scheme}://{host_fmt}:{port}'


@dataclass(frozen=True)
class McpPolicy:
    """Operator-configured capability grants and origin allowlist for external MCP/GrokBot callers."""

    grants: frozenset[str] = DEFAULT_GRANTS
    allowed_origins: frozenset[str] = frozenset()
    allow_admin_access: bool = False
    external_model_target: str = 'default'
    max_concurrency: int = 4

    def has_grant(self, grant: str) -> bool:
        return grant in self.grants

    def origin_allowed(self, origin_header: str | None) -> bool:
        if origin_header is None:
            return True
        try:
            canon = normalize_origin(origin_header)
        except ValueError:
            return False
        return canon in self.allowed_origins


def parse_config_json(raw: bytes) -> Any:
    """Reject ambiguous keys and non-JSON numbers in startup configuration."""
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError('Duplicate JSON field')
        return fields

    return json.loads(raw.decode('utf-8'), parse_constant=_invalid_json_constant, object_pairs_hook=unique_fields)


def load_mcp_policy(state_dir: Path, *, env: dict[str, str] | None = None, tenant_mode: bool = False) -> McpPolicy:
    """Tenants require their complete provisioned policy. Owners may use environment overrides."""
    src = {} if tenant_mode else (os.environ if env is None else env)
    file_doc: dict[str, Any] = {}
    policy_path = Path(state_dir) / 'mcp_policy.json'
    if tenant_mode or policy_path.exists() or policy_path.is_symlink():
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
        try:
            fd = os.open(str(policy_path), flags)
        except OSError as exc:
            raise ValueError('mcp_policy.json 不可读或为符号链接') from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_POLICY_BYTES:
                raise ValueError('mcp_policy.json 不是受限普通文件')
            if tenant_mode and stat.S_IMODE(st.st_mode) != 0o600:
                raise ValueError('租户 mcp_policy.json 权限必须为 0600')
            with os.fdopen(fd, 'rb') as stream:
                fd = -1
                raw = stream.read(MAX_POLICY_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw) > MAX_POLICY_BYTES:
            raise ValueError('mcp_policy.json 超过大小上限')
        try:
            parsed = parse_config_json(raw)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ValueError('mcp_policy.json JSON 格式无效') from exc
        allowed_keys = {'grants', 'allowed_origins', 'allow_admin_access', 'external_model_target', 'max_concurrency'}
        if not isinstance(parsed, dict) or set(parsed) - allowed_keys:
            raise ValueError('mcp_policy.json 包含不支持的字段')
        if tenant_mode and set(parsed) != allowed_keys:
            raise ValueError('租户 mcp_policy.json 缺少授权策略字段')
        file_doc = parsed

    # Validate the complete file even when an environment setting overrides a field.
    file_grants = file_doc.get('grants', list(DEFAULT_GRANTS))
    if not isinstance(file_grants, list) or not all(isinstance(g, str) for g in file_grants):
        raise ValueError('mcp_policy.json 的 grants 必须为字符串列表')
    grants = frozenset(g.strip() for g in file_grants)
    if grants - ALL_GRANTS:
        raise ValueError(f'未知的 MCP 授权范围：{sorted(grants - ALL_GRANTS)}')
    raw_env_grants = (src.get('OPA_MCP_SCOPES') or src.get('PA_MCP_SCOPES') or '').strip()
    if raw_env_grants:
        grants = frozenset(g.strip() for g in raw_env_grants.split(',') if g.strip())
        if grants - ALL_GRANTS:
            raise ValueError(f'未知的 MCP 授权范围：{sorted(grants - ALL_GRANTS)}')

    file_origins = file_doc.get('allowed_origins', [])
    if not isinstance(file_origins, list) or not all(isinstance(o, str) for o in file_origins):
        raise ValueError('mcp_policy.json 的 allowed_origins 必须为字符串列表')
    allowed_origins = frozenset(normalize_origin(o) for o in file_origins)
    raw_env_origins = (src.get('OPA_MCP_ALLOWED_ORIGINS') or src.get('PA_MCP_ALLOWED_ORIGINS') or '').strip()
    if raw_env_origins:
        allowed_origins = frozenset(normalize_origin(o) for o in raw_env_origins.split(',') if o.strip())

    allow_admin = file_doc.get('allow_admin_access', False)
    if type(allow_admin) is not bool:
        raise ValueError('allow_admin_access 必须为布尔值')
    env_adm = (src.get('OPA_ENABLE_MCP_ADMIN') or src.get('PA_ENABLE_MCP_ADMIN') or '').strip()
    if env_adm:
        allow_admin = env_adm == '1'

    raw_target = file_doc.get('external_model_target', 'default')
    if not isinstance(raw_target, str) or not re.fullmatch(r'[a-z0-9-]{1,40}', raw_target.strip().lower()):
        raise ValueError('external_model_target 格式无效')
    target = raw_target.strip().lower()
    env_target = (src.get('OPA_EXTERNAL_MODEL_TARGET') or src.get('PA_EXTERNAL_MODEL_TARGET') or '').strip().lower()
    if env_target:
        if not re.fullmatch(r'[a-z0-9-]{1,40}', env_target):
            raise ValueError('external_model_target 格式无效')
        target = env_target

    raw_conc = file_doc.get('max_concurrency', 4)
    if type(raw_conc) is not int or not 1 <= raw_conc <= 16:
        raise ValueError('max_concurrency 必须为 1 至 16 的整数')

    return McpPolicy(
        grants=grants,
        allowed_origins=allowed_origins,
        allow_admin_access=allow_admin,
        external_model_target=target,
        max_concurrency=raw_conc,
    )


def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {'jsonrpc': '2.0', 'id': req_id, 'result': result}


def _rpc_error(req_id: Any, code: int, message: str, *, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {'code': int(code), 'message': str(message)}
    if data:
        err['data'] = data
    return {'jsonrpc': '2.0', 'id': req_id, 'error': err}


def _accepts_json(accept: str) -> bool:
    if not accept:
        return True
    # This transport returns JSON. An exact media range takes precedence over wildcards.
    qualities = {}
    for item in accept.lower().split(','):
        media, *parameters = (value.strip() for value in item.split(';'))
        if media not in {'application/json', 'application/*', '*/*'}:
            continue
        quality = 1.0
        for parameter in parameters:
            key, _, value = parameter.partition('=')
            if key.strip() == 'q':
                value = value.strip()
                quality = float(value) if re.fullmatch(r'(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)', value) else 0.0
                break
        qualities[media] = max(qualities.get(media, 0.0), quality)
    for media in ('application/json', 'application/*', '*/*'):
        if media in qualities:
            return qualities[media] > 0
    return False


def _invalid_json_constant(value: str) -> None:
    raise ValueError(f'Invalid JSON constant {value}')


def _tool_text(obj: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        'content': [{'type': 'text', 'text': json.dumps(obj, ensure_ascii=False)}],
        'isError': bool(is_error),
    }


def _bounded_item_projection(item: dict[str, Any]) -> dict[str, Any]:
    return {
        'id': item['id'],
        'type': item['type'],
        'title': item['title'],
        'status': item['status'],
        'next_action': item.get('next_action') or '',
        'due_at': item.get('due_at'),
        'updated_at': item.get('updated_at') or '',
    }


def _bounded_memory_projection(mem: dict[str, Any]) -> dict[str, Any]:
    return {
        'id': mem['id'],
        'topic': mem.get('topic') or 'other',
        'text': mem['text'],
        'updated_at': mem.get('updated_at') or '',
    }


class McpServer:
    """Stateless Streamable HTTP MCP 2025-03-26 server bound to an Application instance."""

    def __init__(self, app: Any, *, server_version: str = '0.4'):
        self.app = app
        self.server_version = server_version

    def _principal_channel(self, principal_id: str) -> str:
        clean = re.sub(r'[^a-zA-Z0-9_-]', '', str(principal_id or 'mcp'))[:64] or 'mcp'
        return f'mcp:{clean}'

    def _effective_policy(self) -> McpPolicy:
        return self.app.mcp_policy

    def _tool_definitions(self, policy: McpPolicy) -> list[dict[str, Any]]:
        defs: list[tuple[str, dict[str, Any]]] = [
            ('chat', {
                'name': 'chat',
                'description': 'Send an isolated external conversation turn (no implicit owner data or writes).',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'text': {'type': 'string', 'maxLength': 4000},
                        'history': {
                            'type': 'array',
                            'maxItems': 24,
                            'items': {
                                'type': 'object',
                                'properties': {
                                    'role': {'type': 'string', 'enum': ['user', 'assistant']},
                                    'content': {'type': 'string', 'maxLength': 4000},
                                },
                                'required': ['role', 'content'],
                            },
                        },
                    },
                    'required': ['text'],
                    'additionalProperties': False,
                },
            }),
            ('memory:read', {
                'name': 'search_memory',
                'description': 'Search active personal memories (honors pause/forget rules; episodes scoped to caller).',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'query': {'type': 'string', 'maxLength': 400},
                        'limit': {'type': 'integer', 'minimum': 1, 'maximum': 12},
                    },
                    'required': ['query'],
                    'additionalProperties': False,
                },
            }),
            ('memory:read', {
                'name': 'list_memories',
                'description': 'List active non-superseded long-term memories (bounded fields).',
                'inputSchema': {
                    'type': 'object',
                    'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 50}},
                    'additionalProperties': False,
                },
            }),
            ('memory:write', {
                'name': 'add_memory',
                'description': 'Insert a new explicit memory (insert-only; never silently overwrites existing owner facts).',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'text': {'type': 'string', 'maxLength': 1000},
                        'topic': {'type': 'string'},
                    },
                    'required': ['text'],
                    'additionalProperties': False,
                },
            }),
            ('items:read', {
                'name': 'list_items',
                'description': 'List tasks, notes, or ideas with bounded public fields.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'status': {'type': 'string', 'enum': ['open', 'waiting', 'paused', 'done']},
                        'limit': {'type': 'integer', 'minimum': 1, 'maximum': 50},
                    },
                    'additionalProperties': False,
                },
            }),
            ('items:write', {
                'name': 'create_item',
                'description': 'Create a task, note, or idea attributed to external MCP provenance.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'title': {'type': 'string', 'maxLength': 160},
                        'kind': {'type': 'string', 'enum': ['task', 'note', 'idea']},
                        'next_action': {'type': 'string', 'maxLength': 500},
                        'due_at': {'type': 'string'},
                        'next_followup': {'type': 'string'},
                    },
                    'required': ['title'],
                    'additionalProperties': False,
                },
            }),
            ('items:write', {
                'name': 'update_item',
                'description': 'Update an item owned by this MCP principal (or any item with items:write_all).',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'item_id': {'type': 'string', 'maxLength': 64},
                        'title': {'type': 'string', 'maxLength': 160},
                        'status': {'type': 'string', 'enum': ['open', 'waiting', 'paused', 'done']},
                        'next_action': {'type': 'string', 'maxLength': 500},
                        'progress': {'type': 'string', 'maxLength': 1000},
                    },
                    'required': ['item_id'],
                    'additionalProperties': False,
                },
            }),
            ('inbox:read', {
                'name': 'list_inbox',
                'description': 'List parsed Material Inbox entry summaries (bounded metadata).',
                'inputSchema': {
                    'type': 'object',
                    'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 30}},
                    'additionalProperties': False,
                },
            }),
            ('inbox:read', {
                'name': 'get_inbox_entry',
                'description': 'Read bounded summary and preview for one Material Inbox entry.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {'entry_id': {'type': 'string', 'maxLength': 64}},
                    'required': ['entry_id'],
                    'additionalProperties': False,
                },
            }),
            ('proactive:read', {
                'name': 'get_proactive_state',
                'description': 'Read proactive assistant configuration, quota, and bounded action summaries.',
                'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
            }),
            ('watch:read', {
                'name': 'get_watch_state',
                'description': 'Read Watch Radar topics, source baselines, and editorial status.',
                'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
            }),
            ('watch:read', {
                'name': 'get_watch_digest',
                'description': 'Read recent Watch Radar silent digest events.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'topic': {'type': 'string', 'maxLength': 80},
                        'limit': {'type': 'integer', 'minimum': 1, 'maximum': 20},
                    },
                    'additionalProperties': False,
                },
            }),
            ('notify:send', {
                'name': 'notify_owner',
                'description': 'Queue a rate-limited notification to the owner human IM destination.',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'text': {'type': 'string', 'maxLength': MAX_NOTIFY_CHARS},
                        'dedupe_key': {'type': 'string', 'maxLength': 96},
                    },
                    'required': ['text', 'dedupe_key'],
                    'additionalProperties': False,
                },
            }),
        ]
        if getattr(getattr(self.app, 'agent', None), 'managed_billing', False):
            defs.append(('chat', {
                'name': 'get_billing_status',
                'description': 'Read current managed billing balance, token usage, daily limit, and expiration status.',
                'inputSchema': {'type': 'object', 'properties': {}, 'additionalProperties': False},
            }))
        return [schema for grant, schema in defs if policy.has_grant(grant)]

    def _resource_definitions(self, policy: McpPolicy) -> list[dict[str, Any]]:
        defs: list[tuple[str, dict[str, Any]]] = [
            ('items:read', {'uri': 'opa://items', 'name': 'Active Items', 'mimeType': 'application/json'}),
            ('memory:read', {'uri': 'opa://memories', 'name': 'Active Memories', 'mimeType': 'application/json'}),
            ('proactive:read', {'uri': 'opa://proactive/state', 'name': 'Proactive Status', 'mimeType': 'application/json'}),
            ('watch:read', {'uri': 'opa://watch/state', 'name': 'Watch Radar State', 'mimeType': 'application/json'}),
            ('watch:read', {'uri': 'opa://watch/digest', 'name': 'Watch Radar Digest', 'mimeType': 'application/json'}),
        ]
        return [res for grant, res in defs if policy.has_grant(grant)]

    def _require_grant(self, policy: McpPolicy, grant: str) -> None:
        if not policy.has_grant(grant):
            raise PermissionError(f'缺少必需授权：{grant}')

    def _has_human_notification_target(self) -> bool:
        if getattr(self.app, 'tenant_mode', False):
            if not getattr(self.app, 'tenant_wechat_enabled', False):
                return False
            return bool((self.app.meta_get('wechat_sender') or '').strip())
        gateway = getattr(self.app, 'im_gateway', None)
        if gateway is not None:
            return bool(gateway.resolve_primary_connector())
        # Private single-WeChat deployment fallback: check bound `wechat_sender`
        return bool((self.app.meta_get('wechat_sender') or '').strip())

    def _list_active_memories(self, limit: int) -> dict[str, Any]:
        with self.app.store.read_connection():
            enabled = self.app.store.memory_enabled()
            rows = self.app.store.list_memories(limit=limit) if enabled else []
            return {'memory_enabled': enabled, 'memories': [_bounded_memory_projection(m) for m in rows]}

    def _call_tool(self, name: str, args: dict[str, Any], *, policy: McpPolicy,
                   principal_id: str, hop: int = 0) -> dict[str, Any]:
        if not isinstance(args, dict):
            raise ValueError('工具参数必须为 JSON 对象')
        channel = self._principal_channel(principal_id)
        managed_billing = bool(getattr(getattr(self.app, 'agent', None), 'managed_billing', False))

        if name == 'get_billing_status':
            if not managed_billing:
                raise KeyError(f'未知工具：{name}')
            self._require_grant(policy, 'chat')
            if args:
                raise ValueError('get_billing_status 不接受参数')
            return _tool_text(self.app.query_managed_billing_account(require_active=False))

        if managed_billing:
            self.app.query_managed_billing_account(require_active=True)

        if name == 'chat':
            self._require_grant(policy, 'chat')
            if set(args) - {'text', 'history'}:
                raise ValueError('chat 参数不支持额外字段')
            text = string(args.get('text'), 'text', 4000)
            history_raw = args.get('history', [])
            if not isinstance(history_raw, list) or len(history_raw) > 24:
                raise ValueError('history 必须为不超过 24 条的列表')
            messages: list[dict[str, str]] = []
            for entry in history_raw:
                if (
                    not isinstance(entry, dict)
                    or set(entry) != {'role', 'content'}
                    or entry['role'] not in ('user', 'assistant')
                ):
                    raise ValueError('history 条目格式无效')
                messages.append({'role': entry['role'], 'content': string(entry['content'], 'content', 4000)})
            messages.append({'role': 'user', 'content': text})
            res = self.app.agent.external_chat(
                messages,
                target=policy.external_model_target,
                hop=hop,
            )
            return _tool_text({'reply': res['reply'], 'mode': res['mode']})

        if name == 'search_memory':
            self._require_grant(policy, 'memory:read')
            if set(args) - {'query', 'limit'}:
                raise ValueError('search_memory 参数不支持额外字段')
            q = string(args.get('query'), 'query', 400)
            lim = args.get('limit', 6)
            if type(lim) is not int or not 1 <= lim <= 12:
                raise ValueError('limit 必须为 1 至 12 的整数')
            res = self.app.store.search_memory(q, channel=channel, scope='all', include_history=False, limit=lim)
            return _tool_text({
                'memory_enabled': bool(res.get('memory_enabled', True)),
                'memories': [_bounded_memory_projection(m) for m in (res.get('memories') or [])],
                'episodes': [
                    {'created_at': e.get('created_at') or '', 'user': str(e.get('user') or '')[:300]}
                    for e in (res.get('episodes') or [])
                ],
            })

        if name == 'list_memories':
            self._require_grant(policy, 'memory:read')
            if set(args) - {'limit'}:
                raise ValueError('list_memories 参数不支持额外字段')
            lim = args.get('limit', 20)
            if type(lim) is not int or not 1 <= lim <= 50:
                raise ValueError('limit 必须为 1 至 50 的整数')
            return _tool_text(self._list_active_memories(lim))

        if name == 'add_memory':
            self._require_grant(policy, 'memory:write')
            if set(args) - {'text', 'topic'}:
                raise ValueError('add_memory 参数不支持额外字段')
            text = string(args.get('text'), 'text', 1000)
            store = self.app.store
            try:
                with store.transaction():
                    raw, _ = store.ingest(channel, 'mcp-mem-' + uid(), text)
                    mem = store.insert_external_memory(raw['id'], text, args.get('topic', 'other'))
                    store.record_message_provenance(
                        raw['id'], channel, verified_owner=False, modality='text',
                        is_standalone=False, is_synthetic=True, memory_eligible=False, created_at=raw['created_at'],
                    )
                    store.mark_memory_turn(raw['id'], conversational=0)
            except ExternalMemoryDuplicate:
                return _tool_text({'created': False, 'status': 'duplicate'})
            return _tool_text({'created': True, 'memory': _bounded_memory_projection(mem)})

        if name == 'list_items':
            self._require_grant(policy, 'items:read')
            if set(args) - {'status', 'limit'}:
                raise ValueError('list_items 参数不支持额外字段')
            st_filter = args.get('status')
            if st_filter is not None and st_filter not in ('open', 'waiting', 'paused', 'done'):
                raise ValueError('status 无效')
            lim = args.get('limit', 20)
            if type(lim) is not int or not 1 <= lim <= 50:
                raise ValueError('limit 必须为 1 至 50 的整数')
            items = self.app.store.list_items(limit=lim, status=st_filter)
            return _tool_text({'items': [_bounded_item_projection(i) for i in items]})

        if name == 'create_item':
            self._require_grant(policy, 'items:write')
            if set(args) - {'title', 'kind', 'next_action', 'due_at', 'next_followup'}:
                raise ValueError('create_item 参数不支持额外字段')
            title = string(args.get('title'), 'title', 160)
            kind = args.get('kind', 'task')
            if kind not in ('task', 'note', 'idea'):
                raise ValueError('kind 仅支持 task、note 或 idea')
            next_action = string(args.get('next_action', ''), 'next_action', 500, True)
            due_at = iso(args['due_at']) if args.get('due_at') else None
            next_followup = None
            if args.get('next_followup') is not None:
                self._require_grant(policy, 'reminders:schedule')
                next_followup = iso(args['next_followup'])
            with self.app.store.transaction():
                raw, _ = self.app.store.ingest(channel, 'mcp-item-' + uid(), f'[external:{principal_id}] ' + title)
                self.app.store.record_message_provenance(
                    raw['id'], channel, verified_owner=False, modality='text',
                    is_standalone=False, is_synthetic=True, memory_eligible=False, created_at=now_iso(),
                )
                self.app.store.mark_memory_turn(raw['id'], conversational=0)
                item = self.app.store.create_item(
                    raw['id'], title, type=kind, facts=[title], suggestions=[],
                    next_action=next_action, status='open', due_at=due_at, next_followup=next_followup,
                )
            return _tool_text({'created': True, 'item': _bounded_item_projection(item)})

        if name == 'update_item':
            self._require_grant(policy, 'items:write')
            if set(args) - {'item_id', 'title', 'status', 'next_action', 'progress'}:
                raise ValueError('update_item 参数不支持额外字段')
            item_id = string(args.get('item_id'), 'item_id', 64)
            updates = {k: args[k] for k in ('title', 'status', 'next_action') if k in args}
            progress = string(args.get('progress', '外部工具更新事项'), 'progress', 1000)
            if not updates and 'progress' not in args:
                raise ValueError('请提供至少一个更新字段')
            with self.app.store.transaction():
                existing = self.app.store.get_item(item_id, history=False)
                if not policy.has_grant('items:write_all'):
                    src_msg = self.app.store.get_message(existing['source_message_id'])
                    if not src_msg or src_msg.get('channel') != channel:
                        raise PermissionError('无权修改非本 MCP 身份创建的事项')
                raw, _ = self.app.store.ingest(channel, 'mcp-upd-' + uid(), progress)
                self.app.store.record_message_provenance(
                    raw['id'], channel, verified_owner=False, modality='text',
                    is_standalone=False, is_synthetic=True, memory_eligible=False, created_at=now_iso(),
                )
                self.app.store.mark_memory_turn(raw['id'], conversational=0)
                updated = self.app.store.update_item(item_id, raw['id'], progress, **updates)
            return _tool_text({'updated': True, 'item': _bounded_item_projection(updated)})

        if name == 'list_inbox':
            self._require_grant(policy, 'inbox:read')
            if set(args) - {'limit'}:
                raise ValueError('list_inbox 参数不支持额外字段')
            lim = args.get('limit', 15)
            if type(lim) is not int or not 1 <= lim <= 30:
                raise ValueError('limit 必须为 1 至 30 的整数')
            entries = self.app.inbox.list(limit=lim)['items']
            return _tool_text({
                'entries': [
                    {
                        'id': e['id'], 'title': (e.get('title') or '')[:160],
                        'filename': (e.get('filename') or '')[:120],
                        'parse_status': e.get('parse_status') or '',
                        'created_at': e.get('created_at') or '',
                    }
                    for e in entries
                ],
            })

        if name == 'get_inbox_entry':
            self._require_grant(policy, 'inbox:read')
            if set(args) - {'entry_id'}:
                raise ValueError('get_inbox_entry 参数不支持额外字段')
            eid = string(args.get('entry_id'), 'entry_id', 64)
            entry = self.app.inbox.get(eid)
            return _tool_text({
                'id': entry['id'],
                'title': (entry.get('title') or '')[:160],
                'filename': (entry.get('filename') or '')[:120],
                'parse_status': entry.get('parse_status') or '',
                'summary': (entry.get('quick_summary') or entry.get('summary') or '')[:500],
                'preview': (entry.get('extracted_preview') or '')[:500],
                'created_at': entry.get('created_at') or '',
            })

        if name == 'get_proactive_state':
            self._require_grant(policy, 'proactive:read')
            if args:
                raise ValueError('get_proactive_state 不接受参数')
            st = self.app.store.proactive_state(
                now=self.app.agent.now(),
                scheduler_active=self.app.proactive.scheduler_running(),
            )
            return _tool_text({
                'config': st['config'],
                'quota': st['quota'],
                'scheduler_active': st['scheduler_active'],
                'actions': [
                    {'id': a['id'], 'kind': a['kind'], 'tier': a['tier'], 'status': a['status'], 'title': a['title'][:120]}
                    for a in (st.get('actions') or [])[:10]
                ],
            })

        if name == 'get_watch_state':
            self._require_grant(policy, 'watch:read')
            if args:
                raise ValueError('get_watch_state 不接受参数')
            return _tool_text(self.app.store.watch_state(
                now=self.app.agent.now(),
                editorial_available=self.app.watch.editorial_available(),
            ))

        if name == 'get_watch_digest':
            self._require_grant(policy, 'watch:read')
            if set(args) - {'topic', 'limit'}:
                raise ValueError('get_watch_digest 参数不支持额外字段')
            topic_q = string(args.get('topic', ''), 'topic', 80, True)
            lim = args.get('limit', 10)
            if type(lim) is not int or not 1 <= lim <= 20:
                raise ValueError('limit 必须为 1 至 20 的整数')
            events = self.app.store.list_watch_digest_events(topic_query=topic_q, limit=lim)
            return _tool_text({'events': events})

        if name == 'notify_owner':
            self._require_grant(policy, 'notify:send')
            if getattr(self.app, 'tenant_mode', False) and not getattr(self.app, 'tenant_wechat_enabled', False):
                raise ValueError('当前租户未启用微信通知通道')
            if set(args) - {'text', 'dedupe_key'}:
                raise ValueError('notify_owner 仅支持 text 与 dedupe_key 字段')
            text = string(args.get('text'), 'text', MAX_NOTIFY_CHARS)
            caller_key = string(args.get('dedupe_key'), 'dedupe_key', 96)
            if not DEDUPE_KEY_RE.fullmatch(caller_key):
                raise ValueError('dedupe_key 格式无效（仅允许字母、数字及 . _ : -）')
            if personal.SECRET.search(text):
                raise ValueError('通知正文不能包含密钥或敏感号码')
            namespaced_key = f'mcp:{principal_id}:notify:{caller_key}'
            payload_fp = hashlib.sha256(text.encode('utf-8')).hexdigest()
            now_dt = self.app.agent.now().astimezone(timezone.utc)
            cutoff_24h = (now_dt - timedelta(hours=24)).isoformat(timespec='seconds')
            with self.app.store.transaction():
                state, receipt = self.app.store.claim_dispatch('mcp_notify', namespaced_key, payload_fp)
                if state == 'done':
                    saved = json.loads(receipt['result_json'])
                    return _tool_text({
                        'notification_id': saved['notification_id'],
                        'status': saved.get('status', 'queued'),
                        'replayed': True,
                    })
                if state != 'claimed':
                    raise ValueError('该通知去重键正在处理或状态异常')
                if not self._has_human_notification_target():
                    raise ValueError('当前未绑定可接收通知的人类 IM 目标')
                pending_cnt = self.app.store.db.execute(
                    "SELECT COUNT(*) FROM system_notifications WHERE source_type='grokbot_mcp' AND status='queued'"
                ).fetchone()[0]
                if pending_cnt >= MAX_PENDING_NOTIFICATIONS:
                    raise ValueError('外部通知待发送队列已满，请稍后再试')
                daily_cnt = self.app.store.db.execute(
                    "SELECT COUNT(*) FROM system_notifications WHERE source_type='grokbot_mcp' AND created_at >= ?",
                    (cutoff_24h,),
                ).fetchone()[0]
                if daily_cnt >= MAX_DAILY_NOTIFICATIONS:
                    raise ValueError('近 24 小时外部通知次数已达上限')
                notif = self.app.store.enqueue_system_notification(
                    'grokbot_mcp', principal_id[:48], text, dedupe_key=namespaced_key,
                )
                self.app.store.finish_dispatch(
                    'mcp_notify', namespaced_key, 'done',
                    result={'notification_id': notif['id'], 'status': notif['status']},
                )
            return _tool_text({
                'notification_id': notif['id'],
                'status': notif['status'],
                'replayed': False,
            })

        raise KeyError(f'未知工具：{name}')

    def _read_resource(self, uri: str, *, policy: McpPolicy) -> dict[str, Any]:
        if getattr(getattr(self.app, 'agent', None), 'managed_billing', False):
            self.app.query_managed_billing_account(require_active=True)
        if uri == 'opa://items':
            self._require_grant(policy, 'items:read')
            data = {'items': [_bounded_item_projection(i) for i in self.app.store.list_items(limit=30)]}
        elif uri == 'opa://memories':
            self._require_grant(policy, 'memory:read')
            data = self._list_active_memories(30)
        elif uri == 'opa://proactive/state':
            self._require_grant(policy, 'proactive:read')
            st = self.app.store.proactive_state(
                now=self.app.agent.now(), scheduler_active=self.app.proactive.scheduler_running(),
            )
            data = {'config': st['config'], 'quota': st['quota'], 'scheduler_active': st['scheduler_active']}
        elif uri == 'opa://watch/state':
            self._require_grant(policy, 'watch:read')
            data = self.app.store.watch_state(
                now=self.app.agent.now(), editorial_available=self.app.watch.editorial_available(),
            )
        elif uri == 'opa://watch/digest':
            self._require_grant(policy, 'watch:read')
            data = {'events': self.app.store.list_watch_digest_events(limit=15)}
        else:
            raise KeyError(f'资源不存在：{uri}')
        return {
            'contents': [{
                'uri': uri,
                'mimeType': 'application/json',
                'text': json.dumps(data, ensure_ascii=False),
            }],
        }

    def _dispatch_one(self, frame: Any, *, policy: McpPolicy, principal_id: str,
                      hop: int = 0) -> dict[str, Any] | None:
        if not isinstance(frame, dict) or frame.get('jsonrpc') != '2.0':
            return _rpc_error(None, -32600, 'Invalid JSON-RPC 2.0 request')
        has_id = 'id' in frame
        req_id = frame.get('id')
        if has_id and type(req_id) not in (str, int):
            return _rpc_error(None, -32600, 'Invalid request id')
        method = frame.get('method')
        if not isinstance(method, str) or not method:
            return _rpc_error(req_id, -32600, 'Missing method')
        params = frame.get('params')
        if params is None:
            params = {}
        if not isinstance(params, dict):
            return _rpc_error(req_id, -32602, 'Params must be a JSON object') if has_id else None

        # Notifications (no id) -> execute silently and return None
        if not has_id:
            return None

        try:
            if method == 'initialize':
                req_ver = str(params.get('protocolVersion') or MCP_PROTOCOL_VERSION)
                negotiated = req_ver if req_ver in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
                return _rpc_result(req_id, {
                    'protocolVersion': negotiated,
                    'capabilities': {
                        'tools': {'listChanged': False},
                        'resources': {'listChanged': False},
                    },
                    'serverInfo': {'name': 'open-personal-agent', 'version': self.server_version},
                })
            if method == 'ping':
                return _rpc_result(req_id, {})
            if method == 'tools/list':
                return _rpc_result(req_id, {'tools': self._tool_definitions(policy)})
            if method == 'tools/call':
                tname = params.get('name')
                targs = params.get('arguments') if params.get('arguments') is not None else {}
                if not isinstance(tname, str) or not tname.strip():
                    return _rpc_error(req_id, -32602, 'Tool name is required')
                return _rpc_result(req_id, self._call_tool(tname.strip(), targs, policy=policy, principal_id=principal_id, hop=hop))
            if method == 'resources/list':
                return _rpc_result(req_id, {'resources': self._resource_definitions(policy)})
            if method == 'resources/read':
                uri = params.get('uri')
                if not isinstance(uri, str) or not uri.strip():
                    return _rpc_error(req_id, -32602, 'Resource URI is required')
                return _rpc_result(req_id, self._read_resource(uri.strip(), policy=policy))
            return _rpc_error(req_id, -32601, f'Method not found: {method}')
        except PermissionError as exc:
            return _rpc_error(req_id, -32003, str(exc))
        except KeyError as exc:
            return _rpc_error(req_id, -32602, exc.args[0] if exc.args else 'Not found')
        except ValueError as exc:
            return _rpc_error(req_id, -32602, str(exc))
        except Exception as exc:
            http_st = getattr(exc, 'http_status', None)
            kind = getattr(exc, 'kind', None)
            if kind == 'billing_exhausted' or http_st in (402, 429):
                err_code = 'insufficient_quota' if (kind == 'billing_exhausted' or http_st == 402) else 'rate_limit_exceeded'
                if method == 'tools/call':
                    return _rpc_result(req_id, _tool_text({'error': str(exc), 'code': err_code}, is_error=True))
                return _rpc_error(req_id, -32002, str(exc))
            if type(exc).__name__ == 'ModelError' and http_st == 503 and method == 'tools/call':
                return _rpc_result(req_id, _tool_text({'error': str(exc), 'code': 'service_unavailable'}, is_error=True))
            return _rpc_error(req_id, -32603, 'Internal server error')

    def handle_http(
        self,
        raw_body: bytes,
        *,
        content_type: str = '',
        accept: str = '',
        origin: str | None = None,
        principal_id: str = 'mcp',
        hop: int = 0,
    ) -> tuple[int, dict[str, str], bytes]:
        """Process one Streamable HTTP POST /api/v1/mcp call -> `(status, headers, raw_bytes)`."""
        policy = self._effective_policy()
        if not policy.origin_allowed(origin):
            body = json.dumps(_rpc_error(None, -32003, 'Origin not allowed'), ensure_ascii=False).encode('utf-8')
            return 403, {'Content-Type': 'application/json; charset=utf-8'}, body

        ctype = (content_type or '').split(';', 1)[0].strip().lower()
        if ctype and ctype != 'application/json':
            body = json.dumps(_rpc_error(None, -32600, 'Content-Type must be application/json'), ensure_ascii=False).encode('utf-8')
            return 415, {'Content-Type': 'application/json; charset=utf-8'}, body

        if not _accepts_json(accept):
            body = json.dumps(_rpc_error(None, -32600, 'Accept must allow application/json')).encode('ascii')
            return 406, {'Content-Type': 'application/json; charset=utf-8'}, body

        if len(raw_body) > MAX_MCP_BODY:
            body = json.dumps(_rpc_error(None, -32600, 'Payload exceeds 256 KiB'), ensure_ascii=False).encode('utf-8')
            return 413, {'Content-Type': 'application/json; charset=utf-8'}, body

        try:
            parsed = parse_config_json(raw_body)
        except (UnicodeDecodeError, ValueError, RecursionError):
            body = json.dumps(_rpc_error(None, -32700, 'Parse error'), ensure_ascii=False).encode('utf-8')
            return 400, {'Content-Type': 'application/json; charset=utf-8'}, body

        if isinstance(parsed, list):
            if not parsed or len(parsed) > MAX_MCP_BATCH:
                body = json.dumps(_rpc_error(None, -32600, f'Batch must contain 1..{MAX_MCP_BATCH} items'), ensure_ascii=False).encode('utf-8')
                return 400, {'Content-Type': 'application/json; charset=utf-8'}, body
            responses = []
            for frame in parsed:
                resp = self._dispatch_one(frame, policy=policy, principal_id=principal_id, hop=hop)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                return 202, {}, b''
            body = json.dumps(responses).encode('ascii')
            return 200, {'Content-Type': 'application/json; charset=utf-8'}, body

        if not isinstance(parsed, dict):
            body = json.dumps(_rpc_error(None, -32600, 'Invalid JSON-RPC request'), ensure_ascii=False).encode('utf-8')
            return 400, {'Content-Type': 'application/json; charset=utf-8'}, body

        resp = self._dispatch_one(parsed, policy=policy, principal_id=principal_id, hop=hop)
        if resp is None:
            return 202, {}, b''
        body = json.dumps(resp).encode('ascii')
        return 200, {'Content-Type': 'application/json; charset=utf-8'}, body
