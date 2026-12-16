"""Channel-agnostic IM Gateway (/api/v1/im/*) for OpenPersonalAgent.

Allows any IM platform (WeChat, Telegram, Slack, Discord, Feishu/Lark, DingTalk,
WhatsApp, Matrix, CLI, or custom webhooks) to connect to the shared personal agent
core (memory, tasks, routines, material inbox, web research, multimodal, and MOA)
while preserving strict per-connector single-owner binding and idempotent delivery.
"""
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import ssl
import time
import urllib.parse
from datetime import datetime
from itertools import islice

from . import help_commands
from . import managed_billing
from .agent import ModelError, _public_chat_result
from .net_security import PinnedHTTPSConnection, pin_validated_target, validate_wire_url
from .store import now_iso, string
from .store_base import chat_text
from .web_access import WebError, public_ip

CONNECTOR_ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,47}$')
PLATFORM_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,31}$')
REQUEST_ID_RE = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')
VALID_CAPABILITIES = frozenset({'text', 'voice', 'image', 'video', 'file', 'push_outbox', 'webhook'})
DEFAULT_CAPABILITIES = ('text', 'push_outbox')
SYSTEM_PROACTIVE_CHANNELS = frozenset({'', 'watch', 'proactive', 'dashboard', 'debug', 'web'})
VALID_NON_IM_MOA_CHANNELS = frozenset({'debug', 'web', 'dashboard', 'cli'})


def _is_moa_progress_notification(srow):
    if srow is None or srow['source_type'] != 'moa_job':
        return False
    src_id = srow['source_id']
    return srow['dedupe_key'] in (
        f'moa_progress:{src_id}:delegating',
        f'moa_progress:{src_id}:synthesizing',
    )


def _resolve_and_validate_webhook_target(url):
    cleaned = validate_webhook_url(url)
    if not cleaned:
        raise ValueError('webhook_url 为空')
    parsed = urllib.parse.urlsplit(cleaned)
    return pin_validated_target(parsed, loopback=_webhook_loopback(parsed.hostname), label='webhook_url')


def _sha256(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def validate_connector_id(value):
    if not isinstance(value, str):
        raise ValueError('connector_id 必须是字符串')
    cleaned = value.strip().lower()
    if not CONNECTOR_ID_RE.fullmatch(cleaned):
        raise ValueError('connector_id 须为 1–48 位小写字母、数字、点、下划线或短横线')
    return cleaned


def validate_platform(value):
    if not isinstance(value, str):
        raise ValueError('platform 必须是字符串')
    cleaned = value.strip().lower()
    if not PLATFORM_RE.fullmatch(cleaned):
        raise ValueError('platform 须为 1–32 位小写字母、数字、点、下划线或短横线')
    return cleaned


def validate_capabilities(value):
    if value is None:
        return list(DEFAULT_CAPABILITIES)
    if not isinstance(value, list) or not value or len(value) > 12:
        raise ValueError('capabilities 必须是非空字符串列表')
    out = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError('capabilities 元素必须是字符串')
        cap = item.strip().lower()
        if cap not in VALID_CAPABILITIES:
            raise ValueError(f'不支持的能力声明：{cap}')
        if cap not in out:
            out.append(cap)
    return out


def _webhook_loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == 'localhost'


def validate_webhook_url(url):
    if not url:
        return ''
    if not isinstance(url, str) or len(url) > 2000:
        raise ValueError('webhook_url 格式无效')
    cleaned = url.strip()
    if not cleaned:
        return ''
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None or parsed.fragment or not parsed.hostname:
        raise ValueError('webhook_url 不能包含账号密码或片段')
    validate_wire_url(cleaned, parsed, 'webhook_url')
    host = parsed.hostname.lower()
    is_loopback = host == 'localhost'
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass  # Domain names are resolved and checked at dispatch.
    else:
        is_loopback = ip.is_loopback
        if not is_loopback:
            try:
                public_ip(host)
            except WebError:
                raise ValueError('webhook_url 不能指向非公开 IP 地址') from None
    if parsed.scheme != 'https' and not (parsed.scheme == 'http' and is_loopback):
        raise ValueError('webhook_url 必须使用 HTTPS（本机回环调试允许 HTTP）')
    return cleaned


def channel_for(connector_id, sender_id):
    cid = validate_connector_id(connector_id)
    h = _sha256(sender_id)
    # Keep legacy `wechat:<sha256>` channel format so WeChat showcase & existing DBs stay 100% compatible.
    if cid == 'wechat':
        return 'wechat:' + h
    return f'im:{cid}:{h}'


def connector_from_channel(channel):
    if not isinstance(channel, str):
        return ''
    if channel.startswith('wechat:'):
        return 'wechat'
    if channel.startswith('im:'):
        parts = channel.split(':', 2)
        if len(parts) == 3 and parts[1]:
            return parts[1]
    return ''


def parse_im_channel(channel):
    """Return `(connector_id, sender_sha256)` for IM channels (`wechat:<hash>` or `im:<cid>:<hash>`), else `('', '')`."""
    if not isinstance(channel, str):
        return '', ''
    if channel.startswith('wechat:'):
        digest = channel[len('wechat:'):]
        return ('wechat', digest) if digest else ('', '')
    if channel.startswith('im:'):
        parts = channel.split(':', 2)
        if len(parts) == 3 and parts[1] and parts[2]:
            return parts[1], parts[2]
    return '', ''


def canonical_media_request_id(connector_id, raw_request_id):
    """Map any connector-scoped request_id onto the canonical 64-hex receipt ID expected by WechatMedia."""
    cid = validate_connector_id(connector_id)
    if not isinstance(raw_request_id, str) or not raw_request_id.strip():
        raise ValueError('request_id 不能为空')
    raw = raw_request_id.strip()
    if re.fullmatch(r'wechat-media-[0-9a-f]{64}', raw):
        return raw
    if not REQUEST_ID_RE.fullmatch(raw):
        raise ValueError('request_id 格式无效（仅允许字母、数字及 . _ : -，不超过 128 字符）')
    return 'wechat-media-' + _sha256(f'{cid}:{raw}')


AUTOMATION_PLATFORMS = frozenset({'grokbot'})


def is_automation_connector(rec):
    if not isinstance(rec, dict):
        return False
    if str(rec.get('platform') or '').strip().lower() in AUTOMATION_PLATFORMS:
        return True
    meta = rec.get('metadata') if isinstance(rec.get('metadata'), dict) else {}
    return str(meta.get('connector_kind') or '').strip().lower() == 'automation'


def _can_receive_owner_push(connector):
    return (connector and not is_automation_connector(connector) and connector.get('bound_sender_id')
            and 'push_outbox' in (connector.get('capabilities') or []))


def reminder_due_lag(reminder_times):
    # Legacy timestamps can use Z or a local UTC offset. Compare instants, not strings.
    oldest = min((datetime.fromisoformat(t.replace('Z', '+00:00')).timestamp() for t in reminder_times), default=None)
    return max(0, time.time() - oldest) if oldest is not None else 0


class IMGateway:
    """Universal IM connector registry, inbound router, media/file adapter, and outbox router."""

    def __init__(self, app):
        self.app = app
        self.store = app.store
        # Only the gateway's own synchronous Webhook sends can claim a routine or MOA notification.
        # Revalidation and claim are serialized by the writer, never the network I/O.
        self._routine_webhooks_inflight = set()
        self._moa_webhooks_inflight = set()
        self._moa_jobs_inflight = set()

    def register_connector(self, payload):
        if not isinstance(payload, dict):
            raise ValueError('连接器注册请求必须为 JSON 对象')
        allowed = {'connector_id', 'platform', 'display_name', 'capabilities', 'webhook_url', 'webhook_secret', 'metadata'}
        if set(payload) - allowed:
            raise ValueError('连接器注册包含不支持的字段')
        cid = validate_connector_id(payload.get('connector_id'))
        platform = validate_platform(payload.get('platform') or cid)
        display_name = string(payload.get('display_name') or platform.upper(), 'display_name', 80)
        capabilities = validate_capabilities(payload.get('capabilities'))
        webhook_url = validate_webhook_url(payload.get('webhook_url') or '')
        webhook_secret = ''
        if payload.get('webhook_secret') is not None:
            if not isinstance(payload['webhook_secret'], str) or len(payload['webhook_secret']) > 256:
                raise ValueError('webhook_secret 必须为不超过 256 字符的字符串')
            webhook_secret = payload['webhook_secret'].strip()
        metadata = dict(payload.get('metadata')) if isinstance(payload.get('metadata'), dict) else {}
        if platform in AUTOMATION_PLATFORMS:
            metadata['connector_kind'] = 'automation'
        if len(json.dumps(metadata, ensure_ascii=False)) > 4096:
            raise ValueError('metadata 超过 4 KiB 上限')
        rec = self.store.register_im_connector(
            cid,
            platform=platform,
            display_name=display_name,
            capabilities=capabilities,
            webhook_url=webhook_url,
            webhook_secret=webhook_secret,
            metadata=metadata,
        )
        return {'connector': self._public_connector(rec)}

    def _public_connector(self, rec, *, primary=None):
        if primary is None:
            primary = self.resolve_primary_connector()
        bound = bool(rec.get('bound_sender_id'))
        return {
            'connector_id': rec['connector_id'],
            'platform': rec['platform'],
            'display_name': rec['display_name'],
            'capabilities': rec['capabilities'],
            'linked': bound,
            'sender_hash': _sha256(rec['bound_sender_id'])[:16] if bound else '',
            'has_webhook': bool(rec.get('webhook_url')),
            'primary': rec['connector_id'] == primary,
            'last_seen_at': rec.get('last_seen_at') or '',
            'last_message_at': rec.get('last_message_at'),
            'metadata': rec.get('metadata') or {},
        }

    def list_connectors(self):
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            primary = self.resolve_primary_connector(connectors=rows)
            return {
                'primary_connector': primary,
                'connectors': [self._public_connector(r, primary=primary) for r in rows],
            }

    def delete_connector(self, connector_id):
        cid = validate_connector_id(connector_id)
        self.store.delete_im_connector(cid)
        return {'ok': True, 'connector_id': cid}

    def routing_status(self):
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            configured = self.store.im_primary_connector()
            effective = self.resolve_primary_connector(connectors=rows, configured=configured)
            return {
                'configured_primary': configured,
                'effective_primary': effective,
                'connectors': [self._public_connector(r, primary=effective) for r in rows],
            }

    def set_routing(self, payload):
        if not isinstance(payload, dict) or set(payload) != {'primary_connector'}:
            raise ValueError('路由设置仅接受 primary_connector 字段')
        raw = payload['primary_connector']
        if raw in ('', None):
            self.store.set_im_primary_connector('')
        else:
            cid = validate_connector_id(raw)
            rec = self.store.get_im_connector(cid)
            if is_automation_connector(rec):
                raise ValueError('自动化连接器不能设为人类主通知通道')
            self.store.set_im_primary_connector(cid)
        return self.routing_status()

    def resolve_primary_connector(self, *, connectors=None, configured=None):
        with self.store.read_connection():
            if configured is None:
                configured = self.store.im_primary_connector()
            if connectors is None:
                connectors = self.store.list_im_connectors()
            eligible = [c for c in connectors if _can_receive_owner_push(c)]
            if configured:
                for c in eligible:
                    if c['connector_id'] == configured:
                        return configured
            for c in eligible:
                if c['connector_id'] == 'wechat':
                    return 'wechat'
            if eligible:
                eligible.sort(key=lambda c: c.get('last_message_at') or c.get('updated_at') or '', reverse=True)
                return eligible[0]['connector_id']
            return ''

    def validate_receive_message_payload(self, payload):
        """Validate POST /api/v1/im/messages payload synchronously before SSE negotiation."""
        if not isinstance(payload, dict):
            raise ValueError('消息体必须为 JSON 对象')
        allowed = {
            'connector_id', 'platform', 'sender_id', 'message_id', 'text',
            'received_at', 'modality', 'direct_message', 'quoted_assistant',
            'pending_file_import', 'metadata',
        }
        if set(payload) - allowed:
            raise ValueError('IM 消息包含不支持的字段')
        cid = validate_connector_id(payload.get('connector_id'))
        platform = validate_platform(payload.get('platform') or cid)
        sender = string(payload.get('sender_id'), 'sender_id', 200)
        message_id = string(payload.get('message_id'), 'message_id', 200)
        text = chat_text(payload.get('text'))
        modality = payload.get('modality', 'text')
        if modality not in ('text', 'voice'):
            raise ValueError('modality 仅支持 text 或 voice')
        direct_msg = payload.get('direct_message', True)
        if type(direct_msg) is not bool:
            raise ValueError('direct_message 必须为布尔值')
        quoted_assistant = payload.get('quoted_assistant', False)
        if type(quoted_assistant) is not bool:
            raise ValueError('quoted_assistant 必须为布尔值')
        pending_file_import = payload.get('pending_file_import', False)
        if type(pending_file_import) is not bool:
            raise ValueError('pending_file_import 必须为布尔值')
        return cid, platform, sender, message_id, text, modality, direct_msg, quoted_assistant, pending_file_import

    def receive_message(self, payload, *, deadline=None, progress_cb=None):
        """Channel-agnostic inbound message entry point for POST /api/v1/im/messages."""
        cid, platform, sender, message_id, text, modality, direct_msg, quoted_assistant, pending_file_import = (
            self.validate_receive_message_payload(payload)
        )

        mode_snapshot = self.app.agent.mode
        channel = channel_for(cid, sender)

        is_automation = False
        spec = help_commands.parse_help_command(text)
        with self.app.agent._message_guard((channel, message_id)):
            if self.app.agent.managed_billing:
                with self.store.read_connection():
                    pre_conn = self.store.get_im_connector(cid, required=False)
                    pre_auto = bool(
                        (pre_conn is not None and is_automation_connector(pre_conn))
                        or platform in AUTOMATION_PLATFORMS
                    )
                    pre_bound = ''
                    if not pre_auto:
                        pre_bound = (
                            (pre_conn.get('bound_sender_id') if pre_conn is not None else '')
                            or (self.app.meta_get('wechat_sender') if cid == 'wechat' else '')
                            or ''
                        )
                standalone_pre = direct_msg and modality == 'text' and not quoted_assistant
                blocked = self.app.evaluate_managed_message_policy(
                    text=text,
                    sender=sender,
                    bound_sender=pre_bound,
                    message_id=message_id,
                    is_automation=pre_auto,
                    standalone_text=standalone_pre,
                    modality=modality,
                    mode_snapshot=mode_snapshot,
                    connector_id=cid,
                    channel=channel,
                )
                if blocked is not None:
                    return blocked

            with self.store.transaction():
                conn = self.store.get_im_connector(cid, required=False)
                if conn is None:
                    init_meta = {'connector_kind': 'automation'} if platform in AUTOMATION_PLATFORMS else {}
                    conn = self.store.register_im_connector(
                        cid,
                        platform=platform,
                        display_name=platform.upper(),
                        capabilities=list(DEFAULT_CAPABILITIES),
                        metadata=init_meta,
                    )
                if is_automation_connector(conn) or platform in AUTOMATION_PLATFORMS:
                    is_automation = True
                else:
                    previous = conn.get('bound_sender_id') or (self.app.meta_get('wechat_sender') if cid == 'wechat' else '')
                    if previous and previous != sender:
                        raise PermissionError(f'连接器 {cid} 已绑定其他主人身份，拒绝外部消息')
                    prior = self.store.db.execute(
                        'SELECT text, result FROM messages WHERE channel=? AND external_id=?',
                        (channel, message_id),
                    ).fetchone()
                    if prior is not None:
                        if prior['text'] != text:
                            raise ValueError('相同 message_id 不能用于不同内容')
                        if prior['result'] is not None:
                            if self.app.agent.metrics is not None:
                                self.app.agent.metrics.inc('pa_agent_replays_total')
                            out = _public_chat_result(json.loads(prior['result']), replayed=True)
                            out['connector_id'] = cid
                            return out
                    bound_before = (previous == sender)
                    standalone_text = direct_msg and modality == 'text' and not quoted_assistant
                    if spec is not None:
                        allowed = bound_before and standalone_text
                        result = self.app.agent.commit_help_turn(
                            channel=channel, message_id=message_id, text=text, spec=spec,
                            allowed=allowed, verified_owner=allowed, is_standalone=standalone_text,
                            modality=modality, mode_snapshot=mode_snapshot,
                        )
                        if prior is not None or (not bound_before and (not standalone_text or pending_file_import)):
                            result['connector_id'] = cid
                            return result
                    elif (modality == 'voice' or not direct_msg or quoted_assistant or pending_file_import) and not bound_before:
                        raw, _ = self.store.ingest(channel, message_id, text)
                        bind_hint = (
                            '首次绑定请先发送一条独立文字消息（例如“你好”），绑定完成后即可直接发语音交流。'
                            if modality == 'voice'
                            else '首次绑定请发送一条直接私聊文字消息，转发或回复消息不能建立主人身份绑定。'
                        )
                        result = {
                            'reply': bind_hint,
                            'mode': mode_snapshot, 'items': [], 'replayed': False,
                            'control_turn': 'bind_required', 'modality': modality,
                        }
                        self.store.mark_memory_turn(raw['id'])
                        self.store.finish(raw['id'], result)
                        out = _public_chat_result(result)
                        out['connector_id'] = cid
                        return out
                    self.store.bind_im_connector_sender(cid, sender, touch_message=True)
                    if cid == 'wechat':
                        if not bound_before:
                            self.app.meta_set('wechat_sender', sender)
                        self.app.meta_set('wechat_last_message_at', now_iso())
                    if spec is not None:
                        result['connector_id'] = cid
                        return result
                    if not previous:
                        # Persist the first turn with its binding so a restart before chat
                        # cannot reinterpret this message as one from an established owner.
                        self.store.ingest(channel, message_id, text)

            if not is_automation:
                standalone_ok = (
                    direct_msg and modality == 'text' and bound_before
                    and not quoted_assistant and not pending_file_import
                )
                try:
                    res = self.app.agent.chat(
                        text,
                        message_id,
                        channel=channel,
                        standalone_text=standalone_ok,
                        input_modality=modality,
                        standalone_voice=(direct_msg and modality == 'voice' and bound_before and not quoted_assistant),
                        case_quote_verified=(quoted_assistant and modality == 'text' and bound_before),
                        pending_file_import=(pending_file_import and bound_before),
                        allow_proactive_run=standalone_ok,
                        deadline=deadline,
                        progress_cb=progress_cb,
                    )
                except ModelError as exc:
                    if self.app.agent.managed_billing and (exc.kind == 'billing_exhausted' or exc.http_status == 402):
                        out = _public_chat_result({
                            'reply': managed_billing.format_actionable_402_reply(
                                code=exc.billing_code,
                                detail=str(exc),
                                tenant_id=getattr(self.app, 'tenant_id', None),
                                public_pay_url=getattr(self.app, 'public_pay_url', None),
                            ),
                            'mode': mode_snapshot, 'items': [], 'replayed': False,
                        }, channel=channel)
                        out['connector_id'] = cid
                        return out
                    raise
                res['connector_id'] = cid
                return res

        # Automation connectors NEVER bind human owner identity, NEVER affect primary routing,
        # and run strictly under the isolated external chat policy (outside any DB transaction).
        try:
            ext_res = self.app.agent.external_chat(
                [{'role': 'user', 'content': text}],
                target=getattr(self.app, 'mcp_policy', None).external_model_target
                if getattr(self.app, 'mcp_policy', None) is not None else 'default',
            )
        except ModelError as exc:
            if self.app.agent.managed_billing and (exc.kind == 'billing_exhausted' or exc.http_status == 402):
                return {
                    'reply': '当前账号模型额度不足或服务已暂停，暂不可执行自动对话，请联系管理员处理。',
                    'mode': mode_snapshot,
                    'items': [],
                    'replayed': False,
                    'connector_id': cid,
                }
            raise
        return {
            'reply': ext_res['reply'],
            'mode': ext_res['mode'],
            'items': [],
            'replayed': False,
            'connector_id': cid,
        }

    def _require_active_billing(self):
        if self.app.agent.managed_billing:
            self.app.query_managed_billing_account(require_active=True)

    def analyze_media(self, payload):
        """Channel-agnostic multimodal analysis / voice ASR for POST /api/v1/im/media."""
        if not isinstance(payload, dict):
            raise ValueError('媒体请求必须为 JSON 对象')
        allowed = {'connector_id', 'request_id', 'kind', 'data_base64', 'mode'}
        if set(payload) - allowed:
            raise ValueError('IM 媒体请求包含不支持的字段')
        cid = validate_connector_id(payload.get('connector_id') or 'generic')
        canon_id = canonical_media_request_id(cid, payload.get('request_id'))
        forwarded = {
            'request_id': canon_id,
            'kind': payload.get('kind'),
            'data_base64': payload.get('data_base64'),
        }
        if 'mode' in payload:
            forwarded['mode'] = payload['mode']
        self._require_active_billing()
        res = self.app.wechat_media.analyze(forwarded)
        return {**res, 'request_id': canon_id, 'connector_id': cid}

    def complete_image_turn(self, payload):
        """Channel-agnostic Stage-2 image + caption turn for POST /api/v1/im/image-turn."""
        if not isinstance(payload, dict):
            raise ValueError('图片回合请求格式无效')
        allowed = {'connector_id', 'platform', 'sender_id', 'message_id', 'image_attachments',
                   'caption', 'caption_trusted', 'received_at'}
        if set(payload) - allowed:
            raise ValueError('IM 图片回合请求包含不支持的字段')
        cid = validate_connector_id(payload.get('connector_id'))
        platform = validate_platform(payload.get('platform') or cid)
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
            if not isinstance(entry, dict) or not {'request_id', 'seq'} <= set(entry) or set(entry) - {'request_id', 'seq'}:
                raise ValueError('image_attachments 项必须仅包含 request_id 与 seq')
            seq = entry['seq']
            raw_req_id = entry['request_id']
            if type(seq) is not int or not 0 <= seq < 64 or seq in seen_seqs:
                raise ValueError('图片附件序号无效或重复')
            canon_id = canonical_media_request_id(cid, raw_req_id)
            if canon_id in seen_ids:
                raise ValueError('图片附件标识重复')
            seen_seqs.add(seq)
            seen_ids.add(canon_id)
            ordered.append((seq, canon_id))
        ordered.sort(key=lambda pair: pair[0])

        self._require_active_billing()
        with self.store.transaction():
            conn = self.store.get_im_connector(cid, required=False)
            if conn is None:
                conn = self.store.register_im_connector(cid, platform=platform, display_name=platform.upper())
            if is_automation_connector(conn) or platform in AUTOMATION_PLATFORMS:
                raise PermissionError('自动化连接器不能执行主人图片回合')
            previous = conn.get('bound_sender_id') or (self.app.meta_get('wechat_sender') if cid == 'wechat' else '')
            if previous and previous != sender:
                raise PermissionError(f'连接器 {cid} 已绑定其他主人身份')
            bound = (previous == sender)
            if bound:
                self.store.bind_im_connector_sender(cid, sender, touch_message=True)
                if cid == 'wechat':
                    self.app.meta_set('wechat_last_message_at', now_iso())

        extracted_items = []
        for seq, req_id in ordered:
            obj = self.app.wechat_media.get_extracted_object(req_id)
            if obj is None:
                raise ValueError('图片尚未完成阶段一结构化提取')
            extracted_items.append({'seq': seq, **obj})
        if not bound:
            fallback = '\n\n'.join('【图片内容】\n' + item['analysis'] for item in extracted_items)[:5800]
            return {'reply': fallback, 'mode': self.app.agent.mode, 'items': [], 'replayed': False, 'connector_id': cid}

        channel = channel_for(cid, sender)
        res = self.app.agent.image_turn(
            channel=channel,
            message_id=message_id,
            extracted_items=extracted_items,
            caption=caption,
            caption_trusted=caption_trusted,
        )
        res['connector_id'] = cid
        return res

    def upload_file(self, payload, *, role='admin'):
        """Channel-agnostic file upload into Material Inbox for POST /api/v1/im/files."""
        if not isinstance(payload, dict):
            raise ValueError('文件上传请求必须为 JSON 对象')
        allowed = {'connector_id', 'request_id', 'file', 'bridge_context'}
        if set(payload) - allowed:
            raise ValueError('IM 文件上传包含不支持的字段')
        cid = validate_connector_id(payload.get('connector_id') or 'generic')
        req_id = payload.get('request_id')
        if not isinstance(req_id, str) or not REQUEST_ID_RE.fullmatch(req_id.strip()):
            raise ValueError('request_id 格式无效')
        req_clean = req_id.strip()
        self._require_active_billing()
        raw_ctx = payload.get('bridge_context')
        if cid == 'wechat':
            canonical_req_id = req_clean if req_clean.startswith('wechat-file-') else f'im-{cid}-{req_clean}'
            body = {
                'request_id': canonical_req_id,
                'source': 'wechat_file',
                'file': payload.get('file'),
            }
            if raw_ctx is not None:
                body['bridge_context'] = raw_ctx
            res = self.app.inbox.upload(body, role=role)
            return {**res, 'connector_id': cid}

        trusted_im_ctx = None
        if raw_ctx is not None:
            if getattr(self.app, 'tenant_mode', False) or role != 'admin':
                raise ValueError('收集请求包含不支持的字段')
            if not isinstance(raw_ctx, dict):
                raise ValueError('bridge_context 格式无效')
            ctx_allowed = {'sender_id', 'parent_message_id', 'seq', 'has_caption'}
            if not {'sender_id', 'parent_message_id', 'seq'} <= set(raw_ctx) or set(raw_ctx) - ctx_allowed:
                raise ValueError('bridge_context 字段无效')
            sender_id = string(raw_ctx.get('sender_id'), 'sender_id', 200)
            parent_message_id = string(raw_ctx.get('parent_message_id'), 'parent_message_id', 200)
            seq = raw_ctx.get('seq')
            if type(seq) is not int or not 0 <= seq < 64:
                raise ValueError('bridge_context.seq 无效')
            has_caption = raw_ctx.get('has_caption', False)
            if type(has_caption) is not bool:
                raise ValueError('bridge_context.has_caption 必须为布尔值')
            expected_req = 'im-file-' + _sha256(f'{parent_message_id}/{seq}')
            if req_clean != expected_req:
                raise ValueError('IM 文件 request_id 与父消息附件序号不匹配')
            with self.store.read_connection():
                conn_rec = self.store.get_im_connector(cid, required=False)
            if conn_rec is None:
                raise PermissionError(f'连接器 {cid} 尚未注册')
            if is_automation_connector(conn_rec):
                raise PermissionError('自动化连接器无权绑定主人对话文件上下文')
            bound_sender = str(conn_rec.get('bound_sender_id') or '').strip()
            if not bound_sender:
                raise PermissionError(f'连接器 {cid} 尚未建立可信主人绑定')
            if bound_sender != sender_id:
                raise PermissionError(f'连接器 {cid} 已绑定其他主人身份')
            canonical_req_id = f'im-{cid}-{_sha256(sender_id)[:16]}-{req_clean}'
            trusted_im_ctx = {
                'connector_id': cid,
                'sender_id': sender_id,
                'channel': channel_for(cid, sender_id),
                'parent_message_id': parent_message_id,
                'seq': seq,
                'has_caption': has_caption,
            }
        else:
            canonical_req_id = f'im-{cid}-{req_clean}'
        body = {
            'request_id': canonical_req_id,
            'source': 'im_file',
            'file': payload.get('file'),
        }
        res = self.app.inbox.upload(body, role=role, trusted_im_context=trusted_im_ctx)
        return {**res, 'connector_id': cid}

    def _target_connector_for_delivery(self, source_channel='', explicit_connector=''):
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            connectors = {c['connector_id']: c for c in rows}
            primary = self.resolve_primary_connector(connectors=rows)
            for candidate in (explicit_connector, connector_from_channel(source_channel), primary):
                if not candidate:
                    continue
                c = connectors.get(candidate)
                if _can_receive_owner_push(c):
                    return c
            return None

    def _target_connector_for_moa(self, source_channel=''):
        """Strict source-channel affinity for MOA notifications.

        If the MOA job originated from an IM channel (`wechat:<hash>` or `im:<cid>:<hash>`),
        deliver ONLY to that exact connector AND exact bound sender hash — never misroute
        onto primary or a rebound connector if the original connector was deleted or changed.
        Only explicitly recognized non-IM origins (`debug`, `web`, `dashboard`, `cli`) fall back
        to the primary connector; missing or malformed channels fail closed (return None).
        """
        raw = (source_channel or '').strip()
        src_cid, src_hash = parse_im_channel(raw)
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            connectors = {c['connector_id']: c for c in rows}
            if src_cid and src_hash:
                c = connectors.get(src_cid)
                if (_can_receive_owner_push(c)
                        and _sha256(c['bound_sender_id']) == src_hash):
                    return c
                return None
            if raw not in VALID_NON_IM_MOA_CHANNELS:
                return None
            primary = self.resolve_primary_connector(connectors=rows)
            if primary:
                c = connectors.get(primary)
                if _can_receive_owner_push(c):
                    return c
            return None

    def _target_connector_for_proactive(self, source_channel=''):
        """Strict IM affinity for private proactive actions; primary routing for recognized system origins.

        IM-originated actions (`wechat:<hash>` or `im:<cid>:<hash>`) require the EXACT connector_id,
        EXACT bound sender SHA-256 hash, and `push_outbox` capability — otherwise return None (hold untouched).
        System origins (`''`, `'watch'`, `'proactive'`, `'dashboard'`, `'debug'`, `'web'`) route to the
        current eligible primary connector. Unknown non-system channels fail closed (return None).
        """
        raw = (source_channel or '').strip()
        src_cid, src_hash = parse_im_channel(raw)
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            connectors = {c['connector_id']: c for c in rows}
            if src_cid and src_hash:
                c = connectors.get(src_cid)
                if (_can_receive_owner_push(c)
                        and _sha256(c['bound_sender_id']) == src_hash):
                    return c
                return None
            if raw not in SYSTEM_PROACTIVE_CHANNELS:
                return None
            primary = self.resolve_primary_connector(connectors=rows)
            if primary:
                c = connectors.get(primary)
                if _can_receive_owner_push(c):
                    return c
            return None

    def _proactive_route_resolver(self, arow, _drow=None):
        src = ''
        if arow is not None:
            src = arow['source_channel'] if isinstance(arow, dict) else arow['source_channel']
        return self._target_connector_for_proactive(src or '')

    def _target_connector_for_reminder(self, item):
        return self._target_connector_for_delivery(source_channel=(item or {}).get('source_channel') or '')

    def _routine_source_channel(self, routine):
        src_msg = self.store.get_message(routine['source_message_id']) if (routine or {}).get('source_message_id') else None
        return (src_msg or {}).get('channel') or ''

    def _target_connector_for_routine(self, routine):
        return self._target_connector_for_delivery(self._routine_source_channel(routine))

    def _notification_source_channel(self, delivery):
        src_type = delivery['source_type']
        src_id = delivery['source_id']
        try:
            if src_type == 'moa_job':
                return self.store.get_moa_job(src_id).get('channel') or ''
            if src_type == 'feature_job':
                return self.store.get_feature_job(src_id).get('channel') or ''
            if src_type == 'download_job':
                dm = getattr(self.app, 'downloads', None)
                if dm is not None:
                    job = dm.get(src_id)
                    if job:
                        return job.get('channel') or ''
                return ''
        except KeyError:
            pass
        return ''

    def _target_connector_for_download_job(self, source_channel=''):
        """Strict originating-IM affinity for async download notifications (NEVER falls back to primary)."""
        src_cid, src_hash = parse_im_channel(source_channel)
        if not (src_cid and src_hash):
            return None
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            connectors = {c['connector_id']: c for c in rows}
            c = connectors.get(src_cid)
            if _can_receive_owner_push(c) and _sha256(c['bound_sender_id']) == src_hash:
                return c
            return None

    def _target_connector_for_system_notification(self, delivery):
        if delivery['source_type'] == 'moa_job':
            try:
                job = self.store.get_moa_job(delivery['source_id'])
            except (KeyError, ValueError):
                # Notification source IDs can be longer than valid MOA job IDs.
                return None
            return self._target_connector_for_moa(job.get('channel') or '')
        channel = self._notification_source_channel(delivery)
        if delivery['source_type'] == 'download_job':
            return self._target_connector_for_download_job(channel)
        if delivery['source_type'] == 'grokbot_mcp':
            return self._target_connector_for_proactive('proactive')
        return self._target_connector_for_delivery(channel)

    def watch_push_capability(self):
        """Describe real active push routing for Watch alerts (single source of truth with _proactive_route_resolver)."""
        with self.store.read_connection():
            rows = self.store.list_im_connectors()
            push_targets = {c['connector_id']: c for c in rows if _can_receive_owner_push(c)}
            target = push_targets.get(self.resolve_primary_connector(connectors=rows))
            return {
                'mode': 'host',
                'has_push': target is not None,
                'primary_connector': target['connector_id'] if target else '',
                'primary_platform': target['platform'] if target else '',
                'push_count': len(push_targets),
            }

    def outbox(self, *, connector_id=None):
        """Return pending proactive/reminder/routine/MOA deliveries routed to a connector (or preview all)."""
        filter_cid = validate_connector_id(connector_id) if connector_id else None
        if self.app.agent.managed_billing:
            try:
                self.app.query_managed_billing_account(require_active=True)
            except ModelError:
                self.app.metrics.set_gauge('pa_reminders_due_lag_seconds', 0)
                return {'items': [], 'connector_id': filter_cid or ''}
        self.store.queue_due()

        connectors = {c['connector_id']: c for c in self.store.list_im_connectors()}
        has_any_push_target = any(
            _can_receive_owner_push(c) for c in connectors.values()
        )
        if not has_any_push_target:
            with self.store.transaction():
                # Keep IM-sourced work queued while its connector is offline or has lost
                # push capability. Dashboard reminders retain their visible no-sender state.
                if not self.resolve_primary_connector():
                    unsourced = []
                    for d in self.store.list_outbox('queued'):
                        try:
                            item = self.store.get_item(d['item_id'], history=False)
                        except KeyError:
                            continue
                        if not connector_from_channel(item['source_channel']):
                            unsourced.append(d)
                    for d in self.store.list_routine_deliveries('queued'):
                        if d['id'] in self._routine_webhooks_inflight:
                            continue
                        try:
                            rt = self.store.get_routine(d['routine_id'])
                        except KeyError:
                            continue
                        if not connector_from_channel(self._routine_source_channel(rt)):
                            # Never prematurely block legacy duplicate briefing rows so real in-flight ACKs stay valid.
                            if self.store.routine_delivery_slot_eligible(d, rt, conn=self.store.db):
                                unsourced.append(d)
                    unsourced.extend(
                        d for d in self.store.iter_queued_system_notifications()
                        if d['source_type'] not in {'moa_job', 'download_job'} and not connector_from_channel(self._notification_source_channel(d))
                    )
                    for d in unsourced:
                        try:
                            self.store.mark_delivery(d['id'], 'blocked', '尚未绑定任何支持主动推送的 IM 连接器')
                        except KeyError:
                            continue
            self.app.metrics.set_gauge('pa_reminders_due_lag_seconds', 0)
            return {'items': [], 'connector_id': filter_cid or ''}

        # A concurrent ACK, deletion or route change may invalidate a row after listing.
        # Use the same WAL revalidation and masking as the single-item endpoint.
        def active_details(rows):
            for delivery in rows:
                try:
                    detail, _ = self._delivery_for_connector(delivery['id'], filter_cid)
                except KeyError:
                    continue
                if detail.pop('active'):
                    yield detail

        result = list(active_details(self.store.list_outbox('queued')))
        result.extend(active_details(self.store.list_routine_deliveries('queued')))
        reminder_times = [d['scheduled_for'] for d in result]
        result.extend(islice(active_details(self.store.iter_queued_system_notifications()), 1000))

        # Proactive Engine & Watch Radar L2 deliveries:
        # - With connector_id: reserve eligible rows for this connector (non-starving across foreign rows).
        # - Without connector_id: read-only preview without reserving or mutating state.
        proactive_items = self.store.list_proactive_deliveries_for_outbox(
            now=self.app.agent.now(),
            route_resolver=self._proactive_route_resolver,
            filter_connector_id=filter_cid,
            reserve=bool(filter_cid),
            limit=20,
        )
        for p in proactive_items:
            target = p.get('_route_target')
            if not target:
                continue
            act_kind = p.get('action_kind') or 'proactive'
            entry = {
                'id': p['id'],
                'kind': 'watch_alert' if act_kind == 'watch_alert' else 'proactive',
                'proactive_kind': act_kind,
                'action_id': p['action_id'],
                'connector_id': target['connector_id'],
                'platform': target['platform'],
                'recipient_id': target['bound_sender_id'],
                'text': p['text'],
                'authorized': bool(filter_cid),
                'scheduled_for': p.get('scheduled_for') or p['created_at'],
            }
            if not filter_cid:
                entry['preview'] = True
            result.append(entry)

        self.app.metrics.set_gauge('pa_reminders_due_lag_seconds', reminder_due_lag(reminder_times))
        return {'items': result, 'connector_id': filter_cid or ''}

    def outbox_item(self, delivery_id, *, connector_id=None):
        """Revalidate (and for proact-* with connector_id, atomically authorize) a pending delivery."""
        if self.app.agent.managed_billing:
            try:
                self.app.query_managed_billing_account(require_active=True)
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
        if str(delivery_id).startswith('proact-'):
            filter_cid = validate_connector_id(connector_id) if connector_id else None
            if filter_cid is None:
                # Omitted connector_id is strictly a read-only preview (never authorizes or burns quota).
                drow, arow = self.store.get_proactive_delivery_with_action(delivery_id)
                if drow is None:
                    raise KeyError('发送记录不存在')
                act_kind = (arow or {}).get('kind') or 'proactive'
                return {
                    'id': drow['id'],
                    'kind': 'watch_alert' if act_kind == 'watch_alert' else 'proactive',
                    'proactive_kind': act_kind,
                    'action_id': drow['action_id'],
                    'active': False,
                    'authorized': False,
                    'preview': True,
                    'reason': 'connector_id_required',
                    'connector_id': '',
                    'platform': '',
                    'recipient_id': '',
                    'text': '',
                    'attempt_id': '',
                    'scheduled_for': drow.get('scheduled_for') or drow['created_at'],
                }
            auth = self.store.authorize_proactive_delivery(
                delivery_id,
                now=self.app.agent.now(),
                reserve=True,
                connector_id=filter_cid,
                route_resolver=self._proactive_route_resolver,
            )
            if auth is None:
                raise KeyError('发送记录不存在')
            d = auth['delivery']
            active = bool(auth['active'])
            target = auth.get('target') if active else None
            _, arow = self.store.get_proactive_delivery_with_action(delivery_id)
            act_kind = (arow or {}).get('kind') or 'proactive'
            return {
                'id': d['id'],
                'kind': 'watch_alert' if act_kind == 'watch_alert' else 'proactive',
                'proactive_kind': act_kind,
                'action_id': d['action_id'],
                'active': active,
                'authorized': active,
                'reason': auth.get('reason') or '',
                'connector_id': target['connector_id'] if target else '',
                'platform': target['platform'] if target else '',
                'recipient_id': target['bound_sender_id'] if target else '',
                'text': d['text'] if active else '',
                'attempt_id': auth.get('attempt_id') or '' if active else '',
                'scheduled_for': d.get('scheduled_for') or d['created_at'],
            }
        detail, _ = self._delivery_for_connector(delivery_id, connector_id)
        return detail

    def _delivery_for_connector(self, delivery_id, connector_id):
        """Return the masked public detail and, for the matching connector, the stored state (pure WAL read)."""
        detail, stored_state, _ = self._delivery_for_connector_state(delivery_id, connector_id)
        return detail, stored_state

    def _delivery_for_connector_state(self, delivery_id, connector_id):
        """Return (detail, stored_state_if_matched, ack_eligible) from one consistent WAL read snapshot."""
        filter_cid = validate_connector_id(connector_id) if connector_id else None
        # A POST can settle and release its claim while the WAL snapshot still says queued.
        moa_claimed_at_start = delivery_id in self._moa_webhooks_inflight
        with self.store.read_connection() as conn:
            row = conn.execute('SELECT * FROM outbox WHERE id=?', (delivery_id,)).fetchone()
            if row is not None:
                item = self.store.get_item(row['item_id'], history=False)
                target = self._target_connector_for_reminder(item)
                matched = target is not None and (not filter_cid or target['connector_id'] == filter_cid)
                active = bool(
                    matched and row['status'] == 'queued'
                    and item['status'] in {'open', 'waiting'}
                    and item['next_followup'] == row['scheduled_for']
                )
                return {
                    'id': row['id'], 'kind': 'reminder', 'active': active, 'authorized': active,
                    'connector_id': target['connector_id'] if (active and target) else '',
                    'platform': target['platform'] if (active and target) else '',
                    'recipient_id': target['bound_sender_id'] if (active and target) else '',
                    'text': row['text'] if active else '',
                    'scheduled_for': row['scheduled_for'], 'item_id': row['item_id'],
                }, (row['status'] if matched else None), active
            rrow = conn.execute('SELECT * FROM routine_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if rrow is not None:
                routine = self.store.get_routine(rrow['routine_id'])
                target = self._target_connector_for_routine(routine)
                matched = target is not None and (not filter_cid or target['connector_id'] == filter_cid)
                slot_eligible = self.store.routine_delivery_slot_eligible(rrow, routine, conn=conn)
                available = (matched and rrow['status'] == 'queued' and routine['enabled']
                             and delivery_id not in self._routine_webhooks_inflight)
                active = bool(available and slot_eligible)
                # Keep real in-flight ACKs reconcilable for legacy duplicate briefing rows on the matching connector,
                # while keeping wrong connectors, paused routines, and stale items strictly denied.
                legacy_ack_ok = bool(
                    available and routine['kind'] == 'briefing' and not slot_eligible
                )
                return {
                    'id': rrow['id'], 'kind': 'routine', 'active': active, 'authorized': active,
                    'connector_id': target['connector_id'] if (active and target) else '',
                    'platform': target['platform'] if (active and target) else '',
                    'recipient_id': target['bound_sender_id'] if (active and target) else '',
                    'text': rrow['text'] if active else '',
                    'scheduled_for': rrow['scheduled_for'], 'routine_id': rrow['routine_id'],
                }, (rrow['status'] if matched else None), (active or legacy_ack_ok)
            srow = conn.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone()
            if srow is None:
                raise KeyError('发送记录不存在')
            target = self._target_connector_for_system_notification(srow)
            matched = target is not None and (not filter_cid or target['connector_id'] == filter_cid)
            inflight_moa = srow['source_type'] == 'moa_job' and (
                moa_claimed_at_start or delivery_id in self._moa_webhooks_inflight
                or srow['source_id'] in self._moa_jobs_inflight
            )
            active = bool(matched and srow['status'] == 'queued' and not inflight_moa)
            return {
                'id': srow['id'], 'kind': 'notification', 'active': active, 'authorized': active,
                'connector_id': target['connector_id'] if (active and target) else '',
                'platform': target['platform'] if (active and target) else '',
                'recipient_id': target['bound_sender_id'] if (active and target) else '',
                'text': srow['text'] if active else '',
                'scheduled_for': srow['scheduled_for'],
                'source_type': srow['source_type'], 'source_id': srow['source_id'],
            }, (srow['status'] if matched else None), active

    def ack_outbox(self, delivery_id, payload):
        if not isinstance(payload, dict) or set(payload) - {'state', 'error', 'connector_id', 'attempt_id'}:
            raise ValueError('发送回执仅支持 state、error、connector_id 与 attempt_id 字段')
        has_cid = 'connector_id' in payload
        raw_cid = payload.get('connector_id')
        if has_cid:
            if not isinstance(raw_cid, str) or not raw_cid.strip():
                raise PermissionError('connector_id 不能为空')
            cid = validate_connector_id(raw_cid)
        else:
            cid = None
        attempt_id = payload.get('attempt_id')
        if attempt_id is not None:
            if not isinstance(attempt_id, str) or not attempt_id.strip() or len(attempt_id.strip()) > 64:
                raise ValueError('attempt_id 格式无效')
            attempt_id = attempt_id.strip()
        state = payload.get('state')

        if str(delivery_id).startswith('proact-'):
            if not cid:
                raise PermissionError('确认主动推送回执必须提供有效的 connector_id')
            with self.store.transaction():
                drow, arow = self.store.get_proactive_delivery_with_action(delivery_id)
                if drow is None:
                    raise KeyError('发送记录不存在')
                persisted_cid = drow.get('dispatch_connector_id') or ''
                if not persisted_cid:
                    # Pre-dispatch proactive delivery: reject sent/uncertain and require route match for failed/blocked.
                    if state in ('sent', 'uncertain'):
                        raise PermissionError(f'推送 {delivery_id} 尚未通过发送前授权，拒绝标记 {state}')
                    target = self._proactive_route_resolver(arow, drow)
                    if target is None or target['connector_id'] != cid:
                        raise PermissionError(f'连接器 {cid} 无权确认发送记录 {delivery_id}')
                self.store.mark_proactive_delivery(
                    delivery_id,
                    state,
                    error=payload.get('error'),
                    connector_id=cid,
                    attempt_id=attempt_id,
                    require_dispatched=True,
                )
            return {'ok': True, 'delivery_id': delivery_id}

        with self.store.transaction():
            if delivery_id in self._routine_webhooks_inflight:
                raise PermissionError('该例行正由 Webhook 投递')
            moa_claimed = delivery_id in self._moa_webhooks_inflight
            if cid is None or moa_claimed:
                srow_check = self.store.db.execute(
                    'SELECT source_type, source_id, dedupe_key, status FROM system_notifications WHERE id=?',
                    (delivery_id,),
                ).fetchone()
                if (srow_check is not None and srow_check['status'] == 'queued'
                        and srow_check['source_type'] == 'moa_job'
                        and (moa_claimed or srow_check['source_id'] in self._moa_jobs_inflight)):
                    raise PermissionError('该 MOA 通知正由 Webhook 投递')
                if cid is None and _is_moa_progress_notification(srow_check):
                    raise PermissionError('确认 MOA 进度通知回执必须提供有效的 connector_id')
            if cid is not None:
                _, stored_state, ack_eligible = self._delivery_for_connector_state(delivery_id, cid)
                if stored_state is None:
                    raise PermissionError(f'连接器 {cid} 无权确认发送记录 {delivery_id}')
                if stored_state == 'queued' and not ack_eligible and stored_state != state:
                    raise PermissionError(f'连接器 {cid} 无权确认发送记录 {delivery_id}')
            self.store.mark_delivery(delivery_id, state, payload.get('error'))
        return {'ok': True, 'delivery_id': delivery_id}

    def _post_webhook_pinned(self, target_info, raw_bytes, headers, *, timeout=10.0):
        scheme, host, port, pinned_ip, host_header, path_qs = target_info
        req_headers = {'Host': host_header, **headers}
        if scheme == 'https':
            ctx = ssl.create_default_context()
            conn = PinnedHTTPSConnection(pinned_ip, host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(pinned_ip, port, timeout=timeout)
        try:
            conn.request('POST', path_qs, body=raw_bytes, headers=req_headers)
            resp = conn.getresponse()
            resp.read(4096)
            return int(resp.status)
        finally:
            conn.close()

    def push_webhook_outbox(self, connector_id, *, timeout=10.0):
        """Active push for connectors with an HTTPS/loopback webhook_url (revalidates & pins target per item)."""
        cid = validate_connector_id(connector_id)
        conn_rec = self.store.get_im_connector(cid)
        if not (conn_rec.get('webhook_url') or ''):
            return {'pushed': 0, 'failed': 0}
        batch = self.outbox(connector_id=cid)['items']
        pushed = 0
        failed = 0
        for item in batch:
            # Re-fetch connector registration & validate resolved IP BEFORE authorizing dispatch!
            fresh_conn = self.store.get_im_connector(cid, required=False)
            if not fresh_conn:
                break
            url = fresh_conn.get('webhook_url') or ''
            secret = fresh_conn.get('webhook_secret') or ''
            if not url:
                break
            target_error = None
            try:
                target_info = _resolve_and_validate_webhook_target(url)
            except ValueError as exc:
                target_error = str(exc)[:180]

            # DNS resolution can outlive a change to the connector registration. Bind
            # the validated destination and signing key to the same snapshot as dispatch.
            with self.store.transaction():
                latest = self.store.get_im_connector(cid, required=False)
                if not latest or latest['webhook_url'] != url or latest['webhook_secret'] != secret:
                    continue
                try:
                    if target_error is not None:
                        if not item['id'].startswith('proact-') and self.outbox_item(item['id'], connector_id=cid)['active']:
                            self.ack_outbox(item['id'], {'state': 'failed', 'error': target_error, 'connector_id': cid})
                        failed += 1
                        continue
                    check = self.outbox_item(item['id'], connector_id=cid)
                except KeyError:
                    continue
                if not check['active']:
                    continue
                is_routine = check['kind'] == 'routine'
                is_moa_notif = (check['kind'] == 'notification' and check.get('source_type') == 'moa_job')
                if is_routine:
                    self._routine_webhooks_inflight.add(check['id'])
                elif is_moa_notif:
                    # Do not let a newer milestone or terminal POST overtake this job's progress.
                    self._moa_webhooks_inflight.add(check['id'])
                    self._moa_jobs_inflight.add(check['source_id'])
            try:
                state, error = self._send_authorized_webhook(check, target_info, secret, timeout)
                if is_routine:
                    # This is the result of our own authorized POST, even if the primary
                    # changed in flight. Never overwrite a concurrent pause or deletion.
                    with self.store.transaction():
                        pending = self.store.db.execute(
                            "SELECT 1 FROM routine_deliveries WHERE id=? AND routine_id=? AND status='queued'",
                            (check['id'], check['routine_id']),
                        ).fetchone()
                        if pending:
                            self.store.mark_delivery(check['id'], state, error)
                elif is_moa_notif:
                    # Settle our own authorized MOA webhook POST against the exact DB row.
                    # Never overwrite a superseded progress notification or already-terminal row.
                    with self.store.transaction():
                        srow = self.store.db.execute(
                            "SELECT status "
                            "FROM system_notifications WHERE id=? AND source_type='moa_job' AND source_id=?",
                            (check['id'], check['source_id']),
                        ).fetchone()
                        if srow is not None and srow['status'] == 'queued':
                            self.store.mark_delivery(check['id'], state, error)
                else:
                    ack = {'connector_id': cid, 'state': state, 'error': error}
                    if check.get('attempt_id'):
                        ack['attempt_id'] = check['attempt_id']
                    self.ack_outbox(check['id'], ack)
                if state == 'sent':
                    pushed += 1
                else:
                    failed += 1
            finally:
                if is_routine:
                    self._routine_webhooks_inflight.discard(check['id'])
                elif is_moa_notif:
                    self._moa_webhooks_inflight.discard(check['id'])
                    self._moa_jobs_inflight.discard(check['source_id'])
        return {'pushed': pushed, 'failed': failed}

    def _send_authorized_webhook(self, check, target_info, secret, timeout):
        body_obj = {
            'id': check['id'],
            'kind': check['kind'],
            'connector_id': check['connector_id'],
            'platform': check['platform'],
            'recipient_id': check['recipient_id'],
            'text': check['text'],
            'authorized': True,
            'scheduled_for': check['scheduled_for'],
        }
        for opt_key in ('item_id', 'routine_id', 'source_type', 'source_id', 'action_id', 'proactive_kind', 'attempt_id'):
            if check.get(opt_key):
                body_obj[opt_key] = check[opt_key]
        raw = json.dumps(body_obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        headers = {
            'Content-Type': 'application/json; charset=utf-8',
            'User-Agent': 'OpenPersonalAgent-IMGateway/1.1',
        }
        if secret:
            sig = hmac.new(secret.encode('utf-8'), raw, hashlib.sha256).hexdigest()
            headers['X-OPA-Signature'] = 'sha256=' + sig
        try:
            status = self._post_webhook_pinned(target_info, raw, headers, timeout=timeout)
        except (http.client.HTTPException, OSError, TimeoutError, ssl.SSLError) as exc:
            return 'uncertain', f'Webhook 推送异常：{str(exc)[:180]}'
        if 200 <= status < 300:
            return 'sent', None
        if 300 <= status < 500:
            reason = '拒绝重定向' if status < 400 else '拒绝投递'
            return 'failed', f'Webhook {reason}（HTTP {status}）'
        return 'uncertain', f'Webhook 服务端错误（HTTP {status}）'

    @staticmethod
    def schema():
        """Machine-readable discovery schema for third-party IM connector authors."""
        return {
            'name': 'OpenPersonalAgent IM Gateway API',
            'version': '1.1',
            'base_path': '/api/v1/im',
            'auth': 'Bearer <admin.token> for connector write/inbound/outbox/proactive-run/watch-write routes; paired device token allowed for read-only discovery & status.',
            'capabilities': sorted(VALID_CAPABILITIES),
            'outbox_kinds': ['reminder', 'routine', 'notification', 'proactive', 'watch_alert'],
            'endpoints': [
                {'method': 'GET', 'path': '/api/v1/im/schema', 'description': 'Discovery schema for IM connectors'},
                {'method': 'POST', 'path': '/api/v1/im/connectors/register', 'description': 'Register or update an IM connector'},
                {'method': 'GET', 'path': '/api/v1/im/connectors', 'description': 'List registered IM connectors and binding status'},
                {'method': 'DELETE', 'path': '/api/v1/im/connectors/:connector_id', 'description': 'Remove an IM connector registration'},
                {'method': 'GET', 'path': '/api/v1/im/routing', 'description': 'Inspect primary proactive notification connector'},
                {'method': 'POST', 'path': '/api/v1/im/routing', 'description': 'Set primary proactive notification connector'},
                {'method': 'POST', 'path': '/api/v1/im/messages', 'description': 'Send an inbound IM text/voice turn (idempotent by connector_id + sender_id + message_id)'},
                {'method': 'POST', 'path': '/api/v1/im/media', 'description': 'Analyze image/video or transcribe voice audio (transcribe|extract|analyze)'},
                {'method': 'POST', 'path': '/api/v1/im/image-turn', 'description': 'Complete a Stage-2 image + optional caption turn'},
                {'method': 'POST', 'path': '/api/v1/im/files', 'description': 'Upload an IM document attachment into the shared Material Inbox'},
                {'method': 'GET', 'path': '/api/v1/im/outbox', 'description': 'Poll pending reminders, routines, MOA, proactive, and Watch deliveries (?connector_id=<id>; omitted=preview)'},
                {'method': 'GET', 'path': '/api/v1/im/outbox/:delivery_id', 'description': 'Revalidate & authorize a single pending outbox delivery right before send (?connector_id=<id>)'},
                {'method': 'POST', 'path': '/api/v1/im/outbox/:delivery_id/ack', 'description': 'Acknowledge delivery status (sent|failed|blocked|uncertain). Authorized proactive deliveries require the connector_id and attempt_id from revalidation.'},
                {'method': 'POST', 'path': '/api/v1/im/connectors/:connector_id/push', 'description': 'Actively push pending outbox items to a connector webhook_url'},
                {'method': 'GET', 'path': '/api/v1/im/moa/settings', 'description': 'Read multi-engine MOA settings (enabled, auto_route, mode, engine)'},
                {'method': 'POST', 'path': '/api/v1/im/moa/settings', 'description': 'Atomically update MOA settings (enabled, auto_route, mode, engine)'},
                {'method': 'GET', 'path': '/api/v1/im/moa/jobs', 'description': 'List recent MOA multi-agent jobs across all IM channels'},
                {'method': 'GET', 'path': '/api/v1/im/moa/jobs/:job_id', 'description': 'Inspect full MOA job detail and full synthesized final_reply'},
                {'method': 'POST', 'path': '/api/v1/im/moa/jobs/:job_id/cancel', 'description': 'Cancel a queued or running MOA job'},
                {'method': 'GET', 'path': '/api/v1/im/proactive/settings', 'description': 'Read proactive assistant configuration (level, memory_mode, max_l2_per_day, quiet_hours)'},
                {'method': 'POST', 'path': '/api/v1/im/proactive/settings', 'description': 'Update proactive assistant configuration'},
                {'method': 'GET', 'path': '/api/v1/im/proactive/state', 'description': 'Inspect proactive status, quota, muted topics, and recent actions'},
                {'method': 'POST', 'path': '/api/v1/im/proactive/actions/:action_id/confirm', 'description': 'Confirm a draft proactive action (watch_suggest requires admin)'},
                {'method': 'POST', 'path': '/api/v1/im/proactive/actions/:action_id/dismiss', 'description': 'Dismiss a draft proactive action'},
                {'method': 'POST', 'path': '/api/v1/im/proactive/actions/:action_id/undo', 'description': 'Undo the automatic memory associated with an action'},
                {'method': 'POST', 'path': '/api/v1/im/proactive/undo', 'description': 'Idempotently undo an auto-inferred proactive memory'},
                {'method': 'POST', 'path': '/api/v1/im/proactive/run', 'description': 'Trigger a manual proactive review cycle (admin-only)'},
                {'method': 'GET', 'path': '/api/v1/im/watch/state', 'description': 'Inspect Watch Radar topics, baselines, editorial readiness, and recent events'},
                {'method': 'GET', 'path': '/api/v1/im/watch/digest', 'description': 'Read recent Watch Radar digest events (?topic=&limit=)'},
                {'method': 'POST', 'path': '/api/v1/im/watch/topics', 'description': 'Add a Watch Radar topic preset or custom feed (admin-only)'},
                {'method': 'DELETE', 'path': '/api/v1/im/watch/topics/:topic_key', 'description': 'Remove a Watch Radar topic and cancel pending alerts (admin-only)'},
                {'method': 'POST', 'path': '/api/v1/im/watch/topics/:topic_key/mute', 'description': 'Mute a Watch Radar topic for a number of days (admin-only)'},
                {'method': 'POST', 'path': '/api/v1/im/watch/topics/:topic_key/unmute', 'description': 'Resume a muted Watch Radar topic (admin-only)'},
                {'method': 'POST', 'path': '/api/v1/im/watch/bootstrap', 'description': 'Run silent baseline sync for Watch topics (async 202 or sync; admin-only)'},
                {'method': 'POST', 'path': '/api/v1/im/watch/run', 'description': 'Run incremental Watch Radar scan (async 202 or sync; admin-only)'},
            ],
        }
