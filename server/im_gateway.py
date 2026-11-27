"""Channel-agnostic IM Gateway (/api/v1/im/*) for OpenPersonalAgent.

Allows any IM platform (WeChat, Telegram, Slack, Discord, Feishu/Lark, DingTalk,
WhatsApp, Matrix, CLI, or custom webhooks) to connect to the shared personal agent
core (memory, tasks, routines, material inbox, web research, multimodal, and MOA)
while preserving strict per-connector single-owner binding and idempotent delivery.
"""
import hashlib
import hmac
import ipaddress
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from .agent import NoRedirect, _public_chat_result
from .store import now_iso, string

CONNECTOR_ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,47}$')
PLATFORM_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,31}$')
REQUEST_ID_RE = re.compile(r'^[A-Za-z0-9._:-]{1,128}$')
VALID_CAPABILITIES = frozenset({'text', 'voice', 'image', 'video', 'file', 'push_outbox', 'webhook'})
DEFAULT_CAPABILITIES = ('text', 'push_outbox')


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


def validate_webhook_url(url):
    if not url:
        return ''
    if not isinstance(url, str) or len(url) > 2000:
        raise ValueError('webhook_url 格式无效')
    cleaned = url.strip()
    if not cleaned:
        return ''
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.username or parsed.password or parsed.fragment or not parsed.hostname:
        raise ValueError('webhook_url 不能包含账号密码或片段')
    host = parsed.hostname.lower()
    is_loopback = host == 'localhost'
    try:
        ip = ipaddress.ip_address(host)
        is_loopback = is_loopback or ip.is_loopback
        if not is_loopback and (ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast):
            raise ValueError('webhook_url 不能指向私网、链路本地或保留 IP 地址')
    except ValueError as exc:
        if 'webhook_url' in str(exc):
            raise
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


class IMGateway:
    """Universal IM connector registry, inbound router, media/file adapter, and outbox router."""

    def __init__(self, app):
        self.app = app
        self.store = app.store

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
        metadata = payload.get('metadata') if isinstance(payload.get('metadata'), dict) else {}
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

    def _public_connector(self, rec):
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
        # Ensure legacy wechat binding is always reflected cleanly in the unified connector list.
        self._sync_legacy_wechat_connector()
        rows = self.store.list_im_connectors()
        return {
            'primary_connector': self.resolve_primary_connector(),
            'connectors': [self._public_connector(r) for r in rows],
        }

    def delete_connector(self, connector_id):
        cid = validate_connector_id(connector_id)
        self.store.delete_im_connector(cid)
        return {'ok': True, 'connector_id': cid}

    def routing_status(self):
        self._sync_legacy_wechat_connector()
        return {
            'configured_primary': self.store.im_primary_connector(),
            'effective_primary': self.resolve_primary_connector(),
            'connectors': [self._public_connector(r) for r in self.store.list_im_connectors()],
        }

    def set_routing(self, payload):
        if not isinstance(payload, dict) or set(payload) != {'primary_connector'}:
            raise ValueError('路由设置仅接受 primary_connector 字段')
        raw = payload['primary_connector']
        if raw in ('', None):
            self.store.set_im_primary_connector('')
        else:
            cid = validate_connector_id(raw)
            self.store.get_im_connector(cid)
            self.store.set_im_primary_connector(cid)
        return self.routing_status()

    def _sync_legacy_wechat_connector(self):
        legacy_sender = self.app.meta_get('wechat_sender')
        if not legacy_sender:
            return
        existing = self.store.get_im_connector('wechat', required=False)
        if existing is None:
            self.store.register_im_connector(
                'wechat',
                platform='wechat',
                display_name='WeChat',
                capabilities=['text', 'voice', 'image', 'video', 'file', 'push_outbox'],
            )
            self.store.bind_im_connector_sender('wechat', legacy_sender, touch_message=False)
        elif not existing.get('bound_sender_id'):
            self.store.bind_im_connector_sender('wechat', legacy_sender, touch_message=False)

    def resolve_primary_connector(self):
        self._sync_legacy_wechat_connector()
        configured = self.store.im_primary_connector()
        connectors = self.store.list_im_connectors()
        eligible = [
            c for c in connectors
            if c.get('bound_sender_id') and 'push_outbox' in (c.get('capabilities') or [])
        ]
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

    def receive_message(self, payload):
        """Channel-agnostic inbound message entry point for POST /api/v1/im/messages."""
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
        text = string(payload.get('text'), 'text', 12000)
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

        mode_snapshot = self.app.agent.mode
        channel = channel_for(cid, sender)

        with self.store.transaction():
            conn = self.store.get_im_connector(cid, required=False)
            if conn is None:
                conn = self.store.register_im_connector(
                    cid,
                    platform=platform,
                    display_name=platform.upper(),
                    capabilities=list(DEFAULT_CAPABILITIES),
                )
            previous = conn.get('bound_sender_id') or (self.app.meta_get('wechat_sender') if cid == 'wechat' else '')
            if previous and previous != sender:
                raise PermissionError(f'连接器 {cid} 已绑定其他主人身份，拒绝外部消息')
            if modality == 'voice' and previous != sender:
                raw, duplicate = self.store.ingest(channel, message_id, text)
                if duplicate and raw['result']:
                    out = _public_chat_result(raw['result'], replayed=True)
                    out['connector_id'] = cid
                    return out
                result = {
                    'reply': '首次绑定请先发送一条独立文字消息（例如“你好”），绑定完成后即可直接发语音交流。',
                    'mode': mode_snapshot, 'items': [], 'replayed': False,
                    'control_turn': 'bind_required', 'modality': 'voice',
                }
                self.store.mark_memory_turn(raw['id'])
                self.store.finish(raw['id'], result)
                out = _public_chat_result(result)
                out['connector_id'] = cid
                return out
            self.store.bind_im_connector_sender(cid, sender, touch_message=True)
            if cid == 'wechat':
                self.app.meta_set('wechat_sender', sender)
                self.app.meta_set('wechat_last_message_at', now_iso())

        bound_before = (previous == sender)
        res = self.app.agent.chat(
            text,
            message_id,
            channel=channel,
            standalone_text=(
                direct_msg and modality == 'text' and bound_before
                and not quoted_assistant and not pending_file_import
            ),
            input_modality=modality,
            standalone_voice=(direct_msg and modality == 'voice' and bound_before),
            case_quote_verified=(quoted_assistant and modality == 'text' and bound_before),
            pending_file_import=(pending_file_import and bound_before),
        )
        res['connector_id'] = cid
        return res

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

        with self.store.transaction():
            conn = self.store.get_im_connector(cid, required=False)
            if conn is None:
                conn = self.store.register_im_connector(cid, platform=platform, display_name=platform.upper())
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
        if cid == 'wechat' and req_clean.startswith('wechat-file-'):
            canonical_req_id = req_clean
        else:
            canonical_req_id = f'im-{cid}-{req_clean}'
        body = {
            'request_id': canonical_req_id,
            'source': 'wechat_file' if cid == 'wechat' else 'im_file',
            'file': payload.get('file'),
        }
        if isinstance(payload.get('bridge_context'), dict):
            body['bridge_context'] = payload['bridge_context']
        res = self.app.inbox.upload(body, role=role)
        return {**res, 'connector_id': cid}

    def _target_connector_for_delivery(self, source_channel='', explicit_connector=''):
        connectors = {c['connector_id']: c for c in self.store.list_im_connectors()}
        for candidate in (explicit_connector, connector_from_channel(source_channel), self.resolve_primary_connector()):
            if not candidate:
                continue
            c = connectors.get(candidate)
            if c and c.get('bound_sender_id') and 'push_outbox' in (c.get('capabilities') or []):
                return c
        return None

    def _target_connector_for_moa(self, source_channel=''):
        """Strict source-channel affinity for MOA notifications.

        If the MOA job originated from an IM channel (`wechat:<hash>` or `im:<cid>:<hash>`),
        deliver ONLY to that exact connector AND exact bound sender hash — never misroute
        onto primary or a rebound connector if the original connector was deleted or changed.
        Jobs without an IM source channel (e.g., Web UI) fall back to the primary connector.
        """
        src_cid, src_hash = parse_im_channel(source_channel)
        connectors = {c['connector_id']: c for c in self.store.list_im_connectors()}
        if src_cid and src_hash:
            c = connectors.get(src_cid)
            if (c and c.get('bound_sender_id')
                    and 'push_outbox' in (c.get('capabilities') or [])
                    and _sha256(c['bound_sender_id']) == src_hash):
                return c
            return None
        primary = self.resolve_primary_connector()
        if primary:
            c = connectors.get(primary)
            if c and c.get('bound_sender_id') and 'push_outbox' in (c.get('capabilities') or []):
                return c
        return None

    def outbox(self, *, connector_id=None):
        """Return pending proactive deliveries routed to a specific connector (or all bound connectors)."""
        self._sync_legacy_wechat_connector()
        self.store.queue_due()
        filter_cid = validate_connector_id(connector_id) if connector_id else None

        queued = self.store.list_outbox('queued')
        routine_queued = self.store.list_routine_deliveries('queued')

        connectors = {c['connector_id']: c for c in self.store.list_im_connectors()}
        has_any_push_target = any(
            c.get('bound_sender_id') and 'push_outbox' in (c.get('capabilities') or [])
            for c in connectors.values()
        )
        if not has_any_push_target:
            sys_queued = self.store.list_system_notifications('queued', limit=1000)
            for delivery in queued + routine_queued + sys_queued:
                if delivery.get('source_type') == 'moa_job':
                    # Pause IM-originated MOA deliveries rather than permanently blocking if connector is offline.
                    continue
                self.store.mark_delivery(delivery['id'], 'blocked', '尚未绑定任何支持主动推送的 IM 连接器')
            self.app.metrics.set_gauge('pa_reminders_due_lag_seconds', 0)
            return {'items': [], 'connector_id': filter_cid or ''}

        result = []
        reminder_times = []

        for delivery in queued:
            item = self.store.get_item(delivery['item_id'])
            if item['status'] not in {'open', 'waiting'} or item['next_followup'] != delivery['scheduled_for']:
                continue
            target = self._target_connector_for_delivery(source_channel=item.get('source_channel') or '')
            if target is None:
                continue
            if filter_cid and target['connector_id'] != filter_cid:
                continue
            result.append({
                'id': delivery['id'],
                'kind': 'reminder',
                'connector_id': target['connector_id'],
                'platform': target['platform'],
                'recipient_id': target['bound_sender_id'],
                'text': delivery['text'],
                'authorized': True,
                'scheduled_for': delivery['scheduled_for'],
                'item_id': delivery['item_id'],
            })
            reminder_times.append(delivery['scheduled_for'])

        for delivery in routine_queued:
            routine = self.store.get_routine(delivery['routine_id'])
            if not routine['enabled']:
                continue
            src_msg = self.store.get_message(routine['source_message_id']) if routine.get('source_message_id') else None
            target = self._target_connector_for_delivery(source_channel=(src_msg or {}).get('channel') or '')
            if target is None:
                continue
            if filter_cid and target['connector_id'] != filter_cid:
                continue
            result.append({
                'id': delivery['id'],
                'kind': 'routine',
                'connector_id': target['connector_id'],
                'platform': target['platform'],
                'recipient_id': target['bound_sender_id'],
                'text': delivery['text'],
                'authorized': True,
                'scheduled_for': delivery['scheduled_for'],
                'routine_id': delivery['routine_id'],
            })
            reminder_times.append(delivery['scheduled_for'])

        batch_limit = len(result) + 1000
        for delivery in self.store.iter_queued_system_notifications():
            src_channel = ''
            is_moa = delivery.get('source_type') == 'moa_job'
            if is_moa:
                try:
                    mj = self.store.get_moa_job(delivery['source_id'])
                    src_channel = mj.get('channel') or ''
                except KeyError:
                    pass
                target = self._target_connector_for_moa(src_channel)
            else:
                if delivery.get('source_type') == 'feature_job':
                    try:
                        fj = self.store.get_feature_job(delivery['source_id'])
                        src_channel = fj.get('channel') or ''
                    except KeyError:
                        pass
                target = self._target_connector_for_delivery(source_channel=src_channel)
            if target is None:
                continue
            if filter_cid and target['connector_id'] != filter_cid:
                continue
            result.append({
                'id': delivery['id'],
                'kind': 'notification',
                'connector_id': target['connector_id'],
                'platform': target['platform'],
                'recipient_id': target['bound_sender_id'],
                'text': delivery['text'],
                'authorized': True,
                'scheduled_for': delivery['scheduled_for'],
                'source_type': delivery['source_type'],
                'source_id': delivery['source_id'],
            })
            if len(result) >= batch_limit:
                break

        oldest = min(reminder_times, default=None)
        lag = max(0, time.time() - datetime.fromisoformat(oldest).timestamp()) if oldest else 0
        self.app.metrics.set_gauge('pa_reminders_due_lag_seconds', lag)
        return {'items': result, 'connector_id': filter_cid or ''}

    def outbox_item(self, delivery_id, *, connector_id=None):
        """Revalidate a single pending outbox delivery right before an IM connector sends it."""
        detail, _ = self._delivery_for_connector(delivery_id, connector_id)
        return detail

    def _delivery_for_connector(self, delivery_id, connector_id):
        """Return the masked public detail and, for the matching connector, the stored state."""
        self._sync_legacy_wechat_connector()
        filter_cid = validate_connector_id(connector_id) if connector_id else None
        with self.store.lock:
            row = self.store.db.execute('SELECT * FROM outbox WHERE id=?', (delivery_id,)).fetchone()
            if row is not None:
                item = self.store.get_item(row['item_id'])
                target = self._target_connector_for_delivery(source_channel=item.get('source_channel') or '')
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
                }, row['status'] if matched else None
            rrow = self.store.db.execute('SELECT * FROM routine_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if rrow is not None:
                routine = self.store.get_routine(rrow['routine_id'])
                src_msg = self.store.get_message(routine['source_message_id']) if routine.get('source_message_id') else None
                target = self._target_connector_for_delivery(source_channel=(src_msg or {}).get('channel') or '')
                matched = target is not None and (not filter_cid or target['connector_id'] == filter_cid)
                active = bool(matched and rrow['status'] == 'queued' and routine['enabled'])
                return {
                    'id': rrow['id'], 'kind': 'routine', 'active': active, 'authorized': active,
                    'connector_id': target['connector_id'] if (active and target) else '',
                    'platform': target['platform'] if (active and target) else '',
                    'recipient_id': target['bound_sender_id'] if (active and target) else '',
                    'text': rrow['text'] if active else '',
                    'scheduled_for': rrow['scheduled_for'], 'routine_id': rrow['routine_id'],
                }, rrow['status'] if matched else None
            srow = self.store.db.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone()
            if srow is None:
                raise KeyError('发送记录不存在')
            src_channel = ''
            if srow['source_type'] == 'moa_job':
                try:
                    src_channel = self.store.get_moa_job(srow['source_id']).get('channel') or ''
                except KeyError:
                    pass
                target = self._target_connector_for_moa(src_channel)
            else:
                if srow['source_type'] == 'feature_job':
                    try:
                        src_channel = self.store.get_feature_job(srow['source_id']).get('channel') or ''
                    except KeyError:
                        pass
                target = self._target_connector_for_delivery(source_channel=src_channel)
            matched = target is not None and (not filter_cid or target['connector_id'] == filter_cid)
            active = bool(matched and srow['status'] == 'queued')
            return {
                'id': srow['id'], 'kind': 'notification', 'active': active, 'authorized': active,
                'connector_id': target['connector_id'] if (active and target) else '',
                'platform': target['platform'] if (active and target) else '',
                'recipient_id': target['bound_sender_id'] if (active and target) else '',
                'text': srow['text'] if active else '',
                'scheduled_for': srow['scheduled_for'],
                'source_type': srow['source_type'], 'source_id': srow['source_id'],
            }, srow['status'] if matched else None

    def ack_outbox(self, delivery_id, payload):
        if not isinstance(payload, dict) or set(payload) - {'state', 'error', 'connector_id'}:
            raise ValueError('发送回执仅支持 state、error 与 connector_id 字段')
        cid = payload.get('connector_id')
        state = payload.get('state')
        with self.store.transaction():
            if cid is not None and cid != '':
                cid = validate_connector_id(cid)
                detail, stored_state = self._delivery_for_connector(delivery_id, cid)
                if stored_state is None or (not detail['active'] and stored_state != state):
                    raise PermissionError(f'连接器 {cid} 无权确认发送记录 {delivery_id}')
            self.store.mark_delivery(delivery_id, state, payload.get('error'))
        return {'ok': True, 'delivery_id': delivery_id}

    def push_webhook_outbox(self, connector_id, *, timeout=10.0):
        """Optional active push for connectors that registered an HTTPS/loopback webhook_url."""
        cid = validate_connector_id(connector_id)
        conn = self.store.get_im_connector(cid)
        url = conn.get('webhook_url') or ''
        if not url:
            return {'pushed': 0, 'failed': 0}
        secret = conn.get('webhook_secret') or ''
        batch = self.outbox(connector_id=cid)['items']
        pushed = 0
        failed = 0
        opener = urllib.request.build_opener(NoRedirect())
        for item in batch:
            raw = json.dumps(item, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            headers = {
                'Content-Type': 'application/json; charset=utf-8',
                'User-Agent': 'OpenPersonalAgent-IMGateway/1.0',
            }
            if secret:
                sig = hmac.new(secret.encode('utf-8'), raw, hashlib.sha256).hexdigest()
                headers['X-OPA-Signature'] = 'sha256=' + sig
            req = urllib.request.Request(url, data=raw, headers=headers, method='POST')
            try:
                with opener.open(req, timeout=timeout) as resp:
                    if 200 <= resp.status < 300:
                        self.store.mark_delivery(item['id'], 'sent')
                        pushed += 1
                    else:
                        self.store.mark_delivery(item['id'], 'failed', f'Webhook 返回 HTTP {resp.status}')
                        failed += 1
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                self.store.mark_delivery(item['id'], 'uncertain', f'Webhook 推送异常：{str(exc)[:180]}')
                failed += 1
        return {'pushed': pushed, 'failed': failed}

    @staticmethod
    def schema():
        """Machine-readable discovery schema for third-party IM connector authors."""
        return {
            'name': 'OpenPersonalAgent IM Gateway API',
            'version': '1.0',
            'base_path': '/api/v1/im',
            'auth': 'Bearer <admin.token> for connector write/inbound/outbox routes; paired device token allowed for read-only discovery.',
            'capabilities': sorted(VALID_CAPABILITIES),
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
                {'method': 'GET', 'path': '/api/v1/im/outbox', 'description': 'Poll pending proactive reminders, routines, and MOA notifications (?connector_id=<id>)'},
                {'method': 'GET', 'path': '/api/v1/im/outbox/:delivery_id', 'description': 'Revalidate a single pending outbox delivery right before send'},
                {'method': 'POST', 'path': '/api/v1/im/outbox/:delivery_id/ack', 'description': 'Acknowledge delivery status (sent|failed|blocked|uncertain)'},
                {'method': 'POST', 'path': '/api/v1/im/connectors/:connector_id/push', 'description': 'Actively push pending outbox items to a connector webhook_url'},
                {'method': 'GET', 'path': '/api/v1/im/moa/settings', 'description': 'Read multi-engine MOA settings (enabled, auto_route, mode, engine)'},
                {'method': 'POST', 'path': '/api/v1/im/moa/settings', 'description': 'Atomically update MOA settings (enabled, auto_route, mode, engine)'},
                {'method': 'GET', 'path': '/api/v1/im/moa/jobs', 'description': 'List recent MOA multi-agent jobs across all IM channels'},
                {'method': 'GET', 'path': '/api/v1/im/moa/jobs/:job_id', 'description': 'Inspect full MOA job detail and full synthesized final_reply'},
                {'method': 'POST', 'path': '/api/v1/im/moa/jobs/:job_id/cancel', 'description': 'Cancel a queued or running MOA job'},
            ],
        }
