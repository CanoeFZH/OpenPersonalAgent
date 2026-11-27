"""Run: python3 -m server.http_server --state-dir ./runtime --demo
Issue a new pairing code: python3 -m server.http_server pair --state-dir ./runtime
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import urllib.request
from .agent import Agent, ModelError, _public_chat_result, public_item, validate_model_url
from .gemini_api_client import GeminiAPIClient
from .store import Store, UNSET, iso, now_iso, string, strings, uid
from .inbox import Inbox
from .harnesses import Harnesses, HarnessError, PUBLIC_HEALTH_REASONS, TARGETS
from . import memory as personal
from .wechat_media import WechatMedia
from .im_gateway import IMGateway
from .media_payload import MAX_MEDIA_BODY
from .telemetry import (
    MetricsRegistry,
    normalize_route,
    render_prometheus,
    sanitize_snapshot,
    status_class,
)

VERSION = '0.8.0'
MAX_BODY = 65536
MAX_UPLOAD_BODY = 12 * 1024 * 1024
OWNER = 'single-local-owner'


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Application:
    def __init__(self, state_dir, demo=False, now=None, *, media_target='deepseekharness-local',
                 metrics_token=None, proxy_metrics=None):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.chmod(0o700)
        token_path = self.state_dir / 'admin.token'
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
        self.metrics_token = self._load_metrics_token(metrics_token)
        self.metrics = MetricsRegistry('backend')
        self._remote_metrics_lock = threading.Lock()
        self._remote_metrics = {}
        self._metrics_refresh_ttl = 5.0
        self._metrics_last_refresh = float('-inf')
        self._refresh_in_progress = False
        self.proxy_metrics = proxy_metrics
        self._status_cache_lock = threading.Lock()
        self._status_cache_ttl = 5.0
        self._status_cache = None
        self.store = Store(self.state_dir / 'state.sqlite3', OWNER)
        self.agent = Agent(self.store, demo=demo, now=now, metrics=self.metrics)
        self.harnesses = Harnesses(
            self.state_dir, self.meta_get, self.meta_set,
            transaction=self.store.transaction, on_change=self._clear_status_cache,
        )
        self.gemini_api = GeminiAPIClient(self.state_dir)
        self.agent.harnesses = self.harnesses
        self.agent.gemini_api = self.gemini_api
        self.model_verified = False
        self.model_path = self.state_dir / 'model.json'
        if self.model_path.is_file():
            try:
                saved = json.loads(self.model_path.read_text())
                self.agent.base = validate_model_url(saved['base_url'])
                self.agent.model = string(saved['model'], 'model', 160)
                self.agent.key = string(saved['api_key'], 'api_key', 4096)
                self.agent.mode = 'model'
                self.model_verified = saved.get('verified') is True
                self.model_path.chmod(0o600)
            except (ValueError, KeyError, TypeError):
                self.store.close()
                raise ValueError('本机模型配置文件无效，请检查 model.json')
        self.store.db.execute('CREATE TABLE IF NOT EXISTS devices(token_hash TEXT PRIMARY KEY,created_at TEXT NOT NULL)')
        self.inbox = Inbox(self)
        self.agent.inbox = self.inbox
        self.wechat_media = WechatMedia(
            self.store, self.harnesses, media_target,
            metrics=self.metrics, agent=self.agent, gemini_api=self.gemini_api,
        )
        self.agent.wechat_media = self.wechat_media
        self.im_gateway = IMGateway(self)

    def _load_metrics_token(self, explicit=None):
        if explicit is not None:
            tok = str(explicit).strip()
            if len(tok) < 32:
                raise ValueError('metrics_token 至少需要 32 个字符')
            return tok
        path = self.state_dir / 'metrics.token'
        if not path.exists() and not path.is_symlink():
            return None
        if path.is_symlink() or not path.is_file():
            raise ValueError('metrics.token 必须是普通文件')
        path.chmod(0o600)
        tok = path.read_text().strip()
        if len(tok) < 32:
            raise ValueError('metrics.token 无效，至少需要 32 个字符')
        return tok

    def ensure_metrics_token(self):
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
        path.chmod(0o600)
        self.metrics_token = self._load_metrics_token()
        return self.metrics_token

    def _clear_status_cache(self):
        with self._status_cache_lock:
            self._status_cache = None

    def health(self):
        return {'ok': True, 'mode': self.agent.mode, 'version': VERSION}

    def model_settings(self):
        with self.agent.lock:
            return {'base_url': self.agent.base, 'model': self.agent.model,
                    'configured': bool(self.agent.base and self.agent.model and self.agent.key),
                    'verified': self.model_verified}

    def select_harness(self, payload):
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
        if set(payload) - {'base_url', 'model', 'api_key'}:
            raise ValueError('模型配置字段不支持')
        with self.agent.lock:
            base = validate_model_url(payload.get('base_url', self.agent.base))
            model = string(payload.get('model', self.agent.model), 'model', 160)
            supplied = payload.get('api_key')
            if supplied is not None and not isinstance(supplied, str):
                raise ValueError('api_key 必须为文本')
            key = string(supplied, 'api_key', 4096) if supplied and supplied.strip() else self.agent.key
            if not key:
                raise ValueError('请先填写 API Key')
            if any(c in key for c in '\r\n'):
                raise ValueError('API Key 不能包含换行')
            changed = (base, model, key) != (self.agent.base, self.agent.model, self.agent.key)
            verified = self.model_verified and not changed
            self._persist_model(base, model, key, verified)
            self.agent.base, self.agent.model, self.agent.key = base, model, key
            self.agent.mode = 'model'
            self.model_verified = verified
            return self.model_settings()

    def test_model_settings(self):
        with self.agent.lock:
            snapshot = (self.agent.base, self.agent.model, self.agent.key)
            self.model_verified = False
        try:
            self.agent.probe()
        except ModelError:
            with self.agent.lock:
                if (self.agent.base, self.agent.model, self.agent.key) == snapshot and all(snapshot):
                    self.model_verified = False
                    self._persist_model(*snapshot, False)
            raise
        with self.agent.lock:
            if (self.agent.base, self.agent.model, self.agent.key) == snapshot:
                self.model_verified = True
                if all(snapshot):
                    self._persist_model(*snapshot, True)
            return {'ok': True, 'verified': True, 'model': snapshot[1]}

    def close(self):
        self.store.close()

    def meta_get(self, key):
        with self.store.lock:
            row = self.store.db.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
            return row['value'] if row else None

    def meta_set(self, key, value):
        with self.store.transaction():
            self.store.db.execute('INSERT INTO meta VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, value))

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
                    token = secrets.token_urlsafe(32)
                    self.store.db.execute('INSERT INTO devices VALUES (?,?)', (digest(token), now_iso()))
                    state['used'] = True
                else:
                    invalid = True
                self.meta_set('pair', json.dumps(state))
        if invalid:
            raise PermissionError('配对码无效、已过期或尝试次数过多，请重新生成')
        return {'token': token, 'mode': self.agent.mode, 'timezone': 'Asia/Shanghai'}

    def authenticate(self, header):
        if not header.startswith('Bearer '):
            raise PermissionError('需要配对后访问')
        token = header[7:]
        if hmac.compare_digest(token, self.admin_token):
            return 'admin'
        with self.store.lock:
            if self.store.db.execute('SELECT 1 FROM devices WHERE token_hash=?', (digest(token),)).fetchone():
                return 'device'
        raise PermissionError('访问令牌无效')

    def authenticate_metrics(self, header):
        if not header.startswith('Bearer '):
            raise PermissionError('需要监控访问令牌')
        token = header[7:]
        if hmac.compare_digest(token, self.admin_token):
            return 'admin'
        if self.metrics_token and hmac.compare_digest(token, self.metrics_token):
            return 'metrics'
        with self.store.lock:
            if self.store.db.execute('SELECT 1 FROM devices WHERE token_hash=?', (digest(token),)).fetchone():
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
        im_info = self.im_gateway.list_connectors()
        return {
            'wechat_linked': bool(self.meta_get('wechat_sender')),
            'last_message_at': self.meta_get('wechat_last_message_at'),
            'primary_connector': im_info['primary_connector'],
            'connectors': im_info['connectors'],
        }

    def public_memories(self):
        with self.store.lock:
            rows = self.store.db.execute("""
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
        with self.store.lock:
            return {'memories': self.public_memories(), 'memory_enabled': self.store.memory_enabled()}

    def state(self):
        return {'mode': self.agent.mode, 'timezone': 'Asia/Shanghai', 'items': [public_item(i) for i in self.store.list_items()],
                **self.memory_state(), **self.store.feature_dev_config(), **self.store.moa_config(),
                'deliveries': [self.public_delivery(d) for d in self.store.list_outbox()], 'connection': self.connection()}

    @staticmethod
    def public_delivery(delivery):
        return {**{k: delivery[k] for k in ('id', 'item_id', 'scheduled_for', 'error')}, 'state': delivery['status']}

    def receive(self, payload):
        if payload.get('channel') != 'wechat':
            raise ValueError('桥接消息必须来自 wechat 通道')
        allowed = {'channel', 'sender_id', 'message_id', 'text', 'received_at',
                   'standalone_text', 'input_modality', 'standalone_voice',
                   'case_quote_verified', 'pending_file_import'}
        if set(payload) - allowed:
            raise ValueError('消息包含不支持的字段')
        sender = string(payload.get('sender_id'), 'sender_id', 200)
        message_id = string(payload.get('message_id'), 'message_id', 200)
        text = string(payload.get('text'), 'text', 12000)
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
        mode_snapshot = self.agent.mode
        channel = 'wechat:' + digest(sender)
        with self.store.transaction():
            previous = self.meta_get('wechat_sender')
            if previous and previous != sender:
                raise PermissionError('该服务已绑定其他微信身份')
            if modality == 'voice' and previous != sender:
                raw, duplicate = self.store.ingest(channel, message_id, text)
                if duplicate and raw['result']:
                    return _public_chat_result(raw['result'], replayed=True)
                result = {
                    'reply': '首次绑定请先发送一条独立文字消息（例如“你好”），绑定完成后即可直接发语音交流。',
                    'mode': mode_snapshot, 'items': [], 'replayed': False,
                    'control_turn': 'bind_required', 'modality': 'voice',
                }
                self.store.mark_memory_turn(raw['id'])
                self.store.finish(raw['id'], result)
                return _public_chat_result(result)
            self.meta_set('wechat_sender', sender)
            self.meta_set('wechat_last_message_at', now_iso())
        # Sender identity is part of the dedup namespace, never accepted from a device.
        return self.agent.chat(
            text, message_id, channel=channel,
            standalone_text=standalone and previous == sender,
            input_modality=modality,
            standalone_voice=standalone_voice and previous == sender,
            case_quote_verified=case_quote_verified and previous == sender,
            pending_file_import=pending_file_import and previous == sender,
        )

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
        with self.store.lock:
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
        item = self.store.get_item(item_id)
        with self.store.lock:
            history, sources, seen = [], [], set()
            for event in item['history']:
                source = self.store.db.execute('SELECT text,created_at FROM messages WHERE id=?', (event['source_message_id'],)).fetchone()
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
        if personal.SECRET.search(text):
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

    def _legacy_moa_allows_wechat(self, source_id, wechat_sender):
        """Legacy /api/outbox must never steal or block non-WeChat IM MOA notifications."""
        if not wechat_sender:
            return False
        try:
            src_channel = self.store.get_moa_job(source_id).get('channel') or ''
        except KeyError:
            return False
        if not src_channel:
            return self.im_gateway.resolve_primary_connector() in ('', 'wechat')
        if src_channel.startswith('wechat:'):
            return src_channel == 'wechat:' + hashlib.sha256(wechat_sender.encode('utf-8')).hexdigest()
        return False

    def outbox(self):
        self.store.queue_due()
        sender = self.meta_get('wechat_sender')
        queued = self.store.list_outbox('queued')
        routine_queued = self.store.list_routine_deliveries('queued')
        if not sender:
            sys_queued = self.store.list_system_notifications('queued', limit=1000)
            for delivery in queued + routine_queued + sys_queued:
                if delivery.get('source_type') == 'moa_job':
                    continue
                self.store.mark_delivery(delivery['id'], 'blocked', '尚未绑定微信接收者')
            self.metrics.set_gauge('pa_reminders_due_lag_seconds', 0)
            return {'items': []}
        result = []
        reminder_times = []
        for delivery in queued:
            detail = self.outbox_item(delivery['id'])
            if detail['active']:
                detail.pop('active')
                detail['item_id'] = delivery['item_id']
                result.append(detail)
                reminder_times.append(detail['scheduled_for'])
        for delivery in routine_queued:
            detail = self.outbox_item(delivery['id'])
            if detail['active']:
                detail.pop('active')
                detail['routine_id'] = delivery['routine_id']
                result.append(detail)
                reminder_times.append(detail['scheduled_for'])
        batch_limit = len(result) + 1000
        for delivery in self.store.iter_queued_system_notifications():
            detail = self.outbox_item(delivery['id'])
            if detail['active']:
                detail.pop('active')
                detail['source_type'] = delivery['source_type']
                detail['source_id'] = delivery['source_id']
                result.append(detail)
                if len(result) >= batch_limit:
                    break
        oldest = min(reminder_times, default=None)
        lag = max(0, time.time() - datetime.fromisoformat(oldest).timestamp()) if oldest else 0
        self.metrics.set_gauge('pa_reminders_due_lag_seconds', lag)
        return {'items': result}

    def outbox_item(self, delivery_id):
        with self.store.lock:
            row = self.store.db.execute('SELECT * FROM outbox WHERE id=?', (delivery_id,)).fetchone()
            if row is not None:
                item = self.store.get_item(row['item_id'])
                sender = self.meta_get('wechat_sender')
                active = bool(sender and row['status'] == 'queued' and item['status'] in {'open', 'waiting'} and item['next_followup'] == row['scheduled_for'])
                return {'id': row['id'], 'active': active, 'text': row['text'] if active else '', 'recipient_id': sender if active else '',
                        'authorized': active, 'scheduled_for': row['scheduled_for']}
            rrow = self.store.db.execute('SELECT * FROM routine_deliveries WHERE id=?', (delivery_id,)).fetchone()
            if rrow is not None:
                routine = self.store.get_routine(rrow['routine_id'])
                sender = self.meta_get('wechat_sender')
                active = bool(sender and rrow['status'] == 'queued' and routine['enabled'])
                return {'id': rrow['id'], 'active': active, 'text': rrow['text'] if active else '', 'recipient_id': sender if active else '',
                        'authorized': active, 'scheduled_for': rrow['scheduled_for']}
            srow = self.store.db.execute('SELECT * FROM system_notifications WHERE id=?', (delivery_id,)).fetchone()
            if srow is None:
                raise KeyError('发送记录不存在')
            sender = self.meta_get('wechat_sender')
            allowed = True
            if srow['source_type'] == 'moa_job':
                allowed = self._legacy_moa_allows_wechat(srow['source_id'], sender)
            active = bool(sender and allowed and srow['status'] == 'queued')
            return {'id': srow['id'], 'active': active, 'text': srow['text'] if active else '', 'recipient_id': sender if active else '',
                    'authorized': active, 'scheduled_for': srow['scheduled_for']}

    def mark_wechat_delivery(self, delivery_id, state, error=None):
        with self.store.transaction():
            moa = self.store.db.execute(
                "SELECT source_id FROM system_notifications WHERE id=? AND source_type='moa_job'",
                (delivery_id,),
            ).fetchone()
            if moa and not self._legacy_moa_allows_wechat(moa['source_id'], self.meta_get('wechat_sender')):
                raise PermissionError('该多代理通知不属于当前微信接收者')
            self.store.mark_delivery(delivery_id, state, error)


class Handler(BaseHTTPRequestHandler):
    server_version = 'PersonalAgent/0.4'
    timeout = 15

    def log_message(self, format, *args):
        # Do not log paths containing IDs, Authorization headers, messages, or pairing codes.
        pass

    def json_response(self, status, value):
        self._last_status = status
        data = json.dumps(value, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data)

    def body(self, limit=MAX_BODY):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('请求长度无效')
        if length < 0 or length > limit:
            raise OverflowError('上传请求超过12 MiB' if limit == MAX_UPLOAD_BODY else '请求超过64 KiB')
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

    def handle_route(self):
        app = self.server.app
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query = parse_qs(parsed_url.query)
        if self.command == 'GET' and self.static(path):
            return
        if self.command == 'GET' and path == '/health':
            self.json_response(200, app.health()); return
        if self.command == 'POST' and path == '/api/pair':
            payload = self.body()
            self.json_response(200, app.pair(payload.get('code'))); return
        role = app.authenticate(self.headers.get('Authorization', ''))
        im_readonly = (
            self.command == 'GET'
            and (
                path in (
                    '/api/v1/im/schema', '/api/v1/im/connectors', '/api/v1/im/routing',
                    '/api/v1/im/moa/settings', '/api/v1/im/moa/jobs',
                )
                or (path.startswith('/api/v1/im/moa/jobs/') and path.count('/') == 6)
            )
        )
        admin_route = (
            path in ('/api/messages', '/api/wechat/media', '/api/wechat/image-turn', '/api/outbox')
            or path.startswith('/api/outbox/')
            or path.startswith('/api/feature-runner/')
            or path.startswith('/api/moa-runner/')
            or (path.startswith('/api/v1/im/') and not im_readonly)
        )
        if admin_route and role != 'admin':
            self.json_response(403, {'error': {'code': 'forbidden', 'message': '该接口仅允许桥接服务访问'}}); return
        parts = path.strip('/').split('/')
        if self.command == 'POST' and path == '/api/inbox':
            result = app.inbox.upload(self.body(MAX_UPLOAD_BODY), role=role)
        elif self.command == 'GET' and path == '/api/inbox':
            result = app.inbox.list()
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
            result = app.agent.chat(payload.get('text'), payload.get('message_id'), item_id=payload.get('item_id'))
        elif self.command == 'POST' and path == '/api/messages':
            result = app.receive(self.body())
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
            result = {'job': app.store.claim_next_feature_job()}
        elif self.command == 'POST' and path == '/api/feature-runner/diag/claim':
            result = {'diag': app.store.claim_next_diag_request()}
        elif self.command == 'POST' and len(parts) == 5 and parts[:3] == ['api', 'feature-runner', 'diag'] and parts[4] == 'finish':
            payload = self.body()
            if set(payload) - {'result_text', 'notify_wechat'}:
                raise ValueError('日志巡检结果字段不支持')
            diag = app.store.finish_diag_request(
                parts[3], payload.get('result_text'), notify_wechat=payload.get('notify_wechat', True),
            )
            result = {'diag': diag}
        elif self.command == 'POST' and path == '/api/feature-runner/recover':
            payload = self.body()
            reason = payload.get('reason') if isinstance(payload, dict) else None
            recovered = app.store.recover_stale_feature_jobs(reason) if isinstance(reason, str) and reason.strip() else app.store.recover_stale_feature_jobs()
            result = {'recovered': recovered}
        elif self.command == 'GET' and len(parts) == 4 and parts[:3] == ['api', 'feature-runner', 'jobs']:
            result = {'job': app.store.get_feature_job(parts[3])}
        elif self.command == 'POST' and len(parts) == 5 and parts[:3] == ['api', 'feature-runner', 'jobs'] and parts[4] == 'update':
            payload = self.body()
            allowed_keys = {
                'status', 'stage', 'branch_name', 'base_sha', 'head_sha',
                'pr_number', 'pr_url', 'summary', 'changed_files', 'diff_stat',
                'regression_summary', 'deploy_result', 'error', 'diagnostic_log',
                'notify_text', 'notify_key',
            }
            if set(payload) - allowed_keys:
                raise ValueError('迭代任务更新字段不支持')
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
            )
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
            recovered = app.store.recover_stale_moa_jobs(reason) if isinstance(reason, str) and reason.strip() else app.store.recover_stale_moa_jobs()
            result = {'recovered': recovered}
        elif self.command == 'GET' and len(parts) == 4 and parts[:3] == ['api', 'moa-runner', 'jobs']:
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
                claim_token=payload.get('claim_token'),
            )
            result = {'job': job}
        elif self.command == 'GET' and path == '/api/outbox':
            result = app.outbox()
        elif self.command == 'GET' and len(parts) == 3 and parts[:2] == ['api', 'outbox']:
            result = app.outbox_item(parts[2])
        elif self.command == 'POST' and len(parts) == 4 and parts[:2] == ['api', 'outbox'] and parts[3] == 'result':
            payload = self.body()
            if set(payload) - {'state', 'error'}:
                raise ValueError('发送结果字段不支持')
            app.mark_wechat_delivery(parts[2], payload.get('state'), payload.get('error'))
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
            result = app.im_gateway.receive_message(self.body())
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
        else:
            self.json_response(404, {'error': {'code': 'not_found', 'message': '接口不存在'}}); return
        self.json_response(200, result)

    def dispatch(self):
        t0 = time.monotonic()
        self._last_status = 500
        route = normalize_route(urlparse(self.path).path)
        try:
            self.handle_route()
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
            self.json_response(502, {'error': err})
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

    def __init__(self, address, app, *, max_connections=24):
        self.app = app
        self.connections = threading.BoundedSemaphore(max_connections)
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
    app = Application(args.state_dir, demo=args.demo)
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
    if args.metrics_port:
        metrics_server = MetricsServer(('127.0.0.1', args.metrics_port), app)
        threading.Thread(target=metrics_server.serve_forever, daemon=True).start()
        print('私有观测端点：http://127.0.0.1:%s/metrics-ui' % args.metrics_port, flush=True)
    server = Server((args.host, args.port), app)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if metrics_server is not None:
            metrics_server.shutdown(); metrics_server.server_close()
        server.server_close(); app.close()


if __name__ == '__main__':
    main()
