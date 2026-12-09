"""WeChat Showcase adapter backed entirely by the universal `/api/v1/im/*` IM Gateway API.

Demonstrates how a rich production IM platform — including QR login, encrypted CDN media
downloads, `#!OPUS_RAW_V1` & `#!SILK_V3` DTX voice decoding, Stage-1/Stage-2 vision turns,
document uploads with quick summaries, and crash-safe outbox revalidation — connects to
OpenPersonalAgent exclusively through `/api/v1/im/*` without any WeChat-specific backend coupling.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import urllib.parse

from bridge.wechat_bridge import (
    BackendAPI,
    BridgeError,
    MAX_CHAT_TEXT_CHARS,
    MAX_TRANSCRIPT_BYTES,
)


class IMGatewayWechatBackend(BackendAPI):
    """Drop-in replacement for `bridge.wechat_bridge.BackendAPI` targeting `/api/v1/im/*`."""

    connector_id = 'wechat'
    platform = 'wechat'
    display_name = 'WeChat Showcase'
    capabilities = ['text', 'voice', 'image', 'video', 'file', 'push_outbox']

    def __init__(self, baseurl, token=None, http=None, *, metrics_url=None, connector_id='wechat'):
        super().__init__(baseurl, token=token, http=http, metrics_url=metrics_url)
        self.connector_id = connector_id

    def call(self, method, path, payload=None):
        upper_method = str(method or '').upper()
        headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.token}
        if path in ('/api/v1/im/media', '/api/wechat/media'):
            timeout = 240
        elif path in ('/api/v1/im/files', '/api/inbox'):
            timeout = 180
        elif upper_method == 'POST' and path in ('/api/v1/im/messages', '/api/messages'):
            timeout = 3660
            headers['Accept'] = 'text/event-stream'
        elif upper_method == 'POST' and path in ('/api/v1/im/image-turn', '/api/wechat/image-turn'):
            timeout = 360
        else:
            timeout = 120
        return self.http.request(
            method,
            self.baseurl + path,
            headers,
            payload,
            timeout=timeout,
        )

    def register(self):
        """Register the WeChat showcase connector with the IM Gateway."""
        return self.call(
            'POST',
            '/api/v1/im/connectors/register',
            {
                'connector_id': self.connector_id,
                'platform': self.platform,
                'display_name': self.display_name,
                'capabilities': list(self.capabilities),
                'metadata': {'showcase': True, 'protocol': 'ilink-longpoll'},
            },
        )

    def message(self, record):
        modality = 'voice' if record.get('input_modality') == 'voice' else 'text'
        direct_message = (
            record.get('standalone_voice') is True
            if modality == 'voice'
            else record.get('standalone_text') is True
        )
        payload = {
            'connector_id': self.connector_id,
            'platform': self.platform,
            'sender_id': record['sender_id'],
            'message_id': record['id'],
            'text': record['text'],
            'modality': modality,
            'direct_message': direct_message,
            'received_at': datetime.fromtimestamp(record['received_at'], timezone.utc).isoformat(),
        }
        if record.get('case_quote_verified') is True and modality != 'voice':
            payload['quoted_assistant'] = True
        if record.get('pending_file_import') is True:
            payload['pending_file_import'] = True
        result = self.call('POST', '/api/v1/im/messages', payload)
        if not isinstance(result.get('reply'), str) or not result['reply'].strip():
            raise BridgeError('后端没有返回可发送的文字回复')
        prefix = '【规则演示模式，尚未连接模型】\n' if result.get('mode') == 'demo' else ''
        return prefix + result['reply']

    def inbox_file(self, request_id, name, data, *, bridge_context=None):
        body = {
            'connector_id': self.connector_id,
            'request_id': request_id,
            'file': {
                'name': name,
                'content_type': 'application/octet-stream',
                'data_base64': base64.b64encode(data).decode('ascii'),
            },
        }
        if isinstance(bridge_context, dict):
            body['bridge_context'] = bridge_context
        result = self.call('POST', '/api/v1/im/files', body)
        entry = result.get('entry')
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get('id'), str)
            or not entry['id']
            or entry.get('parse_status') not in ('ready', 'unsupported', 'empty', 'error')
        ):
            raise BridgeError('后端收件回执无效，将按相同请求编号核对重试')
        receipt = {
            'id': entry['id'],
            'parse_status': entry['parse_status'],
            'parse_message': str(entry.get('parse_message') or '')[:500],
        }
        if type(entry.get('extracted_chars')) is int and entry['extracted_chars'] >= 0:
            receipt['extracted_chars'] = entry['extracted_chars']
        if isinstance(entry.get('extraction_feedback'), str):
            receipt['extraction_feedback'] = entry['extraction_feedback'].strip()[:1000]
        if isinstance(entry.get('extracted_preview'), str):
            preview = ' '.join(entry['extracted_preview'].split())
            receipt['extracted_preview'] = preview[:160]
            receipt['preview_truncated'] = entry.get('preview_truncated') is True or len(preview) > 160
        if isinstance(entry.get('quick_summary'), str) and entry['quick_summary'].strip():
            receipt['quick_summary'] = entry['quick_summary'].strip()[:450]
            if isinstance(entry.get('quick_next_step'), str) and entry['quick_next_step'].strip():
                receipt['quick_next_step'] = entry['quick_next_step'].strip()[:140]
        return receipt

    def analyze_media(self, request_id, kind, data):
        result = self.call(
            'POST',
            '/api/v1/im/media',
            {
                'connector_id': self.connector_id,
                'request_id': request_id,
                'kind': kind,
                'data_base64': base64.b64encode(data).decode('ascii'),
            },
        )
        analysis = result.get('analysis')
        if not isinstance(analysis, str) or not 0 < len(analysis.strip()) <= 4000:
            raise BridgeError('媒体分析服务未返回可用的分析结果')
        return analysis.strip()

    def extract_image(self, request_id, data):
        result = self.call(
            'POST',
            '/api/v1/im/media',
            {
                'connector_id': self.connector_id,
                'request_id': request_id,
                'kind': 'image',
                'mode': 'extract',
                'data_base64': base64.b64encode(data).decode('ascii'),
            },
        )
        analysis = result.get('analysis')
        extracted = result.get('extract')
        if (
            not isinstance(extracted, dict)
            or not isinstance(analysis, str)
            or not 0 < len(analysis.strip()) <= 4000
        ):
            raise BridgeError('图片提取服务未返回可用的结构化结果')
        return analysis.strip()

    def complete_image_turn(self, record):
        image_attachments = [
            {'request_id': item['request_id'], 'seq': int(item['seq'])}
            for item in record.get('media', [])
            if item.get('kind') == 'image' and item.get('status') == 'extracted' and isinstance(item.get('seq'), int)
        ]
        if not image_attachments:
            raise BridgeError('没有已完成提取的图片可供完成回合')
        payload = {
            'connector_id': self.connector_id,
            'platform': self.platform,
            'sender_id': record['sender_id'],
            'message_id': record['id'],
            'image_attachments': image_attachments,
            'caption': record.get('text', ''),
            'caption_trusted': record.get('caption_trusted') is True,
            'received_at': datetime.fromtimestamp(record['received_at'], timezone.utc).isoformat(),
        }
        result = self.call('POST', '/api/v1/im/image-turn', payload)
        if not isinstance(result.get('reply'), str) or not result['reply'].strip():
            raise BridgeError('后端图片回合没有返回可发送的文字回复')
        prefix = '【规则演示模式，尚未连接模型】\n' if result.get('mode') == 'demo' else ''
        return prefix + result['reply']

    def transcribe_voice(self, request_id, data):
        result = self.call(
            'POST',
            '/api/v1/im/media',
            {
                'connector_id': self.connector_id,
                'request_id': request_id,
                'kind': 'voice_audio',
                'mode': 'transcribe',
                'data_base64': base64.b64encode(data).decode('ascii'),
            },
        )
        transcript = result.get('transcript')
        if not isinstance(transcript, str) or '\x00' in transcript:
            raise BridgeError('语音转写服务未返回可用的完整文字')
        text = transcript.strip()
        if not 0 < len(text) <= MAX_CHAT_TEXT_CHARS or len(text.encode('utf-8')) > MAX_TRANSCRIPT_BYTES:
            raise BridgeError('语音转写结果为空或超过长度上限')
        return text

    def outbox(self):
        q = urllib.parse.urlencode({'connector_id': self.connector_id})
        result = self.call('GET', f'/api/v1/im/outbox?{q}')
        if not isinstance(result.get('items'), list):
            raise BridgeError('后端待发送列表格式无效')
        return result['items']

    def outbox_item(self, item_id):
        quoted = urllib.parse.quote(str(item_id), safe='')
        q = urllib.parse.urlencode({'connector_id': self.connector_id})
        return self.call('GET', f'/api/v1/im/outbox/{quoted}?{q}')

    def result(self, item_id, status, reason, client_id, *, attempt_id=None):
        quoted = urllib.parse.quote(str(item_id), safe='')
        payload = {'state': status, 'error': reason or None, 'connector_id': self.connector_id}
        if attempt_id:
            payload['attempt_id'] = str(attempt_id)
        return self.call('POST', f'/api/v1/im/outbox/{quoted}/ack', payload)
