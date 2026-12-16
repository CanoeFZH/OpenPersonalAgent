"""Stdlib-only Telegram Bot API long-polling connector built on /api/v1/im/*."""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from connectors.sdk import IMConnector, IMGatewayError, InboundMessage, OpenPersonalAgentClient

TELEGRAM_MAX_TEXT = 4096
MAX_TELEGRAM_FILE_BYTES = 8 * 1024 * 1024


def split_telegram_text(text: str, limit: int = TELEGRAM_MAX_TEXT) -> list[str]:
    text = text.strip()
    if not text:
        return []
    if len(text) <= limit:
        return [text]
    chunks: list[str] = []
    remaining = text
    while remaining:
        if len(remaining) <= limit:
            chunks.append(remaining)
            break
        cut = remaining.rfind('\n', 0, limit)
        if cut < limit // 2:
            cut = limit
        chunks.append(remaining[:cut].rstrip())
        remaining = remaining[cut:].lstrip('\n')
    return [c for c in chunks if c]


class TelegramBotAPI:
    """Minimal stdlib Telegram Bot API client (supports custom `api_base` for local testing)."""

    def __init__(self, bot_token: str, *, api_base: str = 'https://api.telegram.org'):
        if not isinstance(bot_token, str) or not bot_token.strip():
            raise ValueError('TELEGRAM_BOT_TOKEN is required')
        self.bot_token = bot_token.strip()
        self.api_base = api_base.rstrip('/')

    def _call(self, method_name: str, payload: dict[str, Any] | None = None, *, timeout: float = 35.0) -> Any:
        url = f'{self.api_base}/bot{self.bot_token}/{method_name}'
        data = json.dumps(payload or {}, ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(
            url,
            data=data,
            headers={'Content-Type': 'application/json; charset=utf-8'},
            method='POST',
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                doc = json.loads(resp.read(4 * 1024 * 1024).decode('utf-8'))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise RuntimeError(f'Telegram API {method_name} failed: {exc}') from None
        if not isinstance(doc, dict) or not doc.get('ok'):
            desc = doc.get('description') if isinstance(doc, dict) else 'invalid response'
            raise RuntimeError(f'Telegram API {method_name} rejected: {desc}')
        return doc.get('result')

    def get_updates(self, *, offset: int = 0, timeout: int = 20) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {'timeout': max(0, int(timeout)), 'allowed_updates': ['message']}
        if offset > 0:
            payload['offset'] = offset
        res = self._call('getUpdates', payload, timeout=float(timeout) + 15.0)
        return res if isinstance(res, list) else []

    def send_message(self, chat_id: str, text: str, *, reply_to_message_id: int | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {'chat_id': chat_id, 'text': text}
        if reply_to_message_id is not None:
            payload['reply_to_message_id'] = reply_to_message_id
        return self._call('sendMessage', payload, timeout=20.0)

    def download_file(self, file_id: str, *, max_bytes: int = MAX_TELEGRAM_FILE_BYTES) -> tuple[str, bytes]:
        info = self._call('getFile', {'file_id': file_id}, timeout=20.0)
        file_path = str((info or {}).get('file_path') or '').lstrip('/')
        if not file_path:
            raise RuntimeError('Telegram getFile did not return file_path')
        url = f'{self.api_base}/file/bot{self.bot_token}/{file_path}'
        with urllib.request.urlopen(url, timeout=30.0) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise RuntimeError('Telegram attachment exceeds 8 MiB limit')
        filename = file_path.rsplit('/', 1)[-1] or 'attachment'
        return filename, raw


class TelegramConnector(IMConnector):
    """Connects a Telegram Bot to OpenPersonalAgent via `/api/v1/im/*`."""

    connector_id = 'telegram'
    platform = 'telegram'
    display_name = 'Telegram'
    capabilities = ('text', 'voice', 'image', 'file', 'push_outbox')

    def __init__(
        self,
        client: OpenPersonalAgentClient,
        bot_api: TelegramBotAPI,
        *,
        connector_id: str = 'telegram',
        allowed_chat_id: str = '',
    ):
        super().__init__(client, connector_id=connector_id)
        self.bot = bot_api
        self.allowed_chat_id = str(allowed_chat_id or '').strip()
        self.offset = 0

    def send_text(self, recipient_id: str, text: str, *, reply_to: str | None = None) -> None:
        reply_mid = None
        if reply_to and reply_to.startswith('tg-'):
            try:
                reply_mid = int(reply_to[3:])
            except ValueError:
                reply_mid = None
        for idx, chunk in enumerate(split_telegram_text(text)):
            self.bot.send_message(recipient_id, chunk, reply_to_message_id=reply_mid if idx == 0 else None)

    def process_update(self, update: dict[str, Any]) -> bool:
        """Process a single Telegram update object. Returns True if handled."""
        upd_id = update.get('update_id')
        if isinstance(upd_id, int) and upd_id >= self.offset:
            self.offset = upd_id + 1
        msg = update.get('message')
        if not isinstance(msg, dict):
            return False
        chat = msg.get('chat') or {}
        chat_id = str(chat.get('id') or '').strip()
        chat_type = str(chat.get('type') or '')
        if not chat_id or chat_type != 'private':
            return False
        if self.allowed_chat_id and chat_id != self.allowed_chat_id:
            return False
        mid = str(msg.get('message_id') or upd_id or '')
        if not mid:
            return False
        message_id = f'tg-{mid}'
        is_reply = isinstance(msg.get('reply_to_message'), dict)
        is_forward = any(
            msg.get(k) is not None
            for k in ('forward_origin', 'forward_from', 'forward_from_chat', 'forward_sender_name', 'forward_date')
        )
        direct_msg = not is_reply and not is_forward

        # 1. Voice notes -> /api/v1/im/media (transcribe) -> /api/v1/im/messages (modality=voice)
        voice = msg.get('voice')
        if isinstance(voice, dict) and voice.get('file_id'):
            try:
                _, audio_bytes = self.bot.download_file(str(voice['file_id']))
                asr = self.client.analyze_media(
                    self.connector_id, f'voice-{mid}', 'voice_audio', audio_bytes, mode='transcribe'
                )
                transcript = str(asr.get('transcript') or '').strip()
                if not transcript:
                    self.send_text(chat_id, '未能识别这段语音的内容，请重试或直接发文字。', reply_to=message_id)
                    return True
                inbound = InboundMessage(
                    connector_id=self.connector_id,
                    platform=self.platform,
                    sender_id=chat_id,
                    message_id=message_id,
                    text=transcript,
                    modality='voice',
                    direct_message=direct_msg,
                )
                reply = self.client.send_message(inbound)
                if reply.reply.strip():
                    self.send_text(chat_id, f'🎤「{transcript[:80]}」\n{self.format_reply(reply)}', reply_to=message_id)
                return True
            except (RuntimeError, IMGatewayError) as exc:
                self.send_text(chat_id, f'语音处理失败：{exc}', reply_to=message_id)
                return True

        # 2. Photos -> Stage-1 /api/v1/im/media (extract) -> Stage-2 /api/v1/im/image-turn
        photos = msg.get('photo')
        if isinstance(photos, list) and photos:
            best = photos[-1]
            if isinstance(best, dict) and best.get('file_id'):
                try:
                    _, img_bytes = self.bot.download_file(str(best['file_id']))
                    req_id = f'photo-{mid}'
                    self.client.analyze_media(self.connector_id, req_id, 'image', img_bytes, mode='extract')
                    caption = str(msg.get('caption') or '').strip()
                    reply = self.client.complete_image_turn(
                        self.connector_id,
                        platform=self.platform,
                        sender_id=chat_id,
                        message_id=message_id,
                        image_attachments=[{'request_id': req_id, 'seq': 0}],
                        caption=caption,
                        caption_trusted=bool(caption and direct_msg),
                    )
                    if reply.reply.strip():
                        self.send_text(chat_id, self.format_reply(reply), reply_to=message_id)
                    return True
                except (RuntimeError, IMGatewayError) as exc:
                    self.send_text(chat_id, f'图片处理失败：{exc}', reply_to=message_id)
                    return True

        # 3. Documents -> /api/v1/im/files
        doc = msg.get('document')
        if isinstance(doc, dict) and doc.get('file_id'):
            try:
                fallback_name, raw_bytes = self.bot.download_file(str(doc['file_id']))
                filename = str(doc.get('file_name') or fallback_name)
                mime = str(doc.get('mime_type') or 'application/octet-stream')
                if direct_msg:
                    file_req_id = 'im-file-' + hashlib.sha256(f'{message_id}/0'.encode('utf-8')).hexdigest()
                    b_ctx = {
                        'sender_id': chat_id,
                        'parent_message_id': message_id,
                        'seq': 0,
                    }
                else:
                    file_req_id = f'doc-{mid}'
                    b_ctx = None
                res = self.client.upload_file(
                    self.connector_id,
                    file_req_id,
                    filename,
                    raw_bytes,
                    content_type=mime,
                    bridge_context=b_ctx,
                )
                entry = res.get('entry') or {}
                fb = entry.get('extraction_feedback') or '已保存到资料收件箱。'
                self.send_text(chat_id, f'已收到文件「{filename}」。\n{fb}', reply_to=message_id)
                return True
            except (RuntimeError, IMGatewayError) as exc:
                self.send_text(chat_id, f'文件上传失败：{exc}', reply_to=message_id)
                return True

        # 4. Plain text messages -> /api/v1/im/messages
        raw_text = str(msg.get('text') or '')
        if not raw_text.strip():
            return False
        text = raw_text.strip(' \t') if raw_text.strip() != raw_text.strip(' \t') else raw_text.strip()
        inbound = InboundMessage(
            connector_id=self.connector_id,
            platform=self.platform,
            sender_id=chat_id,
            message_id=message_id,
            text=text,
            modality='text',
            direct_message=direct_msg,
        )
        self.handle_inbound(inbound, deliver=True)
        return True

    def poll_once(self, *, timeout: int = 15) -> int:
        updates = self.bot.get_updates(offset=self.offset, timeout=timeout)
        handled = 0
        for upd in updates:
            try:
                if self.process_update(upd):
                    handled += 1
            except IMGatewayError as exc:
                print(f'[{self.connector_id}] backend rejected update: {exc}', file=sys.stderr, flush=True)
        return handled

    def poll_inbound(self, timeout: float = 15.0):
        # TelegramConnector dispatches multimodal updates directly inside poll_once().
        self.poll_once(timeout=max(1, int(timeout)))
        return ()
