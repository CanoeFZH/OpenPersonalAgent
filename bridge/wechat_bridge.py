#!/usr/bin/env python3
"""Single-owner Weixin bridge; optional cryptography for file reception.

Protocol reference: https://github.com/Tencent/openclaw-weixin/blob/main/docs/protocol.md
No network calls occur on import. Runtime credentials never belong in this source tree.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import copy
import getpass
import hashlib
import http.client
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone

if __package__:
    from .wechat_files import FileCache, FileDownloader, FileError, MAX_FILE_BYTES, MAX_VIDEO_BYTES, filename
else:
    from wechat_files import FileCache, FileDownloader, FileError, MAX_FILE_BYTES, MAX_VIDEO_BYTES, filename

try:
    from server.memory import SECRET as MEMORY_SECRET
    from server.telemetry import MetricsRegistry, parse_retry_after, sanitize_label
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from server.memory import SECRET as MEMORY_SECRET
    from server.telemetry import MetricsRegistry, parse_retry_after, sanitize_label

API_ORIGIN = "https://ilinkai.weixin.qq.com"
# Protocol generation from Tencent's package.json; suffix identifies this independent client.
CHANNEL_VERSION = "3.0.0/personal-agent-0.1"
CLIENT_VERSION = str(3 << 16)
MAX_RESPONSE = 4 * 1024 * 1024
MEDIA_NOTICE = "微信消息中有暂不支持的内容，可以改发文字或普通文件。"
VIDEO_NOTICE = "已收到视频。暂时无法解析视频画面或音轨，可以发送关键截图或文字。"
VOICE_NOTICE = "这条语音没有附带微信转写，暂时无法识别原声。可以在微信转为文字后发送。"
MAX_TRANSCRIPT_BYTES = 32 * 1024
MAX_CHAT_TEXT_CHARS = 12000
MAX_MEDIA_ATTEMPTS = 3
MAX_FILE_ATTEMPTS = 5
MAX_BACKEND_ATTEMPTS = 3
UNTRUSTED_ENVELOPE_RE = re.compile(r"ref_msg|refer|quot|forward|revoke|source_msg", re.I)
NON_REF_UNTRUSTED_RE = re.compile(r"forward|revoke|source_msg", re.I)
RECOVERY_COMMAND_RE = re.compile(
    r"^(?:/harness(?:[ \t]+[a-z0-9-]+)?|"
    r"切换(?:到|至)?[ \t]*(?:本地|云端)[ \t]*(?:codex|deepseek[ \t]*harness|cc|claude[ \t]*code(?:[ \t]*\(cc\))?|antigravity|agy)|"
    r"切换到默认(?:模型)?)$",
    re.I,
)


def _has_untrusted_markers(*parts, _depth=0):
    if _depth > 4:
        return False
    for part in parts:
        if isinstance(part, dict):
            for field, value in part.items():
                if value and isinstance(field, str) and UNTRUSTED_ENVELOPE_RE.search(field):
                    return True
                if isinstance(value, (dict, list)) and _has_untrusted_markers(value, _depth=_depth + 1):
                    return True
        elif isinstance(part, list):
            for item in part:
                if isinstance(item, (dict, list)) and _has_untrusted_markers(item, _depth=_depth + 1):
                    return True
    return False


def _has_non_ref_untrusted_markers(*parts, _depth=0):
    if _depth > 4:
        return False
    for part in parts:
        if isinstance(part, dict):
            for field, value in part.items():
                if value and isinstance(field, str) and NON_REF_UNTRUSTED_RE.search(field):
                    return True
                if field == "ref_msg":
                    continue
                if isinstance(value, (dict, list)) and _has_non_ref_untrusted_markers(value, _depth=_depth + 1):
                    return True
        elif isinstance(part, list):
            for item in part:
                if isinstance(item, (dict, list)) and _has_non_ref_untrusted_markers(item, _depth=_depth + 1):
                    return True
    return False


def _extract_verified_ref_id(msg, item):
    """Extract a quoted message ID ONLY from a direct ref_msg envelope without forward/revoke markers."""
    if _has_non_ref_untrusted_markers(msg, item):
        return None
    ref = msg.get("ref_msg") if isinstance(msg, dict) else None
    if not isinstance(ref, dict) and isinstance(item, dict):
        ref = item.get("ref_msg")
    if not isinstance(ref, dict):
        return None
    for field in ("message_id", "msg_id", "id"):
        val = ref.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if type(val) is int and val > 0:
            return str(val)
    return None


def _format_voice_echo_reply(record, reply):
    if (record.get("voice_echo") is not True
            or not reply
            or record.get("input_status") in ("failed_input", "failed_backend")):
        return reply
    transcript = " ".join(str(record.get("text") or "").split())
    if not transcript or MEMORY_SECRET.search(transcript):
        return reply
    preview = transcript if len(transcript) <= 80 else transcript[:80] + "…"
    return f"🎤「{preview}」\n" + reply


def is_recovery_command(record):
    if not isinstance(record, dict) or record.get("standalone_text") is not True:
        return False
    text = record.get("text")
    return isinstance(text, str) and bool(RECOVERY_COMMAND_RE.fullmatch(text.strip()))


class BridgeError(Exception):
    """Safe-to-print diagnostic. Never include tokens, raw bodies, or request URLs."""


FAILOVER_STATES = {
    "not_attempted", "peer_not_configured", "budget_exhausted",
    "peer_health_failed", "peer_run_failed",
}


class RequestError(BridgeError):
    def __init__(self, message, uncertain=True, code=None, *,
                 error_code=None, error_stage=None, error_kind=None,
                 upstream_status=None, retry_after_seconds=None, failover_state=None):
        super().__init__(message)
        self.uncertain = uncertain
        self.code = code
        self.error_code = error_code if isinstance(error_code, str) and len(error_code) <= 64 else None
        self.error_stage = sanitize_label("stage", error_stage) if error_stage else None
        self.error_kind = sanitize_label("kind", error_kind) if error_kind else None
        self.upstream_status = sanitize_label("status", upstream_status) if upstream_status else None
        self.retry_after_seconds = retry_after_seconds
        self.failover_state = failover_state if failover_state in FAILOVER_STATES else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class JsonHTTP:
    """No automatic redirects/retries. A caller decides whether replay is safe."""
    def __init__(self, *, allow_proxy=True):
        if allow_proxy:
            self.opener = urllib.request.build_opener(NoRedirect())
        else:
            self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, method, url, headers, data=None, timeout=15):
        body = None if data is None else json.dumps(data, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=timeout) as response:
                raw = response.read(MAX_RESPONSE + 1)
                if len(raw) > MAX_RESPONSE:
                    raise RequestError("响应超过限制，结果未知")
        except urllib.error.HTTPError as exc:
            # A server/gateway error can occur after a send was accepted.
            code = exc.code
            raw_err = b""
            try:
                raw_err = exc.read(4096)
            except OSError:
                pass
            retry_after = parse_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            exc.close()
            error_code, stage, kind, up_status, failover_state = None, None, None, None, None
            try:
                err_doc = json.loads(raw_err) if raw_err else {}
                if isinstance(err_doc, dict):
                    meta = err_doc.get("error") if isinstance(err_doc.get("error"), dict) else err_doc
                    if isinstance(meta.get("code"), str):
                        error_code = meta["code"]
                    if isinstance(meta.get("stage"), str):
                        stage = meta["stage"]
                    if isinstance(meta.get("kind"), str):
                        kind = meta["kind"]
                    if meta.get("upstream_status") is not None:
                        up_status = str(meta["upstream_status"])
                    if isinstance(meta.get("failover_state"), str) and meta["failover_state"] in FAILOVER_STATES:
                        failover_state = meta["failover_state"]
                    if meta.get("retry_after_seconds") is not None:
                        parsed = parse_retry_after(meta["retry_after_seconds"])
                        if parsed is not None:
                            retry_after = parsed
            except (ValueError, TypeError):
                pass
            raise RequestError(
                "HTTP 请求失败，状态码 %d" % code,
                uncertain=(code >= 500 and code != 501),
                code=code,
                error_code=error_code,
                error_stage=stage,
                error_kind=kind,
                upstream_status=up_status,
                retry_after_seconds=retry_after,
                failover_state=failover_state,
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
            raise RequestError("网络请求失败或超时，结果未知") from None
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise RequestError("服务器未返回有效 JSON，结果未知") from None
        if not isinstance(result, dict):
            raise RequestError("服务器响应结构无效，结果未知")
        return result


def official_origin(value):
    """Only send Weixin credentials to official HTTPS hosts, never arbitrary redirects."""
    try:
        url = urllib.parse.urlsplit(value)
        hostname = (url.hostname or "").lower()
        if (url.scheme != "https" or not hostname.endswith(".weixin.qq.com")
                or url.username or url.password or url.port not in (None, 443)
                or url.query or url.fragment or url.path not in ("", "/")):
            raise ValueError()
    except (ValueError, TypeError):
        raise BridgeError("微信返回的服务地址不在允许的官方 HTTPS 域名中，已停止") from None
    return "https://" + hostname


def initial_state():
    return {"version": 1, "account": None, "login": None, "cursor": "",
            "inbox": {}, "contexts": {}, "outbox": {}, "pause_until": 0}


class StateStore:
    def __init__(self, directory):
        raw = Path(directory).expanduser()
        if raw.is_symlink():
            raise BridgeError("状态目录不能是符号链接")
        self.directory = raw.resolve()
        source_root = Path(__file__).resolve().parent.parent
        if self.directory == source_root or source_root in self.directory.parents:
            raise BridgeError("状态目录必须放在源码包以外，例如工作区 work/wechat-state")
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "state.json"
        self.lock_path = self.directory / "bridge.lock"

    @contextmanager
    def locked(self):
        if self.lock_path.is_symlink():
            raise BridgeError("状态锁不能是符号链接")
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(self.lock_path), flags, 0o600)
        os.fchmod(fd, 0o600)
        try:
            if os.name == "nt":
                import msvcrt
                os.write(fd, b"0")
                os.lseek(fd, 0, 0)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError:
                    raise BridgeError("已有桥接进程使用这个状态目录") from None
            else:
                import fcntl
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise BridgeError("已有桥接进程使用这个状态目录") from None
            yield
        finally:
            os.close(fd)

    def load(self):
        if self.path.is_symlink():
            raise BridgeError("状态文件不能是符号链接")
        if not self.path.exists():
            return initial_state()
        os.chmod(self.path, 0o600)
        try:
            state = json.loads(self.path.read_text("utf-8"))
            if (not isinstance(state, dict) or state.get("version") != 1
                    or any(not isinstance(state.get(k), dict) for k in ("inbox", "contexts", "outbox"))
                    or not isinstance(state.get("cursor"), str)):
                raise ValueError()
            return state
        except (OSError, ValueError):
            raise BridgeError("状态文件损坏；已停止且未覆盖，请先恢复备份") from None

    def save(self, state):
        if self.path.is_symlink():
            raise BridgeError("状态文件不能是符号链接")
        content = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        fd, name = tempfile.mkstemp(prefix=".state-", dir=str(self.directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path)
            if os.name != "nt":
                directory_fd = os.open(str(self.directory), os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if os.path.exists(name):
                os.unlink(name)


class WeixinAPI:
    def __init__(self, http=None):
        self.http = http or JsonHTTP()

    @staticmethod
    def headers(post=False, token=None):
        headers = {"iLink-App-Id": "bot", "iLink-App-ClientVersion": CLIENT_VERSION}
        if post:
            headers.update({"Content-Type": "application/json", "AuthorizationType": "ilink_bot_token",
                            "X-WECHAT-UIN": base64.b64encode(str(secrets.randbits(32)).encode()).decode()})
            if token:
                headers["Authorization"] = "Bearer " + token
        return headers

    @staticmethod
    def check(result):
        for key in ("ret", "errcode"):
            if result.get(key, 0) != 0:
                code = result.get(key)
                # Do not print errmsg: an upstream could echo credentials or message content.
                safe_code = code if isinstance(code, int) else "unknown"
                raise RequestError("微信业务接口拒绝请求（%s）" % safe_code, uncertain=False, code=safe_code)
        return result

    def qr(self, local_tokens):
        response = self.http.request("POST", API_ORIGIN + "/ilink/bot/get_bot_qrcode?bot_type=3",
                                     self.headers(post=True), {"local_token_list": local_tokens[-10:]})
        self.check(response)
        if not all(isinstance(response.get(k), str) and response[k] for k in ("qrcode", "qrcode_img_content")):
            raise BridgeError("微信未返回有效配对二维码")
        return response

    def qr_status(self, login, pin=None):
        query = {"qrcode": login["qrcode"]}
        if pin is not None:
            if not isinstance(pin, str) or not (1 <= len(pin) <= 16 and pin.isascii() and pin.isdigit()):
                raise BridgeError("配对码必须为 1 到 16 位 ASCII 数字")
            query["verify_code"] = pin
        response = self.http.request(
            "GET",
            official_origin(login["baseurl"]) + "/ilink/bot/get_qrcode_status?" + urllib.parse.urlencode(query),
            self.headers(),
            timeout=35,
        )
        if not isinstance(response, dict) or any(
            type(response[key]) is not int for key in ("ret", "errcode") if key in response
        ):
            raise BridgeError("配对状态回执格式无效")
        return self.check(response)

    def post(self, account, endpoint, payload, timeout=15):
        data = dict(payload)
        data["base_info"] = {"channel_version": CHANNEL_VERSION, "bot_agent": "PersonalAgent/0.1"}
        response = self.http.request("POST", official_origin(account["baseurl"]) + endpoint,
                                     self.headers(post=True, token=account["bot_token"]), data, timeout)
        return self.check(response)

    def updates(self, account, cursor):
        return self.post(account, "/ilink/bot/getupdates", {"get_updates_buf": cursor}, timeout=35)

    def send(self, account, recipient, text, context, client_id):
        if not context:
            raise BridgeError("缺少会话上下文，已阻止发送")
        response = self.post(account, "/ilink/bot/sendmessage", {"msg": {
            "from_user_id": "", "to_user_id": recipient, "client_id": client_id,
            "message_type": 2, "message_state": 2, "context_token": context,
            "item_list": [{"type": 1, "text_item": {"text": text}}]}})
        # Official sendMessage makes ret optional and accepts an empty JSON object
        # after HTTP success. This acknowledges API acceptance, not a read receipt.
        for key in ("ret", "errcode"):
            if key in response and type(response[key]) is not int:
                raise RequestError("微信发送回执字段格式无效，发送结果未知")
        if "message_id" in response:
            message_id = response["message_id"]
            if not ((isinstance(message_id, str) and message_id.strip()) or
                    (type(message_id) is int and message_id > 0)):
                raise RequestError("微信发送回执消息编号无效，发送结果未知")
        if "errmsg" in response and not isinstance(response["errmsg"], str):
            raise RequestError("微信发送回执字段格式无效，发送结果未知")
        if "ret" not in response and "errcode" not in response and response.get("errmsg"):
            raise RequestError("微信发送回执含未解释的状态说明，发送结果未知")
        if (not any(key in response for key in ("ret", "errcode", "message_id")) and
                set(response) - {"errmsg"}):
            raise RequestError("微信发送回执格式未知，发送结果未知")
        return response


class BackendAPI:
    """Private backend contract. POST message endpoint must deduplicate message_id."""
    def __init__(self, baseurl, token, http=None, metrics_url=None):
        self.baseurl = self._validate_origin(baseurl)
        self.metrics_url = self._validate_origin(metrics_url) if metrics_url else None
        if not token:
            raise BridgeError("未设置后端访问令牌环境变量")
        self.token = token
        self.http = http or JsonHTTP()

    @staticmethod
    def _validate_origin(value):
        parts = urllib.parse.urlsplit(value)
        if (parts.username or parts.password or parts.query or parts.fragment
                or parts.path not in ("", "/") or parts.scheme not in ("http", "https")
                or not parts.hostname):
            raise BridgeError("后端地址必须是有效 HTTP(S) 源站")
        if parts.scheme == "http" and parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise BridgeError("远程后端必须使用 HTTPS")
        return value.rstrip("/")

    def call(self, method, path, payload=None):
        return self.http.request(method, self.baseurl + path,
                                 {"Content-Type": "application/json", "Authorization": "Bearer " + self.token},
                                 payload, timeout=240 if path == "/api/wechat/media" else 120)

    def push_metrics(self, snapshot):
        if not self.metrics_url:
            return False
        try:
            self.http.request(
                "POST", self.metrics_url + "/api/metrics/bridge",
                {"Content-Type": "application/json", "Authorization": "Bearer " + self.token},
                snapshot, timeout=2,
            )
            return True
        except BridgeError:
            return False

    def message(self, record):
        payload = {
            "message_id": record["id"], "channel": "wechat", "sender_id": record["sender_id"],
            "standalone_text": record.get("standalone_text") is True,
            "text": record["text"], "received_at": datetime.fromtimestamp(record["received_at"], timezone.utc).isoformat(),
        }
        if record.get("input_modality") == "voice":
            payload["input_modality"] = "voice"
            payload["standalone_voice"] = record.get("standalone_voice") is True
        if record.get("case_quote_verified") is True and record.get("input_modality") != "voice":
            payload["case_quote_verified"] = True
        if record.get("pending_file_import") is True:
            payload["pending_file_import"] = True
        result = self.call("POST", "/api/messages", payload)
        if not isinstance(result.get("reply"), str) or not result["reply"].strip():
            raise BridgeError("后端没有返回可发送的文字回复")
        prefix = "【规则演示模式，尚未连接模型】\n" if result.get("mode") == "demo" else ""
        return prefix + result["reply"]

    def inbox_file(self, request_id, name, data, *, bridge_context=None):
        body = {
            "request_id": request_id, "source": "wechat_file",
            "file": {"name": name, "content_type": "application/octet-stream",
                     "data_base64": base64.b64encode(data).decode("ascii")},
        }
        if isinstance(bridge_context, dict):
            body["bridge_context"] = bridge_context
        result = self.call("POST", "/api/inbox", body)
        entry = result.get("entry")
        if (not isinstance(entry, dict) or not isinstance(entry.get("id"), str)
                or not entry["id"] or entry.get("parse_status") not in ("ready", "unsupported", "empty", "error")):
            raise BridgeError("后端收件回执无效，将按相同请求编号核对重试")
        # Keep only receipt metadata and a bounded quoted preview, never full document text.
        receipt = {"id": entry["id"], "parse_status": entry["parse_status"],
                   "parse_message": str(entry.get("parse_message") or "")[:500]}
        if type(entry.get("extracted_chars")) is int and entry["extracted_chars"] >= 0:
            receipt["extracted_chars"] = entry["extracted_chars"]
        if isinstance(entry.get("extraction_feedback"), str):
            receipt["extraction_feedback"] = entry["extraction_feedback"].strip()[:1000]
        if isinstance(entry.get("extracted_preview"), str):
            preview = " ".join(entry["extracted_preview"].split())
            receipt["extracted_preview"] = preview[:160]
            receipt["preview_truncated"] = entry.get("preview_truncated") is True or len(preview) > 160
        if isinstance(entry.get("quick_summary"), str) and entry["quick_summary"].strip():
            receipt["quick_summary"] = entry["quick_summary"].strip()[:450]
            if isinstance(entry.get("quick_next_step"), str) and entry["quick_next_step"].strip():
                receipt["quick_next_step"] = entry["quick_next_step"].strip()[:140]
        return receipt

    def analyze_media(self, request_id, kind, data):
        result = self.call("POST", "/api/wechat/media", {
            "request_id": request_id, "kind": kind,
            "data_base64": base64.b64encode(data).decode("ascii")})
        analysis = result.get("analysis")
        if set(result) != {"analysis"} or not isinstance(analysis, str) or not 0 < len(analysis.strip()) <= 4000:
            raise BridgeError("媒体分析服务未返回可用的分析结果")
        return analysis.strip()

    def extract_image(self, request_id, data):
        result = self.call("POST", "/api/wechat/media", {
            "request_id": request_id, "kind": "image", "mode": "extract",
            "data_base64": base64.b64encode(data).decode("ascii")})
        analysis = result.get("analysis")
        extracted = result.get("extract")
        if (not isinstance(extracted, dict)
                or not isinstance(analysis, str)
                or not 0 < len(analysis.strip()) <= 4000):
            raise BridgeError("图片提取服务未返回可用的结构化结果")
        return analysis.strip()

    def complete_image_turn(self, record):
        image_attachments = [
            {"request_id": item["request_id"], "seq": int(item["seq"])}
            for item in record.get("media", [])
            if item.get("kind") == "image" and item.get("status") == "extracted" and isinstance(item.get("seq"), int)
        ]
        if not image_attachments:
            raise BridgeError("没有已完成提取的图片可供完成回合")
        payload = {
            "channel": "wechat",
            "sender_id": record["sender_id"],
            "message_id": record["id"],
            "image_attachments": image_attachments,
            "caption": record.get("text", ""),
            "caption_trusted": record.get("caption_trusted") is True,
            "received_at": datetime.fromtimestamp(record["received_at"], timezone.utc).isoformat(),
        }
        result = self.call("POST", "/api/wechat/image-turn", payload)
        if not isinstance(result.get("reply"), str) or not result["reply"].strip():
            raise BridgeError("后端图片回合没有返回可发送的文字回复")
        prefix = "【规则演示模式，尚未连接模型】\n" if result.get("mode") == "demo" else ""
        return prefix + result["reply"]

    def transcribe_voice(self, request_id, data):
        result = self.call("POST", "/api/wechat/media", {
            "request_id": request_id, "kind": "voice_audio", "mode": "transcribe",
            "data_base64": base64.b64encode(data).decode("ascii")})
        transcript = result.get("transcript")
        if (set(result) != {"transcript"}
                or not isinstance(transcript, str)
                or "\x00" in transcript):
            raise BridgeError("语音转写服务未返回可用的完整文字")
        text = transcript.strip()
        if not 0 < len(text) <= MAX_CHAT_TEXT_CHARS or len(text.encode("utf-8")) > MAX_TRANSCRIPT_BYTES:
            raise BridgeError("语音转写结果为空或超过长度上限")
        return text

    def outbox(self):
        result = self.call("GET", "/api/outbox")
        if not isinstance(result.get("items"), list):
            raise BridgeError("后端待发送列表格式无效")
        return result["items"]

    def outbox_item(self, item_id):
        return self.call("GET", "/api/outbox/" + urllib.parse.quote(str(item_id), safe=""))

    def result(self, item_id, status, reason, client_id, *, attempt_id=None):
        payload = {"state": status, "error": reason or None}
        if attempt_id:
            payload["attempt_id"] = str(attempt_id)
        return self.call("POST", "/api/outbox/" + urllib.parse.quote(str(item_id), safe="") + "/result", payload)


TENANT_MEDIA_NOTICE = "当前隔离租户暂未开放图片、视频或无转写原声识别，请直接发送文字、带微信转写的语音或普通文档。"


class Bridge:
    def __init__(self, store, api=None, backend=None, clock=time.time, context_max_age=0,
                 file_downloader=None, metrics=None, *, disable_media_analysis=False,
                 max_history_records=0):
        self.store = store
        self.state = store.load()
        self.api = api or WeixinAPI()
        self.backend = backend
        self.clock = clock
        self.context_max_age = context_max_age
        self.file_downloader = file_downloader or FileDownloader()
        self.file_cache = FileCache(store.directory)
        self.metrics = metrics or MetricsRegistry("bridge")
        self.disable_media_analysis = bool(disable_media_analysis)
        self.max_history_records = max(0, int(max_history_records or 0))
        self._last_poll_ok = 0.0
        self._last_progress = 0.0
        self._last_metrics_push = 0.0
        # A crash after network dispatch cannot establish whether Weixin delivered it.
        dirty = False
        for queue in ("inbox", "outbox"):
            for record in self.state[queue].values():
                if record.get("status") == "sending":
                    record.update(status="uncertain", reason="进程在发送中断开，需要人工核对；不会自动重发")
                    if queue == "outbox":
                        record["acked"] = False
                    dirty = True
                elif queue == "outbox" and record.get("status") == "ready" and record.get("attempt_id"):
                    record.update(status="blocked", acked=False, reason="进程在派发授权后、实际发送前退出")
                    dirty = True
        if self.disable_media_analysis:
            for record in self.state["inbox"].values():
                if record.get("status") != "pending":
                    continue
                changed_media = False
                for item in record.get("media") or ():
                    if isinstance(item, dict) and item.get("kind") in ("image", "video", "voice_audio") and item.get("status") == "pending":
                        item.update(status="failed", error=TENANT_MEDIA_NOTICE, retry_at=0)
                        item.pop("source", None)
                        try:
                            self.file_cache.remove(item["request_id"])
                        except (FileError, OSError):
                            pass
                        changed_media = True
                asr = record.get("voice_asr")
                if isinstance(asr, dict) and asr.get("status") == "pending":
                    asr.update(status="failed", error=TENANT_MEDIA_NOTICE, retry_at=0)
                    asr.pop("source", None)
                    try:
                        self.file_cache.remove(asr["request_id"])
                    except (FileError, OSError):
                        pass
                    if not (record.get("text") or "").strip():
                        record.update(status="ready", reply=TENANT_MEDIA_NOTICE, reason="")
                    changed_media = True
                if changed_media:
                    dirty = True
        if dirty:
            self.save()
        self._refresh_metrics_gauges()

    def _refresh_metrics_gauges(self):
        now = self.clock()
        inbox_states = {"pending": 0, "ready": 0, "sending": 0, "sent": 0, "failed": 0, "blocked": 0, "uncertain": 0,
                        "failed_input": 0, "failed_backend": 0}
        outbox_states = {"ready": 0, "sending": 0, "sent": 0, "failed": 0, "blocked": 0, "uncertain": 0}
        oldest_inbox = None
        due_retries = 0
        for rec in self.state["inbox"].values():
            st = rec.get("status", "other")
            if st in inbox_states:
                inbox_states[st] += 1
            if rec.get("input_status") in ("failed_input", "failed_backend"):
                inbox_states[rec["input_status"]] += 1
            if st in ("pending", "ready"):
                received = rec.get("received_at")
                if isinstance(received, (int, float)):
                    oldest_inbox = received if oldest_inbox is None else min(oldest_inbox, received)
                asr = rec.get("voice_asr")
                asr_due = (
                    isinstance(asr, dict) and asr.get("status") == "pending"
                    and asr.get("attempts", 0) > 0 and asr.get("retry_at", 0) <= now
                )
                if st == "pending" and (
                    (rec.get("backend_attempts", 0) > 0 and rec.get("next_retry_at", 0) <= now)
                    or asr_due
                ):
                    due_retries += 1
        for rec in self.state["outbox"].values():
            st = rec.get("status", "other")
            if st in outbox_states:
                outbox_states[st] += 1
        for st, val in inbox_states.items():
            self.metrics.set_gauge("pa_bridge_queue_depth", val, {"queue": "inbox", "state": st})
        for st, val in outbox_states.items():
            self.metrics.set_gauge("pa_bridge_queue_depth", val, {"queue": "outbox", "state": st})
        oldest_sec = max(0.0, now - oldest_inbox) if oldest_inbox is not None else 0.0
        self.metrics.set_gauge("pa_bridge_oldest_pending_seconds", round(oldest_sec, 3), {"queue": "inbox"})
        self.metrics.set_gauge("pa_bridge_due_retry_count", due_retries, {"queue": "inbox"})
        self.metrics.set_gauge("pa_bridge_last_poll_ok_timestamp_seconds", round(self._last_poll_ok, 3))
        self.metrics.set_gauge("pa_bridge_last_progress_timestamp_seconds", round(self._last_progress, 3))

    def maybe_push_metrics(self, force=False):
        self._refresh_metrics_gauges()
        if not self.backend or not getattr(self.backend, "metrics_url", None):
            return False
        now_mono = time.monotonic()
        if not force and (now_mono - self._last_metrics_push) < 5.0:
            return False
        self._last_metrics_push = now_mono
        return self.backend.push_metrics(self.metrics.snapshot())

    def _compact_terminal_history(self):
        limit = self.max_history_records
        if limit <= 0:
            return
        for queue in ("inbox", "outbox"):
            bucket = self.state.get(queue)
            if not isinstance(bucket, dict) or len(bucket) <= limit:
                continue
            terminal = []
            for key, rec in bucket.items():
                if not isinstance(rec, dict):
                    continue
                st = rec.get("status")
                if queue == "outbox" and rec.get("acked") is False:
                    continue
                if st in ("sent", "failed", "blocked"):
                    ts = rec.get("received_at") or rec.get("sent_at") or rec.get("updated_at") or 0
                    terminal.append((float(ts) if isinstance(ts, (int, float)) else 0.0, key))
            excess = len(bucket) - limit
            if excess > 0 and terminal:
                terminal.sort(key=lambda pair: pair[0])
                for _, key in terminal[:excess]:
                    bucket.pop(key, None)

    def save(self):
        self._compact_terminal_history()
        self.store.save(self.state)

    def account(self):
        account = self.state.get("account")
        if not isinstance(account, dict) or not all(isinstance(account.get(k), str) and account[k]
                                                  for k in ("owner_id", "bot_token", "bot_id", "baseurl")):
            raise BridgeError("尚未完成本人扫码绑定，或缺少已验证 owner，已停止")
        official_origin(account["baseurl"])
        return account

    def start_login(self):
        existing = self.state.get("account") or {}
        tokens = [existing["bot_token"]] if existing.get("bot_token") else []
        qr = self.api.qr(tokens)
        self.state["login"] = {"qrcode": qr["qrcode"], "content": qr["qrcode_img_content"],
                               "baseurl": API_ORIGIN, "started_at": self.clock(), "status": "wait"}
        self.save()
        return qr["qrcode_img_content"]

    VALID_LOGIN_STATUSES = frozenset({
        "wait",
        "scaned",
        "scaned_but_redirect",
        "need_verifycode",
        "confirmed",
        "binded_redirect",
        "expired",
        "verify_code_blocked",
    })

    def poll_login(self, pin=None, *, allow_unseeded_binded_redirect=False):
        login = self.state.get("login")
        if not login:
            raise BridgeError("没有进行中的配对，请先执行 login")
        if self.clock() - login["started_at"] > 480:
            raise BridgeError("配对已超时，请重新执行 login")
        if pin is not None:
            if not isinstance(pin, str) or not (1 <= len(pin) <= 16 and pin.isascii() and pin.isdigit()):
                raise BridgeError("配对码必须为 1 到 16 位 ASCII 数字")
        response = self.api.qr_status(login, pin)
        if not isinstance(response, dict):
            raise BridgeError("配对状态格式无效")
        if "status" not in response:
            raise BridgeError("配对状态响应缺少 status 字段")
        status = response["status"]
        if not isinstance(status, str) or status not in self.VALID_LOGIN_STATUSES:
            raise BridgeError("配对状态未知或格式无效")
        login["status"] = status
        if status == "confirmed":
            fields = ("bot_token", "ilink_bot_id", "baseurl", "ilink_user_id")
            if not all(isinstance(response.get(k), str) and response[k] for k in fields):
                raise BridgeError("配对响应缺少 owner 或凭据，未启用消息通道")
            account = {"bot_token": response["bot_token"], "bot_id": response["ilink_bot_id"],
                       "baseurl": official_origin(response["baseurl"]), "owner_id": response["ilink_user_id"]}
            previous = self.state.get("account")
            if previous and (previous.get("owner_id") != account["owner_id"] or previous.get("bot_id") != account["bot_id"]):
                raise BridgeError("扫码账号与现有 owner/bot 不一致；请为新账号指定独立状态目录")
            self.state.update(account=account, login=None, pause_until=0)
        elif status == "scaned_but_redirect":
            host = response.get("redirect_host", "")
            if not isinstance(host, str) or not re.fullmatch(r"[a-zA-Z0-9.-]+", host):
                raise BridgeError("微信返回的跳转主机格式无效")
            login["baseurl"] = official_origin("https://" + host)
        elif status == "binded_redirect":
            if not allow_unseeded_binded_redirect:
                # Unlike upstream, do not treat already-bound as usable without local owner credentials.
                self.account()
            self.state["login"] = None
        elif status in ("expired", "verify_code_blocked"):
            self.state["login"] = None
        self.save()
        return status

    def context(self, sender):
        context = self.state["contexts"].get(sender, {})
        age = self.clock() - context.get("received_at", 0)
        if not context.get("token") or context.get("invalid") or age < 0 or (self.context_max_age > 0 and age > self.context_max_age):
            return None
        return context["token"]

    def ingest_updates(self, result):
        account = self.account()
        messages = result.get("msgs", [])
        if not isinstance(messages, list):
            raise BridgeError("微信消息列表格式无效，未推进游标")
        cursor = result.get("get_updates_buf")
        if cursor is not None and not isinstance(cursor, str):
            raise BridgeError("微信游标格式无效，未推进游标")
        if not messages and (not cursor or cursor == self.state["cursor"]):
            self._last_poll_ok = self.clock()
            self.metrics.set_gauge("pa_bridge_last_poll_ok_timestamp_seconds", round(self._last_poll_ok, 3))
            return 0
        next_state = copy.deepcopy(self.state)
        added = 0
        for msg in messages:
            if not isinstance(msg, dict):
                raise BridgeError("微信消息格式无效，未推进游标")
            if msg.get("from_user_id") != account["owner_id"] or msg.get("message_type") != 1 or msg.get("group_id"):
                continue  # No auto-enrollment, no outbound acknowledgment to strangers or groups.
            message_id = msg.get("message_id")
            if message_id is None:
                # Fallback is deterministic across re-polls, but official IDs are preferred.
                message_id = "hash-" + hashlib.sha256(json.dumps(msg, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
            key = account["bot_id"] + ":" + str(message_id)
            if key in next_state["inbox"]:
                continue
            items = msg.get("item_list", [])
            if not isinstance(items, list):
                raise BridgeError("微信消息内容格式无效，未推进游标")
            texts = []
            text_items_clean = True
            files = []
            media = []
            notices = []
            voice_asr = None
            standalone_voice = False
            input_modality = None
            attachment_count = 0
            single_voice_standalone = (
                len(items) == 1
                and isinstance(items[0], dict)
                and items[0].get("type") == 3
                and isinstance(items[0].get("voice_item"), dict)
                and not _has_untrusted_markers(msg, items[0], items[0]["voice_item"])
            )
            for index, item in enumerate(items):
                item_type = item.get("type") if isinstance(item, dict) else None
                if item_type == 1 and isinstance(item.get("text_item"), dict) and isinstance(item["text_item"].get("text"), str):
                    if _has_untrusted_markers(item, item["text_item"]):
                        text_items_clean = False
                    texts.append(item["text_item"]["text"])
                    continue
                if item_type not in (2, 3, 4, 5):
                    notices.append(MEDIA_NOTICE)
                    continue
                attachment_count += 1
                if attachment_count > 8:
                    notices.append("单条消息最多处理 8 个附件，其余附件请分批发送。")
                    continue
                suffix = hashlib.sha256((key + "/" + str(index)).encode()).hexdigest()
                if item_type == 4:
                    descriptor = item.get("file_item")
                    descriptor = descriptor if isinstance(descriptor, dict) else {}
                    files.append({"request_id": "wechat-file-" + suffix, "seq": index,
                                  "filename": filename(descriptor.get("file_name")),
                                  "file_item": descriptor, "status": "pending"})
                elif item_type == 2:
                    if self.disable_media_analysis:
                        notices.append(TENANT_MEDIA_NOTICE)
                        continue
                    descriptor = item.get("image_item")
                    # Keep only the original CDN descriptor. Thumbnails and sender URLs are never inputs.
                    image = {field: descriptor[field] for field in ("media", "aeskey", "mid_size")
                             if isinstance(descriptor, dict) and field in descriptor}
                    media.append({"request_id": "wechat-media-" + suffix, "kind": "image", "seq": index,
                                  "source": image, "status": "pending"})
                elif item_type == 3:
                    voice = item.get("voice_item")
                    transcript = voice.get("text") if isinstance(voice, dict) else None
                    if not isinstance(transcript, str) or not transcript.strip():
                        if self.disable_media_analysis:
                            notices.append(TENANT_MEDIA_NOTICE)
                            continue
                        if isinstance(voice, dict) and isinstance(voice.get("media"), dict):
                            audio = {
                                field: voice[field]
                                for field in ("media", "aeskey", "encode_type", "sample_rate", "bits_per_sample", "playtime")
                                if field in voice
                            }
                            if single_voice_standalone:
                                voice_asr = {"request_id": "wechat-media-" + suffix,
                                             "source": audio, "status": "pending"}
                                standalone_voice = True
                                input_modality = "voice"
                            else:
                                media.append({"request_id": "wechat-media-" + suffix, "kind": "voice_audio",
                                              "seq": index, "source": audio, "status": "pending"})
                        else:
                            notices.append(VOICE_NOTICE)
                        continue
                    if "\x00" in transcript:
                        notices.append("微信语音转写文字编码无效，请转成文字后重发。")
                        continue
                    try:
                        transcript = transcript.strip()
                        size = len(transcript.encode("utf-8"))
                    except UnicodeEncodeError:
                        notices.append("微信语音转写文字编码无效，请转成文字后重发。")
                        continue
                    if size > MAX_TRANSCRIPT_BYTES:
                        notices.append("微信语音转写文字超过 32 KiB，请分段发送。")
                        continue
                    if single_voice_standalone:
                        if len(transcript) > MAX_CHAT_TEXT_CHARS:
                            notices.append("微信语音转写文字超过 12000 字上限，请分段发送。")
                            continue
                        texts.append(transcript)
                        standalone_voice = True
                        input_modality = "voice"
                    else:
                        if self.disable_media_analysis:
                            notices.append(TENANT_MEDIA_NOTICE)
                        else:
                            media.append({"request_id": "wechat-media-" + suffix, "kind": "voice_transcript",
                                          "seq": index, "source": transcript, "status": "pending"})
                elif item_type == 5:
                    if self.disable_media_analysis:
                        notices.append(TENANT_MEDIA_NOTICE)
                        continue
                    video = item.get("video_item")
                    if isinstance(video, dict) and isinstance(video.get("media"), dict):
                        vid = {field: video[field] for field in ("media", "aeskey", "video_size")
                               if field in video}
                        media.append({"request_id": "wechat-media-" + suffix, "kind": "video",
                                      "seq": index, "source": vid, "status": "pending"})
                    else:
                        notices.append(VIDEO_NOTICE)
                else:
                    notices.append(VIDEO_NOTICE)
            text = "\n".join(texts).strip()
            now = self.clock()
            token = msg.get("context_token")
            created = msg.get("create_time_ms")
            # An old replay must not extend a context's freshness to the current wall clock.
            observed_at = min(now, created / 1000.0) if isinstance(created, (int, float)) and created > 0 else now
            if isinstance(token, str) and token:
                old = next_state["contexts"].get(account["owner_id"], {})
                if observed_at >= old.get("received_at", 0):
                    next_state["contexts"][account["owner_id"]] = {"token": token, "received_at": observed_at}
            record = {"id": key, "sender_id": account["owner_id"], "text": text,
                      "received_at": observed_at, "status": "pending",
                      "client_id": "pa-" + uuid.uuid4().hex}
            if len(items) == 1 and texts and not standalone_voice:
                # A quote or forwarded attachment can also contain a text item.
                # Only an unadorned owner text may change routing for future turns.
                record["standalone_text"] = not _has_untrusted_markers(msg, items[0], items[0]["text_item"])
                if not record["standalone_text"]:
                    ref_id = _extract_verified_ref_id(msg, items[0])
                    sent_map = next_state.get("sent_assistant_ids")
                    if ref_id and isinstance(sent_map, dict):
                        ref_meta = sent_map.get(ref_id)
                        if (isinstance(ref_meta, dict)
                                and ref_meta.get("bot_id") == account["bot_id"]
                                and ref_meta.get("sender_id") == account["owner_id"]):
                            record["case_quote_verified"] = True
            elif texts and (files or media) and not standalone_voice:
                # Provenance proof for mixed attachment + owner caption without forging standalone_text.
                record["caption_trusted"] = bool(not _has_untrusted_markers(msg) and text_items_clean)
            if standalone_voice:
                record["input_modality"] = input_modality
                record["standalone_voice"] = True
            if voice_asr:
                record["voice_asr"] = voice_asr
            if files:
                record["files"] = files
            if media:
                record["media"] = media
            if notices:
                record["media_notices"] = list(dict.fromkeys(notices))
            if not text and not files and not media and not voice_asr:
                record.update(status="ready", reply="\n".join(record.get("media_notices", [MEDIA_NOTICE])))
            next_state["inbox"][key] = record
            added += 1
        if cursor:
            next_state["cursor"] = cursor
        # Persist inbox and cursor together before any backend or outbound side effects.
        if next_state != self.state:
            self.store.save(next_state)
            self.state = next_state
        self._last_poll_ok = self.clock()
        if added:
            self._last_progress = self._last_poll_ok
        self._refresh_metrics_gauges()
        return added

    def poll_messages(self):
        account = self.account()
        if self.clock() < self.state.get("pause_until", 0):
            self.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "blocked"})
            raise BridgeError("微信会话被暂停，请等待暂停时间结束或重新绑定")
        t0 = time.monotonic()
        try:
            result = self.api.updates(account, self.state["cursor"])
        except RequestError as exc:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "error"})
            self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "poll"})
            if exc.code == -14:
                self.state["pause_until"] = self.clock() + 3600
                self.save()
            raise
        try:
            added = self.ingest_updates(result)
        except BridgeError:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "error"})
            self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "poll"})
            raise
        self.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "ok"})
        self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "poll"})
        return added

    def send_record(self, record):
        account = self.account()
        recipient = record.get("sender_id")
        if recipient != account["owner_id"]:
            record.update(status="blocked", reason="收件人不是已验证 owner")
            self.save()
            self.metrics.inc("pa_bridge_ops_total", {"stage": "wx_send", "result": "blocked"})
            self._refresh_metrics_gauges()
            return
        context = self.context(recipient)
        if not context:
            record.update(status="blocked", reason="缺少可用的会话上下文；请先在微信发一条消息")
            self.save()
            self.metrics.inc("pa_bridge_ops_total", {"stage": "wx_send", "result": "blocked"})
            self._refresh_metrics_gauges()
            return
        text = record.get("reply", "")
        if not isinstance(text, str) or not text.strip():
            record.update(status="blocked", reason="没有可发送的文字")
            self.save()
            self.metrics.inc("pa_bridge_ops_total", {"stage": "wx_send", "result": "blocked"})
            self._refresh_metrics_gauges()
            return
        record.update(status="sending", reason="", attempted_at=self.clock())
        self.save()  # Must be durable before calling sendmessage.
        t0 = time.monotonic()
        try:
            send_resp = self.api.send(account, recipient, text, context, record["client_id"])
        except RequestError as exc:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "wx_send", "result": "error"})
            self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "wx_send"})
            record.update(status="uncertain" if exc.uncertain else "failed", reason=str(exc))
            if not exc.uncertain and exc.code not in (408, 429) and recipient in self.state["contexts"]:
                self.state["contexts"][recipient]["invalid"] = True
            self.save()
            self._refresh_metrics_gauges()
            return
        self.metrics.inc("pa_bridge_ops_total", {"stage": "wx_send", "result": "ok"})
        self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "wx_send"})
        now = self.clock()
        record.update(status="sent", sent_at=now, reason="")
        if isinstance(send_resp, dict) and "message_id" in send_resp:
            mid = str(send_resp["message_id"]).strip()
            if mid:
                record["sent_message_id"] = mid
                sent_map = self.state.setdefault("sent_assistant_ids", {})
                sent_map[mid] = {"bot_id": account["bot_id"], "sender_id": recipient, "parent_id": record["id"]}
                while len(sent_map) > 500:
                    sent_map.pop(next(iter(sent_map)))
        self._last_progress = now
        self.save()
        self._refresh_metrics_gauges()

    def _call_inbox_file(self, request_id, name, data, bridge_context):
        fn = self.backend.inbox_file
        try:
            sig = inspect.signature(fn)
            accepts_ctx = (
                "bridge_context" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            accepts_ctx = False
        if accepts_ctx and isinstance(bridge_context, dict):
            return fn(request_id, name, data, bridge_context=bridge_context)
        return fn(request_id, name, data)

    def _prepare_file_attachment_io(self, record_snapshot, att_snapshot, idx):
        """Pure I/O helper safe for worker threads: download/cache file and upload to /api/inbox."""
        request_id = att_snapshot["request_id"]
        digest = att_snapshot.get("sha256")
        try:
            data = self.file_cache.read(request_id)
            if data is None:
                data = self.file_downloader.download(att_snapshot["file_item"])
                self.file_cache.write(request_id, data)
            actual_digest = hashlib.sha256(data).hexdigest()
            if digest and digest != actual_digest:
                raise FileError("文件缓存校验失败，未导入", retryable=False)
            digest = actual_digest
            bridge_ctx = None
            if isinstance(att_snapshot.get("seq"), int):
                bridge_ctx = {
                    "sender_id": record_snapshot["sender_id"],
                    "parent_message_id": record_snapshot["id"],
                    "seq": att_snapshot["seq"],
                    "has_caption": bool(record_snapshot.get("text")),
                }
            entry = self._call_inbox_file(request_id, att_snapshot["filename"], data, bridge_ctx)
            return True, entry, digest
        except (FileError, BridgeError, OSError) as exc:
            return False, exc, digest

    def _defer_attachment_for_backend_auth(self, attachment, exc):
        if not isinstance(exc, RequestError) or exc.uncertain or exc.code not in (401, 403):
            return False
        retry_at = self.clock() + 60
        self.state["backend_auth_until"] = retry_at
        attachment.update(status="pending", attempts=max(0, int(attachment.get("attempts", 1)) - 1),
                          error="后端访问令牌被拒绝（HTTP %d），请检查 admin.token" % exc.code,
                          retry_at=retry_at)
        self.save()
        return True

    def _mark_backend_success(self):
        now = self.clock()
        # An already-dispatched request can succeed after another lane has reported a refusal.
        if self.state.get("backend_auth_until", 0) <= now:
            self.state["backend_auth_until"] = 0
        self._last_progress = now

    def _apply_file_attachment_outcome(self, attachment, ok, value, digest=None, elapsed_s=0.0):
        if digest:
            attachment["sha256"] = digest
        self.metrics.observe("pa_bridge_op_duration_seconds", elapsed_s, {"stage": "file_import"})
        if ok:
            attachment.update(status="imported", entry=value, error="")
            self.save()  # A replay after this point must not import again.
            self.metrics.inc("pa_bridge_ops_total", {"stage": "file_import", "result": "ok"})
            try:
                self.file_cache.remove(attachment["request_id"])
            except (FileError, OSError):
                pass  # A leftover private cache is harmless; do not undo the receipt.
            return True
        exc = value
        attempts = int(attachment.get("attempts", 1))
        self.metrics.inc("pa_bridge_ops_total", {"stage": "file_import", "result": "error"})
        if self._defer_attachment_for_backend_auth(attachment, exc):
            return False
        if isinstance(exc, FileError):
            can_retry = exc.retryable and attempts < MAX_FILE_ATTEMPTS
            reason = str(exc) if (can_retry or not exc.retryable) else "多次接收未得到结果，请稍后重新发送"
            attachment.update(status="pending" if can_retry else "failed", error=reason)
            if can_retry:
                attachment["retry_at"] = self.clock() + 30
            self.save()
            return False
        if isinstance(exc, RequestError):
            retry = (exc.uncertain or exc.code in (408, 429)) and attempts < MAX_FILE_ATTEMPTS
            reason = str(exc) if retry or not (exc.uncertain or exc.code in (408, 429)) else "多次接收未得到结果，请稍后重新发送"
            attachment.update(status="pending" if retry else "failed", error=reason)
            if retry:
                attachment["retry_at"] = self.clock() + 30
            self.save()
            return False
        if attempts < MAX_FILE_ATTEMPTS:
            attachment.update(status="pending", error="文件收件尚未确认，将按相同请求编号重试",
                              retry_at=self.clock() + 30)
        else:
            attachment.update(status="failed", error="多次接收未得到结果，请稍后重新发送")
        self.save()
        return False

    def receive_files(self, record):
        """Persist each receipt before replying; a failed attachment cannot block other inputs."""
        for idx, attachment in enumerate(record["files"]):
            if self.clock() < self.state.get("backend_auth_until", 0):
                break
            if attachment["status"] != "pending" or attachment.get("retry_at", 0) > self.clock():
                continue
            t0 = time.monotonic()
            attempts = int(attachment.get("attempts", 0)) + 1
            attachment["attempts"] = attempts
            self.save()
            ok, val, digest = self._prepare_file_attachment_io(dict(record), copy.deepcopy(attachment), idx)
            self._apply_file_attachment_outcome(attachment, ok, val, digest=digest, elapsed_s=time.monotonic() - t0)
        return all(attachment["status"] != "pending" for attachment in record["files"])

    def _uses_two_stage_image(self, record):
        media = record.get("media")
        if not media or record.get("files"):
            return False
        if not (hasattr(self.backend, "extract_image") and hasattr(self.backend, "complete_image_turn")):
            return False
        images = [item for item in media if item.get("kind") == "image"]
        return bool(images) and all(isinstance(item.get("seq"), int) for item in images)

    def _prepare_image_s1_io(self, item_snapshot):
        """Pure I/O helper safe for worker threads: download/cache image and run Stage 1 extract."""
        request_id = item_snapshot["request_id"]
        digest = item_snapshot.get("sha256")
        try:
            data = self.file_cache.read(request_id)
            if data is None:
                data = self.file_downloader.download_image(item_snapshot["source"])
                self.file_cache.write(request_id, data)
            actual_digest = hashlib.sha256(data).hexdigest()
            if digest and digest != actual_digest:
                raise FileError("媒体缓存校验失败，请重新发送", retryable=False)
            digest = actual_digest
            analysis = self.backend.extract_image(request_id, data)
            return True, analysis, digest
        except (FileError, BridgeError, OSError) as exc:
            return False, exc, digest

    def _apply_image_s1_outcome(self, item, ok, value, digest=None, elapsed_s=0.0):
        if digest:
            item["sha256"] = digest
        self.metrics.observe("pa_bridge_op_duration_seconds", elapsed_s, {"stage": "media"})
        if ok:
            item.update(status="extracted", analysis=value, error="", retry_at=0)
            item.pop("source", None)
            self.save()
            self.metrics.inc("pa_bridge_ops_total", {"stage": "media", "result": "ok"})
            try:
                self.file_cache.remove(item["request_id"])
            except (FileError, OSError):
                pass
            return True
        exc = value
        self.metrics.inc("pa_bridge_ops_total", {"stage": "media", "result": "error"})
        if self._defer_attachment_for_backend_auth(item, exc):
            return False
        retry = True
        if isinstance(exc, FileError):
            retry = exc.retryable
        elif isinstance(exc, RequestError):
            retry = exc.uncertain or exc.code in (408, 429)
        if retry and int(item.get("attempts", 0)) < MAX_MEDIA_ATTEMPTS:
            item.update(retry_at=self.clock() + 30)
            self.save()
            return False
        reason = str(exc) if isinstance(exc, FileError) and not exc.retryable else "分析服务未返回可用结果，请稍后重发"
        item.update(status="failed", error=reason)
        item.pop("source", None)
        self.save()
        try:
            self.file_cache.remove(item["request_id"])
        except (FileError, OSError):
            pass
        return True

    def _apply_image_s2_outcome(self, record, ok, value, elapsed_s=0.0):
        self.metrics.observe("pa_bridge_op_duration_seconds", elapsed_s, {"stage": "backend_message"})
        if ok:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "backend_message", "result": "ok"})
            record["image_turn_reply"] = value
            record["text_reply"] = ""
            record["next_retry_at"] = 0
            self._mark_backend_success()
            self.save()
            self._refresh_metrics_gauges()
            return True, None
        exc = value
        self.metrics.inc("pa_bridge_ops_total", {"stage": "backend_message", "result": "error"})
        if isinstance(exc, RequestError) and not exc.uncertain and exc.code in (401, 403):
            self.state["backend_auth_until"] = self.clock() + 60
            record["reason"] = "后端访问令牌被拒绝（HTTP %d），请检查 admin.token" % exc.code
            self.save()
            self._refresh_metrics_gauges()
            return False, exc
        attempts = int(record.get("backend_attempts", 0)) + 1
        record["backend_attempts"] = attempts
        retryable = isinstance(exc, RequestError) and (exc.uncertain or exc.code in (408, 429, 500, 502, 503, 504))
        if retryable and attempts < MAX_BACKEND_ATTEMPTS:
            delay = exc.retry_after_seconds if isinstance(exc, RequestError) and exc.retry_after_seconds else min(30, 5 * (2 ** (attempts - 1)))
            record["next_retry_at"] = self.clock() + delay
            record["reason"] = str(exc)
            self.save()
            self._refresh_metrics_gauges()
            return False, exc
        # Fallback cleanly to persisted Stage 1 objective image description; never lose extracted content.
        fallback_parts = [
            "【图片内容】\n" + item["analysis"]
            for item in record.get("media", [])
            if item.get("kind") == "image" and item.get("status") == "extracted" and item.get("analysis")
        ]
        record["image_turn_reply"] = "\n\n".join(fallback_parts)
        record["text_reply"] = ""
        record["next_retry_at"] = 0
        self._last_progress = self.clock()
        self.save()
        self._refresh_metrics_gauges()
        return True, None

    def _has_earlier_pending_file(self, record):
        target_id = record.get("id")
        sender = record.get("sender_id")
        for key, rec in self.state["inbox"].items():
            if key == target_id:
                break
            if rec.get("sender_id") != sender or rec.get("status") != "pending":
                continue
            if any(a.get("status") == "pending" for a in rec.get("files", [])):
                return True
        return False

    def receive_media(self, record):
        for item in record["media"]:
            if item["status"] != "pending" or item.get("retry_at", 0) > self.clock():
                continue
            request_id = item["request_id"]
            t0 = time.monotonic()
            try:
                if item.get("attempts", 0) >= MAX_MEDIA_ATTEMPTS:
                    raise FileError("多次处理未得到结果，请稍后重新发送")
                item["attempts"] = item.get("attempts", 0) + 1
                self.save()
                cache_limit = MAX_VIDEO_BYTES if item["kind"] == "video" else MAX_FILE_BYTES
                data = self.file_cache.read(request_id, max_bytes=cache_limit)
                if data is None:
                    if item["kind"] == "image":
                        data = self.file_downloader.download_image(item["source"])
                    elif item["kind"] == "voice_audio":
                        data = self.file_downloader.download_audio(item["source"])
                    elif item["kind"] == "video":
                        data = self.file_downloader.download_video(item["source"])
                    else:
                        data = item["source"].encode("utf-8")
                    self.file_cache.write(request_id, data, max_bytes=cache_limit)
                digest = hashlib.sha256(data).hexdigest()
                if item.get("sha256") and item["sha256"] != digest:
                    raise FileError("媒体缓存校验失败，请重新发送")
                item["sha256"] = digest
                self.save()
                analysis = self.backend.analyze_media(request_id, item["kind"], data)
                item.update(status="analyzed", analysis=analysis)
                self.metrics.inc("pa_bridge_ops_total", {"stage": "media", "result": "ok"})
                self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "media"})
            except (FileError, BridgeError, OSError) as exc:
                self.metrics.inc("pa_bridge_ops_total", {"stage": "media", "result": "error"})
                self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t0, {"stage": "media"})
                retry = True
                if isinstance(exc, FileError):
                    retry = exc.retryable
                elif isinstance(exc, RequestError):
                    retry = exc.uncertain or exc.code in (408, 429)
                if retry and item["attempts"] < MAX_MEDIA_ATTEMPTS:
                    item.update(retry_at=self.clock() + 30)
                    self.save()
                    continue
                # Only FileError messages are bounded local diagnostics. Never echo other error bodies.
                reason = str(exc) if isinstance(exc, FileError) and not exc.retryable else "分析服务未返回可用结果，请稍后重发"
                item.update(status="failed", error=reason)
            item.pop("source", None)
            self.save()
            try:
                self.file_cache.remove(request_id)
            except (FileError, OSError):
                pass
        return all(item["status"] != "pending" for item in record["media"])

    @staticmethod
    def media_receipt(item):
        if item["kind"] == "image":
            return ("【图片内容】\n" + item["analysis"] if item["status"] == "analyzed"
                    else "图片未能解析：" + item["error"])
        if item["kind"] == "video":
            return ("【视频内容】\n" + item["analysis"] if item["status"] == "analyzed"
                    else "视频未能解析：" + item["error"])
        if item["kind"] == "voice_audio":
            return ("【语音内容】\n" + item["analysis"] if item["status"] == "analyzed"
                    else "语音未能识别：" + item["error"])
        return ("【语音内容】\n" + item["analysis"] if item["status"] == "analyzed"
                else "语音未能整理：" + item["error"])

    @staticmethod
    def file_receipt(record):
        parts = []
        descriptions = {"ready": "文字已提取", "unsupported": "已保留原件，暂不支持提取这种格式",
                        "empty": "已保留原件，未提取到文字；扫描件暂不支持 OCR",
                        "error": "已保留原件，但文字提取失败"}
        for attachment in record["files"]:
            name = attachment["filename"]
            if attachment["status"] == "imported":
                entry = attachment["entry"]
                feedback = entry.get("extraction_feedback")
                if not isinstance(feedback, str) or not feedback.strip():
                    count = entry.get("extracted_chars")
                    if entry["parse_status"] == "ready" and type(count) is int and count >= 0:
                        feedback = "文字已提取并保留 %d 个字符。" % count
                    else:
                        feedback = descriptions[entry["parse_status"]] + "。"
                    if entry.get("parse_message"):
                        feedback += " " + entry["parse_message"]
                message = "已收到文件「%s」并保存到收件箱。\n%s" % (name, feedback)
                preview = entry.get("extracted_preview")
                if entry["parse_status"] == "ready" and isinstance(preview, str) and preview.strip():
                    message += "\n原文预览：" + preview
                    if entry.get("preview_truncated") is True:
                        message += "…（预览）"
                qsum = entry.get("quick_summary")
                if entry["parse_status"] == "ready" and isinstance(qsum, str) and qsum.strip():
                    message += "\n内容速览：" + qsum.strip()
                    qnext = entry.get("quick_next_step")
                    if isinstance(qnext, str) and qnext.strip():
                        message += "\n可选下一步：" + qnext.strip()
                parts.append(message)
            else:
                parts.append("文件「%s」未能导入：%s。请处理后重新发送。" % (name, attachment.get("error", "接收失败")))
        if any(a["status"] == "imported" for a in record["files"]):
            parts.append("可在资料收件箱查看原文、分析摘要或转为任务。")
        return "\n".join(parts)

    def _apply_backend_message_outcome(self, record, ok, value, elapsed_s=0.0):
        """Shared state transition for both synchronous drain_inbox and concurrent BridgeScheduler."""
        self.metrics.observe("pa_bridge_op_duration_seconds", elapsed_s, {"stage": "backend_message"})
        if ok:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "backend_message", "result": "ok"})
            record["text_reply"] = value
            record["next_retry_at"] = 0
            self._mark_backend_success()
            self.save()
            self._refresh_metrics_gauges()
            return True, None
        exc = value
        self.metrics.inc("pa_bridge_ops_total", {"stage": "backend_message", "result": "error"})
        if isinstance(exc, RequestError):
            if not exc.uncertain and exc.code in (400, 413, 422):
                # Preserve the original input, but a permanent invalid input must
                # never block every later owner message in the inbox.
                record.update(input_status="failed_input", input_error=str(exc), next_retry_at=0)
                if exc.code == 413 or len(record.get("text", "")) > 12000:
                    reply = "这条消息太长，未能记录为事项。请分成几条文字，每条不超过12000字，再重新发送。"
                else:
                    reply = "这条消息的输入格式未被接受，未能记录为事项。请换一种写法或分成几条再发。"
                record["text_reply"] = reply
                self._last_progress = self.clock()
                self.save()
                self._refresh_metrics_gauges()
                return True, None
            if not exc.uncertain and exc.code in (401, 403):
                # Local bridge->backend credential failure gets its own cooldown and never consumes user retry budget.
                self.state["backend_auth_until"] = self.clock() + 60
                record["reason"] = "后端访问令牌被拒绝（HTTP %d），请检查 admin.token" % exc.code
                self.save()
                self._refresh_metrics_gauges()
                return False, exc
            if exc.code in (429, 500, 502, 503, 504):
                # Backend /api/messages deduplicates by stable (channel, message_id), so bounded
                # retries on availability 429/5xx are safe. Deterministic validation/auth failures stop immediately.
                attempts = int(record.get("backend_attempts", 0)) + 1
                record["backend_attempts"] = attempts
                if exc.code == 502 and exc.error_code == "model_error" and exc.error_kind == "bad_json":
                    record.update(input_status="failed_backend", input_error=str(exc), next_retry_at=0)
                    record["text_reply"] = (
                        "这次模型回复未通过校验，未执行事项修改。你的原消息已保留（HTTP %s）。" % exc.code
                    )
                    self._last_progress = self.clock()
                    self.save()
                    self._refresh_metrics_gauges()
                    return True, None
                if exc.code == 502 and (
                    exc.error_kind == "provider_auth"
                    or (exc.error_stage == "worker" and exc.error_kind == "backend_auth")
                ):
                    record.update(input_status="failed_backend", input_error=str(exc), next_retry_at=0)
                    record["text_reply"] = (
                        "模型服务授权失败，需由管理员检查配置。你的消息已保留（HTTP %s）。" % exc.code
                    )
                    self._last_progress = self.clock()
                    self.save()
                    self._refresh_metrics_gauges()
                    return True, None
                if attempts >= MAX_BACKEND_ATTEMPTS:
                    record.update(input_status="failed_backend", input_error=str(exc), next_retry_at=0)
                    if exc.failover_state == "peer_run_failed":
                        reply = (
                            "已自动尝试当前和备用引擎，本次仍未完成（HTTP %s），你的原消息已保留。\n"
                            "发送 /harness 可查看当前引擎，或稍后重发。"
                        ) % exc.code
                    else:
                        reply = (
                            "服务暂时未能处理这条消息（HTTP %s），你的原消息已保留。\n"
                            "发送 /harness 可查看当前引擎，或稍后重发。"
                        ) % exc.code
                    record["text_reply"] = reply
                    self._last_progress = self.clock()
                    self.save()
                    self._refresh_metrics_gauges()
                    return True, None
                delay = exc.retry_after_seconds if exc.retry_after_seconds else min(30, 5 * (2 ** (attempts - 1)))
                record["next_retry_at"] = self.clock() + delay
                record["reason"] = str(exc)
                self.save()
                self._refresh_metrics_gauges()
                return False, exc
            if exc.code is None and exc.uncertain:
                # Transport disconnect/timeout/bad JSON may have occurred after backend commit.
                # Replay only with the same message_id up to MAX_BACKEND_ATTEMPTS; warn user result is unknown.
                attempts = int(record.get("backend_attempts", 0)) + 1
                record["backend_attempts"] = attempts
                if attempts >= MAX_BACKEND_ATTEMPTS:
                    record.update(input_status="failed_backend", input_error=str(exc), next_retry_at=0)
                    record["text_reply"] = (
                        "这条消息发往后台时网络中断或响应丢失，处理结果未知（后台可能已记录）。"
                        "请先核对事项列表或回复记录，再决定是否重新发送。"
                    )
                    self._last_progress = self.clock()
                    self.save()
                    self._refresh_metrics_gauges()
                    return True, None
                delay = min(30, 5 * (2 ** (attempts - 1)))
                record["next_retry_at"] = self.clock() + delay
                record["reason"] = str(exc)
                self.save()
                self._refresh_metrics_gauges()
                return False, exc
        record["reason"] = str(exc)
        record["next_retry_at"] = self.clock() + 5
        self.save()
        self._refresh_metrics_gauges()
        return False, exc

    def _prepare_voice_asr_io(self, asr_snapshot):
        """Pure I/O helper safe to run on a worker thread: download/cache audio and transcribe."""
        request_id = asr_snapshot["request_id"]
        digest = asr_snapshot.get("sha256")
        try:
            data = self.file_cache.read(request_id)
            if data is None:
                data = self.file_downloader.download_audio(asr_snapshot["source"])
                self.file_cache.write(request_id, data)
            actual_digest = hashlib.sha256(data).hexdigest()
            if digest and digest != actual_digest:
                raise FileError("语音缓存校验失败，请重新发送", retryable=False)
            digest = actual_digest
            transcript = self.backend.transcribe_voice(request_id, data)
            return True, transcript, digest
        except (FileError, BridgeError, OSError) as exc:
            return False, exc, digest

    def _apply_voice_asr_outcome(self, record, ok, value, digest=None, elapsed_s=0.0):
        """Commit Phase-1 standalone voice ASR state on the single writer thread."""
        asr = record["voice_asr"]
        if digest:
            asr["sha256"] = digest
        self.metrics.observe("pa_bridge_op_duration_seconds", elapsed_s, {"stage": "media"})
        if ok:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "media", "result": "ok"})
            asr.update(status="transcribed", error="", retry_at=0)
            asr.pop("source", None)
            record["text"] = value
            record["voice_echo"] = True
            self._mark_backend_success()
            self.save()
            try:
                self.file_cache.remove(asr["request_id"])
            except (FileError, OSError):
                pass
            self._refresh_metrics_gauges()
            return True, None
        exc = value
        self.metrics.inc("pa_bridge_ops_total", {"stage": "media", "result": "error"})
        if isinstance(exc, RequestError) and not exc.uncertain and exc.code in (401, 403):
            asr["attempts"] = max(0, int(asr.get("attempts", 1)) - 1)
            self.state["backend_auth_until"] = self.clock() + 60
            record["reason"] = "后端访问令牌被拒绝（HTTP %d），请检查 admin.token" % exc.code
            self.save()
            self._refresh_metrics_gauges()
            return False, exc
        invalid_transcript = isinstance(exc, RequestError) and exc.error_kind in ("bad_json", "provider_bad_response")
        retry = False
        if isinstance(exc, FileError):
            retry = exc.retryable
        elif isinstance(exc, RequestError) and not invalid_transcript:
            retry = exc.uncertain or exc.code in (408, 429, 500, 502, 503, 504)
        elif isinstance(exc, OSError):
            retry = True
        if retry and int(asr.get("attempts", 0)) < MAX_MEDIA_ATTEMPTS:
            delay = exc.retry_after_seconds if isinstance(exc, RequestError) and exc.retry_after_seconds else 30
            asr["retry_at"] = self.clock() + delay
            record["reason"] = str(exc)
            self.save()
            self._refresh_metrics_gauges()
            return False, exc
        if isinstance(exc, FileError) and not exc.retryable:
            reason = str(exc)
        elif invalid_transcript:
            reason = "这条语音未能准确听清或转写不完整，请重说一遍或改发文字"
        elif isinstance(exc, RequestError) and exc.error_code == "harness_error":
            if exc.error_kind == "worker_not_ready":
                reason = "当前没有已就绪且支持原声识别的模型服务，请在微信转为文字后发送"
            elif exc.error_kind == "unknown":
                reason = "上次语音听写结果尚未确认，请重新发送语音或改发文字"
            else:
                reason = "语音听写服务暂时未能完成识别，请重说一遍或改发文字"
        elif isinstance(exc, BridgeError) and not isinstance(exc, RequestError):
            reason = "语音听写服务未返回完整文字，请重说一遍或改发文字"
        else:
            reason = "语音听写暂时失败，请稍后重发语音或改发文字"
        asr.update(status="failed", error=reason, retry_at=0)
        asr.pop("source", None)
        invalid_input = isinstance(exc, FileError) or (
            isinstance(exc, RequestError) and not exc.uncertain
            and exc.code in (400, 413, 422) and exc.error_code == "invalid_request"
        )
        record.update(
            input_status="failed_input" if invalid_input else "failed_backend",
            input_error=str(exc), text_reply="", next_retry_at=0,
        )
        self._last_progress = self.clock()
        self.save()
        try:
            self.file_cache.remove(asr["request_id"])
        except (FileError, OSError):
            pass
        self._refresh_metrics_gauges()
        return True, None

    def _finalize_inbox_record(self, record, *, defer_io=False):
        """Process attachments/media and assemble the final WeChat reply once text/image replies are ready."""
        asr = record.get("voice_asr")
        if isinstance(asr, dict) and asr.get("status") == "pending":
            self._refresh_metrics_gauges()
            return False
        two_stage_img = self._uses_two_stage_image(record)
        if defer_io:
            files_ready = not record.get("files") or all(a["status"] != "pending" for a in record["files"])
            if two_stage_img:
                imgs = [m for m in record.get("media", []) if m.get("kind") == "image"]
                non_imgs = [m for m in record.get("media", []) if m.get("kind") != "image"]
                imgs_ready = all(m["status"] != "pending" for m in imgs)
                if imgs_ready and any(m["status"] == "extracted" for m in imgs) and "image_turn_reply" not in record:
                    imgs_ready = False
                media_ready = imgs_ready and (not non_imgs or self.receive_media(record))
            else:
                media_ready = not record.get("media") or self.receive_media(record)
        else:
            files_ready = not record.get("files") or self.receive_files(record)
            if two_stage_img:
                imgs = [m for m in record.get("media", []) if m.get("kind") == "image"]
                media_ready = all(m["status"] != "pending" for m in imgs)
                if media_ready and any(m["status"] == "extracted" for m in imgs) and "image_turn_reply" not in record:
                    media_ready = False
                if media_ready and any(m.get("kind") != "image" and m["status"] == "pending" for m in record.get("media", [])):
                    media_ready = self.receive_media(record)
            else:
                media_ready = not record.get("media") or self.receive_media(record)
        if not files_ready or not media_ready:
            self._refresh_metrics_gauges()
            return False
        parts = []
        if "image_turn_reply" in record:
            if record["image_turn_reply"]:
                parts.append(record["image_turn_reply"])
        else:
            reply = _format_voice_echo_reply(record, record.get("text_reply", ""))
            if reply:
                parts.append(reply)
        if isinstance(asr, dict) and asr.get("status") == "failed":
            parts.append("语音未能识别：" + asr.get("error", "语音听写失败"))
        if record.get("files"):
            parts.append(self.file_receipt(record))
        for item in record.get("media", []):
            if item.get("kind") == "image" and item.get("status") == "extracted":
                continue
            parts.append(self.media_receipt(item))
        parts.extend(record.get("media_notices", []))
        if record.get("unsupported"):  # Pending records from earlier bridge versions.
            parts.append(MEDIA_NOTICE)
        final_reply = "\n\n".join(parts)
        record.update(status="ready", reply=final_reply, reason="")
        self.save()
        self._refresh_metrics_gauges()
        return True

    def drain_inbox(self, *, respect_backoff=False):
        self.account()
        errors = []
        now = self.clock()
        auth_blocked = False
        for record in self.state["inbox"].values():
            if respect_backoff:
                auth_blocked = now < self.state.get("backend_auth_until", 0)
            if record["status"] == "pending":
                if not self.backend:
                    raise BridgeError("未配置后端，消息仍保留在待处理队列")
                asr = record.get("voice_asr")
                if isinstance(asr, dict) and asr.get("status") == "pending":
                    if auth_blocked:
                        errors.append(BridgeError("后端访问令牌冷却中，等待重试"))
                        continue
                    if respect_backoff and asr.get("retry_at", 0) > now:
                        continue
                    asr["attempts"] = int(asr.get("attempts", 0)) + 1
                    self.save()
                    t0 = time.monotonic()
                    ok_io, val_io, digest_io = self._prepare_voice_asr_io(copy.deepcopy(asr))
                    ok, err = self._apply_voice_asr_outcome(
                        record, ok_io, val_io, digest=digest_io, elapsed_s=time.monotonic() - t0
                    )
                    if not ok:
                        errors.append(err)
                        if isinstance(err, RequestError) and not err.uncertain and err.code in (401, 403):
                            auth_blocked = True
                        continue
                if self._uses_two_stage_image(record):
                    # Stage 1: isolated visual extraction for each pending image item.
                    all_imgs_done = True
                    for item in record["media"]:
                        if item.get("kind") != "image" or item["status"] != "pending":
                            continue
                        if auth_blocked:
                            errors.append(BridgeError("后端访问令牌冷却中，等待重试"))
                            all_imgs_done = False
                            break
                        if respect_backoff and item.get("retry_at", 0) > now:
                            all_imgs_done = False
                            continue
                        item["attempts"] = int(item.get("attempts", 0)) + 1
                        self.save()
                        t0 = time.monotonic()
                        ok_io, val_io, dig_io = self._prepare_image_s1_io(copy.deepcopy(item))
                        settled = self._apply_image_s1_outcome(item, ok_io, val_io, digest=dig_io, elapsed_s=time.monotonic() - t0)
                        if not settled:
                            all_imgs_done = False
                            if isinstance(val_io, RequestError) and not val_io.uncertain and val_io.code in (401, 403):
                                auth_blocked = True
                                break
                    if not all_imgs_done:
                        continue
                    has_extracted = any(m.get("kind") == "image" and m["status"] == "extracted" for m in record["media"])
                    if has_extracted:
                        if "image_turn_reply" not in record:
                            if auth_blocked:
                                errors.append(BridgeError("后端访问令牌冷却中，等待重试"))
                                continue
                            if respect_backoff and record.get("next_retry_at", 0) > now:
                                continue
                            t0 = time.monotonic()
                            try:
                                reply = self.backend.complete_image_turn(record)
                            except BridgeError as exc:
                                ok, err = self._apply_image_s2_outcome(record, False, exc, time.monotonic() - t0)
                                if not ok:
                                    errors.append(err)
                                    if isinstance(err, RequestError) and not err.uncertain and err.code in (401, 403):
                                        auth_blocked = True
                                    continue
                            else:
                                self._apply_image_s2_outcome(record, True, reply, time.monotonic() - t0)
                        if not self._finalize_inbox_record(record):
                            continue
                        if record["status"] == "ready":
                            self.send_record(record)
                        continue
                # Safe retry relies on the backend's message_id UNIQUE/idempotency contract.
                if "text_reply" not in record:
                    if not record.get("text"):
                        record["text_reply"] = ""
                        self.save()
                    else:
                        if auth_blocked:
                            errors.append(BridgeError("后端访问令牌冷却中，等待重试"))
                            continue
                        if respect_backoff and record.get("next_retry_at", 0) > now:
                            continue
                        snapshot = dict(record)
                        if self._has_earlier_pending_file(record):
                            snapshot["pending_file_import"] = True
                        t0 = time.monotonic()
                        try:
                            reply = self.backend.message(snapshot)
                        except BridgeError as exc:
                            ok, err = self._apply_backend_message_outcome(record, False, exc, time.monotonic() - t0)
                            if not ok:
                                errors.append(err)
                                if isinstance(err, RequestError) and not err.uncertain and err.code in (401, 403):
                                    auth_blocked = True
                                continue
                        else:
                            self._apply_backend_message_outcome(record, True, reply, time.monotonic() - t0)
                if not self._finalize_inbox_record(record):
                    continue
            if record["status"] == "ready":
                self.send_record(record)
        self._refresh_metrics_gauges()
        if errors:
            raise errors[0]
        return self.summary()

    def _ack_outbox_record(self, key, record):
        start = time.monotonic()
        try:
            att = record.get("attempt_id")
            if att:
                self.backend.result(key, record["status"], record.get("reason", ""), record["client_id"], attempt_id=att)
            else:
                self.backend.result(key, record["status"], record.get("reason", ""), record["client_id"])
        except BridgeError:
            self.metrics.inc("pa_bridge_ops_total", {"stage": "outbox_ack", "result": "error"})
            raise
        finally:
            self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - start, {"stage": "outbox_ack"})
        record["acked"] = True
        self.save()
        self.metrics.inc("pa_bridge_ops_total", {"stage": "outbox_ack", "result": "ok"})

    def drain_outbox(self):
        account = self.account()
        if not self.backend:
            raise BridgeError("未配置后端")
        errors = []
        seen_keys = set()
        for item in self.backend.outbox():
            if not isinstance(item, dict) or not isinstance(item.get("id"), (str, int)):
                raise BridgeError("后端跟进消息缺少稳定 ID")
            key = str(item["id"])
            seen_keys.add(key)
            try:
                record = self.state["outbox"].get(key)
                if record is None:
                    record = {"id": key, "sender_id": item.get("recipient_id"), "reply": item.get("text"),
                              "status": "ready", "reason": "", "client_id": "pa-" + uuid.uuid4().hex, "acked": False}
                    if item.get("authorized") is not True:
                        record.update(status="blocked", reason="未获得该条跟进的用户授权")
                    elif item.get("recipient_id") != account["owner_id"]:
                        record.update(status="blocked", reason="跟进收件人不是已验证 owner")
                    self.state["outbox"][key] = record
                    self.save()
                elif record.get("acked") is not False:
                    # Listing proves an ACK is outstanding, including for pre-upgrade records.
                    record["acked"] = False
                    self.save()
                if record["status"] == "ready":
                    t_rev = time.monotonic()
                    try:
                        current = self.backend.outbox_item(key)
                    except BridgeError:
                        self.metrics.inc("pa_bridge_ops_total", {"stage": "outbox_revalidate", "result": "error"})
                        self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t_rev, {"stage": "outbox_revalidate"})
                        raise
                    self.metrics.inc("pa_bridge_ops_total", {"stage": "outbox_revalidate", "result": "ok"})
                    self.metrics.observe("pa_bridge_op_duration_seconds", time.monotonic() - t_rev, {"stage": "outbox_revalidate"})
                    if current.get("active") is not True or current.get("authorized") is not True:
                        if key.startswith("proact-"):
                            # Another transport may have won authorization. We own no attempt to settle.
                            del self.state["outbox"][key]
                            self.save()
                            continue
                        record.update(status="blocked", reason="跟进已取消、变更或不再获授权")
                        self.save()
                    else:
                        if current.get("attempt_id"):
                            record["attempt_id"] = str(current["attempt_id"])
                        record.update(sender_id=current.get("recipient_id"), reply=current.get("text"))
                        self.send_record(record)
                if record["status"] in ("sent", "failed", "blocked", "uncertain"):
                    # If acknowledgment fails, replay only this idempotent acknowledgment, never the send.
                    self._ack_outbox_record(key, record)
            except BridgeError as exc:
                # Isolate per-item revalidation/ACK errors so later due reminders still progress.
                errors.append(exc)
                continue
        # Reconcile pending terminal ACKs even if the backend no longer lists the ID (e.g. dispatched/muted/quiet hours).
        for key, record in self.state["outbox"].items():
            if key in seen_keys or record.get("acked") is not False:
                continue
            if record.get("status") not in ("sent", "failed", "blocked", "uncertain"):
                continue
            try:
                self._ack_outbox_record(key, record)
            except BridgeError as exc:
                errors.append(exc)
        self._refresh_metrics_gauges()
        if errors:
            raise errors[0]
        return self.summary()

    def cycle(self, *, respect_backoff=False):
        """A failed conversation must not starve due reminders or later incoming messages."""
        errors = []
        operations = (
            lambda: self.drain_inbox(respect_backoff=respect_backoff),
            self.drain_outbox,
            self.poll_messages,
        )
        for operation in operations:
            try:
                operation()
            except BridgeError as exc:
                errors.append(str(exc))
        self.maybe_push_metrics()
        if errors:
            raise BridgeError("；".join(errors))
        return self.summary()

    def summary(self):
        counts = {}
        for record in list(self.state["inbox"].values()) + list(self.state["outbox"].values()):
            status = record["status"]
            counts[status] = counts.get(status, 0) + 1
        return {
            "bound": bool((self.state.get("account") or {}).get("owner_id")),
            "delivery_counts": counts,
            "failed_inputs": sum(r.get("input_status") == "failed_input" for r in self.state["inbox"].values()),
            "failed_backends": sum(r.get("input_status") == "failed_backend" for r in self.state["inbox"].values()),
        }


class BridgeScheduler:
    """Single-state-writer concurrent coordinator isolating slow chats, polls, reminders, and recovery commands."""

    def __init__(self, bridge, *, respect_backoff=True, outbox_interval=5.0):
        self.bridge = bridge
        self.respect_backoff = respect_backoff
        self.outbox_interval = outbox_interval
        self._next_outbox = None
        self._normal_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pa-br-chat")
        self._recovery_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pa-br-recovery")
        self._file_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pa-br-file")
        self._poll_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pa-br-poll")
        self._inflight_inbox = {}  # key -> (lane, future, t0)
        self._inflight_phases = {}  # key -> "asr" | "chat" | ("file", idx) | ("image_s1", idx) | "image_s2"
        self._inflight_poll = None  # (future, t0) | None

    @property
    def has_inflight(self):
        return bool(self._inflight_inbox or self._inflight_poll)

    def _lane_busy(self, lane):
        return any(item[0] == lane for item in self._inflight_inbox.values())

    def wait_for_work(self, timeout=1.0):
        if self._next_outbox is not None:
            timeout = min(timeout, max(0.0, self._next_outbox - time.monotonic()))
        futures = [fut for _, fut, _ in self._inflight_inbox.values()]
        if self._inflight_poll is not None:
            futures.append(self._inflight_poll[0])
        if futures:
            wait(futures, timeout=timeout, return_when=FIRST_COMPLETED)
        else:
            time.sleep(timeout)

    def _send_inbox_record(self, record, errors):
        try:
            self.bridge.send_record(record)
        except BridgeError as exc:
            errors.append(str(exc))
            return False
        return True

    def _harvest_inbox(self, errors):
        done_keys = [k for k, (_, fut, _) in self._inflight_inbox.items() if fut.done()]
        skip_dispatch = set()
        for key in done_keys:
            _, fut, t0 = self._inflight_inbox.pop(key)
            phase = self._inflight_phases.pop(key)
            record = self.bridge.state["inbox"].get(key)
            if record is None or record.get("status") != "pending":
                continue
            elapsed = time.monotonic() - t0
            if phase == "asr":
                try:
                    ok_io, val_io, digest_io = fut.result()
                except Exception:
                    ok_io, val_io, digest_io = False, BridgeError("语音听写调用异常"), None
                ok, err = self.bridge._apply_voice_asr_outcome(
                    record, ok_io, val_io, digest=digest_io, elapsed_s=elapsed
                )
                if not ok:
                    errors.append(str(err))
                    skip_dispatch.add(key)
                    continue
                if record.get("voice_asr", {}).get("status") == "transcribed":
                    # Immediately eligible for Phase-2 chat in _dispatch_inbox on this same step,
                    # preserving strict FIFO ordering ahead of subsequent messages.
                    continue
                skip_dispatch.add(key)
                if self.bridge._finalize_inbox_record(record, defer_io=True) and record["status"] == "ready":
                    self._send_inbox_record(record, errors)
                continue
            if isinstance(phase, tuple) and phase[0] == "file":
                file_idx = phase[1]
                try:
                    ok_io, val_io, digest_io = fut.result()
                except Exception:
                    ok_io, val_io, digest_io = False, BridgeError("文件导入调用异常"), None
                files = record.get("files") or []
                if 0 <= file_idx < len(files):
                    ok_att = self.bridge._apply_file_attachment_outcome(
                        files[file_idx], ok_io, val_io, digest=digest_io, elapsed_s=elapsed
                    )
                    if not ok_att:
                        skip_dispatch.add(key)
                        continue
                if self.bridge._finalize_inbox_record(record, defer_io=True) and record["status"] == "ready":
                    skip_dispatch.add(key)
                    self._send_inbox_record(record, errors)
                continue
            if isinstance(phase, tuple) and phase[0] == "image_s1":
                media_idx = phase[1]
                try:
                    ok_io, val_io, digest_io = fut.result()
                except Exception:
                    ok_io, val_io, digest_io = False, BridgeError("图片提取调用异常"), None
                media_list = record.get("media") or []
                if 0 <= media_idx < len(media_list):
                    settled = self.bridge._apply_image_s1_outcome(
                        media_list[media_idx], ok_io, val_io, digest=digest_io, elapsed_s=elapsed
                    )
                    if not settled:
                        skip_dispatch.add(key)
                        continue
                # Eligible immediately for next image or Stage 2 in _dispatch_inbox on this step.
                continue
            if phase == "image_s2":
                skip_dispatch.add(key)
                try:
                    reply = fut.result()
                except BridgeError as exc:
                    ok, err = self.bridge._apply_image_s2_outcome(record, False, exc, elapsed)
                    if not ok:
                        errors.append(str(err))
                        continue
                except Exception:
                    ok, err = self.bridge._apply_image_s2_outcome(
                        record, False, BridgeError("图片回合调用异常"), elapsed
                    )
                    if not ok:
                        errors.append(str(err))
                        continue
                else:
                    self.bridge._apply_image_s2_outcome(record, True, reply, elapsed)
                if self.bridge._finalize_inbox_record(record, defer_io=True) and record["status"] == "ready":
                    self._send_inbox_record(record, errors)
                continue
            skip_dispatch.add(key)
            try:
                reply = fut.result()
            except BridgeError as exc:
                ok, err = self.bridge._apply_backend_message_outcome(record, False, exc, elapsed)
                if not ok:
                    errors.append(str(err))
                    continue
            except Exception:
                ok, err = self.bridge._apply_backend_message_outcome(
                    record, False, BridgeError("后台调用异常"), elapsed
                )
                errors.append(str(err))
                continue
            else:
                self.bridge._apply_backend_message_outcome(record, True, reply, elapsed)
            if self.bridge._finalize_inbox_record(record, defer_io=True) and record["status"] == "ready":
                self._send_inbox_record(record, errors)
        return done_keys, skip_dispatch

    def _harvest_poll(self, errors):
        if self._inflight_poll is None:
            return
        fut, t0 = self._inflight_poll
        if not fut.done():
            return
        self._inflight_poll = None
        elapsed = time.monotonic() - t0
        try:
            result = fut.result()
        except RequestError as exc:
            self.bridge.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "error"})
            self.bridge.metrics.observe("pa_bridge_op_duration_seconds", elapsed, {"stage": "poll"})
            if exc.code == -14:
                self.bridge.state["pause_until"] = self.bridge.clock() + 3600
                self.bridge.save()
            errors.append(str(exc))
            return
        except BridgeError as exc:
            self.bridge.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "error"})
            self.bridge.metrics.observe("pa_bridge_op_duration_seconds", elapsed, {"stage": "poll"})
            errors.append(str(exc))
            return
        except Exception:
            self.bridge.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "error"})
            self.bridge.metrics.observe("pa_bridge_op_duration_seconds", elapsed, {"stage": "poll"})
            errors.append("微信轮询异常")
            return
        try:
            self.bridge.ingest_updates(result)
            self.bridge.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "ok"})
            self.bridge.metrics.observe("pa_bridge_op_duration_seconds", elapsed, {"stage": "poll"})
        except BridgeError as exc:
            self.bridge.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "error"})
            self.bridge.metrics.observe("pa_bridge_op_duration_seconds", elapsed, {"stage": "poll"})
            errors.append(str(exc))

    def _dispatch_inbox(self, errors, skip_dispatch):
        self.bridge.account()
        now = self.bridge.clock()
        auth_blocked = self.respect_backoff and now < self.bridge.state.get("backend_auth_until", 0)
        completed = False
        for key, record in list(self.bridge.state["inbox"].items()):
            if key in skip_dispatch:
                continue  # A failed send or unfinished attachment already had its turn.
            if record["status"] == "pending":
                if key in self._inflight_inbox:
                    continue
                if not self.bridge.backend:
                    errors.append("未配置后端，消息仍保留在待处理队列")
                    continue
                asr = record.get("voice_asr")
                if isinstance(asr, dict) and asr.get("status") == "pending":
                    if auth_blocked:
                        continue
                    if self.respect_backoff and asr.get("retry_at", 0) > now:
                        continue
                    if self._lane_busy("normal"):
                        continue
                    asr["attempts"] = int(asr.get("attempts", 0)) + 1
                    self.bridge.save()
                    asr_snapshot = copy.deepcopy(asr)
                    fut = self._normal_pool.submit(self.bridge._prepare_voice_asr_io, asr_snapshot)
                    self._inflight_inbox[key] = ("normal", fut, time.monotonic())
                    self._inflight_phases[key] = "asr"
                    continue
                if self.bridge._uses_two_stage_image(record):
                    pending_img_idx = None
                    for idx, item in enumerate(record["media"]):
                        if item.get("kind") == "image" and item["status"] == "pending":
                            pending_img_idx = idx
                            break
                    if pending_img_idx is not None:
                        item = record["media"][pending_img_idx]
                        if auth_blocked or (self.respect_backoff and item.get("retry_at", 0) > now):
                            continue
                        if self._lane_busy("normal"):
                            continue
                        item["attempts"] = int(item.get("attempts", 0)) + 1
                        self.bridge.save()
                        fut = self._normal_pool.submit(self.bridge._prepare_image_s1_io, copy.deepcopy(item))
                        self._inflight_inbox[key] = ("normal", fut, time.monotonic())
                        self._inflight_phases[key] = ("image_s1", pending_img_idx)
                        continue
                    has_extracted = any(m.get("kind") == "image" and m["status"] == "extracted" for m in record["media"])
                    if has_extracted and "image_turn_reply" not in record:
                        if auth_blocked or (self.respect_backoff and record.get("next_retry_at", 0) > now):
                            continue
                        if self._lane_busy("normal"):
                            continue
                        snapshot = copy.deepcopy(record)
                        fut = self._normal_pool.submit(self.bridge.backend.complete_image_turn, snapshot)
                        self._inflight_inbox[key] = ("normal", fut, time.monotonic())
                        self._inflight_phases[key] = "image_s2"
                        continue
                    if has_extracted:
                        if not self.bridge._finalize_inbox_record(record, defer_io=True):
                            continue
                        if record["status"] == "ready" and self._send_inbox_record(record, errors):
                            completed = True
                        continue
                if "text_reply" not in record:
                    if not record.get("text"):
                        record["text_reply"] = ""
                        self.bridge.save()
                    else:
                        if auth_blocked:
                            continue
                        if self.respect_backoff and record.get("next_retry_at", 0) > now:
                            continue
                        lane = "recovery" if is_recovery_command(record) else "normal"
                        if self._lane_busy(lane):
                            continue
                        pool = self._recovery_pool if lane == "recovery" else self._normal_pool
                        snapshot = dict(record)
                        if self.bridge._has_earlier_pending_file(record):
                            snapshot["pending_file_import"] = True
                        fut = pool.submit(self.bridge.backend.message, snapshot)
                        self._inflight_inbox[key] = (lane, fut, time.monotonic())
                        self._inflight_phases[key] = "chat"
                        continue
                if record.get("files"):
                    pending_file_idx = None
                    for idx, att in enumerate(record["files"]):
                        if att["status"] == "pending" and (not self.respect_backoff or att.get("retry_at", 0) <= now):
                            pending_file_idx = idx
                            break
                    if pending_file_idx is not None:
                        if auth_blocked or self._lane_busy("file"):
                            continue
                        att = record["files"][pending_file_idx]
                        att["attempts"] = int(att.get("attempts", 0)) + 1
                        self.bridge.save()
                        fut = self._file_pool.submit(
                            self.bridge._prepare_file_attachment_io,
                            dict(record), copy.deepcopy(att), pending_file_idx,
                        )
                        self._inflight_inbox[key] = ("file", fut, time.monotonic())
                        self._inflight_phases[key] = ("file", pending_file_idx)
                        continue
                if not self.bridge._finalize_inbox_record(record, defer_io=True):
                    continue
            if record["status"] == "ready" and self._send_inbox_record(record, errors):
                completed = True
        return completed

    def step(self, *, poll_sync=False, force_outbox=False):
        errors = []
        harvested, skip_dispatch = self._harvest_inbox(errors)
        self._harvest_poll(errors)
        completed = False
        try:
            completed = self._dispatch_inbox(errors, skip_dispatch)
        except BridgeError as exc:
            errors.append(str(exc))
        now = time.monotonic()
        if force_outbox or harvested or completed or self._next_outbox is None or now >= self._next_outbox:
            self._next_outbox = now + self.outbox_interval
            try:
                self.bridge.drain_outbox()
            except BridgeError as exc:
                errors.append(str(exc))
        if poll_sync:
            try:
                self.bridge.poll_messages()
            except BridgeError as exc:
                errors.append(str(exc))
        elif self._inflight_poll is None:
            try:
                account = dict(self.bridge.account())
                if self.bridge.clock() < self.bridge.state.get("pause_until", 0):
                    self.bridge.metrics.inc("pa_bridge_ops_total", {"stage": "poll", "result": "blocked"})
                    errors.append("微信会话被暂停，请等待暂停时间结束或重新绑定")
                else:
                    cursor = self.bridge.state["cursor"]
                    fut = self._poll_pool.submit(self.bridge.api.updates, account, cursor)
                    self._inflight_poll = (fut, time.monotonic())
            except BridgeError as exc:
                errors.append(str(exc))
        self.bridge.maybe_push_metrics()
        return errors

    def close(self):
        for pool in (self._normal_pool, self._recovery_pool, self._file_pool, self._poll_pool):
            pool.shutdown(wait=False, cancel_futures=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description="个人微信文字助手适配器（运行时状态必须放源码包外）")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--api-url", default="http://127.0.0.1:8765")
    parser.add_argument("--metrics-url", default=None, help="可选私有观测上报地址（例如 http://127.0.0.1:8766）")
    parser.add_argument("--api-token-file", help="后端运行目录中的 admin.token，仅本地读取，不打印")
    parser.add_argument("--context-max-age-seconds", type=int, default=0,
                        help="可选本地上下文使用时限；0表示不自设截止，由微信平台判断token有效性")
    parser.add_argument("--no-env-proxy", action="store_true", help="显式禁用环境 HTTP(S)_PROXY 代理")
    parser.add_argument("--disable-media-analysis", action="store_true", help="关闭图片/视频/原声媒体分析（文字、微信原生转写和普通文档仍可用）")
    parser.add_argument("--tenant-mode", action="store_true", help="隔离租户边车模式（禁环境代理、关媒体分析、限制历史条数）")
    subs = parser.add_subparsers(dest="command", required=True)
    login = subs.add_parser("login", help="开始本人扫码绑定，打印官方二维码链接")
    login.add_argument("--wait", action="store_true", help="继续等待本人扫码；最长480秒")
    login.add_argument("--json-output", action="store_true", help="仅输出机器可读 JSON（不含凭据）")
    poll = subs.add_parser("poll", help="轮询一次配对状态，或一次入站消息")
    poll.add_argument("--login", action="store_true")
    poll.add_argument("--pin", action="store_true", help="在本地隐藏输入微信要求的配对码")
    poll.add_argument("--pin-stdin", action="store_true", help="从私有标准输入读取微信配对数字码（1-16 位 ASCII 数字）")
    poll.add_argument("--allow-unseeded-binded-redirect", action="store_true", help=argparse.SUPPRESS)
    poll.add_argument("--json-output", action="store_true", help="仅输出机器可读 JSON（不含凭据）")
    subs.add_parser("drain", help="处理持久化入站队列及已授权跟进队列")
    subs.add_parser("tick", help="单次拉取消息并处理队列；会真实发送已授权的消息")
    subs.add_parser("run", help="持续轮询并处理；会真实发消息，仅在本人授权连接后运行")
    subs.add_parser("status", help="仅显示去敏状态计数")
    args = parser.parse_args(argv)
    if args.context_max_age_seconds < 0:
        parser.error("context-max-age-seconds 必须为0或正数")
    env_tenant = os.environ.get("PA_TENANT_MODE") == "1" or os.environ.get("OPA_TENANT_MODE") == "1"
    tenant_mode = bool(args.tenant_mode or env_tenant)
    allow_proxy = not (args.no_env_proxy or tenant_mode)
    disable_media = bool(args.disable_media_analysis or tenant_mode)
    max_history = 500 if tenant_mode else 0
    try:
        store = StateStore(args.state_dir)
        with store.locked():
            wx_api = WeixinAPI(http=JsonHTTP(allow_proxy=allow_proxy))
            downloader = FileDownloader(allow_proxy=allow_proxy)
            backend = None
            if args.command in ("drain", "run", "tick"):
                if not args.api_token_file:
                    raise BridgeError("请通过 --api-token-file 指定后端访问令牌文件")
                token_path = Path(args.api_token_file).expanduser()
                if token_path.is_symlink() or not token_path.is_file():
                    raise BridgeError("后端令牌文件不存在或是符号链接")
                if os.name != "nt" and token_path.stat().st_mode & 0o077:
                    raise BridgeError("后端令牌文件权限必须为0600")
                token = token_path.read_text("utf-8").strip()
                if not token or len(token) > 4096:
                    raise BridgeError("后端令牌文件内容无效")
                backend = BackendAPI(
                    args.api_url, token, http=JsonHTTP(allow_proxy=allow_proxy),
                    metrics_url=None if tenant_mode else args.metrics_url,
                )
            bridge = Bridge(
                store, api=wx_api, backend=backend, context_max_age=args.context_max_age_seconds,
                file_downloader=downloader, disable_media_analysis=disable_media,
                max_history_records=max_history,
            )
            if args.command == "login":
                qr_url = bridge.start_login()
                if args.json_output:
                    print(json.dumps({"qr_url": qr_url}, ensure_ascii=False), flush=True)
                else:
                    print("请用本人的微信打开/扫码以下官方返回的配对链接：")
                    print(qr_url, flush=True)
                if args.wait:
                    deadline = time.time() + 480
                    pin = None
                    while time.time() < deadline:
                        pending_pin, pin = pin, None
                        try:
                            status = bridge.poll_login(pending_pin)
                        except RequestError as exc:
                            if not exc.uncertain:
                                raise
                            if not args.json_output:
                                print("配对请求暂时失败，等待后重试", flush=True)
                            time.sleep(2)
                            continue
                        if args.json_output:
                            print(json.dumps({"status": status}, ensure_ascii=False), flush=True)
                        else:
                            print("配对状态：" + status, flush=True)
                        if "need_verifycode" in status:
                            pin = getpass.getpass("请输入手机显示的配对码（仅本地发送给微信）：").strip()
                            if not pin.isdigit():
                                raise BridgeError("配对码必须为数字")
                        elif status in ("confirmed", "binded_redirect"):
                            break
                        elif status in ("expired", "verify_code_blocked"):
                            raise BridgeError("配对已失效，请重新执行 login")
                        time.sleep(1)
                    else:
                        raise BridgeError("等待扫码超时；未宣称连接成功")
            elif args.command == "poll":
                if args.login:
                    if args.pin and args.pin_stdin:
                        raise BridgeError("--pin 与 --pin-stdin 不能同时使用")
                    if args.pin_stdin:
                        raw_pin = sys.stdin.read(65)
                        if len(raw_pin) > 64:
                            raise BridgeError("配对码输入超长")
                        pin = raw_pin.strip()
                        if not (1 <= len(pin) <= 16 and pin.isascii() and pin.isdigit()):
                            raise BridgeError("配对码必须为 1 到 16 位 ASCII 数字")
                    elif args.pin:
                        pin = getpass.getpass("请输入手机显示的配对码：").strip()
                    else:
                        pin = None
                    st = bridge.poll_login(
                        pin,
                        allow_unseeded_binded_redirect=bool(args.allow_unseeded_binded_redirect),
                    )
                    if args.json_output:
                        print(json.dumps({"status": st}, ensure_ascii=False), flush=True)
                    else:
                        print("配对状态：" + st)
                else:
                    if args.pin or args.pin_stdin:
                        raise BridgeError("--pin 与 --pin-stdin 仅支持配合 poll --login 使用")
                    print(json.dumps({"new_messages": bridge.poll_messages()}, ensure_ascii=False))
            elif args.command in ("drain", "tick"):
                errors = []
                ops = [bridge.poll_messages] if args.command == "tick" else []
                ops.extend([lambda: bridge.drain_inbox(respect_backoff=True), bridge.drain_outbox])
                for op in ops:
                    try:
                        op()
                    except BridgeError as exc:
                        errors.append(str(exc))
                bridge.maybe_push_metrics(force=True)
                print(json.dumps(bridge.summary(), ensure_ascii=False))
                if errors:
                    raise BridgeError("；".join(errors))
            elif args.command == "run":
                bridge.account()
                scheduler = BridgeScheduler(bridge, respect_backoff=True)
                backoff = 1
                try:
                    while True:
                        errors = scheduler.step()
                        if errors:
                            print("处理暂停：" + "；".join(errors), file=sys.stderr, flush=True)
                            # Never stall active lanes or reminders for 30s when another lane is progressing.
                            time.sleep(0.5 if scheduler.has_inflight else min(backoff, 5))
                            backoff = min(backoff * 2, 15)
                        else:
                            backoff = 1
                            scheduler.wait_for_work()
                finally:
                    scheduler.close()
            else:
                print(json.dumps(bridge.summary(), ensure_ascii=False))
    except KeyboardInterrupt:
        print("已停止；未确认的发送不会自动重试。", file=sys.stderr)
        return 130
    except (BridgeError, OSError) as exc:
        message = str(exc) if isinstance(exc, BridgeError) else "本地状态读写失败，已停止"
        if (args.command == "poll" and args.login and args.json_output
                and isinstance(exc, BridgeError)
                and not (isinstance(exc, RequestError) and exc.uncertain)):
            print('{"error_code":"login_rejected"}', flush=True)
        print("错误：" + message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
