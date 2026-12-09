"""Bounded Weixin file and image downloads. Crypto is optional for plaintext images.

Reference: Tencent/openclaw-weixin src/cdn/{pic-decrypt,aes-ecb,cdn-url}.ts.
This module never logs media URLs, keys, bodies, or account credentials.
"""
import base64
import binascii
import errno
import hashlib
import http.client
import inspect
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_PDF_BYTES = 16 * 1024 * 1024
MAX_VIDEO_BYTES = 14 * 1024 * 1024
MAX_SILK_BYTES = 1 * 1024 * 1024
MAX_CIPHERTEXT_BYTES = MAX_FILE_BYTES + 16
MAX_PDF_CIPHERTEXT_BYTES = MAX_PDF_BYTES + 16
MAX_VIDEO_CIPHERTEXT_BYTES = MAX_VIDEO_BYTES + 16


def is_pdf_file(name):
    return isinstance(name, str) and name.strip().lower().endswith(".pdf")


def max_bytes_for_file(name):
    return MAX_PDF_BYTES if is_pdf_file(name) else MAX_FILE_BYTES
CDN_BASE = "https://novac2c.cdn.weixin.qq.com/c2c"
SILK_ERROR_MSG = "这条语音是微信 SILK 编码原声，暂无法直接识别；请在微信转为文字后发送。"
OPUS_RAW_ERROR_MSG = "这条语音是微信新版 OPUS 原声，解码失败；请重发或转为文字后发送。"
_OPUS_RAW_MAGIC_RE = re.compile(rb"^(?:\x02)?#!OPUS_RAW_V\d+")

_OGG_CRC_TABLE = []
for _i in range(256):
    _r = _i << 24
    for _ in range(8):
        _r = ((_r << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if (_r & 0x80000000) else ((_r << 1) & 0xFFFFFFFF)
    _OGG_CRC_TABLE.append(_r)


def _ogg_crc32(data):
    crc = 0
    for b in data:
        crc = ((crc << 8) ^ _OGG_CRC_TABLE[((crc >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
    return crc


def _ogg_page(packets, *, header_type, granule_pos, serial, seq_no):
    segments = []
    body_parts = []
    for pkt in packets:
        body_parts.append(pkt)
        rem = len(pkt)
        while rem >= 255:
            segments.append(255)
            rem -= 255
        segments.append(rem)
    header = struct.pack(
        "<4sBBqIIIB",
        b"OggS", 0, header_type, granule_pos, serial, seq_no, 0, len(segments),
    )
    page = bytearray(header)
    page.extend(segments)
    for part in body_parts:
        page.extend(part)
    crc = _ogg_crc32(page)
    struct.pack_into("<I", page, 22, crc)
    return bytes(page)


def opus_packet_samples_48k(pkt):
    """Validate an RFC 6716 Opus packet TOC byte and return its sample count at 48 kHz (or 0 if invalid)."""
    if not pkt:
        return 0
    toc = pkt[0]
    config = (toc >> 3) & 0x1F
    code = toc & 0x03
    if config <= 11:
        frame_samples = (480, 960, 1920, 2880)[config & 0x03]
    elif config <= 15:
        frame_samples = (480, 960)[config & 0x01]
    else:
        frame_samples = (120, 240, 480, 960)[config & 0x03]
    if code == 0:
        frames = 1
    elif code in (1, 2):
        if len(pkt) < 2:
            return 0
        frames = 2
    else:
        if len(pkt) < 2:
            return 0
        frames = pkt[1] & 0x3F
        if not 1 <= frames <= 48:
            return 0
    total = frame_samples * frames
    return total if total <= 5760 else 0


def parse_opus_raw_candidates(data):
    """Extract self-verified raw Opus packet streams from Tencent WeChat `#!OPUS_RAW_V*` blobs.

    Tests standard WeChat framing layouts (little/big-endian uint16, uint32, uint8, and opus_demo
    len+range headers) and accepts only candidates that walk cleanly to exact EOF with valid
    RFC 6716 Opus TOC bytes on every packet.
    """
    if not isinstance(data, (bytes, bytearray)) or not 16 <= len(data) <= MAX_SILK_BYTES:
        return []
    raw = bytes(data)
    m = _OPUS_RAW_MAGIC_RE.match(raw[:32])
    if not m:
        return []
    base = m.end()
    offsets = [base]
    if base < len(raw) and raw[base] in (0x0A, 0x00):
        offsets.append(base + 1)
    if base + 2 <= len(raw) and raw[base:base + 2] == b"\r\n":
        offsets.append(base + 2)
    for extra in range(1, 17):
        cand = base + extra
        if cand not in offsets and cand < len(raw):
            offsets.append(cand)

    # Priority order: WeChat uint16 LE (matching SILK v3), uint16 BE, uint32 LE/BE, varint, uint8, opus_demo 8B.
    formats = (
        ("<H", 2, 0),
        (">H", 2, 0),
        ("<I", 4, 0),
        (">I", 4, 0),
        ("varint", 0, 0),
        ("B", 1, 0),
        (">I", 4, 4),
        ("<I", 4, 4),
    )

    candidates = []
    seen_keys = set()
    n = len(raw)
    for start in offsets:
        for fmt, len_sz, skip_after_len in formats:
            hdr_sz = len_sz + skip_after_len
            pos = start
            packets = []
            valid = True
            toc_configs = {}
            while pos < n:
                if fmt == "varint":
                    flen = 0
                    shift = 0
                    ok_v = False
                    while pos < n and shift <= 14:
                        b = raw[pos]
                        pos += 1
                        flen |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            ok_v = True
                            break
                        shift += 7
                    if not ok_v:
                        valid = False
                        break
                else:
                    if pos + hdr_sz > n:
                        valid = False
                        break
                    flen = struct.unpack_from(fmt, raw, pos)[0]
                    pos += hdr_sz
                if fmt in ("<H", ">H") and flen == 0xFFFF and pos == n:
                    break
                if flen == 0:
                    if pos == n:
                        break
                    continue
                if flen > 1275 or pos + flen > n:
                    valid = False
                    break
                pkt = raw[pos:pos + flen]
                pos += flen
                if opus_packet_samples_48k(pkt) <= 0:
                    valid = False
                    break
                cfg = (pkt[0] >> 3) & 0x1F
                toc_configs[cfg] = toc_configs.get(cfg, 0) + 1
                packets.append(pkt)
                if len(packets) > 20000:
                    valid = False
                    break
            if valid and packets and pos == n:
                key = (len(packets), len(packets[0]), packets[0][:4])
                if key not in seen_keys:
                    seen_keys.add(key)
                    # Prefer zero/small header offsets and consistent Opus TOC configs.
                    dominance = max(toc_configs.values()) / len(packets)
                    offset_bonus = 1 if start == base else 0
                    candidates.append((dominance, offset_bonus, len(packets), packets))
    candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    return [item[3] for item in candidates]


def opus_packets_to_ogg(packets, *, sample_rate=16000):
    """Encapsulate raw RFC 6716 Opus packets into a standard RFC 7845 Ogg-Opus container."""
    if not packets:
        return None
    sr = sample_rate if isinstance(sample_rate, int) and 8000 <= sample_rate <= 48000 else 16000
    serial = 0x50414F50  # 'PAOP'
    pre_skip = 312
    opus_head = struct.pack("<8sBBHIhB", b"OpusHead", 1, 1, pre_skip, sr, 0, 0)
    vendor = b"personal-agent"
    opus_tags = b"OpusTags" + struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", 0)
    pages = [
        _ogg_page([opus_head], header_type=0x02, granule_pos=0, serial=serial, seq_no=0),
        _ogg_page([opus_tags], header_type=0x00, granule_pos=0, serial=serial, seq_no=1),
    ]
    seq_no = 2
    granule = pre_skip
    batch = []
    batch_segs = 0
    for idx, pkt in enumerate(packets):
        samples = opus_packet_samples_48k(pkt)
        if samples <= 0:
            return None
        pkt_segs = (len(pkt) // 255) + 1
        if batch and (batch_segs + pkt_segs > 200 or len(batch) >= 25):
            pages.append(_ogg_page(batch, header_type=0x00, granule_pos=granule, serial=serial, seq_no=seq_no))
            seq_no += 1
            batch = []
            batch_segs = 0
        batch.append(pkt)
        batch_segs += pkt_segs
        granule += samples
        if idx == len(packets) - 1:
            pages.append(_ogg_page(batch, header_type=0x04, granule_pos=granule, serial=serial, seq_no=seq_no))
    return b"".join(pages)


def decode_opus_raw_to_wav(data, *, sample_rate=16000, timeout=12):
    """Decode Tencent WeChat `#!OPUS_RAW_V*` raw Opus frames to 16kHz mono WAV (falling back to Ogg-Opus)."""
    candidates = parse_opus_raw_candidates(data)
    if not candidates:
        return None
    fallback_ogg = None
    for packets in candidates:
        ogg = opus_packets_to_ogg(packets, sample_rate=sample_rate)
        if not ogg:
            continue
        if fallback_ogg is None:
            fallback_ogg = ogg
        wav = transcode_audio_to_wav(ogg, timeout=timeout)
        if wav:
            return wav
    # If ffmpeg is not installed (e.g. minimal local dev), standard Ogg-Opus is natively accepted by Gemini.
    return fallback_ogg


def validate_silk_v3(data):
    """Validate Tencent/standard SILK v3 frame structure in pure Python before invoking native C decoder.

    Strips 0-byte DTX silence frames (`flen == 0`) because `pysilk`'s C decoder segfaults on them,
    while still strictly rejecting truncated, oversized, or headerless payloads.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_SILK_BYTES:
        return None
    raw = bytes(data)
    if raw.startswith(b"\x02#!SILK_V3"):
        pos = 10
    elif raw.startswith(b"#!SILK_V3"):
        pos = 9
    else:
        return None
    frames = 0
    out_chunks = [b"\x02#!SILK_V3"]
    has_dtx = False
    while pos + 2 <= len(raw):
        flen = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        if flen == 0xFFFF:
            break
        if flen == 0:
            has_dtx = True
            continue
        if flen > 1024 or pos + flen > len(raw):
            return None
        out_chunks.append(raw[pos - 2:pos + flen])
        pos += flen
        frames += 1
        if frames > 15000:
            return None
    if frames <= 0:
        return None
    if not has_dtx:
        return raw if raw.startswith(b"\x02#!SILK_V3") else b"\x02" + raw
    return b"".join(out_chunks)


def decode_silk_to_wav(data, *, sample_rate=24000, timeout=8):
    """Decode validated WeChat SILK v3 voice bytes to WAV inside an isolated child subprocess."""
    normalized = validate_silk_v3(data)
    if not normalized:
        raise FileError(SILK_ERROR_MSG)
    sr = sample_rate if isinstance(sample_rate, int) and sample_rate in (8000, 12000, 16000, 24000) else 24000
    try:
        proc = subprocess.run(
            [
                sys.executable, "-c",
                f"import sys, pysilk; "
                f"sys.stdout.buffer.write(pysilk.decode(sys.stdin.buffer.read(), to_wav=True, sample_rate={sr}))",
            ],
            input=normalized,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise FileError(SILK_ERROR_MSG) from None
    wav = proc.stdout or b""
    if proc.returncode != 0 or not (wav.startswith(b"RIFF") and wav[8:12] == b"WAVE") or not 44 < len(wav) <= MAX_FILE_BYTES:
        raise FileError(SILK_ERROR_MSG)
    return wav


def wrap_pcm_as_wav(pcm_bytes, *, sample_rate=16000, bits_per_sample=16):
    """Wrap raw mono little-endian PCM voice bytes in a standard 44-byte RIFF/WAV header."""
    if not isinstance(pcm_bytes, (bytes, bytearray)) or not pcm_bytes:
        return None
    sr = sample_rate if isinstance(sample_rate, int) and 8000 <= sample_rate <= 48000 else 16000
    bps = bits_per_sample if isinstance(bits_per_sample, int) and bits_per_sample in (8, 16) else 16
    raw = bytes(pcm_bytes)
    if bps == 16 and len(raw) % 2 == 1:
        raw = raw[:-1]
    if not raw or len(raw) + 44 > MAX_FILE_BYTES:
        return None
    byte_rate = sr * (bps // 8)
    block_align = bps // 8
    header = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF", 36 + len(raw), b"WAVE",
        b"fmt ", 16, 1, 1, sr, byte_rate, block_align, bps,
        b"data", len(raw),
    )
    return header + raw


def transcode_audio_to_wav(data, *, input_format=None, timeout=12):
    """Transcode arbitrary supported audio bytes (Ogg-Speex, AMR, WebM/Opus, CAF, MP3, etc.) to 16kHz mono WAV via ffmpeg."""
    if not isinstance(data, (bytes, bytearray)) or not 0 < len(data) <= MAX_FILE_BYTES:
        return None
    with tempfile.TemporaryDirectory(prefix="pa-wx-audio-") as tmp:
        in_path = Path(tmp) / "in.bin"
        out_path = Path(tmp) / "out.wav"
        in_path.write_bytes(bytes(data))
        cmd = [
            "ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error",
            "-protocol_whitelist", "file,pipe",
        ]
        if input_format:
            cmd.extend(["-f", str(input_format)])
        cmd.extend([
            "-i", str(in_path),
            "-vn", "-ac", "1", "-ar", "16000", "-f", "wav",
            str(out_path),
        ])
        try:
            proc = subprocess.run(
                cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode != 0 or not out_path.is_file():
            return None
        if out_path.stat().st_size > MAX_FILE_BYTES:
            return None
        wav = out_path.read_bytes()
        if not (wav.startswith(b"RIFF") and wav[8:12] == b"WAVE") or len(wav) <= 44:
            return None
        return wav


ASYNC_RESUME_CODES = frozenset({
    "local_slice_timeout",
    "local_proxy_timeout",
    "local_dns_timeout",
    "remote_connect_timeout",
    "remote_tls_timeout",
    "remote_ttfb_timeout",
    "remote_stall_timeout",
    "remote_http_timeout",
    "remote_http_5xx",
    "remote_connection_drop",
})

_CONTENT_RANGE_RE = re.compile(r"^\s*bytes\s+([0-9]{1,16})-([0-9]{1,16})/([0-9]{1,16}|\*)\s*$", re.I)
_CONTENT_RANGE_416_RE = re.compile(r"^\s*bytes\s+\*/([0-9]{1,16})\s*$", re.I)
_TUNNEL_STATUS_RE = re.compile(r"tunnel connection failed:\s*(\d{3})", re.I)
_PART_FLUSH_BYTES = 256 * 1024
_PART_FLUSH_SECONDS = 2.0


def describe_file_error_origin(code, *, origin="", http_status=None):
    """Return natural Chinese attributing a failure to local download service vs remote WeChat CDN."""
    code_s = str(code or "")
    origin_s = str(origin or "")
    if code_s == "local_slice_timeout":
        return "下载服务侧（本地单次拉取窗口超时）"
    if code_s == "local_proxy_timeout":
        return "下载服务侧（本地代理连接超时）"
    if code_s == "local_dns_timeout":
        return "下载服务侧（本地 DNS 解析失败或超时）"
    if code_s == "local_backend_timeout":
        return "下载服务侧（本地后端接收/解析超时）"
    if code_s == "remote_connect_timeout":
        return "远端微信 CDN 侧（连接超时）"
    if code_s == "remote_tls_timeout":
        return "远端微信 CDN 侧（TLS 握手超时）"
    if code_s == "remote_tls_error":
        return "远端微信 CDN 侧（TLS 证书校验失败）"
    if code_s == "remote_ttfb_timeout":
        return "远端微信 CDN 侧（等待首包响应超时）"
    if code_s == "remote_stall_timeout":
        return "远端微信 CDN 侧（传输中途卡顿超时）"
    if code_s == "remote_http_timeout":
        if isinstance(http_status, int):
            return f"远端微信 CDN 侧（HTTP {http_status} 超时/限流）"
        return "远端微信 CDN 侧（HTTP 超时/限流）"
    if code_s == "remote_http_5xx":
        if isinstance(http_status, int):
            return f"远端微信 CDN 侧（HTTP {http_status} 服务端错误）"
        return "远端微信 CDN 侧（HTTP 5xx 服务端错误）"
    if code_s == "remote_http_error":
        if isinstance(http_status, int):
            return f"远端微信 CDN 侧（HTTP {http_status} 拒绝请求）"
        return "远端微信 CDN 侧（HTTP 请求被拒绝）"
    if code_s == "remote_connection_drop":
        if isinstance(http_status, int):
            return f"远端微信 CDN 侧（连接中断，HTTP {http_status}）"
        return "远端微信 CDN 侧（传输连接中断）"
    if origin_s == "local" or code_s.startswith("local_"):
        return "下载服务侧（本地）"
    if origin_s == "remote" or code_s.startswith("remote_"):
        return "远端微信 CDN 侧（远程）"
    if origin_s == "policy":
        return "文件策略校验未通过"
    return "文件下载异常"


def _header_get(headers, name):
    """Case-insensitive header lookup supporting both HTTPMessage and plain test dicts."""
    if headers is None:
        return None
    if isinstance(headers, dict):
        val = headers.get(name)
        if val is not None:
            return val
        target = name.lower()
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == target:
                return value
        return None
    getter = getattr(headers, "get", None)
    if callable(getter):
        val = getter(name)
        if val is not None:
            return val
        return getter(name.lower())
    return None


def _clean_header_token(value, max_len):
    if not isinstance(value, str):
        return None
    cleaned = "".join(c for c in value.strip() if c.isprintable())
    if not cleaned or len(cleaned) > max_len:
        return None
    return cleaned


def _reject_symlink(path, message="文件缓存路径无效"):
    target = Path(path)
    if target.is_symlink():
        raise FileError(message, origin="local")
    return target


def _open_nofollow(path, flags, mode=0o600):
    target = _reject_symlink(path)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(target), flags, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FileError("文件缓存路径无效", origin="local") from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            raise FileError("文件缓存路径无效", origin="local")
    except FileError:
        raise
    except OSError:
        os.close(fd)
        raise
    return fd


def _ensure_private_dir(directory):
    target = Path(directory)
    if target.is_symlink():
        raise FileError("文件缓存目录无效", origin="local")
    target.mkdir(mode=0o700, exist_ok=True)
    os.chmod(target, 0o700)
    return target


def _unlink_partial_files(part_path, meta_path, *, truncate_first=False):
    for idx, raw in enumerate((part_path, meta_path)):
        if raw is None:
            continue
        target = Path(raw)
        try:
            if target.is_symlink():
                raise FileError("文件缓存路径无效", origin="local")
            if truncate_first and idx == 0 and target.exists():
                fd = _open_nofollow(target, os.O_WRONLY | os.O_TRUNC)
                os.close(fd)
            target.unlink()
        except FileNotFoundError:
            pass


def _read_part_meta(meta_path):
    target = _reject_symlink(meta_path)
    try:
        fd = _open_nofollow(target, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(4096)
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def _write_part_meta(meta_path, doc):
    target = _reject_symlink(meta_path)
    parent = _ensure_private_dir(target.parent)
    safe_doc = {
        "url_hash": str(doc["url_hash"]),
        "etag": doc.get("etag"),
        "last_modified": doc.get("last_modified"),
        "total_len": doc.get("total_len"),
    }
    payload = json.dumps(safe_doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    fd, temp = tempfile.mkstemp(prefix=".partmeta-", dir=str(parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
        os.replace(temp, target)
    finally:
        if os.path.exists(temp):
            try:
                os.unlink(temp)
            except OSError:
                pass


def _set_response_timeout(response, timeout):
    try:
        fp = getattr(response, "fp", None)
        raw = getattr(fp, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(timeout)
    except Exception:
        pass


def _read_chunk(response, cap):
    """Prefer single-syscall read1() on HTTPResponse / buffered streams to prevent trickle-feed starvation."""
    if isinstance(response, http.client.HTTPResponse):
        return response.read1(cap)
    cls = type(response)
    if isinstance(response, io.BytesIO):
        for base in cls.__mro__:
            if base is io.BytesIO:
                break
            if "read1" in base.__dict__:
                return response.read1(cap)
        return response.read(cap)
    if any("read1" in base.__dict__ for base in cls.__mro__ if base is not object):
        read1 = getattr(response, "read1", None)
        if callable(read1):
            return read1(cap)
    return response.read(cap)


def _abort_response(response):
    """Best-effort abort of a stuck HTTP response when the absolute slice watchdog fires."""
    if response is None:
        return
    try:
        fp = getattr(response, "fp", None)
        raw = getattr(fp, "raw", None)
        sock = getattr(raw, "_sock", None)
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
    except Exception:
        pass
    try:
        close_fn = getattr(response, "close", None)
        if callable(close_fn):
            close_fn()
    except Exception:
        pass


class _SliceWatchdog:
    """Absolute wall-clock timer that interrupts a stuck CDN read once slice_timeout elapses."""

    def __init__(self, timeout_s):
        self.fired = threading.Event()
        self._lock = threading.Lock()
        self._response = None
        self._closed = False
        self._timer = threading.Timer(max(0.0, float(timeout_s)), self._trigger)
        self._timer.daemon = True

    def __enter__(self):
        self._timer.start()
        return self

    def attach(self, response):
        with self._lock:
            self._response = response
            should_abort = self.fired.is_set() and not self._closed
        if should_abort:
            _abort_response(response)

    def _trigger(self):
        with self._lock:
            if self._closed:
                return
            self.fired.set()
            resp = self._response
        if resp is not None:
            _abort_response(resp)

    def __exit__(self, exc_type, exc, tb):
        with self._lock:
            self._closed = True
            self._response = None
        self._timer.cancel()
        return False


def _verify_final_url_hash(response, expected_url_hash):
    geturl = getattr(response, "geturl", None)
    if not callable(geturl):
        return True
    final_url = geturl()
    if not isinstance(final_url, str) or not final_url:
        return True
    return hashlib.sha256(final_url.encode("utf-8")).hexdigest() == expected_url_hash


def _is_weak_etag(value):
    return isinstance(value, str) and value.lower().startswith("w/")


def _is_strong_quoted_etag(value):
    return (
        isinstance(value, str)
        and not _is_weak_etag(value)
        and len(value) >= 2
        and value.startswith('"')
        and value.endswith('"')
        and "\r" not in value
        and "\n" not in value
    )


def _is_timeout_exc(exc):
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, (ssl.SSLError, OSError)) and "timed out" in str(exc).lower():
        return True
    return False


def _classify_fetch_error(exc, *, stage, proxy_active, downloaded_bytes=0, total_bytes=None):
    """Map low-level urllib/http/ssl/socket errors to safe structured FileError without leaking URLs."""
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    raw_text = str(reason) if reason is not None else ""
    raw_lower = raw_text.lower()
    if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError):
        return FileError(
            "远端微信 CDN TLS 证书校验失败，未导入",
            retryable=False, code="remote_tls_error", origin="remote", stage="tls",
            downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
        )
    if isinstance(reason, socket.gaierror) or isinstance(exc, socket.gaierror):
        return FileError(
            "本地 DNS 解析失败或超时（下载服务侧），将稍后重试",
            retryable=True, code="local_dns_timeout", origin="local", stage="dns",
            downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
        )
    if stage == "open":
        if proxy_active and "tunnel connection failed" in raw_lower:
            match = _TUNNEL_STATUS_RE.search(raw_text)
            tcode = int(match.group(1)) if match else None
            if tcode in (408, 504):
                return FileError(
                    f"远端微信 CDN 响应超时（HTTP {tcode}），将稍后重试",
                    retryable=True, code="remote_http_timeout", origin="remote", stage="http",
                    http_status=tcode, downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
                )
            if tcode == 502:
                return FileError(
                    "远端微信 CDN 网关错误（HTTP 502），将稍后重试",
                    retryable=True, code="remote_http_5xx", origin="remote", stage="http",
                    http_status=502, downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
                )
            return FileError(
                "本地代理隧道连接失败或超时（下载服务侧），将稍后重试",
                retryable=True, code="local_proxy_timeout", origin="local", stage="proxy",
                http_status=tcode, downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
            )
        if isinstance(reason, ssl.SSLError) or isinstance(exc, ssl.SSLError):
            if "timed out" in raw_lower or "timed out" in str(exc).lower():
                return FileError(
                    "远端微信 CDN TLS 握手超时，将稍后重试",
                    retryable=True, code="remote_tls_timeout", origin="remote", stage="tls",
                    downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
                )
            return FileError(
                "远端微信 CDN TLS 连接中断，将稍后重试",
                retryable=True, code="remote_connection_drop", origin="remote", stage="tls",
                downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
            )
        if proxy_active and (_is_timeout_exc(reason) or _is_timeout_exc(exc) or isinstance(reason, ConnectionRefusedError)):
            return FileError(
                "本地代理连接超时或不可达（下载服务侧），将稍后重试",
                retryable=True, code="local_proxy_timeout", origin="local", stage="proxy",
                downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
            )
        drop_types = (
            ConnectionResetError, BrokenPipeError,
            http.client.RemoteDisconnected, http.client.BadStatusLine,
            http.client.IncompleteRead, http.client.HTTPException,
        )
        if isinstance(reason, drop_types) or isinstance(exc, drop_types):
            return FileError(
                "远端微信 CDN 连接中断，将稍后重试",
                retryable=True, code="remote_connection_drop", origin="remote", stage="ttfb",
                downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
            )
        if _is_timeout_exc(reason) or _is_timeout_exc(exc):
            return FileError(
                "远端微信 CDN 等待首包响应超时，将稍后重试",
                retryable=True, code="remote_ttfb_timeout", origin="remote", stage="ttfb",
                downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
            )
        return FileError(
            "远端微信 CDN 连接失败，将稍后重试",
            retryable=True, code="remote_connection_drop", origin="remote", stage="connect",
            downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
        )
    # stage == "body"
    if _is_timeout_exc(reason) or _is_timeout_exc(exc):
        return FileError(
            "远端微信 CDN 传输中途超时，将稍后重试",
            retryable=True, code="remote_stall_timeout", origin="remote", stage="body",
            downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
        )
    return FileError(
        "远端微信 CDN 传输连接中断，将稍后重试",
        retryable=True, code="remote_connection_drop", origin="remote", stage="body",
        downloaded_bytes=downloaded_bytes, total_bytes=total_bytes,
    )


def _import_crypto():
    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        raise FileError(
            "服务尚未安装文件解密依赖 cryptography，请管理员安装后重新发送",
            origin="local", stage="decrypt",
        ) from None
    return Cipher, algorithms, modes, padding


def _stream_decrypt_chunks(chunk_iter, key, *, max_bytes, limit_mib, write_cb):
    Cipher, algorithms, modes, padding = _import_crypto()
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    total_plain = 0
    try:
        for chunk in chunk_iter:
            if not chunk:
                continue
            dec = decryptor.update(chunk)
            if dec:
                plain_chunk = unpadder.update(dec)
                if plain_chunk:
                    total_plain += len(plain_chunk)
                    if total_plain > max_bytes:
                        raise FileError(
                            f"文件超过 {limit_mib} MiB 上限",
                            code="policy_size_exceeded", origin="policy", stage="size",
                        )
                    write_cb(plain_chunk)
        tail_dec = decryptor.finalize()
        tail_plain = (unpadder.update(tail_dec) if tail_dec else b"") + unpadder.finalize()
        if tail_plain:
            total_plain += len(tail_plain)
            if total_plain > max_bytes:
                raise FileError(
                    f"文件超过 {limit_mib} MiB 上限",
                    code="policy_size_exceeded", origin="policy", stage="size",
                )
            write_cb(tail_plain)
    except ValueError:
        raise FileError(
            "文件解密或填充校验失败，未导入",
            retryable=False, code="decrypt_padding_error", origin="remote", stage="decrypt",
        ) from None
    return total_plain


def _stream_decrypt_bytes(encrypted, key, *, max_bytes, limit_mib):
    out = bytearray()
    view = memoryview(encrypted)

    def _iter():
        for pos in range(0, len(view), 65536):
            yield bytes(view[pos:pos + 65536])

    _stream_decrypt_chunks(_iter(), key, max_bytes=max_bytes, limit_mib=limit_mib, write_cb=out.extend)
    return bytes(out)


def _stream_decrypt_part_file(part_path, meta_path, key, *, max_bytes, limit_mib, output_path=None):
    src = _reject_symlink(part_path)
    parent = _ensure_private_dir(Path(output_path).parent if output_path is not None else src.parent)
    fd_out, tmp_out = tempfile.mkstemp(prefix=".decrypt-", dir=str(parent))
    try:
        os.fchmod(fd_out, 0o600)
        with os.fdopen(fd_out, "wb") as dst:
            fd_in = _open_nofollow(src, os.O_RDONLY)
            with os.fdopen(fd_in, "rb") as rf:
                def _iter():
                    while True:
                        block = rf.read(65536)
                        if not block:
                            break
                        yield block

                total_plain = _stream_decrypt_chunks(
                    _iter(), key, max_bytes=max_bytes, limit_mib=limit_mib, write_cb=dst.write
                )
            dst.flush()
            if output_path is not None:
                os.fsync(dst.fileno())
        _unlink_partial_files(part_path, meta_path)
        if output_path is not None:
            target = _reject_symlink(output_path)
            os.replace(tmp_out, target)
            if os.name != "nt":
                dfd = os.open(str(parent), os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            return total_plain
        fd_read = _open_nofollow(tmp_out, os.O_RDONLY)
        with os.fdopen(fd_read, "rb") as pr:
            return pr.read(max_bytes + 1)
    except FileError:
        _unlink_partial_files(part_path, meta_path)
        raise
    finally:
        if os.path.exists(tmp_out):
            try:
                os.unlink(tmp_out)
            except OSError:
                pass


class FileError(Exception):
    def __init__(self, message, retryable=False, *, code="", origin="", stage="",
                 http_status=None, downloaded_bytes=0, total_bytes=None):
        super().__init__(message)
        self.retryable = retryable
        self.code = str(code or "")
        self.origin = str(origin or "")  # "local" | "remote" | "policy" | ""
        self.stage = str(stage or "")    # "dns" | "proxy" | "connect" | "tls" | "ttfb" | "body" | "http" | "size" | "decrypt"
        self.http_status = http_status
        self.downloaded_bytes = int(downloaded_bytes or 0)
        self.total_bytes = total_bytes


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def filename(value):
    if not isinstance(value, str):
        return "微信附件.bin"
    value = value.replace("\\", "/").rsplit("/", 1)[-1]
    value = "".join(c for c in value if c.isprintable()).strip(" .")
    return value[:160] or "微信附件.bin"


def media_url(media):
    full = media.get("full_url")
    if full:
        value = full
    else:
        query = media.get("encrypt_query_param")
        if not isinstance(query, str) or not query or len(query) > 16384:
            raise FileError("文件缺少有效下载参数")
        value = CDN_BASE + "/download?" + urllib.parse.urlencode({"encrypted_query_param": query})
    try:
        if not isinstance(value, str) or len(value) > 32768 or any(ord(c) < 33 for c in value):
            raise ValueError()
        parts = urllib.parse.urlsplit(value)
        host = (parts.hostname or "").lower()
        if (parts.scheme != "https" or not host.endswith(".cdn.weixin.qq.com")
                or not re.fullmatch(r"[a-z0-9.-]+", host) or parts.username or parts.password
                or parts.port not in (None, 443) or parts.fragment):
            raise ValueError()
    except (ValueError, TypeError):
        raise FileError("文件下载地址不是允许的微信官方 HTTPS CDN") from None
    return value


def aes_key(media):
    value = media.get("aes_key")
    if not isinstance(value, str) or len(value) > 128:
        raise FileError("文件缺少有效解密密钥")
    cleaned = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{32}", cleaned):
        return bytes.fromhex(cleaned)
    try:
        padded = cleaned + ("=" * ((-len(cleaned)) % 4))
        decoded = base64.b64decode(padded, validate=True)
        if len(decoded) == 16:
            return decoded
        if len(decoded) == 32 and re.fullmatch(b"[0-9a-fA-F]{32}", decoded):
            return bytes.fromhex(decoded.decode("ascii"))
    except (ValueError, binascii.Error):
        pass
    raise FileError("文件解密密钥格式不受支持")


class FileDownloader:
    def __init__(self, opener=None, *, allow_proxy=True):
        self._allow_proxy = bool(allow_proxy and opener is None)
        if opener is not None:
            self.opener = opener
        elif allow_proxy:
            self.opener = urllib.request.build_opener(NoRedirect())
        else:
            self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def _is_proxy_active(self):
        if not self._allow_proxy:
            return False
        try:
            return bool(urllib.request.getproxies().get("https"))
        except Exception:
            return False

    def _invoke_fetch(self, media, key, *, max_bytes=None, part_path=None, meta_path=None, slice_timeout=None):
        try:
            params = inspect.signature(self.fetch).parameters
        except (TypeError, ValueError):
            params = {}
        kwargs = {}
        if max_bytes is not None and "max_bytes" in params:
            kwargs["max_bytes"] = max_bytes
        if part_path is not None and "part_path" in params:
            kwargs["part_path"] = part_path
        if meta_path is not None and "meta_path" in params:
            kwargs["meta_path"] = meta_path
        if slice_timeout is not None and "slice_timeout" in params:
            kwargs["slice_timeout"] = slice_timeout
        if kwargs:
            return self.fetch(media, key, **kwargs)
        return self.fetch(media, key)

    def download(self, item, *, part_path=None, meta_path=None, slice_timeout=None):
        if not isinstance(item, dict) or not isinstance(item.get("media"), dict):
            raise FileError("文件缺少下载信息")
        limit = max_bytes_for_file(item.get("file_name"))
        limit_mib = max(1, limit // (1024 * 1024))
        declared = item.get("len")
        expected = None
        if declared is not None:
            if not isinstance(declared, str) or not re.fullmatch(r"[0-9]{1,16}", declared):
                raise FileError("文件大小字段格式无效")
            expected = int(declared)
            if expected > limit:
                raise FileError(f"文件超过 {limit_mib} MiB 上限", code="policy_size_exceeded", origin="policy", stage="size")
        checksum = item.get("md5")
        if checksum is not None and (not isinstance(checksum, str) or not re.fullmatch(r"[a-fA-F0-9]{32}", checksum)):
            raise FileError("文件校验字段格式无效")
        plain = self._invoke_fetch(
            item["media"], aes_key(item["media"]),
            max_bytes=limit, part_path=part_path, meta_path=meta_path, slice_timeout=slice_timeout,
        )
        if len(plain) > MAX_FILE_BYTES and not plain.startswith(b"%PDF-"):
            raise FileError("非 PDF 文件超过 8 MiB 上限", code="policy_size_exceeded", origin="policy", stage="size")
        if expected is not None and len(plain) != expected:
            raise FileError("文件实际大小与消息声明不符，未导入", origin="policy", stage="size")
        if checksum is not None and hashlib.md5(plain).hexdigest() != checksum.lower():
            raise FileError("文件完整性校验失败，未导入", origin="remote", stage="decrypt")
        return plain

    def download_image(self, item, *, part_path=None, meta_path=None, slice_timeout=None):
        if not isinstance(item, dict) or not isinstance(item.get("media"), dict):
            raise FileError("微信未提供图片原件下载信息")
        media = item["media"]
        if item.get("aeskey") not in (None, ""):
            value = item["aeskey"]
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", value):
                raise FileError("微信图片解密密钥格式无效")
            key = bytes.fromhex(value)
        elif media.get("aes_key") not in (None, ""):
            key = aes_key(media)
        else:
            key = None
        size = item.get("mid_size")
        if size is not None and (type(size) is not int or not 0 <= size <= MAX_CIPHERTEXT_BYTES):
            raise FileError("图片大小无效或超过 8 MiB 上限", code="policy_size_exceeded", origin="policy", stage="size")
        data = self._invoke_fetch(
            media, key, part_path=part_path, meta_path=meta_path, slice_timeout=slice_timeout
        )
        if not (data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff")
                or data.startswith((b"GIF87a", b"GIF89a"))
                or (data.startswith(b"RIFF") and data[8:12] == b"WEBP")):
            raise FileError("图片原件格式无法识别，请发送 JPEG、PNG、WebP 或 GIF 图片")
        return data

    def download_audio(self, item, *, part_path=None, meta_path=None, slice_timeout=None):
        if not isinstance(item, dict) or not isinstance(item.get("media"), dict):
            raise FileError("微信未提供语音原声下载信息")
        media = item["media"]
        if item.get("aeskey") not in (None, ""):
            value = item["aeskey"]
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", value):
                raise FileError("微信语音解密密钥格式无效")
            key = bytes.fromhex(value)
        elif media.get("aes_key") not in (None, ""):
            key = aes_key(media)
        else:
            key = None
        data = self._invoke_fetch(
            media, key, part_path=part_path, meta_path=meta_path, slice_timeout=slice_timeout
        )
        encode_type = item.get("encode_type")
        sample_rate = item.get("sample_rate")
        bits_per_sample = item.get("bits_per_sample")

        # 1. Tencent/standard SILK v3 (tolerate 0..16 byte prefix before `#!SILK_V3`).
        silk_idx = data[:32].find(b"#!SILK_V3")
        if silk_idx >= 0:
            silk_payload = data[silk_idx - 1:] if (silk_idx >= 1 and data[silk_idx - 1] == 0x02) else data[silk_idx:]
            return decode_silk_to_wav(silk_payload, sample_rate=sample_rate)

        # 1b. Tencent WeChat `#!OPUS_RAW_V*` framed raw Opus packets (`encode_type=7` on newer clients).
        opus_idx = data[:32].find(b"#!OPUS_RAW_V")
        if opus_idx >= 0:
            opus_payload = data[opus_idx - 1:] if (opus_idx >= 1 and data[opus_idx - 1] == 0x02) else data[opus_idx:]
            decoded_opus = decode_opus_raw_to_wav(opus_payload, sample_rate=sample_rate)
            if decoded_opus:
                return decoded_opus
            try:
                sys.stderr.write(
                    f"[wechat-voice] opus_raw decode failed: len={len(data)} "
                    f"head_hex={data[:40].hex()} encode_type={encode_type!r} sample_rate={sample_rate!r}\n"
                )
                sys.stderr.flush()
            except OSError:
                pass
            raise FileError(OPUS_RAW_ERROR_MSG)

        # 2. Directly supported standard audio containers (Ogg-Speex and AMR transcode to WAV for Gemini compatibility).
        is_ogg_speex = data.startswith(b"OggS") and b"Speex" in data[:64]
        is_amr = data.startswith((b"#!AMR\n", b"#!AMR-WB\n"))
        direct_supported = (
            (data.startswith(b"RIFF") and data[8:12] == b"WAVE")
            or data.startswith(b"ID3")
            or data[:2] in (b"\xff\xfb", b"\xff\xfa", b"\xff\xf3", b"\xff\xf2", b"\xff\xe3", b"\xff\xe2",
                            b"\xff\xf1", b"\xff\xf9", b"\xff\xf0", b"\xff\xf8")
            or (data.startswith(b"OggS") and not is_ogg_speex)
            or data.startswith(b"fLaC")
            or (len(data) >= 12 and data[4:8] == b"ftyp")
        )
        if direct_supported:
            return data

        # 3. Headerless AMR (`encode_type == 5`) or raw PCM (`encode_type == 1`).
        if encode_type == 5 and not is_amr:
            wav = transcode_audio_to_wav(b"#!AMR\n" + data)
            if wav:
                return wav
        if encode_type == 1:
            wav = wrap_pcm_as_wav(data, sample_rate=sample_rate, bits_per_sample=bits_per_sample)
            if wav:
                return wav

        # 4. General bounded ffmpeg fallback (AMR, Ogg-Speex, WebM/Opus, CAF, Speex, ADPCM, padded MP3, etc.).
        wav = transcode_audio_to_wav(data)
        if wav:
            return wav
        if is_amr or is_ogg_speex:
            return data

        # Log only safe non-PII format metadata (no audio content, keys, or URLs) for diagnostics.
        try:
            sys.stderr.write(
                f"[wechat-voice] unsupported audio format: len={len(data)} "
                f"head_hex={data[:12].hex()} encode_type={encode_type!r} "
                f"sample_rate={sample_rate!r} has_key={key is not None} "
                f"encrypt_type={media.get('encrypt_type')!r}\n"
            )
            sys.stderr.flush()
        except OSError:
            pass
        raise FileError("语音音频格式暂不支持直接识别，请在微信转为文字后发送。")

    def download_video(self, item, *, part_path=None, meta_path=None, slice_timeout=None):
        if not isinstance(item, dict) or not isinstance(item.get("media"), dict):
            raise FileError("微信未提供视频原件下载信息")
        media = item["media"]
        if item.get("aeskey") not in (None, ""):
            value = item["aeskey"]
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", value):
                raise FileError("微信视频解密密钥格式无效")
            key = bytes.fromhex(value)
        elif media.get("aes_key") not in (None, ""):
            key = aes_key(media)
        else:
            key = None
        size = item.get("video_size")
        if size is not None and (type(size) is not int or not 0 <= size <= MAX_VIDEO_CIPHERTEXT_BYTES):
            raise FileError("视频大小无效或超过 14 MiB 上限", code="policy_size_exceeded", origin="policy", stage="size")
        data = self._invoke_fetch(
            media, key, max_bytes=MAX_VIDEO_BYTES,
            part_path=part_path, meta_path=meta_path, slice_timeout=slice_timeout,
        )
        supported = (
            (len(data) >= 12 and data[4:8] == b"ftyp")
            or data.startswith(b"\x1a\x45\xdf\xa3")
            or (len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"AVI ")
            or data.startswith(b"FLV\x01")
        )
        if not supported:
            raise FileError("视频格式无法识别，请发送 MP4、MOV 或 WebM 视频")
        return data

    def fetch(self, media, key, *, max_bytes=MAX_FILE_BYTES, part_path=None, meta_path=None,
              output_path=None, slice_timeout=90.0, read_timeout=30.0):
        max_cipher = max_bytes + 16
        limit_mib = max(1, max_bytes // (1024 * 1024))
        url = media_url(media)
        if key is not None:
            _import_crypto()
        slice_budget = float(slice_timeout)
        per_read_timeout = max(0.001, float(read_timeout))
        deadline = time.monotonic() + slice_budget
        proxy_active = self._is_proxy_active()
        net_errors = (
            http.client.IncompleteRead,
            http.client.BadStatusLine,
            http.client.HTTPException,
            urllib.error.URLError,
            TimeoutError,
            ssl.SSLError,
            OSError,
        )

        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
        if part_path is None:
            request = urllib.request.Request(url, headers={"Accept-Encoding": "identity"}, method="GET")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FileError(
                    "文件本次拉取时间窗口已满（下载服务侧），将稍后重试",
                    retryable=True, code="local_slice_timeout", origin="local", stage="body",
                )
            open_timeout = min(per_read_timeout, max(0.05, remaining)) if remaining >= 0.05 else min(per_read_timeout, remaining)
            clamped_open = remaining < per_read_timeout
            size = 0
            total_len = None
            with _SliceWatchdog(remaining) as watchdog:
                try:
                    resp = self.opener.open(request, timeout=open_timeout)
                except urllib.error.HTTPError as exc:
                    code = exc.code
                    try:
                        exc.close()
                    except Exception:
                        pass
                    if code in (408, 429, 504, 522, 524):
                        raise FileError(
                            "文件下载超时或限流（HTTP %d）" % code,
                            retryable=True, code="remote_http_timeout", origin="remote", stage="http",
                            http_status=code,
                        ) from None
                    if code >= 500:
                        raise FileError(
                            "文件下载失败（HTTP %d）" % code,
                            retryable=True, code="remote_http_5xx", origin="remote", stage="http",
                            http_status=code,
                        ) from None
                    raise FileError(
                        "文件下载失败（HTTP %d）" % code,
                        retryable=False, code="remote_http_error", origin="remote", stage="http",
                        http_status=code,
                    ) from None
                except (*net_errors, ValueError) as exc:
                    if watchdog.fired.is_set() or (clamped_open and _is_timeout_exc(exc) and time.monotonic() >= deadline):
                        raise FileError(
                            "文件本次拉取时间窗口已满（下载服务侧），将稍后重试",
                            retryable=True, code="local_slice_timeout", origin="local", stage="body",
                        ) from None
                    if isinstance(exc, ValueError) and not isinstance(exc, net_errors):
                        raise
                    raise _classify_fetch_error(
                        exc, stage="open", proxy_active=proxy_active, downloaded_bytes=0, total_bytes=None
                    ) from None
                with resp as response:
                    watchdog.attach(response)
                    if watchdog.fired.is_set():
                        raise FileError(
                            "文件本次拉取时间窗口已满（下载服务侧），将稍后重试",
                            retryable=True, code="local_slice_timeout", origin="local", stage="body",
                        )
                    if not _verify_final_url_hash(response, url_hash):
                        raise FileError(
                            "文件下载地址发生未允许的跳转，未导入",
                            retryable=False, code="remote_http_error", origin="remote", stage="http",
                        )
                    if response.status != 200:
                        raise FileError(
                            "文件下载未返回成功状态",
                            retryable=False, code="remote_http_error", origin="remote", stage="http",
                            http_status=response.status,
                        )
                    length = _header_get(response.headers, "Content-Length")
                    if length is not None:
                        length_s = str(length).strip()
                        if not re.fullmatch(r"[0-9]{1,16}", length_s) or int(length_s) > max_cipher:
                            raise FileError(
                                f"文件下载大小无效或超过 {limit_mib} MiB 上限",
                                code="policy_size_exceeded", origin="policy", stage="size",
                            )
                        total_len = int(length_s)
                    chunks = []
                    while True:
                        remaining = deadline - time.monotonic()
                        if watchdog.fired.is_set() or remaining <= 0:
                            raise FileError(
                                "文件本次拉取时间窗口已满（下载服务侧），将稍后重试",
                                retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                downloaded_bytes=size, total_bytes=total_len,
                            )
                        read_to = min(per_read_timeout, max(0.05, remaining))
                        clamped_read = remaining < per_read_timeout
                        _set_response_timeout(response, read_to)
                        try:
                            chunk = _read_chunk(response, min(65536, max_cipher + 1 - size))
                        except (*net_errors, ValueError) as exc:
                            if watchdog.fired.is_set() or (clamped_read and _is_timeout_exc(exc) and time.monotonic() >= deadline):
                                raise FileError(
                                    "文件本次拉取时间窗口已满（下载服务侧），将稍后重试",
                                    retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                    downloaded_bytes=size, total_bytes=total_len,
                                ) from None
                            if isinstance(exc, ValueError) and not isinstance(exc, net_errors):
                                raise
                            raise _classify_fetch_error(
                                exc, stage="body", proxy_active=proxy_active,
                                downloaded_bytes=size, total_bytes=total_len,
                            ) from None
                        if watchdog.fired.is_set():
                            if chunk:
                                size += len(chunk)
                            raise FileError(
                                "文件本次拉取时间窗口已满（下载服务侧），将稍后重试",
                                retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                downloaded_bytes=size, total_bytes=total_len,
                            )
                        if not chunk:
                            break
                        chunks.append(chunk)
                        size += len(chunk)
                        if size > max_cipher:
                            raise FileError(
                                f"文件下载超过 {limit_mib} MiB 上限",
                                code="policy_size_exceeded", origin="policy", stage="size",
                                downloaded_bytes=size, total_bytes=total_len,
                            )
                        if total_len is not None and size > total_len:
                            raise FileError(
                                "远端微信 CDN 返回内容超出声明长度，将稍后重试",
                                retryable=True, code="remote_connection_drop", origin="remote", stage="body",
                                downloaded_bytes=size, total_bytes=total_len,
                            )
                    if total_len is not None and size != total_len:
                        raise FileError(
                            "远端微信 CDN 提前断开连接，将稍后重试",
                            retryable=True, code="remote_connection_drop", origin="remote", stage="body",
                            downloaded_bytes=size, total_bytes=total_len,
                        )
                    encrypted = b"".join(chunks)
            if key is None:
                if len(encrypted) > max_bytes:
                    raise FileError(
                        f"文件超过 {limit_mib} MiB 上限",
                        code="policy_size_exceeded", origin="policy", stage="size",
                    )
                return encrypted
            if not encrypted or len(encrypted) % 16:
                raise FileError(
                    "文件密文不完整，未导入",
                    retryable=False, code="decrypt_invalid_length", origin="remote", stage="decrypt",
                )
            return _stream_decrypt_bytes(encrypted, key, max_bytes=max_bytes, limit_mib=limit_mib)

        # Streaming .part + HTTP Range resume + streaming AES-128-ECB decryption.
        part_p = _reject_symlink(part_path)
        meta_p = _reject_symlink(
            meta_path if meta_path is not None else (
                part_p.with_suffix(".meta.json") if part_p.suffix == ".part" else Path(str(part_p) + ".meta.json")
            )
        )
        _ensure_private_dir(part_p.parent)
        if meta_p.parent != part_p.parent:
            _ensure_private_dir(meta_p.parent)
        offset = 0
        saved_etag = None
        saved_lm = None
        saved_total = None
        existing_meta = _read_part_meta(meta_p)
        if part_p.exists() and existing_meta and existing_meta.get("url_hash") == url_hash:
            fd_chk = _open_nofollow(part_p, os.O_RDONLY)
            try:
                st_size = os.fstat(fd_chk).st_size
            finally:
                os.close(fd_chk)
            cand_etag = _clean_header_token(existing_meta.get("etag"), 256)
            if 0 < st_size <= max_cipher and not _is_weak_etag(cand_etag):
                offset = st_size
                saved_etag = cand_etag
                saved_lm = _clean_header_token(existing_meta.get("last_modified"), 128)
                raw_total = existing_meta.get("total_len")
                if type(raw_total) is int and 0 < raw_total <= max_cipher:
                    saved_total = raw_total
            else:
                _unlink_partial_files(part_p, meta_p, truncate_first=True)
        elif part_p.exists() or meta_p.exists():
            _unlink_partial_files(part_p, meta_p, truncate_first=True)

        req_headers = {"Accept-Encoding": "identity"}
        sent_range = False
        if offset > 0:
            req_headers["Range"] = f"bytes={offset}-"
            sent_range = True
            if saved_etag and _is_strong_quoted_etag(saved_etag):
                req_headers["If-Range"] = saved_etag
            elif saved_lm:
                req_headers["If-Range"] = saved_lm

        skip_download = False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FileError(
                "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                retryable=True, code="local_slice_timeout", origin="local", stage="body",
                downloaded_bytes=offset, total_bytes=saved_total,
            )
        open_timeout = min(per_read_timeout, max(0.05, remaining)) if remaining >= 0.05 else min(per_read_timeout, remaining)
        clamped_open = remaining < per_read_timeout
        request = urllib.request.Request(url, headers=req_headers, method="GET")
        total_len = saved_total
        size = offset
        with _SliceWatchdog(remaining) as watchdog:
            resp = None
            try:
                resp = self.opener.open(request, timeout=open_timeout)
            except urllib.error.HTTPError as exc:
                code = exc.code
                err_headers = exc.headers
                try:
                    exc.close()
                except Exception:
                    pass
                if code == 416 and sent_range:
                    cr_416 = _header_get(err_headers, "Content-Range")
                    etag_416 = _clean_header_token(_header_get(err_headers, "ETag"), 256)
                    lm_416 = _clean_header_token(_header_get(err_headers, "Last-Modified"), 128)
                    match_416 = _CONTENT_RANGE_416_RE.match(str(cr_416)) if cr_416 is not None else None
                    total_416 = int(match_416.group(1)) if match_416 else None
                    validator_ok = True
                    if _is_weak_etag(etag_416):
                        validator_ok = False
                    elif saved_etag and etag_416 and etag_416 != saved_etag:
                        validator_ok = False
                    elif saved_lm and lm_416 and lm_416 != saved_lm:
                        if not (_is_strong_quoted_etag(saved_etag) and etag_416 == saved_etag):
                            validator_ok = False
                    if (validator_ok and total_416 is not None and total_416 == offset and 0 < offset <= max_cipher
                            and (saved_total is None or total_416 == saved_total)):
                        skip_download = True
                    else:
                        _unlink_partial_files(part_p, meta_p, truncate_first=True)
                        raise FileError(
                            "文件续传区间已重置，将从头续下",
                            retryable=True, code="remote_connection_drop", origin="remote",
                            stage="http", http_status=416, downloaded_bytes=0,
                        ) from None
                elif code in (408, 429, 504, 522, 524):
                    raise FileError(
                        "文件下载超时或限流（HTTP %d）" % code,
                        retryable=True, code="remote_http_timeout", origin="remote", stage="http",
                        http_status=code, downloaded_bytes=offset, total_bytes=saved_total,
                    ) from None
                elif code >= 500:
                    raise FileError(
                        "文件下载失败（HTTP %d）" % code,
                        retryable=True, code="remote_http_5xx", origin="remote", stage="http",
                        http_status=code, downloaded_bytes=offset, total_bytes=saved_total,
                    ) from None
                else:
                    _unlink_partial_files(part_p, meta_p, truncate_first=True)
                    raise FileError(
                        "文件下载失败（HTTP %d）" % code,
                        retryable=False, code="remote_http_error", origin="remote", stage="http",
                        http_status=code, downloaded_bytes=offset, total_bytes=saved_total,
                    ) from None
            except (*net_errors, ValueError) as exc:
                if watchdog.fired.is_set() or (clamped_open and _is_timeout_exc(exc) and time.monotonic() >= deadline):
                    raise FileError(
                        "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                        retryable=True, code="local_slice_timeout", origin="local", stage="body",
                        downloaded_bytes=offset, total_bytes=saved_total,
                    ) from None
                if isinstance(exc, ValueError) and not isinstance(exc, net_errors):
                    raise
                classified = _classify_fetch_error(
                    exc, stage="open", proxy_active=proxy_active,
                    downloaded_bytes=offset, total_bytes=saved_total,
                )
                if not classified.retryable:
                    _unlink_partial_files(part_p, meta_p, truncate_first=True)
                raise classified from None

            if not skip_download:
                with resp as response:
                    watchdog.attach(response)
                    if watchdog.fired.is_set():
                        raise FileError(
                            "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                            retryable=True, code="local_slice_timeout", origin="local", stage="body",
                            downloaded_bytes=offset, total_bytes=saved_total,
                        )
                    if not _verify_final_url_hash(response, url_hash):
                        _unlink_partial_files(part_p, meta_p, truncate_first=True)
                        raise FileError(
                            "文件下载地址发生未允许的跳转，未导入",
                            retryable=False, code="remote_http_error", origin="remote", stage="http",
                        )
                    status = response.status
                    resp_etag = _clean_header_token(_header_get(response.headers, "ETag"), 256)
                    resp_lm = _clean_header_token(_header_get(response.headers, "Last-Modified"), 128)
                    resp_cl = _header_get(response.headers, "Content-Length")
                    expected_stream_bytes = None
                    is_206 = False
                    cr_total_explicit = None
                    if sent_range and status == 206:
                        is_206 = True
                        cr_raw = _header_get(response.headers, "Content-Range")
                        cr_m = _CONTENT_RANGE_RE.match(str(cr_raw)) if cr_raw is not None else None
                        mismatch = cr_m is None
                        cr_start = cr_end = 0
                        cr_total = None
                        if not mismatch:
                            cr_start = int(cr_m.group(1))
                            cr_end = int(cr_m.group(2))
                            cr_total = None if cr_m.group(3) == "*" else int(cr_m.group(3))
                            if cr_total is not None and cr_total > max_cipher:
                                _unlink_partial_files(part_p, meta_p, truncate_first=True)
                                raise FileError(
                                    f"文件下载大小无效或超过 {limit_mib} MiB 上限",
                                    code="policy_size_exceeded", origin="policy", stage="size",
                                    total_bytes=cr_total,
                                )
                            if cr_start != offset or cr_end < cr_start or cr_end >= max_cipher:
                                mismatch = True
                            if cr_total is not None and (cr_end >= cr_total or (saved_total is not None and cr_total != saved_total)):
                                mismatch = True
                        # RFC 9110 §14.2: weak ETags cannot validate partial-range combining.
                        if not mismatch and (_is_weak_etag(saved_etag) or _is_weak_etag(resp_etag)):
                            mismatch = True
                        if not mismatch and saved_etag and resp_etag and saved_etag != resp_etag:
                            mismatch = True
                        if not mismatch and saved_lm and resp_lm and saved_lm != resp_lm:
                            if not (saved_etag and resp_etag and saved_etag == resp_etag):
                                mismatch = True
                        if not mismatch and resp_cl is not None:
                            cl_s = str(resp_cl).strip()
                            if not re.fullmatch(r"[0-9]{1,16}", cl_s):
                                mismatch = True
                            else:
                                cl_int = int(cl_s)
                                if offset + cl_int > max_cipher:
                                    _unlink_partial_files(part_p, meta_p, truncate_first=True)
                                    raise FileError(
                                        f"文件下载大小无效或超过 {limit_mib} MiB 上限",
                                        code="policy_size_exceeded", origin="policy", stage="size",
                                        total_bytes=cr_total,
                                    )
                                if cl_int != (cr_end - cr_start + 1):
                                    mismatch = True
                                else:
                                    expected_stream_bytes = cl_int
                        if not mismatch and expected_stream_bytes is None:
                            expected_stream_bytes = cr_end - cr_start + 1
                        if mismatch:
                            _unlink_partial_files(part_p, meta_p, truncate_first=True)
                            raise FileError(
                                "文件续传校验不一致，已重置并将从头续下",
                                retryable=True, code="remote_connection_drop", origin="remote",
                                stage="http", http_status=206, downloaded_bytes=0,
                            )
                        size = offset
                        stream_start = offset
                        cr_total_explicit = cr_total
                        total_len = cr_total if cr_total is not None else saved_total
                        meta_doc = {
                            "url_hash": url_hash,
                            "etag": resp_etag or saved_etag,
                            "last_modified": resp_lm or saved_lm,
                            "total_len": total_len,
                        }
                        part_fd = _open_nofollow(part_p, os.O_WRONLY | os.O_APPEND)
                        os.fchmod(part_fd, 0o600)
                    elif status == 200:
                        total_len = None
                        if resp_cl is not None:
                            cl_s = str(resp_cl).strip()
                            if not re.fullmatch(r"[0-9]{1,16}", cl_s) or int(cl_s) > max_cipher:
                                _unlink_partial_files(part_p, meta_p, truncate_first=True)
                                raise FileError(
                                    f"文件下载大小无效或超过 {limit_mib} MiB 上限",
                                    code="policy_size_exceeded", origin="policy", stage="size",
                                )
                            total_len = int(cl_s)
                            expected_stream_bytes = total_len
                        size = 0
                        stream_start = 0
                        meta_doc = {
                            "url_hash": url_hash,
                            "etag": resp_etag,
                            "last_modified": resp_lm,
                            "total_len": total_len,
                        }
                        part_fd = _open_nofollow(part_p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC)
                        os.fchmod(part_fd, 0o600)
                    else:
                        _unlink_partial_files(part_p, meta_p, truncate_first=True)
                        raise FileError(
                            "文件下载未返回成功状态",
                            retryable=False, code="remote_http_error", origin="remote",
                            stage="http", http_status=status,
                            downloaded_bytes=offset, total_bytes=saved_total,
                        )

                    drop_partial = False
                    completed_all = False
                    bytes_since_flush = 0
                    last_flush = time.monotonic()
                    try:
                        with os.fdopen(part_fd, "wb") as part_fp:
                            _write_part_meta(meta_p, meta_doc)
                            while True:
                                remaining = deadline - time.monotonic()
                                if watchdog.fired.is_set() or remaining <= 0:
                                    raise FileError(
                                        "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                                        retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                        downloaded_bytes=size, total_bytes=total_len,
                                    )
                                read_to = min(per_read_timeout, max(0.05, remaining))
                                clamped_read = remaining < per_read_timeout
                                _set_response_timeout(response, read_to)
                                try:
                                    chunk = _read_chunk(response, min(65536, max_cipher + 1 - size))
                                except (*net_errors, ValueError) as exc:
                                    if watchdog.fired.is_set() or (clamped_read and _is_timeout_exc(exc) and time.monotonic() >= deadline):
                                        raise FileError(
                                            "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                                            retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                            downloaded_bytes=size, total_bytes=total_len,
                                        ) from None
                                    if isinstance(exc, ValueError) and not isinstance(exc, net_errors):
                                        raise
                                    raise _classify_fetch_error(
                                        exc, stage="body", proxy_active=proxy_active,
                                        downloaded_bytes=size, total_bytes=total_len,
                                    ) from None
                                if not chunk:
                                    if watchdog.fired.is_set():
                                        raise FileError(
                                            "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                                            retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                            downloaded_bytes=size, total_bytes=total_len,
                                        )
                                    break
                                new_size = size + len(chunk)
                                if new_size > max_cipher:
                                    drop_partial = True
                                    raise FileError(
                                        f"文件下载超过 {limit_mib} MiB 上限",
                                        code="policy_size_exceeded", origin="policy", stage="size",
                                        downloaded_bytes=size, total_bytes=total_len,
                                    )
                                if expected_stream_bytes is not None and (new_size - stream_start) > expected_stream_bytes:
                                    drop_partial = True
                                    raise FileError(
                                        "文件续传分片长度超出声明，已重置并将从头续下",
                                        retryable=True, code="remote_connection_drop", origin="remote",
                                        stage="body", http_status=status, downloaded_bytes=0,
                                    )
                                part_fp.write(chunk)
                                size = new_size
                                bytes_since_flush += len(chunk)
                                now_mono = time.monotonic()
                                if watchdog.fired.is_set():
                                    part_fp.flush()
                                    raise FileError(
                                        "文件本次拉取时间窗口已满（下载服务侧），将续传重试",
                                        retryable=True, code="local_slice_timeout", origin="local", stage="body",
                                        downloaded_bytes=size, total_bytes=total_len,
                                    )
                                if bytes_since_flush >= _PART_FLUSH_BYTES or (now_mono - last_flush) >= _PART_FLUSH_SECONDS:
                                    part_fp.flush()
                                    _write_part_meta(meta_p, meta_doc)
                                    bytes_since_flush = 0
                                    last_flush = now_mono
                            part_fp.flush()
                        received = size - stream_start
                        if expected_stream_bytes is not None and received != expected_stream_bytes:
                            if received > expected_stream_bytes:
                                drop_partial = True
                                raise FileError(
                                    "文件续传分片长度超出声明，已重置并将从头续下",
                                    retryable=True, code="remote_connection_drop", origin="remote",
                                    stage="body", http_status=status, downloaded_bytes=0,
                                )
                            raise FileError(
                                "远端微信 CDN 提前断开连接，将续传重试",
                                retryable=True, code="remote_connection_drop", origin="remote", stage="body",
                                downloaded_bytes=size, total_bytes=total_len,
                            )
                        if is_206 and cr_total_explicit is None:
                            raise FileError(
                                "已接收部分分片（总大小未知），将继续断点续传确认完成",
                                retryable=True, code="remote_connection_drop", origin="remote",
                                stage="body", http_status=206, downloaded_bytes=size, total_bytes=None,
                            )
                        if total_len is not None and size < total_len:
                            raise FileError(
                                "已接收部分分片，将继续断点续传",
                                retryable=True, code="remote_connection_drop", origin="remote", stage="body",
                                downloaded_bytes=size, total_bytes=total_len,
                            )
                        completed_all = True
                    finally:
                        if drop_partial:
                            _unlink_partial_files(part_p, meta_p, truncate_first=True)
                        elif not completed_all:
                            if size > 0:
                                try:
                                    _write_part_meta(meta_p, meta_doc)
                                except (FileError, OSError):
                                    pass
                            else:
                                _unlink_partial_files(part_p, meta_p)

        # Verify complete .part size on disk before decrypting.
        fd_ver = _open_nofollow(part_p, os.O_RDONLY)
        try:
            final_size = os.fstat(fd_ver).st_size
        finally:
            os.close(fd_ver)
        if final_size <= 0 or final_size > max_cipher:
            _unlink_partial_files(part_p, meta_p, truncate_first=True)
            if final_size > max_cipher:
                raise FileError(
                    f"文件下载超过 {limit_mib} MiB 上限",
                    code="policy_size_exceeded", origin="policy", stage="size",
                    downloaded_bytes=final_size, total_bytes=total_len,
                )
            raise FileError(
                "文件密文不完整，未导入" if key is not None else "文件下载内容为空，未导入",
                retryable=False, code="decrypt_invalid_length", origin="remote", stage="decrypt",
                downloaded_bytes=0, total_bytes=total_len,
            )
        if key is None:
            if final_size > max_bytes:
                _unlink_partial_files(part_p, meta_p, truncate_first=True)
                raise FileError(
                    f"文件超过 {limit_mib} MiB 上限",
                    code="policy_size_exceeded", origin="policy", stage="size",
                    downloaded_bytes=final_size, total_bytes=total_len,
                )
            if output_path is not None:
                target = _reject_symlink(output_path)
                parent = _ensure_private_dir(target.parent)
                fd_sync = _open_nofollow(part_p, os.O_RDONLY)
                try:
                    os.fsync(fd_sync)
                finally:
                    os.close(fd_sync)
                os.replace(part_p, target)
                _unlink_partial_files(None, meta_p)
                if os.name != "nt":
                    dfd = os.open(str(parent), os.O_RDONLY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
                return final_size
            fd_plain = _open_nofollow(part_p, os.O_RDONLY)
            try:
                with os.fdopen(fd_plain, "rb") as stream:
                    plain_raw = stream.read(max_bytes + 1)
            finally:
                _unlink_partial_files(part_p, meta_p)
            if len(plain_raw) > max_bytes:
                raise FileError(
                    f"文件超过 {limit_mib} MiB 上限",
                    code="policy_size_exceeded", origin="policy", stage="size",
                )
            return plain_raw

        if final_size % 16 != 0:
            _unlink_partial_files(part_p, meta_p, truncate_first=True)
            raise FileError(
                "文件密文不完整，未导入",
                retryable=False, code="decrypt_invalid_length", origin="remote", stage="decrypt",
                downloaded_bytes=final_size, total_bytes=total_len,
            )
        return _stream_decrypt_part_file(
            part_p, meta_p, key, max_bytes=max_bytes, limit_mib=limit_mib, output_path=output_path
        )


class FileCache:
    """Private retry bytes, addressed only by a hash of our stable request ID."""
    def __init__(self, state_dir):
        self.directory = Path(state_dir) / "attachments"

    def _entry_path(self, request_id, suffix):
        _ensure_private_dir(self.directory)
        path = self.directory / (hashlib.sha256(request_id.encode()).hexdigest() + suffix)
        if path.is_symlink():
            raise FileError("文件缓存路径无效", origin="local")
        return path

    def path(self, request_id):
        return self._entry_path(request_id, ".bin")

    def part_path(self, request_id):
        return self._entry_path(request_id, ".part")

    def meta_path(self, request_id):
        return self._entry_path(request_id, ".meta.json")

    def read(self, request_id, *, max_bytes=MAX_FILE_BYTES):
        path = self.path(request_id)
        try:
            fd = _open_nofollow(path, os.O_RDONLY)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            limit_mib = max(1, max_bytes // (1024 * 1024))
            raise FileError(f"文件缓存超过 {limit_mib} MiB 上限", code="policy_size_exceeded", origin="policy", stage="size")
        return raw

    def write(self, request_id, data, *, max_bytes=MAX_FILE_BYTES):
        if len(data) > max_bytes:
            limit_mib = max(1, max_bytes // (1024 * 1024))
            raise FileError(f"文件超过 {limit_mib} MiB 上限", code="policy_size_exceeded", origin="policy", stage="size")
        path = self.path(request_id)
        fd, temp = tempfile.mkstemp(prefix=".attachment-", dir=str(self.directory))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
            if os.name != "nt":
                directory_fd = os.open(str(self.directory), os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    def remove_partial(self, request_id):
        _unlink_partial_files(self.part_path(request_id), self.meta_path(request_id))

    def remove(self, request_id):
        for target in (self.path(request_id), self.part_path(request_id), self.meta_path(request_id)):
            try:
                if target.is_symlink():
                    raise FileError("文件缓存路径无效", origin="local")
                target.unlink()
            except FileNotFoundError:
                pass
