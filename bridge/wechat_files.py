"""Bounded Weixin file and image downloads. Crypto is optional for plaintext images.

Reference: Tencent/openclaw-weixin src/cdn/{pic-decrypt,aes-ecb,cdn-url}.ts.
This module never logs media URLs, keys, bodies, or account credentials.
"""
import base64
import binascii
import hashlib
import inspect
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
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


class FileError(Exception):
    def __init__(self, message, retryable=False):
        super().__init__(message)
        self.retryable = retryable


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
        if opener is not None:
            self.opener = opener
        elif allow_proxy:
            self.opener = urllib.request.build_opener(NoRedirect())
        else:
            self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def download(self, item):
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
                raise FileError(f"文件超过 {limit_mib} MiB 上限")
        checksum = item.get("md5")
        if checksum is not None and (not isinstance(checksum, str) or not re.fullmatch(r"[a-fA-F0-9]{32}", checksum)):
            raise FileError("文件校验字段格式无效")
        if "max_bytes" in inspect.signature(self.fetch).parameters:
            plain = self.fetch(item["media"], aes_key(item["media"]), max_bytes=limit)
        else:
            plain = self.fetch(item["media"], aes_key(item["media"]))
        if len(plain) > MAX_FILE_BYTES and not plain.startswith(b"%PDF-"):
            raise FileError("非 PDF 文件超过 8 MiB 上限")
        if expected is not None and len(plain) != expected:
            raise FileError("文件实际大小与消息声明不符，未导入")
        if checksum is not None and hashlib.md5(plain).hexdigest() != checksum.lower():
            raise FileError("文件完整性校验失败，未导入")
        return plain

    def download_image(self, item):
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
            raise FileError("图片大小无效或超过 8 MiB 上限")
        data = self.fetch(media, key)
        if not (data.startswith(b"\x89PNG\r\n\x1a\n") or data.startswith(b"\xff\xd8\xff")
                or data.startswith((b"GIF87a", b"GIF89a"))
                or (data.startswith(b"RIFF") and data[8:12] == b"WEBP")):
            raise FileError("图片原件格式无法识别，请发送 JPEG、PNG、WebP 或 GIF 图片")
        return data

    def download_audio(self, item):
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
        data = self.fetch(media, key)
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

    def download_video(self, item):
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
            raise FileError("视频大小无效或超过 14 MiB 上限")
        if "max_bytes" in inspect.signature(self.fetch).parameters:
            data = self.fetch(media, key, max_bytes=MAX_VIDEO_BYTES)
        else:
            data = self.fetch(media, key)
        supported = (
            (len(data) >= 12 and data[4:8] == b"ftyp")
            or data.startswith(b"\x1a\x45\xdf\xa3")
            or (len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"AVI ")
            or data.startswith(b"FLV\x01")
        )
        if not supported:
            raise FileError("视频格式无法识别，请发送 MP4、MOV 或 WebM 视频")
        return data

    def fetch(self, media, key, *, max_bytes=MAX_FILE_BYTES):
        max_cipher = max_bytes + 16
        limit_mib = max(1, max_bytes // (1024 * 1024))
        url = media_url(media)
        if key is not None:
            try:
                from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
                from cryptography.hazmat.primitives import padding
            except ImportError:
                raise FileError("服务尚未安装文件解密依赖 cryptography，请管理员安装后重新发送") from None
        request = urllib.request.Request(url, headers={"Accept-Encoding": "identity"}, method="GET")
        deadline = time.monotonic() + 60
        try:
            with self.opener.open(request, timeout=15) as response:
                if response.status != 200:
                    raise FileError("文件下载未返回成功状态")
                length = response.headers.get("Content-Length")
                if length is not None:
                    if not re.fullmatch(r"[0-9]{1,16}", length) or int(length) > max_cipher:
                        raise FileError(f"文件下载大小无效或超过 {limit_mib} MiB 上限")
                chunks, size = [], 0
                while True:
                    if time.monotonic() > deadline:
                        raise FileError("文件下载超时，将稍后重试", retryable=True)
                    chunk = response.read(min(65536, max_cipher + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > max_cipher:
                        raise FileError(f"文件下载超过 {limit_mib} MiB 上限")
                encrypted = b"".join(chunks)
        except urllib.error.HTTPError as exc:
            raise FileError("文件下载失败（HTTP %d）" % exc.code,
                            retryable=exc.code >= 500 or exc.code in (408, 429)) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise FileError("文件下载网络失败，将稍后重试", retryable=True) from None
        if key is None:
            if len(encrypted) > max_bytes:
                raise FileError(f"文件超过 {limit_mib} MiB 上限")
            return encrypted
        if not encrypted or len(encrypted) % 16:
            raise FileError("文件密文不完整，未导入")
        try:
            decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
            padded = decryptor.update(encrypted) + decryptor.finalize()
            unpadder = padding.PKCS7(128).unpadder()
            plain = unpadder.update(padded) + unpadder.finalize()
        except ValueError:
            raise FileError("文件解密或填充校验失败，未导入") from None
        if len(plain) > max_bytes:
            raise FileError(f"文件超过 {limit_mib} MiB 上限")
        return plain


class FileCache:
    """Private retry bytes, addressed only by a hash of our stable request ID."""
    def __init__(self, state_dir):
        self.directory = Path(state_dir) / "attachments"

    def path(self, request_id):
        if self.directory.is_symlink():
            raise FileError("文件缓存目录无效")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        path = self.directory / (hashlib.sha256(request_id.encode()).hexdigest() + ".bin")
        if path.is_symlink():
            raise FileError("文件缓存路径无效")
        return path

    def read(self, request_id, *, max_bytes=MAX_FILE_BYTES):
        path = self.path(request_id)
        if not path.exists():
            return None
        with path.open("rb") as stream:
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            limit_mib = max(1, max_bytes // (1024 * 1024))
            raise FileError(f"文件缓存超过 {limit_mib} MiB 上限")
        return raw

    def write(self, request_id, data, *, max_bytes=MAX_FILE_BYTES):
        if len(data) > max_bytes:
            limit_mib = max(1, max_bytes // (1024 * 1024))
            raise FileError(f"文件超过 {limit_mib} MiB 上限")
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

    def remove(self, request_id):
        path = self.path(request_id)
        if path.exists():
            path.unlink()
