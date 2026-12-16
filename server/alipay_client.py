#!/usr/bin/env python3
"""Alipay Open Platform (RSA2 Face-to-Face QR) & manual QR client.

Security & protocol invariants:
- Uses ONLY Python 3.10+ stdlib + pinned `cryptography` + `server/net_security.py` (ZERO new pip deps).
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Only accepts deployment-level mode enum (`alipay_prod`, `alipay_sandbox`, `manual_qr`);
  outbound Alipay endpoints are strictly pinned to the two official HTTPS hosts on port 443
  with fixed `/gateway.do` path via `net_security.resolve_and_validate_target` + `pinned_request`.
- Money parsing uses strict bounded `Decimal` strings -> exact integer CNY fen (cents); NEVER `float`.
- Signs outbound requests with RSA2 (RSASSA-PKCS1-v1_5 + SHA-256).
- Verifies RSA2 signatures on BOTH async `POST /pay/alipay/notify` callbacks (excluding `sign` and
  `sign_type`, rejecting duplicate keys & oversize bodies) AND synchronous `precreate`/`query`
  responses against the exact raw UTF-8 JSON node substring per Alipay Open Platform specification.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit
from zoneinfo import ZoneInfo

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.net_security import OutboundNetworkError, pinned_request, resolve_and_validate_target

SHANGHAI_TZ = ZoneInfo('Asia/Shanghai')

VALID_PAYMENT_MODES = frozenset({'alipay_prod', 'alipay_sandbox', 'manual_qr'})
MODE_TO_PROVIDER_ENV = {
    'alipay_prod': 'prod',
    'alipay_sandbox': 'sandbox',
    'manual_qr': 'manual',
}
ALIPAY_GATEWAY_ENDPOINTS = {
    'alipay_prod': 'https://openapi.alipay.com/gateway.do',
    'alipay_sandbox': 'https://openapi-sandbox.dl.gateway.alipaydev.com/gateway.do',
}

MAX_ORDER_CENTS = 99_999_999_99  # 99,999,999.99 CNY upper bound
MAX_NOTIFY_BODY_BYTES = 64 * 1024
MAX_NOTIFY_FIELDS = 100
MAX_ALIPAY_RESPONSE_BYTES = 128 * 1024
MAX_QR_PAYLOAD_UTF8_BYTES = 362
MAX_MANUAL_QR_PNG_BYTES = 128 * 1024
MIN_RSA_KEY_BITS = 2048
DEFAULT_ALIPAY_TIMEOUT = 15.0

CNY_DECIMAL_RE = re.compile(r'^(?:0|[1-9][0-9]{0,7})(?:\.[0-9]{1,2})?$')
ALIPAY_APP_ID_RE = re.compile(r'^[0-9]{8,32}$')
ALIPAY_SELLER_ID_RE = re.compile(r'^[0-9]{8,32}$')
DOMAIN_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
DISALLOWED_DOMAIN_SUFFIXES = ('.local', '.localhost', '.internal', '.invalid', '.example')
ORDER_ID_RE = re.compile(r'^[A-Za-z0-9_-]{8,64}$')
TRADE_NO_RE = re.compile(r'^[A-Za-z0-9._:/-]{4,64}$')
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'


class AlipayError(RuntimeError):
    """Base error for Alipay configuration, protocol, or transport failures."""


class AlipaySignatureError(AlipayError):
    """Raised when RSA2 signature verification fails."""


class AlipayProtocolError(AlipayError):
    """Raised when Alipay response or callback violates strict protocol rules."""


def validate_payment_mode(mode: str) -> str:
    cleaned = str(mode or '').strip().lower()
    if cleaned not in VALID_PAYMENT_MODES:
        raise AlipayError(f'无效的支付模式：{mode!r}（仅支持 alipay_prod / alipay_sandbox / manual_qr）')
    return cleaned


def mode_to_provider_env(mode: str) -> str:
    return MODE_TO_PROVIDER_ENV[validate_payment_mode(mode)]


def validate_public_domain(domain: str) -> str:
    cleaned = str(domain or '').strip().lower().rstrip('.')
    if not cleaned or not DOMAIN_RE.fullmatch(cleaned) or any(cleaned.endswith(s) for s in DISALLOWED_DOMAIN_SUFFIXES):
        raise AlipayError(f'公网域名无效：{domain!r}')
    return cleaned


def parse_cny_to_cents(value: str | int | Decimal) -> int:
    """Parse exact CNY yuan string/int/Decimal into integer fen (cents). Rejects float and out-of-range."""
    if isinstance(value, bool) or isinstance(value, float):
        raise AlipayProtocolError('金额不允许使用浮点数或布尔值，请提供精确十进制字符串或整数分')
    if isinstance(value, int):
        if value < 0 or value * 100 > MAX_ORDER_CENTS:
            raise AlipayProtocolError(f'金额超出允许范围：{value}')
        return value * 100
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise AlipayProtocolError('金额必须为有限十进制数')
        text = format(value, 'f')
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise AlipayProtocolError(f'金额类型无效：{type(value).__name__}')
    if not CNY_DECIMAL_RE.fullmatch(text):
        raise AlipayProtocolError(f'人民币金额格式无效（需非负且最多两位小数）：{text!r}')
    try:
        dec = Decimal(text)
    except InvalidOperation as exc:
        raise AlipayProtocolError(f'人民币金额解析失败：{text!r}') from exc
    cents = int((dec * 100).to_integral_exact())
    if cents < 0 or cents > MAX_ORDER_CENTS:
        raise AlipayProtocolError(f'金额超出允许范围：{text!r}')
    return cents


def cents_to_cny_str(cents: int) -> str:
    if type(cents) is not int or cents < 0 or cents > MAX_ORDER_CENTS:
        raise AlipayProtocolError(f'无效金额（分）：{cents!r}')
    return f'{cents // 100}.{cents % 100:02d}'


def cents_to_microcredits(cents: int) -> int:
    if type(cents) is not int or cents < 0 or cents > MAX_ORDER_CENTS:
        raise AlipayProtocolError(f'无效金额（分）：{cents!r}')
    return cents * 10_000


def _validate_rsa_private_key_pem(pem_text: str) -> rsa.RSAPrivateKey:
    if not isinstance(pem_text, str) or not pem_text.strip() or len(pem_text) > 16384:
        raise AlipayError('支付宝应用私钥 PEM 无效或过长')
    try:
        key = serialization.load_pem_private_key(pem_text.strip().encode('utf-8'), password=None)
    except Exception as exc:
        raise AlipayError(f'无法解析支付宝应用私钥 PEM：{exc}') from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise AlipayError('支付宝应用私钥必须为 RSA 私钥')
    if key.key_size < MIN_RSA_KEY_BITS:
        raise AlipayError(f'支付宝 RSA 私钥长度不得低于 {MIN_RSA_KEY_BITS} 位（当前 {key.key_size} 位）')
    return key


def _validate_rsa_public_key_pem(pem_text: str) -> rsa.RSAPublicKey:
    if not isinstance(pem_text, str) or not pem_text.strip() or len(pem_text) > 16384:
        raise AlipayError('支付宝平台公钥 PEM 无效或过长')
    try:
        key = serialization.load_pem_public_key(pem_text.strip().encode('utf-8'))
    except Exception as exc:
        raise AlipayError(f'无法解析支付宝平台公钥 PEM：{exc}') from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise AlipayError('支付宝平台公钥必须为 RSA 公钥')
    if key.key_size < MIN_RSA_KEY_BITS:
        raise AlipayError(f'支付宝 RSA 公钥长度不得低于 {MIN_RSA_KEY_BITS} 位（当前 {key.key_size} 位）')
    return key


def is_official_alipay_qr_url(payload: str) -> bool:
    """Return True ONLY for canonical https://qr.alipay.com/... official Alipay QR URLs."""
    if not isinstance(payload, str):
        return False
    cleaned = payload.strip()
    if not cleaned or len(cleaned) > MAX_QR_PAYLOAD_UTF8_BYTES or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in cleaned):
        return False
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return False
    return (
        parsed.scheme == 'https'
        and parsed.netloc.lower() == 'qr.alipay.com'
        and bool(parsed.path and parsed.path != '/')
    )


def validate_qr_payload(payload: str, *, label: str = '二维码内容') -> str:
    if not isinstance(payload, str):
        raise AlipayError(f'{label}必须为字符串')
    cleaned = payload.strip()
    if not cleaned:
        raise AlipayError(f'{label}不能为空')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise AlipayError(f'{label}不能包含控制字符')
    raw = cleaned.encode('utf-8')
    if len(raw) > MAX_QR_PAYLOAD_UTF8_BYTES:
        raise AlipayError(f'{label}超出二维码容量上限（{len(raw)} > {MAX_QR_PAYLOAD_UTF8_BYTES} UTF-8 字节）')
    return cleaned


def validate_manual_qr_png_b64(png_b64: str) -> str:
    if not isinstance(png_b64, str) or not png_b64.strip():
        raise AlipayError('个人收款码 PNG base64 不能为空')
    cleaned = ''.join(png_b64.split())
    if len(cleaned) > (MAX_MANUAL_QR_PNG_BYTES * 4 // 3) + 16:
        raise AlipayError('个人收款码 PNG 超出 128 KiB 上限')
    try:
        raw = base64.b64decode(cleaned.encode('ascii'), validate=True)
    except Exception as exc:
        raise AlipayError(f'个人收款码 PNG base64 格式无效：{exc}') from exc
    if len(raw) < 24 or len(raw) > MAX_MANUAL_QR_PNG_BYTES or not raw.startswith(PNG_MAGIC):
        raise AlipayError('个人收款码文件不是有效的 PNG 图片或超出 128 KiB 限制')
    return base64.b64encode(raw).decode('ascii')


def _atomic_write_private(path: Path, text: str, *, mode: int = 0o600) -> None:
    if os.path.lexists(path) and path.is_symlink():
        raise AlipayError(f'拒绝写入符号链接：{path}')
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    os.chmod(parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}-', dir=str(parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text.encode('utf-8'))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _read_private_json(path: Path, *, max_bytes: int = 256 * 1024, label: str = 'alipay.json') -> dict[str, Any]:
    if path.is_symlink():
        raise AlipayError(f'{label}不能是符号链接：{path}')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError as exc:
        raise AlipayError(f'缺少{label}：{path}') from exc
    except OSError as exc:
        raise AlipayError(f'无法读取{label}：{exc}') from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1:
            raise AlipayError(f'{label}必须为独立普通文件且权限为 0600：{path}')
        if st.st_size > max_bytes:
            raise AlipayError(f'{label}超出大小限制')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            raw = stream.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        raise AlipayError(f'{label}超出大小限制')
    try:
        doc = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AlipayError(f'{label} JSON 格式无效：{exc}') from exc
    if not isinstance(doc, dict):
        raise AlipayError(f'{label}必须为 JSON 对象')
    return doc


def validate_alipay_config_doc(doc: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(doc, dict) or doc.get('version') != 1:
        raise AlipayError('alipay.json 版本或结构无效')
    mode = validate_payment_mode(doc.get('mode', ''))
    domain = validate_public_domain(doc.get('public_domain', ''))
    app_id = str(doc.get('app_id') or '').strip()
    seller_id = str(doc.get('seller_id') or '').strip()
    priv_pem = str(doc.get('app_private_key_pem') or '').strip()
    pub_pem = str(doc.get('alipay_public_key_pem') or '').strip()
    manual_qr_payload = str(doc.get('manual_qr_payload') or '').strip()
    manual_qr_png_b64 = str(doc.get('manual_qr_png_b64') or '').strip()
    manual_payee_name = str(doc.get('manual_payee_name') or '').strip()[:80]
    manual_notice = str(
        doc.get('manual_notice')
        or '使用支付宝扫码付款并在转账备注填写订单号，管理员确认到账后将自动开通或即时入账。'
    ).strip()[:300]
    wap_enabled_raw = doc.get('wap_enabled', False)
    if type(wap_enabled_raw) is not bool:
        raise AlipayError('wap_enabled 必须为布尔值')
    wap_enabled = bool(wap_enabled_raw and mode in ('alipay_prod', 'alipay_sandbox'))
    if any(ord(c) < 32 or ord(c) == 127 for c in manual_payee_name + manual_notice):
        raise AlipayError('收款提示文案不能包含控制字符')

    if mode in ('alipay_prod', 'alipay_sandbox'):
        if not ALIPAY_APP_ID_RE.fullmatch(app_id):
            raise AlipayError('官方支付宝模式必须提供有效的数字 AppID（8–32 位）')
        if seller_id and not ALIPAY_SELLER_ID_RE.fullmatch(seller_id):
            raise AlipayError('seller_id 必须为 8–32 位数字')
        _validate_rsa_private_key_pem(priv_pem)
        _validate_rsa_public_key_pem(pub_pem)
    else:
        if manual_qr_payload:
            manual_qr_payload = validate_qr_payload(manual_qr_payload, label='个人支付宝收款码链接')
        if manual_qr_png_b64:
            manual_qr_png_b64 = validate_manual_qr_png_b64(manual_qr_png_b64)
        if not manual_qr_payload and not manual_qr_png_b64:
            raise AlipayError('manual_qr 模式必须提供 --manual-qr-payload 或 --manual-qr-png')

    return {
        'version': 1,
        'mode': mode,
        'provider_env': mode_to_provider_env(mode),
        'public_domain': domain,
        'notify_url': f'https://{domain}/pay/alipay/notify',
        'gateway_url': ALIPAY_GATEWAY_ENDPOINTS.get(mode, ''),
        'app_id': app_id,
        'seller_id': seller_id,
        'app_private_key_pem': priv_pem,
        'alipay_public_key_pem': pub_pem,
        'manual_qr_payload': manual_qr_payload,
        'manual_qr_png_b64': manual_qr_png_b64,
        'manual_payee_name': manual_payee_name,
        'manual_notice': manual_notice,
        'wap_enabled': wap_enabled,
        'updated_at': str(doc.get('updated_at') or ''),
    }


def sanitize_alipay_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return non-secret summary safe for CLI/operator display (NEVER includes PEM keys)."""
    return {
        'mode': cfg['mode'],
        'provider_env': cfg['provider_env'],
        'public_domain': cfg['public_domain'],
        'notify_url': cfg['notify_url'],
        'gateway_url': cfg['gateway_url'],
        'app_id': cfg['app_id'],
        'seller_id': cfg['seller_id'],
        'has_app_private_key': bool(cfg.get('app_private_key_pem')),
        'has_alipay_public_key': bool(cfg.get('alipay_public_key_pem')),
        'has_manual_qr_payload': bool(cfg.get('manual_qr_payload')),
        'has_manual_qr_png': bool(cfg.get('manual_qr_png_b64')),
        'manual_payee_name': cfg.get('manual_payee_name', ''),
        'manual_notice': cfg.get('manual_notice', ''),
        'wap_enabled': bool(cfg.get('wap_enabled', False)),
        'updated_at': cfg.get('updated_at', ''),
    }


def save_alipay_config(
    billing_dir: Path,
    *,
    mode: str,
    public_domain: str,
    app_id: str = '',
    seller_id: str = '',
    app_private_key_pem: str = '',
    alipay_public_key_pem: str = '',
    manual_qr_payload: str = '',
    manual_qr_png_b64: str = '',
    manual_payee_name: str = '',
    manual_notice: str = '',
    wap_enabled: bool = False,
) -> dict[str, Any]:
    bdir = Path(billing_dir).expanduser().resolve()
    now_s = datetime.now(timezone.utc).isoformat(timespec='seconds')
    raw_doc = {
        'version': 1,
        'mode': mode,
        'public_domain': public_domain,
        'app_id': app_id,
        'seller_id': seller_id,
        'app_private_key_pem': app_private_key_pem,
        'alipay_public_key_pem': alipay_public_key_pem,
        'manual_qr_payload': manual_qr_payload,
        'manual_qr_png_b64': manual_qr_png_b64,
        'manual_payee_name': manual_payee_name,
        'manual_notice': manual_notice,
        'wap_enabled': bool(wap_enabled),
        'updated_at': now_s,
    }
    validated = validate_alipay_config_doc(raw_doc)
    stored = {
        'version': 1,
        'mode': validated['mode'],
        'public_domain': validated['public_domain'],
        'app_id': validated['app_id'],
        'seller_id': validated['seller_id'],
        'app_private_key_pem': validated['app_private_key_pem'],
        'alipay_public_key_pem': validated['alipay_public_key_pem'],
        'manual_qr_payload': validated['manual_qr_payload'],
        'manual_qr_png_b64': validated['manual_qr_png_b64'],
        'manual_payee_name': validated['manual_payee_name'],
        'manual_notice': validated['manual_notice'],
        'wap_enabled': bool(validated['wap_enabled']),
        'updated_at': now_s,
    }
    _atomic_write_private(bdir / 'alipay.json', json.dumps(stored, ensure_ascii=False, indent=2) + '\n', mode=0o600)
    return sanitize_alipay_config(validated)


def load_alipay_config(billing_dir: Path) -> dict[str, Any]:
    bdir = Path(billing_dir).expanduser().resolve()
    doc = _read_private_json(bdir / 'alipay.json', label='alipay.json')
    return validate_alipay_config_doc(doc)


def build_sign_content(params: dict[str, Any], *, exclude_sign_type: bool) -> str:
    """Build canonical Alipay signing string (sorted by ASCII key, excluding empty values & `sign`)."""
    excluded = {'sign', 'sign_type'} if exclude_sign_type else {'sign'}
    items: list[tuple[str, str]] = []
    for k, v in params.items():
        if k in excluded or v is None or v == '':
            continue
        items.append((str(k), str(v)))
    items.sort(key=lambda pair: pair[0])
    return '&'.join(f'{k}={v}' for k, v in items)


def rsa2_sign(content: str, private_key_pem: str) -> str:
    key = _validate_rsa_private_key_pem(private_key_pem)
    sig = key.sign(content.encode('utf-8'), padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode('ascii')


def rsa2_verify(content: str, sign_b64: str, public_key_pem: str) -> bool:
    if not isinstance(content, str) or not isinstance(sign_b64, str) or not sign_b64:
        return False
    if any(ch.isspace() for ch in sign_b64):
        return False
    try:
        sig = base64.b64decode(sign_b64.encode('ascii'), validate=True)
    except Exception:
        return False
    key = _validate_rsa_public_key_pem(public_key_pem)
    try:
        key.verify(sig, content.encode('utf-8'), padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos] in ' \t\r\n':
        pos += 1
    return pos


def extract_raw_json_response_node(raw_text: str, node_key: str) -> tuple[str, dict[str, Any], str]:
    """Decode the complete envelope while retaining the exact signed value span."""
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise AlipayProtocolError('支付宝响应包含重复字段')
            result[key] = value
        return result

    def invalid_constant(value):
        raise AlipayProtocolError('支付宝响应包含非法 JSON 数值')

    decoder = json.JSONDecoder(object_pairs_hook=unique_keys, parse_constant=invalid_constant)
    if not isinstance(raw_text, str):
        raise AlipayProtocolError('支付宝响应必须为 JSON 对象')
    pos = _skip_ws(raw_text, 0)
    if raw_text[pos:pos + 1] != '{':
        raise AlipayProtocolError('支付宝响应必须为 JSON 对象')
    pos += 1
    fields = {}
    raw_node = ''
    try:
        while True:
            key, pos = decoder.raw_decode(raw_text, _skip_ws(raw_text, pos))
            pos = _skip_ws(raw_text, pos)
            if not isinstance(key, str) or key in fields or raw_text[pos:pos + 1] != ':':
                raise AlipayProtocolError('支付宝响应包含重复字段或无效键')
            start = _skip_ws(raw_text, pos + 1)
            fields[key], pos = decoder.raw_decode(raw_text, start)
            if key == node_key:
                raw_node = raw_text[start:pos]
            pos = _skip_ws(raw_text, pos)
            if raw_text[pos:pos + 1] == '}':
                break
            if raw_text[pos:pos + 1] != ',':
                raise AlipayProtocolError('支付宝响应 JSON 语法无效')
            pos += 1
    except (ValueError, RecursionError) as exc:
        raise AlipayProtocolError('支付宝响应 JSON 语法无效') from exc
    if _skip_ws(raw_text, pos + 1) != len(raw_text):
        raise AlipayProtocolError('支付宝响应末尾存在非法字符')
    node = fields.get(node_key)
    if not isinstance(node, dict) or not node:
        raise AlipayProtocolError('支付宝响应缺少有效业务节点')
    sign = fields.get('sign')
    if not isinstance(sign, str) or not sign:
        raise AlipaySignatureError('支付宝响应缺少 RSA2 签名')
    return raw_node, node, sign


def verify_sync_response(raw_body: bytes, node_key: str, alipay_public_key_pem: str) -> dict[str, Any]:
    """Verify RSA2 signature on synchronous Alipay gateway response BEFORE trusting any field."""
    try:
        raw_text = raw_body.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise AlipayProtocolError('支付宝响应不是有效 UTF-8 编码') from exc
    raw_node, parsed_node, sign_str = extract_raw_json_response_node(raw_text, node_key)
    ok = rsa2_verify(raw_node, sign_str, alipay_public_key_pem)
    if not ok and '\\/' in raw_node:
        # Per official Alipay SDK, gateway may escape `/` as `\/` in raw body while signing unescaped `/`.
        normalized = re.sub(r'(?<!\\)((?:\\\\)*)\\/', r'\1/', raw_node)
        ok = rsa2_verify(normalized, sign_str, alipay_public_key_pem)
    if not ok:
        raise AlipaySignatureError(f'支付宝同步响应 {node_key} RSA2 验签失败')
    return parsed_node


def parse_and_verify_notify(raw_body: bytes, cfg: dict[str, Any]) -> dict[str, Any]:
    """Strictly parse bounded form-urlencoded Alipay async notify and verify RSA2 + merchant binding."""
    mode = validate_payment_mode(cfg.get('mode', ''))
    if mode not in ('alipay_prod', 'alipay_sandbox'):
        raise AlipayProtocolError('当前支付模式不支持官方支付宝异步通知')
    if not isinstance(raw_body, (bytes, bytearray)) or not raw_body:
        raise AlipayProtocolError('支付宝异步通知请求体为空')
    if len(raw_body) > MAX_NOTIFY_BODY_BYTES:
        raise AlipayProtocolError('支付宝异步通知请求体超出 64 KiB 上限')
    try:
        body_text = bytes(raw_body).decode('utf-8')
    except UnicodeDecodeError as exc:
        raise AlipayProtocolError('支付宝异步通知请求体不是有效 UTF-8') from exc
    if any(ch in body_text for ch in ('\x00', '\r', '\n')):
        raise AlipayProtocolError('支付宝异步通知请求体包含非法控制字符')

    try:
        pairs = parse_qsl(body_text, keep_blank_values=True, strict_parsing=True,
                          errors='strict', max_num_fields=MAX_NOTIFY_FIELDS)
    except ValueError as exc:
        raise AlipayProtocolError('支付宝异步通知表单编码或字段无效') from exc
    if not pairs or len(pairs) > MAX_NOTIFY_FIELDS:
        raise AlipayProtocolError('支付宝异步通知字段为空或超出数量上限')
    params: dict[str, str] = {}
    for k, v in pairs:
        if not k or any(ord(ch) < 32 or ord(ch) == 127 for ch in k) or any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise AlipayProtocolError('支付宝异步通知包含空字段名或控制字符')
        if k in params:
            raise AlipayProtocolError(f'支付宝异步通知包含重复字段：{k}')
        params[k] = v

    sign_type = params.get('sign_type', '')
    sign_val = params.get('sign', '')
    if sign_type != 'RSA2':
        raise AlipaySignatureError(f'支付宝异步通知 sign_type 必须为 RSA2（实际：{sign_type!r}）')
    if not sign_val:
        raise AlipaySignatureError('支付宝异步通知缺少 sign')

    sign_content = build_sign_content(params, exclude_sign_type=True)
    if not rsa2_verify(sign_content, sign_val, cfg['alipay_public_key_pem']):
        raise AlipaySignatureError('支付宝异步通知 RSA2 验签失败')

    notify_app_id = params.get('app_id', '')
    if notify_app_id != cfg['app_id']:
        raise AlipayProtocolError('支付宝异步通知 app_id 与商户配置不匹配')
    expected_seller = cfg.get('seller_id') or ''
    if expected_seller:
        notify_seller = params.get('seller_id', '')
        if notify_seller != expected_seller:
            raise AlipayProtocolError('支付宝异步通知 seller_id 与商户配置不匹配')

    out_trade_no = params.get('out_trade_no', '').strip()
    trade_no = params.get('trade_no', '').strip()
    trade_status = params.get('trade_status', '').strip()
    if not ORDER_ID_RE.fullmatch(out_trade_no):
        raise AlipayProtocolError('支付宝异步通知 out_trade_no 格式无效')
    if not TRADE_NO_RE.fullmatch(trade_no):
        raise AlipayProtocolError('支付宝异步通知 trade_no 格式无效')
    if not trade_status or not trade_status.isascii() or len(trade_status) > 40:
        raise AlipayProtocolError('支付宝异步通知 trade_status 无效')
    amount_cents = parse_cny_to_cents(params.get('total_amount', ''))

    return {
        'mode': mode,
        'provider_env': cfg['provider_env'],
        'out_trade_no': out_trade_no,
        'trade_no': trade_no,
        'trade_status': trade_status,
        'amount_cents': amount_cents,
        'is_paid': trade_status in ('TRADE_SUCCESS', 'TRADE_FINISHED'),
        'notify_id': params.get('notify_id', ''),
        'gmt_payment': params.get('gmt_payment', ''),
    }


TransportFn = Callable[[str, bytes, dict[str, str], float], tuple[int, bytes]]


class AlipayClient:
    """Strict RSA2 client for Alipay Face-to-Face precreate & active trade query."""

    def __init__(
        self,
        cfg: dict[str, Any],
        *,
        timeout: float = DEFAULT_ALIPAY_TIMEOUT,
        transport: TransportFn | None = None,
        clock: Callable[[], datetime] | None = None,
    ):
        self.cfg = validate_alipay_config_doc(cfg)
        if self.cfg['mode'] not in ('alipay_prod', 'alipay_sandbox'):
            raise AlipayError('AlipayClient 仅支持 alipay_prod 或 alipay_sandbox 模式')
        self.timeout = float(timeout)
        self.transport = transport
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def _call_gateway(self, method: str, biz_content: dict[str, Any], *, include_notify_url: bool = False) -> dict[str, Any]:
        gateway_url = ALIPAY_GATEWAY_ENDPOINTS[self.cfg['mode']]
        now_cn = self.clock().astimezone(SHANGHAI_TZ)
        params: dict[str, str] = {
            'app_id': self.cfg['app_id'],
            'method': method,
            'format': 'JSON',
            'charset': 'utf-8',
            'sign_type': 'RSA2',
            'timestamp': now_cn.strftime('%Y-%m-%d %H:%M:%S'),
            'version': '1.0',
            'biz_content': json.dumps(biz_content, ensure_ascii=False, separators=(',', ':')),
        }
        if include_notify_url:
            params['notify_url'] = self.cfg['notify_url']
        sign_content = build_sign_content(params, exclude_sign_type=False)
        params['sign'] = rsa2_sign(sign_content, self.cfg['app_private_key_pem'])

        encoded = urlencode(params, encoding='utf-8').encode('utf-8')
        headers = {'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8'}
        if self.transport is not None:
            status, body = self.transport(gateway_url, encoded, headers, self.timeout)
        else:
            try:
                target = resolve_and_validate_target(
                    gateway_url,
                    allow_loopback_http=False,
                    label='支付宝开放平台网关',
                )
                status, _, body = pinned_request(
                    target,
                    'POST',
                    body=encoded,
                    headers=headers,
                    timeout=self.timeout,
                    max_response_bytes=MAX_ALIPAY_RESPONSE_BYTES,
                    read_body_for_status=200,
                )
            except (OutboundNetworkError, OSError, TimeoutError, OverflowError) as exc:
                raise AlipayError(f'请求支付宝开放平台失败：{exc}') from exc
        if status != 200:
            raise AlipayProtocolError(f'支付宝网关返回非 200 状态：HTTP {status}')
        node_key = method.replace('.', '_') + '_response'
        return verify_sync_response(body, node_key, self.cfg['alipay_public_key_pem'])

    def precreate(
        self,
        *,
        out_trade_no: str,
        amount_cents: int,
        subject: str,
        expires_at: datetime | None = None,
        timeout_express: str = '15m',
    ) -> dict[str, Any]:
        if not ORDER_ID_RE.fullmatch(out_trade_no):
            raise AlipayProtocolError(f'out_trade_no 格式无效：{out_trade_no!r}')
        if type(amount_cents) is not int or amount_cents <= 0 or amount_cents > MAX_ORDER_CENTS:
            raise AlipayProtocolError('下单金额必须为正整数分')
        subj = str(subject or '').strip()[:120]
        if not subj or any(ord(c) < 32 or ord(c) == 127 for c in subj):
            raise AlipayProtocolError('商品标题无效')
        biz: dict[str, Any] = {
            'out_trade_no': out_trade_no,
            'total_amount': cents_to_cny_str(amount_cents),
            'subject': subj,
            'timeout_express': timeout_express,
        }
        if expires_at is not None:
            biz['time_expire'] = expires_at.astimezone(SHANGHAI_TZ).strftime('%Y-%m-%d %H:%M:%S')
        node = self._call_gateway('alipay.trade.precreate', biz, include_notify_url=True)
        code = str(node.get('code') or '')
        if code != '10000':
            sub_code = str(node.get('sub_code') or '')
            sub_msg = str(node.get('sub_msg') or node.get('msg') or '未知错误')
            raise AlipayProtocolError(f'支付宝预下单失败（{code}/{sub_code}）：{sub_msg[:120]}')
        resp_order = str(node.get('out_trade_no') or '')
        if resp_order != out_trade_no:
            raise AlipayProtocolError('支付宝预下单响应 out_trade_no 与请求不一致')
        qr_code = validate_qr_payload(str(node.get('qr_code') or ''), label='支付宝付款二维码链接')
        if not (qr_code.startswith('https://') or qr_code.startswith('http://')):
            raise AlipayProtocolError('支付宝返回的 qr_code 不是有效的 URL')
        return {
            'out_trade_no': out_trade_no,
            'qr_code': qr_code,
        }

    def build_wap_pay_params(
        self,
        *,
        out_trade_no: str,
        amount_cents: int,
        subject: str,
        expires_at: datetime | None = None,
        timeout_express: str = '15m',
    ) -> dict[str, Any]:
        """Build RSA2-signed official Alipay mobile WAP pay (`alipay.trade.wap.pay`) form fields."""
        if not self.cfg.get('wap_enabled'):
            raise AlipayError('当前未启用官方支付宝手机网站支付（wap_enabled=false）')
        if not ORDER_ID_RE.fullmatch(out_trade_no):
            raise AlipayProtocolError(f'out_trade_no 格式无效：{out_trade_no!r}')
        if type(amount_cents) is not int or amount_cents <= 0 or amount_cents > MAX_ORDER_CENTS:
            raise AlipayProtocolError('下单金额必须为正整数分')
        subj = str(subject or '').strip()[:120]
        if not subj or any(ord(c) < 32 or ord(c) == 127 for c in subj):
            raise AlipayProtocolError('商品标题无效')
        gateway_url = ALIPAY_GATEWAY_ENDPOINTS[self.cfg['mode']]
        now_cn = self.clock().astimezone(SHANGHAI_TZ)
        return_url = f'https://{self.cfg["public_domain"]}/pay'
        biz: dict[str, Any] = {
            'out_trade_no': out_trade_no,
            'total_amount': cents_to_cny_str(amount_cents),
            'subject': subj,
            'product_code': 'QUICK_WAP_WAY',
            'timeout_express': timeout_express,
        }
        if expires_at is not None:
            biz['time_expire'] = expires_at.astimezone(SHANGHAI_TZ).strftime('%Y-%m-%d %H:%M:%S')
        params: dict[str, str] = {
            'app_id': self.cfg['app_id'],
            'method': 'alipay.trade.wap.pay',
            'format': 'JSON',
            'charset': 'utf-8',
            'sign_type': 'RSA2',
            'timestamp': now_cn.strftime('%Y-%m-%d %H:%M:%S'),
            'version': '1.0',
            'notify_url': self.cfg['notify_url'],
            'return_url': return_url,
            'biz_content': json.dumps(biz, ensure_ascii=False, separators=(',', ':')),
        }
        sign_content = build_sign_content(params, exclude_sign_type=False)
        params['sign'] = rsa2_sign(sign_content, self.cfg['app_private_key_pem'])
        return {
            'gateway_url': gateway_url,
            'out_trade_no': out_trade_no,
            'return_url': return_url,
            'params': params,
        }

    def query(self, out_trade_no: str) -> dict[str, Any]:
        if not ORDER_ID_RE.fullmatch(out_trade_no):
            raise AlipayProtocolError(f'out_trade_no 格式无效：{out_trade_no!r}')
        node = self._call_gateway('alipay.trade.query', {'out_trade_no': out_trade_no}, include_notify_url=False)
        code = str(node.get('code') or '')
        sub_code = str(node.get('sub_code') or '')
        if code == '40004' and sub_code == 'ACQ.TRADE_NOT_EXIST':
            return {
                'found': False,
                'out_trade_no': out_trade_no,
                'trade_status': 'NOT_FOUND',
                'is_paid': False,
            }
        if code != '10000':
            sub_msg = str(node.get('sub_msg') or node.get('msg') or '未知错误')
            raise AlipayProtocolError(f'支付宝查单失败（{code}/{sub_code}）：{sub_msg[:120]}')
        resp_order = str(node.get('out_trade_no') or '')
        if resp_order != out_trade_no:
            raise AlipayProtocolError('支付宝查单响应 out_trade_no 与请求不一致')
        trade_status = str(node.get('trade_status') or '').strip()
        trade_no = str(node.get('trade_no') or '').strip()
        if trade_status in ('TRADE_SUCCESS', 'TRADE_FINISHED') and not TRADE_NO_RE.fullmatch(trade_no):
            raise AlipayProtocolError('支付宝查单已支付响应缺少有效 trade_no')
        if self.cfg['seller_id'] and 'seller_id' in node and node['seller_id'] != self.cfg['seller_id']:
            raise AlipayProtocolError('支付宝查单响应 seller_id 与商户配置不匹配')
        is_paid = trade_status in ('TRADE_SUCCESS', 'TRADE_FINISHED')
        amount_cents = parse_cny_to_cents(node['total_amount']) if 'total_amount' in node else 0
        if is_paid and amount_cents <= 0:
            raise AlipayProtocolError('支付宝已支付查单响应缺少有效的实收金额')
        return {
            'found': True,
            'mode': self.cfg['mode'],
            'provider_env': self.cfg['provider_env'],
            'out_trade_no': out_trade_no,
            'trade_no': trade_no,
            'trade_status': trade_status,
            'amount_cents': amount_cents,
            'is_paid': is_paid,
            'send_pay_date': str(node.get('send_pay_date') or ''),
        }
