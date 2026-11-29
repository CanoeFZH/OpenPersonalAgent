"""Shared SSRF-safe URL validation and DNS-pinned HTTP(S) client (pure Python stdlib)."""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import SplitResult, urlsplit

DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_FORBIDDEN_HEADER_CHARS = ('\r', '\n', '\x00')


class OutboundNetworkError(ValueError):
    """Raised when an outbound URL or resolved destination violates SSRF/TLS policy."""


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a validated IP while verifying TLS cert & SNI for the real hostname."""

    def __init__(self, pinned_ip: str, tls_hostname: str, port: int, *, timeout: float = 30.0,
                 context: ssl.SSLContext | None = None):
        self._pinned_ip = pinned_ip
        self._tls_hostname = tls_hostname
        super().__init__(tls_hostname, port=port, timeout=timeout, context=context)

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._tls_hostname)
        except Exception:
            raw_sock.close()
            raise


def _is_nonpublic_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or getattr(ip_obj, 'is_site_local', False)
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _is_loopback_host(host: str) -> bool:
    low = (host or '').strip().lower()
    if low == 'localhost':
        return True
    try:
        ip = ipaddress.ip_address(low)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return bool(ip.is_loopback)


def validate_wire_url(url: str, parsed: SplitResult, label: str) -> None:
    # http.client sends the request target as ASCII. Check the complete authority
    # because urlsplit's hostname can omit junk following a bracketed IPv6 literal.
    if (not url.isascii() or not url.isprintable() or ' ' in url or '\\' in url
            or not re.fullmatch(r'(?:\[[a-fA-F0-9:.]+\]|[A-Za-z0-9._-]+)(?::[0-9]+)?', parsed.netloc)):
        raise OutboundNetworkError(f'{label} 格式无效')


def validate_outbound_url(
    url: str,
    *,
    allow_loopback_http: bool = False,
    allow_path: bool = True,
    max_len: int = 1024,
    label: str = 'URL',
) -> str:
    """Validate URL syntax, scheme, and literal IP rules offline (zero network calls)."""
    if not isinstance(url, str):
        raise OutboundNetworkError(f'{label} 必须为字符串')
    cleaned = url.strip()
    if not cleaned or len(cleaned) > max_len:
        raise OutboundNetworkError(f'{label} 格式无效')
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        raise OutboundNetworkError(f'{label} 格式无效') from None
    if parsed.scheme not in ('http', 'https'):
        raise OutboundNetworkError(f'{label} 必须使用 HTTPS')
    if parsed.username is not None or parsed.password is not None or parsed.fragment or not parsed.hostname:
        raise OutboundNetworkError(f'{label} 不能包含账号密码或片段')
    validate_wire_url(cleaned, parsed, label)
    try:
        port = parsed.port
    except ValueError:
        raise OutboundNetworkError(f'{label} 端口无效') from None
    if port is not None and not 1 <= port <= 65535:
        raise OutboundNetworkError(f'{label} 端口超出范围')
    if not allow_path and parsed.path not in ('', '/'):
        raise OutboundNetworkError(f'{label} 不允许附加路径')
    if '/..' in (parsed.path or '') or (parsed.path or '').endswith('..'):
        raise OutboundNetworkError(f'{label} 路径不允许包含上级跳转')

    host = parsed.hostname.lower()
    is_loopback = _is_loopback_host(host)
    if parsed.scheme == 'http':
        if not (allow_loopback_http and is_loopback):
            raise OutboundNetworkError(f'{label} 必须使用 HTTPS（仅在显式启用时允许本机回环 HTTP）')
    else:
        if is_loopback and not allow_loopback_http:
            raise OutboundNetworkError(f'{label} 禁止指向本机回环地址')

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if is_loopback:
            if not allow_loopback_http:
                raise OutboundNetworkError(f'{label} 禁止指向本机回环地址')
        elif _is_nonpublic_ip(ip_obj):
            raise OutboundNetworkError(f'{label} 禁止指向私网、链路本地或保留 IP 地址')

    return cleaned


def resolve_and_validate_target(
    url: str,
    *,
    allow_loopback_http: bool = False,
    label: str = 'URL',
) -> tuple[str, str, int, str, str, str]:
    """Resolve DNS, verify EVERY returned IP against SSRF policy, and pin one IP for connection.

    Returns `(scheme, host, port, pinned_ip, host_header, path_qs)`.
    """
    cleaned = validate_outbound_url(url, allow_loopback_http=allow_loopback_http, label=label)
    parsed = urlsplit(cleaned)
    return pin_validated_target(
        parsed, loopback=allow_loopback_http and _is_loopback_host(parsed.hostname),
        label=label, normalize_mapped=True,
    )


def pin_validated_target(parsed: SplitResult, *, loopback: bool, label: str,
                         normalize_mapped: bool = False) -> tuple[str, str, int, str, str, str]:
    """Pin an offline-validated URL, checking every address against its selected network policy."""
    scheme = parsed.scheme
    host = parsed.hostname.lower()
    default_port = 443 if scheme == 'https' else 80
    port = parsed.port or default_port

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OutboundNetworkError(f'{label} 域名解析失败：{exc}') from None
    if not infos:
        raise OutboundNetworkError(f'{label} 未解析到任何地址')

    chosen_ip = ''
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        ip_text = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_text)
        except ValueError:
            raise OutboundNetworkError(f'{label} 解析到非法 IP 地址') from None
        # IM's existing policy checks the literal IPv6 address. Inference and
        # trigger clients opt into checking IPv4-mapped addresses as IPv4.
        if normalize_mapped and isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if loopback:
            if not ip_obj.is_loopback:
                raise OutboundNetworkError(f'回环 {label} 解析到了非回环地址，已拒绝')
        elif ip_obj.is_reserved or _is_nonpublic_ip(ip_obj):
            raise OutboundNetworkError(f'{label} 解析到了非公开地址，已拒绝')
        if not chosen_ip:
            chosen_ip = ip_text

    if not chosen_ip:
        raise OutboundNetworkError(f'{label} 未找到可连接的安全 IP')

    host_header = parsed.netloc
    path_qs = parsed.path or '/'
    if parsed.query:
        path_qs += '?' + parsed.query
    return scheme, host, port, chosen_ip, host_header, path_qs


def pinned_request(
    target_info: tuple[str, str, int, str, str, str],
    method: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    read_body_for_status: int | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Execute one non-redirecting HTTP(S) request directly to the pinned IP with strict bounds."""
    scheme, host, port, pinned_ip, host_header, path_qs = target_info
    req_headers: dict[str, str] = {'Host': host_header, 'Connection': 'close'}
    if headers:
        for k, v in headers.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise OutboundNetworkError('请求头必须为字符串')
            if any(ch in k or ch in v for ch in _FORBIDDEN_HEADER_CHARS):
                raise OutboundNetworkError('请求头包含非法控制字符')
            if k.lower() == 'host':
                continue
            req_headers[k] = v

    if scheme == 'https':
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        conn: http.client.HTTPConnection = PinnedHTTPSConnection(
            pinned_ip, host, port, timeout=timeout, context=ctx,
        )
    else:
        conn = http.client.HTTPConnection(pinned_ip, port, timeout=timeout)

    try:
        conn.request(method.upper(), path_qs, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = b''
        if read_body_for_status is None or resp.status == read_body_for_status:
            raw = resp.read(max_response_bytes + 1)
            if len(raw) > max_response_bytes:
                raise OverflowError('Upstream response exceeded size limit')
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), resp_headers, raw
    finally:
        conn.close()
