"""Bounded public web reads. No account cookies, credentials or actions.

Transport uses a validated numeric address while TLS verifies the original host.
An existing unauthenticated loopback HTTP proxy may tunnel that numeric address.
Search snippets and page contents remain untrusted source data for the caller.
"""
import base64
import binascii
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import errno
import hashlib
import html
from html.parser import HTMLParser
import http.client
import inspect
import ipaddress
import json
import math
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import ssl
import stat
import tempfile
import threading
import time
import unicodedata
import urllib.request
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit
import xml.etree.ElementTree as ET
import zlib

MAX_BYTES = 2 * 1024 * 1024
MAX_WECHAT_HTML_BYTES = 6 * 1024 * 1024
MAX_PDF_BYTES = 16 * 1024 * 1024
ASYNC_MAX_PDF_BYTES = 64 * 1024 * 1024
ASYNC_MAX_DOC_BYTES = 8 * 1024 * 1024
ASYNC_RETRYABLE_CODES = frozenset({
    'local_budget_timeout',
    'local_proxy_timeout',
    'local_dns_timeout',
    'local_parse_timeout',
    'remote_connect_timeout',
    'remote_tls_timeout',
    'remote_ttfb_timeout',
    'remote_stall_timeout',
    'remote_http_timeout',
    'remote_http_5xx',
    'remote_connection_drop',
})
_HTTP_TIMEOUT_STATUSES = frozenset({408, 429, 504, 522, 524})
_HTTP_5XX_STATUSES = frozenset({500, 502, 503})
_CONTENT_RANGE_RE = re.compile(r'^bytes\s+(\d+)-(\d+)/(\d+|\*)$', re.I)
_CONTENT_RANGE_UNSAT_RE = re.compile(r'^bytes\s+\*/(\d+)$', re.I)
WECHAT_ARTICLE_HOSTS = frozenset({'mp.weixin.qq.com'})
MAX_TEXT = 12000
MAX_DEEP_TEXT = 40000
HOST_MAX_CANDIDATE_TEXT = 256000
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 15
_UNSET = object()
_ARXIV_ABS_RE = re.compile(
    r'^/abs/([0-9]{4}\.[0-9]{4,5}(?:v\d+)?|[a-z-]+(?:\.[a-z-]+)?/[0-9]{7}(?:v\d+)?)$',
    re.I,
)


def _is_wechat_article_url(url):
    try:
        return (urlsplit(url).hostname or '').rstrip('.').lower() in WECHAT_ARTICLE_HOSTS
    except ValueError:
        return False


def _is_pdf_header_eligible(url, content_type):
    mime = str(content_type or '').split(';', 1)[0].strip().lower()
    if mime == 'application/pdf':
        return True
    if mime in {'application/octet-stream', 'binary/octet-stream'}:
        try:
            path = (urlsplit(url).path or '').lower()
        except ValueError:
            path = ''
        return path.endswith('.pdf') or '/pdf/' in path
    return False


def _is_pdf_response(url, headers, body):
    ct = (headers or {}).get('content-type', '') if isinstance(headers, dict) else ''
    return (
        _is_pdf_header_eligible(url, ct)
        and isinstance(body, (bytes, bytearray))
        and bytes(body[:5]) == b'%PDF-'
    )


def _parse_arxiv_abs_url(url):
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ''
    host = (parsed.hostname or '').rstrip('.').lower()
    if host not in {'arxiv.org', 'www.arxiv.org'}:
        return ''
    m = _ARXIV_ABS_RE.match(parsed.path or '')
    return m.group(1) if m else ''


def _arxiv_representation_matches(url, kind, paper_id):
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or parsed.hostname not in {'arxiv.org', 'www.arxiv.org'}:
        return False
    path = parsed.path.removesuffix('.pdf') if kind == 'pdf' else parsed.path
    prefix = '/' + kind + '/'
    if not path.startswith(prefix):
        return False
    actual_id = path[len(prefix):]
    if re.search(r'v[0-9]+$', paper_id):
        return actual_id == paper_id
    return re.sub(r'v[0-9]+$', '', actual_id) == paper_id


def _max_bytes_for_url(url):
    return MAX_WECHAT_HTML_BYTES if _is_wechat_article_url(url) else MAX_BYTES
_DNS_SLOTS = threading.BoundedSemaphore(4)
_DNS_CACHE = {}
_DNS_LOCK = threading.Lock()
USER_AGENT = 'PersonalAgent/0.3 (public-web-reader; no-login)'
FRESH_QUERY_RE = re.compile(
    r'最近|最新|新出|新发|刚发|发布|更新|新闻|动态|热点|评测|对比|定价|价格|收费|天气|股价|市值|汇率|金价|财报|政策|新规|发布会|榜单|排名|'
    r'202[5-9]|'
    r'\b(?:latest|newest|recent|release|released|update|updated|news|announce|announced|launch|launched|pricing|price|benchmark|vs|weather|earnings)\b|'
    r'\b(?:gemini|gpt|claude|deepseek|qwen|llama|grok|iphone|ios|android|chrome)\s*[3-9]\b',
    re.I,
)


def is_fresh_query(query):
    return isinstance(query, str) and bool(FRESH_QUERY_RE.search(query))


def _parse_pubdate(raw):
    if not raw or not isinstance(raw, str):
        return 0.0, ''
    try:
        dt = parsedate_to_datetime(raw.strip())
    except (TypeError, ValueError, IndexError):
        return 0.0, ''
    if dt is None:
        return 0.0, ''
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp(), dt.astimezone(timezone(timedelta(hours=8))).strftime('%Y-%m-%d')


_WMO_ZH = {
    0: '晴', 1: '大部晴朗', 2: '多云', 3: '阴', 45: '雾', 48: '冻雾',
    51: '毛毛雨', 53: '小毛毛雨', 55: '浓毛毛雨', 56: '冻毛毛雨', 57: '强冻毛毛雨',
    61: '小雨', 63: '中雨', 65: '大雨', 66: '冻雨', 67: '强冻雨',
    71: '小雪', 73: '中雪', 75: '大雪', 77: '雪粒',
    80: '小阵雨', 81: '中阵雨', 82: '强阵雨', 85: '小阵雪', 86: '强阵雪',
    95: '雷阵雨', 96: '雷阵雨伴冰雹', 99: '强雷阵雨伴冰雹',
}


def _compact_news_query(query):
    preset_spec = _lookup_preset_news_match_spec(query)
    if preset_spec and preset_spec.get('recall_query'):
        return preset_spec['recall_query']
    cleaned = re.sub(r'[？?。！!;；，,、]+', ' ', query)
    cleaned = re.sub(
        r'(?:帮我|请你|请|对比一下|对比|比较一下|比较|差异|区别|不同|有什么|有没有|是什么|哪些|什么|怎么|如何|一下|最近|吗|么|呢|呀|啊|上的|里的|中的|的|了|和|与|及|在)(?=\s|$|[\u3400-\u9fffA-Za-z])',
        ' ',
        cleaned,
    )
    # Remove whole operators before the length cap can cut one into a bare "O".
    compact = ' '.join(token for token in cleaned.split() if token != 'OR')[:200].rstrip()
    # Avoid emitting broken boolean OR fragments when compacting long/conversational queries.
    if len(compact) > 28:
        cjk_terms = [t for t in re.findall(r'[\u3400-\u9fff]{2,8}', compact) if t not in _CN_WEAK_TOKENS]
        entities = [e for e in re.findall(r'[A-Za-z][A-Za-z0-9.+-]{1,20}', query) if e != 'OR']
        topics = re.findall(r'定价|价格|收费|资费|模型|版本|发布|更新|评测|跑分|财报|股价|新规|政策', query)
        focused = ' '.join(dict.fromkeys(cjk_terms[:2] + entities[:4] + topics[:3]))
        if len(focused) >= 4:
            return focused[:120]
    return compact


class WebError(Exception):
    """Safe, user-readable diagnostic without raw URLs or secrets."""

    def __init__(
        self,
        message,
        *,
        code='',
        origin='',
        stage='',
        http_status=None,
        retryable=False,
        declared_bytes=None,
        downloaded_bytes=0,
        retry_after=None,
        content_type='',
        is_pdf_hint=None,
    ):
        super().__init__(message)
        self.code = str(code or '')
        self.origin = str(origin or '')
        self.stage = str(stage or '')
        self.http_status = int(http_status) if http_status is not None else None
        self.retryable = bool(retryable)
        self.declared_bytes = int(declared_bytes) if declared_bytes is not None else None
        self.downloaded_bytes = max(0, int(downloaded_bytes or 0))
        self.retry_after = float(retry_after) if retry_after is not None else None
        self.content_type = str(content_type or '')[:200]
        self.is_pdf_hint = None if is_pdf_hint is None else bool(is_pdf_hint)


class ConnectionFailure(WebError):
    pass


class BlockedWebTarget(WebError):
    """The requested URL or a redirect was denied by the domain policy."""

    def __init__(self, message, **kwargs):
        kwargs.setdefault('code', 'blocked')
        kwargs.setdefault('origin', 'policy')
        kwargs.setdefault('stage', 'policy')
        kwargs.setdefault('retryable', False)
        super().__init__(message, **kwargs)


def describe_error_origin(code, *, origin='', http_status=None):
    """Return a concise Chinese label distinguishing local service vs remote server vs policy."""
    c = str(code or '').strip().lower()
    o = str(origin or '').strip().lower()
    st_label = f'HTTP {int(http_status)}' if http_status is not None and str(http_status).isdigit() else ''
    labels = {
        'local_budget_timeout': '下载服务侧（本地）：单轮读取时间预算用尽',
        'local_proxy_timeout': '下载服务侧（本地）：本机代理隧道超时或不可达',
        'local_dns_timeout': '下载服务侧（本地）：域名解析超时或繁忙',
        'local_parse_timeout': '下载服务侧（本地）：PDF 解析超时',
        'local_disk_low': '下载服务侧（本地）：磁盘可用空间不足',
        'local_storage_error': '下载服务侧（本地）：本地文件写入或存储异常',
        'local_memory_limit': '下载服务侧（本地）：PDF 解析内存受限',
        'cancelled': '下载服务侧（本地）：任务已取消',
        'remote_connect_timeout': (
            f'远端服务侧（远程）：连接超时（{st_label}）' if st_label else '远端服务侧（远程）：TCP 连接超时'
        ),
        'remote_tls_timeout': '远端服务侧（远程）：TLS 握手超时',
        'remote_tls_error': '远端服务侧（远程）：TLS/证书验证失败',
        'remote_ttfb_timeout': '远端服务侧（远程）：等待首字节响应超时',
        'remote_stall_timeout': '远端服务侧（远程）：正文传输停滞超时',
        'remote_http_timeout': (
            f'远端服务侧（远程）：返回 {st_label} 超时/限流' if st_label else '远端服务侧（远程）：返回超时/限流状态'
        ),
        'remote_http_5xx': (
            f'远端服务侧（远程）：返回 {st_label} 服务异常' if st_label else '远端服务侧（远程）：返回 5xx 服务异常'
        ),
        'remote_http_error': (
            f'远端服务侧（远程）：返回 {st_label} 错误' if st_label else '远端服务侧（远程）：拒绝访问或资源不存在'
        ),
        'remote_connection_drop': '远端服务侧（远程）：连接中断或传输不完整',
        'size_limit': '策略/文件限制：文件体积超出读取上限',
        'blocked': '策略/文件限制：目标域名受安全策略拦截',
        'not_pdf': '策略/文件限制：目标内容不是有效 PDF 文档',
        'arxiv_version_mismatch': '策略/文件限制：arXiv 跳转目标与原论文编号/版本不匹配',
    }
    if c in labels:
        return labels[c]
    if o == 'local':
        return '下载服务侧（本地）：处理超时或受限'
    if o == 'remote':
        return f'远端服务侧（远程）：返回 {st_label} 异常' if st_label else '远端服务侧（远程）：网络或响应异常'
    if o == 'policy':
        return '策略/文件限制：超出访问策略或体积限制'
    return '网络读取异常'


def _parse_retry_after(raw):
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or len(s) > 64:
        return None
    if re.fullmatch(r'\d+(?:\.\d+)?', s):
        val = float(s)
        return max(0.0, min(val, 3600.0)) if math.isfinite(val) else None
    try:
        dt = parsedate_to_datetime(s)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            delta = dt.timestamp() - time.time()
            if math.isfinite(delta):
                return max(0.0, min(delta, 3600.0))
    except (TypeError, ValueError, IndexError, OverflowError):
        pass
    return None


def _is_timeout_exc(exc):
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if getattr(exc, 'errno', None) in {errno.ETIMEDOUT}:
        return True
    if isinstance(exc, ssl.SSLError) and 'timed out' in str(exc).lower():
        return True
    return False


def _classify_transport_error(exc, *, stage, watchdog_fired=None, downloaded_bytes=0):
    if watchdog_fired is not None and watchdog_fired.is_set():
        return ConnectionFailure(
            '网页读取超出本地时间预算，已中止。',
            code='local_budget_timeout',
            origin='local',
            stage=stage,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
        )
    if _is_timeout_exc(exc):
        if stage == 'proxy':
            return ConnectionFailure(
                '本机代理隧道连接超时，请稍后重试。',
                code='local_proxy_timeout',
                origin='local',
                stage='proxy',
                retryable=True,
                downloaded_bytes=downloaded_bytes,
            )
        if stage == 'connect':
            return ConnectionFailure(
                '连接远端服务器超时，请稍后重试。',
                code='remote_connect_timeout',
                origin='remote',
                stage='connect',
                retryable=True,
                downloaded_bytes=downloaded_bytes,
            )
        if stage == 'tls':
            return ConnectionFailure(
                '远端 TLS 握手超时，请稍后重试。',
                code='remote_tls_timeout',
                origin='remote',
                stage='tls',
                retryable=True,
                downloaded_bytes=downloaded_bytes,
            )
        if stage == 'ttfb':
            return ConnectionFailure(
                '等待远端服务器响应超时，请稍后重试。',
                code='remote_ttfb_timeout',
                origin='remote',
                stage='ttfb',
                retryable=True,
                downloaded_bytes=downloaded_bytes,
            )
        return ConnectionFailure(
            '远端正文传输停滞超时，请稍后重试。',
            code='remote_stall_timeout',
            origin='remote',
            stage='body',
            retryable=True,
            downloaded_bytes=downloaded_bytes,
        )
    if isinstance(exc, ssl.SSLEOFError):
        return ConnectionFailure(
            '远端加密连接意外中断，请稍后重试。',
            code='remote_connection_drop',
            origin='remote',
            stage=stage,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
        )
    if isinstance(exc, ssl.SSLError):
        if stage == 'tls':
            return ConnectionFailure(
                '远端 TLS 握手或证书验证未通过。',
                code='remote_tls_error',
                origin='remote',
                stage='tls',
                retryable=False,
                downloaded_bytes=downloaded_bytes,
            )
        return ConnectionFailure(
            '远端加密连接中断，请稍后重试。',
            code='remote_connection_drop',
            origin='remote',
            stage=stage,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
        )
    if isinstance(exc, (
        http.client.IncompleteRead,
        http.client.RemoteDisconnected,
        http.client.BadStatusLine,
        ConnectionResetError,
        BrokenPipeError,
        ConnectionAbortedError,
        EOFError,
    )):
        return ConnectionFailure(
            '远端连接中断或传输不完整，请稍后重试。',
            code='remote_connection_drop',
            origin='remote',
            stage=stage,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
        )
    return ConnectionFailure(
        '网页连接失败、超时或证书验证未通过，请稍后重试。',
        code='remote_connection_drop',
        origin='remote',
        stage=stage,
        retryable=True,
        downloaded_bytes=downloaded_bytes,
    )


def _attach_web_error_fields(result, error):
    result['error_kind'] = getattr(error, 'code', '') or ''
    result['error_origin'] = getattr(error, 'origin', '') or ''
    result['error_stage'] = getattr(error, 'stage', '') or ''
    result['retryable'] = bool(getattr(error, 'retryable', False))
    if getattr(error, 'http_status', None) is not None:
        result['http_status'] = error.http_status
    if getattr(error, 'declared_bytes', None) is not None:
        result['declared_bytes'] = error.declared_bytes
    if getattr(error, 'downloaded_bytes', 0):
        result['downloaded_bytes'] = error.downloaded_bytes
    if getattr(error, 'retry_after', None) is not None:
        result['retry_after'] = error.retry_after
    if getattr(error, 'content_type', ''):
        result['content_type'] = error.content_type
    if getattr(error, 'is_pdf_hint', None) is not None:
        result['is_pdf_hint'] = bool(error.is_pdf_hint)


def _usable_if_range_validator(etag, last_modified):
    """Return `(validator, kind)` eligible for RFC 9110 `If-Range`, else `('', '')`.

    Rejects weak ETags (`W/...` / `w/...`) and unquoted malformed ETags so Range
    resume is never attempted without a strong entity validator or `Last-Modified`.
    """
    e = _sanitize_validator(etag)
    if e and not e.lower().startswith('w/') and e.startswith('"') and e.endswith('"') and len(e) >= 2:
        return e, 'etag'
    lm = _sanitize_validator(last_modified)
    if lm:
        return lm, 'last_modified'
    return '', ''


def _http_status_error(status, headers, *, downloaded_bytes=0):
    st = int(status)
    retry_after = _parse_retry_after((headers or {}).get('retry-after'))
    msg = '网页返回 HTTP %s，可能需要登录、已删除或暂时不可访问。' % st
    if st in _HTTP_TIMEOUT_STATUSES:
        return WebError(
            msg,
            code='remote_http_timeout',
            origin='remote',
            stage='http',
            http_status=st,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
            retry_after=retry_after,
        )
    if st in _HTTP_5XX_STATUSES:
        return WebError(
            msg,
            code='remote_http_5xx',
            origin='remote',
            stage='http',
            http_status=st,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
            retry_after=retry_after,
        )
    return WebError(
        msg,
        code='remote_http_error',
        origin='remote',
        stage='http',
        http_status=st,
        retryable=False,
        downloaded_bytes=downloaded_bytes,
    )


def timestamp():
    return datetime.now(timezone(timedelta(hours=8))).isoformat(timespec='seconds')


def public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise WebError('网页地址的网络位置无效。') from None
    if (not address.is_global or address.is_multicast or address.is_reserved
            or getattr(address, 'is_site_local', False)
            or (getattr(address, 'ipv4_mapped', None) and not address.ipv4_mapped.is_global)):
        raise WebError('只读取公开网页，不访问本机、内网或云元数据地址。')
    return str(address)


def normalize_url(value, *, keep_fragment=False, https_only=False):
    if not isinstance(value, str) or not value or len(value) > 4000 or re.search(r'[\x00-\x20\x7f]', value):
        raise WebError('请提供有效的公开 HTTP 或 HTTPS 链接。')
    try:
        parsed = urlsplit(value)
        allowed_schemes = {'https'} if https_only else {'http', 'https'}
        if parsed.scheme not in allowed_schemes or parsed.username is not None or parsed.password is not None:
            raise WebError('只读取不含登录凭据的公开 HTTPS 链接。' if https_only else '只读取不含登录凭据的公开 HTTP 或 HTTPS 链接。')
        host = _normalize_host_ascii(parsed.hostname or '')
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
        allowed_ports = {443} if https_only else {80, 443}
        if not host or '%' in host or '\\' in value or port not in allowed_ports:
            raise WebError('网页地址或端口不支持，仅允许公开网站的443端口。' if https_only else '网页地址或端口不支持，仅允许公开网站的80／443端口。')
        if host in {'localhost', 'metadata.google.internal'} or host.endswith(('.localhost', '.local', '.internal', '.test', '.invalid')):
            raise WebError('只读取公开网页，不访问本机、内网或云元数据地址。')
        try:
            numeric = ipaddress.ip_address(host)
        except ValueError:
            # Browsers also interpret non-canonical numeric hosts as IPv4.
            # Only the canonical form validated above can be returned as a link.
            if re.fullmatch(r'(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}', host):
                raise WebError('网页 IP 地址必须使用标准格式。')
            if len(host) > 253 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in host.split('.')):
                raise WebError('网页域名无效。')
        else:
            host = public_ip(str(numeric))
        authority = '[' + host + ']' if ':' in host else host
        if port != (443 if parsed.scheme == 'https' else 80):
            authority += ':' + str(port)
        path = quote(parsed.path or '/', safe="/%:@!$&'()*+,;=-._~")
        query = quote(parsed.query, safe="%=&?/:@!$'()*+,;~-._")
        fragment = quote(parsed.fragment, safe="%=&?/:@!$'()*+,;~-._") if keep_fragment else ''
        return urlunsplit((parsed.scheme, authority, path, query, fragment))
    except (ValueError, UnicodeError):
        raise WebError('网页链接格式无效。') from None


def remaining(deadline, *, stage='budget', downloaded_bytes=0):
    value = deadline - time.monotonic()
    if value <= 0:
        raise WebError(
            '网页读取超时，请稍后重试或换一个公开链接。',
            code='local_budget_timeout',
            origin='local',
            stage=stage,
            retryable=True,
            downloaded_bytes=downloaded_bytes,
        )
    return value


def _read_deadline(default_timeout, requested):
    seconds = default_timeout if requested is None else float(requested)
    return time.monotonic() + (min(seconds, 30.0) if math.isfinite(seconds) else 0.0)


def trusted_public_dns(host, timeout):
    """Resolve proxy fake-IP DNS answers via a fixed, TLS-authenticated public resolver.

    The benchmark ranges themselves remain forbidden connection destinations.
    Only the requested hostname is submitted, with EDNS client subnet disabled.
    """
    with _DNS_LOCK:
        cached = _DNS_CACHE.get(host)
        if cached and cached[0] > time.monotonic():
            return list(cached[1])
    endpoint = 'https://dns.google/resolve?' + urlencode({'name': host, 'type': 'A', 'edns_client_subnet': '0.0.0.0/0'})
    try:
        reply = transport(endpoint, '8.8.8.8', timeout, 65536)
    except WebError as exc:
        if exc.retryable or exc.code in ASYNC_RETRYABLE_CODES:
            raise WebError(
                '公开域名解析超时，请稍后重试。',
                code='local_dns_timeout',
                origin='local',
                stage='dns',
                retryable=True,
            ) from None
        raise
    if reply['status'] != 200:
        st = int(reply['status'])
        retryable_dns = st in _HTTP_TIMEOUT_STATUSES or st in _HTTP_5XX_STATUSES
        raise WebError(
            '公开域名解析服务暂时不可用。',
            code='local_dns_timeout' if retryable_dns else 'remote_http_error',
            origin='local' if retryable_dns else 'remote',
            stage='dns',
            http_status=st,
            retryable=retryable_dns,
        )
    try:
        data = json.loads(reply['body'])
        if data.get('Status') != 0 or data.get('TC'):
            raise ValueError()
        answers = [item for item in data.get('Answer', []) if item.get('type') in {1, 28}]
        addresses = sorted({public_ip(item['data']) for item in answers}, key=lambda value: (ipaddress.ip_address(value).version, value))[:4]
        if not addresses:
            raise ValueError()
        ttl = max(0, min(60, min(int(item.get('TTL', 0)) for item in answers)))
    except (ValueError, KeyError, TypeError):
        raise WebError('无法获得可验证的公网地址；未连接代理映射的保留地址。') from None
    with _DNS_LOCK:
        if len(_DNS_CACHE) >= 128:
            _DNS_CACHE.clear()
        _DNS_CACHE[host] = (time.monotonic() + ttl, addresses)
    return addresses


def resolve_public(host, port, timeout, *, allow_fake_ip_fallback=True):
    deadline = time.monotonic() + timeout
    try:
        return [public_ip(str(ipaddress.ip_address(host)))]
    except ValueError:
        pass
    if not _DNS_SLOTS.acquire(blocking=False):
        raise WebError(
            '网络解析暂时繁忙，请稍后重试。',
            code='local_dns_timeout',
            origin='local',
            stage='dns',
            retryable=True,
        )
    result = queue.Queue(maxsize=1)

    def lookup():
        try:
            result.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        except Exception:
            result.put(None)
        finally:
            _DNS_SLOTS.release()

    threading.Thread(target=lookup, daemon=True).start()
    try:
        records = result.get(timeout=timeout)
    except queue.Empty:
        raise WebError(
            '网页域名解析超时，请稍后重试。',
            code='local_dns_timeout',
            origin='local',
            stage='dns',
            retryable=True,
        ) from None
    if not records:
        raise WebError('无法解析网页域名，请检查链接或稍后重试。')
    # Some user-configured VPNs return reserved benchmark addresses. Resolve the
    # true public destination instead of weakening private-address protection.
    values = [ipaddress.ip_address(record[4][0]) for record in records]
    fake_v4 = ipaddress.ip_network('198.18.0.0/15')
    fake_v6 = ipaddress.ip_network('2001:2::/48')
    if allow_fake_ip_fallback and all(value in (fake_v4 if value.version == 4 else fake_v6) for value in values):
        try:
            dns_rem = remaining(deadline, stage='dns')
        except WebError:
            raise WebError(
                '网页域名解析超时，请稍后重试。',
                code='local_dns_timeout',
                origin='local',
                stage='dns',
                retryable=True,
            ) from None
        return trusted_public_dns(host, dns_rem)
    # Reject mixed public/private answers rather than choosing the convenient one.
    addresses = {public_ip(record[4][0]) for record in records}
    return sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, value))[:4]


def local_proxy(scheme):
    """Honor only the user's existing unauthenticated loopback HTTP proxy."""
    value = urllib.request.getproxies().get(scheme)
    if not value:
        return None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname or ''
        if (parsed.scheme != 'http' or parsed.username is not None or parsed.password is not None
                or parsed.path not in {'', '/'} or parsed.query or parsed.fragment
                or not ipaddress.ip_address(host).is_loopback or not parsed.port):
            return None
        return host, parsed.port
    except ValueError:
        return None


def open_socket(address, port, scheme, timeout, *, allow_proxy=True):
    public_ip(address)
    proxy = local_proxy(scheme) if allow_proxy else None
    if proxy:
        tunnel = http.client.HTTPConnection(proxy[0], proxy[1], timeout=timeout)
        try:
            # The proxy receives a numeric validated public address, never a name
            # it could re-resolve to a private service. No proxy credentials.
            tunnel.set_tunnel(address, port)
            tunnel.connect()
            result = tunnel.sock
            tunnel.sock = None
            return result
        except (TimeoutError, socket.timeout):
            raise ConnectionFailure(
                '本机代理隧道连接超时，请稍后重试。',
                code='local_proxy_timeout',
                origin='local',
                stage='proxy',
                retryable=True,
            ) from None
        except (OSError, http.client.HTTPException) as exc:
            m = re.search(r'Tunnel connection failed:\s*(\d{3})', str(exc))
            if m:
                st = int(m.group(1))
                if st in (408, 502, 504, 522, 524):
                    raise ConnectionFailure(
                        f'代理隧道连接远端超时或失败（HTTP {st}），请稍后重试。',
                        code='remote_connect_timeout',
                        origin='remote',
                        stage='connect',
                        http_status=st,
                        retryable=True,
                    ) from None
            raise ConnectionFailure(
                '本机代理隧道超时或不可达，请稍后重试。',
                code='local_proxy_timeout',
                origin='local',
                stage='proxy',
                retryable=True,
            ) from None
        finally:
            tunnel.close()
    return socket.create_connection((address, port), timeout=timeout)


_SECRET_QUERY_KEYS = frozenset({
    'token', 'access_token', 'auth', 'auth_token', 'key', 'api_key', 'apikey',
    'sig', 'signature', 'x-amz-signature', 'x-amz-security-token', 'x-amz-credential',
    'secret', 'password', 'passwd', 'pwd', 'session', 'session_id', 'cookie', 'jwt',
})
_BLOCKED_HOST_TLDS = frozenset({'xxx', 'porn', 'adult', 'sex'})
_BLOCKED_HOST_DOMAINS = frozenset({
    'xnxx.com', 'xnxx.place', 'xnxx.es', 'xnxx.watch', 'xnxx3.com', 'xnxx.tv', 'xnxx.health',
    'xvideos.com', 'xvideos2.com', 'xvideos3.com', 'pornhub.com', 'pornhubpremium.com',
    'xhamster.com', 'xhamster2.com', 'redtube.com', 'youporn.com', 'tube8.com',
    'brazzers.com', 'broxxx.com', 'livexxx.com', 'xxx.com', 'sex.com',
    'spankbang.com', 'chaturbate.com', 'onlyfans.com', 'stripchat.com', 'stripchat.global',
    'cam4.com', 'livejasmin.com', 'bongacams.com', 'myfreecams.com',
    'beeg.com', 'eporner.com', 'tnaflix.com', 'porntrex.com', 'motherless.com',
    'javhd.com', 'javbus.com', 'javlibrary.com', 'missav.com', 'missav.ws', 'thisav.com',
    '91porn.com', 'nhentai.net', 'hanime.tv', 'fapello.com', 'erome.com',
})
_XML_MAX_DEPTH = 32
_XML_MAX_ELEMENTS = 25000
_JSON_MAX_DEPTH = 24


def _normalize_host_ascii(host):
    if not isinstance(host, str):
        return ''
    raw = host.strip().rstrip('.').lower()
    if not raw:
        return ''
    try:
        ipaddress.ip_address(raw)
        return raw
    except ValueError:
        pass
    try:
        return raw.encode('idna').decode('ascii').rstrip('.').lower()
    except UnicodeError:
        return ''


def is_blocked_host(host):
    """Hard-block known adult/NSFW/spam hosts on exact domain or subdomain boundaries."""
    h = _normalize_host_ascii(host)
    if not h:
        return False
    parts = h.split('.')
    if parts and parts[-1] in _BLOCKED_HOST_TLDS:
        return True
    for dom in _BLOCKED_HOST_DOMAINS:
        if h == dom or h.endswith('.' + dom):
            return True
    return False


def _search_target_url(url):
    """Resolve known provider wrappers offline. Drop ambiguous or malformed wrapper chains."""
    cur = url.strip() if isinstance(url, str) else ''
    for _ in range(8):
        if not cur or len(cur) > 4000 or '\\' in cur:
            return ''
        try:
            parsed = urlsplit(cur)
            host = _normalize_host_ascii(unquote(parsed.hostname or ''))
        except ValueError:
            return ''
        if is_blocked_host(host):
            return ''
        if host == 'bing.com' or host.endswith('.bing.com'):
            keys = {'url', 'u'} if parsed.path.rstrip('/').lower() == '/ck/a' else {'url'}
        elif host == 'duckduckgo.com' or host.endswith('.duckduckgo.com'):
            keys = {'uddg'}
        else:
            return cur
        params = parse_qs(parsed.query, keep_blank_values=True)
        targets = [value for key, values in params.items() if key.lower() in keys for value in values]
        if not targets:
            return cur
        if len(targets) != 1:
            return ''
        inner = targets[0].strip()
        if inner.startswith('a1') and parsed.path.rstrip('/').lower() == '/ck/a':
            token = inner[2:]
            try:
                inner = base64.b64decode(token + '=' * (-len(token) % 4), altchars=b'-_', validate=True).decode('utf-8')
            except (UnicodeError, ValueError, binascii.Error):
                return ''
        # Decode the wrapper until its target has a scheme, preserving escapes in a real destination path/query.
        for _ in range(3):
            if inner.lower().startswith(('https://', 'http://', '//')):
                break
            inner = unquote(inner)
        if inner.startswith('//'):
            inner = (parsed.scheme or 'https') + ':' + inner
        if not inner.lower().startswith(('https://', 'http://')):
            return ''
        cur = inner
    return ''


def is_blocked_public_url(url):
    if not url:
        return False
    target = _search_target_url(url)
    if not target:
        return True
    if target != url:
        try:
            normalize_url(target)
        except WebError:
            return True
    return False


_EN_STOPWORDS = frozenset({
    'the', 'a', 'an', 'of', 'in', 'on', 'at', 'to', 'for', 'from', 'with', 'by', 'about',
    'is', 'are', 'was', 'were', 'be', 'been', 'being', 'how', 'what', 'why', 'when',
    'where', 'who', 'which', 'that', 'this', 'these', 'those', 'and', 'or', 'not', 'no',
    'do', 'does', 'did', 'can', 'could', 'will', 'would', 'should', 'has', 'have', 'had',
    'vs', 'versus', 'into', 'over', 'under', 'after', 'before', 'between', 'your', 'my',
    'com', 'org', 'net', 'www', 'http', 'https', 'html', 'php', 'asp',
    'please', 'me', 'tell', 'show', 'find', 'give',
})
_EN_WEAK_TOKENS = frozenset({
    'latest', 'new', 'news', 'today', 'now', 'best', 'top', 'guide', 'review', 'official',
    'update', 'updates', 'info', 'information', 'website', 'site', 'page', 'article',
    'paper', 'blog', 'post', 'video', 'price', 'pricing', 'cost', 'company', 'product',
    'platform', 'system', 'model', 'models', 'version', 'release', 'china', 'chinese',
    'us', 'usa', 'singapore', 'beijing', 'shanghai', 'tokyo', 'japan', 'global', 'world',
    'public', 'search', 'result', 'results', 'check', 'explain', 'analysis', 'research', 'study',
})
_CN_WEAK_TOKENS = frozenset({
    '最新', '最近', '今天', '现在', '目前', '国内', '中国', '美国', '北京', '上海', '深圳',
    '广州', '杭州', '成都', '新加坡', '日本', '香港', '台湾', '官网', '官方', '新闻', '报道',
    '文章', '视频', '介绍', '分析', '对比', '评价', '口碑', '情况', '问题', '公司', '平台',
    '产品', '方案', '推荐', '价格', '费用', '动态', '进展', '消息', '趋势', '前景', '发展',
    '模型', '系统', '技术', '论文', '文档', '教程', '评测', '横评', '博客', '研究', '指南',
    '摘要', '总结', '要点', '全文', '原文', '大意',
    '怎么', '怎样', '如何', '什么', '为什么', '哪些', '多少', '一下', '帮我', '请问',
    '查一下', '搜一下', '看看', '解释', '调研', '公开', '特价', '信息', '内容', '资料',
    '测试', '餐厅', '饭店', '酒店', '旅游', '购物', '天气', '特性', '新特性', '版本',
})
_COUNTRY_LOCATION_GROUPS = (
    ('china', 'chinese', '中国'), ('us', 'usa', '美国'), ('japan', '日本'), ('singapore', '新加坡'),
)
_CITY_LOCATION_GROUPS = (
    ('beijing', '北京'), ('shanghai', '上海'), ('tokyo', '东京'), ('shenzhen', '深圳'),
    ('guangzhou', '广州'), ('hangzhou', '杭州'), ('chengdu', '成都'),
)
_LOCATION_GROUPS = _COUNTRY_LOCATION_GROUPS + _CITY_LOCATION_GROUPS
_LOCATION_TERMS = frozenset(token for group in _LOCATION_GROUPS for token in group)
_COMMERCIAL_TIER1_SEMANTIC_CUES = {
    '毛利': ('赚钱', '盈利'),
}
_STANDALONE_OR_RE = re.compile(r'(?:^|\s)OR(?:\s|$)')
_BILINGUAL_ALIAS_CLUSTERS = (
    ('nvidia', '英伟达', '辉达'),
    ('amd', '超威'),
    ('google', '谷歌'),
    ('apple', '苹果'),
    ('microsoft', '微软'),
    ('deepseek', '深度求索'),
    ('zhipu', '智谱', 'zhipuai', 'zhipu ai'),
    ('qwen', '千问', '通义千问'),
    ('bytedance', '字节跳动', '字节'),
    ('alibaba', '阿里巴巴', '阿里'),
    ('tencent', '腾讯'),
    ('huawei', '华为'),
    ('xiaomi', '小米'),
    ('tesla', '特斯拉'),
    ('wechat', 'weixin', '微信'),
    ('alipay', '支付宝'),
    ('j-35a', 'j35a', '歼-35a', '歼35a'),
    ('j-35', 'j35', '歼-35', '歼35'),
    ('j-20', 'j20', '歼-20', '歼20'),
    ('e-4b', 'e4b'),
    ('ai', '人工智能'),
    ('llm', '大模型', '大语言模型'),
    ('rag', '检索增强'),
    ('tts', '语音合成'),
    ('agent', 'agents', '智能体'),
    ('down', '羽绒服', '羽绒'),
    ('waterproof', 'gore-tex', 'goretex', 'gtx', '防水', '硬壳'),
    ('remote', '远程', '远控'),
    ('desktop', '桌面'),
    ('margin', 'margins', 'gross margin', '毛利', '毛利率', '利润率'),
    ('router', 'proxy', 'relay', 'gateway', '中转站', '中转', '聚合'),
    ('anti-aging', 'aging', 'longevity', '抗衰老', '衰老', '长寿'),
    ('diet', '饮食', '膳食'),
    ('visa', '美签', '签证'),
    ('price', 'prices', 'pricing', '定价', '价格', '收费'),
    ('weather', '天气', '气象'),
    ('model', 'models', '模型'),
    ('release', 'releases', 'released', '发布'),
    ('earnings', '财报'),
    ('critical thinking', '批判性思维'),
    ('critical', '批判性'),
    ('thinking', '思维'),
)
_ALIAS_LOOKUP = {}
for _cluster in _BILINGUAL_ALIAS_CLUSTERS + _LOCATION_GROUPS:
    _cset = frozenset(_cluster)
    for _tok in _cluster:
        _ALIAS_LOOKUP[_tok] = _ALIAS_LOOKUP.get(_tok, frozenset()) | _cset

_CN_SPLIT_RE = re.compile(
    r'(?:请问|帮我|请帮我|麻烦|查一下|搜一下|看一下|解释下|解释一下|调研一下|了解一下|介绍一下|'
    r'怎么样|怎么看|是什么|为什么|有没有|能不能|到底|现在|目前|一下|关于|'
    r'[的了呢吗啊吧嘛呀哦和与及])+'
)
_JUNK_HOST_PATH_RULES = (
    ('accounts.google.com', ('/v3/signin', '/servicelogin', '/signin'), ('google account', 'signin', 'sign in', '登录')),
    ('support.google.com', ('/websearch/answer', '/maps', '/youtube/answer'), ('google help', 'google maps', 'youtube help', '谷歌帮助')),
    ('roote.ekispert.net', ('/',), ('ekispert', '駅すぱあと', '换乘')),
    ('azquotes.com', ('/',), ('azquotes', 'quotes', '名言', '语录')),
    ('dictionary.cambridge.org', ('/',), ('cambridge dictionary', '词典', 'dictionary')),
    ('merriam-webster.com', ('/',), ('merriam', '词典', 'dictionary')),
    ('dictionary.com', ('/',), ('dictionary', '词典')),
    ('collinsdictionary.com', ('/',), ('collins', 'dictionary', '词典')),
    ('arxiv.org', ('/login',), ('arxiv login',)),
)
_HIRAGANA_KATAKANA_RE = re.compile(r'[\u3040-\u309f\u30a0-\u30ff]')
_KNOWN_CN_COMPOUND_SPLITS = (
    '防水', '羽绒服', '抗衰老', '饮食', '中转站', '毛利', '毛利率', '远程桌面', '远程', '桌面',
    '行政发包制', '不可能三角', '核潜艇', '对潜通信', '批判性思维', '个人助理', '语音合成',
    '新特性', '最新版', '最新版本', '大语言模型', '大模型', '智能体', '公开会议', '会议安排',
    '牡丹园', '湘彬萱', '潇湘阁', '周黎安', '冯骥', '歼-35A', '歼35A', '歼-35', '歼35',
)


def _is_generic_junk_result(query_low, url, title, snippet):
    try:
        parsed = urlsplit(url)
    except ValueError:
        return True
    host = _normalize_host_ascii(parsed.hostname or '')
    path = (parsed.path or '/').lower()
    if host.endswith('wikipedia.org') and path in ('/wiki/1', '/wiki/1_(number)'):
        if not re.search(r'(?:数字\s*1|number\s*1|\bwiki/1\b)', query_low):
            return True
    if host == 'baike.baidu.com' and path.startswith('/item/1/'):
        if '数字1' not in query_low and '自然数' not in query_low:
            return True
    if host == 'arxiv.org' and path in ('/', '/archive', '/archive/'):
        if re.search(r'\b\d{4}\.\d{4,5}\b', query_low):
            return True
    for bad_host, prefixes, allow_cues in _JUNK_HOST_PATH_RULES:
        if host == bad_host or host.endswith('.' + bad_host):
            if any(path.startswith(pfx) for pfx in prefixes):
                if not any(cue in query_low for cue in allow_cues):
                    return True
    return False


def _token_in_text(token, text_low, url_low):
    if not token:
        return False
    is_ascii = token.isascii()
    if is_ascii:
        pat = re.escape(token)
        if re.fullmatch(r'\d{4}\.\d{4,5}', token):
            pat += r'(?:v\d+)?'
        pat = r'(?<![a-z0-9])' + pat + r'(?![a-z0-9])'
        return bool(re.search(pat, text_low) or re.search(pat, url_low))
    return (token in text_low) or (token in url_low)


def _extract_query_groups(query):
    """Parse original search query into (strong_groups, weak_groups, meta) for relevance gating."""
    raw = ' '.join(unicodedata.normalize('NFKC', str(query or '')).split())
    low = raw.lower()
    strong_groups = []
    weak_groups = []
    seen_canonical = set()

    def _add_group(tokens, *, weak=False, specificity=1, is_cjk_long=False, exact_phrase=''):
        cleaned = set()
        for t in tokens:
            t_low = str(t or '').strip().lower()
            if not t_low:
                continue
            cleaned.add(t_low)
            if t_low in _ALIAS_LOOKUP:
                cleaned.update(_ALIAS_LOOKUP[t_low])
        if not cleaned:
            return
        canon = tuple(sorted(cleaned))
        if canon in seen_canonical:
            return
        seen_canonical.add(canon)
        entry = {
            'tokens': frozenset(cleaned),
            'specificity': specificity,
            'is_cjk_long': is_cjk_long,
            'exact_phrase': exact_phrase.lower(),
        }
        if weak:
            weak_groups.append(entry)
        else:
            strong_groups.append(entry)

    ordinary_text = list(raw)
    # Fold spaced product/version spellings (iPhone 16 / iPhone16) into the same group.
    # Keep years and arXiv identifiers independent from adjacent descriptive words.
    for m in re.finditer(r'(?i)(?<![a-z0-9])([a-z]{2,20})\s+(\d{1,3}(?:\.\d+)*[a-z]?)(?![.a-z0-9])', raw):
        word, number = (part.lower() for part in m.groups())
        if word in _EN_STOPWORDS or word in _EN_WEAK_TOKENS:
            continue
        _add_group([word + ' ' + number, word + number, word + '-' + number], specificity=3)
        ordinary_text[m.start():m.end()] = ' ' * (m.end() - m.start())

    # Code / model / version / arXiv ID tokens, including CJK-prefix codes like 歼-35A / 运-20.
    for m in re.finditer(
        r'(?<![A-Za-z0-9])(?:\d{4}\.\d{4,5}(?:v\d+)?|[A-Za-z]{1,20}[-.]?\d+[A-Za-z0-9.-]*|'
        r'[歼运轰直][-]?\d+[A-Za-z0-9.-]*|\d+(?:\.\d+)*)(?![A-Za-z0-9])',
        ''.join(ordinary_text),
    ):
        tok = m.group(0).lower().rstrip('.-')
        ordinary_text[m.start():m.end()] = ' ' * (m.end() - m.start())
        if re.fullmatch(r'20[0-3]\d', tok):
            _add_group([tok], weak=True, specificity=1)
            continue
        variants = {tok, tok.replace('-', '')}
        code_parts = re.fullmatch(r'([a-z]+)-?(\d+[a-z0-9.]*)', tok)
        if code_parts:
            variants.add(' '.join(code_parts.groups()))
        if tok in _ALIAS_LOOKUP:
            variants.update(_ALIAS_LOOKUP[tok])
        _add_group(variants, weak=False, specificity=3)

    # Match bilingual phrases as one concept before considering their component words.
    for phrase in _ALIAS_LOOKUP:
        if ' ' in phrase:
            for m in re.finditer(r'(?<![a-z0-9])' + re.escape(phrase) + r'(?![a-z0-9])', low):
                _add_group([phrase], specificity=2)
                ordinary_text[m.start():m.end()] = ' ' * (m.end() - m.start())

    # 2. Pure ASCII words
    remainder = ''.join(ordinary_text)
    for m in re.finditer(r'(?<![A-Za-z0-9])[A-Za-z]{2,32}(?![A-Za-z0-9])', remainder):
        w = m.group(0).lower()
        if w in _EN_STOPWORDS:
            continue
        is_weak = w in _EN_WEAK_TOKENS and 'pricing' not in _ALIAS_LOOKUP.get(w, ())
        _add_group([w], weak=is_weak, specificity=1 if is_weak else 2)

    # 3. CJK spans (preserving 2-3 char proper names intact; splitting known compounds for 4+ chars)
    for run in re.findall(r'[\u3400-\u9fff]{2,}', remainder):
        # First check for known compound subterms inside long CJK runs (e.g., '防水羽绒服' -> '防水', '羽绒服')
        pieces = ([run] if len(run) <= 3 and not _CN_SPLIT_RE.fullmatch(run)
                  else [p for p in _CN_SPLIT_RE.split(run) if len(p) >= 2])
        for piece in pieces:
            if piece in _CN_WEAK_TOKENS and 'pricing' not in _ALIAS_LOOKUP.get(piece, ()):
                _add_group([piece], weak=True, specificity=1)
                continue
            if len(piece) <= 3:
                _add_group([piece], weak=False, specificity=3 if len(piece) == 3 else 2, exact_phrase=piece)
                continue
            # Length >= 4: check known compound splits first
            matched_subs = [kw for kw in _KNOWN_CN_COMPOUND_SPLITS if kw in piece and kw != piece]
            if matched_subs:
                rem = piece
                for kw in sorted(matched_subs, key=len, reverse=True):
                    if kw in rem:
                        _add_group([kw], weak=(kw in _CN_WEAK_TOKENS), specificity=2, exact_phrase=kw)
                        rem = rem.replace(kw, ' ')
                for left in re.findall(r'[\u3400-\u9fff]{2,}', rem):
                    if left in _CN_WEAK_TOKENS:
                        _add_group([left], weak=True, specificity=1)
                    else:
                        _add_group([left], weak=False, specificity=2, exact_phrase=left)
            else:
                # Split leading/trailing weak CJK modifiers (e.g. "产品标准版官方价格" -> weak 产品/官方/价格 + strong 标准版)
                rem = piece
                found_weak = []
                changed_edge = True
                while changed_edge and len(rem) >= 4:
                    changed_edge = False
                    for wt in sorted(_CN_WEAK_TOKENS, key=len, reverse=True):
                        if len(rem) - len(wt) >= 2 and rem.startswith(wt):
                            found_weak.append(wt)
                            rem = rem[len(wt):]
                            changed_edge = True
                            break
                        if len(rem) - len(wt) >= 2 and rem.endswith(wt):
                            found_weak.append(wt)
                            rem = rem[:-len(wt)]
                            changed_edge = True
                            break
                if found_weak and len(rem) >= 2:
                    for wt in found_weak:
                        _add_group([wt], weak=True, specificity=1)
                    if rem in _CN_WEAK_TOKENS:
                        _add_group([rem], weak=True, specificity=1)
                    elif len(rem) <= 3:
                        _add_group([rem], weak=False, specificity=3 if len(rem) == 3 else 2, exact_phrase=rem)
                    else:
                        _add_group([rem], weak=False, specificity=2, is_cjk_long=True, exact_phrase=rem)
                else:
                    # Keep full phrase + bigrams (require exact or >=2 bigram hits in matcher)
                    _add_group([piece], weak=False, specificity=2, is_cjk_long=True, exact_phrase=piece)

    meta = {
        'has_cjk': bool(re.search(r'[\u3400-\u9fff]', raw)),
        'has_kana': bool(_HIRAGANA_KATAKANA_RE.search(raw)),
        'mentions_japan': bool(re.search(r'日本|日语|日文|日剧|东京|大阪|japan|japanese', low)),
    }
    return strong_groups, weak_groups, meta


def _group_matches(group, title_low, snippet_low, url_low):
    """Return (matched: bool, in_title_or_url: bool, score: int)."""
    full_low = title_low + ' ' + snippet_low
    for tok in group['tokens']:
        in_t = _token_in_text(tok, title_low, url_low)
        if in_t:
            return True, True, group['specificity'] * 3
    if any(_token_in_text(tok, snippet_low, '') for tok in group['tokens']):
        return True, False, group['specificity'] * 2
    if (group.get('is_cjk_long') and len(group['exact_phrase']) >= 5
            and group['exact_phrase'] not in _KNOWN_CN_COMPOUND_SPLITS):
        phrase = group['exact_phrase']
        bigrams = [phrase[i:i + 2] for i in range(len(phrase) - 1)]
        bigrams = [bg for bg in dict.fromkeys(bigrams) if bg not in _CN_WEAK_TOKENS]
        if bigrams:
            need = max(3, math.ceil(len(bigrams) * 0.7))
            hits_t = sum(1 for bg in bigrams if bg in title_low)
            hits_all = sum(1 for bg in bigrams if bg in full_low)
            if hits_t >= need:
                return True, True, group['specificity'] * 2
            if hits_all >= need:
                return True, False, group['specificity']
    return False, False, 0


_MAX_OR_BRANCHES = 8


def _lookup_preset_news_match_spec(query):
    if not isinstance(query, str) or not query.strip():
        return None
    norm = ' '.join(unicodedata.normalize('NFKC', query).split())
    try:
        from . import watch_presets
    except Exception:
        return None
    return watch_presets.lookup_news_match_spec(norm)


def _split_boolean_or_branches(raw_query):
    """Split ONLY unquoted, standalone uppercase `OR` operators into validated non-empty branches.

    Returns a list of branch query strings (2.._MAX_OR_BRANCHES), or None if the query has no
    explicit OR operator or contains unsupported syntax (nesting, unmatched quotes, empty/vacuous
    branches, or branch count overflow), which conservatively falls back to single-query matching.
    """
    if not raw_query or 'OR' not in raw_query:
        return None
    quotes = {'"': '"', "'": "'", '“': '”', '‘': '’', '「': '」', '『': '』'}
    closing_quote = None
    has_unquoted_parens = False
    split_spans = []
    n = len(raw_query)
    i = 0
    while i < n:
        ch = raw_query[i]
        if closing_quote:
            if ch == '\\':
                i += 2
                continue
            if ch == closing_quote:
                closing_quote = None
            i += 1
            continue
        if ch in quotes and not (ch == "'" and i and raw_query[i - 1].isalnum()):
            closing_quote = quotes[ch]
        elif ch in '()':
            has_unquoted_parens = True
        elif raw_query[i:i + 2] == 'OR':
            before_ok = (i == 0) or raw_query[i - 1].isspace()
            after_ok = (i + 2 == n) or raw_query[i + 2].isspace()
            if before_ok and after_ok:
                split_spans.append((i, i + 2))
                i += 2
                continue
        i += 1
    if not split_spans:
        return None
    if closing_quote or has_unquoted_parens:
        return None
    branches = []
    pos = 0
    for start, end in split_spans:
        seg = raw_query[pos:start].strip()
        if not seg:
            return None
        branches.append(seg)
        pos = end
    tail = raw_query[pos:].strip()
    if not tail:
        return None
    branches.append(tail)
    if len(branches) < 2 or len(branches) > _MAX_OR_BRANCHES:
        return None
    return branches


def _evaluate_query_groups(strong_groups, weak_groups, meta, title_low, snippet_low, url_low,
                           *, require_all_weak_non_year=False):
    """Evaluate one compiled group set against a candidate.

    Returns (accepted: bool, matched_strong: int, score: int).
    """
    matched_strong = 0
    matched_high_spec = False
    score = 0
    for g in strong_groups:
        ok, in_t, pts = _group_matches(g, title_low, snippet_low, url_low)
        if ok:
            matched_strong += 1
            if g['specificity'] >= 3:
                matched_high_spec = True
            score += pts

    matched_weak_non_year = 0
    total_weak_non_year = 0
    missing_subject = False
    for g in weak_groups:
        is_year = all(re.fullmatch(r'20[0-3]\d', t) for t in g['tokens'])
        if not is_year:
            total_weak_non_year += 1
        ok, in_t, pts = _group_matches(g, title_low, snippet_low, url_low)
        if ok:
            if not is_year:
                matched_weak_non_year += 1
            score += 1 if not in_t else 2
        elif g['tokens'] & _LOCATION_TERMS or (not strong_groups and g['tokens'] & {'天气', '模型'}):
            missing_subject = True

    # Japanese kana guard for non-Japanese queries
    if (meta['has_cjk'] and not meta['has_kana'] and not meta['mentions_japan']
            and _HIRAGANA_KATAKANA_RE.search(title_low)):
        required_matches = matched_strong + (matched_weak_non_year if require_all_weak_non_year else 0)
        if required_matches < 2 and not matched_high_spec:
            return False, 0, 0

    n_strong = len(strong_groups)
    if n_strong == 0:
        if total_weak_non_year == 0:
            accepted = False
        elif require_all_weak_non_year:
            accepted = matched_weak_non_year == total_weak_non_year and not missing_subject
        else:
            accepted = matched_weak_non_year >= 1 and not missing_subject
    else:
        # A shared region, date or topical phrase cannot stand in for a missing merchant,
        # person or model version. Generic search words only affect ranking unless explicitly required.
        accepted = matched_strong == n_strong and not missing_subject
        if accepted and require_all_weak_non_year and total_weak_non_year > 0:
            accepted = matched_weak_non_year == total_weak_non_year
    return accepted, matched_strong, score


def _compile_query_matcher(raw_query):
    """Compile query into either a preset subject+topics matcher, OR branch list, or single matcher."""
    preset_spec = _lookup_preset_news_match_spec(raw_query)
    if preset_spec is not None:
        # Evaluate the language guard on the whole subject/topic pair.
        return 'preset', [_extract_query_groups(f"{preset_spec['subject']} {topic}")
                          for topic in preset_spec['topics']]
    branches = _split_boolean_or_branches(raw_query)
    if branches is not None:
        compiled = []
        valid = True
        for b in branches:
            sg, wg, meta = _extract_query_groups(b)
            non_year_weak = sum(
                1 for g in wg if not all(re.fullmatch(r'20[0-3]\d', t) for t in g['tokens'])
            )
            if not sg and non_year_weak == 0:
                valid = False
                break
            compiled.append((sg, wg, meta))
        if valid and compiled:
            return 'or', compiled
    return 'single', _extract_query_groups(raw_query)


def _location_group_in_text(group, text_low):
    return any(_token_in_text(tok, text_low, '') for tok in group)


def _commercial_location_conflict(targets, peers, title_low, snippet_low):
    if not targets:
        return False
    # A location-bearing title takes precedence. A neutral title leaves the
    # decision to the snippet. In either field a comparison may include the target.
    for field in (title_low, snippet_low):
        mentioned = {group for group in peers if _location_group_in_text(group, field)}
        if mentioned:
            return mentioned.isdisjoint(targets)
    return False


def _evaluate_commercial_single(strong_groups, weak_groups, meta, raw_query, title_low, snippet_low, url_low,
                                *, require_all_weak_non_year=False):
    """Two-tier bounded relevance gate for commercial semantic search (PA-143).

    Returns (tier: int, matched_strong: int, score: int) where tier=2 is strict match,
    tier=1 is bounded semantic recall, and tier=0 is rejected.
    """
    query_tokens = {token for group in strong_groups + weak_groups for token in group['tokens']}
    query_countries = [g for g in _COUNTRY_LOCATION_GROUPS if not query_tokens.isdisjoint(g)]
    query_cities = [g for g in _CITY_LOCATION_GROUPS if not query_tokens.isdisjoint(g)]
    visible_low = title_low + ' ' + snippet_low

    if (_commercial_location_conflict(query_countries, _COUNTRY_LOCATION_GROUPS, title_low, snippet_low)
            or _commercial_location_conflict(query_cities, _CITY_LOCATION_GROUPS, title_low, snippet_low)):
        return 0, 0, 0

    n_strong = len(strong_groups)
    strict_location_only = bool(query_cities or len(query_countries) > 1 or (query_countries and n_strong <= 1))
    if strict_location_only:
        all_targets = query_countries + query_cities
        if not all(_location_group_in_text(g, visible_low) for g in all_targets):
            return 0, 0, 0

    # Tier 2 uses the original strict match for the single query or OR/preset branch.
    strict_ok, strict_strong, strict_score = _evaluate_query_groups(
        strong_groups, weak_groups, meta, title_low, snippet_low, url_low,
        require_all_weak_non_year=require_all_weak_non_year,
    )
    if strict_ok:
        return 2, strict_strong, strict_score

    # Tier 1 is reserved for ordinary single queries with at least two strong groups.
    if require_all_weak_non_year or strict_location_only or n_strong < 2 or _STANDALONE_OR_RE.search(raw_query):
        return 0, 0, 0
    if (meta['has_cjk'] and not meta['has_kana'] and not meta['mentions_japan']
            and _HIRAGANA_KATAKANA_RE.search(title_low) and strict_strong == strict_score == 0):
        return 0, 0, 0

    # Check strong-group hits strictly on visible title/snippet (URL-only hits never qualify for Tier 1)
    vis_matched = 0
    vis_score = 0
    missed_groups = []
    for g in strong_groups:
        ok, _, pts = _group_matches(g, title_low, snippet_low, '')
        if ok:
            vis_matched += 1
            vis_score += pts
        else:
            missed_groups.append(g)
    for wg in weak_groups:
        ok, in_t, _ = _group_matches(wg, title_low, snippet_low, '')
        if ok:
            vis_score += 2 if in_t else 1

    # Tier 1 Case A: all strong groups matched visibly; only a single country term was omitted
    if vis_matched == n_strong:
        return 1, vis_matched, vis_score

    # Tier 1 Case B: at most 1 strong group missed (>=2 matched) WITH explicit semantic cue + location evidence
    if vis_matched >= max(2, n_strong - 1) and len(missed_groups) == 1:
        missed_tokens = missed_groups[0]['tokens']
        cue_hit = False
        for key_tok, cues in _COMMERCIAL_TIER1_SEMANTIC_CUES.items():
            if key_tok in missed_tokens and any(_token_in_text(c, visible_low, '') for c in cues):
                cue_hit = True
                break
        if not cue_hit:
            return 0, 0, 0
        if query_countries and not _location_group_in_text(query_countries[0], visible_low):
            # '国内' acts as weak evidence ONLY when query explicitly has both '中国' and '国内'
            # and visible text has no conflicting country (already verified above).
            query_has_cn_domestic = (
                '中国' in query_countries[0]
                and any('国内' in wg['tokens'] for wg in weak_groups)
            )
            if not (query_has_cn_domestic and _token_in_text('国内', visible_low, '')):
                return 0, 0, 0
        return 1, vis_matched, vis_score

    return 0, 0, 0


def _unique_search_results(rows, limit):
    chosen, seen_urls, seen_titles = [], set(), set()
    if limit <= 0:
        return chosen
    for row in rows:
        title_key = re.sub(r'\s+', '', str(row.get('title') or '')).casefold()
        if not title_key or row['url'] in seen_urls or title_key in seen_titles:
            continue
        chosen.append(row)
        seen_urls.add(row['url'])
        seen_titles.add(title_key)
        if len(chosen) == limit:
            break
    return chosen


def filter_search_results(query, items, *, limit=5, deadline=None, commercial=False):
    """Filter and rank search candidates against the original query BEFORE truncating to limit."""
    if not items:
        return []
    raw_query = ' '.join(unicodedata.normalize('NFKC', str(query or '')).split())
    query_low = raw_query.lower()
    mode, compiled = _compile_query_matcher(raw_query)
    branches = (compiled,) if mode == 'single' else compiled

    scored = []
    for idx, item in enumerate(items):
        if deadline is not None:
            remaining(deadline)
        url = str(item.get('url') or '')
        if not url or is_blocked_public_url(url):
            continue
        title = str(item.get('title') or '')
        snippet = str(item.get('snippet') or '')
        if _is_generic_junk_result(query_low, url, title, snippet):
            continue
        title_low = unicodedata.normalize('NFKC', title).casefold()
        snippet_low = unicodedata.normalize('NFKC', snippet).casefold()
        try:
            parsed = urlsplit(url)
            url_low = ((parsed.hostname or '') + ' ' + unquote(parsed.path)).casefold()
        except ValueError:
            url_low = ''

        best = None
        for sg, wg, meta in branches:
            if commercial:
                tier, matched_strong, score = _evaluate_commercial_single(
                    sg, wg, meta, raw_query, title_low, snippet_low, url_low,
                    require_all_weak_non_year=(mode != 'single'),
                )
            else:
                accepted, matched_strong, score = _evaluate_query_groups(
                    sg, wg, meta, title_low, snippet_low, url_low,
                    require_all_weak_non_year=(mode != 'single'),
                )
                tier = 2 if accepted else 0
            rank = (tier, matched_strong, score)
            if tier and (best is None or rank > best):
                best = rank

        if best is None:
            continue
        is_direct = 0 if (urlsplit(url).hostname or '').lower() == 'news.google.com' else 1
        pub_key = str(item.get('published_at') or '')
        scored.append((*best, is_direct, pub_key, -idx, item))

    scored.sort(key=lambda row: row[:-1], reverse=True)
    if commercial:
        return _unique_search_results((row[-1] for row in scored), limit)
    return [row[-1] for row in scored[:limit]]


def _sanitize_validator(value):
    if not isinstance(value, str):
        return ''
    s = value.strip()
    if not s or len(s) > 256 or re.search(r'[\x00-\x1f\x7f]', s):
        return ''
    try:
        s.encode('ascii')
    except UnicodeEncodeError:
        return ''
    return s


def validate_public_url(value, *, reject_secret_query=True, keep_fragment=False, https_only=False):
    """Offline public URL validation used by explicit /watch add https://... (strictly before any network I/O)."""
    normalized = normalize_url(value, keep_fragment=keep_fragment, https_only=https_only)
    if reject_secret_query:
        parsed = urlsplit(value)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if '=' in parsed.fragment:
            params.update(parse_qs(parsed.fragment, keep_blank_values=True))
        for k in params:
            low = k.strip().lower()
            if low in _SECRET_QUERY_KEYS or low.endswith(('_token', '_key', '_secret', '_sig')):
                raise WebError('公开订阅链接不能包含鉴权令牌或私密签名参数。')
    return normalized


def _parse_iso_or_rfc_date(raw):
    text = str(raw or '').strip()
    if not text:
        return ''
    ts, d_str = _parse_pubdate(text)
    if d_str:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec='seconds')
    try:
        dt = datetime.fromisoformat(text.replace('Z', '+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec='seconds')
    except ValueError:
        pass
    m = re.search(r'\b(20\d{2})[-/.](0?[1-9]|1[0-2])[-/.](0?[1-9]|[12]\d|3[01])\b', text)
    if m:
        return f'{int(m.group(1)):04d}-{int(m.group(2)):02d}-{int(m.group(3)):02d}T00:00:00+00:00'
    return ''


class _WatchFeedTreeBuilder(ET.TreeBuilder):
    def __init__(self):
        super().__init__()
        self.depth = self.elements = 0

    def start(self, tag, attrs):
        self.depth += 1
        self.elements += 1
        if self.depth > _XML_MAX_DEPTH:
            raise WebError('订阅源 XML 嵌套层级过深，已拒绝解析。')
        if self.elements > _XML_MAX_ELEMENTS:
            raise WebError('订阅源 XML 节点数量超出安全上限，已拒绝解析。')
        return super().start(tag, attrs)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)

    def doctype(self, name, pubid, system):
        raise WebError('订阅源包含不安全的 XML 实体或 DTD 声明，已拒绝解析。')


def _parse_xml_safe(body):
    """Parse bounded RSS/Atom input without accepting DTDs in any encoding."""
    if not isinstance(body, (bytes, bytearray)) or not body:
        raise WebError('订阅源返回空内容。')
    data = bytes(body)
    # Expat supports declared single-byte encodings. For wide encodings scan
    # and parse the same Unicode text, preserving the original declaration.
    if data.startswith((b'\xff\xfe\x00\x00', b'\x00\x00\xfe\xff')):
        encoding = 'utf-32'
    elif data.startswith((b'\xff\xfe', b'\xfe\xff')):
        encoding = 'utf-16'
    elif data.startswith((b'<\x00\x00\x00', b'\x00\x00\x00<')):
        encoding = 'utf-32-le' if data[0] else 'utf-32-be'
    elif data.startswith((b'<\x00', b'\x00<')):
        encoding = 'utf-16-le' if data[0] else 'utf-16-be'
    else:
        encoding = None
    try:
        source = data.decode(encoding) if encoding else data
        forbidden = r'<!\s*(?:DOCTYPE|ENTITY)' if encoding else br'<!\s*(?:DOCTYPE|ENTITY)'
        if re.search(forbidden, source, re.I):
            raise WebError('订阅源包含不安全的 XML 实体或 DTD 声明，已拒绝解析。')
        return ET.fromstring(source, parser=ET.XMLParser(target=_WatchFeedTreeBuilder()))
    except (ET.ParseError, ValueError, LookupError):
        raise WebError('订阅源 XML 格式或编码无效，无法解析。') from None


def _check_json_depth(obj, depth=0):
    if depth > _JSON_MAX_DEPTH:
        raise WebError('JSON 响应嵌套层级超出安全上限。')
    if isinstance(obj, dict):
        for v in obj.values():
            _check_json_depth(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_json_depth(v, depth + 1)


class _HtmlUpdatesParser(HTMLParser):
    """Extract stable changelog/update headings & links while ignoring nav/header/footer/script boilerplate."""
    SKIP_TAGS = {'script', 'style', 'noscript', 'svg', 'nav', 'footer', 'header', 'aside'}

    def __init__(self, base_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._skip_depth = 0
        self._in_heading = False
        self._in_li_or_p = False
        self._heading_buf = []
        self._heading_href = ''
        self._block_buf = []
        self._block_href = ''
        self._cur_href = ''
        self.entries = []
        self.title_buf = []
        self._in_title = False
        self.body_text_parts = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attrs_d = dict(attrs)
        if tag in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if tag == 'title':
            self._in_title = True
        elif tag in ('h1', 'h2', 'h3', 'h4'):
            self._in_heading = True
            self._heading_buf = []
            self._heading_href = attrs_d.get('id', '')
            if self._heading_href:
                self._heading_href = urljoin(self.base_url, '#' + self._heading_href)
        elif tag in ('p', 'li', 'article'):
            self._in_li_or_p = True
            self._block_buf = []
            self._block_href = ''
        elif tag == 'a':
            href = (attrs_d.get('href') or '').strip()
            if href and not href.startswith(('javascript:', 'mailto:')):
                full = urljoin(self.base_url, href)
                self._cur_href = full
                if self._in_heading:
                    self._heading_href = full
                elif self._in_li_or_p and not self._block_href:
                    self._block_href = full

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if tag == 'title':
            self._in_title = False
        elif tag in ('h1', 'h2', 'h3', 'h4') and self._in_heading:
            self._in_heading = False
            title = ' '.join(''.join(self._heading_buf).split())[:220]
            if len(title) >= 4:
                self.entries.append({'title': title, 'url': self._heading_href or self.base_url, 'summary': ''})
            self._heading_buf = []
            self._heading_href = ''
        elif tag in ('p', 'li', 'article') and self._in_li_or_p:
            self._in_li_or_p = False
            txt = ' '.join(''.join(self._block_buf).split())[:420]
            if txt:
                if self.entries and not self.entries[-1]['summary'] and len(txt) >= 12:
                    self.entries[-1]['summary'] = txt
                elif re.search(r'\b20\d{2}[-/.]\d{1,2}[-/.]\d{1,2}\b', txt) and len(txt) >= 16:
                    self.entries.append({'title': txt[:140], 'url': self._block_href or self.base_url, 'summary': txt})
            self._block_buf = []
            self._block_href = ''
        elif tag == 'a':
            self._cur_href = ''

    def handle_data(self, data):
        if self._skip_depth > 0 or not data:
            return
        if self._in_title:
            self.title_buf.append(data)
            return
        self.body_text_parts.append(data)
        if self._in_heading:
            self._heading_buf.append(data)
        elif self._in_li_or_p:
            self._block_buf.append(data)


def transport(url, address, timeout, max_bytes, *, extra_headers=None, allow_proxy=True, pdf_max_bytes=None):
    parsed = urlsplit(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    connection = http.client.HTTPConnection(host, port, timeout=min(timeout, 6))
    raw = None
    watchdog = None
    watchdog_fired = threading.Event()
    stage = 'connect'
    raw_total = 0
    deadline = time.monotonic() + timeout
    try:
        # No further hostname resolution; the numeric address was already validated.
        raw = open_socket(address, port, parsed.scheme, min(remaining(deadline, stage='connect'), 6), allow_proxy=allow_proxy)
        if parsed.scheme == 'https':
            stage = 'tls'
            raw.settimeout(min(remaining(deadline, stage='tls'), 6))
            context = ssl.create_default_context()
            context.set_alpn_protocols(['http/1.1'])
            raw = context.wrap_socket(raw, server_hostname=host)
        connection.sock = raw

        def interrupt():
            watchdog_fired.set()
            try:
                raw.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        watchdog = threading.Timer(remaining(deadline, stage='ttfb'), interrupt)
        watchdog.daemon = True
        watchdog.start()
        stage = 'ttfb'
        path = parsed.path + (('?' + parsed.query) if parsed.query else '')
        accept_hdr = 'text/html,application/xhtml+xml,text/plain,application/rss+xml,application/atom+xml,application/xml,application/json;q=0.9'
        if pdf_max_bytes:
            accept_hdr += ',application/pdf;q=0.8'
        req_headers = {
            'User-Agent': USER_AGENT,
            'Accept-Encoding': 'gzip, identity' if _is_wechat_article_url(url) else 'identity',
            'Accept': accept_hdr,
        }
        if _is_wechat_article_url(url):
            req_headers['Accept-Language'] = 'zh-CN,zh;q=0.9'
        if isinstance(extra_headers, dict):
            for hk, hv in extra_headers.items():
                if hk in ('If-None-Match', 'If-Modified-Since'):
                    clean_v = _sanitize_validator(hv)
                    if clean_v:
                        req_headers[hk] = clean_v
        connection.request('GET', path, headers=req_headers)
        response = connection.getresponse()
        if watchdog_fired.is_set():
            raise WebError(
                '网页读取超出本地时间预算，已中止。',
                code='local_budget_timeout',
                origin='local',
                stage='ttfb',
                retryable=True,
            )
        headers = {key.lower(): value for key, value in response.getheaders()}
        raw_status = response.status
        # HTTPResponse uses int. Test/adapter responses may carry a numeric string.
        status = int(raw_status) if isinstance(raw_status, (str, int)) and re.fullmatch(r'[1-5][0-9]{2}', str(raw_status)) else 0
        if status in (204, 304) or 100 <= status < 200:
            return {'status': raw_status, 'headers': headers, 'body': b''}
        ce = headers.get('content-encoding', '').strip().lower()
        if ce not in {'', 'identity', 'gzip', 'deflate'}:
            raise WebError('网页返回了不支持的压缩格式，未读取正文。')
        resp_ct = str(headers.get('content-type') or '')[:200]
        pdf_eligible = bool(
            pdf_max_bytes
            and pdf_max_bytes > max_bytes
            and _is_pdf_header_eligible(url, resp_ct)
        )
        pdf_magic_verified = None
        active_limit = max_bytes
        transfer = headers.get('transfer-encoding', '').strip().lower()
        if transfer not in ('', 'identity', 'chunked'):
            raise WebError('网页返回了不支持的传输编码，未读取正文。')
        has_cl = 'content-length' in headers and transfer != 'chunked'
        try:
            declared = int(headers['content-length']) if has_cl else 0
        except ValueError:
            raise WebError('网页返回了无效的内容长度。') from None
        declared_cap = pdf_max_bytes if pdf_eligible else max_bytes
        if declared < 0:
            raise WebError('网页返回了无效的内容长度。')
        if declared > declared_cap:
            limit_mib = max(1, declared_cap // (1024 * 1024))
            raise WebError(
                f'网页内容超过{limit_mib} MiB读取上限，未读取正文。',
                code='size_limit',
                origin='policy',
                stage='size',
                retryable=False,
                declared_bytes=declared,
                content_type=resp_ct,
                is_pdf_hint=(True if pdf_eligible else None),
            )
        stage = 'body'
        decoded = bytearray()
        head_buf = bytearray()
        decompressor = None
        if ce == 'gzip':
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif ce == 'deflate':
            decompressor = zlib.decompressobj()
        while True:
            if response.isclosed():
                break
            if watchdog_fired.is_set():
                raise WebError(
                    '网页读取超出本地时间预算，已中止。',
                    code='local_budget_timeout',
                    origin='local',
                    stage='body',
                    retryable=True,
                    downloaded_bytes=raw_total,
                )
            remaining(deadline, stage='body', downloaded_bytes=raw_total)
            limit_mib = max(1, active_limit // (1024 * 1024))
            read_cap = min(65536, active_limit + 1 - raw_total)
            if read_cap <= 0:
                raise WebError(
                    f'网页内容超过{limit_mib} MiB读取上限，未读取正文。',
                    code='size_limit',
                    origin='policy',
                    stage='size',
                    retryable=False,
                    declared_bytes=(declared if has_cl else None),
                    downloaded_bytes=raw_total,
                    content_type=resp_ct,
                    is_pdf_hint=(pdf_magic_verified if pdf_magic_verified is not None else (True if pdf_eligible else None)),
                )
            chunk = response.read1(read_cap)
            if not chunk:
                if watchdog_fired.is_set():
                    raise WebError(
                        '网页读取超出本地时间预算，已中止。',
                        code='local_budget_timeout',
                        origin='local',
                        stage='body',
                        retryable=True,
                        downloaded_bytes=raw_total,
                    )
                break
            raw_total += len(chunk)
            pending = chunk
            while pending:
                if decompressor is None:
                    out = pending
                    pending = b''
                else:
                    # Inspect only five decoded bytes before choosing the larger limit.
                    budget = 5 - len(head_buf) if pdf_eligible else active_limit + 1 - len(decoded)
                    try:
                        out = decompressor.decompress(pending, budget)
                    except zlib.error:
                        raise WebError('网页压缩内容损坏，未读取正文。') from None
                    pending = decompressor.unconsumed_tail
                    if decompressor.unused_data:
                        raise WebError('网页压缩内容包含未支持的附加数据。')
                if pdf_eligible:
                    head_buf.extend(out[:5 - len(head_buf)])
                    if len(head_buf) == 5:
                        pdf_eligible = False
                        if head_buf == b'%PDF-':
                            pdf_magic_verified = True
                            active_limit = pdf_max_bytes
                        else:
                            pdf_magic_verified = False
                            if declared > active_limit:
                                raise WebError(
                                    f'网页内容超过{limit_mib} MiB读取上限，未读取正文。',
                                    code='size_limit',
                                    origin='policy',
                                    stage='size',
                                    retryable=False,
                                    declared_bytes=(declared if has_cl else None),
                                    downloaded_bytes=raw_total,
                                    content_type=resp_ct,
                                    is_pdf_hint=False,
                                )
                if len(decoded) + len(out) > active_limit or raw_total > active_limit:
                    limit_mib = max(1, active_limit // (1024 * 1024))
                    raise WebError(
                        f'网页内容超过{limit_mib} MiB读取上限，未读取正文。',
                        code='size_limit',
                        origin='policy',
                        stage='size',
                        retryable=False,
                        declared_bytes=(declared if has_cl else None),
                        downloaded_bytes=raw_total,
                        content_type=resp_ct,
                        is_pdf_hint=(pdf_magic_verified if pdf_magic_verified is not None else (True if pdf_eligible else None)),
                    )
                decoded.extend(out)
        if watchdog_fired.is_set():
            raise WebError(
                '网页读取超出本地时间预算，已中止。',
                code='local_budget_timeout',
                origin='local',
                stage='body',
                retryable=True,
                downloaded_bytes=raw_total,
            )
        if has_cl and raw_total < declared:
            raise WebError(
                '远端网页响应中断，未完整收到声明长度的内容。',
                code='remote_connection_drop',
                origin='remote',
                stage='body',
                retryable=True,
                declared_bytes=declared,
                downloaded_bytes=raw_total,
                content_type=resp_ct,
                is_pdf_hint=(pdf_magic_verified if pdf_magic_verified is not None else (True if pdf_eligible else None)),
            )
        if decompressor is not None and not decompressor.eof:
            raise WebError(
                '网页压缩内容不完整，未读取正文。',
                code='remote_connection_drop',
                origin='remote',
                stage='body',
                retryable=True,
                downloaded_bytes=raw_total,
            )
        return {'status': response.status, 'headers': headers, 'body': bytes(decoded)}
    except WebError:
        raise
    except (OSError, http.client.HTTPException, EOFError) as exc:
        raise _classify_transport_error(
            exc, stage=stage, watchdog_fired=watchdog_fired, downloaded_bytes=raw_total,
        ) from None
    finally:
        if watchdog:
            watchdog.cancel()
        connection.close()
        if raw is not None:
            raw.close()


class PageText(HTMLParser):
    BLOCKS = {'p', 'div', 'section', 'article', 'main', 'li', 'h1', 'h2', 'h3', 'h4', 'br', 'tr'}
    EXCLUDE = {'script', 'style', 'nav', 'footer', 'header', 'aside', 'form', 'noscript', 'svg', 'iframe', 'template'}
    VOID_TAGS = {'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'}

    def __init__(self, *, wechat_article=False):
        super().__init__(convert_charrefs=True)
        self.wechat_article = wechat_article
        self.parts, self.title_parts, self.stack = [], [], []
        self.hidden = 0
        self.in_title = False
        self.in_head = False
        self.og_title = ''
        self.og_description = ''
        self.article_title_parts = []
        self.article_author_parts = []
        self.js_content_parts = []
        self._js_content_depth = 0
        self._activity_name_depth = 0
        self._js_name_depth = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'meta':
            prop = (attrs.get('property') or attrs.get('name') or '').strip().lower()
            content = (attrs.get('content') or '').strip()
            if prop == 'og:title' and content and not self.og_title:
                self.og_title = content
            elif prop in {'og:description', 'description'} and content and not self.og_description:
                self.og_description = content
        elem_id = (attrs.get('id') or '').strip()
        classes = set((attrs.get('class') or '').split())
        is_wx_body = self.wechat_article and (elem_id == 'js_content' or 'rich_media_content' in classes)
        style = attrs.get('style', '') or ''
        # WeChat Official Account pages put `visibility: hidden; opacity: 0;` on `#js_content`
        # to avoid FOUC before client JS reveals it. Never discard the article body for that.
        style_hidden = (
            bool(re.search(r'display\s*:\s*none', style, re.I))
            if is_wx_body
            else bool(re.search(r'display\s*:\s*none|visibility\s*:\s*hidden', style, re.I))
        )
        hide = tag in self.EXCLUDE or 'hidden' in attrs or attrs.get('aria-hidden') == 'true' or style_hidden
        if tag not in self.VOID_TAGS:
            self.stack.append((tag, hide, is_wx_body, elem_id == 'activity-name', elem_id == 'js_name'))
            if hide:
                self.hidden += 1
            if is_wx_body:
                self._js_content_depth += 1
            if elem_id == 'activity-name':
                self._activity_name_depth += 1
            if elem_id == 'js_name':
                self._js_name_depth += 1
        if tag == 'title':
            self.in_title = True
        if tag == 'head':
            self.in_head = True
        if tag in self.BLOCKS and not self.hidden and not self.in_head:
            self.parts.append('\n')
            if self._js_content_depth > 0:
                self.js_content_parts.append('\n')

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if self.stack and self.stack[-1][0] == tag:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == 'title':
            self.in_title = False
        if tag == 'head':
            self.in_head = False
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                popped = self.stack[index:]
                self.hidden -= sum(int(item[1]) for item in popped)
                self._js_content_depth -= sum(int(item[2]) for item in popped)
                self._activity_name_depth -= sum(int(item[3]) for item in popped)
                self._js_name_depth -= sum(int(item[4]) for item in popped)
                del self.stack[index:]
                break
        if tag in self.BLOCKS and not self.hidden and not self.in_head:
            self.parts.append('\n')
            if self._js_content_depth > 0:
                self.js_content_parts.append('\n')

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        if not self.hidden and not self.in_head and not self.in_title:
            self.parts.append(data)
            if self._js_content_depth > 0:
                self.js_content_parts.append(data)
            if self._activity_name_depth > 0:
                self.article_title_parts.append(data)
            if self._js_name_depth > 0:
                self.article_author_parts.append(data)

    @staticmethod
    def _normalize_lines(chunks):
        text = '\n'.join(' '.join(line.split()) for line in ''.join(chunks).splitlines())
        return re.sub(r'\n{3,}', '\n\n', text).strip()

    def result(self):
        title = ' '.join(''.join(self.title_parts).split())[:300]
        if not title:
            title = ' '.join(''.join(self.article_title_parts).split())[:300]
        if not title and self.og_title:
            title = ' '.join(self.og_title.split())[:300]
        js_body = self._normalize_lines(self.js_content_parts)
        if len(js_body) >= 20:
            author = ' '.join(''.join(self.article_author_parts).split())[:100]
            header = []
            if title:
                header.append('标题：' + title)
            if author:
                header.append('公众号：' + author)
            text = ('\n'.join(header) + '\n\n' + js_body).strip() if header else js_body
            return title, text
        text = self._normalize_lines(self.parts)
        return title, text


def _extract_wechat_fallback_text(raw_html, parser):
    """Safely extract plain text for WeChat image-text (`小绿书`) posts when `#js_content` is empty."""
    chunks = []
    title = parser.og_title or ' '.join(''.join(parser.article_title_parts).split())[:300]
    author = ' '.join(''.join(parser.article_author_parts).split())[:100]
    if title:
        chunks.append('标题：' + title)
    if author:
        chunks.append('公众号：' + author)
    # Plain string extraction from WeChat's `content_noencode: JsDecode('...')` (never eval).
    m_cn = re.search(r"content_noencode\s*:\s*JsDecode\(\s*'([^']{20,40000})'\s*\)", raw_html)
    body = ''
    if m_cn:
        raw_str = m_cn.group(1)
        raw_str = (raw_str
                   .replace('\\x0a', '\n').replace('\\n', '\n')
                   .replace('\\x26', '&').replace('\\x3c', '<').replace('\\x3e', '>')
                   .replace('\\x22', '"').replace('\\x27', "'").replace('\\/', '/'))
        body = html.unescape(re.sub(r'<[^>]+>', '', raw_str)).strip()
        body = re.sub(r'\n{3,}', '\n\n', body)
    elif parser.og_description and len(parser.og_description.strip()) >= 20:
        body = html.unescape(parser.og_description).strip()
    if not body:
        return title, ''
    chunks.append(body)
    return title, '\n\n'.join(chunks).strip()


def decode_body(body, content_type):
    charset = re.search(r'charset\s*=\s*[\"\']?([a-zA-Z0-9_-]+)', content_type)
    if not charset:
        charset = re.search(r'charset\s*=\s*[\"\']?([a-zA-Z0-9_-]+)', body[:8192].decode('ascii', 'ignore'))
    encoding = charset.group(1).lower() if charset else 'utf-8'
    encoding = {'gb2312': 'gb18030', 'gbk': 'gb18030'}.get(encoding, encoding)
    if encoding not in {'utf-8', 'utf8', 'utf-8-sig', 'gb18030', 'big5', 'iso-8859-1', 'latin-1', 'windows-1252', 'ascii'}:
        raise WebError('网页文字编码暂不支持，未提供不可靠的乱码正文。')
    try:
        return body.decode(encoding)
    except UnicodeError:
        raise WebError('网页文字编码无法识别，未提供不可靠的乱码正文。') from None


_HTML_IN_PLAIN_RE = re.compile(
    r'</?(?:html|head|body|div|span|p|a|script|style|nav|header|footer|section|article|h[1-6]|ul|li|table|form|input|meta|link)\b[^>]*>',
    re.I,
)
_BOILERPLATE_LINE_RE = re.compile(
    r'^(?:log\s*in(?:\s*sign\s*up)?|sign\s*in|sign\s*up|create\s+account|forgot\s+password\??|'
    r'skip\s+to\s+main\s+content|continue\s+with\s+(?:google|apple|github|email)|'
    r'accept\s+all\s+cookies|manage\s+cookies|cookie\s+policy|privacy\s+policy|terms\s+of\s+service|'
    r'post|log\s*in\s*/\s*sign\s*up|登录|注册|跳过导航)$',
    re.I,
)
_LOGIN_WALL_TITLE_RE = re.compile(
    r'^\s*(?:sign\s*in(?:\s+to\s+continue|\s*[-|·].*)?|log\s*in(?:\s+to\s+continue|\s*[-|·].*)?|'
    r'login(?:\s+required)?|create\s+(?:an?\s+)?account|just\s+a\s+moment\.{0,3}|'
    r'verify\s+you\s+are\s+human|attention\s+required!?|access\s+denied|security\s+check|'
    r'请先登录|用户登录|账号登录|安全验证|访问验证)\s*$',
    re.I,
)
_LOGIN_TEMPLATE_CUE_RE = re.compile(
    r'sign\s*in\s+to\s+continue|log\s*in\s+to\s+continue|please\s+sign\s*in|please\s+log\s*in|'
    r'enter\s+your\s+password|create\s+an?\s+account\s+to\s+continue|continue\s+with\s+google|'
    r'forgot\s+(?:your\s+)?password|verify\s+you\s+are\s+human|complete\s+the\s+captcha|'
    r'security\s+check|access\s+denied|请先登录|登录后查看全文|扫码登录|输入密码登录',
    re.I,
)


def _strip_page_boilerplate(text, *, preserve_body=False):
    if preserve_body or not text:
        return text
    out = []
    blank_run = 0
    for raw_line in text.splitlines():
        line = ' '.join(raw_line.split())
        if not line:
            if blank_run == 0 and out:
                out.append('')
            blank_run += 1
            continue
        if _BOILERPLATE_LINE_RE.fullmatch(line):
            continue
        blank_run = 0
        out.append(line)
    return '\n'.join(out).strip()


def _is_login_or_challenge_wall(title, extracted, *, has_wx_body=False):
    if has_wx_body:
        return False
    markers = (
        r'captcha|verify you are human|just a moment|access denied|security check|'
        r'验证(?:码|身份)|环境异常|访问过于频繁|请在微信客户端打开|需(?:要)?登录|请先登录|'
        r'login required|sign in to continue'
    )
    head = (title or '') + '\n' + (extracted or '')[:1500]
    if (len(extracted) < 2500 and re.search(markers, head, re.I)
            and (_LOGIN_WALL_TITLE_RE.fullmatch(title or '') or len(extracted) < 80
                 or re.search(r'^(?:' + markers + r')', extracted, re.I))):
        return True
    # Long login/captcha templates (> 2500 chars): catch wall titles or repeated login-wall prompts
    # while preserving legitimate technical articles ABOUT login/auth architecture.
    if title and _LOGIN_WALL_TITLE_RE.match(title):
        cue_hits = len(_LOGIN_TEMPLATE_CUE_RE.findall(extracted[:6000]))
        if cue_hits >= 1 or len(extracted) < 8000:
            return True
    cue_hits_head = len(_LOGIN_TEMPLATE_CUE_RE.findall(extracted[:2500]))
    cue_hits_all = len(_LOGIN_TEMPLATE_CUE_RE.findall(extracted[:10000]))
    if cue_hits_head >= 3 or cue_hits_all >= 5:
        lines = [ln.strip() for ln in extracted[:6000].splitlines() if ln.strip()]
        long_prose = sum(1 for ln in lines if len(ln) >= 90 and not _LOGIN_TEMPLATE_CUE_RE.search(ln))
        if long_prose < 4:
            return True
    return False


def parsed_page(body, content_type, *, url=''):
    text = decode_body(body, content_type)
    mime = content_type.split(';', 1)[0].strip().lower()
    is_wx = _is_wechat_article_url(url)
    has_wx_body = False
    plain_html = mime == 'text/plain' and (
        re.match(r'(?is)^(?:<!doctype\s+html|<!--|<(?:html|head|body|article|div|p|script|style)\b)', text.lstrip('\ufeff \t\r\n')[:2000])
        or len(_HTML_IN_PLAIN_RE.findall(text[:6000])) >= 4
    )
    is_plain_text = False
    if mime in {'text/html', 'application/xhtml+xml'} or plain_html:
        parser = PageText(wechat_article=is_wx); parser.feed(text); parser.close()
        title, extracted = parser.result()
        has_wx_body = len(PageText._normalize_lines(parser.js_content_parts)) >= 20
        if is_wx and not has_wx_body and re.search(r'wappoc_appmsgcaptcha|secitptpage|环境异常|访问过于频繁|该内容已被发布者删除|此内容因违规无法查看', text[:25000], re.I):
            raise WebError('该微信公众号页面触发访问校验、已删除或不可公开访问，目前无法读取正文；没有绕过访问限制。')
        if is_wx and not has_wx_body and len(extracted) < 80:
            fb_title, fb_text = _extract_wechat_fallback_text(text, parser)
            if len(fb_text) >= 20:
                title = title or fb_title
                extracted = fb_text
                has_wx_body = True
    elif mime == 'text/plain':
        title, extracted = '', text.strip('\r\n')
        is_plain_text = True
    else:
        raise WebError('此链接不是可读取的网页或纯文本；文件请通过资料收件箱上传。')
    if _is_login_or_challenge_wall(title, extracted, has_wx_body=has_wx_body):
        raise WebError('网页要求登录、验证码或客户端验证，目前无法读取正文；没有绕过访问限制。')
    extracted = _strip_page_boilerplate(extracted, preserve_body=(has_wx_body or is_plain_text))
    if _is_login_or_challenge_wall(title, extracted, has_wx_body=has_wx_body):
        raise WebError('网页要求登录、验证码或客户端验证，目前无法读取正文；没有绕过访问限制。')
    if len(extracted) < 20:
        raise WebError('网页未提供足够可读正文，可能需要登录或动态加载；未假称已读到内容。')
    return title, extracted


class DuckResults(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.items, self.active, self.snippet, self.parts = [], None, False, []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = attrs.get('class', '').split()
        if tag == 'a' and 'result__a' in classes:
            self.active = {'title': '', 'url': attrs.get('href', ''), 'snippet': ''}
            self.parts = []
        elif 'result__snippet' in classes:
            self.snippet = True; self.parts = []

    def handle_data(self, data):
        if self.active is not None or self.snippet:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == 'a' and self.active is not None:
            self.active['title'] = ' '.join(''.join(self.parts).split())
            self.items.append(self.active); self.active = None; self.parts = []
        elif tag in {'a', 'div'} and self.snippet:
            if self.items: self.items[-1]['snippet'] = ' '.join(''.join(self.parts).split())
            self.snippet = False; self.parts = []


class WebAccess:
    def __init__(self, timeout=DEFAULT_TIMEOUT, resolver=None, requester=None, *,
                 strict_tenant_egress=False, search_config=_UNSET, commercial_requester=None):
        self.timeout = max(1, min(float(timeout), 30))
        self.strict_tenant_egress = bool(strict_tenant_egress)
        self.commercial_requester = commercial_requester
        if self.strict_tenant_egress:
            # Host commercial search keys are NEVER inherited by isolated tenants.
            self.search_config = None
        elif search_config is _UNSET:
            from . import search_providers
            self.search_config = search_providers.load_commercial_search_config(tenant_mode=False)
        else:
            self.search_config = search_config if isinstance(search_config, dict) else None
        if resolver is not None:
            self.resolver = resolver
        elif self.strict_tenant_egress:
            self.resolver = lambda host, port, t: resolve_public(host, port, t, allow_fake_ip_fallback=False)
        else:
            self.resolver = resolve_public
        if requester is not None:
            self.requester = requester
        elif self.strict_tenant_egress:
            self.requester = lambda u, a, t, mb, extra_headers=None, pdf_max_bytes=None: transport(
                u, a, t, mb, extra_headers=extra_headers, allow_proxy=False, pdf_max_bytes=pdf_max_bytes,
            )
        else:
            self.requester = transport

    def _supported_requester_kwargs(self):
        fn = self.requester
        target = fn.side_effect if (hasattr(fn, 'side_effect') and callable(getattr(fn, 'side_effect', None))) else fn
        try:
            sig = inspect.signature(target)
        except (TypeError, ValueError):
            return None
        params = sig.parameters
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return {'extra_headers', 'pdf_max_bytes'}
        return {name for name in ('extra_headers', 'pdf_max_bytes') if name in params}

    def _invoke_requester(self, url, address, timeout, max_bytes, extra_headers=None, pdf_max_bytes=None):
        supported = self._supported_requester_kwargs()
        kwargs = {}
        if extra_headers and (supported is None or 'extra_headers' in supported):
            kwargs['extra_headers'] = extra_headers
        if pdf_max_bytes and (supported is None or 'pdf_max_bytes' in supported):
            kwargs['pdf_max_bytes'] = pdf_max_bytes
        if kwargs:
            if supported is not None:
                return self.requester(url, address, timeout, max_bytes, **kwargs)
            try:
                return self.requester(url, address, timeout, max_bytes, **kwargs)
            except TypeError:
                if extra_headers and pdf_max_bytes:
                    try:
                        return self.requester(url, address, timeout, max_bytes, extra_headers=extra_headers)
                    except TypeError:
                        pass
                return self.requester(url, address, timeout, max_bytes)
        return self.requester(url, address, timeout, max_bytes)

    def _download(self, url, deadline, *, extra_headers=None, allow_304=False,
                  reject_secret_query=False, allow_pdf=False, same_origin_only=False):
        https_only = self.strict_tenant_egress
        max_redirects = 0 if self.strict_tenant_egress else MAX_REDIRECTS
        if is_blocked_public_url(url):
            raise BlockedWebTarget('该外部链接属于受拦截域名，未访问。')
        current = validate_public_url(url, reject_secret_query=reject_secret_query, https_only=https_only)
        original = urlsplit(current)
        for hop in range(max_redirects + 1):
            parsed = urlsplit(current)
            same_origin = (parsed.scheme, parsed.netloc) == (original.scheme, original.netloc)
            hop_headers = extra_headers if same_origin else None
            addresses = self.resolver(parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80), remaining(deadline))
            if isinstance(addresses, str): addresses = [addresses]
            addresses = [public_ip(address) for address in addresses]
            if not addresses:
                raise WebError('网页域名未解析到可用地址。')
            response = None
            max_bytes = _max_bytes_for_url(current)
            pdf_limit = MAX_PDF_BYTES if allow_pdf else None
            for address in addresses[:4]:
                try:
                    response = self._invoke_requester(
                        current, address, remaining(deadline), max_bytes,
                        extra_headers=hop_headers, pdf_max_bytes=pdf_limit,
                    )
                    break
                except ConnectionFailure:
                    if address == addresses[:4][-1]: raise
            if response is None:
                raise WebError('网页连接未完成。')
            headers = {key.lower(): value for key, value in response['headers'].items()}
            is_verified_pdf = bool(allow_pdf and _is_pdf_response(current, headers, response['body']))
            eff_max_bytes = MAX_PDF_BYTES if is_verified_pdf else max_bytes
            if len(response['body']) > eff_max_bytes:
                limit_mib = max(1, eff_max_bytes // (1024 * 1024))
                cl_raw = headers.get('content-length', '')
                try:
                    decl = int(cl_raw) if str(cl_raw).strip().isdigit() else len(response['body'])
                except ValueError:
                    decl = len(response['body'])
                raise WebError(
                    f'网页内容超过{limit_mib} MiB读取上限，未读取正文。',
                    code='size_limit',
                    origin='policy',
                    stage='size',
                    retryable=False,
                    declared_bytes=decl,
                    downloaded_bytes=len(response['body']),
                    content_type=str(headers.get('content-type') or '')[:200],
                    is_pdf_hint=is_verified_pdf,
                )
            if response['status'] in {301, 302, 303, 307, 308}:
                location = headers.get('location')
                redirect = urljoin(current, location) if location else ''
                if redirect and is_blocked_public_url(redirect):
                    raise BlockedWebTarget('网页跳转目标属于受拦截域名，未继续访问。')
                if hop >= max_redirects or not location:
                    raise WebError('租户模式禁止跟随 HTTP 重定向。' if self.strict_tenant_egress else '网页跳转次数过多或目标无效，未继续读取。')
                current = validate_public_url(
                    redirect,
                    reject_secret_query=reject_secret_query,
                    https_only=https_only,
                )
                next_url = urlsplit(current)
                if same_origin_only and (next_url.scheme, next_url.netloc) != (original.scheme, original.netloc):
                    raise WebError('公开 API 返回跨来源跳转，已停止读取。')
                continue
            if allow_304 and not same_origin:
                # Persisted validators will be sent to the original source on its next poll.
                headers.pop('etag', None)
                headers.pop('last-modified', None)
            if allow_304 and response['status'] == 304:
                return current, headers, b'', 304
            if response['status'] != 200:
                raise _http_status_error(response['status'], headers)
            return (current, headers, response['body'], 200) if allow_304 else (current, headers, response['body'])
        raise WebError('网页跳转未完成。')

    def _cond_headers(self, etag='', last_modified=''):
        hdrs = {}
        ce = _sanitize_validator(etag)
        cm = _sanitize_validator(last_modified)
        if ce:
            hdrs['If-None-Match'] = ce
        if cm:
            hdrs['If-Modified-Since'] = cm
        return hdrs or None

    def fetch_feed(self, url, *, etag='', last_modified='', limit=20, timeout=None):
        """Fetch and safely parse public RSS 2.0 or Atom 1.0 feeds with conditional 304 support."""
        res = {
            'status': 'error', 'url': '', 'final_url': '', 'format': '',
            'etag': '', 'last_modified': '', 'items': [], 'retrieved_at': timestamp(),
        }
        eff_timeout = self.timeout if timeout is None else max(0.5, min(float(timeout), 30.0))
        try:
            clean_url = validate_public_url(url, reject_secret_query=True, https_only=self.strict_tenant_egress)
            res['url'] = clean_url
            final_url, headers, body, code = self._download(
                clean_url, time.monotonic() + eff_timeout,
                extra_headers=self._cond_headers(etag, last_modified),
                allow_304=True, reject_secret_query=True,
            )
            res['final_url'] = final_url
            res['etag'] = _sanitize_validator(headers.get('etag', ''))
            res['last_modified'] = _sanitize_validator(headers.get('last-modified', ''))
            if code == 304:
                res['status'] = 'not_modified'
                return res
            root = _parse_xml_safe(body)
            tag_local = root.tag.rsplit('}', 1)[-1].lower()
            parsed_items = []
            max_items = max(1, min(int(limit), 30))
            if tag_local == 'rss' and root.find('channel') is not None:
                res['format'] = 'rss'
                for node in root.findall('./channel/item')[:max_items * 2]:
                    raw_link = (node.findtext('link') or '').strip()
                    if not raw_link:
                        continue
                    try:
                        item_url = validate_public_url(urljoin(final_url, raw_link), keep_fragment=True)
                    except (WebError, ValueError):
                        continue
                    if is_blocked_public_url(item_url):
                        continue
                    title = ' '.join((node.findtext('title') or '').split())[:300]
                    if not title:
                        continue
                    guid = ' '.join((node.findtext('guid') or '').split()) or item_url
                    raw_desc = node.findtext('description') or ''
                    dp = PageText(); dp.feed(raw_desc); dp.close()
                    summary = dp.result()[1][:600]
                    pub = _parse_iso_or_rfc_date(node.findtext('pubDate') or '')
                    author = ' '.join((node.findtext('author') or node.findtext('{http://purl.org/dc/elements/1.1/}creator') or '').split())[:120]
                    parsed_items.append({
                        'external_id': guid, 'title': title, 'url': item_url,
                        'summary': summary, 'published_at': pub, 'author': author,
                    })
                    if len(parsed_items) >= max_items:
                        break
            elif tag_local == 'feed':
                res['format'] = 'atom'
                ns = root.tag[:-4] if root.tag.endswith('feed') else ''
                for entry in root.findall(f'{ns}entry')[:max_items * 2]:
                    link_href = ''
                    for lnk in entry.findall(f'{ns}link'):
                        rel = (lnk.attrib.get('rel') or 'alternate').lower()
                        href = (lnk.attrib.get('href') or '').strip()
                        if href and rel == 'alternate':
                            link_href = href
                            break
                        if href and not link_href:
                            link_href = href
                    if not link_href:
                        continue
                    try:
                        item_url = validate_public_url(urljoin(final_url, link_href), keep_fragment=True)
                    except (WebError, ValueError):
                        continue
                    if is_blocked_public_url(item_url):
                        continue
                    title = ' '.join((entry.findtext(f'{ns}title') or '').split())[:300]
                    if not title:
                        continue
                    eid = ' '.join((entry.findtext(f'{ns}id') or '').split()) or item_url
                    raw_sum = entry.findtext(f'{ns}summary') or entry.findtext(f'{ns}content') or ''
                    dp = PageText(); dp.feed(raw_sum); dp.close()
                    summary = dp.result()[1][:600]
                    pub = _parse_iso_or_rfc_date(entry.findtext(f'{ns}updated') or entry.findtext(f'{ns}published') or '')
                    author = ' '.join((entry.findtext(f'{ns}author/{ns}name') or '').split())[:120]
                    parsed_items.append({
                        'external_id': eid, 'title': title, 'url': item_url,
                        'summary': summary, 'published_at': pub, 'author': author,
                    })
                    if len(parsed_items) >= max_items:
                        break
            else:
                raise WebError('订阅源不是有效的 RSS 2.0 或 Atom 1.0 格式。')
            res.update(status='ok', items=parsed_items)
        except WebError as exc:
            res['error'] = str(exc)
        except Exception:
            res['error'] = '订阅源读取未完成，请稍后重试。'
        return res

    def fetch_json(self, url, *, etag='', last_modified='', timeout=None):
        """Fetch and safely parse a public JSON API endpoint with conditional 304 support."""
        res = {
            'status': 'error', 'url': '', 'final_url': '',
            'etag': '', 'last_modified': '', 'data': None, 'retrieved_at': timestamp(),
        }
        eff_timeout = self.timeout if timeout is None else max(0.5, min(float(timeout), 30.0))
        try:
            clean_url = validate_public_url(url, reject_secret_query=True, https_only=self.strict_tenant_egress)
            res['url'] = clean_url
            final_url, headers, body, code = self._download(
                clean_url, time.monotonic() + eff_timeout,
                extra_headers=self._cond_headers(etag, last_modified),
                allow_304=True, reject_secret_query=True,
            )
            res['final_url'] = final_url
            res['etag'] = _sanitize_validator(headers.get('etag', ''))
            res['last_modified'] = _sanitize_validator(headers.get('last-modified', ''))
            if code == 304:
                res['status'] = 'not_modified'
                return res
            data = json.loads(decode_body(body, headers.get('content-type', 'application/json')))
            _check_json_depth(data)
            res.update(status='ok', data=data)
        except WebError as exc:
            res['error'] = str(exc)
        except (ValueError, TypeError, RecursionError):
            res['error'] = '公开 JSON 接口返回格式无效。'
        except Exception:
            res['error'] = '公开 JSON 接口读取未完成。'
        return res

    def fetch_html_updates(self, url, *, etag='', last_modified='', limit=20, timeout=None):
        """Extract structured changelog/release entries from a public HTML updates page (ignoring nav/footer)."""
        res = {
            'status': 'error', 'url': '', 'final_url': '', 'title': '',
            'etag': '', 'last_modified': '', 'items': [], 'retrieved_at': timestamp(),
        }
        eff_timeout = self.timeout if timeout is None else max(0.5, min(float(timeout), 30.0))
        try:
            clean_url = validate_public_url(url, reject_secret_query=True, https_only=self.strict_tenant_egress)
            res['url'] = clean_url
            final_url, headers, body, code = self._download(
                clean_url, time.monotonic() + eff_timeout,
                extra_headers=self._cond_headers(etag, last_modified),
                allow_304=True, reject_secret_query=True,
            )
            res['final_url'] = final_url
            res['etag'] = _sanitize_validator(headers.get('etag', ''))
            res['last_modified'] = _sanitize_validator(headers.get('last-modified', ''))
            if code == 304:
                res['status'] = 'not_modified'
                return res
            ct = headers.get('content-type', 'text/html')
            mime = ct.split(';', 1)[0].strip().lower()
            if mime not in {'text/html', 'application/xhtml+xml', 'text/plain', ''}:
                raise WebError('目标链接不是可解析的公开更新网页。')
            text = decode_body(body, ct)
            parser = _HtmlUpdatesParser(final_url)
            parser.feed(text)
            parser.close()
            page_title = ' '.join(''.join(parser.title_buf).split())[:200]
            body_text = ' '.join(''.join(parser.body_text_parts).split())
            markers = r'captcha|verify you are human|just a moment|access denied|security check|验证(?:码|身份)|需(?:要)?登录|请先登录|login required|sign in to continue'
            if re.search(markers, page_title + '\n' + body_text[:1500], re.I) and len(body_text) < 2500:
                raise WebError('更新页面要求登录或人机验证，无法读取。')
            items = []
            seen_ids = set()
            max_items = max(1, min(int(limit), 30))
            for raw_ent in parser.entries:
                title = raw_ent['title']
                if len(title) < 4:
                    continue
                try:
                    item_url = validate_public_url(raw_ent['url'], keep_fragment=True)
                except WebError:
                    item_url = final_url
                if is_blocked_public_url(item_url):
                    continue
                pub = _parse_iso_or_rfc_date(title) or _parse_iso_or_rfc_date(raw_ent['summary'])
                # Skip boilerplate headings that have neither date nor version/release cues when summary is empty.
                if not pub and not raw_ent['summary'] and not re.search(r'(?:v\d|release|update|api|model|pricing|发布|更新|版本|上线|降价|新增)', title, re.I):
                    continue
                norm_key = re.sub(r'\s+', ' ', title).strip().casefold()[:120]
                ext_id = f'html:{norm_key}'
                if ext_id in seen_ids:
                    continue
                seen_ids.add(ext_id)
                items.append({
                    'external_id': ext_id,
                    'title': title,
                    'url': item_url,
                    'summary': raw_ent['summary'][:500],
                    'published_at': pub,
                    'author': (urlsplit(final_url).hostname or '').lower(),
                })
                if len(items) >= max_items:
                    break
            res.update(status='ok', title=page_title or (urlsplit(final_url).hostname or ''), items=items)
        except WebError as exc:
            res['error'] = str(exc)
        except Exception:
            res['error'] = '更新网页读取未完成。'
        return res

    def _extract_public_pdf(self, body, final_url, deadline, *, max_text=MAX_TEXT):
        from . import pdf_worker

        tmp_dir = tempfile.mkdtemp(prefix='pa-pub-pdf-')
        try:
            try:
                os.chmod(tmp_dir, 0o700)
            except OSError:
                pass
            pdf_path = os.path.join(tmp_dir, 'public.pdf')
            with open(pdf_path, 'wb') as fh:
                fh.write(body)
            rem = min(pdf_worker.PDF_TIMEOUT, remaining(deadline))
            mem = pdf_worker.TENANT_PDF_MEMORY if self.strict_tenant_egress else pdf_worker.PDF_MEMORY
            parsed = pdf_worker.extract_pdf_structured(
                pdf_path,
                memory_limit=mem,
                timeout=rem,
                isolated_public=True,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        if parsed.get('status') != 'ready':
            err_code = str(parsed.get('error_code') or '')
            if err_code == 'local_parse_timeout':
                raise WebError(
                    parsed.get('message') or 'PDF 解析超过时间上限；原文件已保存，可换较小文件重试。',
                    code='local_parse_timeout',
                    origin='local',
                    stage='parse',
                    retryable=True,
                )
            if err_code == 'local_memory_limit':
                raise WebError(
                    parsed.get('message') or 'PDF 解析超过内存限制；原文件已保存。',
                    code='local_memory_limit',
                    origin='local',
                    stage='parse',
                    retryable=False,
                )
            raise WebError(parsed.get('message') or '无法安全读取此公开 PDF 正文。')
        pages = [p for p in (parsed.get('pages') or []) if isinstance(p, dict)]
        marked_parts = []
        for p in pages:
            pt = str(p.get('text') or '').strip()
            if pt:
                marked_parts.append(f"[第 {p.get('page', '?')} 页]\n{pt}")
        full_text = '\n\n'.join(marked_parts).strip() or str(parsed.get('text') or '').strip()
        if len(full_text) < 10:
            raise WebError(parsed.get('message') or '公开 PDF 未提取到可读正文（可能是扫描件）。')
        path_name = unquote((urlsplit(final_url).path or '').rstrip('/').rsplit('/', 1)[-1])
        first_line = ''
        for p in pages:
            for ln in str(p.get('text') or '').splitlines():
                s = ' '.join(ln.split())
                if len(s) >= 4:
                    first_line = s[:180]
                    break
            if first_line:
                break
        title = path_name or first_line or (urlsplit(final_url).hostname or 'PDF 文档')
        pdf_meta = {
            'total_pages': int(parsed.get('total_pages') or 0),
            'pages_parsed': int(parsed.get('pages_parsed') or 0),
            'nonempty_pages': int(parsed.get('nonempty_pages') or 0),
            'sparse_pages': int(parsed.get('sparse_pages') or 0),
            'stop_reason': str(parsed.get('stop_reason') or 'complete'),
            'message': str(parsed.get('message') or ''),
        }
        truncated = (len(full_text) > max_text or pdf_meta['pages_parsed'] < pdf_meta['total_pages']
                     or pdf_meta['stop_reason'] in ('char_limit', 'page_limit') or any(p.get('truncated') for p in pages))
        if len(full_text) > max_text and pages:
            from . import inbox as _inbox
            sampled, sampled_cov, _ = _inbox.sample_pdf_pages_for_budget(pdf_meta, pages, max_text)
            body_text = sampled
            cov_note = sampled_cov
        else:
            body_text = full_text[:max_text]
            cov_note = pdf_meta['message']
        return {
            'title': title[:300],
            'text': body_text,
            'full_chars': len(full_text),
            'truncated': truncated,
            'pdf_meta': pdf_meta,
            'pdf_pages': pages,
            'coverage_note': cov_note,
        }

    @staticmethod
    def _clip_fetched_text(text, eff_max_text):
        """Return (clipped_text, truncated). Preserve head+middle+tail when extended candidate text overflows."""
        raw = str(text or '')
        if len(raw) <= eff_max_text:
            return raw, False
        if eff_max_text <= MAX_TEXT:
            return raw[:eff_max_text], True
        sep = '\n...\n'
        usable = eff_max_text - 2 * len(sep)
        if usable <= 600:
            return raw[:eff_max_text], True
        head_len = int(usable * 0.45)
        tail_len = int(usable * 0.30)
        mid_len = usable - head_len - tail_len
        mid_start = max(head_len, (len(raw) - mid_len) // 2)
        if mid_start + mid_len > len(raw) - tail_len:
            mid_start = max(head_len, len(raw) - tail_len - mid_len)
        out = (
            raw[:head_len].rstrip()
            + sep
            + raw[mid_start:mid_start + mid_len].strip()
            + sep
            + raw[len(raw) - tail_len:].lstrip()
        )
        return out[:eff_max_text], True

    def fetch(self, url, *, timeout=None, max_text=None, reject_secret_query=False):
        from . import x_public

        result = {'status': 'error', 'url': '', 'title': '', 'text': '', 'content_type': '',
                  'truncated': False, 'retrieved_at': timestamp()}
        deadline = _read_deadline(self.timeout, timeout)
        max_cap = MAX_DEEP_TEXT if self.strict_tenant_egress else HOST_MAX_CANDIDATE_TEXT
        eff_max_text = MAX_TEXT if max_text is None else max(500, min(int(max_text), max_cap))
        try:
            clean_url = validate_public_url(
                url, reject_secret_query=reject_secret_query, https_only=self.strict_tenant_egress,
            )
            result['url'] = clean_url

            # 1) Public structured X / Twitter adapter (Layer 1, zero cookies)
            x_parsed = x_public.parse_x_status_url(clean_url)
            if x_parsed is not None:
                x_res = x_public.fetch_public_x_status(
                    lambda u, d: self._download(u, d, same_origin_only=True),
                    clean_url,
                    deadline,
                    strict_tenant_egress=self.strict_tenant_egress,
                    max_text=eff_max_text,
                )
                if x_res is not None:
                    x_res.setdefault('retrieved_at', result['retrieved_at'])
                    x_res['source_kind'] = 'x_public'
                    xm = x_res.get('x_meta') or {}
                    cov_parts = [f"公开 X 读取（{xm.get('source_provider', 'public')}）"]
                    if xm.get('has_article'):
                        cov_parts.append('含 X Article 摘录' if x_res.get('truncated') else '含完整 X Article 长文')
                    if xm.get('has_quote'):
                        cov_parts.append('含引用推文')
                    if xm.get('parent_chain_depth'):
                        cov_parts.append(f"含上文 {xm['parent_chain_depth']} 条父帖")
                    cov_parts.append('未包含下游续楼与评论区')
                    x_res['coverage_note'] = '；'.join(cov_parts) + '。'
                    return x_res

            # 2) Exact arXiv /abs/{id} upgrade: try same-version HTML -> PDF -> labeled abstract
            arxiv_id = _parse_arxiv_abs_url(clean_url)
            arxiv_pdf_fallback = None
            if arxiv_id:
                budget = remaining(deadline)
                upgrade_deadline = deadline - min(3.0, budget * 0.30)
                html_url = f'https://arxiv.org/html/{arxiv_id}'
                html_retryable_err = None
                try:
                    h_final, h_headers, h_body = self._download(
                        html_url, min(upgrade_deadline, time.monotonic() + min(8.0, budget * 0.35)),
                        reject_secret_query=reject_secret_query, allow_pdf=False,
                    )
                    h_ct = h_headers.get('content-type', '')
                    h_title, h_text = parsed_page(h_body, h_ct, url=h_final)
                    if _arxiv_representation_matches(h_final, 'html', arxiv_id) and len(h_text) >= 600:
                        clipped_h, h_trunc = self._clip_fetched_text(h_text, eff_max_text)
                        result.update(
                            status='ok',
                            url=h_final,
                            requested_url=clean_url,
                            title=h_title or f'arXiv:{arxiv_id}',
                            text=clipped_h,
                            full_chars=len(h_text),
                            content_type=h_ct,
                            truncated=h_trunc,
                            source_kind='arxiv_html',
                            coverage_note=(
                                f'已自动升级读取 arXiv {arxiv_id} 同版本 HTML（正文较长共 {len(h_text):,} 字，已截断采样；原链接为摘要页）。'
                                if h_trunc
                                else f'已自动升级读取 arXiv {arxiv_id} 同版本 HTML 全文（原链接为摘要页）。'
                            ),
                        )
                        return result
                except BlockedWebTarget:
                    raise
                except WebError as h_err:
                    if h_err.retryable or h_err.code in ASYNC_RETRYABLE_CODES:
                        html_retryable_err = h_err
                except Exception:
                    pass

                pdf_url = f'https://arxiv.org/pdf/{arxiv_id}'
                if upgrade_deadline > time.monotonic():
                    try:
                        p_final, p_headers, p_body = self._download(
                            pdf_url, upgrade_deadline,
                            reject_secret_query=reject_secret_query, allow_pdf=True,
                        )
                        if _arxiv_representation_matches(p_final, 'pdf', arxiv_id) and _is_pdf_response(p_final, p_headers, p_body):
                            pdf_res = self._extract_public_pdf(p_body, p_final, upgrade_deadline, max_text=eff_max_text)
                            pm = pdf_res['pdf_meta']
                            result.update(
                                status='ok',
                                url=p_final,
                                requested_url=clean_url,
                                title=pdf_res['title'] or f'arXiv:{arxiv_id}',
                                text=pdf_res['text'],
                                content_type=p_headers.get('content-type', 'application/pdf'),
                                truncated=pdf_res['truncated'],
                                source_kind='arxiv_pdf',
                                pdf_meta=pm,
                                pdf_pages=pdf_res['pdf_pages'],
                                coverage_note=(
                                    f"arXiv {arxiv_id} 无可用 HTML 全文，已自动读取同版本 PDF"
                                    f"（第 1–{pm['pages_parsed']}/{pm['total_pages']} 页）。"
                                ),
                            )
                            return result
                    except BlockedWebTarget:
                        raise
                    except WebError as pdf_err:
                        if (pdf_err.retryable or pdf_err.code in ASYNC_RETRYABLE_CODES
                                or (pdf_err.code == 'size_limit'
                                    and (pdf_err.declared_bytes is None or pdf_err.declared_bytes <= ASYNC_MAX_PDF_BYTES))):
                            arxiv_pdf_fallback = {
                                'arxiv_pdf_url': pdf_url,
                                'arxiv_pdf_error_kind': pdf_err.code or 'local_budget_timeout',
                                'arxiv_pdf_error_origin': pdf_err.origin or 'local',
                                'arxiv_pdf_error_stage': pdf_err.stage or 'body',
                                'arxiv_pdf_retryable': True,
                                'arxiv_pdf_declared_bytes': pdf_err.declared_bytes,
                            }
                    except Exception:
                        pass
                elif html_retryable_err is not None:
                    arxiv_pdf_fallback = {
                        'arxiv_pdf_url': pdf_url,
                        'arxiv_pdf_error_kind': html_retryable_err.code or 'local_budget_timeout',
                        'arxiv_pdf_error_origin': html_retryable_err.origin or 'local',
                        'arxiv_pdf_error_stage': html_retryable_err.stage or 'budget',
                        'arxiv_pdf_retryable': True,
                        'arxiv_pdf_declared_bytes': None,
                    }

            # 3) Standard bounded download (supports verified PDFs up to 16 MiB)
            final, headers, body = self._download(
                clean_url, deadline, reject_secret_query=reject_secret_query, allow_pdf=True,
            )
            result['url'] = final
            result['content_type'] = headers.get('content-type', '')
            if arxiv_id and not _arxiv_representation_matches(final, 'abs', arxiv_id):
                raise WebError('arXiv 摘要跳转后无法核实论文及版本。')
            if _is_pdf_response(final, headers, body):
                pdf_res = self._extract_public_pdf(body, final, deadline, max_text=eff_max_text)
                result.update(
                    status='ok',
                    title=pdf_res['title'],
                    text=pdf_res['text'],
                    truncated=pdf_res['truncated'],
                    source_kind='public_pdf',
                    pdf_meta=pdf_res['pdf_meta'],
                    pdf_pages=pdf_res['pdf_pages'],
                    coverage_note=pdf_res['coverage_note'],
                )
                return result
            title, text = parsed_page(body, result['content_type'], url=final)
            clipped_text, text_trunc = self._clip_fetched_text(text, eff_max_text)
            result.update(
                status='ok',
                title=title or urlsplit(final).hostname,
                text=clipped_text,
                full_chars=len(text),
                truncated=text_trunc,
            )
            if arxiv_id:
                result['source_kind'] = 'arxiv_abstract'
                result['coverage_note'] = f'未能取得 arXiv {arxiv_id} HTML/PDF 全文，以下仅为摘要页内容（未假称读完全文）。'
                if arxiv_pdf_fallback is not None:
                    result.update(arxiv_pdf_fallback)
        except BlockedWebTarget as error:
            result.update(blocked=True, error=str(error))
            _attach_web_error_fields(result, error)
        except WebError as error:
            result['error'] = str(error)
            _attach_web_error_fields(result, error)
            if x_public.parse_x_status_url(url) is not None:
                result['x_needs_auth'] = True
        except Exception:
            result['error'] = '网页读取未完成，请稍后重试；未生成虚构正文。'
        return result

    def stream_download_to_file(
        self,
        url,
        part_path,
        *,
        meta_path=None,
        max_bytes=ASYNC_MAX_PDF_BYTES,
        non_pdf_max_bytes=ASYNC_MAX_DOC_BYTES,
        slice_timeout=90.0,
        connect_timeout=15.0,
        read_timeout=45.0,
        reject_secret_query=True,
        on_progress=None,
        cancel_check=None,
        require_pdf=False,
    ):
        """Stream a public URL directly to disk with per-hop SSRF validation and RFC 9110 Range resume."""
        part_p = Path(part_path)
        meta_p = Path(meta_path) if meta_path is not None else Path(str(part_p) + '.meta.json')
        max_b = max(1024, int(max_bytes))
        non_pdf_b = max(1024, min(int(non_pdf_max_bytes), max_b))
        slice_s = max(0.2, float(slice_timeout))
        conn_s = max(0.2, float(connect_timeout))
        read_s = max(0.2, float(read_timeout))
        nofollow = getattr(os, 'O_NOFOLLOW', 0)

        def _check_cancel(dl_bytes=0):
            if cancel_check is not None and cancel_check():
                raise WebError(
                    '下载任务已取消。',
                    code='cancelled',
                    origin='local',
                    stage='cancelled',
                    retryable=False,
                    downloaded_bytes=dl_bytes,
                )

        def _unlink_quiet(p):
            try:
                os.unlink(str(p))
            except OSError:
                pass

        def _load_meta():
            if meta_p.is_symlink():
                raise WebError('下载元数据文件不能是符号链接。', code='blocked', origin='policy', stage='policy')
            try:
                fd = os.open(str(meta_p), os.O_RDONLY | nofollow)
            except FileNotFoundError:
                return {}
            except OSError:
                return {}
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > 16384:
                    return {}
                with os.fdopen(fd, 'rb') as fh:
                    fd = -1
                    doc = json.loads(fh.read().decode('utf-8'))
                return doc if isinstance(doc, dict) else {}
            except (ValueError, OSError, UnicodeError):
                return {}
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        def _save_meta(doc):
            if meta_p.is_symlink():
                raise WebError('下载元数据文件不能是符号链接。', code='blocked', origin='policy', stage='policy')
            safe_doc = {
                'url_hash': str(doc.get('url_hash') or ''),
                'final_url_hash': str(doc.get('final_url_hash') or ''),
                'etag': _sanitize_validator(doc.get('etag', '')),
                'last_modified': _sanitize_validator(doc.get('last_modified', '')),
                'total_bytes': (int(doc['total_bytes']) if isinstance(doc.get('total_bytes'), int) and doc['total_bytes'] >= 0 else None),
                'content_type': str(doc.get('content_type') or '')[:200],
                'range_supported': bool(doc.get('range_supported', False)),
            }
            tmp_fd, tmp_name = tempfile.mkstemp(prefix='.dlmeta-', dir=str(meta_p.parent))
            try:
                os.fchmod(tmp_fd, 0o600)
                with os.fdopen(tmp_fd, 'w', encoding='utf-8') as mfh:
                    tmp_fd = -1
                    json.dump(safe_doc, mfh, ensure_ascii=True)
                    mfh.flush()
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, str(meta_p))
            finally:
                if tmp_fd >= 0:
                    try:
                        os.close(tmp_fd)
                    except OSError:
                        pass
                if os.path.exists(tmp_name):
                    _unlink_quiet(tmp_name)

        def _open_part(*, truncate=False):
            if part_p.is_symlink():
                raise WebError('下载临时文件不能是符号链接。', code='blocked', origin='policy', stage='policy')
            flags = os.O_RDWR | os.O_CREAT | nofollow | (os.O_TRUNC if truncate else 0)
            fd = os.open(str(part_p), flags, 0o600)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise WebError('下载临时路径不是普通文件。', code='blocked', origin='policy', stage='policy')
                os.fchmod(fd, 0o600)
                fh = os.fdopen(fd, 'r+b')
                fd = -1
                if not truncate:
                    fh.seek(0, os.SEEK_END)
                return fh
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        def _notify_progress(cur_sz, tot_sz):
            if on_progress is not None:
                try:
                    on_progress(int(cur_sz), int(tot_sz) if tot_sz is not None else None)
                except Exception:
                    pass

        if part_p.is_symlink() or meta_p.is_symlink():
            raise WebError('下载路径不能包含符号链接。', code='blocked', origin='policy', stage='policy')

        _check_cancel(0)
        https_only = self.strict_tenant_egress
        max_redirects = 0 if self.strict_tenant_egress else MAX_REDIRECTS
        if is_blocked_public_url(url):
            raise BlockedWebTarget('该外部链接属于受拦截域名，未访问。')
        clean_url = validate_public_url(url, reject_secret_query=reject_secret_query, https_only=https_only)
        url_hash = hashlib.sha256(clean_url.encode('utf-8')).hexdigest()

        saved_meta = _load_meta()
        offset = 0
        saved_etag = ''
        saved_lm = ''
        saved_if_range = ''
        saved_final_url_hash = ''
        saved_total = None
        saved_ct = ''
        existing_head = bytearray()

        if part_p.exists():
            reset_part = False
            try:
                pfd = os.open(str(part_p), os.O_RDONLY | nofollow)
                try:
                    pst = os.fstat(pfd)
                    if not stat.S_ISREG(pst.st_mode):
                        raise WebError('下载临时路径不是普通文件。', code='blocked', origin='policy', stage='policy')
                    cand_etag = _sanitize_validator(saved_meta.get('etag', ''))
                    cand_lm = _sanitize_validator(saved_meta.get('last_modified', ''))
                    if_range_val, _ = _usable_if_range_validator(cand_etag, cand_lm)
                    if (pst.st_size > 0
                            and saved_meta.get('url_hash') == url_hash
                            and pst.st_size <= max_b
                            and if_range_val):
                        offset = int(pst.st_size)
                        saved_etag = cand_etag
                        saved_lm = cand_lm
                        saved_if_range = if_range_val
                        saved_final_url_hash = str(saved_meta.get('final_url_hash') or '')
                        raw_tot = saved_meta.get('total_bytes')
                        saved_total = int(raw_tot) if isinstance(raw_tot, int) and raw_tot > 0 else None
                        saved_ct = str(saved_meta.get('content_type') or '')[:200]
                        existing_head.extend(os.read(pfd, 5))
                    else:
                        reset_part = True
                finally:
                    os.close(pfd)
            except WebError:
                raise
            except OSError:
                offset = 0
                reset_part = True
            if reset_part:
                # Never risk splicing bytes without a strong ETag or Last-Modified If-Range validator.
                _unlink_quiet(part_p)
                _unlink_quiet(meta_p)

        deadline = time.monotonic() + slice_s
        reset_attempted = False

        while True:
            current = clean_url
            restart_from_zero = False
            for hop in range(max_redirects + 1):
                _check_cancel(offset)
                parsed = urlsplit(current)
                host = parsed.hostname
                port = parsed.port or (443 if parsed.scheme == 'https' else 80)
                addresses = self.resolver(
                    host, port,
                    min(remaining(deadline, stage='dns', downloaded_bytes=offset), conn_s),
                )
                if isinstance(addresses, str):
                    addresses = [addresses]
                addresses = [public_ip(a) for a in addresses]
                if not addresses:
                    raise WebError('网页域名未解析到可用地址。', downloaded_bytes=offset)

                redirect_target = None
                last_conn_err = None
                for address in addresses[:4]:
                    _check_cancel(offset)
                    connection = http.client.HTTPConnection(
                        host, port,
                        timeout=min(remaining(deadline, stage='connect', downloaded_bytes=offset), conn_s),
                    )
                    raw = None
                    watchdog = None
                    watchdog_fired = threading.Event()
                    stage = 'connect'
                    part_fh = None
                    current_size = offset
                    bytes_added = 0
                    meta_dirty = False
                    allow_resume_meta = True
                    active_meta = None
                    try:
                        raw = open_socket(
                            address, port, parsed.scheme,
                            min(remaining(deadline, stage='connect', downloaded_bytes=offset), conn_s),
                            allow_proxy=(not self.strict_tenant_egress),
                        )
                        if parsed.scheme == 'https':
                            stage = 'tls'
                            raw.settimeout(min(remaining(deadline, stage='tls', downloaded_bytes=offset), conn_s))
                            ctx = ssl.create_default_context()
                            ctx.set_alpn_protocols(['http/1.1'])
                            raw = ctx.wrap_socket(raw, server_hostname=host)
                        connection.sock = raw

                        def _interrupt(sock_ref=raw, fired_ref=watchdog_fired):
                            fired_ref.set()
                            try:
                                sock_ref.shutdown(socket.SHUT_RDWR)
                            except OSError:
                                pass

                        watchdog = threading.Timer(
                            remaining(deadline, stage='ttfb', downloaded_bytes=offset),
                            _interrupt,
                        )
                        watchdog.daemon = True
                        watchdog.start()
                        stage = 'ttfb'
                        raw.settimeout(min(remaining(deadline, stage='ttfb', downloaded_bytes=offset), read_s))

                        path = parsed.path + (('?' + parsed.query) if parsed.query else '')
                        req_headers = {
                            'User-Agent': USER_AGENT,
                            'Accept-Encoding': 'identity',
                            'Accept': 'application/pdf,application/octet-stream;q=0.9,text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.5',
                        }
                        cur_url_hash = hashlib.sha256(current.encode('utf-8')).hexdigest()
                        # Only attach Range/If-Range on the matching target URL so unchanged multi-hop
                        # redirect chains preserve .part without leaking Range onto a changed target.
                        target_matches = (not saved_final_url_hash) or (cur_url_hash == saved_final_url_hash)
                        sent_range = bool(offset > 0 and saved_if_range and target_matches)
                        if sent_range:
                            req_headers['Range'] = f'bytes={offset}-'
                            req_headers['If-Range'] = saved_if_range

                        connection.request('GET', path, headers=req_headers)
                        response = connection.getresponse()
                        if watchdog_fired.is_set():
                            raise WebError(
                                '下载超出单次分片时间预算，已保留进度准备续传。',
                                code='local_budget_timeout',
                                origin='local',
                                stage='ttfb',
                                retryable=True,
                                downloaded_bytes=offset,
                            )

                        headers = {k.lower(): v for k, v in response.getheaders()}
                        status = int(response.status)
                        final_url_hash = hashlib.sha256(current.encode('utf-8')).hexdigest()

                        if status in {301, 302, 303, 307, 308}:
                            location = headers.get('location')
                            redirect = urljoin(current, location) if location else ''
                            if redirect and is_blocked_public_url(redirect):
                                raise BlockedWebTarget('网页跳转目标属于受拦截域名，未继续访问。')
                            if hop >= max_redirects or not location:
                                raise WebError(
                                    '租户模式禁止跟随 HTTP 重定向。' if self.strict_tenant_egress else '网页跳转次数过多或目标无效，未继续读取。',
                                    code='remote_http_error',
                                    origin='policy' if self.strict_tenant_egress else 'remote',
                                    stage='http',
                                    http_status=status,
                                    retryable=False,
                                    downloaded_bytes=offset,
                                )
                            redirect_target = validate_public_url(
                                redirect,
                                reject_secret_query=reject_secret_query,
                                https_only=https_only,
                            )
                            break

                        if status == 416 and sent_range:
                            cr_raw = headers.get('content-range', '').strip()
                            m_unsat = _CONTENT_RANGE_UNSAT_RE.match(cr_raw)
                            resp_416_etag = _sanitize_validator(headers.get('etag', ''))
                            resp_416_lm = _sanitize_validator(headers.get('last-modified', ''))
                            url_matches_416 = (not saved_final_url_hash or final_url_hash == saved_final_url_hash)
                            val_matches_416 = (
                                not (saved_etag and resp_416_etag and resp_416_etag != saved_etag)
                                and not (not saved_etag and saved_lm and resp_416_lm and resp_416_lm != saved_lm)
                            )
                            if (url_matches_416 and val_matches_416 and m_unsat
                                    and int(m_unsat.group(1)) == offset and 0 < offset <= max_b):
                                is_pdf = bytes(existing_head[:5]) == b'%PDF-'
                                if require_pdf and not is_pdf:
                                    _unlink_quiet(part_p)
                                    _unlink_quiet(meta_p)
                                    raise WebError(
                                        '目标链接内容不是有效的 PDF 文档。',
                                        code='not_pdf',
                                        origin='policy',
                                        stage='content',
                                        retryable=False,
                                    )
                                if not is_pdf and offset > non_pdf_b:
                                    _unlink_quiet(part_p)
                                    _unlink_quiet(meta_p)
                                    limit_mib = max(1, non_pdf_b // (1024 * 1024))
                                    raise WebError(
                                        f'非 PDF 内容超过{limit_mib} MiB下载上限。',
                                        code='size_limit',
                                        origin='policy',
                                        stage='size',
                                        retryable=False,
                                        declared_bytes=offset,
                                    )
                                _save_meta({
                                    'url_hash': url_hash,
                                    'final_url_hash': final_url_hash,
                                    'etag': saved_etag,
                                    'last_modified': saved_lm,
                                    'total_bytes': offset,
                                    'content_type': saved_ct or headers.get('content-type', ''),
                                    'range_supported': True,
                                })
                                return {
                                    'final_url': current,
                                    'content_type': saved_ct or headers.get('content-type', ''),
                                    'size': offset,
                                    'total_bytes': offset,
                                    'is_pdf': is_pdf,
                                    'resumed': True,
                                    'range_supported': True,
                                    'etag': saved_etag,
                                    'last_modified': saved_lm,
                                    'bytes_added': 0,
                                }
                            _unlink_quiet(part_p)
                            _unlink_quiet(meta_p)
                            raise WebError(
                                '远端返回 HTTP 416，已重置本地分片等待重新下载。',
                                code='remote_connection_drop',
                                origin='remote',
                                stage='http',
                                http_status=416,
                                retryable=True,
                                downloaded_bytes=0,
                            )

                        ce = headers.get('content-encoding', '').strip().lower()
                        resp_etag = _sanitize_validator(headers.get('etag', ''))
                        resp_lm = _sanitize_validator(headers.get('last-modified', ''))
                        ct = str(headers.get('content-type') or '')[:200]

                        if status == 206:
                            if not sent_range:
                                raise WebError(
                                    '远端在未请求分片时返回 HTTP 206。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='http',
                                    http_status=206,
                                    retryable=True,
                                    downloaded_bytes=offset,
                                )
                            if ce not in {'', 'identity'}:
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                if not reset_attempted:
                                    reset_attempted = True
                                    offset = 0
                                    saved_etag = saved_lm = saved_if_range = saved_final_url_hash = saved_ct = ''
                                    saved_total = None
                                    existing_head.clear()
                                    restart_from_zero = True
                                    break
                                raise WebError(
                                    '远端 206 分片响应含不支持的压缩编码。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='http',
                                    http_status=206,
                                    retryable=True,
                                    downloaded_bytes=0,
                                )
                            cr_raw = headers.get('content-range', '').strip()
                            m_cr = _CONTENT_RANGE_RE.match(cr_raw)
                            conflict = m_cr is None
                            cr_start = cr_end = 0
                            cr_total = None
                            if not conflict:
                                cr_start = int(m_cr.group(1))
                                cr_end = int(m_cr.group(2))
                                cr_total = int(m_cr.group(3)) if m_cr.group(3) != '*' else None
                                if saved_final_url_hash and final_url_hash != saved_final_url_hash:
                                    conflict = True
                                elif cr_start != offset or cr_end < cr_start:
                                    conflict = True
                                elif cr_total is not None and cr_end >= cr_total:
                                    conflict = True
                                elif saved_total is not None and cr_total is not None and cr_total != saved_total:
                                    conflict = True
                                elif saved_etag and resp_etag and resp_etag != saved_etag:
                                    conflict = True
                                elif _usable_if_range_validator(saved_etag, '')[1] != 'etag' and saved_lm and resp_lm and resp_lm != saved_lm:
                                    conflict = True
                            if not conflict and 'content-length' in headers:
                                try:
                                    part_cl = int(headers['content-length'])
                                except ValueError:
                                    conflict = True
                                else:
                                    if part_cl != (cr_end - cr_start + 1):
                                        conflict = True
                            if conflict:
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                if not reset_attempted:
                                    reset_attempted = True
                                    offset = 0
                                    saved_etag = saved_lm = saved_if_range = saved_final_url_hash = saved_ct = ''
                                    saved_total = None
                                    existing_head.clear()
                                    restart_from_zero = True
                                    break
                                raise WebError(
                                    '远端分片校验不一致，已重置缓存等待重试。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='http',
                                    http_status=206,
                                    retryable=True,
                                    downloaded_bytes=0,
                                )
                            if cr_total is not None and cr_total > max_b:
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                limit_mib = max(1, max_b // (1024 * 1024))
                                raise WebError(
                                    f'网页内容超过{limit_mib} MiB下载上限，未继续下载。',
                                    code='size_limit',
                                    origin='policy',
                                    stage='size',
                                    retryable=False,
                                    declared_bytes=cr_total,
                                )
                            resumed = True
                            range_supported = True
                            expected_part_len = cr_end - cr_start + 1
                            cr_total_explicit = cr_total
                            total_known = cr_total if cr_total is not None else saved_total
                            eff_etag = resp_etag or saved_etag
                            eff_lm = resp_lm or saved_lm
                            eff_ct = ct or saved_ct
                            head_buf = bytearray(existing_head[:5])
                            decompressor = None
                            allow_resume_meta = True
                            part_fh = _open_part(truncate=False)
                            current_size = part_fh.tell()
                            if current_size != offset:
                                part_fh.close()
                                part_fh = None
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                raise WebError(
                                    '本地分片长度发生变化，已重置等待重试。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='body',
                                    retryable=True,
                                    downloaded_bytes=0,
                                )
                        elif status == 200:
                            if ce not in {'', 'identity', 'gzip', 'deflate'}:
                                raise WebError('网页返回了不支持的压缩格式，未读取正文。')
                            declared = None
                            if 'content-length' in headers:
                                try:
                                    declared = int(headers['content-length'])
                                except ValueError:
                                    raise WebError('网页返回了无效的内容长度。') from None
                                if declared < 0:
                                    raise WebError('网页返回了无效的内容长度。')
                                if declared > max_b:
                                    _unlink_quiet(part_p)
                                    _unlink_quiet(meta_p)
                                    limit_mib = max(1, max_b // (1024 * 1024))
                                    raise WebError(
                                        f'网页内容超过{limit_mib} MiB下载上限，未继续下载。',
                                        code='size_limit',
                                        origin='policy',
                                        stage='size',
                                        retryable=False,
                                        declared_bytes=declared,
                                    )
                            resumed = False
                            range_supported = 'bytes' in headers.get('accept-ranges', '').lower()
                            expected_part_len = declared if ce in {'', 'identity'} else None
                            total_known = declared if ce in {'', 'identity'} else None
                            eff_etag = resp_etag
                            eff_lm = resp_lm
                            eff_ct = ct
                            head_buf = bytearray()
                            if ce == 'gzip':
                                decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
                                allow_resume_meta = False
                            elif ce == 'deflate':
                                decompressor = zlib.decompressobj()
                                allow_resume_meta = False
                            else:
                                decompressor = None
                                allow_resume_meta = True
                            part_fh = _open_part(truncate=True)
                            current_size = 0
                            offset = 0
                            existing_head.clear()
                            if not allow_resume_meta:
                                _unlink_quiet(meta_p)
                        else:
                            raise _http_status_error(status, headers, downloaded_bytes=offset)

                        active_limit = max_b
                        magic_checked = False
                        if len(head_buf) == 5:
                            magic_checked = True
                            is_pdf_so_far = bytes(head_buf) == b'%PDF-'
                            if not is_pdf_so_far:
                                if require_pdf:
                                    part_fh.close()
                                    part_fh = None
                                    _unlink_quiet(part_p)
                                    _unlink_quiet(meta_p)
                                    raise WebError(
                                        '目标链接内容不是有效的 PDF 文档。',
                                        code='not_pdf',
                                        origin='policy',
                                        stage='content',
                                        retryable=False,
                                    )
                                active_limit = non_pdf_b
                                if current_size > active_limit or (total_known is not None and total_known > active_limit):
                                    part_fh.close()
                                    part_fh = None
                                    _unlink_quiet(part_p)
                                    _unlink_quiet(meta_p)
                                    limit_mib = max(1, active_limit // (1024 * 1024))
                                    raise WebError(
                                        f'非 PDF 内容超过{limit_mib} MiB下载上限。',
                                        code='size_limit',
                                        origin='policy',
                                        stage='size',
                                        retryable=False,
                                        declared_bytes=total_known,
                                    )

                        active_meta = {
                            'url_hash': url_hash,
                            'final_url_hash': final_url_hash,
                            'etag': eff_etag,
                            'last_modified': eff_lm,
                            'total_bytes': total_known,
                            'content_type': eff_ct,
                            'range_supported': range_supported,
                        }
                        if allow_resume_meta:
                            _save_meta(active_meta)

                        stage = 'body'
                        raw_read_total = 0
                        last_meta_save_bytes = current_size
                        last_meta_save_at = time.monotonic()
                        last_progress_bytes = current_size

                        while True:
                            _check_cancel(current_size)
                            if response.isclosed():
                                break
                            if watchdog_fired.is_set():
                                raise WebError(
                                    '下载超出单次分片时间预算，已保留进度准备续传。',
                                    code='local_budget_timeout',
                                    origin='local',
                                    stage='body',
                                    retryable=True,
                                    downloaded_bytes=current_size,
                                )
                            rem_s = remaining(deadline, stage='body', downloaded_bytes=current_size)
                            raw.settimeout(min(rem_s, read_s))
                            read_cap = min(65536, active_limit + 1 - (raw_read_total if decompressor is not None else current_size))
                            if read_cap <= 0:
                                allow_resume_meta = False
                                part_fh.close()
                                part_fh = None
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                limit_mib = max(1, active_limit // (1024 * 1024))
                                raise WebError(
                                    f'网页内容超过{limit_mib} MiB下载上限，未继续下载。',
                                    code='size_limit',
                                    origin='policy',
                                    stage='size',
                                    retryable=False,
                                    declared_bytes=total_known,
                                    downloaded_bytes=current_size,
                                )
                            chunk = response.read1(read_cap)
                            if not chunk:
                                if watchdog_fired.is_set():
                                    raise WebError(
                                        '下载超出单次分片时间预算，已保留进度准备续传。',
                                        code='local_budget_timeout',
                                        origin='local',
                                        stage='body',
                                        retryable=True,
                                        downloaded_bytes=current_size,
                                    )
                                break
                            raw_read_total += len(chunk)
                            pending = chunk
                            while pending:
                                if decompressor is None:
                                    out = pending
                                    pending = b''
                                else:
                                    budget = (5 - len(head_buf)) if not magic_checked else (active_limit + 1 - current_size)
                                    try:
                                        out = decompressor.decompress(pending, max(1, budget))
                                    except zlib.error:
                                        allow_resume_meta = False
                                        raise WebError('网页压缩内容损坏，未完成下载。') from None
                                    pending = decompressor.unconsumed_tail
                                    if decompressor.unused_data:
                                        allow_resume_meta = False
                                        raise WebError('网页压缩内容包含未支持的附加数据。')
                                if not magic_checked and out:
                                    need = 5 - len(head_buf)
                                    head_buf.extend(out[:need])
                                    if len(head_buf) == 5:
                                        magic_checked = True
                                        if bytes(head_buf) != b'%PDF-':
                                            if require_pdf:
                                                allow_resume_meta = False
                                                part_fh.close()
                                                part_fh = None
                                                _unlink_quiet(part_p)
                                                _unlink_quiet(meta_p)
                                                raise WebError(
                                                    '目标链接内容不是有效的 PDF 文档。',
                                                    code='not_pdf',
                                                    origin='policy',
                                                    stage='content',
                                                    retryable=False,
                                                )
                                            active_limit = non_pdf_b
                                            if total_known is not None and total_known > active_limit:
                                                allow_resume_meta = False
                                                part_fh.close()
                                                part_fh = None
                                                _unlink_quiet(part_p)
                                                _unlink_quiet(meta_p)
                                                limit_mib = max(1, active_limit // (1024 * 1024))
                                                raise WebError(
                                                    f'非 PDF 内容超过{limit_mib} MiB下载上限。',
                                                    code='size_limit',
                                                    origin='policy',
                                                    stage='size',
                                                    retryable=False,
                                                    declared_bytes=total_known,
                                                )
                                if (current_size + len(out) > active_limit) or (decompressor is not None and raw_read_total > active_limit):
                                    allow_resume_meta = False
                                    part_fh.close()
                                    part_fh = None
                                    _unlink_quiet(part_p)
                                    _unlink_quiet(meta_p)
                                    limit_mib = max(1, active_limit // (1024 * 1024))
                                    raise WebError(
                                        f'网页内容超过{limit_mib} MiB下载上限，未继续下载。',
                                        code='size_limit',
                                        origin='policy',
                                        stage='size',
                                        retryable=False,
                                        declared_bytes=total_known,
                                        downloaded_bytes=current_size,
                                    )
                                if out:
                                    if expected_part_len is not None and bytes_added + len(out) > expected_part_len:
                                        allow_resume_meta = False
                                        part_fh.close()
                                        part_fh = None
                                        _unlink_quiet(part_p)
                                        _unlink_quiet(meta_p)
                                        raise WebError(
                                            '远端分片正文长度超出声明范围，已重置本地缓存准备重试。',
                                            code='remote_connection_drop',
                                            origin='remote',
                                            stage='body',
                                            http_status=status,
                                            retryable=True,
                                            downloaded_bytes=0,
                                        )
                                    part_fh.write(out)
                                    current_size += len(out)
                                    bytes_added += len(out)
                                    meta_dirty = True
                            now_tick = time.monotonic()
                            if allow_resume_meta and meta_dirty and (
                                current_size - last_meta_save_bytes >= 512 * 1024
                                or now_tick - last_meta_save_at >= 2.0
                            ):
                                part_fh.flush()
                                _save_meta(active_meta)
                                meta_dirty = False
                                last_meta_save_bytes = current_size
                                last_meta_save_at = now_tick
                            if current_size - last_progress_bytes >= 256 * 1024:
                                _notify_progress(current_size, total_known)
                                last_progress_bytes = current_size

                        if watchdog_fired.is_set():
                            raise WebError(
                                '下载超出单次分片时间预算，已保留进度准备续传。',
                                code='local_budget_timeout',
                                origin='local',
                                stage='body',
                                retryable=True,
                                downloaded_bytes=current_size,
                            )
                        if decompressor is not None and not decompressor.eof:
                            allow_resume_meta = False
                            part_fh.close()
                            part_fh = None
                            _unlink_quiet(part_p)
                            _unlink_quiet(meta_p)
                            raise WebError(
                                '网页压缩内容不完整，未完成下载。',
                                code='remote_connection_drop',
                                origin='remote',
                                stage='body',
                                retryable=True,
                                downloaded_bytes=0,
                            )
                        if expected_part_len is not None and bytes_added != expected_part_len:
                            if bytes_added > expected_part_len:
                                allow_resume_meta = False
                                part_fh.close()
                                part_fh = None
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                raise WebError(
                                    '远端分片正文长度超出声明范围，已重置本地缓存准备重试。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='body',
                                    http_status=status,
                                    retryable=True,
                                    downloaded_bytes=0,
                                )
                            raise WebError(
                                '远端连接提前结束，已保留进度准备续传。',
                                code='remote_connection_drop',
                                origin='remote',
                                stage='body',
                                retryable=True,
                                downloaded_bytes=current_size,
                            )
                        if status == 206:
                            if cr_total_explicit is None:
                                raise WebError(
                                    '远端 206 分片未声明总大小，已保留进度继续续传以确认文件末尾。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='body',
                                    http_status=206,
                                    retryable=True,
                                    downloaded_bytes=current_size,
                                )
                            if current_size < total_known:
                                raise WebError(
                                    '远端返回部分分片，已保留进度继续续传。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='body',
                                    http_status=206,
                                    retryable=True,
                                    downloaded_bytes=current_size,
                                )
                            if current_size > total_known:
                                allow_resume_meta = False
                                part_fh.close()
                                part_fh = None
                                _unlink_quiet(part_p)
                                _unlink_quiet(meta_p)
                                raise WebError(
                                    '远端 206 累计字节超过声明总大小，已重置本地缓存准备重试。',
                                    code='remote_connection_drop',
                                    origin='remote',
                                    stage='body',
                                    http_status=206,
                                    retryable=True,
                                    downloaded_bytes=0,
                                )
                        is_pdf_final = bytes(head_buf[:5]) == b'%PDF-'
                        if require_pdf and not is_pdf_final:
                            allow_resume_meta = False
                            part_fh.close()
                            part_fh = None
                            _unlink_quiet(part_p)
                            _unlink_quiet(meta_p)
                            raise WebError(
                                '目标链接内容不是有效的 PDF 文档。',
                                code='not_pdf',
                                origin='policy',
                                stage='content',
                                retryable=False,
                            )
                        if not is_pdf_final and current_size > non_pdf_b:
                            allow_resume_meta = False
                            part_fh.close()
                            part_fh = None
                            _unlink_quiet(part_p)
                            _unlink_quiet(meta_p)
                            limit_mib = max(1, non_pdf_b // (1024 * 1024))
                            raise WebError(
                                f'非 PDF 内容超过{limit_mib} MiB下载上限。',
                                code='size_limit',
                                origin='policy',
                                stage='size',
                                retryable=False,
                                declared_bytes=current_size,
                            )
                        part_fh.flush()
                        os.fsync(part_fh.fileno())
                        active_meta['total_bytes'] = current_size
                        if allow_resume_meta:
                            _save_meta(active_meta)
                        meta_dirty = False
                        _notify_progress(current_size, current_size)
                        return {
                            'final_url': current,
                            'content_type': eff_ct,
                            'size': current_size,
                            'total_bytes': current_size,
                            'is_pdf': is_pdf_final,
                            'resumed': resumed,
                            'range_supported': range_supported,
                            'etag': eff_etag,
                            'last_modified': eff_lm,
                            'bytes_added': bytes_added,
                        }
                    except ConnectionFailure as exc:
                        last_conn_err = exc
                        if stage in ('body', 'ttfb') and bytes_added > 0:
                            raise
                        if exc.code == 'local_budget_timeout' or address == addresses[:4][-1]:
                            raise
                    except WebError:
                        raise
                    except (OSError, http.client.HTTPException, EOFError) as exc:
                        classified = _classify_transport_error(
                            exc,
                            stage=stage,
                            watchdog_fired=watchdog_fired,
                            downloaded_bytes=current_size,
                        )
                        last_conn_err = classified
                        if bytes_added > 0 or classified.code == 'local_budget_timeout' or address == addresses[:4][-1]:
                            raise classified from None
                    finally:
                        if watchdog is not None:
                            watchdog.cancel()
                        if part_fh is not None:
                            try:
                                part_fh.flush()
                                if allow_resume_meta and meta_dirty and active_meta is not None:
                                    _save_meta(active_meta)
                            except OSError:
                                pass
                            try:
                                part_fh.close()
                            except OSError:
                                pass
                        if not allow_resume_meta and part_p.exists() and meta_dirty:
                            _unlink_quiet(part_p)
                            _unlink_quiet(meta_p)
                        connection.close()
                        if raw is not None:
                            try:
                                raw.close()
                            except OSError:
                                pass

                if restart_from_zero:
                    break
                if redirect_target is not None:
                    current = redirect_target
                    continue
                if last_conn_err is not None:
                    raise last_conn_err
                raise WebError('网页连接未完成。', downloaded_bytes=offset)

            if restart_from_zero:
                continue
            raise WebError('网页跳转未完成。', downloaded_bytes=offset)

    def _unwrap_search_url(self, raw_url, *, provider):
        """Unwrap search-engine redirect wrappers ONLY on known search-provider wrapper hosts."""
        if not isinstance(raw_url, str) or not raw_url.strip():
            return ''
        raw = raw_url.strip()
        if provider == 'duck':
            raw = urljoin('https://html.duckduckgo.com', raw)
        return _search_target_url(raw)

    def _clean_results(self, items, *, limit=5, query=None, preserve_order=False, deadline=None, commercial=False):
        results = []
        for item in items:
            if deadline is not None:
                remaining(deadline)
            try:
                url = validate_public_url(
                    _search_target_url(item.get('url', '')),
                    reject_secret_query=False,
                    https_only=self.strict_tenant_egress,
                )
            except WebError:
                continue
            title = ' '.join(item.get('title', '').split())[:300]
            if not title:
                continue
            snippet_parser = PageText(); snippet_parser.feed(item.get('snippet', '')); snippet_parser.close()
            snippet = snippet_parser.result()[1][:800]
            entry = {'title': title, 'url': url, 'snippet': snippet}
            if item.get('published_at'):
                entry['published_at'] = str(item['published_at'])[:32]
            if item.get('provider'):
                entry['provider'] = str(item['provider'])[:64]
            if item.get('snippet_only'):
                entry['snippet_only'] = True
            results.append(entry)
        if query is not None:
            filtered = filter_search_results(
                query, results, limit=limit if commercial else len(results), deadline=deadline, commercial=commercial,
            )
            if commercial:
                # Commercial rank determines which duplicate survives, even for RSS-style callers.
                return filtered
            if preserve_order:
                allowed = {id(r) for r in filtered}
                results = [r for r in results if id(r) in allowed]
            else:
                results = filtered
        return _unique_search_results(results, limit)

    def _parse_rss(self, body):
        try:
            root = _parse_xml_safe(body)
        except WebError:
            raise WebError('搜索服务未返回可解析的结果。') from None
        if root.tag != 'rss' or root.find('channel') is None:
            raise WebError('搜索服务暂时不可用。')
        return root

    def _bing(self, query, deadline):
        _, _, body = self._download('https://www.bing.com/search?' + urlencode({'format': 'rss', 'q': query}), deadline)
        root = self._parse_rss(body)
        channel_link = root.findtext('./channel/link', '')
        reported_query = parse_qs(urlsplit(channel_link).query).get('q', [])
        if reported_query and ' '.join(reported_query[0].split()).casefold() != query.casefold():
            raise WebError('搜索服务返回的查询与本次请求不一致，未采用这些结果。')
        return self._clean_results(
            [{'title': item.findtext('title', ''), 'url': item.findtext('link', ''),
              'snippet': item.findtext('description', '')} for item in root.findall('./channel/item')],
            limit=5, query=query, deadline=deadline,
        )

    def _bing_news(self, query, deadline, *, orig_query=None):
        _, _, body = self._download('https://www.bing.com/news/search?' + urlencode({'format': 'rss', 'q': query}), deadline)
        root = self._parse_rss(body)
        parsed = []
        for index, item in enumerate(root.findall('./channel/item')):
            raw_link = item.findtext('link', '') or ''
            real_url = self._unwrap_search_url(raw_link, provider='bing_news')
            ts, pub_date = _parse_pubdate(item.findtext('pubDate', ''))
            desc = item.findtext('description', '') or ''
            snippet = (f'[发布日期 {pub_date}] ' if pub_date else '') + desc
            parsed.append({'title': item.findtext('title', ''), 'url': real_url, 'snippet': snippet,
                           'published_at': pub_date, '_ts': ts, '_order': index})
        parsed.sort(key=lambda row: (-row['_ts'], row['_order']))
        return self._clean_results(parsed, limit=5, query=(orig_query or query), preserve_order=True, deadline=deadline)

    def _google_news(self, query, deadline, *, orig_query=None):
        has_cjk = bool(re.search(r'[\u3400-\u9fff]', query))
        params = ({'q': query, 'hl': 'zh-CN', 'gl': 'CN', 'ceid': 'CN:zh-Hans'} if has_cjk
                  else {'q': query, 'hl': 'en-US', 'gl': 'US', 'ceid': 'US:en'})
        _, _, body = self._download('https://news.google.com/rss/search?' + urlencode(params), deadline)
        root = self._parse_rss(body)
        parsed = []
        for index, item in enumerate(root.findall('./channel/item')):
            title = ' '.join((item.findtext('title', '') or '').split())
            link = item.findtext('link', '') or ''
            source_name = ' '.join((item.findtext('source', '') or '').split())
            ts, pub_date = _parse_pubdate(item.findtext('pubDate', ''))
            meta = ' · '.join(part for part in (f'发布日期 {pub_date}' if pub_date else '', f'媒体 {source_name}' if source_name else '', '仅搜索摘要') if part)
            snippet = f'[{meta}] {title}' if meta else title
            parsed.append({'title': title, 'url': link, 'snippet': snippet,
                           'published_at': pub_date, 'provider': 'Google News RSS', 'snippet_only': True,
                           '_ts': ts, '_order': index})
        parsed.sort(key=lambda row: (-row['_ts'], row['_order']))
        return self._clean_results(parsed, limit=5, query=(orig_query or query), preserve_order=True, deadline=deadline)

    def _news_search(self, query, deadline):
        bing_items, google_items = [], []
        attempts = [query]
        compact = _compact_news_query(query)
        if compact and len(compact) >= 2 and compact != query:
            attempts.append(compact)
        for a_idx, candidate in enumerate(attempts):
            if time.monotonic() >= deadline:
                break
            attempt_slots = len(attempts) - a_idx
            attempt_deadline = self._source_deadline(deadline, 4.5, attempt_slots)
            if not bing_items:
                try:
                    bing_deadline = self._source_deadline(attempt_deadline, 4.5, 2 if not google_items else 1)
                    bing_items = self._bing_news(candidate, bing_deadline, orig_query=query)
                except Exception:
                    pass
            if time.monotonic() >= deadline:
                break
            if not google_items and time.monotonic() < attempt_deadline:
                try:
                    google_items = self._google_news(candidate, self._source_deadline(attempt_deadline, 4.5), orig_query=query)
                except Exception:
                    pass
            if bing_items or google_items:
                break
        if not bing_items and not google_items:
            return []
        # Interleave direct-fetchable Bing News articles with freshest Google News headlines,
        # ranking newer publication dates first while retaining up to 2 direct publisher links.
        tagged = [(item, True, idx) for idx, item in enumerate(bing_items)] + [(item, False, idx) for idx, item in enumerate(google_items)]
        tagged.sort(key=lambda row: (row[0].get('published_at') or '', 1 if row[1] else 0, -row[2]), reverse=True)
        chosen = []
        direct_candidates = [row[0] for row in tagged if row[1]]
        for item in direct_candidates[:2]:
            chosen.append(item)
        for item, _, _ in tagged:
            chosen.append(item)
        return self._clean_results(chosen, limit=5, query=query, preserve_order=True, deadline=deadline)

    def _duck(self, query, deadline):
        _, headers, body = self._download('https://html.duckduckgo.com/html/?' + urlencode({'q': query}), deadline)
        parser = DuckResults(); parser.feed(decode_body(body, headers.get('content-type', 'text/html'))); parser.close()
        if not parser.items:
            raise WebError('搜索服务没有返回可读取结果，可能要求验证。')
        for item in parser.items:
            item['url'] = self._unwrap_search_url(item['url'], provider='duck')
        return self._clean_results(parser.items, limit=5, query=query, deadline=deadline)

    @staticmethod
    def _source_deadline(deadline, max_seconds, slots=1):
        # Reserve time for untried sources and the final bounded ranking pass.
        now = time.monotonic()
        return now + min(max_seconds, max(0.0, deadline - now - 0.05) / slots)

    def _vertical_and_news_fallback(self, query, deadline, *, include_news=True):
        """Zero-key multi-source fallback when Bing/DDG fail or return poisoned/empty results (PA-132)."""
        from . import search_providers

        candidates = []
        intents = search_providers.classify_vertical_intents(query)
        dl_fn = lambda u, d: self._download(u, d, same_origin_only=True)
        for i, src in enumerate(intents):
            if time.monotonic() >= deadline:
                break
            slots = len(intents) - i + int(include_news)
            d = self._source_deadline(deadline, 3.0 if src.startswith('wiki_') else 4.0, slots)
            try:
                if src == 'arxiv':
                    candidates.extend(search_providers.search_arxiv(dl_fn, query, d))
                elif src == 'github':
                    candidates.extend(search_providers.search_github(dl_fn, query, d))
                elif src == 'wiki_zh':
                    candidates.extend(search_providers.search_wikipedia(dl_fn, query, d, lang='zh'))
                elif src == 'wiki_en':
                    candidates.extend(search_providers.search_wikipedia(dl_fn, query, d, lang='en'))
            except Exception:
                pass
        if include_news and time.monotonic() < deadline:
            try:
                news_items = self._news_search(query, self._source_deadline(deadline, 4.5))
                for item in news_items:
                    item.setdefault('provider', 'News RSS')
                candidates.extend(news_items)
            except Exception:
                pass
        if not candidates:
            return [], ''
        cleaned = self._clean_results(candidates, limit=5, query=query)
        if not cleaned:
            return [], ''
        prov_names = list(dict.fromkeys(str(item.get('provider') or 'Public API') for item in cleaned))
        return cleaned, ' + '.join(prov_names[:3])

    def search(self, query, *, timeout=None, allow_commercial=True):
        result = {'status': 'error', 'query': '', 'results': [], 'provider': '', 'retrieved_at': timestamp()}
        if not isinstance(query, str) or not query.strip() or len(query) > 500:
            result['error'] = '请输入不超过500字符的明确搜索内容。'
            return result
        query = ' '.join(query.split()); result['query'] = query
        deadline = _read_deadline(self.timeout, timeout)

        # 0) Optional configured commercial search provider (host-only, OFF by default, zero requests without key)
        if allow_commercial and not self.strict_tenant_egress and isinstance(self.search_config, dict) and self.search_config.get('api_key'):
            from . import search_providers
            try:
                raw_commercial = search_providers.search_commercial(
                    self.search_config,
                    query,
                    self._source_deadline(deadline, 6.0, 2),
                    resolver=self.resolver,
                    requester=self.commercial_requester,
                )
                cleaned_comm = self._clean_results(
                    raw_commercial, limit=5, query=query, deadline=deadline, commercial=True,
                )
                if cleaned_comm:
                    result.update(
                        status='ok',
                        results=cleaned_comm,
                        provider=f"Commercial ({self.search_config['provider']})",
                    )
                    return result
            except Exception:
                pass

        # 1) Primary zero-key providers with short per-source slices so poisoned/202 engines don't burn deadline
        fresh = is_fresh_query(query)
        providers = [
            ('Bing RSS', self._bing, 3.5),
            ('DuckDuckGo HTML', self._duck, 3.5),
        ]
        if fresh:
            providers.insert(0, ('News RSS', self._news_search, 5.0))
        for i, (provider, operation, seconds) in enumerate(providers):
            if time.monotonic() >= deadline:
                break
            try:
                if fresh and i == 0:
                    # News RSS is the primary path for fresh queries; on short Watch budgets (<=6.5s)
                    # keep News RSS from being quartered into sub-second slices across 2 attempts x 2 feeds.
                    now_m = time.monotonic()
                    rem_total = max(0.0, deadline - now_m - 0.05)
                    news_slice = min(seconds, rem_total * 0.85) if rem_total <= 6.5 else min(seconds, rem_total / 2)
                    op_deadline = now_m + news_slice
                else:
                    op_deadline = self._source_deadline(deadline, seconds, len(providers) - i + 1)
                results = operation(query, op_deadline)
                if results:
                    result.update(status='ok', results=results, provider=provider)
                    return result
            except Exception:
                pass

        # 2) Multi-source zero-key fallback: intent-matched vertical APIs (arXiv/GitHub/Wikipedia) + News RSS
        if time.monotonic() < deadline:
            try:
                fb_results, fb_provider = self._vertical_and_news_fallback(
                    query, deadline, include_news=(not fresh),
                )
                if fb_results:
                    result.update(status='ok', results=fb_results, provider=fb_provider)
                    return result
            except Exception:
                pass

        result['error'] = '公开搜索服务暂时不可用或未返回相关结果；没有编造搜索结果。你也可以发一个公开链接让我读取。'
        return result

    def weather(self, city, *, timeout=None):
        """Fetch live current weather and 3-day forecast via public Open-Meteo APIs (no key)."""
        result = {'status': 'error', 'city': '', 'title': '', 'url': '', 'text': '', 'retrieved_at': timestamp()}
        if not isinstance(city, str) or not 1 <= len(city.strip()) <= 60 or re.search(r'[\x00-\x1f\x7f]', city):
            result['error'] = '请提供有效的城市名称。'
            return result
        city = ' '.join(city.split())
        result['city'] = city
        deadline = _read_deadline(self.timeout, timeout)
        try:
            geo_url = 'https://geocoding-api.open-meteo.com/v1/search?' + urlencode({
                'name': city, 'count': 1, 'language': 'zh', 'format': 'json',
            })
            _, _, geo_body = self._download(geo_url, deadline)
            geo = json.loads(geo_body)
            places = geo.get('results') if isinstance(geo, dict) else None
            if not isinstance(places, list) or not places or not isinstance(places[0], dict):
                result['error'] = f'未找到城市「{city}」的气象定位信息。'
                return result
            place = places[0]
            lat, lon = float(place['latitude']), float(place['longitude'])
            place_name = str(place.get('name') or city)
            admin = str(place.get('admin1') or '')
            country = str(place.get('country') or '')
            location_label = ' · '.join(dict.fromkeys(p for p in (place_name, admin, country) if p))
            wx_url = 'https://api.open-meteo.com/v1/forecast?' + urlencode({
                'latitude': f'{lat:.4f}', 'longitude': f'{lon:.4f}',
                'current': 'temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m',
                'daily': 'weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,precipitation_sum',
                'timezone': 'auto', 'forecast_days': 3,
            })
            _, _, wx_body = self._download(wx_url, deadline)
            wx = json.loads(wx_body)
            cur = wx.get('current') if isinstance(wx, dict) else None
            daily = wx.get('daily') if isinstance(wx, dict) else None
            if not isinstance(cur, dict) or not isinstance(daily, dict):
                raise WebError('气象接口未返回有效实况数据。')
            cur_code = int(cur.get('weather_code', -1)) if cur.get('weather_code') is not None else -1
            cur_desc = _WMO_ZH.get(cur_code, f'天气码{cur_code}')
            lines = [
                f'城市：{location_label}',
                f"实况观测时间：{cur.get('time', '')}（时区：{wx.get('timezone', '')}）",
                f"当前天气：{cur_desc}，气温 {cur.get('temperature_2m')}℃，体感 {cur.get('apparent_temperature')}℃，"
                f"相对湿度 {cur.get('relative_humidity_2m')}%，风速 {cur.get('wind_speed_10m')} km/h，当前降水 {cur.get('precipitation')} mm",
                '未来3天预报：',
            ]
            dates = daily.get('time') or []
            codes = daily.get('weather_code') or []
            tmax = daily.get('temperature_2m_max') or []
            tmin = daily.get('temperature_2m_min') or []
            rprob = daily.get('precipitation_probability_max') or []
            rsum = daily.get('precipitation_sum') or []
            for idx, day_str in enumerate(dates[:3]):
                d_code = int(codes[idx]) if idx < len(codes) and codes[idx] is not None else -1
                d_desc = _WMO_ZH.get(d_code, f'天气码{d_code}')
                lo = tmin[idx] if idx < len(tmin) else '?'
                hi = tmax[idx] if idx < len(tmax) else '?'
                prob = rprob[idx] if idx < len(rprob) else '?'
                mm = rsum[idx] if idx < len(rsum) else '?'
                lines.append(f'- {day_str}：{d_desc}，{lo}℃～{hi}℃，最高降水概率 {prob}%，预计降水量 {mm} mm')
            result.update(
                status='ok',
                title=f'{place_name}实时天气与3日预报（Open-Meteo）',
                url=wx_url,
                text='\n'.join(lines),
            )
            return result
        except WebError as exc:
            result['error'] = str(exc)
            return result
        except Exception:
            result['error'] = '实时天气查询未完成，请稍后重试；未编造天气信息。'
            return result
