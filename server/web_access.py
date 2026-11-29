"""Bounded public web reads. No account cookies, credentials or actions.

Transport uses a validated numeric address while TLS verifies the original host.
An existing unauthenticated loopback HTTP proxy may tunnel that numeric address.
Search snippets and page contents remain untrusted source data for the caller.
"""
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import html
from html.parser import HTMLParser
import http.client
import ipaddress
import json
import queue
import re
import socket
import ssl
import threading
import time
import urllib.request
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit, urlunsplit
import xml.etree.ElementTree as ET
import zlib

MAX_BYTES = 2 * 1024 * 1024
MAX_WECHAT_HTML_BYTES = 6 * 1024 * 1024
WECHAT_ARTICLE_HOSTS = frozenset({'mp.weixin.qq.com'})
MAX_TEXT = 12000
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT = 15


def _is_wechat_article_url(url):
    try:
        return (urlsplit(url).hostname or '').rstrip('.').lower() in WECHAT_ARTICLE_HOSTS
    except ValueError:
        return False


def _max_bytes_for_url(url):
    return MAX_WECHAT_HTML_BYTES if _is_wechat_article_url(url) else MAX_BYTES
_DNS_SLOTS = threading.BoundedSemaphore(4)
_DNS_CACHE = {}
_DNS_LOCK = threading.Lock()
USER_AGENT = 'PersonalAgent/0.3 (public-web-reader; no-login)'
FRESH_QUERY_RE = re.compile(
    r'最近|最新|新出|新发|刚发|发布|更新|新闻|动态|热点|评测|对比|定价|价格|收费|天气|股价|市值|汇率|金价|财报|政策|新规|发布会|榜单|排名|'
    r'202[5-9]|'
    r'\b(?:latest|newest|recent|release|released|update|updated|news|announce|announced|launch|launched|pricing|price|benchmark|vs|weather)\b|'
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
    cleaned = re.sub(r'[？?。！!;；，,、]+', ' ', query)
    cleaned = re.sub(
        r'(?:帮我|请你|请|对比一下|对比|比较一下|比较|差异|区别|不同|有什么|有没有|是什么|哪些|什么|怎么|如何|一下|最近|吗|么|呢|呀|啊|上的|里的|中的|的|了|和|与|及|在)(?=\s|$|[\u3400-\u9fffA-Za-z])',
        ' ',
        cleaned,
    )
    compact = ' '.join(cleaned.split())[:200]
    # If still long/conversational, extract Latin entities + high-signal Chinese topic terms.
    if len(compact) > 28:
        entities = re.findall(r'[A-Za-z][A-Za-z0-9.+-]{1,20}', query)
        topics = re.findall(r'定价|价格|收费|资费|模型|版本|发布|更新|评测|跑分|财报|股价|新规|政策', query)
        focused = ' '.join(dict.fromkeys(entities[:4] + topics[:3]))
        if len(focused) >= 4:
            return focused[:120]
    return compact


class WebError(Exception):
    """Safe, user-readable diagnostic without raw URLs or secrets."""


class ConnectionFailure(WebError):
    pass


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
        host = (parsed.hostname or '').rstrip('.').lower()
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
        allowed_ports = {443} if https_only else {80, 443}
        if not host or '%' in host or '\\' in value or port not in allowed_ports:
            raise WebError('网页地址或端口不支持，仅允许公开网站的443端口。' if https_only else '网页地址或端口不支持，仅允许公开网站的80／443端口。')
        if host in {'localhost', 'metadata.google.internal'} or host.endswith(('.localhost', '.local', '.internal', '.test', '.invalid')):
            raise WebError('只读取公开网页，不访问本机、内网或云元数据地址。')
        try:
            numeric = ipaddress.ip_address(host)
        except ValueError:
            host = host.encode('idna').decode('ascii')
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


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise WebError('网页读取超时，请稍后重试或换一个公开链接。')
    return value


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
    reply = transport(endpoint, '8.8.8.8', timeout, 65536)
    if reply['status'] != 200:
        raise WebError('公开域名解析服务暂时不可用。')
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
        raise WebError('网络解析暂时繁忙，请稍后重试。')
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
        raise WebError('网页域名解析超时，请稍后重试。') from None
    if not records:
        raise WebError('无法解析网页域名，请检查链接或稍后重试。')
    # Some user-configured VPNs return reserved benchmark addresses. Resolve the
    # true public destination instead of weakening private-address protection.
    values = [ipaddress.ip_address(record[4][0]) for record in records]
    fake_v4 = ipaddress.ip_network('198.18.0.0/15')
    fake_v6 = ipaddress.ip_network('2001:2::/48')
    if allow_fake_ip_fallback and all(value in (fake_v4 if value.version == 4 else fake_v6) for value in values):
        return trusted_public_dns(host, remaining(deadline))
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
        finally:
            tunnel.close()
    return socket.create_connection((address, port), timeout=timeout)


_SECRET_QUERY_KEYS = frozenset({
    'token', 'access_token', 'auth', 'auth_token', 'key', 'api_key', 'apikey',
    'sig', 'signature', 'x-amz-signature', 'x-amz-security-token', 'x-amz-credential',
    'secret', 'password', 'passwd', 'pwd', 'session', 'session_id', 'cookie', 'jwt',
})
_XML_MAX_DEPTH = 32
_XML_MAX_ELEMENTS = 25000
_JSON_MAX_DEPTH = 24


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


def transport(url, address, timeout, max_bytes, *, extra_headers=None, allow_proxy=True):
    parsed = urlsplit(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    connection = http.client.HTTPConnection(host, port, timeout=min(timeout, 6))
    raw = None
    watchdog = None
    deadline = time.monotonic() + timeout
    try:
        # No further hostname resolution; the numeric address was already validated.
        raw = open_socket(address, port, parsed.scheme, min(remaining(deadline), 6), allow_proxy=allow_proxy)
        if parsed.scheme == 'https':
            raw.settimeout(min(remaining(deadline), 6))
            context = ssl.create_default_context()
            context.set_alpn_protocols(['http/1.1'])
            raw = context.wrap_socket(raw, server_hostname=host)
        connection.sock = raw

        def interrupt():
            try:
                raw.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        watchdog = threading.Timer(remaining(deadline), interrupt)
        watchdog.daemon = True
        watchdog.start()
        path = parsed.path + (('?' + parsed.query) if parsed.query else '')
        req_headers = {
            'User-Agent': USER_AGENT,
            'Accept-Encoding': 'gzip, identity' if _is_wechat_article_url(url) else 'identity',
            'Accept': 'text/html,application/xhtml+xml,text/plain,application/rss+xml,application/atom+xml,application/xml,application/json;q=0.9',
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
        headers = {key.lower(): value for key, value in response.getheaders()}
        ce = headers.get('content-encoding', '').strip().lower()
        if ce not in {'', 'identity', 'gzip', 'deflate'}:
            raise WebError('网页返回了不支持的压缩格式，未读取正文。')
        limit_mib = max(1, max_bytes // (1024 * 1024))
        try:
            declared = int(headers.get('content-length', '0'))
        except ValueError:
            raise WebError('网页返回了无效的内容长度。') from None
        if declared < 0 or declared > max_bytes:
            raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
        chunks, total = [], 0
        raw_total = 0
        decompressor = None
        if ce == 'gzip':
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif ce == 'deflate':
            decompressor = zlib.decompressobj()
        while True:
            if response.isclosed():
                break
            remaining(deadline)
            read_cap = min(65536, max_bytes + 1 - (raw_total if decompressor else total))
            if read_cap <= 0:
                raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
            chunk = response.read1(read_cap)
            if not chunk:
                break
            raw_total += len(chunk)
            if raw_total > max_bytes:
                raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
            if decompressor is not None:
                try:
                    out = decompressor.decompress(chunk, max_bytes + 1 - total)
                except zlib.error:
                    raise WebError('网页压缩内容损坏，未读取正文。') from None
                if decompressor.unconsumed_tail:
                    raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
                chunks.append(out); total += len(out)
            else:
                chunks.append(chunk); total += len(chunk)
            if total > max_bytes:
                raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
        if decompressor is not None:
            try:
                tail = decompressor.flush(max_bytes + 1 - total)
            except zlib.error:
                raise WebError('网页压缩内容损坏，未读取正文。') from None
            total += len(tail)
            if total > max_bytes:
                raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
            if tail:
                chunks.append(tail)
        return {'status': response.status, 'headers': headers, 'body': b''.join(chunks)}
    except (OSError, http.client.HTTPException):
        raise ConnectionFailure('网页连接失败、超时或证书验证未通过，请稍后重试。') from None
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

    def __init__(self):
        super().__init__(convert_charrefs=True)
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
        is_wx_body = (elem_id == 'js_content' or 'rich_media_content' in classes)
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
            self.stack.append((tag, hide, elem_id == 'js_content', elem_id == 'activity-name', elem_id == 'js_name'))
            if hide:
                self.hidden += 1
            if elem_id == 'js_content':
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


def parsed_page(body, content_type, *, url=''):
    text = decode_body(body, content_type)
    mime = content_type.split(';', 1)[0].strip().lower()
    is_wx = _is_wechat_article_url(url)
    has_wx_body = False
    if mime in {'text/html', 'application/xhtml+xml'}:
        if is_wx and re.search(r'wappoc_appmsgcaptcha|secitptpage|环境异常|访问过于频繁|该内容已被发布者删除|此内容因违规无法查看', text[:25000], re.I):
            raise WebError('该微信公众号页面触发访问校验、已删除或不可公开访问，目前无法读取正文；没有绕过访问限制。')
        parser = PageText(); parser.feed(text); parser.close()
        title, extracted = parser.result()
        has_wx_body = len(PageText._normalize_lines(parser.js_content_parts)) >= 20
        if is_wx and not has_wx_body and len(extracted) < 80:
            fb_title, fb_text = _extract_wechat_fallback_text(text, parser)
            if len(fb_text) >= 20:
                title = title or fb_title
                extracted = fb_text
                has_wx_body = True
    elif mime == 'text/plain':
        title, extracted = '', text.strip()
    else:
        raise WebError('此链接不是可读取的网页或纯文本；文件请通过资料收件箱上传。')
    markers = r'captcha|verify you are human|just a moment|access denied|security check|验证(?:码|身份)|环境异常|访问过于频繁|请在微信客户端打开|需(?:要)?登录|请先登录|login required|sign in to continue'
    if not has_wx_body and re.search(markers, title + '\n' + extracted[:1500], re.I) and len(extracted) < 2500:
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
    def __init__(self, timeout=DEFAULT_TIMEOUT, resolver=None, requester=None, *, strict_tenant_egress=False):
        self.timeout = max(1, min(float(timeout), 30))
        self.strict_tenant_egress = bool(strict_tenant_egress)
        if resolver is not None:
            self.resolver = resolver
        elif self.strict_tenant_egress:
            self.resolver = lambda host, port, t: resolve_public(host, port, t, allow_fake_ip_fallback=False)
        else:
            self.resolver = resolve_public
        if requester is not None:
            self.requester = requester
        elif self.strict_tenant_egress:
            self.requester = lambda u, a, t, mb, extra_headers=None: transport(
                u, a, t, mb, extra_headers=extra_headers, allow_proxy=False,
            )
        else:
            self.requester = transport

    def _invoke_requester(self, url, address, timeout, max_bytes, extra_headers=None):
        if extra_headers:
            try:
                return self.requester(url, address, timeout, max_bytes, extra_headers=extra_headers)
            except TypeError:
                # Keep full backward compatibility with 4-argument requester test stubs.
                return self.requester(url, address, timeout, max_bytes)
        return self.requester(url, address, timeout, max_bytes)

    def _download(self, url, deadline, *, extra_headers=None, allow_304=False, reject_secret_query=False):
        https_only = self.strict_tenant_egress
        max_redirects = 0 if self.strict_tenant_egress else MAX_REDIRECTS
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
            for address in addresses[:4]:
                try:
                    response = self._invoke_requester(current, address, remaining(deadline), max_bytes, extra_headers=hop_headers)
                    break
                except ConnectionFailure:
                    if address == addresses[:4][-1]: raise
            if response is None:
                raise WebError('网页连接未完成。')
            headers = {key.lower(): value for key, value in response['headers'].items()}
            if len(response['body']) > max_bytes:
                limit_mib = max(1, max_bytes // (1024 * 1024))
                raise WebError(f'网页内容超过{limit_mib} MiB读取上限，未读取正文。')
            if response['status'] in {301, 302, 303, 307, 308}:
                if hop >= max_redirects or not headers.get('location'):
                    raise WebError('租户模式禁止跟随 HTTP 重定向。' if self.strict_tenant_egress else '网页跳转次数过多或目标无效，未继续读取。')
                current = validate_public_url(
                    urljoin(current, headers['location']),
                    reject_secret_query=reject_secret_query,
                    https_only=https_only,
                )
                continue
            if allow_304 and not same_origin:
                # Persisted validators will be sent to the original source on its next poll.
                headers.pop('etag', None)
                headers.pop('last-modified', None)
            if allow_304 and response['status'] == 304:
                return current, headers, b'', 304
            if response['status'] != 200:
                raise WebError('网页返回 HTTP %s，可能需要登录、已删除或暂时不可访问。' % response['status'])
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

    def fetch(self, url):
        result = {'status': 'error', 'url': '', 'title': '', 'text': '', 'content_type': '',
                  'truncated': False, 'retrieved_at': timestamp()}
        try:
            result['url'] = normalize_url(url, https_only=self.strict_tenant_egress)
            final, headers, body = self._download(result['url'], time.monotonic() + self.timeout)
            result['url'] = final; result['content_type'] = headers.get('content-type', '')
            title, text = parsed_page(body, result['content_type'], url=final)
            result.update(status='ok', title=title or urlsplit(final).hostname, text=text[:MAX_TEXT], truncated=len(text) > MAX_TEXT)
        except WebError as error:
            result['error'] = str(error)
        except Exception:
            result['error'] = '网页读取未完成，请稍后重试；未生成虚构正文。'
        return result

    def _clean_results(self, items, *, limit=5):
        results, seen, seen_titles = [], set(), set()
        for item in items:
            try:
                url = normalize_url(item.get('url', ''))
            except WebError:
                continue
            if url in seen:
                continue
            title = ' '.join(item.get('title', '').split())[:300]
            if not title:
                continue
            title_key = re.sub(r'\s+', '', title).casefold()[:60]
            if title_key in seen_titles:
                continue
            snippet_parser = PageText(); snippet_parser.feed(item.get('snippet', '')); snippet_parser.close()
            snippet = snippet_parser.result()[1][:800]
            entry = {'title': title, 'url': url, 'snippet': snippet}
            if item.get('published_at'):
                entry['published_at'] = str(item['published_at'])[:32]
            results.append(entry)
            seen.add(url)
            seen_titles.add(title_key)
            if len(results) == limit:
                break
        return results

    def _parse_rss(self, body):
        if re.search(br'<!\s*(?:DOCTYPE|ENTITY)', body, re.I):
            raise WebError('搜索服务未返回可解析的结果。')
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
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
        return self._clean_results([{'title': item.findtext('title', ''), 'url': item.findtext('link', ''),
                                    'snippet': item.findtext('description', '')} for item in root.findall('./channel/item')[:20]])

    def _bing_news(self, query, deadline):
        _, _, body = self._download('https://www.bing.com/news/search?' + urlencode({'format': 'rss', 'q': query}), deadline)
        root = self._parse_rss(body)
        parsed = []
        for index, item in enumerate(root.findall('./channel/item')[:25]):
            raw_link = item.findtext('link', '') or ''
            real_url = parse_qs(urlsplit(raw_link).query).get('url', [raw_link])[0]
            ts, pub_date = _parse_pubdate(item.findtext('pubDate', ''))
            desc = item.findtext('description', '') or ''
            snippet = (f'[发布日期 {pub_date}] ' if pub_date else '') + desc
            parsed.append({'title': item.findtext('title', ''), 'url': real_url, 'snippet': snippet,
                           'published_at': pub_date, '_ts': ts, '_order': index})
        parsed.sort(key=lambda row: (-row['_ts'], row['_order']))
        return self._clean_results(parsed, limit=5)

    def _google_news(self, query, deadline):
        has_cjk = bool(re.search(r'[\u3400-\u9fff]', query))
        params = ({'q': query, 'hl': 'zh-CN', 'gl': 'CN', 'ceid': 'CN:zh-Hans'} if has_cjk
                  else {'q': query, 'hl': 'en-US', 'gl': 'US', 'ceid': 'US:en'})
        _, _, body = self._download('https://news.google.com/rss/search?' + urlencode(params), deadline)
        root = self._parse_rss(body)
        parsed = []
        for index, item in enumerate(root.findall('./channel/item')[:20]):
            title = ' '.join((item.findtext('title', '') or '').split())
            link = item.findtext('link', '') or ''
            source_name = ' '.join((item.findtext('source', '') or '').split())
            ts, pub_date = _parse_pubdate(item.findtext('pubDate', ''))
            meta = ' · '.join(part for part in (f'发布日期 {pub_date}' if pub_date else '', f'媒体 {source_name}' if source_name else '') if part)
            snippet = f'[{meta}] {title}' if meta else title
            parsed.append({'title': title, 'url': link, 'snippet': snippet,
                           'published_at': pub_date, '_ts': ts, '_order': index})
        parsed.sort(key=lambda row: (-row['_ts'], row['_order']))
        return self._clean_results(parsed, limit=5)

    def _news_search(self, query, deadline):
        bing_items, google_items = [], []
        attempts = [query]
        compact = _compact_news_query(query)
        if compact and len(compact) >= 2 and compact != query:
            attempts.append(compact)
        for candidate in attempts:
            if not bing_items:
                try:
                    bing_items = self._bing_news(candidate, deadline)
                except Exception:
                    pass
            if not google_items:
                try:
                    google_items = self._google_news(candidate, deadline)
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
        return self._clean_results(chosen, limit=5)

    def _duck(self, query, deadline):
        _, headers, body = self._download('https://html.duckduckgo.com/html/?' + urlencode({'q': query}), deadline)
        parser = DuckResults(); parser.feed(decode_body(body, headers.get('content-type', 'text/html'))); parser.close()
        if not parser.items:
            raise WebError('搜索服务没有返回可读取结果，可能要求验证。')
        for item in parser.items:
            url = urljoin('https://html.duckduckgo.com', item['url'])
            query_params = parse_qs(urlsplit(url).query)
            item['url'] = query_params.get('uddg', [url])[0]
        return self._clean_results(parser.items)

    def search(self, query, *, timeout=None):
        result = {'status': 'error', 'query': '', 'results': [], 'provider': '', 'retrieved_at': timestamp()}
        if not isinstance(query, str) or not query.strip() or len(query) > 500:
            result['error'] = '请输入不超过500字符的明确搜索内容。'
            return result
        query = ' '.join(query.split()); result['query'] = query
        eff_timeout = self.timeout if timeout is None else max(0.5, min(float(timeout), 30.0))
        deadline = time.monotonic() + eff_timeout
        providers = [('Bing RSS', self._bing), ('DuckDuckGo HTML', self._duck)]
        if is_fresh_query(query):
            providers = [('News RSS', self._news_search)] + providers
        for provider, operation in providers:
            try:
                results = operation(query, deadline)
                if results:
                    result.update(status='ok', results=results, provider=provider)
                    return result
            except Exception:
                pass
        result['error'] = '公开搜索服务暂时不可用或未返回结果；没有编造搜索结果。你也可以发一个公开链接让我读取。'
        return result

    def weather(self, city):
        """Fetch live current weather and 3-day forecast via public Open-Meteo APIs (no key)."""
        result = {'status': 'error', 'city': '', 'title': '', 'url': '', 'text': '', 'retrieved_at': timestamp()}
        if not isinstance(city, str) or not 1 <= len(city.strip()) <= 60 or re.search(r'[\x00-\x1f\x7f]', city):
            result['error'] = '请提供有效的城市名称。'
            return result
        city = ' '.join(city.split())
        result['city'] = city
        deadline = time.monotonic() + self.timeout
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
