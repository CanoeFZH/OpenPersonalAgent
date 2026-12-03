"""Official zero-key vertical search adapters and configurable commercial search providers (PA-132).

Security invariants:
- Commercial providers (tavily, brave, serper, bocha, exa) are OFF by default; when unconfigured
  or key file is missing, ZERO requests are issued.
- Commercial keys are NEVER inherited by isolated tenants (strict_tenant_egress=True).
- Dedicated provider-scoped pinned HTTPS transport sends provider credentials ONLY to the
  exact fixed official HTTPS host with zero redirects and no proxy leakage.
- Zero-key vertical adapters (arXiv, GitHub, Wikipedia zh/en) run over the caller's SSRF-pinned
  WebAccess._download() and only execute when query intent matches.
"""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import threading
from urllib.parse import quote, unquote, urlencode, urlsplit

from .service_tokens import _read_token_file

COMMERCIAL_PROVIDERS = ('tavily', 'brave', 'serper', 'bocha', 'exa')

_COMMERCIAL_ENDPOINTS = {
    'tavily': ('POST', 'https://api.tavily.com/search'),
    'brave': ('GET', 'https://api.search.brave.com/res/v1/web/search'),
    'serper': ('POST', 'https://google.serper.dev/search'),
    'bocha': ('POST', 'https://api.bochaai.com/v1/web-search'),
    'exa': ('POST', 'https://api.exa.ai/search'),
}

_ARXIV_ID_RE = re.compile(r'(?<![a-z0-9])(\d{4}\.\d{4,5}(?:v\d+)?)(?![a-z0-9])', re.I)
_PAPER_INTENT_RE = re.compile(
    r'论文|讲义|课程|(?<![a-z0-9])(?:arxiv|papers?|preprints?|benchmarks?|sft|rlhf|rag|'
    r'transformers?|lectures?|10\.\d{4,9}/\S+|\d{4}\.\d{4,5}(?:v\d+)?|\d{2}-\d{3,4})(?![a-z0-9])',
    re.I,
)
_GITHUB_INTENT_RE = re.compile(
    r'开源|仓库|框架|工具库|(?<![a-z0-9])(?:github|repos?|repositor(?:y|ies)|sdks?|cli|'
    r'librar(?:y|ies)|packages?)(?![a-z0-9])|'
    r'\b[a-z0-9_.-]+/[a-z0-9_.-]+\b',
    re.I,
)
_CJK_RE = re.compile(r'[\u3400-\u9fff]')
_LATIN_RE = re.compile(r'[a-zA-Z]{2,}')
_HTML_TAG_RE = re.compile(r'<[^>]+>')
_MAX_PROVIDER_RESPONSE_BYTES = 512 * 1024


def load_commercial_search_config(*, state_dir=None, env=None, tenant_mode=False):
    """Load optional commercial search config. Disabled by default; never inherited by tenants."""
    if tenant_mode:
        return None
    src = env if env is not None else os.environ
    provider = ''
    key_file = ''
    cfg_path = (Path(state_dir) / 'search_provider.json') if state_dir else None
    if cfg_path and cfg_path.is_file() and not cfg_path.is_symlink():
        try:
            raw = json.loads(cfg_path.read_text(encoding='utf-8'))
            if isinstance(raw, dict):
                provider = str(raw.get('provider') or '').strip().lower()
                key_file = str(raw.get('key_file') or '').strip()
        except Exception:
            return None
    if not provider:
        provider = str(src.get('PA_SEARCH_PROVIDER') or '').strip().lower()
    if not key_file:
        key_file = str(src.get('PA_SEARCH_KEY_FILE') or '').strip()
    if provider not in COMMERCIAL_PROVIDERS:
        return None
    api_key = ''
    if key_file:
        try:
            raw_key, info = _read_token_file(key_file)
            if info.st_nlink != 1 or (os.name != 'nt' and info.st_mode & 0o077):
                return None
            api_key = raw_key.decode('ascii')
        except (OSError, ValueError):
            return None
    else:
        env_key_map = {
            'tavily': 'TAVILY_API_KEY',
            'brave': 'BRAVE_API_KEY',
            'serper': 'SERPER_API_KEY',
            'bocha': 'BOCHA_API_KEY',
            'exa': 'EXA_API_KEY',
        }
        api_key = str(src.get(env_key_map[provider]) or src.get('PA_SEARCH_API_KEY') or '').strip()
    if not re.fullmatch(r'[!-~]{1,512}', api_key):
        return None
    return {'provider': provider, 'api_key': api_key}


def classify_vertical_intents(query):
    """Return ordered list of intent-matched zero-key vertical sources for query."""
    q = ' '.join(str(query or '').split())
    if not q:
        return []
    intents = []
    if _PAPER_INTENT_RE.search(q):
        intents.append('arxiv')
    if _GITHUB_INTENT_RE.search(q):
        intents.append('github')
    # Wikipedia zh/en is a broad zero-key encyclopedic/entity fallback.
    if _CJK_RE.search(q):
        intents.append('wiki_zh')
        if _LATIN_RE.search(q):
            intents.append('wiki_en')
    else:
        intents.append('wiki_en')
    return intents


def _provider_https_request(method, url, *, headers, body_bytes, resolver, deadline, requester=None):
    """Provider-scoped pinned HTTPS request (exact official host, zero redirects, no secret leakage)."""
    from . import web_access as wa

    parsed = urlsplit(url)
    host = (parsed.hostname or '').lower()
    port = parsed.port or 443
    if (method, url.split('?', 1)[0]) not in _COMMERCIAL_ENDPOINTS.values():
        raise wa.WebError('仅允许配置的官方 HTTPS 搜索接口。')
    rem = wa.remaining(deadline)
    addresses = resolver(host, port, rem)
    if isinstance(addresses, str):
        addresses = [addresses]
    addresses = [wa.public_ip(a) for a in addresses]
    if not addresses:
        raise wa.WebError('搜索服务域名未解析到公网地址。')
    if requester is not None:
        return requester(method, url, addresses[0], wa.remaining(deadline), headers, body_bytes)

    last_err = None
    for address in addresses[:3]:
        raw = None
        conn = None
        watchdog = None
        dispatched = False
        try:
            rem = wa.remaining(deadline)
            raw = socket.create_connection((address, port), timeout=rem)
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(['http/1.1'])
            raw.settimeout(wa.remaining(deadline))
            tls_sock = ctx.wrap_socket(raw, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=rem)
            conn.sock = tls_sock

            def _interrupt(sock=tls_sock):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            watchdog = threading.Timer(wa.remaining(deadline), _interrupt)
            watchdog.daemon = True
            watchdog.start()
            path = parsed.path + (('?' + parsed.query) if parsed.query else '')
            req_headers = {
                'Host': host,
                'User-Agent': wa.USER_AGENT,
                'Accept': 'application/json',
                'Accept-Encoding': 'identity',
                'Connection': 'close',
            }
            req_headers.update(headers or {})
            if body_bytes is not None:
                req_headers['Content-Length'] = str(len(body_bytes))
            dispatched = True
            conn.request(method, path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw_body = resp.read(_MAX_PROVIDER_RESPONSE_BYTES + 1)
            if len(raw_body) > _MAX_PROVIDER_RESPONSE_BYTES:
                raise wa.WebError('搜索接口响应体超过上限。')
            return {'status': resp.status, 'body': raw_body}
        except (OSError, http.client.HTTPException) as exc:
            last_err = exc
            if dispatched:
                break
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            elif raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
    raise wa.WebError('商用搜索连接未完成。') from last_err


def search_commercial(config, query, deadline, *, resolver, requester=None):
    """Execute configured commercial search provider and return raw normalized candidate dicts."""
    if not isinstance(config, dict):
        return []
    provider = str(config.get('provider') or '').strip().lower()
    api_key = str(config.get('api_key') or '').strip()
    if provider not in _COMMERCIAL_ENDPOINTS or not re.fullmatch(r'[!-~]{1,512}', api_key):
        return []
    method, base_url = _COMMERCIAL_ENDPOINTS[provider]
    headers = {}
    url = base_url
    body_bytes = None
    if provider == 'tavily':
        headers = {'Content-Type': 'application/json'}
        body_bytes = json.dumps({
            'api_key': api_key, 'query': query, 'max_results': 8, 'search_depth': 'basic',
        }).encode('utf-8')
    elif provider == 'brave':
        url = base_url + '?' + urlencode({'q': query, 'count': 8})
        headers = {'X-Subscription-Token': api_key}
    elif provider == 'serper':
        headers = {'X-API-KEY': api_key, 'Content-Type': 'application/json'}
        body_bytes = json.dumps({'q': query, 'num': 8}).encode('utf-8')
    elif provider == 'bocha':
        headers = {'Authorization': 'Bearer ' + api_key, 'Content-Type': 'application/json'}
        body_bytes = json.dumps({'query': query, 'count': 8, 'summary': True}).encode('utf-8')
    elif provider == 'exa':
        headers = {'x-api-key': api_key, 'Content-Type': 'application/json'}
        body_bytes = json.dumps({'query': query, 'numResults': 8, 'contents': {'text': {'maxCharacters': 600}}}).encode('utf-8')

    resp = _provider_https_request(
        method, url, headers=headers, body_bytes=body_bytes,
        resolver=resolver, deadline=deadline, requester=requester,
    )
    if int(resp.get('status') or 0) != 200:
        return []
    try:
        doc = json.loads(resp.get('body', b'').decode('utf-8', 'replace'))
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []

    out = []
    if provider == 'tavily':
        for row in doc.get('results') or ():
            if isinstance(row, dict):
                out.append({
                    'title': str(row.get('title') or ''),
                    'url': str(row.get('url') or ''),
                    'snippet': str(row.get('content') or ''),
                    'published_at': str(row.get('published_date') or '')[:32],
                    'provider': 'Tavily',
                })
    elif provider == 'brave':
        web_obj = doc.get('web') if isinstance(doc.get('web'), dict) else {}
        for row in web_obj.get('results') or ():
            if isinstance(row, dict):
                out.append({
                    'title': str(row.get('title') or ''),
                    'url': str(row.get('url') or ''),
                    'snippet': str(row.get('description') or ''),
                    'published_at': str(row.get('age') or '')[:32],
                    'provider': 'Brave',
                })
    elif provider == 'serper':
        for row in doc.get('organic') or ():
            if isinstance(row, dict):
                out.append({
                    'title': str(row.get('title') or ''),
                    'url': str(row.get('link') or ''),
                    'snippet': str(row.get('snippet') or ''),
                    'published_at': str(row.get('date') or '')[:32],
                    'provider': 'Serper',
                })
    elif provider == 'bocha':
        data = doc.get('data') if isinstance(doc.get('data'), dict) else {}
        web_pages = data.get('webPages') if isinstance(data.get('webPages'), dict) else {}
        for row in web_pages.get('value') or ():
            if isinstance(row, dict):
                out.append({
                    'title': str(row.get('name') or row.get('title') or ''),
                    'url': str(row.get('url') or ''),
                    'snippet': str(row.get('summary') or row.get('snippet') or ''),
                    'published_at': str(row.get('datePublished') or '')[:32],
                    'provider': 'Bocha',
                })
    elif provider == 'exa':
        for row in doc.get('results') or ():
            if isinstance(row, dict):
                out.append({
                    'title': str(row.get('title') or ''),
                    'url': str(row.get('url') or ''),
                    'snippet': str(row.get('text') or row.get('summary') or ''),
                    'published_at': str(row.get('publishedDate') or '')[:32],
                    'provider': 'Exa',
                })
    # A malformed upstream result may reflect its authentication header or URL.
    return [row for row in out if all(api_key not in v and api_key not in unquote(v) for v in row.values())]


def search_arxiv(download_fn, query, deadline):
    """Zero-key official arXiv Atom API search (by exact arXiv ID or query terms)."""
    from . import web_access as wa

    m_id = _ARXIV_ID_RE.search(query)
    if m_id:
        params = {'id_list': m_id.group(1), 'max_results': 5}
    else:
        stripped_q = re.sub(r'论文|帮我查|帮我找|搜一下|查一下|最新|arxiv|paper', ' ', query, flags=re.I)
        ascii_terms = re.findall(r'[A-Za-z0-9][A-Za-z0-9.\-+/]*', stripped_q)
        clean_q = ' '.join(ascii_terms) if ascii_terms else re.sub(r'[^\w\s.\-+/]', ' ', stripped_q).strip()
        if not clean_q:
            return []
        params = {'search_query': f'all:{clean_q}', 'start': 0, 'max_results': 6}
    url = 'https://export.arxiv.org/api/query?' + urlencode(params)
    _, _, body = download_fn(url, deadline)
    root = wa._parse_xml_safe(body)
    ns = {'a': 'http://www.w3.org/2005/Atom'}
    items = []
    for entry in root.findall('a:entry', ns)[:params['max_results']]:
        title = ' '.join((entry.findtext('a:title', '', ns) or '').split())
        entry_id = (entry.findtext('a:id', '', ns) or '').strip()
        summary = ' '.join((entry.findtext('a:summary', '', ns) or '').split())[:600]
        published = (entry.findtext('a:published', '', ns) or '').strip()[:10]
        if not title or not entry_id:
            continue
        link = entry_id.replace('http://arxiv.org/', 'https://arxiv.org/')
        items.append({
            'title': title,
            'url': link,
            'snippet': (f'[发布日期 {published}] ' if published else '') + summary,
            'published_at': published,
            'provider': 'arXiv API',
        })
    return items


def search_github(download_fn, query, deadline):
    """Zero-key official GitHub public repository search API."""
    clean_q = re.sub(r'(?:github|开源|仓库|项目|搜一下|帮我查)', ' ', query, flags=re.I)
    clean_q = ' '.join(clean_q.split()) or query
    url = 'https://api.github.com/search/repositories?' + urlencode({'q': clean_q, 'per_page': 6})
    _, _, body = download_fn(url, deadline)
    doc = json.loads(body.decode('utf-8', 'replace'))
    rows = doc.get('items') if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        return []
    out = []
    for row in rows[:6]:
        if not isinstance(row, dict):
            continue
        full_name = str(row.get('full_name') or '').strip()
        html_url = str(row.get('html_url') or '').strip()
        desc = ' '.join(str(row.get('description') or '').split())[:500]
        stars = row.get('stargazers_count')
        updated = str(row.get('updated_at') or '')[:10]
        meta = []
        if isinstance(stars, int):
            meta.append(f'Stars {stars}')
        if updated:
            meta.append(f'更新 {updated}')
        prefix = f"[{' · '.join(meta)}] " if meta else ''
        if full_name and html_url:
            out.append({
                'title': full_name,
                'url': html_url,
                'snippet': prefix + (desc or full_name),
                'published_at': updated,
                'provider': 'GitHub API',
            })
    return out


def search_wikipedia(download_fn, query, deadline, *, lang='zh'):
    """Zero-key official MediaWiki search API (zh/en Wikipedia)."""
    host = 'zh.wikipedia.org' if lang == 'zh' else 'en.wikipedia.org'
    url = f'https://{host}/w/api.php?' + urlencode({
        'action': 'query', 'list': 'search', 'srsearch': query,
        'format': 'json', 'srlimit': 5, 'utf8': 1,
    })
    _, _, body = download_fn(url, deadline)
    doc = json.loads(body.decode('utf-8', 'replace'))
    hits = ((doc.get('query') or {}).get('search') or []) if isinstance(doc, dict) else []
    out = []
    for row in hits[:5]:
        if not isinstance(row, dict):
            continue
        title = str(row.get('title') or '').strip()
        if not title:
            continue
        raw_snip = _HTML_TAG_RE.sub('', str(row.get('snippet') or ''))
        snippet = ' '.join(raw_snip.split())[:500]
        ts = str(row.get('timestamp') or '')[:10]
        page_url = f"https://{host}/wiki/{quote(title.replace(' ', '_'), safe='/:()_-')}"
        out.append({
            'title': f'{title} - Wikipedia',
            'url': page_url,
            'snippet': snippet or title,
            'published_at': ts,
            'provider': f'Wikipedia ({lang})',
        })
    return out
