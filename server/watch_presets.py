"""Generalized Watch Radar presets, alias normalization, and public source specification resolver."""
import hashlib
import re
from urllib.parse import urlsplit

from . import proactive_policy
from . import web_access

WATCH_SEED_VERSION = 1
MAX_WATCH_TARGET_CHARS = 300

# Nine default Watch Radar presets (22 sources total: 15 official Tier 1 + 7 News RSS Tier 2).
# All Tier 1 sources point directly to public official release feeds and APIs.
DEFAULT_WATCH_PRESETS = (
    {
        'topic_key': 'watch:entity:deepseek',
        'display_name': 'DeepSeek',
        'kind': 'ai_tech',
        'aliases': ('deepseek', '深度求索', 'deepseek-ai', 'deepseek v3', 'deepseek v4', 'deepseek r1', 'deepseek r2'),
        'sources': (
            {
                'adapter': 'html_updates',
                'url': 'https://api-docs.deepseek.com/updates/',
                'query': '',
                'tier': 1,
                'expected_owner': 'api-docs.deepseek.com',
            },
            {
                'adapter': 'hf_org',
                'url': 'https://huggingface.co/api/models?author=deepseek-ai&sort=lastModified&direction=-1&limit=8',
                'query': '',
                'tier': 1,
                'expected_owner': 'deepseek-ai',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': 'DeepSeek release OR model OR API',
                'tier': 2,
                'expected_owner': 'deepseek',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:openai',
        'display_name': 'OpenAI',
        'kind': 'ai_tech',
        'aliases': ('openai', 'chatgpt', 'codex', 'gpt', 'o3', 'o4'),
        'sources': (
            {
                'adapter': 'rss_atom',
                'url': 'https://openai.com/news/rss.xml',
                'query': '',
                'tier': 1,
                'expected_owner': 'openai.com',
            },
            {
                'adapter': 'rss_atom',
                'url': 'https://github.com/openai/codex/releases.atom',
                'query': '',
                'tier': 1,
                'expected_owner': 'openai/codex',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': 'OpenAI GPT OR Codex release OR API',
                'tier': 2,
                'expected_owner': 'openai',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:anthropic',
        'display_name': 'Anthropic',
        'kind': 'ai_tech',
        'aliases': ('anthropic', 'claude', 'claude code', 'claude-code'),
        'sources': (
            {
                'adapter': 'rss_atom',
                'url': 'https://github.com/anthropics/claude-code/releases.atom',
                'query': '',
                'tier': 1,
                'expected_owner': 'anthropics/claude-code',
            },
            {
                'adapter': 'rss_atom',
                'url': 'https://github.com/anthropics/anthropic-sdk-python/releases.atom',
                'query': '',
                'tier': 1,
                'expected_owner': 'anthropics/anthropic-sdk-python',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': 'Anthropic Claude release OR model OR pricing',
                'tier': 2,
                'expected_owner': 'anthropic',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:google',
        'display_name': 'Google',
        'kind': 'ai_tech',
        'aliases': ('google', 'gemini', 'deepmind', 'google ai', 'antigravity'),
        'sources': (
            {
                'adapter': 'rss_atom',
                'url': 'https://blog.google/innovation-and-ai/technology/ai/rss/',
                'query': '',
                'tier': 1,
                'expected_owner': 'blog.google',
            },
            {
                'adapter': 'rss_atom',
                'url': 'https://deepmind.google/blog/rss.xml',
                'query': '',
                'tier': 1,
                'expected_owner': 'deepmind.google',
            },
            {
                'adapter': 'rss_atom',
                'url': 'https://github.com/googleapis/python-genai/releases.atom',
                'query': '',
                'tier': 1,
                'expected_owner': 'googleapis/python-genai',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:qwen',
        'display_name': 'Qwen',
        'kind': 'ai_tech',
        'aliases': ('qwen', '通义千问', '千问', 'qwenlm', 'qwen3'),
        'sources': (
            {
                'adapter': 'hf_org',
                'url': 'https://huggingface.co/api/models?author=Qwen&sort=lastModified&direction=-1&limit=8',
                'query': '',
                'tier': 1,
                'expected_owner': 'Qwen',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': 'Qwen model OR release OR Alibaba',
                'tier': 2,
                'expected_owner': 'qwen',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:minimax',
        'display_name': 'MiniMax',
        'kind': 'ai_tech',
        'aliases': ('minimax', 'minmax', 'minimaxai', '海螺ai', '海螺'),
        'sources': (
            {
                'adapter': 'hf_org',
                'url': 'https://huggingface.co/api/models?author=MiniMaxAI&sort=lastModified&direction=-1&limit=8',
                'query': '',
                'tier': 1,
                'expected_owner': 'MiniMaxAI',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': 'MiniMax AI model OR release OR API',
                'tier': 2,
                'expected_owner': 'minimax',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:zhipu',
        'display_name': '智谱',
        'kind': 'ai_tech',
        'aliases': ('智谱', '智谱ai', '智谱清言', 'zhipu', 'zhipuai', 'glm', 'chatglm', 'zai-org'),
        'sources': (
            {
                'adapter': 'hf_org',
                'url': 'https://huggingface.co/api/models?author=zai-org&sort=lastModified&direction=-1&limit=8',
                'query': '',
                'tier': 1,
                'expected_owner': 'zai-org',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': '智谱 GLM OR Zhipu AI release OR model',
                'tier': 2,
                'expected_owner': 'zhipu',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:nvidia',
        'display_name': 'NVIDIA',
        'kind': 'company_news',
        'aliases': ('nvidia', '英伟达', 'nvda', 'cuda', 'blackwell', 'rubin'),
        'sources': (
            {
                'adapter': 'rss_atom',
                'url': 'https://nvidianews.nvidia.com/releases.xml',
                'query': '',
                'tier': 1,
                'expected_owner': 'nvidianews.nvidia.com',
            },
            {
                'adapter': 'rss_atom',
                'url': 'https://blogs.nvidia.com/feed/',
                'query': '',
                'tier': 1,
                'expected_owner': 'blogs.nvidia.com',
            },
        ),
    },
    {
        'topic_key': 'watch:entity:amd',
        'display_name': 'AMD',
        'kind': 'company_news',
        'aliases': ('amd', '超威', '超微', 'rocm', 'instinct'),
        'sources': (
            {
                'adapter': 'rss_atom',
                'url': 'https://ir.amd.com/news-events/press-releases/rss',
                'query': '',
                'tier': 1,
                'expected_owner': 'ir.amd.com',
            },
            {
                'adapter': 'news_rss',
                'url': '',
                'query': 'AMD AI OR Instinct OR ROCm OR earnings',
                'tier': 2,
                'expected_owner': 'amd',
            },
        ),
    },
)

PRESET_BY_KEY = {p['topic_key']: p for p in DEFAULT_WATCH_PRESETS}
_ALIAS_TO_PRESET = {}
for _p in DEFAULT_WATCH_PRESETS:
    _ALIAS_TO_PRESET[_p['display_name'].casefold()] = _p
    _ALIAS_TO_PRESET[_p['topic_key'].casefold()] = _p
    for _alias in _p['aliases']:
        _ALIAS_TO_PRESET[_alias.casefold()] = _p

# Explicit subject + topic semantics for the 7 built-in News RSS preset queries.
# Keyed by canonical whitespace-collapsed query so existing SQLite watch_sources rows
# benefit immediately without re-seeding, schema migration, or baseline churn.
PRESET_NEWS_MATCH_SPECS = {
    'DeepSeek release OR model OR API': {
        'subject': 'DeepSeek',
        'topics': ('release', 'model', 'API'),
        'recall_query': 'DeepSeek',
    },
    'OpenAI GPT OR Codex release OR API': {
        'subject': 'OpenAI',
        'topics': ('GPT', 'Codex release', 'API'),
        'recall_query': 'OpenAI',
    },
    'Anthropic Claude release OR model OR pricing': {
        'subject': 'Anthropic',
        'topics': ('Claude release', 'model', 'pricing'),
        'recall_query': 'Anthropic',
    },
    'Qwen model OR release OR Alibaba': {
        'subject': 'Qwen',
        'topics': ('model', 'release', 'Alibaba'),
        'recall_query': 'Qwen',
    },
    'MiniMax AI model OR release OR API': {
        'subject': 'MiniMax',
        'topics': ('AI model', 'release', 'API'),
        'recall_query': 'MiniMax',
    },
    '智谱 GLM OR Zhipu AI release OR model': {
        'subject': '智谱',
        'topics': ('GLM', 'release', 'model'),
        'recall_query': '智谱',
    },
    'AMD AI OR Instinct OR ROCm OR earnings': {
        'subject': 'AMD',
        'topics': ('AI', 'Instinct', 'ROCm', 'earnings'),
        'recall_query': 'AMD',
    },
}


def lookup_news_match_spec(query):
    """Return canonical subject+topics match spec for one of the 7 built-in News RSS preset queries."""
    if not isinstance(query, str) or not query.strip():
        return None
    norm = ' '.join(query.split())
    return PRESET_NEWS_MATCH_SPECS.get(norm)

_GH_REPO_RE = re.compile(r'([a-z0-9][a-z0-9-]{0,38})/([a-z0-9_.-]{1,100})/?', re.I)
_FEED_URL_HINT_RE = re.compile(r'(?:\.xml|\.atom|\.rss|/rss/?|/feed/?|/atom/?|/releases\.atom)(?:\?|$)', re.I)
_COMPANY_HINT_RE = re.compile(r'财报|营收|股价|季报|年报|业绩|earnings|quarter|sec|ipo|并购|发布会|芯片|gpu', re.I)
_TRAILING_NOISE_RE = re.compile(r'(?:的)?(?:最新动态|最新进展|最新消息|最新更新|新动态|动态|进展|更新|发布|消息|财报动态)$')


def lookup_preset(raw):
    text = re.sub(r'\s+', ' ', str(raw or '')).strip()
    if not text:
        return None
    low = text.casefold()
    if low in _ALIAS_TO_PRESET:
        return _ALIAS_TO_PRESET[low]
    stripped = _TRAILING_NOISE_RE.sub('', text).strip()
    if stripped and stripped.casefold() in _ALIAS_TO_PRESET:
        return _ALIAS_TO_PRESET[stripped.casefold()]
    return None


def match_preset_in_text(text):
    """Find preset entities referenced in natural owner text (for implicit L1 discovery or L0 chat lookup)."""
    raw = str(text or '').strip()
    if not raw:
        return []
    low = raw.casefold()
    matched = []
    seen = set()
    for preset in DEFAULT_WATCH_PRESETS:
        if preset['topic_key'] in seen:
            continue
        for alias in (preset['display_name'], *preset['aliases']):
            al = alias.casefold()
            if re.search(r'[a-z0-9]', al) and not re.search(r'[\u3400-\u9fff]', al):
                if re.search(r'(?<![A-Za-z0-9])' + re.escape(al) + r'(?![A-Za-z0-9])', low):
                    matched.append(preset)
                    seen.add(preset['topic_key'])
                    break
            elif al in low:
                matched.append(preset)
                seen.add(preset['topic_key'])
                break
    return matched


def resolve_watch_spec(raw_target):
    """Resolve any public watch target (preset, GitHub owner/repo, public URL, or general topic).

    Raises ValueError for empty, private, secret-bearing, or invalid targets.
    """
    cleaned = re.sub(r'\s+', ' ', raw_target).strip() if isinstance(raw_target, str) else ''
    if not cleaned or len(cleaned) > MAX_WATCH_TARGET_CHARS:
        raise ValueError('请提供有效的公开关注对象（1～300 字符），如 DeepSeek、owner/repo 或公开链接。')

    # 1. Explicit preset match (exact or trailing-noise stripped, e.g. "DeepSeek 最新动态")
    preset = lookup_preset(cleaned)
    if preset is not None:
        return {
            'topic_key': preset['topic_key'],
            'display_name': preset['display_name'],
            'kind': preset['kind'],
            'aliases': list(preset['aliases']),
            'sources': [dict(s) for s in preset['sources']],
        }

    # Validate the entire input URL before interpreting its path as a repository.
    safe_url = None
    repo_path = cleaned
    if '://' in cleaned:
        try:
            safe_url = web_access.validate_public_url(cleaned, reject_secret_query=True)
        except web_access.WebError as exc:
            raise ValueError(str(exc)) from exc
        parsed = urlsplit(safe_url)
        repo_path = parsed.path[1:] if parsed.netloc == 'github.com' and not parsed.query else ''

    # 2. Only a repository (shorthand or canonical URL) implies a Tier 1 releases feed.
    match = _GH_REPO_RE.fullmatch(repo_path)
    if match:
        owner, repo = match.groups()
        if repo.lower().endswith('.git'):
            repo = repo[:-4]
        if repo in ('', '.', '..'):
            raise ValueError('请提供完整的公开仓库名 owner/repo。')
        slug = f'{owner}/{repo}'
        return {
            'topic_key': f'watch:repo:{slug.lower()}',
            'display_name': slug,
            'kind': 'github_repo',
            'aliases': [slug.lower(), repo.lower()],
            'sources': [{
                'adapter': 'rss_atom',
                'url': f'https://github.com/{slug}/releases.atom',
                'query': '',
                'tier': 1,
                'expected_owner': slug.lower(),
            }],
        }

    # 3. Arbitrary public URL (RSS/Atom feed or HTML updates page; NEVER auto-promoted to Tier 1!)
    if safe_url:
        host = (parsed.hostname or '').lower()
        path_q = (parsed.path or '/') + (('?' + parsed.query) if parsed.query else '')
        digest = hashlib.sha256(safe_url.encode('utf-8')).hexdigest()[:16]
        adapter = 'rss_atom' if _FEED_URL_HINT_RE.search(path_q) else 'html_updates'
        label = f'{host}{parsed.path[:40]}'.rstrip('/') or host
        return {
            'topic_key': f'watch:url:{host[:28]}:{digest}',
            'display_name': label[:80],
            'kind': 'url_watch',
            'aliases': [host, safe_url],
            'sources': [{
                'adapter': adapter,
                'url': safe_url,
                'query': '',
                'tier': 2,
                'expected_owner': host,
            }],
        }

    # 4. Generalized public topic / company / policy (strictly sanitized, Tier 2 multi-publisher news)
    if cleaned.startswith(('/', './', '../', '~/')) or re.fullmatch(r'[^\s/]+/(?:[^\s/]+/)+[^\s]*', cleaned):
        raise ValueError('请使用公开网址、owner/repo 或公开关注词。')
    trimmed = _TRAILING_NOISE_RE.sub('', cleaned).strip() or cleaned
    safe_query = proactive_policy.sanitize_outbound_query(trimmed)
    if not safe_query:
        raise ValueError('该关注词包含敏感信息、私密路径或不符合公开检索安全规则，已拒绝添加。')
    kind = 'company_news' if _COMPANY_HINT_RE.search(cleaned) else 'general_topic'
    norm_slug = re.sub(r'[^a-z0-9\u3400-\u9fff]+', '-', safe_query.casefold()).strip('-')[:32] or 'topic'
    digest = hashlib.sha256(safe_query.casefold().encode('utf-8')).hexdigest()[:16]
    news_q = safe_query if re.search(r'latest|release|news|动态|发布|财报|政策', safe_query, re.I) else f'{safe_query} latest news'
    return {
        'topic_key': f'watch:topic:{norm_slug}:{digest}',
        'display_name': trimmed[:64],
        'kind': kind,
        'aliases': [trimmed.casefold()],
        'sources': [{
            'adapter': 'news_rss',
            'url': '',
            'query': news_q[:96],
            'tier': 2,
            'expected_owner': norm_slug,
        }],
    }
