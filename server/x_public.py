"""Public zero-login structured X/Twitter status extractor (PA-134 Layer 1).

Uses SSRF-pinned WebAccess._download() with ZERO cookies/credentials:
1. Primary: https://api.fxtwitter.com/<user>/status/<id>
2. Fallback: https://cdn.syndication.twimg.com/tweet-result?id=<id>&token=<token>

Restores:
- Clean tweet text with Unicode-safe raw_text.facets expanded URLs (validated, never auto-fetched)
- Full X Article body (ordered content.blocks with headings, lists, code, links)
- Nested quoted tweet & quoted X Article (bounded depth/nodes/bytes/deadline, cycle-safe)
- Upward parent chain via replying_to_status (bounded hops, cycle-safe)
- Explicit coverage metadata distinguishing what was read vs unverified downstream thread/replies.
"""
from __future__ import annotations

from collections import deque
import json
import math
import re
import time
from urllib.parse import urlsplit

X_HOSTS = frozenset({
    'x.com', 'www.x.com', 'mobile.x.com',
    'twitter.com', 'www.twitter.com', 'mobile.twitter.com',
})

_STATUS_PATH_RE = re.compile(
    r'^/(?:(?P<user>[A-Za-z0-9_]{1,32})|i/web)/status/(?P<id>\d{1,25})(?:/.*)?$',
    re.I,
)
_MAX_QUOTE_DEPTH = 2
_MAX_PARENT_HOPS = 4
_MAX_TOTAL_NODES = 8
_MAX_ASSEMBLED_CHARS = 40000


def parse_x_status_url(url):
    """Return (handle, status_id, canonical_url) for a valid X/Twitter status URL, else None."""
    if not isinstance(url, str) or not url or '\\' in url or re.search(r'[\x00-\x20\x7f]', url):
        return None
    try:
        parsed = urlsplit(url)
        if (parsed.username is not None or parsed.password is not None
                or parsed.port not in (None, 443 if parsed.scheme == 'https' else 80)):
            return None
    except ValueError:
        return None
    if parsed.scheme not in ('http', 'https'):
        return None
    host = (parsed.hostname or '').rstrip('.').lower()
    if host not in X_HOSTS:
        return None
    m = _STATUS_PATH_RE.match(parsed.path or '')
    if not m or not m.group('id').isascii():
        return None
    sid = m.group('id')
    user = m.group('user') or 'i'
    canonical = f'https://x.com/{user}/status/{sid}' if user != 'i' else f'https://x.com/i/web/status/{sid}'
    return user, sid, canonical


def _syndication_token(status_id):
    """Deterministic public token parameter accepted by cdn.syndication.twimg.com."""
    val = (int(status_id) / 1e15) * math.pi
    digits = '0123456789abcdefghijklmnopqrstuvwxyz'
    integer_part = int(val)
    frac = val - integer_part
    out = []
    n = integer_part
    if n == 0:
        out.append('0')
    else:
        while n > 0:
            n, rem = divmod(n, 36)
            out.append(digits[rem])
        out.reverse()
    frac_chars = []
    for _ in range(10):
        frac *= 36
        d = int(frac)
        frac_chars.append(digits[d % 36])
        frac -= d
    return (''.join(out) + ''.join(frac_chars)).lstrip('0') or '1'


def _clean_public_url(raw_url, *, strict_tenant_egress=False):
    from . import web_access as wa

    if not isinstance(raw_url, str) or not raw_url.strip():
        return ''
    candidate = raw_url.strip()
    try:
        return wa.validate_public_url(wa._search_target_url(candidate), https_only=strict_tenant_egress)
    except wa.WebError:
        return ''


def _replace_url_spans(text, replacements, *, max_chars=_MAX_ASSEMBLED_CHARS):
    parts, links = [], []
    pos = 0
    remaining = max_chars
    for start, end, url in replacements:
        if start < pos or start >= end or end > len(text):
            continue
        literal = text[pos:min(start, pos + remaining)]
        parts.append(literal)
        remaining -= len(literal)
        replacement = url or '[已过滤链接]'
        if start - pos > len(literal) or len(replacement) > remaining:
            return ''.join(parts), links, True
        parts.append(replacement)
        remaining -= len(replacement)
        if url and len(links) < 12 and url not in links:
            links.append(url)
        pos = end
    parts.append(text[pos:pos + remaining])
    return ''.join(parts).strip(), links, len(text) - pos > remaining


def _expand_facets_text(raw_text_obj, fallback_text, *, strict_tenant_egress=False, max_chars=_MAX_ASSEMBLED_CHARS):
    """Replace truncated t.co / display URLs using Unicode code-point facet indices without auto-fetching."""
    if not isinstance(raw_text_obj, dict):
        return _replace_url_spans(str(fallback_text or ''), (), max_chars=max_chars)
    base_text = str(raw_text_obj.get('text') or fallback_text or '')
    facets = raw_text_obj.get('facets')
    if not isinstance(facets, list) or not facets:
        return _replace_url_spans(base_text, (), max_chars=max_chars)

    replacements = []
    for facet in facets:
        if not isinstance(facet, dict) or facet.get('type') != 'url':
            continue
        indices = facet.get('indices')
        target = facet.get('replacement') or facet.get('expanded_url') or facet.get('original') or ''
        clean_url = _clean_public_url(target, strict_tenant_egress=strict_tenant_egress)
        if (isinstance(indices, list) and len(indices) == 2
                and all(type(i) is int for i in indices)
                and 0 <= indices[0] < indices[1] <= len(base_text)):
            replacements.append((indices[0], indices[1], clean_url))
    replacements.sort(key=lambda item: item[0])
    return _replace_url_spans(base_text, replacements, max_chars=max_chars)


def _render_article(article, *, strict_tenant_egress=False, max_chars=_MAX_ASSEMBLED_CHARS):
    """Render structured X Article content blocks in exact order."""
    if not isinstance(article, dict):
        return '', '', [], False, 0
    title = ' '.join(str(article.get('title') or '').split())
    content = article.get('content') if isinstance(article.get('content'), dict) else {}
    blocks = content.get('blocks') if isinstance(content.get('blocks'), list) else []
    entity_map = content.get('entityMap')
    entity_urls = {}
    if isinstance(entity_map, dict):
        for k, v in entity_map.items():
            if isinstance(v, dict):
                data = v.get('data') if isinstance(v.get('data'), dict) else {}
                u = _clean_public_url(data.get('url') or '', strict_tenant_egress=strict_tenant_egress)
                if u:
                    entity_urls[str(k)] = u
    elif isinstance(entity_map, list):
        for entry in entity_map:
            if isinstance(entry, dict):
                k = str(entry.get('key', ''))
                val = entry.get('value') if isinstance(entry.get('value'), dict) else {}
                data = val.get('data') if isinstance(val.get('data'), dict) else {}
                u = _clean_public_url(data.get('url') or '', strict_tenant_egress=strict_tenant_egress)
                if u:
                    entity_urls[k] = u

    prefix = []
    tail = deque()
    tail_limit = max(1, max_chars // 3)
    tail_size = 0
    full_size = 0
    links = []
    ordered_idx = 0
    for blk in blocks:
        if not isinstance(blk, dict):
            continue
        btype = str(blk.get('type') or 'unstyled')
        text = str(blk.get('text') or '').strip()
        if not text:
            continue
        # Collect entity links referenced inside this block
        blk_links = []
        for er in blk.get('entityRanges') or ():
            if isinstance(er, dict):
                u = entity_urls.get(str(er.get('key', '')))
                if u:
                    if len(blk_links) < 3 and u not in blk_links:
                        blk_links.append(u)
                    if len(links) < 12 and u not in links:
                        links.append(u)
        if btype == 'ordered-list-item':
            ordered_idx += 1
            line = f'{ordered_idx}. {text}'
        else:
            ordered_idx = 0
            if btype in ('header-one', 'header-two'):
                line = f'## {text}'
            elif btype == 'header-three':
                line = f'### {text}'
            elif btype == 'unordered-list-item':
                line = f'- {text}'
            elif btype == 'blockquote':
                line = f'> {text}'
            else:
                line = text
        if blk_links:
            line += ' (' + ', '.join(blk_links[:3]) + ')'
        piece = ('\n\n' if full_size else '') + line
        if full_size < max_chars:
            prefix.append(piece[:max_chars - full_size])
        full_size += len(piece)
        part = piece[-tail_limit:]
        tail.append(part)
        tail_size += len(part)
        while tail_size - len(tail[0]) >= tail_limit:
            tail_size -= len(tail.popleft())

    if not full_size:
        preview = str(article.get('preview_text') or '').strip()
        return title, preview[:max_chars], links, bool(preview), None if preview else 0
    body = ''.join(prefix)
    if full_size > max_chars and max_chars >= 8:
        sep = '\n...\n'
        body = body[:max_chars - tail_limit - len(sep)] + sep + ''.join(tail)[-tail_limit:]
    return title, body, links, full_size > max_chars, full_size - len(body)


def _clip_assembled(text, limit):
    if len(text) <= limit:
        return text
    if limit < 8:
        return text[:limit]
    sep = '\n...\n'
    tail = limit // 3
    return text[:limit - tail - len(sep)] + sep + text[-tail:]


def _sum_missing(first, second):
    # A preview/facet truncation has no trustworthy original length.
    return None if first is None or second is None else first + second


def _extract_media_notes(tweet):
    notes = []
    media = tweet.get('media') if isinstance(tweet.get('media'), dict) else {}
    photos = media.get('photos') if isinstance(media.get('photos'), list) else []
    for idx, ph in enumerate(photos[:4], 1):
        if not isinstance(ph, dict):
            continue
        alt = ' '.join(str(ph.get('altText') or '').split())[:300]
        if alt:
            notes.append(f'[配图{idx}说明：{alt}]')
        else:
            notes.append(f'[含配图{idx}]')
    videos = media.get('videos') if isinstance(media.get('videos'), list) else []
    if videos:
        notes.append(f'[含视频 {len(videos)} 段]')
    return notes


def _format_fx_tweet(tweet, *, strict_tenant_egress=False, depth=0, seen_ids=None, node_budget=None,
                     max_chars=_MAX_ASSEMBLED_CHARS):
    """Format a single fxtwitter tweet dict into structured text + coverage flags."""
    if seen_ids is None:
        seen_ids = set()
    if node_budget is None:
        node_budget = [_MAX_TOTAL_NODES]
    tid = str(tweet.get('id') or '').strip()
    if tid:
        seen_ids.add(tid)
    author = tweet.get('author') if isinstance(tweet.get('author'), dict) else {}
    name = str(author.get('name') or '').strip()
    handle = str(author.get('screen_name') or '').strip()
    created = str(tweet.get('created_at') or '').strip()
    header = f'{name} (@{handle})' if name and handle else (f'@{handle}' if handle else name or 'X 用户')
    if created:
        header += f' · {created}'

    text, expanded_links, partial = _expand_facets_text(
        tweet.get('raw_text'), tweet.get('text') or '',
        strict_tenant_egress=strict_tenant_egress, max_chars=max_chars,
    )
    parts = [header]
    if text:
        parts.append(text)

    art_title, art_body, art_links, article_partial, missing = _render_article(
        tweet.get('article'), strict_tenant_egress=strict_tenant_egress, max_chars=max_chars,
    )
    missing = None if partial else missing
    partial |= article_partial
    has_article = bool(art_body)
    if has_article:
        parts.append(f'【X 长文：{art_title}】\n{art_body}' if art_title else f'【X 长文】\n{art_body}')
        for u in art_links:
            if u not in expanded_links:
                expanded_links.append(u)

    media_notes = _extract_media_notes(tweet)
    if media_notes:
        parts.append(' '.join(media_notes))

    has_quote = False
    quote = tweet.get('quote')
    if isinstance(quote, dict) and depth < _MAX_QUOTE_DEPTH and node_budget[0] > 0:
        qid = str(quote.get('id') or '').strip()
        if not qid or qid not in seen_ids:
            node_budget[0] -= 1
            q_text, q_meta = _format_fx_tweet(
                quote,
                strict_tenant_egress=strict_tenant_egress,
                depth=depth + 1,
                seen_ids=seen_ids,
                node_budget=node_budget,
                max_chars=max_chars,
            )
            if q_text:
                partial |= q_meta['partial']
                missing = _sum_missing(missing, q_meta['missing'])
                has_quote = True
                parts.append('【引用推文】\n' + q_text)
                for u in q_meta.get('expanded_urls') or ():
                    if u not in expanded_links:
                        expanded_links.append(u)
                if q_meta.get('has_article'):
                    has_article = True

    if expanded_links and depth == 0:
        parts.append('文中展开链接：\n' + '\n'.join(f'- {u}' for u in expanded_links[:12]))

    title = (
        f'{header}: {art_title}' if art_title
        else f"{header}: {' '.join(text.split())[:80]}" if text
        else header
    )
    return '\n\n'.join(parts).strip(), {
        'title': title[:220],
        'has_content': bool(text or has_article or media_notes or has_quote),
        'has_article': has_article,
        'partial': partial,
        'missing': missing,
        'has_quote': has_quote,
        'expanded_urls': expanded_links[:12],
        'replying_to_status': str(tweet.get('replying_to_status') or '').strip(),
        'replying_to': str(tweet.get('replying_to') or '').strip(),
        'replies_count': int(tweet.get('replies') or 0) if str(tweet.get('replies') or '').isdigit() else 0,
    }


def _fetch_fxtwitter_tweet(download_fn, handle, status_id, deadline):
    if not re.fullmatch(r'[0-9]{1,25}', status_id):
        return None
    safe_user = handle if re.fullmatch(r'[A-Za-z0-9_]{1,32}', handle or '') else 'i'
    api_url = f'https://api.fxtwitter.com/{safe_user}/status/{status_id}'
    _, _, body = download_fn(api_url, deadline)
    doc = json.loads(body.decode('utf-8', 'replace'))
    if not isinstance(doc, dict) or int(doc.get('code') or 0) != 200:
        return None
    tw = doc.get('tweet')
    if not isinstance(tw, dict):
        return None
    if str(tw.get('id') or '').strip() != str(status_id):
        return None
    return tw


def _fetch_syndication_tweet(download_fn, status_id, deadline, *, strict_tenant_egress=False,
                             max_chars=_MAX_ASSEMBLED_CHARS):
    tok = _syndication_token(status_id)
    api_url = f'https://cdn.syndication.twimg.com/tweet-result?id={status_id}&token={tok}'
    _, _, body = download_fn(api_url, deadline)
    doc = json.loads(body.decode('utf-8', 'replace'))
    if not isinstance(doc, dict):
        return None
    if str(doc.get('id_str') or doc.get('id') or '').strip() != str(status_id):
        return None
    user = doc.get('user') if isinstance(doc.get('user'), dict) else {}
    handle = str(user.get('screen_name') or '').strip()
    name = str(user.get('name') or '').strip()
    created = str(doc.get('created_at') or '').strip()
    header = f'{name} (@{handle})' if name and handle else (f'@{handle}' if handle else 'X 用户')
    if created:
        header += f' · {created}'
    text = str(doc.get('text') or '').strip()
    entities = doc.get('entities') if isinstance(doc.get('entities'), dict) else {}
    replacements = {}
    for uobj in entities.get('urls') or ():
        if not isinstance(uobj, dict):
            continue
        short = str(uobj.get('url') or '')
        exp = _clean_public_url(uobj.get('expanded_url') or '', strict_tenant_egress=strict_tenant_egress)
        if short:
            replacements[short] = exp
    spans = ((match.start(), match.end(), replacements[match.group()])
             for match in re.finditer(r'https?://t\.co/[A-Za-z0-9]+', text) if match.group() in replacements)
    text, expanded_links, partial = _replace_url_spans(text, spans, max_chars=max_chars)
    parts = [header]
    if text:
        parts.append(text)
    article_title, article_body, article_links, article_partial, missing = _render_article(
        doc.get('article'), strict_tenant_egress=strict_tenant_egress, max_chars=max_chars,
    )
    if article_body:
        parts.append(f'【X 长文：{article_title}】\n{article_body}' if article_title else article_body)
        for link in article_links:
            if link not in expanded_links:
                expanded_links.append(link)
    missing = None if partial else missing
    partial |= article_partial
    quoted = doc.get('quoted_tweet') if isinstance(doc.get('quoted_tweet'), dict) else None
    has_quote = False
    if quoted:
        qu = quoted.get('user') if isinstance(quoted.get('user'), dict) else {}
        q_head = f"{qu.get('name', '')} (@{qu.get('screen_name', '')})".strip()
        q_text = str(quoted.get('text') or '').strip()
        if q_text:
            has_quote = True
            parts.append(f'【引用推文】\n{q_head}\n{q_text}')
    if expanded_links:
        parts.append('文中展开链接：\n' + '\n'.join(f'- {u}' for u in expanded_links[:12]))
    if not text and not article_body and not has_quote:
        return None
    return {
        'title': f"{header}: {' '.join(text.split())[:80]}"[:220],
        'text': '\n\n'.join(parts).strip(),
        'partial': partial,
        'missing': missing,
        'coverage': {
            'source_provider': 'x_syndication',
            'has_article': bool(article_body),
            'has_quote': has_quote,
            'parent_chain_depth': 0,
            'downstream_thread_included': False,
            'replies_included': False,
            'expanded_urls': expanded_links[:12],
        },
    }


def fetch_public_x_status(download_fn, url, deadline, *, strict_tenant_egress=False, max_text=_MAX_ASSEMBLED_CHARS):
    """Fetch structured public X/Twitter post, article, quote, and upward parent chain.

    Returns dict(status='ok', url=canonical, title=..., text=..., truncated=..., x_meta=...)
    or None if public structured endpoints cannot resolve this URL.
    """
    parsed = parse_x_status_url(url)
    if parsed is None:
        return None
    handle, status_id, canonical = parsed
    seen_ids = {status_id}
    node_budget = [_MAX_TOTAL_NODES]

    from .web_access import HOST_MAX_CANDIDATE_TEXT
    cap = _MAX_ASSEMBLED_CHARS if strict_tenant_egress else HOST_MAX_CANDIDATE_TEXT
    eff_max_chars = min(cap, max(1, int(max_text or _MAX_ASSEMBLED_CHARS)))

    # 1) Primary: api.fxtwitter.com
    try:
        now = time.monotonic()
        # A slow first source must leave the official fallback a chance.
        tw = _fetch_fxtwitter_tweet(download_fn, handle, status_id, now + max(0, deadline - now) * 0.65)
    except Exception:
        tw = None

    if tw is not None:
        main_text, meta = _format_fx_tweet(
            tw, strict_tenant_egress=strict_tenant_egress, depth=0, seen_ids=seen_ids,
            node_budget=node_budget, max_chars=eff_max_chars,
        )
        # Walk upward parent chain via replying_to_status (bounded hops & time budget)
        parents = []
        parent_id = meta.get('replying_to_status') or ''
        parent_user = meta.get('replying_to') or 'i'
        hops = 0
        while (parent_id and parent_id not in seen_ids and hops < _MAX_PARENT_HOPS
               and node_budget[0] > 0 and time.monotonic() + 1.5 < deadline):
            seen_ids.add(parent_id)
            node_budget[0] -= 1
            hops += 1
            try:
                ptw = _fetch_fxtwitter_tweet(download_fn, parent_user, parent_id, deadline)
            except Exception:
                break
            if ptw is None:
                break
            p_text, p_meta = _format_fx_tweet(
                ptw, strict_tenant_egress=strict_tenant_egress, depth=1, seen_ids=seen_ids,
                node_budget=node_budget, max_chars=eff_max_chars,
            )
            if p_meta['has_content']:
                parents.append(p_text)
                meta['partial'] |= p_meta['partial']
                meta['missing'] = _sum_missing(meta['missing'], p_meta['missing'])
            parent_id = p_meta.get('replying_to_status') or ''
            parent_user = p_meta.get('replying_to') or 'i'

        blocks = []
        if parents:
            parents.reverse()
            blocks.append('【上文原帖链】\n' + '\n\n---\n\n'.join(parents))
        blocks.append(main_text)
        assembled = '\n\n'.join(b for b in blocks if b).strip()
        if meta['has_content']:
            if parents and len(assembled) > eff_max_chars:
                assembled = main_text + '\n\n' + blocks[0]
            truncated = meta['partial'] or len(assembled) > eff_max_chars
            return {
                'status': 'ok',
                'url': canonical,
                'title': meta['title'],
                'text': _clip_assembled(assembled, eff_max_chars),
                'full_chars': None if meta['missing'] is None else len(assembled) + meta['missing'],
                'content_type': 'application/json; x-public=fxtwitter',
                'truncated': truncated,
                'x_meta': {
                    'status_id': status_id,
                    'handle': handle,
                    'source_provider': 'fxtwitter',
                    'has_article': meta['has_article'],
                    'has_quote': meta['has_quote'],
                    'parent_chain_depth': len(parents),
                    'downstream_thread_included': False,
                    'replies_included': False,
                    'replies_count': meta['replies_count'],
                    'expanded_urls': meta['expanded_urls'],
                },
            }

    # 2) Fallback: official cdn.syndication.twimg.com
    if time.monotonic() < deadline:
        try:
            syn = _fetch_syndication_tweet(
                download_fn, status_id, deadline, strict_tenant_egress=strict_tenant_egress,
                max_chars=eff_max_chars,
            )
        except Exception:
            syn = None
        if syn:
            body_text = syn['text']
            truncated = syn['partial'] or len(body_text) > eff_max_chars
            cov = dict(syn['coverage'])
            cov['status_id'] = status_id
            cov['handle'] = handle
            return {
                'status': 'ok',
                'url': canonical,
                'title': syn['title'],
                'text': _clip_assembled(body_text, eff_max_chars),
                'full_chars': None if syn['missing'] is None else len(body_text) + syn['missing'],
                'content_type': 'application/json; x-public=syndication',
                'truncated': truncated,
                'x_meta': cov,
            }

    return None
