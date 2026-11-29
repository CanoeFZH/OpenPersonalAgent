"""Deterministic 6-gate anti-annoyance policy and outbound privacy contract for Proactive Agent.

All policy rules are pure deterministic logic with an injectable clock (`now`):
1. Value & novelty gate (zero fluff/restatements; evidence-backed).
2. Quiet hours in Asia/Shanghai (default 22:30-08:30; 22:29 allowed, 22:30 blocked, 08:29 blocked, 08:30 allowed).
3. Attention budget (L2 <= max_l2_per_day <= 1 per Shanghai calendar day, <= 5 per rolling 7d, 72h canonical topic cooldown).
4. Active-chat deferral (< 20 minutes since genuine owner activity -> suppress L2, offer at most 1 relevant L1).
5. Implicit-ignore auto-backoff (2 consecutive accepted L2 pushes with no attributable response after 48h each -> 7-day L2 pause).
6. Outbound research privacy contract (build public queries strictly from permitted public entities + intents; zero private PII/filenames/tokens/transcripts).
"""
from datetime import datetime, timedelta, timezone
import hashlib
import re

from . import memory as personal
from .proactive_commands import (
    DEFAULT_MAX_L2_PER_DAY,
    DEFAULT_QUIET_HOURS,
    MAX_ALLOWED_L2_PER_DAY,
    MAX_L2_PER_WEEK,
)

SHANGHAI = timezone(timedelta(hours=8))

ACTIVE_CHAT_DEFERRAL_SECONDS = 20 * 60
TOPIC_COOLDOWN_SECONDS = 72 * 3600
NON_RESPONSE_WINDOW_SECONDS = 48 * 3600
BACKOFF_DURATION_SECONDS = 7 * 24 * 3600
IGNORED_STREAK_THRESHOLD = 2

# Strictly allowlisted public cities for automatic weather/travel prep (never arbitrary private names/addresses).
PUBLIC_CITIES = (
    '北京', '上海', '广州', '深圳', '杭州', '成都', '重庆', '武汉', '西安', '南京', '苏州',
    '天津', '长沙', '厦门', '青岛', '大连', '哈尔滨', '昆明', '三亚', '拉萨', '香港', '澳门', '台北',
    '东京', '大阪', '京都', '福冈', '札幌', '冲绳', '首尔', '釜山', '新加坡', '曼谷', '清迈', '吉隆坡',
    '悉尼', '墨尔本', '伦敦', '巴黎', '柏林', '慕尼黑', '苏黎世', '罗马', '米兰', '马德里', '巴塞罗那',
    '纽约', '旧金山', '洛杉矶', '西雅图', '波士顿', '芝加哥', '温哥华', '多伦多', '迪拜',
    'Tokyo', 'Osaka', 'Kyoto', 'Singapore', 'Seoul', 'London', 'Paris', 'New York', 'San Francisco', 'Seattle',
)

# Public technical / product entities eligible for public release/pricing/status checks.
PUBLIC_TECH_ENTITIES = (
    'OpenAI', 'ChatGPT', 'Codex', 'Claude', 'Anthropic', 'Gemini', 'DeepSeek', 'Qwen', 'Llama',
    'Python', 'SQLite', 'DuckDB', 'PostgreSQL', 'Redis', 'Docker', 'Kubernetes', 'Rust', 'Next.js',
    'React', 'TypeScript', 'Swift', 'Xcode', 'iOS', 'macOS', 'Android', 'Chrome', 'Playwright',
    'Ollama', 'vLLM', 'Whisper', 'SenseVoice', 'FunASR', 'WeChat', 'Telegram', 'Lightsail', 'AWS',
)

_PUBLIC_CITY_LOOKUP = {c.casefold(): c for c in PUBLIC_CITIES}
_PUBLIC_TECH_LOOKUP = {e.casefold(): e for e in PUBLIC_TECH_ENTITIES}

_TRAVEL_INTENT_RE = re.compile(r'出差|去|飞|旅游|旅行|行程|机票|酒店|航班|天气|降温|下雨|出发|落地')
_RELEASE_INTENT_RE = re.compile(r'最新|发布|新版本|更新|定价|价格|收费|评测|对比|基准|进展|动态|开源|模型|支持')

# Extra outbound privacy blockers beyond memory.SECRET.
_PRIVATE_FILE_RE = re.compile(r'\b[\w.-]+\.(?:pdf|docx?|xlsx?|pptx?|txt|md|csv|json|png|jpe?g|mp3|mp4|silk|amr|sqlite3?|db|token|pem|key)\b', re.I)
_PRIVATE_PATH_RE = re.compile(r'(?:/Users/|/home/|/var/|/etc/|/tmp/|file://|[A-Za-z]:\\)', re.I)
_PRIVATE_URL_RE = re.compile(r'https?://', re.I)
_LONG_DIGIT_RE = re.compile(r'(?<!\d)(?!20(?:2\d|3[0-5])(?!\d))\d{6,}(?!\d)')
_TOKEN_LIKE_RE = re.compile(r'\b(?:pa-[a-f0-9]{12,}|M-\d{3,}|F-\d{3,}|P-\d{3,}|claim_token|admin\.token)\b', re.I)
_PRIVATE_SOURCE_RE = re.compile(r'公司内部|内部(?:项目|文件|资料)|内网|保密(?:项目|文档)|私人(?:文件|资料)')


def to_shanghai(dt):
    if dt is None:
        return datetime.now(SHANGHAI)
    if isinstance(dt, str):
        parsed = datetime.fromisoformat(dt.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(SHANGHAI)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).astimezone(SHANGHAI)
    return dt.astimezone(SHANGHAI)


def shanghai_day_key(dt):
    return to_shanghai(dt).strftime('%Y-%m-%d')


def is_in_quiet_hours(now, quiet_hours=DEFAULT_QUIET_HOURS):
    """Exact boundary semantics in Asia/Shanghai: [start, end) (e.g. 22:29 False, 22:30 True, 08:29 True, 08:30 False)."""
    local = to_shanghai(now)
    m = re.fullmatch(r'([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)', (quiet_hours or DEFAULT_QUIET_HOURS).strip())
    if not m:
        return False
    start_min = int(m.group(1)) * 60 + int(m.group(2))
    end_min = int(m.group(3)) * 60 + int(m.group(4))
    cur_min = local.hour * 60 + local.minute
    if start_min < end_min:
        return start_min <= cur_min < end_min
    return cur_min >= start_min or cur_min < end_min


def _public_cities_in(text):
    low = text.casefold()
    cities = []
    for name, city in _PUBLIC_CITY_LOOKUP.items():
        if name not in low:
            continue
        if name.isascii() and not re.search(r'(?<![a-z0-9])' + re.escape(name) + r'(?![a-z0-9])', low):
            continue
        cities.append(city)
    return cities


def canonical_topic_key(topic_text, entities=None):
    """Produce a stable canonical topic fingerprint invariant across headline/wording rewrites."""
    tokens = []
    for ent in (entities or ()):
        s = str(ent or '').strip()
        if s:
            tokens.append(s.casefold())
    if not tokens:
        raw = str(topic_text or '').strip()
        # Extract public cities/tech entities first so wording changes preserve identity.
        tokens.extend(city.casefold() for city in _public_cities_in(raw))
        for low, canon in _PUBLIC_TECH_LOOKUP.items():
            if re.search(r'(?<![A-Za-z0-9])' + re.escape(low) + r'(?![A-Za-z0-9])', raw.casefold()):
                tokens.append(canon.casefold())
        if not tokens:
            kws = personal.extract_keywords(raw, 'other')
            tokens.extend(sorted(set(k.casefold() for k in kws[:4] if len(k) >= 2)))
        if not tokens:
            norm = personal.normalized(raw)[:48]
            if norm:
                tokens.append(norm)
    canonical = '|'.join(sorted(dict.fromkeys(tokens)))[:120]
    if not canonical:
        canonical = 'general'
    digest = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]
    return f'{canonical[:40]}:{digest}'


def mute_topic_keys(topic_text):
    """Include weather keys even before the first city-specific thread exists."""
    keys = {canonical_topic_key(topic_text)}
    for city in _public_cities_in(topic_text):
        keys.add(canonical_topic_key(city, [city, 'weather']))
    return keys


def sanitize_outbound_query(query):
    """Validate that an external search query contains strictly public non-sensitive text."""
    text = re.sub(r'\s+', ' ', str(query or '')).strip()
    if not 2 <= len(text) <= 96:
        return None
    if personal.SECRET.search(text) or _PRIVATE_SOURCE_RE.search(text):
        return None
    if personal.CASE_EMAIL_RE.search(text) or personal.CASE_KEY_PREFIX_RE.search(text):
        return None
    if personal.CASE_LABELED_SECRET_RE.search(text) or personal.CASE_LABELED_NUM_RE.search(text):
        return None
    if _PRIVATE_FILE_RE.search(text) or _PRIVATE_PATH_RE.search(text) or _PRIVATE_URL_RE.search(text):
        return None
    if _LONG_DIGIT_RE.search(text) or _TOKEN_LIKE_RE.search(text):
        return None
    return text


def build_public_research_spec(source_text):
    """Derive a strictly public, zero-PII research specification locally from owner text.

    Returns dict {'intent', 'entity', 'query', 'canonical_topic'} or None when the
    request is private, ambiguous, or lacks an allowlisted public entity (making 0 external calls).
    """
    text = str(source_text or '').strip()
    if (not text or personal.SECRET.search(text) or _PRIVATE_SOURCE_RE.search(text)
            or _PRIVATE_PATH_RE.search(text) or _PRIVATE_FILE_RE.search(text) or _TOKEN_LIKE_RE.search(text)):
        return None
    low = text.casefold()

    # 1. Public city weather / travel prep
    if _TRAVEL_INTENT_RE.search(text):
        matched_cities = _public_cities_in(text)
        if len(matched_cities) == 1:
            city = matched_cities[0]
            query = sanitize_outbound_query(f'{city} 天气预报')
            if query:
                return {
                    'intent': 'weather',
                    'entity': city,
                    'query': query,
                    'topic_label': f'{city}行程天气',
                    'topic_key': canonical_topic_key(city, [city, 'weather']),
                }

    # 2. Public software / AI / product release or pricing check
    if _RELEASE_INTENT_RE.search(text):
        matched_tech = []
        for tech_low, canon in _PUBLIC_TECH_LOOKUP.items():
            if re.search(r'(?<![A-Za-z0-9])' + re.escape(tech_low) + r'(?![A-Za-z0-9])', low):
                matched_tech.append(canon)
        if 1 <= len(matched_tech) <= 2:
            entities = matched_tech[:2]
            if len(entities) == 2 and re.search(r'对比|比较|区别|vs|取舍', low):
                raw_q = f'{entities[0]} vs {entities[1]} latest comparison'
                label = f'{entities[0]} 与 {entities[1]} 对比'
            elif re.search(r'定价|价格|收费', text):
                raw_q = f'{entities[0]} latest pricing'
                label = f'{entities[0]} 最新定价'
            else:
                raw_q = f'{entities[0]} latest release updates'
                label = f'{entities[0]} 最新动态'
            query = sanitize_outbound_query(raw_q)
            if query:
                return {
                    'intent': 'web_search',
                    'entity': ' '.join(entities),
                    'query': query,
                    'topic_label': label,
                    'topic_key': canonical_topic_key(label, entities),
                }

    # Ambiguous / private / non-allowlisted entity -> ZERO external web calls.
    return None


def compute_value_score(*, novelty=0.0, actionability=0.0, urgency=0.0, fatigue_penalty=0.0):
    n = max(0.0, min(1.0, float(novelty)))
    a = max(0.0, min(1.0, float(actionability)))
    u = max(0.0, min(1.0, float(urgency)))
    f = max(0.0, min(1.0, float(fatigue_penalty)))
    return round(0.40 * n + 0.35 * a + 0.25 * u - f, 4)


def compute_backoff_state(l2_history, now):
    """Evaluate implicit-ignore auto-backoff from chronological L2 delivery outcomes.

    Policy: two consecutive accepted (`sent`) pushes with no attributable owner response
    after 48 hours each trigger a 7-day L2 backoff. An `uncertain` or `failed` delivery
    NEVER counts as an ignored push. Any attributable engagement (`engaged_at`) resets the streak.
    """
    now_dt = to_shanghai(now)
    streak = 0
    backoff_until = None
    # Process oldest -> newest
    ordered = sorted(
        (row for row in (l2_history or []) if row.get('status') == 'sent' and row.get('sent_at')),
        key=lambda r: to_shanghai(r['sent_at']),
    )
    for row in ordered:
        sent_dt = to_shanghai(row['sent_at'])
        engaged_at = row.get('engaged_at')
        if engaged_at:
            streak = 0
            backoff_until = None
            continue
        expiry_dt = sent_dt + timedelta(seconds=NON_RESPONSE_WINDOW_SECONDS)
        if now_dt >= expiry_dt:
            streak += 1
            if streak >= IGNORED_STREAK_THRESHOLD:
                candidate_until = expiry_dt + timedelta(seconds=BACKOFF_DURATION_SECONDS)
                if backoff_until is None or candidate_until > backoff_until:
                    backoff_until = candidate_until
    active_backoff = backoff_until is not None and now_dt < backoff_until
    return {
        'ignored_streak': streak,
        'in_backoff': active_backoff,
        'backoff_until': backoff_until.astimezone(timezone.utc).isoformat(timespec='seconds') if active_backoff else None,
    }


def topic_cooldown_seconds(thread_state):
    """Shared cooldown calculation used identically by both generation and dispatch-time recheck."""
    streak = max(0, int((thread_state or {}).get('ignored_streak') or 0))
    return TOPIC_COOLDOWN_SECONDS * min(4, 2 ** streak)


def evaluate_l2_gate(
    *,
    now,
    config,
    thread_state,
    quota_state,
    last_owner_activity_at,
    value_score,
    novelty,
    actionability,
    verified_owner_evidence,
    source_fresh=True,
    allow_downgrade_to_l1=True,
    l2_delivery_enabled=True,
):
    """Run all deterministic anti-annoyance gates for a candidate L2 push.

    Returns dict:
      {'decision': 'allow_l2' | 'defer_l1' | 'defer_later' | 'suppress',
       'reason': <bounded_reason_code>}
    """
    now_dt = to_shanghai(now)
    level = (config.get('level') or 'balanced').strip().lower()
    max_l2 = min(MAX_ALLOWED_L2_PER_DAY, int(config.get('max_l2_per_day', DEFAULT_MAX_L2_PER_DAY)))
    quiet_hours = config.get('quiet_hours') or DEFAULT_QUIET_HOURS

    if level == 'off':
        return {'decision': 'suppress', 'reason': 'level_off'}
    if not source_fresh:
        return {'decision': 'suppress', 'reason': 'source_stale'}
    if not verified_owner_evidence:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'unverified_evidence'}
    if float(novelty) < 0.45 and float(actionability) < 0.50:
        return {'decision': 'suppress', 'reason': 'low_novelty'}
    if float(value_score) < 0.55:
        return {'decision': 'defer_l1' if (allow_downgrade_to_l1 and float(value_score) >= 0.35) else 'suppress', 'reason': 'below_l2_threshold'}

    if thread_state:
        muted_until = thread_state.get('muted_until')
        if muted_until and now_dt < to_shanghai(muted_until):
            return {'decision': 'suppress', 'reason': 'topic_muted'}
        last_surfaced = thread_state.get('last_surfaced_at')
        if last_surfaced:
            elapsed = (now_dt - to_shanghai(last_surfaced)).total_seconds()
            if elapsed < topic_cooldown_seconds(thread_state):
                return {'decision': 'suppress', 'reason': 'topic_cooldown'}

    if level == 'quiet' or max_l2 <= 0:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'level_quiet'}

    if quota_state.get('in_backoff'):
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'auto_backoff'}

    if int(quota_state.get('day_used', 0)) >= max_l2:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'daily_budget'}

    if int(quota_state.get('week_used', 0)) >= MAX_L2_PER_WEEK:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'weekly_budget'}

    if is_in_quiet_hours(now_dt, quiet_hours):
        return {'decision': 'defer_later', 'reason': 'quiet_hours'}

    if last_owner_activity_at:
        active_elapsed = (now_dt - to_shanghai(last_owner_activity_at)).total_seconds()
        if 0 <= active_elapsed < ACTIVE_CHAT_DEFERRAL_SECONDS:
            return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'defer_later', 'reason': 'active_chat_deferral'}

    if not l2_delivery_enabled:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'no_delivery_route'}
    return {'decision': 'allow_l2', 'reason': 'eligible'}
