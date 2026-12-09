"""Deterministic 6-gate anti-annoyance policy and outbound privacy contract for Proactive Agent.

All policy rules are pure deterministic logic with an injectable clock (`now`):
1. Value & novelty gate (zero fluff/restatements; evidence-backed).
2. Quiet hours in Asia/Shanghai (default 22:30-08:30; 22:29 allowed, 22:30 blocked, 08:29 blocked, 08:30 allowed).
3. Attention budget (L2 <= max_l2_per_day <= 1 per Shanghai calendar day, <= 5 per rolling 7d, 72h canonical topic cooldown).
4. Active-chat deferral (< 20 minutes since genuine owner activity -> suppress L2, offer at most 1 relevant L1).
5. Implicit-ignore auto-backoff (2 consecutive accepted L2 pushes with no attributable response after 48h each -> 7-day L2 pause).
6. Outbound research privacy contract (build public queries strictly from permitted public entities + intents; zero private PII/filenames/tokens/transcripts).
"""
from datetime import date, datetime, timedelta, timezone
import hashlib
import re
try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover
    ZoneInfo = None
    ZoneInfoNotFoundError = Exception

from . import memory as personal
from . import rsi_policy
from .proactive_commands import (
    DEFAULT_MAX_L2_PER_DAY,
    DEFAULT_QUIET_HOURS,
    MAX_ALLOWED_L2_PER_DAY,
    MAX_L2_PER_WEEK,
)

SHANGHAI = timezone(timedelta(hours=8))
DEFAULT_SCAN_WINDOW_HOURS = 72
ACTION_EXPIRY_HOURS = 36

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
_TECH_ENTITY_RE = re.compile(
    r'(?<![A-Za-z0-9])(?:' + '|'.join(map(re.escape, PUBLIC_TECH_ENTITIES)) + r')(?![A-Za-z0-9])', re.I,
)

# IANA timezone identifiers (with fixed-offset fallbacks if tzdata is absent) for travel quiet hours.
CITY_TIMEZONES = {
    '东京': ('Asia/Tokyo', 9), 'tokyo': ('Asia/Tokyo', 9),
    '大阪': ('Asia/Tokyo', 9), 'osaka': ('Asia/Tokyo', 9),
    '京都': ('Asia/Tokyo', 9), 'kyoto': ('Asia/Tokyo', 9),
    '福冈': ('Asia/Tokyo', 9), '札幌': ('Asia/Tokyo', 9), '冲绳': ('Asia/Tokyo', 9),
    '首尔': ('Asia/Seoul', 9), 'seoul': ('Asia/Seoul', 9), '釜山': ('Asia/Seoul', 9),
    '新加坡': ('Asia/Singapore', 8), 'singapore': ('Asia/Singapore', 8),
    '吉隆坡': ('Asia/Kuala_Lumpur', 8),
    '曼谷': ('Asia/Bangkok', 7), '清迈': ('Asia/Bangkok', 7),
    '迪拜': ('Asia/Dubai', 4),
    '悉尼': ('Australia/Sydney', 10), '墨尔本': ('Australia/Melbourne', 10),
    '伦敦': ('Europe/London', 0), 'london': ('Europe/London', 0),
    '巴黎': ('Europe/Paris', 1), 'paris': ('Europe/Paris', 1),
    '柏林': ('Europe/Berlin', 1), '慕尼黑': ('Europe/Berlin', 1),
    '苏黎世': ('Europe/Zurich', 1), '罗马': ('Europe/Rome', 1),
    '米兰': ('Europe/Rome', 1), '马德里': ('Europe/Madrid', 1), '巴塞罗那': ('Europe/Madrid', 1),
    '纽约': ('America/New_York', -5), 'new york': ('America/New_York', -5),
    '波士顿': ('America/New_York', -5), '多伦多': ('America/Toronto', -5),
    '芝加哥': ('America/Chicago', -6),
    '旧金山': ('America/Los_Angeles', -8), 'san francisco': ('America/Los_Angeles', -8),
    '洛杉矶': ('America/Los_Angeles', -8), '西雅图': ('America/Los_Angeles', -8),
    'seattle': ('America/Los_Angeles', -8), '温哥华': ('America/Vancouver', -8),
}

# Destinations outside mainland China / HK / Macau / Taiwan where passport 6-month checks apply.
INTERNATIONAL_PASSPORT_CITIES = frozenset(CITY_TIMEZONES.keys())

_SAME_AS_SHANGHAI_ZONES = frozenset({'Asia/Shanghai', 'Asia/Singapore', 'Asia/Kuala_Lumpur', 'Asia/Hong_Kong', 'Asia/Macau', 'Asia/Taipei'})

_TRIP_PLAN_RE = re.compile(r'出差|去|飞|旅游|旅行|行程|机票|酒店|航班|出发|落地')
_TRAVEL_INTENT_RE = re.compile(_TRIP_PLAN_RE.pattern + r'|天气|降温|下雨')
_RELEASE_INTENT_RE = re.compile(r'最新|发布|新版本|更新|定价|价格|收费|评测|对比|基准|进展|动态|开源|模型|支持')

# Explicit research opt-out & topic-specific low-urgency deferral cues.
_NO_RESEARCH_RE = re.compile(r'(?:先|暂)?(?:别|不用|不要|无需|不需要)(?:帮我)?(?:查|搜|搜索|联网|调研|看天气)')
_DEFER_CUE_RE = re.compile(
    r'不急|不着急|不用急|先不急|暂不急|慢慢看|不急着|暂缓|先放着|'
    r'(?:年底|明年|下季度|下半年|以后|回头)再(?:定|买|决定|说|看|考虑|评估|选)'
)
_URGENT_CUE_RE = re.compile(r'今天必须|明天必须|今天内|立刻|马上|紧急|赶紧|务必|尽快|马上要|今天要|明天要')
_IMMEDIATE_WEATHER_RE = re.compile(
    r'(?:今天|今日|现在|此刻|实时|明天|明日|查一下|查下|看看|看下)[^\n，,。！？!?]{0,10}天气|'
    r'天气(?:如何|怎么样|咋样|预报)'
)
_FAR_FUTURE_REL_RE = re.compile(r'下个?月|下下周|下季度|下半年|几个月后|半年后|明年后|后年')
_RESCHEDULE_TRIP_RE = re.compile(
    r'(?:航班|机票|高铁|火车|车次|行程|出发|飞|去)[^\n，,。！？!?]{0,14}(?:改签|改期|推迟|延后|延期|改到|改成|改为)|'
    r'(?:改签|改期)(?:成|到|为)?'
)
_RETURN_HOME_RE = re.compile(
    r'(?:已经|已|刚(?:刚|才)?)(?:从[^\n，,。！？!?]{1,10})?回(?:到(?:国内|中国|上海|北京|深圳|杭州|广州|成都|南京|苏州|武汉|西安|重庆|家)|国|来|上海|北京|深圳|杭州|广州|家)|'
    r'(?:已|刚)返程|返程了|飞回来了|出差结束了|回到家了'
)
_THIRD_PARTY_TRAVEL_RE = re.compile(
    r'^(?:同事|朋友|老板|客户|家人|表[哥弟姐妹]|同学|老[王李张刘陈赵]|他|她|他们|她们|\[转发\]|转发|引用|(?:我)?(?:转述|听说)|据说|[「“"])'
)
_FUTURE_TRAVEL_PREFIX_RE = re.compile(
    r'(?:下周|下个?月|明年|明天|后天|下季度|打算|计划|准备|想要?|将会?|准备去|要去|飞去|过去)'
)
_CURRENT_PRESENCE_RE = re.compile(
    r'(?:这周|本周|目前|现在|眼下|刚到|刚落地|人在|正在|最近几天|这几天|今天|这两天)'
)
_STAY_ACTIVITY_RE = re.compile(r'出差|开会|旅居|办公|度假|参会|出访|常驻|驻场')
_CLAUSE_SPLIT_RE = re.compile(r'[。！？!?;；\n]+')
_SUBCLAUSE_SPLIT_RE = re.compile(r'[，,、。！？!?;；\n]+')
_WEEKDAY_CHAR = {'一': 0, '二': 1, '三': 2, '四': 3, '五': 4, '六': 5, '日': 6, '天': 6}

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


def resolve_zone(zone_name, fallback_offset_hours=None):
    """Resolve an IANA timezone name via stdlib ZoneInfo with fixed-offset fallback."""
    name = str(zone_name or '').strip()
    if name and ZoneInfo is not None:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, KeyError, ValueError):
            pass
    if fallback_offset_hours is not None:
        return timezone(timedelta(hours=float(fallback_offset_hours)))
    for iana, off in CITY_TIMEZONES.values():
        if iana == name:
            return timezone(timedelta(hours=float(off)))
    return SHANGHAI


def _wall_clock_in_quiet_window(local_dt, start_min, end_min):
    cur_min = local_dt.hour * 60 + local_dt.minute
    if start_min < end_min:
        return start_min <= cur_min < end_min
    return cur_min >= start_min or cur_min < end_min


def is_in_quiet_hours(now, quiet_hours=DEFAULT_QUIET_HOURS, *, extra_zones=None):
    """Exact boundary semantics [start, end) in Asia/Shanghai AND any active extra IANA zone(s)."""
    local = to_shanghai(now)
    m = re.fullmatch(r'([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)', (quiet_hours or DEFAULT_QUIET_HOURS).strip())
    if not m:
        return False
    start_min = int(m.group(1)) * 60 + int(m.group(2))
    end_min = int(m.group(3)) * 60 + int(m.group(4))
    if _wall_clock_in_quiet_window(local, start_min, end_min):
        return True
    if extra_zones:
        for z in extra_zones:
            if not z or z == 'Asia/Shanghai':
                continue
            tz = z if isinstance(z, timezone) or (ZoneInfo is not None and isinstance(z, ZoneInfo)) else resolve_zone(z)
            if _wall_clock_in_quiet_window(local.astimezone(tz), start_min, end_min):
                return True
    return False


def extract_active_travel_zones(messages, now, *, max_age_days=7):
    """Derive active non-Shanghai travel IANA timezones from recent verified owner presence statements.

    Rejects future plans, third-party speech, quotes, unverified messages, expired statements (>max_age_days),
    and clears active abroad state when a newer verified owner turn reports returning home.
    """
    now_sh = to_shanghai(now)
    cutoff = now_sh - timedelta(days=max(1, int(max_age_days)))
    ordered = []
    for idx, msg in enumerate(messages or ()):
        if not isinstance(msg, dict) or not msg.get('verified_owner') or msg.get('is_synthetic'):
            continue
        raw_ts = msg.get('created_at')
        if raw_ts:
            try:
                mdt = to_shanghai(raw_ts)
            except ValueError:
                continue
            if mdt < cutoff or mdt > now_sh + timedelta(minutes=5):
                continue
        else:
            mdt = now_sh
        order_key = int(msg.get('source_order') if msg.get('source_order') is not None else idx)
        ordered.append((mdt, order_key, str(msg.get('text') or '').strip()))
    ordered.sort(key=lambda item: (item[0], item[1]))

    active_zone = None
    for _, _, text in ordered:
        if not text or text.startswith('/'):
            continue
        for clause in _SUBCLAUSE_SPLIT_RE.split(text):
            c = clause.strip()
            if not c:
                continue
            if _THIRD_PARTY_TRAVEL_RE.search(c) or (
                '说' in c[:6] and any(k in c[:6] for k in ('同事', '朋友', '他', '她', '老板', '客户'))
            ):
                # A comma inside reported speech does not switch the speaker back to the owner.
                if re.search(r'说|转述|转发|引用|[「“"]', c):
                    break
                continue
            if _RETURN_HOME_RE.search(c):
                active_zone = None
                continue
            cities = _public_cities_in(c)
            if len(cities) != 1:
                continue
            city = cities[0]
            if _FUTURE_TRAVEL_PREFIX_RE.search(c) and not _CURRENT_PRESENCE_RE.search(c):
                continue
            # Require explicit present location marker: "(这周/现在/人在/刚到)在<city>" or "在<city>(出差/开会/...)".
            has_at_city = bool(re.search(r'(?:在|到)\s*' + re.escape(city), c, re.I))
            has_presence = bool(_CURRENT_PRESENCE_RE.search(c))
            has_stay = bool(_STAY_ACTIVITY_RE.search(c))
            if not (has_at_city and (has_presence or has_stay)):
                continue
            info = CITY_TIMEZONES.get(city.casefold())
            if info and info[0] not in _SAME_AS_SHANGHAI_ZONES:
                active_zone = info[0]
            else:
                # Present in a domestic / UTC+8 city clears prior abroad travel zone.
                active_zone = None
    return [active_zone] if active_zone else []


def is_explicit_no_research(text):
    """Return True when the owner explicitly asks NOT to run an external lookup."""
    return bool(_NO_RESEARCH_RE.search(str(text or '')))


def _private_research_source(text):
    return any(pattern.search(text) for pattern in (
        personal.SECRET, _PRIVATE_SOURCE_RE, _PRIVATE_PATH_RE, _PRIVATE_FILE_RE, _TOKEN_LIKE_RE,
    ))


def research_topic_segments(text):
    """Keep a deferral and its unnamed continuation with the tech subject that introduced it."""
    if (not _DEFER_CUE_RE.search(text) or is_explicit_no_research(text) or text.startswith('/')
            or _private_research_source(text) or _public_cities_in(text)
            or re.search(r'对比|比较|区别|\bvs\b|取舍', text, re.I)):
        return [text]
    entities = {name.casefold() for name in _TECH_ENTITY_RE.findall(text)}
    if len(entities) != 2:
        return [text]
    segments = []
    current = None
    for clause in re.split(r'(?<=[，,。！？!?;；\n])', text):
        named = {name.casefold() for name in _TECH_ENTITY_RE.findall(clause)}
        if len(named) == 2:
            return [text]
        if named and named != current:
            current = named
            segments.append(clause)
        elif segments:
            segments[-1] += clause
        elif clause.strip():
            return [text]  # An unbound leading instruction may apply to both subjects.
    return segments or [text]


def is_topic_deferred_low_urgency(text, entity_tokens=()):
    """Return True when text explicitly defers the decision touching entity_tokens (without urgent override)."""
    raw = str(text or '').strip()
    if not raw or not _DEFER_CUE_RE.search(raw):
        return False
    toks = [str(t).strip().casefold() for t in (entity_tokens or ()) if str(t).strip()]
    if toks:
        raw = '。'.join(part for part in research_topic_segments(raw) if any(t in part.casefold() for t in toks))
    sentences = [s.strip() for s in _CLAUSE_SPLIT_RE.split(raw) if s.strip()]
    for sent in sentences:
        low_s = sent.casefold()
        if toks and not any(t in low_s for t in toks):
            continue
        # Inspect subclauses to separate "预算不急，但安全补丁今天必须决定".
        subs = [sc.strip() for sc in _SUBCLAUSE_SPLIT_RE.split(sent) if sc.strip()]
        entity_has_urgent = False
        entity_has_defer = False
        trailing_defer = False
        for sc in subs:
            low_sc = sc.casefold()
            touches = (not toks) or any(t in low_sc for t in toks)
            if touches and _URGENT_CUE_RE.search(sc):
                entity_has_urgent = True
            if touches and _DEFER_CUE_RE.search(sc):
                entity_has_defer = True
            if not touches and _DEFER_CUE_RE.search(sc) and not re.search(r'^(?:但|不过|可是)', sc):
                trailing_defer = True
        if entity_has_urgent:
            return False
        if entity_has_defer:
            return True
        if trailing_defer and not _URGENT_CUE_RE.search(sent):
            return True
    # Also support trailing short deferral sentence right after an entity sentence (e.g. "纠结 Python 和 Rust。不急，年底再买。").
    if toks and len(sentences) >= 2 and not _URGENT_CUE_RE.search(raw):
        ent_idx = [i for i, s in enumerate(sentences) if any(t in s.casefold() for t in toks)]
        if ent_idx:
            nxt_idx = ent_idx[-1] + 1
            if nxt_idx < len(sentences) and _DEFER_CUE_RE.search(sentences[nxt_idx]) and len(sentences[nxt_idx]) <= 24:
                return True
    return False


def is_explicit_immediate_weather_request(text):
    return bool(_IMMEDIATE_WEATHER_RE.search(str(text or '')))


def infer_trip_date_range(text, ref_dt):
    """Best-effort deterministic (earliest_date, latest_date) for explicit/month-level trip dates; None if bare/ambiguous."""
    raw = str(text or '')
    ref_d = to_shanghai(ref_dt).date()

    # 1) Explicit ISO or Chinese full date: YYYY-MM-DD / YYYY年M月D日
    m_full = re.search(r'(20\d{2})[-/.年](\d{1,2})[-/.月](\d{1,2})[日号]?', raw)
    if m_full:
        try:
            d = date(int(m_full.group(1)), int(m_full.group(2)), int(m_full.group(3)))
            return (d, d)
        except ValueError:
            return None

    # 2) Relative year + month + optional day / 初中底: 明年1月1日 / 明年1月底 / 今年12月20日
    m_ym = re.search(r'(今年|明年|后年)\s*(\d{1,2})\s*月(?:\s*(\d{1,2})\s*[日号]?|(初|上旬|中旬?|下旬|底))?', raw)
    if m_ym:
        y_off = {'今年': 0, '明年': 1, '后年': 2}[m_ym.group(1)]
        yr = ref_d.year + y_off
        mo = int(m_ym.group(2))
        if not 1 <= mo <= 12:
            return None
        if m_ym.group(3):
            try:
                d = date(yr, mo, int(m_ym.group(3)))
                return (d, d)
            except ValueError:
                return None
        next_mo = date(yr + (1 if mo == 12 else 0), 1 if mo == 12 else mo + 1, 1)
        last_day = (next_mo - timedelta(days=1)).day
        part = m_ym.group(4) or ''
        if part in ('初', '上旬'):
            return (date(yr, mo, 1), date(yr, mo, min(10, last_day)))
        if part in ('中', '中旬'):
            return (date(yr, mo, 11), date(yr, mo, min(20, last_day)))
        if part in ('下旬', '底'):
            return (date(yr, mo, 21), date(yr, mo, last_day))
        return (date(yr, mo, 1), date(yr, mo, last_day))

    # 3) Explicit month + day without year: M月D日/号
    m_md = re.search(r'(?<!\d)(\d{1,2})\s*月\s*(\d{1,2})\s*[日号]', raw)
    if m_md:
        mo, dy = int(m_md.group(1)), int(m_md.group(2))
        try:
            d = date(ref_d.year, mo, dy)
            if d < ref_d - timedelta(days=30):
                d = date(ref_d.year + 1, mo, dy)
            return (d, d)
        except ValueError:
            return None

    # 4) Explicit next month without day: 下个月 / 下月
    m_nm = re.search(r'下个?月(?:\s*(\d{1,2})\s*[日号]?|(初|上旬|中旬?|下旬|底))?', raw)
    if m_nm:
        yr = ref_d.year + (1 if ref_d.month == 12 else 0)
        mo = 1 if ref_d.month == 12 else ref_d.month + 1
        next_mo = date(yr + (1 if mo == 12 else 0), 1 if mo == 12 else mo + 1, 1)
        last_day = (next_mo - timedelta(days=1)).day
        if m_nm.group(1):
            try:
                d = date(yr, mo, int(m_nm.group(1)))
                return (d, d)
            except ValueError:
                return None
        part = m_nm.group(2) or ''
        if part in ('初', '上旬'):
            return (date(yr, mo, 1), date(yr, mo, min(10, last_day)))
        if part in ('中', '中旬'):
            return (date(yr, mo, 11), date(yr, mo, min(20, last_day)))
        if part in ('下旬', '底'):
            return (date(yr, mo, 21), date(yr, mo, last_day))
        return (date(yr, mo, 1), date(yr, mo, last_day))

    # 5) Near-term unambiguous day anchors: 今天/明天/后天/大后天 (never fabricate for bare 下周!)
    if '大后天' in raw:
        d = ref_d + timedelta(days=3)
        return (d, d)
    if '后天' in raw:
        d = ref_d + timedelta(days=2)
        return (d, d)
    if '明天' in raw:
        d = ref_d + timedelta(days=1)
        return (d, d)
    return None


def is_trip_weather_too_distant(text, *, ref_dt, now_dt, max_days=7, item_due_dt=None):
    """Return True when automatic travel-weather prep is beyond the actionable forecast horizon (>max_days)."""
    raw = str(text or '').strip()
    if is_explicit_immediate_weather_request(raw):
        return False
    now_d = to_shanghai(now_dt).date()
    if item_due_dt is not None:
        due_d = to_shanghai(item_due_dt).date()
        if (due_d - now_d).days > int(max_days):
            return True
    rng = infer_trip_date_range(raw, ref_dt)
    if rng is not None:
        earliest, _ = rng
        return (earliest - now_d).days > int(max_days)
    if _FAR_FUTURE_REL_RE.search(raw):
        return True
    if '明年' in raw:
        # Without an explicit month/day, treat "明年" as distant unless Dec 25..31.
        jan1 = date(now_d.year + 1, 1, 1)
        return (jan1 - now_d).days > int(max_days)
    return False


def is_trip_reschedule_amendment(text, *, ref_dt=None, now_dt=None):
    """Return (is_amendment: bool, cities: list[str], deferred_beyond_tomorrow: bool)."""
    raw = str(text or '').strip()
    if not raw or not _RESCHEDULE_TRIP_RE.search(raw):
        return False, [], False
    cities = _public_cities_in(raw)
    deferred = True
    if ref_dt is not None and now_dt is not None:
        ref_d = to_shanghai(ref_dt).date()
        now_d = to_shanghai(now_dt).date()
        m_wd = re.search(r'(?:改签|改期|推迟|延后|延期|改到|改成|改为)[^\n，,。！？!?]{0,6}(下周|这周|本周|周|星期)([一二三四五六日天])', raw)
        if m_wd:
            prefix, ch = m_wd.group(1), m_wd.group(2)
            target_wd = _WEEKDAY_CHAR[ch]
            delta = (target_wd - ref_d.weekday()) % 7
            if prefix == '下周':
                delta = (7 - ref_d.weekday()) + target_wd
            elif delta == 0:
                delta = 7
            new_d = ref_d + timedelta(days=delta)
            deferred = (new_d - now_d).days >= 2
        elif re.search(r'(?:改签|改期|改到|改成|改为)[^\n，,。！？!?]{0,4}(?:今天|今晚|明天)', raw):
            deferred = False
    return True, cities, deferred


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
    if not text or _private_research_source(text):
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


def topic_cooldown_seconds(thread_state, *, multiplier=1.0):
    """Shared cooldown calculation used identically by both generation and dispatch-time recheck."""
    streak = max(0, int((thread_state or {}).get('ignored_streak') or 0))
    mult = rsi_policy.effective_cooldown_multiplier({'topic_cooldown_multiplier': multiplier})
    return TOPIC_COOLDOWN_SECONDS * min(4, 2 ** streak) * mult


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
    extra_quiet_zones=None,
    rsi_profile=None,
    kind='research',
    urgency=0.60,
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
    prof = rsi_policy.clamp_policy_profile(rsi_profile) if rsi_profile is not None else rsi_policy.baseline_profile()
    l2_threshold = rsi_policy.effective_l2_threshold(prof)
    kind_cap = rsi_policy.effective_kind_cap(prof, kind)
    cd_mult = rsi_policy.effective_cooldown_multiplier(prof)

    if level == 'off':
        return {'decision': 'suppress', 'reason': 'level_off'}
    if not source_fresh:
        return {'decision': 'suppress', 'reason': 'source_stale'}
    if not verified_owner_evidence:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'unverified_evidence'}
    if float(novelty) < 0.45 and float(actionability) < 0.50:
        return {'decision': 'suppress', 'reason': 'low_novelty'}
    if kind_cap == 'L0':
        return {'decision': 'suppress', 'reason': 'rsi_kind_cap_l0'}
    if kind_cap == 'L1':
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'rsi_kind_cap_l1'}
    if float(value_score) < l2_threshold:
        return {'decision': 'defer_l1' if (allow_downgrade_to_l1 and float(value_score) >= 0.35) else 'suppress', 'reason': 'below_l2_threshold'}

    if thread_state:
        muted_until = thread_state.get('muted_until')
        if muted_until and now_dt < to_shanghai(muted_until):
            return {'decision': 'suppress', 'reason': 'topic_muted'}
        last_surfaced = thread_state.get('last_surfaced_at')
        if last_surfaced:
            elapsed = (now_dt - to_shanghai(last_surfaced)).total_seconds()
            if elapsed < topic_cooldown_seconds(thread_state, multiplier=cd_mult):
                return {'decision': 'suppress', 'reason': 'topic_cooldown'}

    if level == 'quiet' or max_l2 <= 0:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'level_quiet'}

    if quota_state.get('in_backoff'):
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'auto_backoff'}

    if int(quota_state.get('day_used', 0)) >= max_l2:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'daily_budget'}

    if int(quota_state.get('week_used', 0)) >= MAX_L2_PER_WEEK:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'weekly_budget'}

    if is_in_quiet_hours(now_dt, quiet_hours, extra_zones=extra_quiet_zones):
        return {'decision': 'defer_later', 'reason': 'quiet_hours'}

    if rsi_policy.is_outside_preferred_active_hours(now_dt, prof, urgency=urgency):
        return {'decision': 'defer_later', 'reason': 'rsi_outside_active_hours'}

    if last_owner_activity_at:
        active_elapsed = (now_dt - to_shanghai(last_owner_activity_at)).total_seconds()
        if 0 <= active_elapsed < ACTIVE_CHAT_DEFERRAL_SECONDS:
            return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'defer_later', 'reason': 'active_chat_deferral'}

    if not l2_delivery_enabled:
        return {'decision': 'defer_l1' if allow_downgrade_to_l1 else 'suppress', 'reason': 'no_delivery_route'}
    return {'decision': 'allow_l2', 'reason': 'eligible'}


# Open-loop / implicit reminder cue in verified owner utterances.
OPEN_LOOP_RE = re.compile(
    r'(?:回头|有空|下周|明天|后天|这周末|月底前|周五前|周四前|周三前).{0,16}(?:得|要|记得|需要|打算|准备|看看|确认|提交|发给|联系|买|订)([^\n。！？!?]{3,40})'
)


_SELF_CORRECTION_RE = re.compile(
    r'(?:明天|后天|今天|周[一二三四五六日天]|星期[一二三四五六日天])?\s*(?:本来|原本|原计划)'
    r'(?:想|打算|准备|要)?(?:早起|顺便|顺路)?(?:去)?(?P<action>[\u3400-\u9fffA-Za-z0-9]{2,18}?)(?:的)?'
    r'[，,。.！!？?\s]+(?:不对|说错了|不是[，,]|搞错了)'
    r'[^。！？!?\n]{0,40}[。！？!?，,\s]*(?:算了|还是|那就)?'
    r'(?P<anchor>(?:下周|这周|本周)?(?:周|星期)[一二三四五六日天]|后天|大后天)'
    r'(?:再说|再办|再去|再看|再弄|再处理|再定|改到|吧)'
)


def parse_self_correction(text):
    """Return (anchor, action) for an unambiguous retracted-plan self-correction, else None."""
    raw = str(text or '').strip()
    if not raw or raw.startswith('/'):
        return None
    matches = list(_SELF_CORRECTION_RE.finditer(raw))
    if len(matches) != 1:
        return None
    m = matches[0]
    action = re.sub(r'\s+', '', m.group('action') or '').strip('，,。.的 ')
    anchor = (m.group('anchor') or '').strip()
    if not 2 <= len(action) <= 18 or not anchor:
        return None
    # Reject multiple competing revised weekday anchors after the correction cue.
    after_cue = raw[m.start('anchor'):]
    extra_anchors = set(re.findall(r'(?:(?:下周|这周|本周)?(?:周|星期)[一二三四五六日天]|后天|大后天)', after_cue))
    if len(extra_anchors) > 1:
        return None
    # Ensure retracted day token never slips into the extracted action.
    action = re.sub(r'^(?:明天|后天|今天|周[一二三四五六日天]|星期[一二三四五六日天])+', '', action).strip()
    if len(action) < 2:
        return None
    return anchor, action


def active_open_loop_sources(ordered_messages):
    """Replay commitments and resolutions from source turns, independent of any draft lifecycle."""
    active = {}
    for msg in ordered_messages:
        text = (msg['text'] or '').strip()
        if not 4 <= len(text) <= 240 or text.startswith('/') or personal.contains_secret(text):
            continue
        if classify_open_loop_resolution(text):
            resolved, _ = find_uniquely_resolved_candidates(
                text, [(key, snippet) for key, (_, snippet) in active.items()],
            )
            for key in resolved:
                del active[key]
            continue
        if len(text) < 8 or re.search(r'^(?:如果|要是|假如)|[？?]$', text) or parse_self_correction(text):
            continue
        match = OPEN_LOOP_RE.search(text)
        if match:
            snippet = re.sub(r'\s+', ' ', match.group(0)).strip('，,。.！! ')
            active.setdefault(personal.normalized(snippet), (msg, snippet))
    return list(active.values())


_OL_CANCEL_RE = re.compile(
    r'算了|取消(?:了|掉)?|黄了|不去了|不吃了|不办了|不约了|不买了|不订了|不开了|'
    r'改下周|改天|改期|延期|推迟|作罢|不用管了|别管了|免了|先不(?:去|吃|办|约|弄|买|订|开)'
)
_OL_COMPLETE_RE = re.compile(
    r'搞定了|完成了|办完了|交完了|处理完了|发过去了|发完了|买好了|订好了|寄出了|贴好了|确认好了|抢到了|挂上号了|'
    r'(?:已|已经|刚(?:刚|才)?(?:顺手)?)(?:把[^\n，,。！？!?]{1,20})?(?:提交|完成|搞定|办完|交完|发给|发过去|处理完|买好|订好|寄出|确认完|抢到)'
    r'|提交[^\n，,。！？!?]{0,12}了'
)
_OL_HYPOTHETICAL_OR_Q_RE = re.compile(r'如果|要是|假如|万一|是否|是不是|吗[？?]?$|[？?]$')
_OL_TRAILING_NEG_RE = re.compile(r'还没|尚未|未(?:提交|完成|办完|处理|发|买|订)|没来得及|没(?:提交|完成|办完|发过去|搞定)')
_OL_STOP_TOKENS = frozenset({
    '回头', '有空', '明天', '后天', '今天', '昨天', '下周', '这周', '本周', '周末', '月底', '一下', '一个',
    '记得', '需要', '打算', '准备', '确认', '看看', '联系', '处理', '提交', '完成', '搞定', '取消', '算了',
    '事情', '的事', '工作', '问题', '那个', '这个', '顺手', '刚刚', '已经', '再约', '再说', '改天', '改下周',
    '之前', '提到', '帮我', '是否', '跟进', '待办', '提醒',
})
_OL_WEEKDAY_RE = re.compile(r'(?:周|星期)[一二三四五六日天]')
_OL_ZH_TOKEN_RE = re.compile(r'[\u3400-\u9fff]{2,8}|[A-Za-z0-9_-]{2,24}')
APPOINTMENT_TIME_RE = re.compile(
    r'(?P<prefix>下周|这周|本周|周|星期)(?P<wd>[一二三四五六日天])\s*'
    r'(?P<period>凌晨|早上|早晨|上午|中午|下午|傍晚|晚上|晚)?\s*'
    r'(?P<hour>\d{1,2})\s*(?:[:：]\s*(?P<minute>\d{2})|点\s*(?:(?P<half>半)|(?P<min_zh>\d{1,2})分?)?)'
)


def appointment_minutes(match):
    hour = int(match.group('hour'))
    minute = 30 if match.group('half') else int(match.group('minute') or match.group('min_zh') or 0)
    period = match.group('period')
    if period in ('下午', '傍晚', '晚上', '晚') and 1 <= hour <= 11:
        hour += 12
    elif period == '中午' and 1 <= hour <= 4:
        hour += 12
    return hour * 60 + minute if 0 <= hour < 24 and 0 <= minute < 60 else None


def appointment_day(ref_dt, prefix, weekday):
    ref_day = to_shanghai(ref_dt).date()
    delta = _WEEKDAY_CHAR[weekday] - ref_day.weekday()
    if prefix == '下周':
        delta += 7
    elif prefix not in ('本周', '这周'):
        delta %= 7
    return ref_day + timedelta(days=delta)


def advisory_plan_cancelled(payload, later_text, ref_dt):
    """Require an affirmative cancellation tied to the destination or named appointment."""
    text = str(later_text or '').strip()
    if (_OL_HYPOTHETICAL_OR_Q_RE.search(text) or _THIRD_PARTY_TRAVEL_RE.search(text)
            or not _OL_CANCEL_RE.search(text) or text.startswith('/')):
        return False
    city = payload.get('destination')
    appointment = payload.get('appointment_text') or ''
    scheduled_time = APPOINTMENT_TIME_RE.search(appointment)
    subject = APPOINTMENT_TIME_RE.sub('', appointment).strip()
    subject = re.sub(r'^(?:我|约了|约好(?:了)?|预约(?:了)?|要去|去|看|和|跟|\s)+', '', subject).strip(' ，,。！!')
    for clause in _SUBCLAUSE_SPLIT_RE.split(text):
        clause = clause.strip()
        if (not _OL_CANCEL_RE.search(clause) or _THIRD_PARTY_TRAVEL_RE.search(clause)
                or re.search(r'(?:没(?:有)?|尚未|并未|不会|不要|不能|别|差点|可能)\s*(?:被)?取消', clause)):
            continue
        if city and _public_cities_in(clause) == [city]:
            # Bind cancellation to the trip itself. A cancelled meeting at the destination is narrower.
            target = r'(?:行程|旅[行游]|出差|度假|(?:去|飞往?)\s*' + re.escape(city) + r')'
            marked = _OL_CANCEL_RE.sub('#', clause)
            if not (re.search(target + r'(?:的?(?:计划|安排))?(?:先|也|已经|已|暂时|临时)?#', marked, re.I)
                    or re.search(r'#(?:了|掉)?(?:去|飞往?)?\s*' + re.escape(city) + r'(?:的?' + target + r'|了|$)', marked, re.I)
                    or re.search(re.escape(city) + r'(?:我|这次|先)?不去了', clause, re.I)):
                continue
            cancelled_dates = infer_trip_date_range(clause, ref_dt)
            if (cancelled_dates and payload.get('trip_earliest') and payload.get('trip_latest')
                    and (cancelled_dates[1].isoformat() < payload['trip_earliest']
                         or cancelled_dates[0].isoformat() > payload['trip_latest'])):
                continue
            return True
        if len(subject) >= 2 and subject in clause:
            days = re.findall(r'(下周|这周|本周|周|星期)([一二三四五六日天])', clause)
            if days and payload.get('appointment_date') and not any(
                appointment_day(ref_dt, prefix, wd).isoformat() == payload['appointment_date'] for prefix, wd in days
            ):
                continue
            cancel_time = APPOINTMENT_TIME_RE.search(clause)
            if cancel_time and scheduled_time and appointment_minutes(cancel_time) != appointment_minutes(scheduled_time):
                continue
            return True
    return False


def _open_loop_token_set(text):
    raw = str(text or '').strip()
    anchors = set(_OL_WEEKDAY_RE.findall(raw))
    entities = set()
    for kw in personal.extract_keywords(raw, 'other', limit=16):
        k = str(kw or '').strip().casefold()
        if len(k) >= 2 and k not in _OL_STOP_TOKENS and not _OL_WEEKDAY_RE.fullmatch(k):
            entities.add(k)
    # Include compact 2-char Han bigrams from non-stop chunks so names like 老王/火锅/报销/财务 match reliably.
    for seg in _OL_ZH_TOKEN_RE.findall(raw):
        if seg.isascii():
            sl = seg.casefold()
            if sl not in _OL_STOP_TOKENS:
                entities.add(sl)
            continue
        if len(seg) <= 4 and seg not in _OL_STOP_TOKENS and not _OL_WEEKDAY_RE.fullmatch(seg):
            entities.add(seg)
        for i in range(len(seg) - 1):
            bg = seg[i:i + 2]
            if bg not in _OL_STOP_TOKENS and not _OL_WEEKDAY_RE.fullmatch(bg) and not any(ch in bg for ch in '的是了把和与在要得去吃办就都也又再改先没不刚顺'):
                entities.add(bg)
    return entities, anchors


def classify_open_loop_resolution(text):
    """Return 'cancelled', 'completed', or None for a verified owner message.

    Rejects hypotheticals, questions, bare '已经' without a completed action, and trailing negation
    such as '报销已经准备好了，还没提交'.
    """
    raw = str(text or '').strip()
    if not raw or raw.startswith('/') or _OL_HYPOTHETICAL_OR_Q_RE.search(raw):
        return None
    if _OL_TRAILING_NEG_RE.search(raw):
        return None
    # Check clause-level questions/hypotheticals too.
    has_cancel = False
    has_complete = False
    for clause in _CLAUSE_SPLIT_RE.split(raw):
        c = clause.strip()
        if not c or _OL_HYPOTHETICAL_OR_Q_RE.search(c):
            continue
        if _OL_CANCEL_RE.search(c) and not re.search(r'(?:没(?:有)?|并未|尚未|不要|不能|别|不会)(?:被)?取消', c):
            has_cancel = True
        if _OL_COMPLETE_RE.search(c) and not _OL_TRAILING_NEG_RE.search(c):
            has_complete = True
    if has_cancel:
        return 'cancelled'
    if has_complete:
        return 'completed'
    return None


def find_uniquely_resolved_candidates(later_text, candidates):
    """Return set of candidate keys uniquely resolved by later_text.

    Requires strong entity/anchor evidence (>=2 overlapping signals across entity+weekday or >=2 entity bigrams)
    and rejects ambiguous ties when two distinct active candidates share the same strongest overlap!
    """
    kind = classify_open_loop_resolution(later_text)
    if not kind or not candidates:
        return set(), None
    l_ents, l_anchors = _open_loop_token_set(later_text)
    if not l_ents:
        return set(), kind
    scored = []
    for key, cand_text in candidates:
        c_ents, c_anchors = _open_loop_token_set(cand_text)
        shared_ents = l_ents & c_ents
        shared_anchors = l_anchors & c_anchors
        if not shared_ents:
            continue
        # Reject single weak 2-char token unless backed by a second entity token OR a shared weekday anchor.
        distinct_ents = _non_overlapping_count(shared_ents)
        signal_count = distinct_ents + len(shared_anchors)
        if signal_count < 2 and not any(len(t) >= 3 for t in shared_ents):
            continue
        # If both specify weekdays and NONE overlap, do not resolve a different day's appointment.
        if l_anchors and c_anchors and not shared_anchors:
            # Allow postponement phrasing like "周五算了改下周" where 周五 IS shared.
            continue
        scored.append((signal_count, len(shared_ents), key))
    if not scored:
        return set(), kind
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    # Reject ambiguous tie between two distinct candidates (e.g., two Friday appointments with 老王).
    if len(scored) >= 2 and scored[0][0] == scored[1][0] and scored[0][1] == scored[1][1]:
        return set(), kind
    return {scored[0][2]}, kind


def _non_overlapping_count(tokens):
    ordered = sorted(tokens, key=len, reverse=True)
    kept = []
    for tok in ordered:
        if any(tok in k or k in tok for k in kept):
            continue
        kept.append(tok)
    return len(kept)
