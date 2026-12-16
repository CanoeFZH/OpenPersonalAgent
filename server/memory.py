"""Privacy, redaction, and AI-Native Memory v2 retrieval/consolidation helpers."""
import base64
from dataclasses import dataclass
import hashlib
import json
import math
import re

VALID_TOPICS = frozenset({
    'preference', 'diet', 'workflow', 'response_style',
    'location', 'occupation', 'project', 'name', 'other',
})
SINGLETON_TOPICS = frozenset({'name', 'location', 'occupation'})
CORE_PINNED_TOPICS = frozenset({'name', 'location', 'occupation', 'response_style'})

ALLERGY_OR_CRITICAL_RE = re.compile(
    r'过敏|忌口|不耐受|不能吃|不吃|素食|戒烟|戒酒|禁忌|红线|绝对不|切忌|哮喘|糖尿病|高血压|心脏病'
)

X_CREDENTIAL_PASTE = re.compile(
    r"""(?<![A-Za-z0-9_])(?:auth_token|ct0)["']?\s*[:=]\s*["']?[A-Za-z0-9._-]{16,}""",
    re.I,
)

SECRET = re.compile(
    r'密码|密钥|口令|验证码|身份证|银行卡|手机号|手机号码|详细住址|'
    r'API.?key|access.?token|auth_token\s*[:=]|ct0\s*[:=]|sk-[\w-]{8,}|AIza[0-9A-Za-z_-]{16,}|'
    r'(?<![\w.+-])[\w.+-]+@[\w.-]+\.\w+|\d{7,}',
    re.I,
)


def direct_channel(channel):
    return channel == 'debug' or (
        isinstance(channel, str) and (channel.startswith('wechat:') or channel.startswith('im:'))
    )


def normalized(text):
    return re.sub(r'[\s，,。.!！?？：:、]', '', text).casefold()


def keyed(value):
    return hashlib.sha256(normalized(value).encode()).hexdigest()


@dataclass(frozen=True)
class Fact:
    text: str
    topic: str
    slot: str


def make_fact(text, topic='other'):
    clean_topic = topic if topic in VALID_TOPICS else 'other'
    slot = clean_topic if clean_topic in SINGLETON_TOPICS else ('text.' + keyed(text))
    return Fact(text, clean_topic, slot)


# Backward-compatible alias used by store migrations and callers.
classify = make_fact


CASE_PEM_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
    re.I,
)
CASE_BEARER_RE = re.compile(r'\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}', re.I)
# An encoded JSON object starts with "e" for "{" or I/C/D for JSON whitespace.
CASE_JWT_RE = re.compile(
    r'(?<![A-Za-z0-9_-])([eICD][A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*'
)
CASE_KEY_PREFIX_RE = re.compile(
    r'\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|'
    r'xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b'
)
CASE_LABELED_ADDR_RE = re.compile(
    r'(详细住址|家庭住址)\s*(?:[：:=是为你]\s*|\s+)[^\n。；;！？!]{2,120}'
)
CASE_LABELED_NUM_RE = re.compile(
    r'(身份证(?:号|号码)?|银行卡(?:号|号码)?|手机号(?:码)?|手机号码|手机|电话(?:号码)?|座机)'
    r'\s*(?:[：:=是为]\s*|\s+)(?:\+?\d[\d\s-]{5,24}[\dxX]?)'
)
CASE_LABELED_SECRET_RE = re.compile(
    r'((?<![A-Za-z0-9_])Authorization[ \t]*:[ \t]*Token[ \t]+'
    r'|(?<![A-Za-z0-9_])(?:password|passwd|pwd|secret)["\']?[ \t]*[：:=][ \t]*'
    r'|(?:密码|密钥|口令|验证码|API[\s_-]?key|access[\s_-]?token|refresh[\s_-]?token|'
    r'secret[\s_-]?key|client[\s_-]?secret|(?<![A-Za-z])token)(?:["\']?\s*[：:=是为]\s*|\s+))'
    # A copied assignment may end midway through a quoted value. Mask that
    # line as well, and allow quotes or parentheses inside an unquoted value.
    r'(?:"(?:\\[^\n]?|[^"\\\n])*"?|\'(?:\\[^\n]?|[^\'\\\n])*\'?|'
    r'[^\s，,。；;！？）】」"\'][^\s，,。；;！？）】」]*)',
    re.I,
)
CASE_EMAIL_RE = re.compile(r'(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}')
CASE_ID_CARD_RE = re.compile(
    r'(?<!\d)\d{6}[\s-]?(?:19|20)\d{2}[\s-]?(?:0[1-9]|1[0-2])[\s-]?(?:0[1-9]|[12]\d|3[01])[\s-]?\d{3}[\dxX](?!\d)'
)
CASE_CN_MOBILE_RE = re.compile(r'(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d(?:[\s-]?\d){8}(?!\d)')
CASE_SPACED_DIGITS_RE = re.compile(r'(?<!\d)(?!20\d\d-\d\d-\d\d)(?:\d[\s-]?){11,22}\d(?!\d)')
CASE_LONG_DIGITS_RE = re.compile(r'(?<!\d)\d{7,}(?!\d)')
CASE_RESIDUAL_SECRET_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|'
    r'(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|(?<!\d)\d{7,}(?!\d)',
    re.I,
)


def _has_jwt_token(text):
    for m in CASE_JWT_RE.finditer(text):
        header = m.group(1)
        try:
            decoded = json.loads(base64.urlsafe_b64decode(header + '=' * (-len(header) % 4)))
        except (ValueError, RecursionError):
            continue
        if isinstance(decoded, dict) and 'alg' in decoded:
            return True
    return False


def contains_secret(text):
    """Unified strict credential/PII detector across full untruncated text (covers SECRET + all CASE_* patterns)."""
    if not isinstance(text, str) or not text:
        return False
    if SECRET.search(text):
        return True
    for pat in (
        CASE_PEM_RE, CASE_BEARER_RE, CASE_KEY_PREFIX_RE,
        CASE_LABELED_SECRET_RE, CASE_LABELED_ADDR_RE, CASE_LABELED_NUM_RE,
        CASE_EMAIL_RE, CASE_ID_CARD_RE, CASE_CN_MOBILE_RE,
        CASE_SPACED_DIGITS_RE, CASE_LONG_DIGITS_RE, CASE_RESIDUAL_SECRET_RE,
    ):
        if pat.search(text):
            return True
    return _has_jwt_token(text)


def truncate_utf8(text, max_bytes):
    """Truncate text to at most max_bytes UTF-8 bytes on a Unicode character boundary."""
    if not isinstance(text, str):
        return '', False
    encoded = text.encode('utf-8')
    if len(encoded) <= max_bytes:
        return text, False
    ellipsis = '…'
    ellipsis_bytes = len(ellipsis.encode('utf-8'))
    if max_bytes <= ellipsis_bytes:
        return encoded[:max_bytes].decode('utf-8', 'ignore'), True
    clipped = encoded[:max_bytes - ellipsis_bytes].decode('utf-8', 'ignore')
    return clipped + ellipsis, True


def redact_for_case(text, max_bytes=2048):
    """Redact secrets/PII before truncating for optimization case snapshots."""
    if not isinstance(text, str):
        return '', False, False
    out = text
    redacted = False

    def _sub(pattern, repl):
        nonlocal out, redacted
        updated = pattern.sub(repl, out)
        if updated != out:
            out = updated
            redacted = True

    def mask_jwt(match):
        # Ordinary identifiers and host names also contain dots. A compact JWT
        # carries a base64url JSON header naming the signing algorithm.
        header = match[1]
        try:
            decoded = json.loads(base64.urlsafe_b64decode(header + '=' * (-len(header) % 4)))
        except (ValueError, RecursionError):
            return match[0]
        return '[已脱敏JWT]' if isinstance(decoded, dict) and 'alg' in decoded else match[0]

    _sub(CASE_PEM_RE, '[已脱敏私钥]')
    _sub(CASE_BEARER_RE, r'\1 [已脱敏]')
    _sub(CASE_JWT_RE, mask_jwt)
    _sub(CASE_LABELED_SECRET_RE, r'\1[已脱敏]')
    _sub(CASE_KEY_PREFIX_RE, '[已脱敏密钥]')
    _sub(CASE_LABELED_ADDR_RE, r'\1：[已脱敏]')
    _sub(CASE_LABELED_NUM_RE, r'\1：[已脱敏]')
    _sub(CASE_EMAIL_RE, '[已脱敏邮箱]')
    _sub(CASE_ID_CARD_RE, '[已脱敏证件号]')
    # Mask longer digit groups before a phone-sized prefix can leave a trailing fragment.
    _sub(CASE_SPACED_DIGITS_RE, '[已脱敏号码]')
    _sub(CASE_CN_MOBILE_RE, '[已脱敏手机号]')
    _sub(CASE_LONG_DIGITS_RE, '[已脱敏号码]')

    if CASE_RESIDUAL_SECRET_RE.search(out):
        out = '[含敏感信息已脱敏]'
        redacted = True

    out, truncated = truncate_utf8(out, max_bytes)
    return out, redacted, truncated


# ---------------------------------------------------------------------------
# Memory v2: Importance, Bilingual Tokenization, Consolidation & Hybrid Recall
# ---------------------------------------------------------------------------

_LATIN_TOKEN_RE = re.compile(r'[a-z0-9][a-z0-9._+-]{1,30}')
_CJK_RUN_RE = re.compile(r'[\u3400-\u9fff]+')
_NUMBER_RE = re.compile(r'\d+')
_NEGATION_RE = re.compile(r'不|没|无|别|勿|非|未|讨厌|拒绝|过敏|忌口|不耐受')
_NEGATION_PREFIX_CHARS = frozenset('不没无别勿非未')
_FORGET_PREFIX_RE = re.compile(
    r'^(?:我(?:平时|现在|目前|以前|曾经|一直|总是|通常|一般|主要|最近)?'
    r'(?:常住在|常住|住在|住|叫|称呼我|是|对|不吃|不能吃|喜欢|偏好|习惯|爱吃|讨厌|不爱吃|正在维护|正在做|养了)?)'
)

_ZH_FUNC_CHARS = frozenset(
    '的一是在不了有和人这那我你他她它们就都也很还把被让给从到在向着过呢吗呀吧啊哦嗯嘛么'
    '什么怎么哪谁几多多少很太最更又再也并而但或且如果因为所以可以能会要想要请帮帮忙'
    '一下有点关于对于进行使用记录偏好习惯日常常规编号第条项问题时候东西事情地方大家自己'
    '目前现在以后以前一个两个几个这个那个'
)

_ZH_STOP_BIGRAMS = frozenset({
    '的是', '我的', '你的', '他的', '她的', '帮我', '请问', '一下', '记录', '偏好', '习惯',
    '编号', '常规', '什么', '怎么', '可以', '没有', '不是', '一个', '这个', '那个', '就是',
    '因为', '所以', '如果', '但是', '然后', '还是', '或者', '自己', '我们', '你们', '他们',
    '目前', '现在', '以前', '以后', '时候', '觉得', '感觉', '应该', '一般', '平时', '总是',
    '工作', '用户', '今天', '明天', '昨天', '帮忙', '建议', '一些', '关于', '对于',
})

_GENERIC_FORGET_TERMS = _ZH_STOP_BIGRAMS | frozenset({
    '常住', '喜欢', '爱吃', '讨厌', '不吃', '不能', '每天', '最近', '一直', '主要', '通常',
    '东西', '事情', '地方', '问题', '方式', '内容', '信息', '记忆', '历史',
})

CONCEPT_CLUSTERS = {
    'allergy_diet': (
        '过敏', '忌口', '不耐受', '不能吃', '不吃', '素食', '吃素', '清淡', '海鲜', '花生',
        '虾蟹', '芒果', '乳糖', '香菜', '饮食', '点餐', '菜单', '外卖', '口味', '吃饭',
        '晚饭', '午饭', '早饭', '聚餐', '餐厅', '吃什么',
    ),
    'beverage': (
        '咖啡', '美式', '冰美式', '拿铁', '手冲', '浓缩', '奶茶', '喝茶', '绿茶', '乌龙',
        '不加糖', '无糖', '少冰', '去冰', '提神', '饮品', '喝什么',
    ),
    'flight_travel': (
        '飞机', '机票', '航班', '选座', '靠过道', '靠窗', '座位', '头等舱', '经济舱', '航司',
        '登机', '机场', '长途', '出差', '高铁', '酒店', '旅行',
    ),
    'location_home': (
        '常住', '住在', '搬家', '搬到', '搬去', '城市', '老家', '定居', '住过', '住哪',
    ),
    'occupation_work': (
        '职业', '工程师', '架构师', '产品经理', '设计师', '开发', '程序员', '创业', '职位', '岗位',
    ),
    'response_style': (
        '先看结论', '先说结论', '结论', '简短', '直接', '回复风格', '语气', '详略', '分点', '要点',
    ),
    'schedule_report': (
        '周报', '复盘', '会议', '排程', '早会', '周五', '日程', '待办', '效率', '整理',
    ),
    'pet_life': (
        '宠物', '柯基', '金毛', '布偶', '猫咪', '小狗', '小猫', '遛狗', '养了',
    ),
    'dining_venue': (
        '餐厅', '聚餐', '包间', '安静', '日料', '火锅', '川菜', '粤菜', '西餐', '吃晚饭', '约饭', '请客',
    ),
}

TOPIC_QUERY_HINTS = {
    'diet': ('忌口', '饮食', '过敏', '不耐受', '吃什么', '点餐', '餐厅', '聚餐', '咖啡', '奶茶', '口味', '吃素'),
    'location': ('常住', '住哪', '住在', '搬家', '搬到', '搬去', '住过', '城市', '定居'),
    'occupation': ('职业', '岗位', '职位', '做什么工作', '工程师', '架构师', '程序员'),
    'name': ('称呼', '叫我', '名字', '怎么叫'),
    'response_style': ('回复风格', '表达风格', '先看结论', '先说结论', '简短', '语气'),
    'workflow': ('周报', '复盘', '工作流程', '工作习惯', '排程', '开发工具'),
    'preference': ('偏好', '选座', '座位', '安静', '包间', '习惯'),
    'project': ('项目', '代号', '维护', '部署', '架构', '系统'),
}


def compute_importance(text, topic='other', kind='explicit'):
    """Assign a 1-5 importance priority inspired by Letta/Mem0 core vs archival tiers."""
    clean_topic = topic if topic in VALID_TOPICS else 'other'
    content = str(text or '')
    if clean_topic in CORE_PINNED_TOPICS:
        return 5
    if clean_topic == 'diet' and ALLERGY_OR_CRITICAL_RE.search(content):
        return 5
    if clean_topic in {'diet', 'preference', 'workflow'} or kind == 'edited':
        return 4
    if clean_topic == 'project' or kind == 'explicit':
        return 3
    return 2


def is_core_pinned(topic, importance=3):
    """Core portrait & safety facts (name, location, occupation, style, allergies) are never evicted."""
    try:
        imp = int(importance)
    except (TypeError, ValueError):
        imp = 3
    return imp >= 5 or topic in CORE_PINNED_TOPICS


def extract_numbers(text):
    return _NUMBER_RE.findall(str(text or ''))


def extract_tokens(text):
    """Extract bilingual lexical tokens (English/numeric + CJK bigrams/content unigrams + concepts)."""
    raw = str(text or '')
    low = raw.lower()
    latin = set(_LATIN_TOKEN_RE.findall(low))
    bigrams = set()
    unigrams = set()
    for run in _CJK_RUN_RE.findall(raw):
        for ch in run:
            if ch not in _ZH_FUNC_CHARS:
                unigrams.add(ch)
        for idx in range(len(run) - 1):
            bg = run[idx:idx + 2]
            if bg not in _ZH_STOP_BIGRAMS and not (bg[0] in _ZH_FUNC_CHARS and bg[1] in _ZH_FUNC_CHARS):
                bigrams.add(bg)
    concepts = set()
    for cname, cues in CONCEPT_CLUSTERS.items():
        if any(cue in raw for cue in cues):
            concepts.add(cname)
    return {
        'latin': latin,
        'bigrams': bigrams,
        'unigrams': unigrams,
        'concepts': concepts,
    }


def extract_keywords(text, topic='other', limit=8):
    """Build compact human-readable bilingual tags/keywords for a memory row."""
    raw = str(text or '')
    low = raw.lower()
    tags = []
    seen = set()

    def _add(tok):
        t = str(tok or '').strip()
        if not t or t in seen or len(tags) >= limit:
            return
        seen.add(t)
        tags.append(t)

    # 1. English / mixed technical entities (preserve original casing if short).
    for match in re.finditer(r'[A-Za-z0-9][A-Za-z0-9._+-]{1,24}', raw):
        word = match.group(0)
        if not word.isdigit():
            _add(word)

    # 2. High-signal domain cues present in text.
    for cues in CONCEPT_CLUSTERS.values():
        for cue in cues:
            if cue in raw:
                _add(cue)

    # 3. Clean Chinese phrases stripped of leading first-person boilerplate.
    for clause in re.split(r'[，,。.!！?？；;、\s]+', raw):
        stripped = _FORGET_PREFIX_RE.sub('', clause).strip()
        if 2 <= len(stripped) <= 10 and stripped not in _ZH_STOP_BIGRAMS:
            _add(stripped)
        elif len(stripped) > 10:
            for run in _CJK_RUN_RE.findall(stripped):
                for idx in range(0, len(run) - 1, 2):
                    bg = run[idx:idx + 2]
                    if bg not in _ZH_STOP_BIGRAMS:
                        _add(bg)

    if not tags and topic in VALID_TOPICS and topic != 'other':
        _add(topic)
    if not tags:
        toks = extract_tokens(low)
        for bg in sorted(toks['bigrams']):
            _add(bg)
    return tags[:limit]


def extract_forgotten_terms(text, topic='other'):
    """Extract distinctive normalized terms from a deleted memory to block episodic resurrection."""
    raw = str(text or '').strip()
    if not raw:
        return []
    terms = set()
    full_norm = normalized(raw)
    if len(full_norm) >= 3:
        terms.add(full_norm)

    for match in re.finditer(r'[A-Za-z][A-Za-z0-9._+-]{2,24}', raw):
        terms.add(match.group(0).casefold())

    for clause in re.split(r'[，,。.!！?？；;、\s]+', raw):
        cleaned = _FORGET_PREFIX_RE.sub('', clause.strip())
        cleaned = re.sub(r'[了呢吧啊吗呀]+$', '', cleaned).strip()
        cn = normalized(cleaned)
        if 2 <= len(cn) <= 16 and cn not in _GENERIC_FORGET_TERMS:
            terms.add(cn)
        # Also strip trailing medical/allergy suffixes to block mentions like "花生" / "海鲜".
        for suffix in ('过敏', '不耐受', '忌口'):
            if cn.endswith(suffix) and len(cn) > len(suffix) + 1:
                stem = cn[:-len(suffix)]
                if len(stem) >= 2 and stem not in _GENERIC_FORGET_TERMS:
                    terms.add(stem)
    return sorted(terms)


_POLARITY_LEAD_RE = re.compile(
    r'^(?:以后|平时|一般|基本|通常|一向|总是|现在|目前|完全|根本|绝对|已经|我(?:们)?|回答(?:我)?|回复(?:我)?|跟我说话|输出(?:结果)?|请|尽量|都|也|还是|其实|比较|挺|很|非常|最|更|特别|有点)+'
)
_POLARITY_NEG_RE = re.compile(
    r'(?:不喜欢|不爱吃|不爱喝|不爱|不能吃|不能喝|不能|不吃|不喝|不要|别用|不用|别|勿|讨厌|反感|拒绝|忌口|过敏|不耐受|少用|少写|不看|不去|不玩|不|没|无)'
)
_POLARITY_POS_RE = re.compile(
    r'(?:喜欢吃|喜欢喝|喜欢|爱吃|爱喝|偏爱吃|偏爱喝|偏爱|偏好|只喝|只吃|常喝|常吃|习惯喝|习惯吃|习惯|热爱|爱|想喝|想吃|想要|需要|多用|多讲|偏向|倾向|关注|感兴趣|都可以吃|都能吃|可以吃|开始吃|能吃|都能喝|可以喝|能喝|喝|吃)'
)


def extract_polarity_stem(text, topic='other'):
    """Extract (polarity: 'pos'|'neg'|None, normalized_object_stem) for conflict detection."""
    raw = str(text or '').strip()
    if not raw:
        return None, ''
    # Drop trailing punctuation and filler
    clean = re.sub(r'[，,。.!！?？；;、\s]+$', '', raw)
    # Remove leading explicit remember prefix
    clean = re.sub(r'^(?:请)?(?:帮我)?记住[：:，,\s]*', '', clean)
    clean = _POLARITY_LEAD_RE.sub('', clean)
    # Strip trailing qualifiers like "过敏/不耐受/忌口" while preserving negative polarity
    neg_suffix = bool(re.search(r'(?:过敏|不耐受|忌口)$', clean))
    m_neg = _POLARITY_NEG_RE.search(clean)
    m_pos = _POLARITY_POS_RE.search(clean)
    polarity = None
    stem = clean
    tolerated = re.fullmatch(r'(?:不再)?对(.+?)(?:并不|不再|没有|不过|不)(过敏|忌口|不耐受)', clean)
    recovered = re.fullmatch(r'不再对(.+?)(?:过敏|忌口|不耐受)', clean)
    if tolerated or recovered:
        polarity = 'pos'
        stem = (tolerated or recovered).group(1)
    elif neg_suffix:
        polarity = 'neg'
        stem = re.sub(r'^对', '', clean)
        stem = re.sub(r'(?:严重|轻度|有点)?(?:过敏|不耐受|忌口)$', '', stem)
    elif m_neg and (not m_pos or m_neg.start() <= m_pos.start()):
        polarity = 'neg'
        after = clean[m_neg.end():].strip()
        # Strip verb after negation (e.g. "不喜欢喝牛奶" -> "牛奶", "不吃辣" -> "辣")
        after = re.sub(r'^(?:吃|喝|用|看|玩|去|做|太|很|再|喜欢|要|的|着)+', '', after)
        stem = after or clean[:m_neg.start()]
    elif m_pos:
        polarity = 'pos'
        after = clean[m_pos.end():].strip()
        after = re.sub(r'^(?:吃|喝|用|看|玩|去|做|的|着)+', '', after)
        stem = after or clean[:m_pos.start()]
    stem = normalized(stem)
    # Remove leading/trailing leftover single-char verbs/particles if stem is longer
    stem = re.sub(r'^(?:对|于|的|了|着|过|吃|喝)+', '', stem)
    stem = re.sub(r'(?:了|吧|呀|啊|呢|的|口味|口|风格)+$', '', stem)
    if topic == 'diet' and re.fullmatch(r'(?:微辣|中辣|重辣|特辣|麻辣|香辣|清辣|一点辣|点辣)+', stem):
        stem = '辣'
    return polarity, stem


def is_polarity_conflict(existing_text, new_text, topic='other'):
    """Return True if two facts express opposite polarity about the same target object."""
    pol_a, stem_a = extract_polarity_stem(existing_text, topic)
    pol_b, stem_b = extract_polarity_stem(new_text, topic)
    if not pol_a or not pol_b or pol_a == pol_b:
        return False
    if not stem_a or not stem_b:
        return False
    if stem_a == stem_b:
        return True
    shorter, longer = (stem_a, stem_b) if len(stem_a) <= len(stem_b) else (stem_b, stem_a)
    if len(shorter) >= 2 and shorter in longer and len(longer) <= len(shorter) * 2 + 2:
        return True
    if len(stem_a) >= 3 and len(stem_b) >= 3:
        bg_a = {stem_a[i:i + 2] for i in range(len(stem_a) - 1)}
        bg_b = {stem_b[i:i + 2] for i in range(len(stem_b) - 1)}
        if bg_a and bg_b and (2.0 * len(bg_a & bg_b)) / (len(bg_a) + len(bg_b)) >= 0.6:
            return True
    return False


def is_near_duplicate(existing_text, new_text, topic='other'):
    """Conservatively detect same-topic paraphrase/elaboration duplicates without false merges."""
    if topic in SINGLETON_TOPICS:
        return False
    if is_polarity_conflict(existing_text, new_text, topic):
        return False
    norm_a = normalized(existing_text or '')
    norm_b = normalized(new_text or '')
    if not norm_a or not norm_b:
        return False
    if norm_a == norm_b:
        return True
    # Distinct numeric identifiers (e.g. "编号1" vs "编号2") must NEVER be merged.
    nums_a = extract_numbers(existing_text)
    nums_b = extract_numbers(new_text)
    if (nums_a or nums_b) and nums_a != nums_b:
        return False

    # Check negation polarity parity BEFORE substring merge so "喜欢香菜" never merges with "我不喜欢香菜".
    if bool(_NEGATION_RE.search(norm_a)) != bool(_NEGATION_RE.search(norm_b)):
        return False

    shorter, longer = (norm_a, norm_b) if len(norm_a) <= len(norm_b) else (norm_b, norm_a)
    if len(shorter) >= 4 and len(longer) <= len(shorter) * 3:
        idx = longer.find(shorter)
        if idx != -1:
            if idx == 0 or longer[idx - 1] not in _NEGATION_PREFIX_CHARS:
                return True

    bg_a = {norm_a[i:i + 2] for i in range(len(norm_a) - 1)}
    bg_b = {norm_b[i:i + 2] for i in range(len(norm_b) - 1)}
    if len(bg_a) >= 3 and len(bg_b) >= 3:
        overlap = len(bg_a & bg_b)
        dice = (2.0 * overlap) / (len(bg_a) + len(bg_b))
        if dice >= 0.65:
            return True
    return False


def analyze_query(query_text):
    """Pre-extract bilingual lexical tokens, domain concepts, and hinted topics for a query."""
    raw = str(query_text or '')
    toks = extract_tokens(raw)
    hinted_topics = set()
    for topic, cues in TOPIC_QUERY_HINTS.items():
        if any(cue in raw for cue in cues):
            hinted_topics.add(topic)
    toks['hinted_topics'] = hinted_topics
    toks['raw'] = raw
    return toks


def score_memory(mem, query_features):
    """Compute hybrid relevance score for an active or historical memory item."""
    text = str(mem.get('text') or '')
    topic = str(mem.get('topic') or 'other')
    tags = mem.get('tags') if isinstance(mem.get('tags'), list) else []
    tag_blob = ' '.join(str(t) for t in tags)
    mem_toks = extract_tokens(text + ' ' + tag_blob)

    latin_hits = query_features['latin'] & mem_toks['latin']
    bigram_hits = query_features['bigrams'] & mem_toks['bigrams']
    unigram_hits = query_features['unigrams'] & mem_toks['unigrams']
    concept_hits = query_features['concepts'] & mem_toks['concepts']
    topic_hit = topic in query_features['hinted_topics']

    score = 0.0
    score += len(latin_hits) * 4.0
    score += len(bigram_hits) * 3.0
    if len(unigram_hits) >= 2:
        score += len(unigram_hits) * 0.9
    score += len(concept_hits) * 2.5
    if topic_hit:
        score += 2.0

    if score <= 0.0:
        return 0.0

    # Mild importance & usage tie-breakers ONLY when relevance signal > 0 (preserves abstention).
    try:
        imp = int(mem.get('importance') or 3)
    except (TypeError, ValueError):
        imp = 3
    try:
        access_cnt = max(0, int(mem.get('access_count') or 0))
    except (TypeError, ValueError):
        access_cnt = 0
    score += (imp - 3) * 0.3
    score += min(1.5, math.log1p(access_cnt) * 0.45)
    return score


def score_episode(user_text, assistant_reply, query_features):
    """Compute strict lexical + concept score for a historical conversation episode."""
    combined = f'{user_text or ""}\n{assistant_reply or ""}'
    ep_toks = extract_tokens(combined)

    latin_hits = query_features['latin'] & ep_toks['latin']
    bigram_hits = query_features['bigrams'] & ep_toks['bigrams']
    unigram_hits = query_features['unigrams'] & ep_toks['unigrams']
    concept_hits = query_features['concepts'] & ep_toks['concepts']

    lexical = len(latin_hits) * 4.0 + len(bigram_hits) * 3.0
    if len(unigram_hits) >= 3:
        lexical += len(unigram_hits) * 0.8
    # Require real lexical grounding for raw episodes so unrelated turns never pollute recall.
    if lexical < 2.0:
        return 0.0
    return lexical + len(concept_hits) * 1.5


def select_context_memories(memories, query_text, *, max_items=36, core_cap=16, relevant_cap=14):
    """Tiered Letta/Mem0 context selection: Core Pinned + Query Relevant + Recent Working Set."""
    items = list(memories or [])
    if len(items) <= max_items:
        return items

    q_feat = analyze_query(query_text)
    selected = []
    seen_ids = set()

    def _add(m):
        mid = m.get('id')
        if mid in seen_ids or len(selected) >= max_items:
            return False
        seen_ids.add(mid)
        selected.append(m)
        return True

    # Tier 1: Core pinned portrait & safety rules (name, location, occupation, style, allergies).
    pinned = [
        (idx, m) for idx, m in enumerate(items)
        if is_core_pinned(m.get('topic', 'other'), m.get('importance', 3))
    ]
    pinned.sort(key=lambda p: (int(p[1].get('importance') or 3), str(p[1].get('updated_at') or ''), p[0]), reverse=True)
    for _, m in pinned[:core_cap]:
        _add(m)

    # Tier 2: Query-relevant semantic memories across the entire archive (no 60-item cliff).
    scored = []
    for idx, m in enumerate(items):
        if m.get('id') in seen_ids:
            continue
        sc = score_memory(m, q_feat)
        if sc >= 1.5:
            scored.append((sc, int(m.get('importance') or 3), int(m.get('access_count') or 0), str(m.get('updated_at') or ''), idx, m))
    scored.sort(key=lambda row: (row[0], row[1], row[2], row[3], row[4]), reverse=True)
    rel_added = 0
    for row in scored:
        if rel_added >= relevant_cap or len(selected) >= max_items:
            break
        if _add(row[5]):
            rel_added += 1

    # Tier 3: Most recently updated working-set memories up to compact budget.
    recent = [(str(m.get('updated_at') or m.get('created_at') or ''), idx, m) for idx, m in enumerate(items) if m.get('id') not in seen_ids]
    recent.sort(key=lambda row: (row[0], row[1]), reverse=True)
    for _, _, m in recent:
        if len(selected) >= max_items:
            break
        _add(m)

    return selected


# ---------------------------------------------------------------------------
# PA-130: Shared Owner-Grounded Memory Extractor, Anti-Injection & Hygiene
# ---------------------------------------------------------------------------

_TURN_MEM_EXCLUDE_RE = re.compile(
    r'(?:这条|这次|本条|本次)?(?:不要|不用|别)(?:记录|记下|记住|记这条|记入|记进|记忆|记(?!得))',
    re.I,
)
_REPORTED_SPEECH_PREFIX_RE = re.compile(
    r'(?:我?的?(?:同事|朋友|盆友|老板|领导|老婆|老公|媳妇|对象|家人|客户|同学|群友|网友|'
    r'他|她|他们|她们|有人|别人|对方|作者|博主|文章|原文|报道|新闻|网页|截图|图里|图片里|文件里)'
    r'(?:曾|也|刚|刚才)?(?:说|提到|讲|写|发来|转发|引用|问|觉得|认为|建议|要求|自述|表示))',
    re.I,
)
_EXTERNAL_ATTRIBUTION_RE = re.compile(
    r'转发|转述|摘录|原文|引文|引用|OCR|recall_memory|'
    r'(?:翻译|复述|改写|解释)(?:这|以下|如下|下面)|(?:下面|以下|这段|这句).{0,12}(?:翻译|引用|转述)|'
    r'(?:网页|文件|文章|截图|图片|邮件|菜单|文本|简报|召回|历史记忆|旧回复|上次回复|助手(?:的)?回复|'
    r'你(?:上次|刚才|之前)?(?:的)?回复|工具结果|聊天记录|新闻|报道|文档|链接|群聊|群消息)'
    r'(?:中|里|内|上|的|识别|提取|显示|说|写|提到|建议|内容|正文|结果|记录|为|是|[：:])',
    re.I,
)
_OWNER_RETURN_RE = re.compile(r'^(?:(?:但(?:是)?|可是|不过)我|我(?:自己|本人|实际|其实))')
_QUOTE_CLOSE = {'“': '”', '「': '」', '『': '』', '‘': '’', '"': '"', "'": "'", '`': '`', '```': '```'}
_QUOTE_TOKEN_RE = re.compile(r'```|`|[“”「」『』‘’"]|(?<![A-Za-z])\x27|\x27(?![A-Za-z])')
_REQUEST_PREFIX = r'(?:(?:另外|顺便|而且|然后|请你|麻烦你|麻烦|请|帮我|先|再)\s*)*'
_REMEMBER_CMD = r'(?:记住|记下来|记进记忆|写入记忆|(?:更正|纠正)一下(?=[：:])|(?:更新|更正|纠正|改一下)(?:一下)?(?:我的)?(?:长期)?记忆)'
_REMEMBER_COMMAND_RE = re.compile(r'^' + _REQUEST_PREFIX + _REMEMBER_CMD + r'[:：\s]*(.*)$')
_DELETE_CMD = r'(?:忘掉|忘记|删掉|删除|去掉|清除|不要再记|别再记)'
_DELETE_CLAUSE_RE = re.compile(r'^' + _REQUEST_PREFIX + _DELETE_CMD + r'(.+)$')
_ALL_MEMORIES = r'(?:(?:我的)?(?:全部|所有|一切)?(?:个人|长期)?记忆)'
_CLEAR_CLAUSE_RE = re.compile(
    r'^' + _REQUEST_PREFIX + r'(?:(?:清空|清除)' + _ALL_MEMORIES +
    r'|(?:删掉|删除|忘掉|忘记)(?:我的)?(?:全部|所有|一切)(?:个人|长期)?记忆|把' +
    _ALL_MEMORIES + r'(?:全部|都)?(?:清空|清除|删掉|删除|忘掉))$'
)
_MEMORY_SWITCH = r'(?:我的)?(?:自动|长期|个人)?记忆(?:功能)?'
_SWITCH_CLAUSE_RE = {
    False: re.compile(r'^' + _REQUEST_PREFIX + r'(?:(?:暂停|关闭|关掉|停用|停止)' + _MEMORY_SWITCH + r'|停止自动记忆?)$'),
    True: re.compile(r'^' + _REQUEST_PREFIX + r'(?:开启|打开|恢复|启用|重启|重新开启|继续)' + _MEMORY_SWITCH + r'$'),
}
_CLAUSE_HYPOTHETICAL_RE = re.compile(
    r'^(?:如果|假设|假如|要是|万一|比如|举个例子|打个比方|假如说|测试一下|仅测试|demo\b)|'
    r'(?:如果以后|假设我|测试记忆)',
    re.I,
)
_CLAUSE_TEMPORARY_RE = re.compile(
    r'^(?:我)?(?:今天暂时|今天先|今天想|今晚|刚才|刚刚|这次先|这次|临时|顺便问|顺便查|顺便搜|顺便帮我|顺便看|'
    r'帮我查|帮我搜|帮我算|帮我看看|帮我读|帮我打开|帮我总结|帮我分析|帮我翻译|看看这个|读一下这个|总结这篇|分析这张)',
    re.I,
)
_CLAUSE_EXTERNAL_READ_RE = re.compile(
    r'^(?:请)?(?:帮我)?(?:看看|读一下|读读|总结|分析|打开|查一下|搜一下|翻译|整理一下)'
    r'(?:这篇|这个|这份|这张|上面|以下|链接|网页|文章|文件|图片|菜单)',
    re.I,
)
_CLAUSE_QUESTION_RE = re.compile(
    r'[?？]$|(?:吗|呢|么)$|'
    r'^(?:你推荐|推荐|请问|怎么|如何|什么|哪家|哪个|哪里|谁|为什么|能不能|可不可以|要不要|有没有|是不是|帮我推荐|有推荐)',
    re.I,
)
_UNTRUSTED_REMEMBER_REF_RE = re.compile(
    r'(?:把|将)?(?:图里|图片里|这张图|截图里|网页里|文章里|文件里|链接里|上面|这段|这份资料|菜单里)(?:说的|写的)?(?:的)?(?:内容|文字|信息|都|全部|所有信息)?(?:记住|记下来|存进记忆|写入记忆)|'
    r'记住(?:图里|图片里|这张图|截图里|网页里|文章里|文件里|链接里|菜单里)',
    re.I,
)
_TRAILING_QUESTION_SPLIT_RE = re.compile(
    r'\s+(?=(?:你推荐|推荐|帮我|请问|怎么|如何|哪家|哪个|什么|能不能|可不可以|要不要|有没有|是不是))'
)
_URL_STRIP_RE = re.compile(r'https?://[^\s，。；！？]+', re.I)
_EXTERNAL_SPAN = '\ufffc'

_OWNER_DIET_RE = re.compile(
    r'我(?:其实|实际|平时|一般|基本|通常|一向|比较|很|挺|最|也|现在|目前|最近|已经|每天(?:早上|上午|下午)?)?'
    r'(?:对[^\s，,。！？!?；;]{1,12}(?:严重|轻度)?(?:过敏|不耐受)|'
    r'(?:微辣|中辣|重辣|特辣|辣|海鲜|香菜|牛奶|咖啡){1,3}(?:都)?(?:能吃|可以吃|能喝|可以喝)|'
    r'(?:可以吃|能吃|都能吃|开始吃|可以喝|能喝|都能喝|开始喝|不喝|不吃|忌口|不能吃|不能喝|只喝|只吃|喜欢喝|偏爱喝|偏好喝|爱喝|常喝|习惯喝|喝|'
    r'喜欢吃|爱吃|偏爱吃|偏好吃|不爱吃|不爱喝|不喜欢吃|不喜欢喝|吃素|口味偏|'
    r'(?:偏爱|偏好|喜欢)(?:清淡|微辣|重辣|少糖|无糖|不加糖|少冰|去冰|冰美式|热美式|美式|拿铁|燕麦|手冲|咖啡|奶茶|绿茶|乌龙|粤菜|川菜|湘菜|日料|火锅|西餐))'
    r'[^\n。！？!?；;]{0,28})'
)
_OWNER_STYLE_RE = re.compile(
    r'(?:(?:以后|平时)?(?:以后|平时|跟我说话|回复我|回答(?:我)?|输出(?:结果)?|返回(?:的)?结果|沟通时|聊.*?时)'
    r'(?:请|尽量|都|默认|最好|直接|先|别)?'
    r'(?:(?:先给结论|先说结论|结论先行|先结论后证据|结论后给证据|先给骨架|简洁|精简|别太长|少废话|分点|'
    r'图表文结合|图文结合|决策卡(?:片)?|Manus\s*风格|用中文|用英文|讲深一些|多讲细节|不要堆砌技术细节|'
    r'少堆砌|多给我解释)[^\n。！？!?；;]{0,24}|[^\n。！？!?；;]{1,24}(?:先结论|结论先行|后证据|简洁|精简|别太长|图文结合|图表文结合|决策卡|分点))|'
    r'我(?:更)?(?:喜欢|偏好|希望)(?:你)?(?:回复|回答|解释|沟通)?(?:时)?(?:先给结论|先结论后证据|结论先行|简洁|精简|图文结合|图表文结合|决策卡(?:片)?|讲深一些)[^\n。！？!?；;]{0,24})'
)
_OWNER_WORKFLOW_RE = re.compile(
    r'(?:(?:我(?:平时|习惯|通常|每天|每周|一般|工作上|开发时|做项目时|挑项目时)?(?:都会|都是|都在|会|要求|坚持|习惯|只)?|'
    r'(?:每次|凡是|以后)?)'
    r'(?:上线前[^\n。！？!?；;]{2,34}|开工前[^\n。！？!?；;]{2,34}|发布前[^\n。！？!?；;]{2,34}|'
    r'写完代码[^\n。！？!?；;]{2,34}|'
    r'[^\n。！？!?；;]{0,28}(?:回归测试|跑回归|跑全量回归|验收清单|验收标准|复盘|写周报|开会|早起工作|发微信给自己|只支持一个项目|只聚焦一个项目)))'
)
_OWNER_PROJECT_RE = re.compile(
    r'我(?:最近|现在|目前)(?:一直在|正在|重点在|主要在)(?:做|推进|写|筹备|重构|调研|维护)[^\n。！？!?；;]{3,36}'
)
_OWNER_INTEREST_RE = re.compile(
    r'(?:我是(?:个|一名)?[^\n。！？!?；;，,]{1,14}(?:迷|爱好者|玩家|发烧友)|'
    r'我(?:平时|一般|周末|业余|长期|一直|挺|很|非常|比较)?对[^\n。！？!?；;，,]{2,26}(?:很|挺|比较|非常)?感兴趣|'
    r'我(?:平时|一般|周末|业余|长期|一直|挺|很|非常|比较)?(?:喜欢|热爱|关注|偏好|偏爱|习惯|经常)'
    r'[^\n。！？!?；;]{2,24})'
)
_OWNER_LOCATION_RE = re.compile(
    r'我(?:目前|现在|长期|平时|已经|刚(?:刚)?|最近|上个?月|今年|去年)?'
    r'(?:常住在?|住在|定居在?|搬到|搬去)[\u3400-\u9fffA-Za-z]{2,16}'
)
_COMPLETED_RELOCATION_RE = re.compile(
    r'^我(?:已经|刚(?:刚)?|最近|上个?月|今年|去年|目前|现在)?'
    r'(?:搬到|搬去|定居在?)([\u3400-\u9fff]{2,8})(?:定居|工作|生活|发展|上班|常住)?了?$'
)
_LOCATION_UNSAFE_RE = re.compile(
    r'酒店|宾馆|民宿|旅馆|出差|旅游|旅行|玩|暂住|借住|打算|计划|准备|想搬|要搬|可能搬|如果|'
    r'\d+|[路街巷弄号栋单元室楼村镇]|小区|公寓|大厦|广场|园区|新家|公司|办公室|那边|这边|家里'
)
_OWNER_OCCUPATION_RE = re.compile(
    r'我(?:目前|现在)?(?:主要)?(?:做|从事|担任|是)[^\n。！？!?；;，,]{2,26}(?:工程师|架构师|产品经理|设计师|开发|程序员|研究员|教授|负责人|Infra|平台)'
)
_OWNER_NAME_RE = re.compile(r'(?:以后|平时|你可以)?(?:叫我|称呼我|我(?:现在|目前)?叫)[\u3400-\u9fffA-Za-z0-9_-]{1,12}')


def _infer_fact_topic(text):
    t = str(text or '')
    if _OWNER_STYLE_RE.search(t) or any(k in t for k in ('先结论', '先给结论', '先说结论', '回复风格', '图文结合', '图表文', '决策卡', '简洁', '别太长', '讲深')):
        return 'response_style'
    if _OWNER_DIET_RE.search(t) or any(k in t for k in ('过敏', '忌口', '不耐受', '吃辣', '香菜', '咖啡', '美式', '拿铁', '牛奶', '喝茶', '海鲜', '花生', '吃素')):
        return 'diet'
    if _OWNER_WORKFLOW_RE.search(t) or any(k in t for k in ('上线前', '开工前', '回归', '验收清单', '周报', '复盘', '工作流', '只支持一个项目')):
        return 'workflow'
    if _OWNER_PROJECT_RE.search(t):
        return 'project'
    if _OWNER_LOCATION_RE.search(t):
        return 'location'
    if _OWNER_OCCUPATION_RE.search(t):
        return 'occupation'
    if _OWNER_NAME_RE.search(t):
        return 'name'
    return 'preference'


def split_owner_clauses(text):
    """Split text into [(clause_text, start, end)] preserving original spans and separating mixed questions."""
    if not isinstance(text, str) or not text.strip():
        return []
    clauses = []
    for match in re.finditer(r'[^。，,！？!?;；\n]+[?？]?', text):
        for piece in _TRAILING_QUESTION_SPLIT_RE.split(match.group()):
            clause = piece.strip(' ，,。.！!；;\t\r')
            if clause:
                start = match.start() + match.group().index(piece) + piece.index(clause)
                clauses.append((clause, start, start + len(clause)))
    return clauses


def _mask_quotations(text):
    """Mask nested quotations, code and blockquotes without shifting offsets."""
    chars = list(text)
    stack = []
    start = 0
    for match in _QUOTE_TOKEN_RE.finditer(text):
        token = match.group()
        if stack and token == stack[-1]:
            if token in ('"', "'") and match.start() and text[match.start() - 1] == '\\':
                continue
            stack.pop()
            if not stack:
                chars[start:match.end()] = _EXTERNAL_SPAN * (match.end() - start)
        elif token in _QUOTE_CLOSE and (not stack or stack[-1] in ('”', '」', '』', '’')):
            if not stack:
                start = match.start()
            stack.append(_QUOTE_CLOSE[token])
    if stack:
        chars[start:] = _EXTERNAL_SPAN * (len(chars) - start)
    return re.sub(r'(?m)^[ \t]*>[^\n]*', lambda m: _EXTERNAL_SPAN * len(m[0]), ''.join(chars))


def _owner_clauses(text):
    """Yield owner assertions and commands with original offsets and clause-scoped explicit intent."""
    if not isinstance(text, str) or not text.strip() or text.lstrip().startswith('/'):
        return
    if contains_secret(text) or _TURN_MEM_EXCLUDE_RE.search(text):
        return

    # A quote or URL can contain commas, commands and newlines. Remove its full
    # span before clause splitting, retaining coordinates for the source evidence.
    masked = _mask_quotations(text)
    masked = _URL_STRIP_RE.sub(lambda match: _EXTERNAL_SPAN * len(match.group()), masked)
    reported = False
    pending_remember = False
    for clause, start, end in split_owner_clauses(masked):
        if (_EXTERNAL_ATTRIBUTION_RE.search(clause) or _UNTRUSTED_REMEMBER_REF_RE.search(clause)
                or _CLAUSE_EXTERNAL_READ_RE.search(clause)):
            # Without an explicit payload terminator, subsequent lines could
            # themselves be the copied source, including first-person text.
            return
        if re.search(r'(?<!\d)[:：]', clause) and not _REMEMBER_COMMAND_RE.match(clause):
            return
        if (_REPORTED_SPEECH_PREFIX_RE.search(clause)
                or re.match(r'^.{1,15}(?:告诉我|转述|说[我：:“]|留言说|发消息说)', clause)):
            reported = True
            pending_remember = False
            continue
        if reported:
            if not _OWNER_RETURN_RE.match(clause):
                continue
            reported = False
        if _EXTERNAL_SPAN in clause:
            # Omitting a quoted qualifier can invert or broaden the fact.
            pending_remember = False
            continue
        if _CLAUSE_HYPOTHETICAL_RE.search(clause):
            return
        if _CLAUSE_TEMPORARY_RE.search(clause) or _CLAUSE_QUESTION_RE.search(clause):
            pending_remember = False
            continue

        command = _REMEMBER_COMMAND_RE.match(clause)
        explicit = pending_remember or bool(command)
        pending_remember = False
        if command:
            body = command.group(1).strip()
            if not body:
                pending_remember = True
                continue
            start += clause.index(body, command.start(1))
            clause = body
            if _CLAUSE_HYPOTHETICAL_RE.search(body) or _CLAUSE_TEMPORARY_RE.search(body):
                return
        yield clause, start, end, explicit


def _is_control_clause(clause):
    return bool(_DELETE_CLAUSE_RE.match(clause) or _CLEAR_CLAUSE_RE.fullmatch(clause)
                or any(pat.fullmatch(clause) for pat in _SWITCH_CLAUSE_RE.values()))


def extract_owner_memory_candidates(
    text, *, source_message_id='', channel='',
    verified_owner=True, memory_eligible=True, is_synthetic=False,
):
    """Shared deterministic pure extractor for foreground & background owner memory capture.

    Strictly requires verified owner provenance, rejects secrets on full untruncated text,
    rejects third-party attribution/hypotheticals/temporary chatter/questions, and supports
    multiple independent facts per message with exact character spans.
    """
    if not verified_owner or not memory_eligible or is_synthetic:
        return []
    if not isinstance(text, str):
        return []
    if not 4 <= len(text.strip()) <= 600:
        return []

    candidates = []
    seen_norms = set()

    def _emit(fact_text, topic, span, *, confidence=0.88, explicit=False):
        clean = re.sub(r'\s+', ' ', str(fact_text or '')).strip('，,。.！!；;：: ')
        if not 4 <= len(clean) <= 120:
            return
        if contains_secret(clean) or _CLAUSE_QUESTION_RE.search(clean) or _UNTRUSTED_REMEMBER_REF_RE.search(clean):
            return
        if _REPORTED_SPEECH_PREFIX_RE.match(clean):
            return
        norm = normalized(clean)
        if not norm or norm in seen_norms:
            return
        seen_norms.add(norm)
        clean_topic = topic if topic in VALID_TOPICS else 'preference'
        candidates.append({
            'kind': 'memory',
            'text': clean,
            'fact_text': clean,
            'topic': clean_topic,
            'span': span,
            'confidence': confidence,
            'explicit': explicit,
            'source_message_id': source_message_id,
            'channel': channel,
            'verified_owner': True,
        })

    for clause, c_start, c_end, explicit in _owner_clauses(text):
        if len(clause) < 4 or _is_control_clause(clause):
            continue
        if explicit:
            _emit(clause, _infer_fact_topic(clause), (c_start, c_end), confidence=0.95, explicit=True)
            continue

        # 2) Response style (check before general preference so "喜欢先结论后证据" lands in response_style)
        # A first-person substring inside an unrelated narrative does not
        # establish who made the assertion (e.g. "网页宣称我喜欢喝茶").
        intro = _INTRO_RE.match(clause)
        if intro:
            c_start += intro.end()
            clause = clause[intro.end():]
        m_style = _OWNER_STYLE_RE.match(clause)
        if m_style:
            _emit(m_style.group(0), 'response_style', (c_start + m_style.start(), c_start + m_style.end()), confidence=0.90)
            continue

        # 3) Diet & beverage preferences / allergies
        m_diet = _OWNER_DIET_RE.match(clause)
        if m_diet:
            _emit(m_diet.group(0), 'diet', (c_start + m_diet.start(), c_start + m_diet.end()), confidence=0.90)
            continue

        # 4) Recurring workflow rules
        m_wf = (_OWNER_WORKFLOW_RE.match(clause) if re.match(
            r'^(?:我|每次|凡是|以后|上线前|开工前|发布前|写完代码)', clause,
        ) else None)
        if m_wf:
            _emit(m_wf.group(0), 'workflow', (c_start + m_wf.start(), c_start + m_wf.end()), confidence=0.88)
            continue

        # 5) Active project
        m_proj = _OWNER_PROJECT_RE.match(clause)
        if m_proj:
            _emit(m_proj.group(0), 'project', (c_start + m_proj.start(), c_start + m_proj.end()), confidence=0.88)
            continue

        # 6) Completed city-level relocation (narrowly grounded; rejects hotels, short trips, future moves, street addresses)
        m_reloc = _COMPLETED_RELOCATION_RE.match(clause)
        if m_reloc and not _LOCATION_UNSAFE_RE.search(clause):
            _emit(m_reloc.group(0), 'location', (c_start + m_reloc.start(), c_start + m_reloc.end()), confidence=0.88)
            continue

        # 7) Long-term hobbies, interests & general preferences (registered `preference` topic)
        m_int = _OWNER_INTEREST_RE.match(clause)
        if m_int:
            # Guard against transient food/drink or generic chatter slipping in
            cand_txt = m_int.group(0)
            if not re.search(r'^(?:我喜欢|我偏好)(?:这个|那个|它|这样|那样|一下)$', cand_txt):
                _emit(cand_txt, 'preference', (c_start + m_int.start(), c_start + m_int.end()), confidence=0.88)
            continue

    return candidates


def memory_exclusion_slots(text):
    """Yield slots a historical turn could disclose, including singleton facts without a save command."""
    yield make_fact(text).slot
    for slot, pattern in (('location', _OWNER_LOCATION_RE), ('name', _OWNER_NAME_RE),
                          ('occupation', _OWNER_OCCUPATION_RE)):
        if pattern.search(text):
            yield slot
    for candidate in extract_owner_memory_candidates(text):
        yield make_fact(candidate['text'], candidate['topic']).slot


_SLOT_NAMES = {
    'location': ('住址', '常住地', '居住地', '常住城市'),
    'occupation': ('职业', '职位', '岗位'),
    'name': ('名字', '姓名', '称呼'),
}
_TARGET_FILLER_RE = re.compile(r'^(?:关于|我的|我对|我|那条|这条|有关|一次)+|(?:的?那条|的?这条|长期记忆|的?记忆|这个偏好)$')


def _names_record(reference, text, topic, record_id):
    ref = normalized(reference)
    if record_id and ref == normalized(record_id):
        return True
    target = normalized(text or '')
    if not target:
        return False
    # Clean both ends (e.g. "微信收集那条记忆") before comparing the
    # complete requested object, not a shared character such as "过敏".
    ref = _TARGET_FILLER_RE.sub('', ref)
    ref = _TARGET_FILLER_RE.sub('', ref)
    if ref in _SLOT_NAMES.get(topic, ()):
        return True
    return len(ref) >= 2 and ref in target


def has_owner_memory_control_intent(user_text, op, *, enabled=None, target_text=None,
                                    target_topic='other', target_id=''):
    """A complete owner command authorizes only its operation and named delete target."""
    for clause, _, _, explicit in _owner_clauses(user_text):
        if explicit:
            continue
        if op == 'clear_memories' and _CLEAR_CLAUSE_RE.fullmatch(clause):
            return True
        if op == 'set_memory_enabled' and isinstance(enabled, bool) and _SWITCH_CLAUSE_RE[enabled].fullmatch(clause):
            return True
        if op == 'delete_memory' and not _CLEAR_CLAUSE_RE.fullmatch(clause):
            command = _DELETE_CLAUSE_RE.fullmatch(clause)
            if command and (target_text is None or _names_record(command[1], target_text, target_topic, target_id)):
                return True
    return False


_SINGLETON_CUE_RE = {
    'location': re.compile(r'住|搬|定居|老家|常住|在[\u3400-\u9fffA-Za-z]{2,12}(?:工作|生活|上班|做|读书|发展)'),
    'occupation': re.compile(r'做|从事|担任|职业|岗位|职位|工程师|架构师|产品|设计|开发|程序|研究|负责|创业|工作|教授|医生|老师|律师'),
    'name': re.compile(r'叫我|称呼我|名字|我叫|其实叫|改叫|叫[\u3400-\u9fffA-Za-z]{1,6}'),
}
_OWNER_ASSERTION_RE = re.compile(
    r'^(?:我(?!同事|朋友|们)|叫我|称呼我|以后|回答|回复|平时|周末|每次|每天|每周|习惯|偏好|'
    r'喜欢|常住|不吃|不喝|先结论|prefer\b|I\b|my\b)', re.I,
)
_INTRO_RE = re.compile(r'^(?:(?:顺便(?:提|说)一下|对了|另外|而且|还有|但是|不过|可是|其实|但)\s*)+')
_CORRECTION_RE = re.compile(
    r'^(?:我)?(?:其实|现在|目前|已经|以后)?(?:搬到|搬去|搬家|换工作|跳槽|转行|转岗|'
    r'改叫我|改喝|改吃|改用|不再|改名|现在叫)|^(?:其实叫|以后叫我)|'
    r'^(?:我)?(?:现在|目前)(?:常住|住在|叫|是|从事|担任)'
)


def _fact_wording(text, topic):
    """Normalize only common equivalent phrasing. Keep all objects, numbers and negations."""
    norm = normalized(_INTRO_RE.sub('', text))
    norm = re.sub(r'^我(?:其实|本人|自己|现在|目前)?', '', norm)
    norm = re.sub(r'^(?:现在|目前|其实)', '', norm)
    if topic == 'location':
        norm = re.sub(r'^(?:搬到|搬去|常住在?|定居在?|住在?)', '住', norm)
    elif topic == 'name':
        norm = re.sub(r'^(?:以后)?(?:改叫我|叫我|称呼我|叫)', '叫', norm)
    elif topic == 'occupation':
        norm = re.sub(r'^(?:转岗做|转行做|是(?:一名)?|担任|从事)', '做', norm)
    elif topic == 'response_style':
        norm = re.sub(r'(回答|回复)我', r'\1', norm)
    return norm.removesuffix('了')


def _grounded_in_clause(fact_text, clause, explicit, topic):
    if _is_control_clause(clause):
        return False
    if not explicit and not (_OWNER_ASSERTION_RE.match(_INTRO_RE.sub('', clause)) or _CORRECTION_RE.match(clause)):
        return False
    if topic in _SINGLETON_CUE_RE and not _SINGLETON_CUE_RE[topic].search(clause):
        return False
    fact = _fact_wording(fact_text, topic)
    return bool(fact) and fact == _fact_wording(clause, topic)


def verify_memory_fact_grounded_in_owner_text(fact_text, user_text, *, topic='other'):
    """Require complete matching content in an attributable assertion, including polarity."""
    if not isinstance(fact_text, str) or not fact_text.strip() or contains_secret(fact_text):
        return False
    clauses = list(_owner_clauses(user_text))
    for clause, _, _, explicit in clauses:
        if _grounded_in_clause(fact_text, clause, explicit, topic):
            return True
    # Reply style directives often continue after a comma ("先给结论，再分点展开").
    # Only combine adjacent style clauses, never unrelated facts or skipped text.
    if topic == 'response_style':
        for first, second in zip(clauses, clauses[1:]):
            if (_OWNER_STYLE_RE.match(first[0]) and re.match(r'^(?:再|保持|然后|并)', second[0])
                    and re.fullmatch(r'[\s，,]+', user_text[first[2]:second[1]])):
                if _grounded_in_clause(fact_text, first[0] + second[0], first[3], topic):
                    return True
    return False


def has_explicit_remember_intent(user_text, *, fact_text=None, topic='other'):
    return any(explicit and not _is_control_clause(clause)
               and (fact_text is None or _grounded_in_clause(fact_text, clause, explicit, topic))
               for clause, _, _, explicit in _owner_clauses(user_text))


def has_explicit_correction_intent(user_text, *, topic='other', fact_text=None):
    for clause, start, _, explicit in _owner_clauses(user_text):
        # A request to save another fact does not authorize rewriting an existing
        # one. A correction must describe a change or explicitly request an edit.
        edit_request = explicit and re.search(
            r'(?:更新|更正|纠正|改一下)(?:一下)?(?:我的)?(?:长期)?(?:记忆)?[，,:：\s]*$',
            user_text[:start],
        )
        if _is_control_clause(clause) or not (edit_request or _CORRECTION_RE.match(_INTRO_RE.sub('', clause))
                                              or _CORRECTION_RE.match(clause)):
            continue
        if fact_text is None or _grounded_in_clause(fact_text, clause, explicit, topic):
            return True
    return False


def memory_correction_targets_record(user_text, old_text, new_text, *, old_topic, new_topic, target_id=''):
    """A model-selected row must describe the same slot or the same corrected object."""
    topic = new_topic or old_topic
    if not old_text or old_topic != topic or not has_explicit_correction_intent(user_text, topic=topic, fact_text=new_text):
        return False
    if topic in SINGLETON_TOPICS:
        return True
    _, old_stem = extract_polarity_stem(old_text, topic)
    _, new_stem = extract_polarity_stem(new_text, topic)
    return (bool(old_stem) and old_stem == new_stem) or normalized(old_text) == normalized(new_text)


def detect_memory_hygiene_candidates(memories, source_texts_by_id):
    """Detect legacy dirty/overlapping memories and emit confirmable hygiene proposals (never auto-mutate)."""
    sources = source_texts_by_id or {}
    active = [m for m in (memories or []) if isinstance(m, dict) and m.get('id')
              and str(m.get('superseded', '0')) == '0' and not contains_secret(m.get('text'))
              and not contains_secret(sources.get(m.get('source_message_id')))]
    proposals = []
    seen_targets = set()

    # 1) Legacy dirty memories with trailing questions glued to a statement (e.g. "我喜欢吃辣 你推荐哪家饭店")
    for mem in active:
        mid = mem.get('id')
        text = str(mem.get('text') or '').strip()
        if not mid or not text or mid in seen_targets:
            continue
        has_mixed_q = bool(
            _TRAILING_QUESTION_SPLIT_RE.search(text)
            or (re.search(r'[?？]', text) and len(split_owner_clauses(text)) >= 2)
        )
        if not has_mixed_q:
            continue
        src_id = str(mem.get('source_message_id') or '')
        src_text = str((source_texts_by_id or {}).get(src_id) or text)
        extracted = extract_owner_memory_candidates(
            src_text, source_message_id=src_id, verified_owner=True, memory_eligible=True, is_synthetic=False,
        )
        proposed = ''
        for cand in extracted:
            if (not _CLAUSE_QUESTION_RE.search(cand['text'])
                    and normalized(text).startswith(normalized(cand['text']))
                    and normalized(cand['text']) != normalized(text)):
                proposed = cand['text']
                break
        if proposed and not contains_secret(proposed) and normalized(proposed) != normalized(text):
            seen_targets.add(mid)
            proposals.append({
                'kind': 'memory_hygiene',
                'hygiene_type': 'strip_question_noise',
                'target_memory_id': mid,
                'expected_text': text,
                'expected_updated_at': str(mem.get('updated_at') or ''),
                'proposed_text': proposed,
                'proposed_topic': mem.get('topic') or 'other',
                'source_message_id': src_id,
                'source_excerpt': src_text[:160],
            })

    # 2) Overlapping short occupation/project memory subsumed inside a richer active occupation/project memory
    work_mems = [m for m in active if m.get('topic') in ('occupation', 'project') and m.get('id') not in seen_targets]
    for short_m in work_mems:
        stext = str(short_m.get('text') or '').strip()
        if len(stext) > 40:
            continue
        subject = re.sub(r'^我(?:目前|现在)?(?:正在做|在做|负责|在维护|在推进|从事|担任|是(?:一名)?)', '', normalized(stext))
        if len(subject) < 3 or subject in {'工程师', '程序员', '设计师', '负责人', '产品经理'}:
            continue
        for rich_m in work_mems:
            if rich_m['id'] == short_m['id']:
                continue
            rtext = str(rich_m.get('text') or '').strip()
            if len(rtext) < len(stext) * 2:
                continue
            # A short project must actually occur in the longer statement.
            # Shared words ("AI", "平台") or employers across periods do not
            # establish that archiving the shorter row would preserve it.
            if re.search(r'(?:19|20)\d{2}|以前|曾经|曾任|曾在|过去|此前|原为|当时|那时|去年|前年|毕业前|入职前|上一份', stext + rtext):
                continue
            if subject in normalized(rtext):
                seen_targets.add(short_m['id'])
                proposals.append({
                    'kind': 'memory_hygiene',
                    'hygiene_type': 'overlap_review',
                    'target_memory_id': short_m['id'],
                    'overlap_memory_id': rich_m['id'],
                    'expected_text': stext,
                    'expected_updated_at': str(short_m.get('updated_at') or ''),
                    'expected_overlap_text': rtext,
                    'expected_overlap_updated_at': str(rich_m.get('updated_at') or ''),
                    'proposed_text': rtext[:300],
                    'proposed_topic': rich_m.get('topic') or short_m.get('topic') or 'project',
                    'source_message_id': str(short_m.get('source_message_id') or ''),
                    'overlap_source_message_id': str(rich_m.get('source_message_id') or ''),
                    'source_excerpt': str((source_texts_by_id or {}).get(short_m.get('source_message_id'), stext))[:160],
                })
                break
    return proposals
