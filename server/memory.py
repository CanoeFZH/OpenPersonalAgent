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

SECRET = re.compile(
    r'密码|密钥|口令|验证码|身份证|银行卡|手机号|手机号码|详细住址|'
    r'API.?key|access.?token|sk-[\w-]{8,}|AIza[0-9A-Za-z_-]{16,}|'
    r'[\w.+-]+@[\w.-]+\.\w+|\d{7,}',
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
    r'secret[\s_-]?key|client[\s_-]?secret|(?<![A-Za-z])token)(?:\s*[：:=是为]\s*|\s+))'
    # A copied assignment may end midway through a quoted value. Mask that
    # line as well, and allow quotes or parentheses inside an unquoted value.
    r'(?:"(?:\\[^\n]?|[^"\\\n])*"?|\'(?:\\[^\n]?|[^\'\\\n])*\'?|'
    r'[^\s，,。；;！？）】」"\'][^\s，,。；;！？）】」]*)',
    re.I,
)
CASE_EMAIL_RE = re.compile(r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}')
CASE_ID_CARD_RE = re.compile(
    r'(?<!\d)\d{6}[\s-]?(?:19|20)\d{2}[\s-]?(?:0[1-9]|1[0-2])[\s-]?(?:0[1-9]|[12]\d|3[01])[\s-]?\d{3}[\dxX](?!\d)'
)
CASE_CN_MOBILE_RE = re.compile(r'(?<!\d)(?:\+?86[\s-]?)?1[3-9]\d(?:[\s-]?\d){9}(?!\d)')
CASE_SPACED_DIGITS_RE = re.compile(r'(?<!\d)(?!20\d\d-\d\d-\d\d)(?:\d[\s-]?){11,22}\d(?!\d)')
CASE_LONG_DIGITS_RE = re.compile(r'(?<!\d)\d{7,}(?!\d)')
CASE_RESIDUAL_SECRET_RE = re.compile(
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|'
    r'[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|(?<!\d)\d{7,}(?!\d)',
    re.I,
)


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
    _sub(CASE_CN_MOBILE_RE, '[已脱敏手机号]')
    _sub(CASE_SPACED_DIGITS_RE, '[已脱敏号码]')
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
_NEGATION_RE = re.compile(r'不|没|无|别|勿|非|未|讨厌|拒绝')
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


def is_near_duplicate(existing_text, new_text, topic='other'):
    """Conservatively detect same-topic paraphrase/elaboration duplicates without false merges."""
    if topic in SINGLETON_TOPICS:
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

    shorter, longer = (norm_a, norm_b) if len(norm_a) <= len(norm_b) else (norm_b, norm_a)
    if len(shorter) >= 4 and len(longer) <= len(shorter) * 3:
        idx = longer.find(shorter)
        if idx != -1:
            # Block polarity inversion like "吃素" inside "不吃素".
            if idx == 0 or longer[idx - 1] not in _NEGATION_PREFIX_CHARS:
                return True

    # Bigram Dice similarity requires matching polarity so "喜欢香菜" never merges with "不喜欢香菜".
    if bool(_NEGATION_RE.search(norm_a)) != bool(_NEGATION_RE.search(norm_b)):
        return False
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
