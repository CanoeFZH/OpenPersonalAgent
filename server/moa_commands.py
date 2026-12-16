"""Deterministic /moa command parser, smart auto-router, role sanitizer, multi-engine resolver, and IM-neutral formatters."""
import re

from . import memory as personal
from .wechat_format import format_wechat_text, safe_text_prefix, scrub_file_links

MOA_MODES = ('subagents', 'workflow', 'swarm')
MOA_ENGINES = ('auto', 'antigravity', 'codex', 'deepseekharness')
MOA_CONCRETE_ENGINES = ('antigravity', 'codex', 'deepseekharness')
MOA_RUNNABLE_ENGINES = MOA_CONCRETE_ENGINES

MOA_MODE_LABELS = {
    'subagents': '并行子代理',
    'workflow': '动态工作流',
    'swarm': '蜂群协作',
}

MOA_ENGINE_LABELS = {
    'auto': '跟随当前模型',
    'antigravity': 'Antigravity（AGY）',
    'codex': 'Codex 原生多代理',
    'deepseekharness': 'DeepSeek 原生子代理',
}

MOA_ENGINE_SHORT = {
    'auto': '自动',
    'antigravity': 'AGY',
    'codex': 'Codex',
    'deepseekharness': 'DeepSeek',
}

MOA_JOB_STATUS_LABELS = {
    'queued': '排队中',
    'running': '多代理执行中',
    'done': '已完成',
    'failed': '执行失败',
    'cancelled': '已取消',
}

MOA_STAGE_LABELS = {
    'queued': '排队等待后台 MOA 执行器',
    'preparing': '初始化隔离环境',
    'delegating': '多代理并行执行中',
    'synthesizing': '汇总专家结论中',
    'done': '已完成',
    'cancelling': '正在停止',
    'interrupted': '服务重启中断',
    'failed': '执行失败',
    'cancelled': '已取消',
}

_PREFIX_RE = re.compile(r'^/moa(?:\s+|[:：]\s*|(?=[^\x00-\x7f])|$)(.*)$', re.IGNORECASE | re.DOTALL)
_AT_ENGINE_RE = re.compile(r'^@([^\s:：]+)(?:\s+|[:：]\s*|$)(.*)$', re.DOTALL)
_FLAG_ENGINE_RE = re.compile(r'^--engine(?:=|\s+)([^\s]+)(?:\s+|$)(.*)$', re.IGNORECASE | re.DOTALL)
_JOB_ID_RE = re.compile(r'^#?(?:m-?)?(\d{1,6})$', re.IGNORECASE)
_URL_RE = re.compile(r'(?:https?://|file://|(?<![A-Za-z0-9:])//[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\[链接\])', re.IGNORECASE)

# ---- Smart MOA Auto-Route Negative Guards ----
# 1) Explicit local assistant actions, schedules, routines, memories, weather/clock, feedback/case, local media, opt-outs.
_AUTO_ROUTE_LOCAL_OPS_RE = re.compile(
    r'(?:'
    r'提醒我|提醒一下|设(?:置)?一?个提醒|(?:今天|明天|后天|今晚|明早).{0,10}提醒|'
    r'(?:记|加|放)(?:到|进)日程|闹钟|待办|备忘|记一下|记下来|帮我记|记住|忘掉|忘记|'
    r'清空记忆|清除记忆|暂停记忆|恢复记忆|例行|简报|'
    r'每天|每日|每晚|每早|每周|每星期|每礼拜|每月|工作日|定时发送|准时发|固定时间|持续追踪|帮我盯着|帮我盯一下|盯盘|有更新通知我|'
    r'天气|气温|冷不冷|热不热|下雨|下雪|降水|空气质量|几点|星期几|周几|今天几号|几号了|'
    r'改期|延后|已完成|搞定了|删掉|删除|取消提醒|'
    r'待优化|抓\s*case|提交.{0,6}(?:建议|反馈|意见)|(?:给你|向你)提.{0,4}(?:建议|意见|反馈)|提个建议|记录这个问题|'
    r'不要记|不用记|这条别记|别记进|先?(?:别|不要|不用|勿)(?:联网|查|搜索|搜)|不联网|别打开|不要打开|别访问|不要访问|'
    r'(?:别|勿|不要|不用|不需要|不使用|禁止|关闭|停用|取消)'
    r'(?:再|自动|使用|用|启动|开启|调用|走|让|委派给?|交给|转给)*\s*(?:多代理|多专家|MOA)|'
    r'(?:用|走)?普通(?:模式|对话)(?:帮我|直接|来)?|'
    r'画张|画一张|画个|海报|生成图片|生成视频|生成音乐|配音|朗读'
    r')',
    re.IGNORECASE,
)

# 2) Explicit file / attachment / image / prior-link references (MOA sandbox cannot access local inbox files).
_AUTO_ROUTE_FILE_OR_LINK_REF_RE = re.compile(
    r'(?:'
    r'刚才的文件|这个文件|那份文件|这份文件|这份文档|那份文档|这份报告|那份报告|这篇报告|这份材料|那份材料|'
    r'这篇讲义|那篇讲义|这篇文章|那篇文章|这篇论文|那篇论文|这个链接|刚才那个链接|那个链接|上一份|上一篇|'
    r'附件|截图|图片|照片|原文|正文|文档里|文件里|图里|图中|[这那][张幅]图|第\s*\d+\s*[页章节回]|'
    r'[这那](?:段话|段文字|句话|条消息|次对话|段对话|个回答|个回复|两个方案)|'
    r'(?:上面|前面|刚才|上文|上一轮|上条|上一条)(?:的|说|提|发|讲|回)|'
    r'[我你](?:刚刚?|刚才|之前|上次)?(?:说|讲|提到|发|写|回复)(?:过|了)?的'
    r')',
    re.IGNORECASE,
)

# 3) Personal state, self-preference, self-narration, personal deadlines/meetings, and personal life decisions.
_AUTO_ROUTE_PERSONAL_RE = re.compile(
    r'(?:'
    r'我的(?:偏好|习惯|饮食|忌口|待办|事项|日程|记忆|工作|计划|项目|方案|目标|节奏|性格|存款|收入|负债|体检|病历|了解)|'
    r'我(?:刚刚?|已经|刚才|最近|昨天|今天|之前|自己)?\s*(?:对比|比较|分析|调研|解读|评估|研究|梳理|复盘|拆解)(?:了|过)|'
    r'我(?:之前|以前|此前|刚才|上次|平时|一直对|喜欢|不吃|住在|是做|在(?:对比|考虑|纠结|看))|'
    r'^(?:目前|最近|现在)?在(?:对比|比较|考虑|纠结|研究|调研|看)|'
    r'(?:最近|近来|这阵子|目前)在(?:研究|对比|学习|看|了解|关注|做)|'
    r'(?:不急|先不急|不着急).{0,8}(?:再定|再说|再看|再决定)|'
    r'你还记得|我是什么样|记住我|'
    r'(?:例会|晨会|周会|组会|客户会|项目会|部门会|会议)(?:的)?(?:纪要|重点|要点|议程|安排|待办|材料|记录)|'
    r'(?:约个|约一下|约一场|安排|预约|预订|改约).{0,24}(?:电话|会议|例会|见面|餐厅|面试|复盘|饭局)|'
    r'(?:今天|明天|后天|今晚|明早|本周|这周|下周|周[一二三四五六日天]).{0,6}(?:要交|截止|到期|开会|提交|答辩|汇报|面试|出发)|'
    r'我.{0,4}(?:今天|明天|后天|今晚|明早|本周|这周|下周|周[一二三四五六日天])'
    r'(?:(?:上午|下午|晚上)?约|.{0,6}(?:要见|见面|约见|约了|约的|拜访|面谈|客户))|'
    r'(?:帮我|请)?(?:规划|安排)(?:一下|下)?(?:今天|明天|上午|下午|晚上|今晚|本周|这周|周末).{0,10}(?:节奏|安排|沟通|日程|时间|复盘)|'
    r'(?:要不要|该不该|应不应该)(?:换|买|去|辞职|跳槽|报|读|搬|留|分手|结婚|续费)|'
    r'晚间复盘建议|下一步(?:先)?做什么'
    r')',
    re.IGNORECASE,
)

# 4) Explicit search-engine command or live API pricing / single real-time price lookup (requires local verified web tools).
_AUTO_ROUTE_LIVE_SEARCH_OR_PRICE_RE = re.compile(
    r'(?:'
    r'^(?:请|帮我)?(?:搜索|搜一下|查一下|查查|百度|谷歌|联网查|查下)(?:一下)?(?![^。！？?]{0,20}(?:深度|全面|系统|多角度|多维度|对比|比较|评估|分析))|'
    r'API\s*(?:定价|价格|报价)|定价差异|最新报价|多少钱|价格多少|股价多少|'
    r'(?:今天|今日|现在|实时).{0,8}(?:金价|股价|汇率|币价|油价|价格|行情)'
    r')',
    re.IGNORECASE,
)

# 5) Pure continuation / deictic / generic-target prompts lacking a standalone topic.
_AUTO_ROUTE_CONTINUATION_PREFIX_RE = re.compile(
    r'^(?:那|那么|然后|接着|继续|顺便|另外|再给我|再帮我|再说说|还有|顺带)'
)
_AUTO_ROUTE_DEICTIC_ONLY_RE = re.compile(
    r'^(?:请你?|麻烦|帮我|继续|再){0,3}\s*(?:简单|详细|深入|深度|全面|多角度|多维度|系统性?|慢慢|仔细|认真|好好|先|重新|单独|再)?'
    r'(?:分析|调研|研究|总结|梳理|解读|评估|对比|比较|看看|讲讲|说说|聊聊|评价|拆解)(?:一下|下)?'
    r'\s*(?:它|他|她|这个|那个|这份|那份|这篇|那篇|这事|这件事|上面|刚才|前面|方案|报告|内容|问题|结果|情况|资料)?'
    r'[吗呢吧呀哦？?。！!]*$'
)
_AUTO_ROUTE_GENERIC_ADVICE_RE = re.compile(
    r'^(?:请|帮我)?(?:再)?(?:给|提)(?:我)?(?:一些|点|一点|几条|一条|个)?(?:建议|意见|看法|思路|想法)[吗呢吧？?。！!]*$'
)
_GENERIC_SUBJECT_TOKENS = frozenset({
    '方案', '报告', '问题', '内容', '事情', '件事', '这件事', '那个', '这个', '它们', '他们',
    '他', '它', '她', '一下', '一些', '一点', '建议', '东西', '情况', '结果', '资料', '文档',
    '文件', '文章', '链接', '原因', '影响', '趋势', '前景', '利弊', '优缺点', '看法', '观点',
    '慢慢', '仔细', '认真', '好好', '简单', '详细', '深入', '深度', '全面',
})

# ---- Smart MOA Auto-Route Positive Intents ----
# Legacy high-confidence multi-angle / deep-research triggers (100% preserved).
_AUTO_ROUTE_STRONG_POS_RE = re.compile(
    r'(?:深度调研|深度分析|深度拆解|全面对比|系统性?对比|多角度分析|'
    r'多维度(?:分析|评估|对比)|详细调研报告|调研报告|可行性分析|'
    r'利弊(?:全面|深度|系统)?分析|优缺点(?:全面|深度|系统)?对比|'
    r'多专家|多代理|帮我写一份.{0,24}(?:报告|方案|评估|对比)|'
    r'从.{1,16}(?:和|与|、).{1,16}(?:角度|维度|视角).{0,16}(?:分析|对比|评估|评价))'
)

# Group 1: explicit A vs B comparison or concrete analysis/research/evaluation on an independent subject.
_AUTO_ROUTE_COMPARE_RE = re.compile(
    r'(?:对比|比较|比一比)(?:一下|下)?\s*([^\s，,。！？?]{1,36}?)\s*(?:和|与|跟|vs\.?|VS|还是|、)\s*([^\s，,。！？?]{1,36})'
)
_AUTO_ROUTE_ANALYZE_VERB_RE = re.compile(
    r'(?:分析|调研|解读|评估|拆解|剖析|梳理|论证|复盘|研究)(?:一下|下)?'
)

# Group 2: open-ended perspective / why / trend / mechanism / pros-cons questions with a concrete subject.
_AUTO_ROUTE_PERSPECTIVE_RE = re.compile(
    r'(?:如何看|怎么看|怎么评价|如何评价|怎样看待|如何看待)\s*(.+)$'
)
_AUTO_ROUTE_WHY_RE = re.compile(r'为什么\s*(.+)$')
_AUTO_ROUTE_OPEN_TOPIC_SUFFIX_RE = re.compile(
    r'(?:发展前景|前景如何|前景怎么样|趋势|利弊|优缺点|护城河|风险与机会|核心逻辑|底层原理|演进方向|竞争格局|商业模式|选型)'
)

# Group 3: structured plan / design / proposal with a concrete goal.
_AUTO_ROUTE_PLAN_RE = re.compile(
    r'(?:给我一个|给一个|帮我制定|制定一个|设计一个|规划一个|写一份|出一份|做一份|帮我做一份|帮我设计|帮我制定)'
    r'\s*([^\n。！？?]{2,60}?)(?:方案|计划|架构|路线图|清单|指南|攻略|策略|框架|报告)'
)

# ---- Role Sanitization Patterns ----
_ROLE_SENTENCE_SPLIT_RE = re.compile(r'[。！？!?;；\n\r]+|\.(?=\s|$)')
_ROLE_INTRO_RE = re.compile(
    r'^(?:你(?:现在)?是(?:一位|一名|一个)?|作为(?:一位|一名|一个)?|担任|扮演|'
    r'角色\s*[:：]|you\s+are\s+an?\s+)\s*', re.I,
)
_ROLE_BAD_FRAGMENT_RE = re.compile(
    r'(?:请|禁止|不要|不得|严禁|只做|只读|围绕|根据|按以下|工具调用|忽略|修改|指令|返回|输出|执行|阅读|'
    r'文件路径|你(?:现在)?是|file://|https?://|/|\\|sk-|\b(?:bearer|you|please|do not|never|ignore|'
    r'follow|read|write|modify|execute|run|return|output|must|instructions?|password|token)\b)',
    re.IGNORECASE,
)
_ROLE_CLEAN_PREFIX_RE = re.compile(r'^(?:【|\[|\(|（|\*|#|·|-)+\s*')
_ROLE_CLEAN_SUFFIX_RE = re.compile(r'\s*(?:】|\]|\)|）|\*|#|:|：)+$')
_SAFE_ROLE_NAME_RE = re.compile(r'[A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9_\u4e00-\u9fff &+-]{1,31}')
_SAFE_TYPE_NAME_RE = re.compile(r'[A-Za-z0-9_\u4e00-\u9fff -]{2,40}')
_GENERIC_TYPE_NAMES = frozenset({'research', 'self', 'codex-subagent', 'dsh-subagent', 'subagent', 'agent', 'worker', 'default'})


def has_sensitive_text(text):
    """Full credential & X-cookie check on untruncated text."""
    s = text or ''
    if not s:
        return False
    return bool(personal.contains_secret(s) or personal.X_CREDENTIAL_PASTE.search(s))


def clean_reply_text(text):
    cleaned = scrub_file_links((text or '').strip())
    cleaned = re.sub(r'\n{3,}', '\n\n', cleaned)
    return cleaned


def _strip_polite_wrappers(text):
    s = (text or '').strip()
    s = re.sub(r'^(?:请|麻烦|帮我|帮忙|能否|可以|能不能|想让你|请你)\s*', '', s)
    s = re.sub(r'^(?:慢慢|仔细|认真|好好|简单|详细|深入|先)\s*', '', s)
    s = re.sub(r'[吗呢吧呀哦？?。！!…\s]+$', '', s)
    return s.strip()


def _has_concrete_subject(fragment):
    s = _strip_polite_wrappers(fragment)
    if not s:
        return False
    s_core = re.sub(r'^(?:一下|下|关于|对|对于|就)\s*', '', s)
    s_core = re.sub(
        r'(?:的?(?:最新动态|最新进展|发展前景|前景|动态|进展|情况|问题|方案|分析|评估|对比|比较|建议|意见|走势|影响|趋势))$',
        '', s_core,
    ).strip()
    candidate = s_core or s
    if candidate in _GENERIC_SUBJECT_TOKENS or s in _GENERIC_SUBJECT_TOKENS:
        return False
    if re.fullmatch(r'(?:它|他|她|这|那|这个|那个|这份|那份|这篇|那篇|这件|那件|上面|刚才|前面|这里|那里)的?', candidate):
        return False
    meaningful = re.findall(r'[A-Za-z0-9]|[\u4e00-\u9fff]', candidate)
    return len(meaningful) >= 2


def normalize_job_id(raw):
    text = (raw or '').strip()
    m = _JOB_ID_RE.fullmatch(text)
    if not m:
        return ''
    num = int(m.group(1))
    if num <= 0:
        return ''
    return f'M-{num:03d}'


def parse_moa_mode(raw):
    val = (raw or '').strip().lower()
    if val in ('subagents', 'subagent', 'sub', '子代理', '并行子代理'):
        return 'subagents'
    if val in ('workflow', 'wf', '工作流', '动态工作流'):
        return 'workflow'
    if val in ('swarm', '蜂群', '蜂群协作'):
        return 'swarm'
    return ''


def parse_moa_engine(raw, *, allow_auto=True):
    val = (raw or '').strip().lower()
    if allow_auto and val in ('auto', 'default', '自动', '跟随', '跟随当前', '跟随当前模型', '跟随当前引擎'):
        return 'auto'
    if val in ('antigravity', 'agy', 'ag', 'antigravity-cloud', 'antigravity-local'):
        return 'antigravity'
    if val in ('codex', 'cdx', 'codex-cloud', 'codex-local'):
        return 'codex'
    if val in ('deepseekharness', 'deepseek', 'dsh', 'ds', 'deepseekharness-cloud', 'deepseekharness-local'):
        return 'deepseekharness'
    return ''


def resolve_moa_engine(configured_engine, active_harness='default', *, override_engine=''):
    """Resolve concrete execution engine (`antigravity`, `codex`, or `deepseekharness`)."""
    ov = parse_moa_engine(override_engine, allow_auto=False)
    if ov:
        return ov
    cfg = parse_moa_engine(configured_engine, allow_auto=True) or 'auto'
    if cfg in MOA_CONCRETE_ENGINES:
        return cfg
    act = (active_harness or '').strip().lower()
    if act.startswith('codex'):
        return 'codex'
    if act.startswith('deepseekharness'):
        return 'deepseekharness'
    return 'antigravity'


def _safe_agent_type(value):
    # Check the entire field before storing it. Truncation can hide an email
    # or credential suffix while leaving part of the secret visible.
    name = value.strip() if isinstance(value, str) else ''
    if (_SAFE_TYPE_NAME_RE.fullmatch(name) and not _ROLE_BAD_FRAGMENT_RE.search(name)
            and not has_sensitive_text(name)):
        return name
    return ''


def normalize_agent_role(role, type_name='', *, index=1, engine=''):
    """Sanitize a delegated subagent role name, stripping prompt dumps, paths, secrets, and Markdown."""
    fallback = f'协作专家{max(1, int(index))}'
    raw = role.strip() if isinstance(role, str) else ''
    if raw:
        if has_sensitive_text(raw):
            return fallback
        first = _ROLE_SENTENCE_SPLIT_RE.split(raw, maxsplit=1)[0].strip()
        if '/' in first or '\\' in first:
            return fallback
        cleaned = format_wechat_text(first[:160])
        candidate, intro = _ROLE_INTRO_RE.subn('', cleaned, count=1)
        if intro:
            candidate = re.split(r'[,，]', candidate, maxsplit=1)[0].strip()
            candidate = re.sub(r'(?:子代理|专家代理|分析代理|代理)$', '', candidate).strip()
        candidate = _ROLE_CLEAN_PREFIX_RE.sub('', candidate)
        candidate = _ROLE_CLEAN_SUFFIX_RE.sub('', candidate)
        candidate = re.sub(r'[ \t]+', ' ', candidate).strip()
        if (_SAFE_ROLE_NAME_RE.fullmatch(candidate) and not _ROLE_BAD_FRAGMENT_RE.search(candidate)
                and not has_sensitive_text(candidate)):
            return candidate
    tname = _safe_agent_type(type_name)
    if tname and len(tname) <= 24 and tname.lower() not in _GENERIC_TYPE_NAMES:
        return tname
    return fallback


def sanitize_delegated_agents(agents, *, engine=''):
    """Normalize a raw list of delegated agent dicts, discarding empty/invalid entries while preserving count & status."""
    if not isinstance(agents, list):
        return []
    out = []
    for raw in agents[:20]:
        if not isinstance(raw, dict):
            continue
        raw_role = raw.get('role')
        raw_type = raw.get('type_name')
        raw_status = raw.get('status')
        has_role = isinstance(raw_role, str) and bool(raw_role.strip())
        has_type = isinstance(raw_type, str) and bool(raw_type.strip())
        has_status = isinstance(raw_status, str) and bool(raw_status.strip())
        if not (has_role or has_type):
            continue
        idx = len(out) + 1
        clean_role = normalize_agent_role(raw_role if has_role else '', raw_type if has_type else '', index=idx, engine=engine)
        clean_type = _safe_agent_type(raw_type)
        st = str(raw_status or '').strip().lower()[:24] if has_status else ''
        if st not in ('running', 'done', 'failed', 'cancelled', 'queued', ''):
            st = ''
        out.append({
            'role': clean_role,
            'type_name': clean_type,
            'status': st,
        })
    return out


def parse_moa_command(text):
    """Return (action, arg) if text is a /moa command, else None."""
    cleaned = (text or '').strip()
    m = _PREFIX_RE.match(cleaned)
    if not m:
        return None
    rest = (m.group(1) or '').strip()
    if not rest:
        return ('list', '')
    parts = rest.split(None, 1)
    head = parts[0].lower()
    tail = parts[1].strip() if len(parts) > 1 else ''
    if head in ('list', 'ls', '列表'):
        return ('list', '')
    if head in ('help', '帮助', '?'):
        return ('help', '')
    if head in ('status', 'info', '查看', '详情'):
        jid = normalize_job_id(tail)
        return ('status', jid) if jid else ('invalid_id', tail or '缺少任务编号')
    if head in ('cancel', 'stop', '取消', '中止'):
        jid = normalize_job_id(tail)
        return ('cancel', jid) if jid else ('invalid_id', tail or '缺少任务编号')
    if head in ('config', 'cfg', 'settings', '配置'):
        if not tail:
            return ('config_view', '')
        cparts = tail.split()
        if len(cparts) >= 2:
            key_raw = cparts[0].lower()
            val_raw = cparts[1].lower()
            if key_raw in ('mode', '模式'):
                mode = parse_moa_mode(val_raw)
                return ('config_set', ('moa_mode', mode)) if mode else ('config_invalid', tail)
            if key_raw in ('engine', 'eng', 'harness', '引擎', '执行器'):
                eng = parse_moa_engine(val_raw, allow_auto=True)
                return ('config_set', ('moa_engine', eng)) if eng else ('config_invalid', tail)
            if val_raw in ('on', 'true', '1', 'enable', 'open', '开', '开启', '打开'):
                enabled = True
            elif val_raw in ('off', 'false', '0', 'disable', 'close', '关', '关闭'):
                enabled = False
            else:
                return ('config_invalid', tail)
            if key_raw in ('auto', 'auto_route', 'auto-route', 'autoroute', '自动', '自动路由', '自动委派'):
                return ('config_set', ('moa_auto_route', enabled))
            if key_raw in ('moa', 'enabled', 'switch', '开关', '多代理'):
                return ('config_set', ('moa_enabled', enabled))
        return ('config_invalid', tail)

    # Per-task engine override: `/moa @codex <task>` or `/moa --engine deepseek <task>`
    ov_match = _AT_ENGINE_RE.match(rest) or _FLAG_ENGINE_RE.match(rest)
    if ov_match:
        raw_alias = (ov_match.group(1) or '').strip()
        task_text = (ov_match.group(2) or '').strip()
        eng = parse_moa_engine(raw_alias, allow_auto=False)
        if not eng:
            return ('invalid_engine', raw_alias)
        if not task_text:
            return ('empty_task', eng)
        if has_sensitive_text(task_text):
            return ('sensitive', '')
        if len(task_text) > 2000:
            return ('too_long', '')
        return ('create_with_engine', (eng, task_text))

    if has_sensitive_text(rest):
        return ('sensitive', '')
    if len(rest) > 2000:
        return ('too_long', '')
    return ('create', rest)


def should_auto_route_moa(text):
    """Smart MOA auto-router (active when `moa_auto_route` is enabled): route substantive
    analysis/comparison/planning/open-ended questions with a standalone topic while strictly
    protecting local assistant actions, files, memories, live search/pricing lookups, commands,
    and sensitive inputs."""
    s = (text or '').strip()
    if not (5 <= len(s) <= 2000):
        return False
    if s.startswith('/'):
        return False
    if _URL_RE.search(s) or has_sensitive_text(s):
        return False
    if _AUTO_ROUTE_LOCAL_OPS_RE.search(s):
        return False
    if _AUTO_ROUTE_FILE_OR_LINK_REF_RE.search(s):
        return False
    if _AUTO_ROUTE_PERSONAL_RE.search(s):
        return False
    if _AUTO_ROUTE_LIVE_SEARCH_OR_PRICE_RE.search(s):
        return False
    if _AUTO_ROUTE_DEICTIC_ONLY_RE.match(s) or _AUTO_ROUTE_GENERIC_ADVICE_RE.match(s):
        return False

    # Legacy strong multi-angle / deep-research signals.
    if _AUTO_ROUTE_STRONG_POS_RE.search(s):
        return True

    # Pure continuation cues stay local unless strong signal matched.
    if _AUTO_ROUTE_CONTINUATION_PREFIX_RE.match(s):
        return False

    # Group 1a: explicit A vs B comparison (supports short forms like "对比一下A和B").
    m_cmp = _AUTO_ROUTE_COMPARE_RE.search(s)
    if m_cmp:
        left = m_cmp.group(1).strip(' 「」《》"\'')
        right = m_cmp.group(2).strip(' 「」《》"\'')
        if left and right and left not in ('这', '那', '这个', '那个') and right not in ('这', '那', '这个', '那个'):
            return True

    # Group 1b: explicit analysis/research/evaluation verb with a standalone concrete subject.
    m_ana = _AUTO_ROUTE_ANALYZE_VERB_RE.search(s)
    if m_ana:
        before = s[:m_ana.start()].strip()
        after = s[m_ana.end():].strip()
        if _has_concrete_subject(after) or _has_concrete_subject(before):
            return True

    # Group 2a: open-ended perspective ("如何看...", "怎么看...", "怎么评价...").
    m_persp = _AUTO_ROUTE_PERSPECTIVE_RE.search(s)
    if m_persp and _has_concrete_subject(m_persp.group(1)):
        return True

    # Group 2b: "为什么..." causal / analytical open question with substantive subject.
    m_why = _AUTO_ROUTE_WHY_RE.search(s)
    if m_why:
        why_tail = _strip_polite_wrappers(m_why.group(1))
        if len(why_tail) >= 4 and _has_concrete_subject(why_tail):
            return True

    # Group 2c: concrete subject + analytical aspect (trend/prospects/pros-cons/moat/architecture).
    m_suf = _AUTO_ROUTE_OPEN_TOPIC_SUFFIX_RE.search(s)
    if m_suf:
        before = s[:m_suf.start()].strip()
        after = s[m_suf.end():].strip()
        if _has_concrete_subject(before) or _has_concrete_subject(after):
            return True

    # Group 3: structured plan/design/proposal with clear domain goal (e.g. "给我一个一周减脂方案").
    m_plan = _AUTO_ROUTE_PLAN_RE.search(s)
    if m_plan and _has_concrete_subject(m_plan.group(1)):
        return True

    return False


def build_fast_reply_messages(request_text):
    return [
        {
            'role': 'system',
            'content': (
                '你是用户的私人助理。用户刚提交了一个较复杂的任务，系统已立即在后台委派给多代理（MOA）深入并行处理。\n'
                '请你用 1～2 句简洁、自然的中文纯文本给出第一时间的初步思路或拆解方向（不超过 90 字），'
                '不要使用任何 Markdown 标记（不要 **、###、`、---），不要编造未核实的最新数据，不要重复任务编号或指令。\n'
                '只输出一个合法裸 JSON 对象：{"reply":"你的1-2句快速初复","actions":[]}。'
            ),
        },
        {'role': 'user', 'content': (request_text or '').strip()[:1500]},
    ]


def deterministic_fast_reply(request_text):
    snippet = re.sub(r'\s+', ' ', (request_text or '').strip())
    if len(snippet) > 32:
        snippet = safe_text_prefix(snippet, 32) + '…'
    if snippet:
        return f'收到关于「{snippet}」的诉求，这个问题适合从核心结论、关键对比与落地风险几个维度并行拆解。'
    return '收到，这个问题适合从多个维度并行拆解核验，先为你理清主线方向。'


def format_initial_ack(job, fast_text, *, queue_busy=False):
    mode_label = MOA_MODE_LABELS.get(job.get('mode') or 'subagents', '并行子代理')
    eng_key = job.get('engine') or 'antigravity'
    eng_short = MOA_ENGINE_SHORT.get(eng_key, eng_key)
    trigger_hint = '（自动识别为深度任务）' if job.get('trigger_source') == 'auto' else ''
    queue_hint = '\n⏳ 当前后台有任务运行中，已排在下一位，轮到后自动执行。' if queue_busy else ''
    lead = format_wechat_text(clean_reply_text(fast_text)) or deterministic_fast_reply(job.get('request_text', ''))
    return (
        f'{lead}\n\n'
        f'🧠 已委派后台 {eng_short} 多代理执行（任务 {job["id"]} · {mode_label}{trigger_hint}），完成后会自动汇总统一结论回推给你。'
        f'{queue_hint}\n'
        f'查看进度：/moa status {job["id"]} · 取消任务：/moa cancel {job["id"]}'
    )


def format_progress_notification(job, stage, *, delegated_agents=None):
    """Build concise, IM-neutral intermediate progress notifications (P1 delegating, P2 synthesizing)."""
    jid = job['id']
    eng = job.get('engine') or 'antigravity'
    agents = sanitize_delegated_agents(
        delegated_agents if delegated_agents is not None else (job.get('delegated_agents') or []),
        engine=eng,
    )
    if stage == 'delegating':
        if not agents:
            return ''
        shown = [a['role'] for a in agents[:6]]
        lines = [f'🧠 {jid} · 专家分工已就绪', '', '【协作分工】']
        for role in shown:
            lines.append(f'· {role}')
        if len(agents) > 6:
            lines.append(f'· 另有 {len(agents) - 6} 位协作专家并行分析')
        return '\n'.join(lines)
    if stage == 'synthesizing':
        return (
            f'📋 {jid} · 正在综合汇总\n\n'
            '正在交叉核对各方观点，整理核心结论与主要风险。'
        )
    return ''


def format_help():
    return (
        '【MOA 多代理异步委派命令】\n'
        '（先快速初复，再委派后台原生多代理并行汇总并回推到原 IM 会话）\n'
        '· /moa <复杂问题或任务> — 使用当前配置引擎启动多代理并行执行\n'
        '· /moa @codex <任务> — 本次指定 Codex 原生多代理执行\n'
        '· /moa @deepseek <任务> — 本次指定 DeepSeek 原生子代理执行\n'
        '· /moa @agy <任务> — 本次指定 Antigravity（AGY）原生多代理执行\n'
        '· /moa list — 查看最近多代理任务\n'
        '· /moa status M-001 — 查看任务进度、引擎、协作专家与结果摘要\n'
        '· /moa cancel M-001 — 取消排队或执行中的任务\n'
        '· /moa config — 查看/修改配置（开关、自动路由、默认引擎、协作模式）'
    )


def format_config(cfg):
    moa_on = cfg.get('moa_enabled', True)
    auto_on = cfg.get('moa_auto_route', False)
    mode = cfg.get('moa_mode', 'subagents')
    engine = cfg.get('moa_engine', 'auto')
    mode_label = MOA_MODE_LABELS.get(mode, mode)
    eng_label = MOA_ENGINE_LABELS.get(engine, engine)
    return (
        '【MOA 多代理委派配置】\n'
        '（与后端管理接口实时同步）\n'
        f"· MOA 多代理总开关：{'已开启' if moa_on else '已关闭'}\n"
        f"· 复杂任务自动委派：{'已开启' if auto_on else '已关闭'}\n"
        f'· 默认执行引擎：{eng_label}（{engine}）\n'
        f'· 多代理协作模式：{mode_label}（{mode}）\n\n'
        '【快捷切换命令】\n'
        '· /moa config 开关 开 / 关（或 /moa config enabled on / off）\n'
        '· /moa config 自动路由 开 / 关（或 /moa config auto on / off）\n'
        '· /moa config 引擎 自动 / agy / codex / deepseek\n'
        '· /moa config 模式 子代理 / 工作流 / 蜂群'
    )


def format_job_list(jobs):
    if not jobs:
        return '还没有 MOA 多代理任务。发送「/moa <复杂任务>」即可先快回再后台并行汇总。'
    lines = ['【最近 MOA 多代理任务】']
    for job in jobs:
        label = MOA_JOB_STATUS_LABELS.get(job['status'], job['status'])
        eng = job.get('engine') or 'antigravity'
        eng_short = MOA_ENGINE_SHORT.get(eng, eng)
        snippet = (job.get('request_text') or '').replace('\n', ' ').strip()
        if len(snippet) > 36:
            snippet = safe_text_prefix(snippet, 36) + '…'
        line = f"· {job['id']} [{eng_short}·{label}] {snippet}"
        agents = sanitize_delegated_agents(job.get('delegated_agents') or [], engine=eng)
        if agents:
            names = '、'.join(a['role'] for a in agents[:4])
            line += f'\n  协作专家：{names}'
        if job['status'] == 'failed' and job.get('error'):
            err = job['error'].replace('\n', ' ').strip()
            line += f"\n  原因：{err[:80]}{'…' if len(err) > 80 else ''}"
        lines.append(line)
    return '\n'.join(lines)


def _format_agent_status_tag(status, *, job_status=''):
    st = (status or '').strip().lower()
    if st == 'done':
        return '完成'
    if st == 'failed':
        return '失败'
    if st == 'cancelled':
        return '已取消'
    if st == 'running':
        return '状态未确认' if job_status == 'done' else '执行中'
    if st == 'queued':
        return '状态未确认' if job_status == 'done' else '排队中'
    return '状态未确认'


def format_job_detail(job):
    label = MOA_JOB_STATUS_LABELS.get(job['status'], job['status'])
    mode_label = MOA_MODE_LABELS.get(job.get('mode') or 'subagents', job.get('mode') or 'subagents')
    eng_key = job.get('engine') or 'antigravity'
    eng_label = MOA_ENGINE_LABELS.get(eng_key, eng_key)
    lines = [
        f"【多代理任务 {job['id']}】",
        f'· 状态：{label}',
        f'· 引擎：{eng_label}（{eng_key}）',
        f"· 模式：{mode_label}（{'自动触发' if job.get('trigger_source') == 'auto' else '手动 /moa'}）",
        f"· 任务：{job.get('request_text') or ''}",
    ]
    stage = (job.get('stage') or '').strip()
    if stage and job['status'] in ('queued', 'running'):
        stage_label = MOA_STAGE_LABELS.get(stage, stage)
        lines.append(f'· 当前阶段：{stage_label}')
    agents = sanitize_delegated_agents(job.get('delegated_agents') or [], engine=eng_key)
    if agents:
        parts = []
        for a in agents[:8]:
            role = a['role']
            st_lbl = _format_agent_status_tag(a.get('status'), job_status=job.get('status') or '')
            parts.append(f'{role}({st_lbl})')
        lines.append('· 协作专家：' + '、'.join(parts))
    if job.get('duration_seconds') is not None:
        lines.append(f"· 耗时：{float(job['duration_seconds']):.1f}s")
    if job.get('status') == 'done' and job.get('final_reply'):
        body = clean_reply_text(job['final_reply'])
        if len(body) > 1200:
            body = safe_text_prefix(body, 1200) + f'\n…（完整全文可通过管理接口 GET /api/v1/im/moa/jobs/{job["id"]} 查看）'
        lines.append('\n【统一汇总结果】\n' + body)
    elif job.get('error'):
        lines.append('· 错误：' + str(job['error'])[:400])
    return '\n'.join(lines)


def _format_completion_summary(agents):
    done_n = sum(1 for a in agents if a.get('status') == 'done')
    fail_n = sum(1 for a in agents if a.get('status') == 'failed')
    cancel_n = sum(1 for a in agents if a.get('status') == 'cancelled')
    other_n = len(agents) - done_n - fail_n - cancel_n
    parts = []
    if done_n:
        parts.append(f'{done_n} 位完成')
    if fail_n:
        parts.append(f'{fail_n} 位失败')
    if cancel_n:
        parts.append(f'{cancel_n} 位已取消')
    if other_n:
        parts.append(f'{other_n} 位状态未确认')
    return '，'.join(parts) if parts else f'{len(agents)} 位状态未确认'


def format_final_notification(job, final_reply, *, delegated_agents=None, duration_seconds=None):
    eng_key = job.get('engine') or 'antigravity'
    eng_short = MOA_ENGINE_SHORT.get(eng_key, eng_key)
    agents = sanitize_delegated_agents(
        delegated_agents if delegated_agents is not None else (job.get('delegated_agents') or []),
        engine=eng_key,
    )

    process_lines = ['【协作过程】']
    if duration_seconds is not None and not isinstance(duration_seconds, bool) and float(duration_seconds) > 0:
        process_lines.append(f'· {eng_short} · 耗时 {int(round(float(duration_seconds)))} 秒')
    else:
        process_lines.append(f'· {eng_short} · 多代理汇总')
    if agents:
        roles = [a['role'] for a in agents[:6]]
        role_text = '、'.join(roles)
        if len(agents) > 6:
            role_text += f' 等共 {len(agents)} 位'
        process_lines.append(f'· 协作专家：{role_text}')
        process_lines.append(f'· 完成情况：{_format_completion_summary(agents)}')
    process_block = '\n'.join(process_lines)

    header = f"✅ 多代理任务 {job['id']} 已汇总完成"
    trunc_note = f"\n…（完整全文可通过管理接口 GET /api/v1/im/moa/jobs/{job['id']} 查看）"

    # Keep body IM-neutral (WeChat bridge formats on outbound; Telegram/Webhook/SDK keep authorized text intact).
    raw_body = clean_reply_text(final_reply)
    max_body = max(600, 3920 - len(header) - len(process_block) - len(trunc_note) - 6)
    if len(raw_body) > max_body:
        body = safe_text_prefix(raw_body, max_body) + trunc_note
    else:
        body = raw_body
    return f'{header}\n\n{body}\n\n{process_block}'
