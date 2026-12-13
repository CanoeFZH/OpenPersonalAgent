"""Deterministic /watch (/盯盘) command parser, explicit NL watch matcher, and status formatters."""
import re

from .proactive_commands import MAX_L2_PER_WEEK
from .watch_presets import MAX_WATCH_TARGET_CHARS

_PREFIX_RE = re.compile(r'^/(?:watch|盯盘)(?:\s+|[:：]\s*|$)(.*)$', re.IGNORECASE | re.DOTALL)

# Explicit affirmative watch requests in standalone owner text (never questions or negations).
_NL_QUESTION_RE = re.compile(r'[?？]|(?:吗|么|呢|要不要|是不是|能不能|可不可以|是否)\s*[。！!]?$')
_NL_NEGATION_RE = re.compile(r'不要盯|别盯|不用盯|不再盯|停止盯|取消盯|别再关注|不用关注')
_NL_QUOTE_RE = re.compile(r'^(?:转发|引用|原文|朋友说|别人说|有人说|听说|如果|假设|比如|例如)')
# Reject fixed-schedule delivery qualifiers so e.g. "帮我追踪某公司 IPO 每天九点发我"
# does not swallow "每天九点发我" into a watch topic name; it falls through to honest capability feedback.
_NL_PERIOD = (
    r'(?:每天|每日|每晚|每早|(?:每个?)?工作日|每(?:周|星期|礼拜)[一二三四五六日天末]?'
    r'|每月(?:\s*(?:\d{1,2}|[一二三四五六七八九十廿]{1,3})\s*[日号])?)'
)
_NL_CLOCK = (
    r'(?:早上|上午|中午|下午|晚上|晚间|凌晨|早|晚)?\s*'
    r'(?:\d{1,2}\s*[:：]\s*\d{2}|(?:\d{1,2}|[一二两三四五六七八九十]{1,3})\s*点(?:半|整|一刻|三刻|\d{1,2}分)?)'
)
_NL_DELIVERY = (
    r'(?:发给?我|给我发|发一下|发来|发送|推送|播报|汇报|汇总|提醒|同步|通知'
    r'|给我(?:一份|一条)?(?:简报|早报|晚报|日报|周报|月报))'
)
_NL_FIXED_SCHEDULE_RE = re.compile(
    rf'{_NL_PERIOD}\s*{_NL_CLOCK}'
    rf'|(?:{_NL_PERIOD}|{_NL_CLOCK}|定时|准点|固定时间).{{0,20}}?{_NL_DELIVERY}'
    r'|(?:定时|准点|固定时间)\s*[。！!]?$'
)

_NL_REMOVE_RE = re.compile(
    r'^(?:请|帮我)?(?:别再?|不要|不用|停止|取消)(?:盯着?|关注|追踪)(?:一下|点)?\s*([^\n。！？!?，,]{1,80}?)(?:的?(?:最新动态|最新进展|动态|进展|更新|消息))?(?:\s*了)?[。！!]?$',
    re.I,
)
_NL_ADD_RE = re.compile(
    r'^(?:请|麻烦|顺便)?(?:(?:帮我|给我|替我)(?:盯着点|盯着|盯一下|盯住|持续关注|订阅关注|关注一下|关注|追踪一下|追踪)|(?:盯着点|盯着|盯一下|盯住|持续关注|订阅关注|关注一下|追踪一下))\s*([^\n。！？!?，,]{1,120}?)(?:的?(?:最新动态|最新进展|最新消息|最新更新|动态|进展|更新|消息))?[。！!]?$',
    re.I,
)


def parse_watch_command(text):
    """Return (action, arg) if text is a /watch or /盯盘 command, else None."""
    cleaned = (text or '').strip()
    m = _PREFIX_RE.match(cleaned)
    if not m:
        return None
    rest = (m.group(1) or '').strip()
    if not rest:
        return ('status', '')
    parts = rest.split(None, 1)
    head = parts[0].lower()
    tail = parts[1].strip() if len(parts) > 1 else ''

    if head in ('status', 'list', 'ls', '状态', '查看', '列表'):
        return ('status', '')
    if head in ('help', '帮助', '?'):
        return ('help', '')
    if head in ('add', 'follow', 'sub', 'subscribe', '添加', '新增', '关注', '订阅'):
        if not tail:
            return ('invalid', '请指定要关注的对象，例如 /watch add DeepSeek、/watch add openai/codex 或 /watch add https://...')
        return ('add', tail)
    if head in ('remove', 'rm', 'del', 'delete', 'unfollow', 'unsub', '取消', '删除', '移除'):
        if not tail:
            return ('invalid', '请指定要取消盯盘的对象，例如 /watch remove DeepSeek')
        return ('remove', tail)
    if head in ('mute', '静音', '屏蔽'):
        if not tail or len(tail) > MAX_WATCH_TARGET_CHARS:
            return ('invalid', '请指定要静音的盯盘对象，例如 /watch mute AMD')
        return ('mute', tail)
    if head in ('unmute', '取消静音', '恢复'):
        if not tail or len(tail) > MAX_WATCH_TARGET_CHARS:
            return ('invalid', '请指定要恢复的盯盘对象，例如 /watch unmute AMD')
        return ('unmute', tail)
    if head in ('bootstrap', 'baseline', 'init', '基线', '建基线'):
        if tail:
            return ('invalid', '建基线命令不需要额外参数，请发送 /watch bootstrap')
        return ('bootstrap', '')
    if head in ('run', 'scan', 'check', '检查', '扫描', '运行'):
        if tail:
            return ('invalid', '立即检查命令不需要额外参数，请发送 /watch run')
        return ('run', '')
    if head in ('digest', 'summary', '简报', '汇总', '近况'):
        if len(tail) > MAX_WATCH_TARGET_CHARS:
            return ('invalid', '查询对象过长，请使用盯盘话题标识。')
        return ('digest', tail)
    return ('invalid', f'不支持的 /watch 子命令：{head[:40]}。发送 /watch help 查看可用命令。')


def parse_explicit_watch_request(text):
    """Parse unambiguous explicit natural-language watch add/remove commands; None for ordinary chat."""
    if len((text or '').strip().splitlines()) != 1:
        return None
    cleaned = re.sub(r'\s+', ' ', (text or '')).strip()
    if not cleaned or cleaned.startswith('/') or len(cleaned) > 160:
        return None
    if _NL_QUESTION_RE.search(cleaned) or _NL_QUOTE_RE.search(cleaned):
        return None
    m_rm = _NL_REMOVE_RE.match(cleaned)
    if m_rm:
        target = m_rm.group(1).strip(' 「」《》"\'：:')
        if target:
            return ('remove', target)
        return None
    if _NL_NEGATION_RE.search(cleaned):
        return None
    m_add = _NL_ADD_RE.match(cleaned)
    if m_add:
        if _NL_FIXED_SCHEDULE_RE.search(cleaned):
            return None
        target = m_add.group(1).strip(' 「」《》"\'：:')
        if target and not re.search(r'一下我|自己|这件|这件事|它$', target):
            return ('add', target)
    return None


def reply_for_model(result):
    """Select the conversational portion of a persisted reply for history and episodic recall."""
    reply = result.get('reply') or ''
    length = result.get('watch_reply_prefix_length')
    if type(length) is int and 0 <= length <= len(reply):
        return reply[:length]
    # Round 1 turns predate the stored boundary. Both suffixes had fixed renderer prefixes.
    return reply.partition('\n\n💡 顺便一提：📡 动态雷达 · ')[0].partition('\n\n📡 相关盯盘新动态：')[0]


def format_help():
    return (
        '通用动态盯盘命令（Watch Radar · 每日 L2 总上限 ≤2 条）：\n'
        '· /watch — 查看当前盯盘名单、源基线进度与今日推送预算\n'
        '· /watch add <话题|owner/repo|公开链接> — 新增盯盘（支持预设、任意 GitHub 仓库、RSS/官网页或公开主题）\n'
        '· /watch remove <话题> — 取消盯盘（不会在重启后复活）\n'
        '· /watch mute <话题> / /watch unmute <话题> — 静音 7 天或恢复\n'
        '· /watch bootstrap — 静默建立基线（仅记录当前现状，不主动推送）\n'
        '· /watch run — 后台立即执行一次增量检查与智能审稿\n'
        '· /watch digest [话题] — 查看已静默收录但未弹窗的近期要点（不消耗 L2 预算）\n'
        '也支持在对话中直接说「帮我盯着点 DeepSeek 最新动态」或「别盯 AMD 了」。'
    )


def format_status(state):
    cfg = state.get('config') or {}
    quota = state.get('quota') or {}
    topics = state.get('topics') or []
    summary = state.get('summary') or {}
    lines = [
        '动态盯盘状态（Watch Radar）：',
        f"· 活跃盯盘：{summary.get('active_topics', len(topics))} 个话题 / {summary.get('total_sources', 0)} 个信源（已完成基线 {summary.get('baselined_sources', 0)} 个）",
        f"· 全系统 L2 预算：今日 {quota.get('day_used', 0)}/{cfg.get('max_l2_per_day', 2)}，近 7 天 {quota.get('week_used', 0)}/{MAX_L2_PER_WEEK}",
        f"· 模型编辑审稿：{'可用' if state.get('editorial_available') else '降级中（仅 Tier 1 ≥85 重磅放行）'}",
    ]
    last_run = state.get('last_run') or {}
    if last_run.get('completed_at'):
        lines.append(f"· 最近一次盯盘运行：{last_run['completed_at'][:19]}（结论：{last_run.get('reason') or 'ok'}）")
    if topics:
        lines.append('')
        lines.append('当前盯盘列表：')
        for t in topics[:12]:
            muted = ' [静音]' if t.get('muted') else ''
            b_ok = t.get('baselined_sources', 0)
            b_tot = t.get('source_count', 0)
            lines.append(f"· {t['display_name']}（{t['kind']}，基线 {b_ok}/{b_tot}）{muted}")
    else:
        lines.append('')
        lines.append('当前暂无活跃盯盘话题，可发送 /watch add DeepSeek 添加。')
    recent = state.get('recent_events') or []
    if recent:
        lines.append('')
        lines.append('近期捕获动态：')
        for ev in recent[:5]:
            lines.append(f"· [{ev.get('entity_name', '')}·{ev.get('status', '')}·{ev.get('materiality_score', 0)}分] {ev.get('title', '')[:46]}")
    return '\n'.join(lines)


def format_digest(events, *, topic_filter=''):
    header = f'近期已收录动态要点（{topic_filter}，只读不消耗推送名额）：' if topic_filter else '近期已收录动态要点（只读不消耗推送名额）：'
    if not events:
        return header + '\n暂无未推送的近期有效新动态（历史基线与已丢弃噪音已自动过滤）。'
    lines = [header]
    for ev in events[:8]:
        urls = [s.get('url') for s in (ev.get('evidence') or []) if isinstance(s, dict) and s.get('url')]
        src = f'（{urls[0]}）' if urls else ''
        pub = f" [{ev['published_at'][:10]}]" if ev.get('published_at') else ''
        lines.append(f"· {ev.get('entity_name', '')}{pub}：{ev.get('title', '')[:64]}{src}")
    return '\n'.join(lines)
