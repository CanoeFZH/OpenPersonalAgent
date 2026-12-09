"""Deterministic /proactive command parser, strict config validators, and user-facing formatters."""
import re

PROACTIVE_LEVELS = ('off', 'quiet', 'balanced')
PROACTIVE_MEMORY_MODES = ('confirm', 'auto')
DEFAULT_QUIET_HOURS = '22:30-08:30'
DEFAULT_MAX_L2_PER_DAY = 2
MAX_ALLOWED_L2_PER_DAY = 2
MAX_L2_PER_WEEK = 10
DEFAULT_INTERVAL_MINUTES = 120

PROACTIVE_LEVEL_LABELS = {
    'off': '已关闭（不做主动筹备或触达）',
    'quiet': '静默模式（仅 L0 预查与 L1 顺手一提，0 单独弹窗）',
    'balanced': '平衡模式（L0 预查 + L1 顺手一提 + L2 高价值推送 ≤2条/天）',
}

PROACTIVE_MEMORY_LABELS = {
    'confirm': '确认后写入（先出草稿，顺手询问确认）',
    'auto': '高置信自动写入（仅新增、不覆盖，支持 /proactive undo 一键撤销）',
}

PROACTIVE_ACTION_STATUS_LABELS = {
    'planned': '规划中',
    'ready': '已就绪',
    'pending_delivery': '待安全推送',
    'surfaced': '已触达',
    'consumed': '已采纳',
    'dismissed': '已忽略',
    'undone': '已撤销',
    'expired': '已过期',
    'invalidated': '已失效',
}

_PREFIX_RE = re.compile(r'^/(?:proactive|主动)(?:\s+|[:：]\s*|$)(.*)$', re.IGNORECASE | re.DOTALL)
_ACTION_ID_RE = re.compile(r'^#?(?:p-?)?(\d{1,6})$', re.IGNORECASE)
_QUIET_HOURS_RE = re.compile(r'^([01]\d|2[0-3]):([0-5]\d)\s*[-~～]\s*([01]\d|2[0-3]):([0-5]\d)$')


def normalize_action_id(raw):
    text = (raw or '').strip()
    m = _ACTION_ID_RE.fullmatch(text)
    if not m:
        return ''
    num = int(m.group(1))
    if num <= 0:
        return ''
    return f'P-{num:03d}'


def parse_proactive_level(raw):
    val = (raw or '').strip().lower()
    if val in ('off', '0', 'false', 'disable', 'disabled', '关', '关闭'):
        return 'off'
    if val in ('quiet', 'l1', 'silent', '静默', '免打扰', '不弹窗'):
        return 'quiet'
    if val in ('balanced', 'l2', 'on', 'default', '平衡', '开启', '主动'):
        return 'balanced'
    return ''


def parse_proactive_memory_mode(raw):
    val = (raw or '').strip().lower()
    if val in ('confirm', 'draft', 'ask', '确认', '先确认', '草稿'):
        return 'confirm'
    if val in ('auto', 'automatic', '自动', '自动写入'):
        return 'auto'
    return ''


def validate_max_l2_per_day(raw):
    if isinstance(raw, bool):
        raise ValueError('max_l2_per_day 必须为整数 0、1 或 2')
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str) and raw.strip().isdigit():
        val = int(raw.strip())
    else:
        raise ValueError('max_l2_per_day 仅支持 0、1 或 2（硬上限为每天最多 2 条 L2 主动推送）')
    if val not in (0, 1, 2):
        raise ValueError('max_l2_per_day 仅支持 0、1 或 2（硬上限为每天最多 2 条 L2 主动推送）')
    return val


def validate_quiet_hours(raw):
    if not isinstance(raw, str):
        raise ValueError('quiet_hours 格式须为 HH:MM-HH:MM（如 22:30-08:30）')
    m = _QUIET_HOURS_RE.fullmatch(raw.strip())
    if not m:
        raise ValueError('quiet_hours 格式须为 HH:MM-HH:MM（如 22:30-08:30）')
    sh, sm, eh, em = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
    if sh == eh and sm == em:
        raise ValueError('quiet_hours 起止时间不能相同')
    return f'{sh:02d}:{sm:02d}-{eh:02d}:{em:02d}'


def parse_proactive_command(text):
    """Return (action, arg) if text is a /proactive command, else None."""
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

    if head in ('status', 'list', 'ls', '状态', '查看'):
        return ('status', '')
    if head in ('help', '帮助', '?'):
        return ('help', '')
    if head in ('off', '关闭'):
        return ('config_set', ('proactive_level', 'off'))
    if head in ('quiet', '静默'):
        return ('config_set', ('proactive_level', 'quiet'))
    if head in ('on', 'balanced', '开启', '平衡'):
        return ('config_set', ('proactive_level', 'balanced'))
    if head in ('run', 'scan', '运行', '检查'):
        if tail:
            return ('invalid', '运行命令不需要额外参数，请发送 /proactive run')
        return ('run', '')
    if head in ('undo', '撤销'):
        if not tail:
            return ('undo', '')
        aid = normalize_action_id(tail)
        return ('undo', aid) if aid else ('invalid', f'任务编号无效：{tail[:40]}（示例：/proactive undo P-001）')
    if head in ('confirm', 'accept', '确认', '采纳'):
        aid = normalize_action_id(tail)
        return ('confirm', aid) if aid else ('invalid', '请指定要确认的建议编号，例如 /proactive confirm P-001')
    if head in ('dismiss', 'reject', '忽略', '拒绝'):
        aid = normalize_action_id(tail)
        return ('dismiss', aid) if aid else ('invalid', '请指定要忽略的建议编号，例如 /proactive dismiss P-001')
    if head in ('mute', '屏蔽', '静音'):
        topic = tail.strip()
        if not topic or len(topic) > 80:
            return ('invalid', '请指定要屏蔽的主题关键词（1～80 字），例如 /proactive mute 股票')
        return ('mute', topic)
    if head in ('unmute', '取消屏蔽'):
        topic = tail.strip()
        if not topic or len(topic) > 80:
            return ('invalid', '请指定要取消屏蔽的主题关键词，例如 /proactive unmute 股票')
        return ('unmute', topic)
    if head in ('config', 'cfg', 'settings', '配置'):
        if not tail:
            return ('config_view', '')
        cparts = tail.split(None, 1)
        if len(cparts) < 2:
            return ('config_invalid', tail)
        key_raw = cparts[0].strip().lower()
        val_raw = cparts[1].strip()
        if key_raw in ('level', 'mode', '级别', '模式', '开关'):
            lv = parse_proactive_level(val_raw)
            return ('config_set', ('proactive_level', lv)) if lv else ('config_invalid', tail)
        if key_raw in ('memory', 'memory_mode', 'mem', '记忆', '帮记'):
            mm = parse_proactive_memory_mode(val_raw)
            return ('config_set', ('proactive_memory_mode', mm)) if mm else ('config_invalid', tail)
        if key_raw in ('max_l2', 'max_l2_per_day', 'budget', '上限', '每日上限'):
            try:
                val = validate_max_l2_per_day(val_raw)
                return ('config_set', ('proactive_max_l2_per_day', val))
            except ValueError as exc:
                return ('invalid', str(exc))
        if key_raw in ('quiet_hours', 'quiet', '勿扰', '勿扰时段'):
            try:
                qh = validate_quiet_hours(val_raw)
                return ('config_set', ('proactive_quiet_hours', qh))
            except ValueError as exc:
                return ('invalid', str(exc))
        return ('config_invalid', tail)
    return ('invalid', f'不支持的子命令：{head[:40]}。发送 /proactive help 查看可用命令。')


def format_help():
    return (
        '主动助手控制命令（L0 静默预查 / L1 顺手一提 / L2 高价值推送）：\n'
        '· /proactive — 查看当前主动配置、今日预算与最近主动记录\n'
        '· /proactive config level off|quiet|balanced — 切换主动档位（关闭/仅静默顺提/允许 L2 ≤2条/天）\n'
        '· /proactive config memory confirm|auto — 切换主动帮记模式（确认草稿 / 高置信自动写入）\n'
        '· /proactive config max_l2 0|1|2 — 设置每日 L2 推送硬上限（仅允许 0、1 或 2）\n'
        '· /proactive config quiet_hours 22:30-08:30 — 设置勿扰时段（北京时间）\n'
        '· /proactive confirm P-001 / /proactive dismiss P-001 — 采纳或忽略一条主动建议\n'
        '· /proactive undo [P-001] — 撤销最近一条（或指定编号）自动写入的记忆\n'
        '· /proactive mute <主题> / /proactive unmute <主题> — 屏蔽或恢复某类主题\n'
        '· /proactive run — 立即按相同防打扰规则执行一次主动复盘\n'
        '· /watch — 管理动态盯盘（AI / 开源库 / 公司 / 自定义公开源）'
    )


def format_config(cfg):
    level = cfg.get('level', 'balanced')
    mem_mode = cfg.get('memory_mode', 'auto')
    max_l2 = cfg.get('max_l2_per_day', DEFAULT_MAX_L2_PER_DAY)
    qh = cfg.get('quiet_hours', DEFAULT_QUIET_HOURS)
    return (
        '主动助手配置：\n'
        f"· 主动级别：{PROACTIVE_LEVEL_LABELS.get(level, level)}（{level}）\n"
        f"· 主动帮记：{PROACTIVE_MEMORY_LABELS.get(mem_mode, mem_mode)}（{mem_mode}）\n"
        f'· 每日 L2 推送硬上限：{max_l2} 条（滚动 7 天上限 {MAX_L2_PER_WEEK} 条）\n'
        f'· 勿扰时段：{qh}（Asia/Shanghai）\n\n'
        '快捷切换：\n'
        '· /proactive config level off / quiet / balanced\n'
        '· /proactive config memory confirm / auto\n'
        '· /proactive config max_l2 0 / 1 / 2\n'
        '· /proactive config quiet_hours 22:30-08:30'
    )


def format_status(state, *, include_local_details=False):
    cfg = state.get('config') or {}
    quota = state.get('quota') or {}
    threads = state.get('threads') or []
    actions = state.get('actions') or []
    level = cfg.get('level', 'balanced')
    mem_mode = cfg.get('memory_mode', 'auto')
    lines = [
        '主动助手状态：',
        f"· 主动级别：{PROACTIVE_LEVEL_LABELS.get(level, level)}",
        f"· 主动帮记：{PROACTIVE_MEMORY_LABELS.get(mem_mode, mem_mode)}",
        f"· L2 预算：今日 {quota.get('day_used', 0)}/{cfg.get('max_l2_per_day', DEFAULT_MAX_L2_PER_DAY)}，近 7 天 {quota.get('week_used', 0)}/{MAX_L2_PER_WEEK}",
        f"· 勿扰时段：{cfg.get('quiet_hours', DEFAULT_QUIET_HOURS)}（北京时间）",
    ]
    if quota.get('backoff_until'):
        lines.append(f"· 自动静默退避中（因连续 2 次已送达推送满 48 小时无相关互动，暂停 L2 至 {quota['backoff_until'][:16]}）")
    last_run = state.get('last_run') or {}
    if last_run.get('completed_at'):
        reason = 'error' if last_run.get('status') == 'error' else last_run.get('reason')
        outcome = {
            'ok_l0_local_advisory': '已整理本地提示',
            'ok_l1_local_advisory': '已备好下次交谈时的提示',
            'error': '本次复盘未完成',
        }.get(reason, reason or '已完成')
        lines.append(f"· 最近一次后台复盘：{last_run['completed_at'][:19]}（结论：{outcome}）")
    if threads:
        lines.append('')
        lines.append('近期关注线索：')
        for th in threads[:5]:
            muted = ' [已静音]' if th.get('muted') else ''
            lines.append(f"· {th['topic']}{muted}（热度 {th.get('heat_score', 0):.1f}）")
    if actions:
        lines.append('')
        lines.append('最近主动记录：')
        for act in actions[:6]:
            st_lbl = PROACTIVE_ACTION_STATUS_LABELS.get(act['status'], act['status'])
            summary = (act.get('title') or act.get('result_text') or '').replace('\n', ' ').strip()
            if len(summary) > 48:
                summary = summary[:48] + '…'
            lines.append(f"· {act['id']} [{act['tier']}·{st_lbl}] {summary}")
            if (include_local_details and act.get('kind') == 'local_advisory'
                    and act['tier'] == 'L0' and act['status'] == 'ready'):
                detail = ' '.join((act.get('result_text') or '').split())
                if detail:
                    lines.append('  ' + (detail[:240] + '…' if len(detail) > 240 else detail))
    else:
        lines.append('')
        lines.append('最近暂无主动记录（后台会在有明确价值增量时静默筹备或轻提醒）。')
    return '\n'.join(lines)
