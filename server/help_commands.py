"""Pure parser, visibility filter, and static copy for global /help (/帮助) commands.

Security & boundary invariants:
- Purely static text: never reads store, config, secrets, feedback, logs, or external state.
- Tenant isolation: host-only topics (moa, feature, harness, feedback) are invisible in
  tenant_mode and yield the exact same unknown-topic reply as any random unknown topic.
- Anti-injection: rejects multi-argument, multiline, and nested-command inputs with a
  fixed usage hint without echoing user arguments or forwarding to models/handlers.
"""
from __future__ import annotations

import re

PUBLIC_TOPICS = ('memory', 'daily', 'proactive', 'watch')
HOST_ONLY_TOPICS = ('moa', 'feature', 'rsi', 'harness', 'feedback')

UNAUTHORIZED_HELP_REPLY = '请在绑定后单独发送文字 /帮助。'
INVALID_SYNTAX_REPLY = '用法：单独发 /help 或 /帮助 查看总览，也可加一个主题词（例如 /help watch）。'
UNKNOWN_TOPIC_REPLY = '没有这个帮助主题，发 /帮助 查看可用主题。'

_COMMAND_RE = re.compile(r'/(?:help|帮助)', re.ASCII | re.IGNORECASE)

_TOPIC_ALIASES = {
    'memory': 'memory',
    'mem': 'memory',
    '记忆': 'memory',
    '偏好': 'memory',
    'daily': 'daily',
    'todo': 'daily',
    'routine': 'daily',
    '日常': 'daily',
    '待办': 'daily',
    '提醒': 'daily',
    '简报': 'daily',
    'proactive': 'proactive',
    '主动': 'proactive',
    '主动提醒': 'proactive',
    'watch': 'watch',
    '盯盘': 'watch',
    '动态': 'watch',
    'moa': 'moa',
    '多代理': 'moa',
    '深度任务': 'moa',
    'feature': 'feature',
    '开发': 'feature',
    '迭代': 'feature',
    'rsi': 'rsi',
    '自进化': 'rsi',
    '进化': 'rsi',
    'harness': 'harness',
    '引擎': 'harness',
    'feedback': 'feedback',
    '反馈': 'feedback',
}

_TOPIC_DETAILS = {
    'memory': (
        '记忆与偏好（直接用自然语言，无需斜杠命令）\n\n'
        '· 自动记录：聊到长期偏好、饮食忌口、工作背景或回复风格时会自动记下，发 /proactive undo 可撤销最近一条\n'
        '· 主动记住：直接说「记住我以后回复尽量精简」「更新一下，我搬到上海了」\n'
        '· 查看与删除：直接说「查看我的记忆」「忘掉关于某某的记忆」「暂停记忆」「恢复记忆」「清空记忆」'
    ),
    'daily': (
        '待办、提醒与每日简报（直接用自然语言，无需斜杠命令）\n\n'
        '· 待办与提醒：直接说「明天上午 10 点提醒我开会」「记一下今晚买菜」「开会改到下午 3 点」「买菜搞定了」\n'
        '· 例行简报：接入模型后，直接说「每天早上八点给我待办简报」「每周一提醒我写周报」\n'
        '· 联网与资料：直接发链接看要点总结、查天气或资讯'
    ),
    'proactive': (
        '主动提醒与帮记（/proactive 或 /主动）\n\n'
        '· /proactive — 查看当前档位、今日预算与近期记录\n'
        '· /proactive config level off|quiet|balanced — 切换关闭 / 仅顺手一提 / 允许每日 ≤2 条提醒\n'
        '· /proactive config memory confirm|auto — 切换先草稿确认 / 高置信自动写入\n'
        '· /proactive config max_l2 0|1|2 · quiet_hours 22:30-08:30 — 调整每日上限与勿扰时段\n'
        '· /proactive confirm P-001 / dismiss P-001 — 采纳或忽略一条建议或旧记忆整理草稿\n'
        '· /proactive undo [P-001] — 撤销最近一条（或指定编号）自动写入的记忆\n'
        '· /proactive mute <主题> / unmute <主题> — 屏蔽或恢复某类主题\n'
        '· /proactive run — 立即执行一次防打扰复盘（需已绑定主人或管理员）'
    ),
    'watch': (
        '跟踪公开动态（/watch 或 /盯盘）\n\n'
        '· /watch — 查看当前盯盘名单与今日预算\n'
        '· /watch digest [话题] — 查看已静默收录的近期要点（不占推送名额，配对设备可读）\n'
        '· /watch add DeepSeek — 新增盯盘（也支持 owner/repo、公开链接，或直接说「帮我盯着点 DeepSeek 最新动态」）\n'
        '· /watch remove <话题> — 取消盯盘；/watch mute <话题> / unmute <话题> — 静音 7 天或恢复\n'
        '· /watch bootstrap — 静默建基线（0 刷屏）；/watch run — 立即检查增量\n'
        '（增删改、静音与立即检查仅限已绑定主人或管理员）'
    ),
    'moa': (
        '深度任务与多代理协作（/moa）\n\n'
        '· /moa <复杂问题> — 先快速首复，再在后台多代理并行拆解并汇总推送\n'
        '· /moa @agy <任务> / @codex <任务> / @deepseek <任务> — 单次指定执行引擎\n'
        '· /moa list — 查看近期多代理任务\n'
        '· /moa status M-001 / cancel M-001 — 查看进度或取消任务\n'
        '· /moa config — 查看与切换开关、自动路由、引擎及协作模式'
    ),
    'feature': (
        '开发需求与日志巡检（/feature，仅已绑定本人纯文字）\n\n'
        '· /feature <需求描述> — 在隔离分支自动开发、跑回归并提交 PR（确认后才发布）\n'
        '· /feature list / status F-001 — 查看任务列表或详情\n'
        '· /feature deploy F-001 / cancel F-001 — 确认合并发布或取消任务\n'
        '· /feature logs [F-001] — 拉取脱敏巡检日志\n'
        '· /feature config — 查看与切换日志检查及开发模式开关'
    ),
    'rsi': (
        '基于用户数据的自进化（/rsi，仅宿主机本人纯文字）\n\n'
        '· /rsi — 查看当前自进化模式、生效策略版本与合成回归候选数\n'
        '· /rsi report — 查看当前策略参数、Playbook 行为提示与近期版本\n'
        '· /rsi run — 立即基于脱敏行为聚合运行一轮自进化评估\n'
        '· /rsi apply [V-001] / /rsi rollback [V-001|baseline] — 应用或一键回滚策略版本\n'
        '· /rsi mode auto|confirm|shadow|off — 切换自动调优 / 确认生效 / 影子演练 / 关闭\n'
        '· /rsi cases — 查看零 PII 合成回归候选 Case 列表'
    ),
    'harness': (
        '切换运行引擎（/harness，需单独发文字）\n\n'
        '· /harness — 查看当前运行引擎与可用选项\n'
        '· /harness <目标ID> — 切换引擎（例如 /harness default）\n'
        '· 也可直接发「切换到云端 Codex」「切换到本地 DeepSeek Harness」或「切换到默认模型」'
    ),
    'feedback': (
        '提交体验反馈（/feedback）\n\n'
        '· /feedback <问题描述> — 记入待改进清单（请勿包含密码、密钥或个人号码）\n'
        '· /feedback 或 /feedback list — 查看待复盘反馈清单'
    ),
}


def is_recovery_help_command(text: object) -> bool:
    """True only for single-line standalone /help or /帮助 with at most one short topic token."""
    spec = parse_help_command(text)
    return spec is not None and spec[0] in ('home', 'topic')


def parse_help_command(text: object) -> tuple[str, str] | None:
    """Parse global /help (/帮助) command.

    Returns:
      - None: ordinary message (not a help command)
      - ('home', ''): overview menu
      - ('topic', normalized_topic): single-topic lookup (visibility checked later)
      - ('invalid_syntax', ''): recognizable help with invalid padding, separator, or topic
    """
    if not isinstance(text, str):
        return None
    stripped = text.strip(' \t')
    # Look through whitespace only to recognize malformed help. Never normalize
    # lookalike slashes, letters, or punctuation into a command.
    candidate = stripped.lstrip()
    prefix = _COMMAND_RE.match(candidate)
    if prefix is None:
        return None
    rest = candidate[prefix.end():]
    if rest and rest[0].isprintable() and not rest[0].isspace():
        return None  # e.g. /helpful
    if candidate != stripped or len(stripped) > 64:
        return ('invalid_syntax', '')
    if not rest:
        return ('home', '')
    # Only ASCII space/tab separate the command and its single topic word.
    # This also excludes control characters, slash arguments, and extra tokens.
    raw_token = rest.lstrip(' \t')
    if (not 1 <= len(raw_token) <= 32 or not raw_token.isprintable()
            or ' ' in raw_token or '/' in raw_token):
        return ('invalid_syntax', '')
    token = raw_token.lower()
    return ('topic', _TOPIC_ALIASES.get(token, token))


from . import managed_billing


def normalize_chat_text(text: str) -> str:
    """Keep significant whitespace on help and account-command candidates across transport, parsing and replay."""
    trimmed = text.strip()
    horizontal_trimmed = text.strip(' \t')
    if trimmed != horizontal_trimmed and (
        parse_help_command(text) is not None or managed_billing.parse_account_command(text) is not None
    ):
        return horizontal_trimmed
    return trimmed


def visible_topics(*, tenant_mode: bool = False, has_harnesses: bool = False) -> tuple[str, ...]:
    """Return ordered topic keys visible in the current runtime context."""
    topics = list(PUBLIC_TOPICS)
    if not tenant_mode:
        topics.extend(('moa', 'feature', 'rsi'))
        if has_harnesses:
            topics.append('harness')
        topics.append('feedback')
    return tuple(topics)


def format_help_home(*, tenant_mode: bool = False, has_harnesses: bool = False, managed_billing: bool = False) -> str:
    """Format concise, mobile-friendly overview menu strictly filtered by visible topics."""
    visible = set(visible_topics(tenant_mode=tenant_mode, has_harnesses=has_harnesses))
    lines = [
        '助手使用指南',
        '',
        '记忆与偏好　/help memory',
        '待办、提醒与每日简报　/help daily',
        '主动提醒　/help proactive',
        '跟踪公开动态　/help watch',
    ]
    if managed_billing:
        lines.append('账户余额与续费　/余额')
    host_items = []
    if 'moa' in visible:
        host_items.append('深度任务 /help moa')
    if 'feature' in visible:
        host_items.append('开发需求 /help feature')
    if 'rsi' in visible:
        host_items.append('自进化 /help rsi')
    if 'harness' in visible:
        host_items.append('切换引擎 /help harness')
    if 'feedback' in visible:
        host_items.append('提交反馈 /help feedback')
    if host_items:
        lines.append('')
        lines.append('进阶功能：' + ' · '.join(host_items))
    lines.append('')
    lines.append('例如，发 /help watch 看怎样跟踪一个话题。')
    return '\n'.join(lines)


def format_help_reply(spec: tuple[str, str], *, tenant_mode: bool = False, has_harnesses: bool = False,
                      managed_billing: bool = False) -> str:
    """Render static help response for a parsed command spec."""
    action, arg = spec
    if action == 'invalid_syntax':
        return INVALID_SYNTAX_REPLY
    if action == 'home':
        return format_help_home(tenant_mode=tenant_mode, has_harnesses=has_harnesses, managed_billing=managed_billing)
    if action == 'topic':
        visible = set(visible_topics(tenant_mode=tenant_mode, has_harnesses=has_harnesses))
        if arg in visible and arg in _TOPIC_DETAILS:
            if arg == 'daily':
                media = '带文字转写的语音或普通文档' if tenant_mode else '图片、语音和文档'
                return f'{_TOPIC_DETAILS[arg]}，也可直接发{media}提问'
            return _TOPIC_DETAILS[arg]
        return UNKNOWN_TOPIC_REPLY
    return INVALID_SYNTAX_REPLY
