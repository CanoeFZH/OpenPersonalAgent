"""Deterministic /moa command parser, conservative auto-router, and formatters."""
import re

from . import memory as personal

MOA_MODES = ('subagents', 'workflow', 'swarm')

MOA_MODE_LABELS = {
    'subagents': '并行子代理',
    'workflow': '动态工作流',
    'swarm': '蜂群协作',
}

MOA_JOB_STATUS_LABELS = {
    'queued': '排队中',
    'running': '多代理执行中',
    'done': '已完成',
    'failed': '执行失败',
    'cancelled': '已取消',
}

MOA_STAGE_LABELS = {
    'queued': '排队等待宿主机 AGY',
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
_JOB_ID_RE = re.compile(r'^#?(?:m-?)?(\d{1,6})$', re.IGNORECASE)
_FILE_LINK_RE = re.compile(r'\[([^\]]+)\]\(file://[^)]+\)')
_URL_RE = re.compile(r'https?://', re.IGNORECASE)

# Conservative negative exclusions: everyday assistant intents stay synchronous.
_AUTO_ROUTE_NEG_RE = re.compile(
    r'(?:提醒我|闹钟|待办|记一下|记下来|帮我记|记住|忘掉|清空记忆|例行|简报|'
    r'天气|几点|星期几|周几|改期|延后|已完成|搞定了|删掉|删除|取消提醒|'
    r'待优化|抓\s*case|不要记|不用记|别联网|不要联网|'
    r'刚才的文件|这个文件|那份文件|这份文档|附件|画张|画一张|海报|生成图片|生成视频|生成音乐|配音|朗读)',
    re.IGNORECASE,
)

# High-confidence complex multi-angle / deep-research triggers.
_AUTO_ROUTE_POS_RE = re.compile(
    r'(?:深度调研|深度分析|深度拆解|全面对比|系统性?对比|多角度分析|'
    r'多维度(?:分析|评估|对比)|详细调研报告|调研报告|可行性分析|'
    r'利弊(?:全面|深度|系统)?分析|优缺点(?:全面|深度|系统)?对比|'
    r'多专家|多代理|帮我写一份.{0,24}(?:报告|方案|评估|对比)|'
    r'从.{1,16}(?:和|与|、).{1,16}(?:角度|维度|视角).{0,16}(?:分析|对比|评估|评价))'
)


def clean_reply_text(text):
    cleaned = _FILE_LINK_RE.sub(r'\1', (text or '').strip())
    cleaned = re.sub(r'\n{3,}', '\n\n', cleaned)
    return cleaned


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
    if len(rest) > 2000:
        return ('too_long', '')
    if personal.SECRET.search(rest):
        return ('sensitive', '')
    return ('create', rest)


def should_auto_route_moa(text):
    """Conservatively detect complex multi-angle / deep-research prompts suitable for async MOA."""
    s = (text or '').strip()
    if not (20 <= len(s) <= 2000):
        return False
    if s.startswith('/'):
        return False
    if _URL_RE.search(s) or personal.SECRET.search(s):
        return False
    if _AUTO_ROUTE_NEG_RE.search(s):
        return False
    return bool(_AUTO_ROUTE_POS_RE.search(s))


def build_fast_reply_messages(request_text):
    return [
        {
            'role': 'system',
            'content': (
                '你是用户的私人助理。用户刚提交了一个较复杂的任务，系统已立即在后台委派给多代理（MOA）深入并行处理。\n'
                '请你用 1～2 句简洁、自然的中文给出第一时间的初步思路或拆解方向（不超过 90 字），'
                '不要编造未核实的最新数据，不要重复任务编号或指令。\n'
                '只输出一个合法裸 JSON 对象：{"reply":"你的1-2句快速初复","actions":[]}。'
            ),
        },
        {'role': 'user', 'content': (request_text or '').strip()[:1500]},
    ]


def deterministic_fast_reply(request_text):
    snippet = re.sub(r'\s+', ' ', (request_text or '').strip())
    if len(snippet) > 32:
        snippet = snippet[:32] + '…'
    if snippet:
        return f'收到关于「{snippet}」的诉求，这个问题适合从核心结论、关键对比与落地风险几个维度并行拆解。'
    return '收到，这个问题适合从多个维度并行拆解核验，先为你理清主线方向。'


def format_initial_ack(job, fast_text, *, queue_busy=False):
    mode_label = MOA_MODE_LABELS.get(job.get('mode') or 'subagents', '并行子代理')
    trigger_hint = '（自动识别为深度任务）' if job.get('trigger_source') == 'auto' else ''
    queue_hint = '\n⏳ 当前后台有任务运行中，已排在下一位，轮到后自动执行。' if queue_busy else ''
    lead = clean_reply_text(fast_text) or deterministic_fast_reply(job.get('request_text', ''))
    return (
        f'{lead}\n\n'
        f'🧠 已委派后台 AGY 多代理执行（任务 {job["id"]} · {mode_label}{trigger_hint}），完成后会自动汇总统一结论推送给你。'
        f'{queue_hint}\n'
        f'随时可发 /moa status {job["id"]} 查看进度，或 /moa cancel {job["id"]} 取消。'
    )


def format_help():
    return (
        'MOA 多代理异步委派命令（先快回，再委派宿主机 AGY 原生多代理汇总推送）：\n'
        '· /moa <复杂问题或任务> — 立即快速首复，并在后台启动 AGY 多代理并行执行\n'
        '· /moa list — 查看最近多代理任务\n'
        '· /moa status M-001 — 查看任务进度、协作专家与结果摘要\n'
        '· /moa cancel M-001 — 取消排队或执行中的任务\n'
        '· /moa config — 查看配置（支持开关、自动路由、模式切换，与微信小程序实时同步）'
    )


def format_config(cfg):
    moa_on = cfg.get('moa_enabled', True)
    auto_on = cfg.get('moa_auto_route', True)
    mode = cfg.get('moa_mode', 'subagents')
    mode_label = MOA_MODE_LABELS.get(mode, mode)
    return (
        'MOA 多代理委派配置（与微信小程序「管理 → 开发与高级」实时同步）：\n'
        f"· MOA 多代理总开关：{'已开启' if moa_on else '已关闭'}\n"
        f"· 复杂任务自动委派：{'已开启' if auto_on else '已关闭'}\n"
        f"· AGY 多代理模式：{mode_label}（{mode}）\n\n"
        '快捷切换命令：\n'
        '· /moa config 开关 开 / 关\n'
        '· /moa config 自动路由 开 / 关\n'
        '· /moa config 模式 子代理 / 工作流 / 蜂群'
    )


def format_job_list(jobs):
    if not jobs:
        return '还没有 MOA 多代理任务。发送「/moa <复杂任务>」即可先快回再后台并行汇总。'
    lines = ['最近 MOA 多代理任务：']
    for job in jobs:
        label = MOA_JOB_STATUS_LABELS.get(job['status'], job['status'])
        snippet = (job.get('request_text') or '').replace('\n', ' ').strip()
        if len(snippet) > 36:
            snippet = snippet[:36] + '…'
        line = f"· {job['id']} [{label}] {snippet}"
        agents = job.get('delegated_agents') or []
        if agents:
            names = '、'.join(str(a.get('role') or a.get('type_name') or '专家') for a in agents[:4])
            line += f'\n  协作专家：{names}'
        if job['status'] == 'failed' and job.get('error'):
            err = job['error'].replace('\n', ' ').strip()
            line += f"\n  原因：{err[:80]}{'…' if len(err) > 80 else ''}"
        lines.append(line)
    return '\n'.join(lines)


def format_job_detail(job):
    label = MOA_JOB_STATUS_LABELS.get(job['status'], job['status'])
    mode_label = MOA_MODE_LABELS.get(job.get('mode') or 'subagents', job.get('mode') or 'subagents')
    lines = [
        f"多代理任务 {job['id']} · 状态：{label}",
        f"模式：{mode_label}（{'自动触发' if job.get('trigger_source') == 'auto' else '手动 /moa'}）",
        f"任务：{job.get('request_text') or ''}",
    ]
    stage = (job.get('stage') or '').strip()
    if stage and job['status'] in ('queued', 'running'):
        stage_label = MOA_STAGE_LABELS.get(stage, stage)
        lines.append(f'当前阶段：{stage_label}')
    agents = job.get('delegated_agents') or []
    if agents:
        parts = []
        for a in agents[:6]:
            role = str(a.get('role') or a.get('type_name') or '专家')
            st = a.get('status') or ''
            parts.append(f"{role}({'完成' if st == 'done' else '执行中'})" if st else role)
        lines.append('协作专家：' + '、'.join(parts))
    if job.get('duration_seconds'):
        lines.append(f"总耗时：{job['duration_seconds']:.1f} 秒")
    if job.get('fast_reply'):
        lines.append(f"快速初复：{clean_reply_text(job['fast_reply'])[:200]}")
    if job.get('final_reply'):
        preview = clean_reply_text(job['final_reply'])
        if len(preview) > 1200:
            preview = preview[:1200] + '…'
        lines.append(f'汇总结论：\n{preview}')
    if job.get('error'):
        lines.append(f"原因：{job['error']}")
    return '\n'.join(lines)


def format_final_notification(job, final_reply, *, delegated_agents=None, duration_seconds=None):
    agents = delegated_agents if delegated_agents is not None else (job.get('delegated_agents') or [])
    meta_parts = []
    if duration_seconds is not None and duration_seconds > 0:
        meta_parts.append(f'{int(round(duration_seconds))}s')
    if agents:
        roles = [str(a.get('role') or a.get('type_name') or '').strip() for a in agents if isinstance(a, dict)]
        roles = [r for r in roles if r][:4]
        if roles:
            meta_parts.append('协作专家：' + '、'.join(roles))
    meta = f"（{' · '.join(meta_parts)}）" if meta_parts else ''
    body = clean_reply_text(final_reply)
    if len(body) > 3200:
        body = body[:3200].rstrip() + '\n…（完整内容可发 /moa status ' + job['id'] + ' 或在小程序查看）'
    return f"✅ 多代理任务 {job['id']} 已汇总完成{meta}\n\n{body}"
