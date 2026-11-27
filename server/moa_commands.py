"""Deterministic /moa command parser, multi-engine resolver, auto-router, and IM-neutral formatters."""
import re

from . import memory as personal

MOA_MODES = ('subagents', 'workflow', 'swarm')
MOA_ENGINES = ('auto', 'antigravity', 'codex', 'deepseekharness')
MOA_CONCRETE_ENGINES = ('antigravity', 'codex', 'deepseekharness')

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
_ENGINE_OVERRIDE_RE = re.compile(r'^@([A-Za-z0-9_-]{1,32})(?:\s+(.*)|$)', re.DOTALL)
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


def parse_moa_engine(raw, *, allow_auto=True):
    val = (raw or '').strip().lower()
    if allow_auto and val in ('auto', 'default', '自动', '跟随', '跟随当前模型'):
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
    ov_match = _ENGINE_OVERRIDE_RE.match(rest)
    if ov_match:
        raw_alias = ov_match.group(1)
        task_text = (ov_match.group(2) or '').strip()
        eng = parse_moa_engine(raw_alias, allow_auto=False)
        if not eng:
            return ('invalid_engine', raw_alias)
        if not task_text:
            return ('empty_task', eng)
        if len(task_text) > 2000:
            return ('too_long', '')
        if personal.SECRET.search(task_text):
            return ('sensitive', '')
        return ('create_with_engine', (eng, task_text))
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
    eng_key = job.get('engine') or 'antigravity'
    eng_short = MOA_ENGINE_SHORT.get(eng_key, eng_key)
    trigger_hint = '（自动识别为深度任务）' if job.get('trigger_source') == 'auto' else ''
    queue_hint = '\n⏳ 当前后台有任务运行中，已排在下一位，轮到后自动执行。' if queue_busy else ''
    lead = clean_reply_text(fast_text) or deterministic_fast_reply(job.get('request_text', ''))
    return (
        f'{lead}\n\n'
        f'🧠 已委派后台 {eng_short} 多代理执行（任务 {job["id"]} · {mode_label}{trigger_hint}），完成后会自动汇总统一结论回推给你。'
        f'{queue_hint}\n'
        f'随时可发 /moa status {job["id"]} 查看进度，或 /moa cancel {job["id"]} 取消。'
    )


def format_help():
    return (
        'MOA 多代理异步委派命令（先快速初复，再委派后台原生多代理并行汇总并回推到原 IM 会话）：\n'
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
        'MOA 多代理委派配置（与后端管理接口实时同步）：\n'
        f"· MOA 多代理总开关：{'已开启' if moa_on else '已关闭'}\n"
        f"· 复杂任务自动委派：{'已开启' if auto_on else '已关闭'}\n"
        f'· 默认执行引擎：{eng_label}（{engine}）\n'
        f'· 多代理协作模式：{mode_label}（{mode}）\n\n'
        '快捷切换命令：\n'
        '· /moa config 开关 开 / 关（或 /moa config enabled on / off）\n'
        '· /moa config 自动路由 开 / 关（或 /moa config auto on / off）\n'
        '· /moa config 引擎 自动 / agy / codex / deepseek\n'
        '· /moa config 模式 子代理 / 工作流 / 蜂群'
    )


def format_job_list(jobs):
    if not jobs:
        return '还没有 MOA 多代理任务。发送「/moa <复杂任务>」即可先快回再后台并行汇总。'
    lines = ['最近 MOA 多代理任务：']
    for job in jobs:
        label = MOA_JOB_STATUS_LABELS.get(job['status'], job['status'])
        eng_short = MOA_ENGINE_SHORT.get(job.get('engine') or 'antigravity', job.get('engine') or 'AGY')
        snippet = (job.get('request_text') or '').replace('\n', ' ').strip()
        if len(snippet) > 36:
            snippet = snippet[:36] + '…'
        line = f"· {job['id']} [{eng_short}·{label}] {snippet}"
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
    eng_key = job.get('engine') or 'antigravity'
    eng_label = MOA_ENGINE_LABELS.get(eng_key, eng_key)
    lines = [
        f"多代理任务 {job['id']} · 状态：{label}",
        f'引擎：{eng_label}（{eng_key}）',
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
        for a in agents[:8]:
            role = str(a.get('role') or a.get('type_name') or '专家')
            st = '完成' if a.get('status') == 'done' else '执行中'
            parts.append(f'{role}({st})')
        lines.append('协作专家：' + '、'.join(parts))
    if job.get('duration_seconds') is not None:
        lines.append(f"耗时：{float(job['duration_seconds']):.1f}s")
    if job.get('final_reply'):
        body = clean_reply_text(job['final_reply'])
        if len(body) > 1200:
            body = body[:1200].rstrip() + f'\n…（完整全文可通过管理接口 GET /api/v1/im/moa/jobs/{job["id"]} 查看）'
        lines.append('\n【统一汇总结果】\n' + body)
    elif job.get('error'):
        lines.append('错误：' + str(job['error'])[:400])
    return '\n'.join(lines)


def format_final_notification(job, final_reply, *, delegated_agents=None, duration_seconds=None):
    agents = delegated_agents if delegated_agents is not None else (job.get('delegated_agents') or [])
    eng_key = job.get('engine') or 'antigravity'
    eng_short = MOA_ENGINE_SHORT.get(eng_key, eng_key)
    header = f"✨ 多代理汇总完成（{job['id']} · {eng_short}"
    meta_parts = []
    if agents:
        meta_parts.append(f'{len(agents)} 位专家协同')
    if duration_seconds is not None:
        meta_parts.append(f'{float(duration_seconds):.0f}s')
    if meta_parts:
        header += ' · ' + ' · '.join(meta_parts)
    header += '）'
    body = clean_reply_text(final_reply)
    if len(body) > 3200:
        body = body[:3200].rstrip() + f'\n…（完整全文可通过管理接口 GET /api/v1/im/moa/jobs/{job["id"]} 查看）'
    return f'{header}\n\n{body}'
