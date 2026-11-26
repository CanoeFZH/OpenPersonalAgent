"""Deterministic /feature slash-command parser and user-facing formatters."""
import re

from . import memory as personal

FEATURE_JOB_STATUS_LABELS = {
    'queued': '排队中',
    'running': '开发中',
    'awaiting_deploy': '待确认上线',
    'deploy_queued': '等待上线',
    'deploying': '上线发布中',
    'deployed': '已上线',
    'failed': '开发失败',
    'deploy_failed': '发布失败',
    'cancelled': '已取消',
}

FEATURE_STAGE_LABELS = {
    'queued': '排队等待',
    'preparing': '准备中',
    'syncing_repo': '同步仓库',
    'coding': '自动写码中',
    'checking_guardrails': '安全护栏校验',
    'regression_pass_1': '首次全量离线回归',
    'fixing_regression_1': '自动修复回归失败项',
    'regression_pass_2': '二次全量离线回归',
    'pushing_pr': '推送分支并创建 PR',
    'awaiting_deploy': '等待确认上线',
    'deploy_queued': '等待上线',
    'verifying_pr': '核验 PR 提交指纹',
    'merging_pr': '合并 PR 至 main',
    'deploying_aws': '滚动发布至 AWS',
    'cancelling': '正在停止',
    'interrupted': '服务重启中断',
}

_PREFIX_RE = re.compile(r'^/feature(?:\s+|[:：]\s*|(?=[^\x00-\x7f])|$)(.*)$', re.IGNORECASE | re.DOTALL)
_JOB_ID_RE = re.compile(r'^#?(?:f-?)?(\d{1,6})$', re.IGNORECASE)
_FILE_LINK_RE = re.compile(r'\[([^\]]+)\]\(file://[^)]+\)')


def _clean_summary(text):
    return _FILE_LINK_RE.sub(r'\1', text or '').strip()


def normalize_job_id(raw):
    text = (raw or '').strip()
    m = _JOB_ID_RE.fullmatch(text)
    if not m:
        return ''
    num = int(m.group(1))
    if num <= 0:
        return ''
    return f'F-{num:03d}'


def parse_feature_command(text):
    """Return (action, arg) if text is a /feature command, else None."""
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
    if head in ('deploy', 'approve', '上线', '发布'):
        jid = normalize_job_id(tail)
        return ('deploy', jid) if jid else ('invalid_id', tail or '缺少任务编号')
    if head in ('cancel', 'stop', '取消', '中止'):
        jid = normalize_job_id(tail)
        return ('cancel', jid) if jid else ('invalid_id', tail or '缺少任务编号')
    if head in ('logs', 'log', 'diag', '日志', '查日志'):
        if not tail:
            return ('logs', '')
        jid = normalize_job_id(tail)
        return ('logs', jid) if jid else ('invalid_id', tail)
    if head in ('config', 'cfg', 'settings', '配置'):
        if not tail:
            return ('config_view', '')
        cparts = tail.split()
        if len(cparts) >= 2:
            key_raw = cparts[0].lower()
            val_raw = cparts[1].lower()
            if val_raw in ('on', 'true', '1', 'enable', 'open', '开', '开启', '打开'):
                enabled = True
            elif val_raw in ('off', 'false', '0', 'disable', 'close', '关', '关闭'):
                enabled = False
            else:
                return ('config_invalid', tail)
            if key_raw in ('log-check', 'log_check', 'logcheck', 'autolog', 'logs', '日志', '日志检查', '自动查日志'):
                return ('config_set', ('auto_log_check', enabled))
            if key_raw in ('dev', 'feature-dev', 'feature_dev', 'feature', '开发', '开发模式', '开关'):
                return ('config_set', ('feature_dev_enabled', enabled))
        return ('config_invalid', tail)
    if len(rest) > 2000:
        return ('too_long', '')
    if personal.SECRET.search(rest):
        return ('sensitive', '')
    return ('create', rest)


def format_help():
    return (
        '云端代码迭代命令（仅限已绑定本人单独发送文字）：\n'
        '· /feature <需求描述> — 在 AWS 隔离分支上写码、跑回归并提 GitHub PR\n'
        '· /feature list — 查看最近迭代任务\n'
        '· /feature status F-001 — 查看任务详情、改动文件与 PR 链接\n'
        '· /feature deploy F-001 — 确认合并 PR 到 main 并滚动发布到 AWS\n'
        '· /feature cancel F-001 — 取消排队/开发中/待确认的任务\n'
        '· /feature logs [F-001] — 立即抓取线上脱敏日志巡检（或查看指定任务诊断）\n'
        '· /feature config — 查看开关（/feature config 日志检查 开|关、/feature config 开发 开|关）'
    )


def format_config(cfg):
    dev_on = cfg.get('feature_dev_enabled', True)
    log_on = cfg.get('feature_auto_log_check', True)
    return (
        '云端开发与日志巡检配置（与微信小程序「管理 → 开发与高级」实时同步）：\n'
        f"· 开发者高级功能（/feature）：{'已开启' if dev_on else '已关闭'}\n"
        f"· 部署后与报错自动查日志：{'已开启' if log_on else '已关闭'}\n\n"
        '快捷切换命令：\n'
        '· /feature config 日志检查 开 / 关\n'
        '· /feature config 开发 开 / 关\n'
        '· /feature logs（随时拉取实时脱敏巡检日志）'
    )


def format_job_list(jobs):
    if not jobs:
        return '还没有云端代码迭代任务。发送「/feature <需求描述>」即可开始一次自动开发与回归（完成后提 PR 等你确认上线）。'
    lines = ['最近云端代码迭代任务：']
    for job in jobs:
        label = FEATURE_JOB_STATUS_LABELS.get(job['status'], job['status'])
        snippet = (job['request_text'] or '').replace('\n', ' ')
        if len(snippet) > 36:
            snippet = snippet[:36] + '…'
        line = f"· {job['id']} [{label}] {snippet}"
        if job.get('pr_url'):
            line += f"\n  PR: {job['pr_url']}"
        if job['status'] == 'awaiting_deploy':
            line += f"\n  确认上线：/feature deploy {job['id']}"
        elif job['status'] in ('failed', 'deploy_failed') and job.get('error'):
            err_line = (job['error'] or '').replace('\n', ' ').strip()
            if len(err_line) > 72:
                err_line = err_line[:72] + '…'
            line += f"\n  原因：{err_line}"
        lines.append(line)
    return '\n'.join(lines)


def format_job_detail(job):
    label = FEATURE_JOB_STATUS_LABELS.get(job['status'], job['status'])
    lines = [
        f"任务 {job['id']} · 状态：{label}",
        f"需求：{job['request_text']}",
    ]
    stage = (job.get('stage') or '').strip()
    if stage and (job['status'] in ('running', 'deploying') or stage == 'interrupted'):
        stage_label = FEATURE_STAGE_LABELS.get(stage, stage)
        lines.append(f"当前阶段：{stage_label}（{stage}）" if stage_label != stage else f"当前阶段：{stage}")
    if job.get('branch_name'):
        lines.append(f"分支：{job['branch_name']}")
    if job.get('summary'):
        lines.append(f"改动摘要：{_clean_summary(job['summary'])}")
    changed = job.get('changed_files') or []
    if changed:
        preview = '、'.join(changed[:8]) + (f' 等 {len(changed)} 个文件' if len(changed) > 8 else '')
        lines.append(f"涉及文件：{preview}")
    if job.get('diff_stat'):
        lines.append(f"差异统计：{job['diff_stat']}")
    if job.get('regression_summary'):
        lines.append(f"回归结果：{job['regression_summary']}")
    if job.get('pr_url'):
        lines.append(f"GitHub PR：{job['pr_url']}")
    if job.get('deploy_result'):
        lines.append(f"发布结果：{job['deploy_result']}")
    if job.get('error'):
        lines.append(f"原因：{job['error']}")
    if job.get('diagnostic_log'):
        diag_preview = job['diagnostic_log'].strip()
        if len(diag_preview) > 500:
            diag_preview = diag_preview[:500] + '…'
        lines.append(f"诊断日志：\n{diag_preview}")
    if job['status'] == 'awaiting_deploy':
        lines.append(f"确认合并并发布到 AWS 请发：/feature deploy {job['id']}")
        lines.append(f"放弃本次改动请发：/feature cancel {job['id']}")
    return '\n'.join(lines)
