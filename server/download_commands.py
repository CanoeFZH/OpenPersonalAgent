"""Deterministic slash command parser for async background downloads (PA-146).

Supports `/downloads`, `/download`, `/dl`, and `/下载` with optional subcommands:
- (empty) / `list` / `ls` / `列表`
- `status <id>` / `show <id>` / `info <id>` / `查看 <id>` / `详情 <id>` / `<id>`
- `cancel <id>` / `stop <id>` / `取消 <id>` / `停止 <id>`
- `retry <id>` / `resume <id>` / `重试 <id>` / `续传 <id>`
- `help` / `帮助` / `?`
"""
from __future__ import annotations

import re

from .async_downloads import normalize_job_id

_PREFIX_RE = re.compile(
    r'^/(?:downloads|download|dl|下载)(?:\s+|[:：]\s*|(?=[^\x00-\x7f])|$)(.*)$',
    re.IGNORECASE | re.DOTALL,
)


def parse_download_command(text: str):
    """Return `(action, arg)` if `text` is a download control command, else `None`."""
    cleaned = (text or '').strip()
    m = _PREFIX_RE.match(cleaned)
    if not m:
        return None
    if '\n' in cleaned or '\r' in cleaned:
        return ('invalid', '命令须为单行，例如：`/downloads` 或 `/downloads status D-001`。')
    rest = (m.group(1) or '').strip()
    if not rest:
        return ('list', '')
    parts = rest.split(None, 1)
    head = parts[0].lower()
    tail = parts[1].strip() if len(parts) > 1 else ''
    if head in ('help', '帮助', '?'):
        return ('help', '')
    if head in ('list', 'ls', '列表'):
        if tail:
            return ('invalid', '用法：`/downloads` 或 `/downloads list`')
        return ('list', '')
    if head in ('status', 'show', 'info', 'detail', '状态', '查看', '详情'):
        if not tail:
            return ('list', '')
        jid = normalize_job_id(tail)
        return ('status', jid) if jid else ('invalid_id', tail)
    if head in ('cancel', 'stop', 'abort', '取消', '停止'):
        jid = normalize_job_id(tail)
        return ('cancel', jid) if jid else ('invalid_id', tail or '缺少任务编号')
    if head in ('retry', 'resume', '重试', '续传'):
        jid = normalize_job_id(tail)
        return ('retry', jid) if jid else ('invalid_id', tail or '缺少任务编号')
    # Convenience shorthand: `/downloads D-001` or `/dl 1`
    if not tail:
        jid = normalize_job_id(head)
        if jid:
            return ('status', jid)
    return ('invalid', f'不支持的子命令「{rest[:40]}」。发送 `/downloads help` 查看用法。')


def format_help() -> str:
    return (
        '后台异步下载命令：\n'
        '· `/downloads`（或 `/dl`、`/下载`）— 查看最近下载任务与进度\n'
        '· `/downloads status <编号>` — 查看任务详情与超时归因（如 `D-001`）\n'
        '· `/downloads cancel <编号>` — 取消排队中或下载中的任务并清理分片\n'
        '· `/downloads retry <编号>` — 重新排队已失败或已取消的任务（重置 20 分钟窗口）'
    )
