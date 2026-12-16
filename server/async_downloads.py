"""20-minute async disk-streaming download & RFC 9110 HTTP Range resume manager (PA-146).

Invariants:
- Rollback-safe additive SQLite table (`download_jobs`) + `meta.download_jobs_schema_version = '1'`.
  NEVER bumps core `PRAGMA user_version`.
- Zero background threads started inside `__init__`; caller explicitly calls `start()` / `stop()`.
- Never holds `store.lock` during network streaming, PDF parsing, or background summarization.
- Stores `.part` and `.meta.json` under `<state_dir>/async-downloads/` (`0o700` dir, `0o600` files,
  `O_NOFOLLOW`, zero raw secret query parameters in sidecar metadata).
- On completion, streams `.part` into `inbox`, inserts an atomic synthetic `messages` row
  (`is_synthetic=True, memory_eligible=False`), registers `channel_objects` (`kind='file'`),
  removes `.part`/`.meta.json`, and enqueues a WeChat `system_notifications` item when applicable.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import threading
import time
from urllib.parse import unquote, urlsplit

from . import inbox as inbox_mod
from . import memory as personal_memory
from . import pdf_worker as pdf_worker_mod
from . import web_access
from .store_base import current_now_iso, uid
from .wechat_format import safe_text_prefix

DOWNLOAD_JOBS_SCHEMA_VERSION = '1'
DEFAULT_DDL_SECONDS = 1200  # 20 minutes
_GH_OWNER_REPO_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')
_ARCHIVE_SECRET_PARAM_RE = re.compile(
    r'(?:^|[&#;?])(?:access_?token|api_?key|auth|password|passwd|pwd|cookie|session(?:_id)?|jwt|'
    r'(?:[\w.-]+[-_])?(?:token|key|secret|sig|signature|credentials?))\s*=',
    re.I,
)


def canonical_archive_url_candidates(raw_url: str) -> list[str]:
    """Return validated, strictly equivalent public HTTPS archive URL candidates.

    Supports exact normalized URLs plus strict HTTPS GitHub ``blob`` <-> ``raw``
    equivalence while preserving ref, path case, and meaningful query strings,
    and rejecting credentials, private hosts, ambiguous dot/slash segments, and
    secret query/fragment parameters.
    """
    if not isinstance(raw_url, str):
        return []
    text = raw_url.strip()
    if not text or len(text) > 4000 or any(ord(ch) <= 32 or ord(ch) == 127 for ch in text):
        return []
    try:
        raw_parts = urlsplit(text)
    except ValueError:
        return []
    if raw_parts.scheme.lower() != 'https':
        return []
    if raw_parts.username is not None or raw_parts.password is not None:
        return []
    if _ARCHIVE_SECRET_PARAM_RE.search(unquote(raw_parts.query)):
        return []
    if raw_parts.fragment:
        frag = unquote(raw_parts.fragment)
        if _ARCHIVE_SECRET_PARAM_RE.search(frag) or personal_memory.SECRET.search(frag):
            return []
    if web_access.is_blocked_public_url(text):
        return []
    try:
        norm = web_access.validate_public_url(text, reject_secret_query=True, https_only=True)
    except web_access.WebError:
        return []

    parsed = urlsplit(norm)
    segments = parsed.path.split('/')
    # Decode segment boundaries for validation only. Preserve the original path and ref for hashing.
    if '//' in parsed.path or re.search(r'%(?![0-9a-fA-F]{2})', parsed.path):
        return []
    for segment in segments:
        decoded = unquote(segment)
        if (decoded in ('.', '..') or '/' in decoded or '\\' in decoded
                or re.search(r'[\x00-\x1f\x7f]|%[0-9a-fA-F]{2}', decoded)):
            return []

    parts = segments[1:]
    if parsed.hostname == 'github.com' and len(parts) >= 5 and parts[2] == 'blob':
        if parsed.query not in ('', 'raw=1', 'raw=true'):
            return [norm]
        tail = parts[3:]
    elif parsed.hostname == 'raw.githubusercontent.com' and len(parts) >= 4 and not parsed.query:
        tail = parts[2:]
    else:
        return [norm]
    if (not all(parts) or tail[0] == 'refs'
            or not all(_GH_OWNER_REPO_RE.fullmatch(p) for p in parts[:2])):
        return [norm]
    repo = '/'.join(parts[:2])
    path = '/'.join(tail)
    blob = f'https://github.com/{repo}/blob/{path}'
    raw = f'https://raw.githubusercontent.com/{repo}/{path}'
    return list(dict.fromkeys((norm, blob, raw, blob + '?raw=true', blob + '?raw=1')))


MIN_DDL_SECONDS = 60
MAX_DDL_SECONDS = 3600
MIN_DISK_FREE_BYTES = 128 * 1024 * 1024
HOST_MAX_ACTIVE = 5
TENANT_MAX_ACTIVE = 2
DEFAULT_SLICE_TIMEOUT = 90.0

ACTIVE_STATUSES = frozenset({'queued', 'downloading', 'parsing', 'summarizing'})
TERMINAL_STATUSES = frozenset({'done', 'failed', 'cancelled'})
_BACKOFF_SECONDS = (10, 20, 40, 60)
_JOB_ID_RE = re.compile(r'^#?(?:d-?)?(\d{1,6})$', re.IGNORECASE)
_SAFE_PART_RE = re.compile(r'^[A-Za-z0-9._-]+\.part$')

STATUS_LABELS = {
    'queued': '排队/等待续传',
    'downloading': '下载中',
    'parsing': '解析中',
    'summarizing': '生成摘要中',
    'done': '已完成',
    'failed': '未完成（失败）',
    'cancelled': '已取消',
}


def normalize_job_id(raw: str) -> str:
    text = str(raw or '').strip()
    m = _JOB_ID_RE.fullmatch(text)
    if not m:
        return ''
    num = int(m.group(1))
    if num <= 0:
        return ''
    return f'D-{num:03d}'


def _clamp_ddl(raw, *, default=DEFAULT_DDL_SECONDS) -> int:
    if raw is None or raw == '':
        return default
    try:
        val = int(float(str(raw).strip()))
    except (TypeError, ValueError):
        return default
    return max(MIN_DDL_SECONDS, min(val, MAX_DDL_SECONDS))


def resolve_default_ddl_seconds() -> int:
    return _clamp_ddl(os.environ.get('PA_ASYNC_DOWNLOAD_DDL_SECONDS', ''), default=DEFAULT_DDL_SECONDS)


def resolve_async_download_enabled() -> bool:
    for key in ('OPA_ASYNC_DOWNLOAD_ENABLE', 'PA_ASYNC_DOWNLOAD_ENABLE'):
        raw = os.environ.get(key)
        if raw is not None and raw != '':
            return raw.strip() == '1'
    return True


_ARXIV_PDF_PATH_RE = re.compile(
    r'^/pdf/([0-9]{4}\.[0-9]{4,5}(?:v\d+)?|[a-z-]+(?:\.[a-z-]+)?/[0-9]{7}(?:v\d+)?)(?:\.pdf)?$',
    re.I,
)


def _expected_arxiv_paper_id(job: dict) -> str:
    """Extract the expected arXiv paper ID (with version if specified) for upgraded or direct arXiv PDF jobs."""
    for raw in (job.get('requested_url'), job.get('url')):
        u = str(raw or '').strip()
        if not u:
            continue
        abs_id = web_access._parse_arxiv_abs_url(u)
        if abs_id:
            return abs_id
        try:
            parsed = urlsplit(u)
        except ValueError:
            continue
        host = (parsed.hostname or '').rstrip('.').lower()
        if host in {'arxiv.org', 'www.arxiv.org'}:
            m = _ARXIV_PDF_PATH_RE.match(parsed.path or '')
            if m:
                return m.group(1)
    return ''


def _to_utc_dt(value) -> datetime:
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        dt = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def _fmt_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _fmt_bytes(num) -> str:
    if num is None:
        return '未知'
    try:
        n = max(0, int(num))
    except (TypeError, ValueError):
        return '未知'
    if n < 1024:
        return f'{n} B'
    if n < 1024 * 1024:
        return f'{n / 1024:.1f} KiB'
    return f'{n / (1024 * 1024):.2f} MiB'


def _fmt_progress(downloaded, total) -> str:
    dl = max(0, int(downloaded or 0))
    if total is not None and int(total) > 0:
        tot = int(total)
        pct = min(100.0, (dl / tot) * 100.0)
        return f'{_fmt_bytes(dl)} / {_fmt_bytes(tot)}（{pct:.1f}%）'
    if dl > 0:
        return f'已下载 {_fmt_bytes(dl)}（总大小未知）'
    return '0 B'


def _fmt_ddl_minutes(created_at: str, deadline_at: str, *, window_seconds=None) -> str:
    try:
        if window_seconds is not None and not isinstance(window_seconds, bool) and int(window_seconds) > 0:
            secs = int(window_seconds)
        else:
            secs = int(round((_to_utc_dt(deadline_at) - _to_utc_dt(created_at)).total_seconds()))
        if secs >= 60:
            mins = max(1, int(round(secs / 60.0)))
            return f'{mins} 分钟'
        return f'{max(1, secs)} 秒'
    except Exception:
        return '20 分钟'


def _guess_filename(url: str, content_type: str = '', *, is_pdf: bool = False) -> str:
    try:
        parsed = urlsplit(str(url or ''))
        tail = unquote((parsed.path or '').rstrip('/').rsplit('/', 1)[-1])
    except ValueError:
        tail = ''
    tail = ''.join(c for c in tail if ord(c) >= 32 and c not in '/\\').strip()
    mime = str(content_type or '').split(';', 1)[0].strip().lower()
    if is_pdf or mime == 'application/pdf':
        if not tail:
            return 'document.pdf'
        if not tail.lower().endswith('.pdf'):
            tail = tail[:120] + '.pdf'
        return tail[:160]
    if not tail:
        host = (urlsplit(str(url or '')).hostname or 'webpage').strip('.')
        ext = '.html' if mime in {'text/html', 'application/xhtml+xml', ''} else '.txt'
        return (host[:80] + ext)[:160]
    return tail[:160]


def _short_label(job: dict) -> str:
    title = str(job.get('title') or '').strip()
    if title:
        return title[:80]
    return _guess_filename(job.get('url', ''), is_pdf=(job.get('kind') == 'pdf'))[:80]


def _origin_badge(code: str, origin: str = '', http_status=None) -> str:
    return web_access.describe_error_origin(code, origin=origin, http_status=http_status)


def build_fallback_summary(imported: dict, *, parse_error_code: str = '') -> str:
    """Deterministic excerpt/coverage summary used when no model is available or model fails."""
    entry = imported.get('entry') or {}
    status = entry.get('parse_status') or 'error'
    pdf_meta = imported.get('pdf_meta')
    pdf_pages = imported.get('pdf_pages') or []
    if parse_error_code == 'local_parse_timeout':
        return '下载已完成并保存原文件，但本地 PDF 解析超时（下载服务侧）。可在资料收件箱重试或稍后按需读取。'
    if status != 'ready':
        msg = str(entry.get('parse_message') or '未能提取可读正文，原文件已完整保留。').strip()
        return safe_text_prefix(msg, 600)
    if isinstance(pdf_meta, dict) and pdf_pages:
        sampled, cov, _ = inbox_mod.sample_pdf_pages_for_budget(pdf_meta, pdf_pages, 1200)
        snippet = safe_text_prefix(' '.join(sampled.split()), 700)
        parts = [f'覆盖说明：{cov}。']
        if snippet:
            parts.append(f'正文摘录：{snippet}' + ('…' if len(sampled) > 700 else ''))
        return '\n'.join(parts)
    raw_txt = str(entry.get('extracted_text') or '').strip()
    snippet = safe_text_prefix(' '.join(raw_txt.split()), 700)
    if snippet:
        return f'正文摘录：{snippet}' + ('…' if len(raw_txt) > 700 else '')
    return '文件已保存并完成提取。'


def format_enqueued_reply(jobs, *, has_other_sources: bool = False) -> str:
    """Crisp user-facing Chinese notice immediately after queuing async background download(s)."""
    items = [j for j in (jobs or []) if isinstance(j, dict)]
    if not items:
        return '当前链接暂无法读取，也未能创建后台下载任务，请稍后重试。'
    if has_other_sources:
        lines = []
        for j in items:
            jid = j['id']
            label = _short_label(j)
            ddl_str = _fmt_ddl_minutes(j['created_at'], j['deadline_at'], window_seconds=j.get('window_seconds'))
            cause = _origin_badge(
                j.get('trigger_code') or j.get('last_error_code') or '',
                origin=j.get('trigger_origin') or j.get('last_error_origin') or '',
                http_status=j.get('http_status'),
            )
            state_note = '（复用进行中任务）' if j.get('_enqueue_state') == 'deduplicated' else ''
            lines.append(
                f'【后台异步下载已排队 · {jid}{state_note}】「{label}」因「{cause}」，'
                f'已转入后台流式下载（支持 HTTP Range 断点续传，最长 {ddl_str}），完成后将自动推送结果。'
                f'可发 /downloads status {jid} 查看进度。'
            )
        return '\n'.join(lines)

    if len(items) == 1:
        j = items[0]
        jid = j['id']
        label = _short_label(j)
        ddl_str = _fmt_ddl_minutes(j['created_at'], j['deadline_at'], window_seconds=j.get('window_seconds'))
        cause = _origin_badge(
            j.get('trigger_code') or j.get('last_error_code') or '',
            origin=j.get('trigger_origin') or j.get('last_error_origin') or '',
            http_status=j.get('http_status'),
        )
        size_note = f"（声明大小约 {_fmt_bytes(j['total_bytes'])}）" if j.get('total_bytes') else ''
        dedup_note = '已在后台下载中，已为你复用同一任务。' if j.get('_enqueue_state') == 'deduplicated' else '已自动转入后台异步下载队列（不阻塞当前对话）。'
        return (
            f'本轮同步读取「{label}」{size_note}未完成。\n'
            f'· 原因归因：{cause}\n'
            f'· 处理方式：{dedup_note}任务编号 {jid}，支持 HTTP Range 断点续传，最长重试/下载窗口 {ddl_str}。\n'
            f'· 后续动作：下载并解析完成后会自动保存到资料收件箱并把摘要/结果发给你；'
            f'也可随时发 /downloads 查看进度，或 /downloads cancel {jid} 取消。'
        )

    lines = ['本轮同步读取以下链接未完成，已自动转入后台异步下载队列（支持 HTTP Range 断点续传）：']
    for j in items:
        jid = j['id']
        label = _short_label(j)
        ddl_str = _fmt_ddl_minutes(j['created_at'], j['deadline_at'], window_seconds=j.get('window_seconds'))
        cause = _origin_badge(
            j.get('trigger_code') or j.get('last_error_code') or '',
            origin=j.get('trigger_origin') or j.get('last_error_origin') or '',
            http_status=j.get('http_status'),
        )
        tag = '（复用进行中）' if j.get('_enqueue_state') == 'deduplicated' else ''
        lines.append(f'· {jid}{tag}「{label}」— {cause}（窗口 {ddl_str}）')
    lines.append('完成后会自动保存到资料收件箱并推送结果；可发 /downloads 查看进度或 /downloads cancel <编号> 取消。')
    return '\n'.join(lines)


def format_enqueue_outcomes(outcomes, *, has_other_sources: bool = False) -> str:
    """Format exact per-link enqueue outcomes (queued/deduplicated vs capacity_full/disabled)."""
    queued = []
    rejected = []
    for state, obj in (outcomes or ()):
        if state in ('created', 'deduplicated', 'replayed') and isinstance(obj, dict):
            jc = dict(obj)
            jc['_enqueue_state'] = state
            queued.append(jc)
        elif state in ('capacity_full', 'disabled') and isinstance(obj, dict):
            rejected.append((state, obj))
    parts = []
    if queued:
        parts.append(format_enqueued_reply(queued, has_other_sources=has_other_sources))
    if rejected:
        rej_lines = []
        for state, cand in rejected:
            label = _short_label(cand)
            cause = _origin_badge(
                cand.get('trigger_code') or '',
                origin=cand.get('trigger_origin') or '',
                http_status=cand.get('http_status'),
            )
            reason = (
                '后台异步下载服务已关闭（未排队）'
                if state == 'disabled'
                else '后台异步下载队列已满（未排队，可发 /downloads 查看或取消旧任务后重试）'
            )
            if has_other_sources or queued:
                rej_lines.append(f'【未入队】「{label}」因「{cause}」同步读取未完成；{reason}。')
            else:
                rej_lines.append(f'· 「{label}」— {cause}；{reason}。')
        if not has_other_sources and not queued:
            parts.append('本轮同步读取以下链接未完成，且未能加入后台异步下载队列：\n' + '\n'.join(rej_lines))
        else:
            parts.append('\n'.join(rej_lines))
    return '\n'.join(parts) if parts else '当前链接暂无法读取，也未能创建后台下载任务，请稍后重试。'


def format_completion_notice(job: dict, summary: str, imported: dict) -> str:
    jid = job['id']
    entry = imported.get('entry') or {}
    label = str(entry.get('title') or entry.get('filename') or _short_label(job))[:120]
    size_str = _fmt_bytes(entry.get('size') or job.get('downloaded_bytes'))
    attempts = int(job.get('attempts') or 1)
    resumed = int(job.get('resumed_count') or 0)
    pdf_meta = imported.get('pdf_meta')
    parse_err = str(imported.get('parse_error_code') or '')

    meta_bits = [f'大小 {size_str}', f'尝试 {attempts} 次']
    if resumed > 0:
        meta_bits.append(f'断点续传 {resumed} 次')
    if isinstance(pdf_meta, dict) and pdf_meta.get('total_pages'):
        meta_bits.append(f"共 {pdf_meta['total_pages']} 页（已解析 {pdf_meta.get('pages_parsed', 0)} 页）")

    if parse_err == 'local_parse_timeout':
        header = f'⚠️ 后台下载 {jid} 已完成原文件保存，但本地 PDF 解析超时（下载服务侧）：「{label}」'
        body = (summary or '').strip() or '下载已完成并保存原文件，但本地 PDF 解析超时（下载服务侧）。'
    else:
        header = f'✅ 后台下载 {jid} 已完成：「{label}」'
        body = (summary or '').strip() or build_fallback_summary(imported, parse_error_code=parse_err)

    footer = (
        f"文件已归档至资料收件箱（entry_id: {entry.get('id', job.get('entry_id', ''))}），"
        f"你可以直接继续追问这份文档的细节或指定页码。"
    )
    text = f"{header}\n（{' · '.join(meta_bits)}）\n\n{body}\n\n{footer}"
    return safe_text_prefix(text, 3900)


def format_failure_notice(job: dict, *, expired: bool = False) -> str:
    jid = job['id']
    label = _short_label(job)
    code = job.get('last_error_code') or job.get('trigger_code') or ''
    origin = job.get('last_error_origin') or job.get('trigger_origin') or ''
    cause = _origin_badge(code, origin=origin, http_status=job.get('http_status'))
    prog = _fmt_progress(job.get('downloaded_bytes'), job.get('total_bytes'))
    attempts = int(job.get('attempts') or 0)
    resumed = int(job.get('resumed_count') or 0)
    ddl_str = _fmt_ddl_minutes(job['created_at'], job['deadline_at'], window_seconds=job.get('window_seconds'))
    head = (
        f'❌ 后台下载 {jid} 已超过 {ddl_str} 截止时间，未能完成：「{label}」'
        if expired
        else f'❌ 后台下载 {jid} 未能完成：「{label}」'
    )
    lines = [
        head,
        f'· 最后失败归因：{cause}' + (f'（{code}）' if code else ''),
        f'· 已传输进度：{prog} · 尝试 {attempts} 次 · 断点续传 {resumed} 次',
    ]
    msg = str(job.get('last_error_message') or '').strip()
    if msg:
        lines.append(f'· 详情：{safe_text_prefix(msg, 200)}')
    lines.append(f'临时分片已清理。如需重新尝试，可发送 /downloads retry {jid}，或改用资料收件箱手动上传原文件。')
    return safe_text_prefix('\n'.join(lines), 3900)


def format_job_list(jobs) -> str:
    items = list(jobs or [])
    if not items:
        return '当前没有后台异步下载任务。\n发送公开文档/PDF 链接若遇超时或超 16 MiB，会自动转入后台断点续传队列。'
    lines = ['后台异步下载任务（最近记录）：']
    for j in items:
        st_lbl = STATUS_LABELS.get(j['status'], j['status'])
        prog = _fmt_progress(j.get('downloaded_bytes'), j.get('total_bytes'))
        label = _short_label(j)
        extra = []
        if j.get('resumed_count'):
            extra.append(f"续传 {j['resumed_count']} 次")
        if j['status'] in ('queued', 'failed') and j.get('last_error_code'):
            extra.append(_origin_badge(j['last_error_code'], origin=j.get('last_error_origin', ''), http_status=j.get('http_status')))
        suffix = (' · ' + ' · '.join(extra)) if extra else ''
        lines.append(f"· {j['id']} [{st_lbl}]「{label}」— {prog}{suffix}")
    lines.append('发送 /downloads status <编号> 查看详情，/downloads cancel <编号> 取消，/downloads retry <编号> 重试。')
    return '\n'.join(lines)


def format_job_detail(job: dict) -> str:
    st_lbl = STATUS_LABELS.get(job['status'], job['status'])
    prog = _fmt_progress(job.get('downloaded_bytes'), job.get('total_bytes'))
    ddl_str = _fmt_ddl_minutes(job['created_at'], job['deadline_at'], window_seconds=job.get('window_seconds'))
    lines = [
        f"下载任务 {job['id']}（{st_lbl}）",
        f"· 标题/文件：{_short_label(job)}",
        f"· 链接：{job['url']}",
        f"· 类型：{'PDF 文档' if job.get('kind') == 'pdf' else '公开网页/文档'} · 上限 {_fmt_bytes(job.get('max_bytes'))}",
        f"· 进度：{prog}",
        f"· 尝试：{int(job.get('attempts') or 0)} 次 · 断点续传：{int(job.get('resumed_count') or 0)} 次"
        + (' · 支持 Range' if job.get('range_supported') else ''),
        f"· 截止时间：{job['deadline_at']}（窗口 {ddl_str}）",
    ]
    if job.get('trigger_code'):
        lines.append(
            f"· 触发原因：{_origin_badge(job['trigger_code'], origin=job.get('trigger_origin', ''))}"
            f"（{job['trigger_code']}）"
        )
    if job.get('last_error_code'):
        lines.append(
            f"· 最近错误：{_origin_badge(job['last_error_code'], origin=job.get('last_error_origin', ''), http_status=job.get('http_status'))}"
            f"（{job['last_error_code']}）"
        )
    if job.get('entry_id'):
        lines.append(f"· 收件箱条目：{job['entry_id']}")
    if job['status'] in ACTIVE_STATUSES and job.get('cancel_requested'):
        lines.append('· 状态说明：已收到取消请求，正在安全中止当前分片。')
    return '\n'.join(lines)


class AsyncDownloadManager:
    """Durable, restart-recoverable background streaming download coordinator."""

    def __init__(
        self,
        store,
        inbox,
        state_dir,
        *,
        web_factory=None,
        summarizer=None,
        tenant_mode=False,
        tenant_wechat_enabled=False,
        billing_access_checker=None,
        ddl_seconds=None,
        min_disk_free_bytes=MIN_DISK_FREE_BYTES,
        slice_timeout=DEFAULT_SLICE_TIMEOUT,
        clock=None,
        poll_interval=3.0,
        metrics=None,
        enabled=None,
    ):
        self.store = store
        self.inbox = inbox
        self.state_dir = Path(state_dir)
        self.dir = self.state_dir / 'async-downloads'
        if self.dir.is_symlink():
            raise ValueError('async-downloads 不能是符号链接')
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.dir.chmod(0o700)

        self.enabled = resolve_async_download_enabled() if enabled is None else bool(enabled)
        self.tenant_mode = bool(tenant_mode)
        self.tenant_wechat_enabled = bool(tenant_wechat_enabled)
        self.billing_access_checker = billing_access_checker
        self.max_active = TENANT_MAX_ACTIVE if self.tenant_mode else HOST_MAX_ACTIVE
        self.max_pdf_bytes = web_access.MAX_PDF_BYTES if self.tenant_mode else web_access.ASYNC_MAX_PDF_BYTES
        self.max_doc_bytes = web_access.ASYNC_MAX_DOC_BYTES
        self.ddl_seconds = resolve_default_ddl_seconds() if ddl_seconds is None else _clamp_ddl(ddl_seconds)
        self.min_disk_free_bytes = max(0, int(min_disk_free_bytes))
        self.slice_timeout = max(0.2, float(slice_timeout))
        self.poll_interval = max(0.1, float(poll_interval))
        self.clock = clock
        self.metrics = metrics
        self.summarizer = summarizer
        self._web_factory = web_factory or (
            lambda: web_access.WebAccess(timeout=15, strict_tenant_egress=self.tenant_mode, search_config=None)
        )

        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lifecycle_lock = threading.Lock()
        self._work_lock = threading.Lock()

        self._init_schema()

    def _now_dt(self) -> datetime:
        if self.clock is not None:
            return _to_utc_dt(self.clock())
        return datetime.now(timezone.utc)

    def _now_iso(self) -> str:
        return _fmt_utc(self._now_dt())

    def _init_schema(self) -> None:
        with self.store.read_connection() as conn:
            has_meta = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'"
            ).fetchone()
            marker = (
                conn.execute("SELECT value FROM meta WHERE key='download_jobs_schema_version'").fetchone()
                if has_meta else None
            )
            has_table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='download_jobs'"
            ).fetchone()
        if marker is not None:
            if marker[0] != DOWNLOAD_JOBS_SCHEMA_VERSION:
                raise RuntimeError('不支持的异步下载架构版本')
            if has_table is not None:
                cols = {r['name'] for r in conn.execute('PRAGMA table_info(download_jobs)')}
                if 'window_seconds' in cols:
                    return
        with self.store.transaction():
            self.store.db.execute(
                '''CREATE TABLE IF NOT EXISTS download_jobs (
                     id TEXT PRIMARY KEY,
                     seq INTEGER NOT NULL UNIQUE,
                     request_key TEXT NOT NULL UNIQUE,
                     source_message_id TEXT NOT NULL DEFAULT '',
                     channel TEXT NOT NULL DEFAULT '',
                     url TEXT NOT NULL,
                     requested_url TEXT NOT NULL DEFAULT '',
                     url_hash TEXT NOT NULL,
                     user_question TEXT NOT NULL DEFAULT '',
                     title TEXT NOT NULL DEFAULT '',
                     kind TEXT NOT NULL DEFAULT 'pdf',
                     status TEXT NOT NULL DEFAULT 'queued',
                     trigger_code TEXT NOT NULL DEFAULT '',
                     trigger_origin TEXT NOT NULL DEFAULT '',
                     last_error_code TEXT NOT NULL DEFAULT '',
                     last_error_origin TEXT NOT NULL DEFAULT '',
                     last_error_stage TEXT NOT NULL DEFAULT '',
                     last_error_message TEXT NOT NULL DEFAULT '',
                     http_status INTEGER,
                     attempts INTEGER NOT NULL DEFAULT 0,
                     resumed_count INTEGER NOT NULL DEFAULT 0,
                     range_supported INTEGER NOT NULL DEFAULT 0,
                     downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                     total_bytes INTEGER,
                     max_bytes INTEGER NOT NULL,
                     part_relpath TEXT NOT NULL DEFAULT '',
                     entry_id TEXT NOT NULL DEFAULT '',
                     result_text TEXT NOT NULL DEFAULT '',
                     result_message_id TEXT NOT NULL DEFAULT '',
                     deadline_at TEXT NOT NULL,
                     next_retry_at TEXT NOT NULL,
                     started_at TEXT NOT NULL DEFAULT '',
                     finished_at TEXT NOT NULL DEFAULT '',
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     cancel_requested INTEGER NOT NULL DEFAULT 0,
                     window_seconds INTEGER NOT NULL DEFAULT 1200
                   )'''
            )
            cur_cols = {r['name'] for r in self.store.db.execute('PRAGMA table_info(download_jobs)')}
            if 'window_seconds' not in cur_cols:
                self.store.db.execute(
                    'ALTER TABLE download_jobs ADD COLUMN window_seconds INTEGER NOT NULL DEFAULT 1200'
                )
            self.store.db.execute(
                'CREATE INDEX IF NOT EXISTS idx_download_jobs_status_retry '
                'ON download_jobs(status, next_retry_at, seq)'
            )
            self.store.db.execute(
                'CREATE INDEX IF NOT EXISTS idx_download_jobs_channel_hash '
                'ON download_jobs(channel, url_hash, status)'
            )
            self.store.db.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('download_jobs_schema_version', ?)",
                (DOWNLOAD_JOBS_SCHEMA_VERSION,),
            )

    @staticmethod
    def _row_to_dict(row) -> dict:
        d = dict(row)
        d['range_supported'] = bool(d.get('range_supported'))
        d['cancel_requested'] = bool(d.get('cancel_requested'))
        return d

    def _part_paths(self, job: dict) -> tuple[Path, Path]:
        rel = str(job.get('part_relpath') or '').strip()
        if not rel or Path(rel).name != rel or not _SAFE_PART_RE.fullmatch(rel):
            jid = normalize_job_id(job.get('id', '')) or 'unknown'
            rel = f'{jid}.part'
        part_p = self.dir / rel
        meta_p = self.dir / (rel + '.meta.json')
        return part_p, meta_p

    def _cleanup_part(self, job: dict) -> None:
        part_p, meta_p = self._part_paths(job)
        for p in (part_p, meta_p):
            try:
                if p.is_symlink() or p.exists():
                    os.unlink(str(p))
            except OSError:
                pass

    def _read_part_state(self, part_p: Path, meta_p: Path) -> tuple[int, int | None, bool]:
        nofollow = getattr(os, 'O_NOFOLLOW', 0)
        size = 0
        try:
            if not part_p.is_symlink() and part_p.exists():
                fd = os.open(str(part_p), os.O_RDONLY | nofollow)
                try:
                    st = os.fstat(fd)
                    if stat.S_ISREG(st.st_mode):
                        size = int(st.st_size)
                finally:
                    os.close(fd)
        except OSError:
            size = 0
        total = None
        range_sup = False
        try:
            if not meta_p.is_symlink() and meta_p.exists():
                fd = os.open(str(meta_p), os.O_RDONLY | nofollow)
                try:
                    st = os.fstat(fd)
                    if stat.S_ISREG(st.st_mode) and st.st_size <= 16384:
                        with os.fdopen(fd, 'rb') as fh:
                            fd = -1
                            doc = json.loads(fh.read().decode('utf-8'))
                        if isinstance(doc, dict):
                            tb = doc.get('total_bytes')
                            if isinstance(tb, int) and tb >= 0:
                                total = tb
                            range_sup = bool(doc.get('range_supported', False))
                finally:
                    if fd >= 0:
                        os.close(fd)
        except (OSError, ValueError, UnicodeError):
            pass
        return size, total, range_sup

    def _is_cancel_requested(self, job_id: str) -> bool:
        try:
            with self.store.read_connection() as conn:
                row = conn.execute(
                    'SELECT cancel_requested, status FROM download_jobs WHERE id=?',
                    (job_id,),
                ).fetchone()
            return bool(row is None or row['cancel_requested'] or row['status'] == 'cancelled')
        except sqlite3.Error:
            return False

    def enqueue(
        self,
        *,
        request_key: str,
        url: str,
        channel: str,
        source_message_id: str = '',
        requested_url: str = '',
        user_question: str = '',
        title: str = '',
        kind: str = 'pdf',
        trigger_code: str = '',
        trigger_origin: str = '',
        trigger_stage: str = '',
        trigger_message: str = '',
        http_status: int | None = None,
        declared_bytes: int | None = None,
        max_bytes: int | None = None,
        ddl_seconds: int | None = None,
        retry_after: float | None = None,
        in_tx: bool = False,
    ) -> tuple[dict | None, str]:
        """Idempotently enqueue an async download job. Safe inside an active `store.transaction()`."""
        if web_access.is_blocked_public_url(url):
            raise web_access.BlockedWebTarget('该外部链接属于受拦截域名，未加入下载队列。')
        clean_url = web_access.validate_public_url(
            url, reject_secret_query=True, https_only=self.tenant_mode,
        )
        req_key = str(request_key or '').strip()[:240]
        if not req_key:
            raise ValueError('request_key 不能为空')
        ch = str(channel or '').strip()[:160]
        if not ch:
            raise ValueError('channel 不能为空')
        eff_kind = 'pdf' if kind == 'pdf' else 'web_doc'
        cap_ceiling = self.max_pdf_bytes if eff_kind == 'pdf' else self.max_doc_bytes
        eff_max = cap_ceiling if max_bytes is None else max(1024, min(int(max_bytes), cap_ceiling))
        eff_ddl = self.ddl_seconds if ddl_seconds is None else _clamp_ddl(ddl_seconds)
        url_hash = hashlib.sha256(clean_url.encode('utf-8')).hexdigest()
        clean_req_url = str(requested_url or clean_url)[:2000]
        clean_q = ' '.join(str(user_question or '').split())[:600]
        clean_title = ' '.join(str(title or '').split())[:160]
        if not clean_title:
            clean_title = _guess_filename(clean_url, is_pdf=(eff_kind == 'pdf'))[:160]
        decl_int = None
        if declared_bytes is not None and not isinstance(declared_bytes, bool):
            try:
                _d = int(declared_bytes)
                if 0 < _d <= 9223372036854775807:
                    decl_int = _d
            except (TypeError, ValueError):
                decl_int = None
        http_int = int(http_status) if http_status is not None else None
        now_dt = self._now_dt()
        now_s = _fmt_utc(now_dt)
        deadline_dt = now_dt + timedelta(seconds=eff_ddl)
        deadline_s = _fmt_utc(deadline_dt)
        initial_next_retry_s = now_s
        if retry_after is not None and not isinstance(retry_after, bool):
            try:
                _ra = float(retry_after)
            except (TypeError, ValueError):
                _ra = 0.0
            if _ra > 0 and _ra == _ra and _ra != float('inf'):
                next_dt = now_dt + timedelta(seconds=min(_ra, 3600.0))
                initial_next_retry_s = _fmt_utc(min(next_dt, deadline_dt))

        def _do_insert() -> tuple[dict | None, str]:
            existing = self.store.db.execute(
                'SELECT * FROM download_jobs WHERE request_key=?', (req_key,),
            ).fetchone()
            if existing is not None:
                return self._row_to_dict(existing), 'replayed'

            if not self.enabled:
                return None, 'disabled'

            dup = self.store.db.execute(
                """SELECT * FROM download_jobs
                   WHERE channel=? AND url_hash=? AND status IN ('queued','downloading','parsing','summarizing')
                   ORDER BY seq DESC LIMIT 1""",
                (ch, url_hash),
            ).fetchone()
            if dup is not None:
                return self._row_to_dict(dup), 'deduplicated'

            active_cnt = self.store.db.execute(
                "SELECT COUNT(*) FROM download_jobs WHERE status IN ('queued','downloading','parsing','summarizing')"
            ).fetchone()[0]
            if active_cnt >= self.max_active:
                return None, 'capacity_full'

            next_seq = self.store.db.execute(
                'SELECT COALESCE(MAX(seq), 0) + 1 FROM download_jobs'
            ).fetchone()[0]
            job_id = f'D-{int(next_seq):03d}'
            part_rel = f'{job_id}.part'
            self.store.db.execute(
                '''INSERT INTO download_jobs(
                     id, seq, request_key, source_message_id, channel, url, requested_url, url_hash,
                     user_question, title, kind, status,
                     trigger_code, trigger_origin,
                     last_error_code, last_error_origin, last_error_stage, last_error_message,
                     http_status, attempts, resumed_count, range_supported,
                     downloaded_bytes, total_bytes, max_bytes, part_relpath,
                     entry_id, result_text, result_message_id,
                     deadline_at, next_retry_at, started_at, finished_at, created_at, updated_at,
                     cancel_requested, window_seconds
                   ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (
                    job_id, int(next_seq), req_key, str(source_message_id or '')[:120],
                    ch, clean_url, clean_req_url, url_hash,
                    clean_q, clean_title, eff_kind, 'queued',
                    str(trigger_code or '')[:64], str(trigger_origin or '')[:32],
                    str(trigger_code or '')[:64], str(trigger_origin or '')[:32],
                    str(trigger_stage or '')[:32], str(trigger_message or '')[:500],
                    http_int, 0, 0, 0,
                    0, decl_int, eff_max, part_rel,
                    '', '', '',
                    deadline_s, initial_next_retry_s, '', '', now_s, now_s,
                    0, int(eff_ddl),
                ),
            )
            row = self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (job_id,)).fetchone()
            return self._row_to_dict(row), 'created'

        if in_tx and getattr(self.store, '_tx_owner', None) == threading.get_ident():
            return _do_insert()
        with self.store.transaction():
            return _do_insert()

    def get(self, job_id: str, *, channel: str | None = None) -> dict:
        key = normalize_job_id(job_id)
        if not key:
            raise KeyError(f'下载任务 {job_id} 不存在')
        with self.store.read_connection() as conn:
            row = conn.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
        if row is None or (channel is not None and row['channel'] != channel):
            raise KeyError(f'下载任务 {key} 不存在')
        return self._row_to_dict(row)

    def list_jobs(self, *, channel: str | None = None, limit: int = 20, active_only: bool = False) -> list[dict]:
        lim = max(1, min(int(limit), 100))
        clauses = []
        params = []
        if channel is not None:
            clauses.append('channel=?')
            params.append(channel)
        if active_only:
            clauses.append("status IN ('queued','downloading','parsing','summarizing')")
        where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
        params.append(lim)
        with self.store.read_connection() as conn:
            rows = conn.execute(
                f'SELECT * FROM download_jobs {where} ORDER BY seq DESC LIMIT ?',
                params,
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def public_list(self, *, channel: str | None = None, limit: int = 20, active_only: bool = False) -> list[dict]:
        """Read-only HTTP API projection omitting internal disk paths."""
        out = []
        for j in self.list_jobs(channel=channel, limit=limit, active_only=active_only):
            item = dict(j)
            item.pop('part_relpath', None)
            item.pop('request_key', None)
            out.append(item)
        return out

    def list_recent_for_context(self, channel: str, *, limit: int = 5) -> list[dict]:
        """Compact view injected into Agent context so follow-up status questions stay grounded."""
        rows = self.list_jobs(channel=channel, limit=limit)
        out = []
        for j in rows:
            out.append({
                'id': j['id'],
                'status': j['status'],
                'status_label': STATUS_LABELS.get(j['status'], j['status']),
                'title': j['title'],
                'url': j['url'],
                'kind': j['kind'],
                'downloaded_bytes': j['downloaded_bytes'],
                'total_bytes': j['total_bytes'],
                'attempts': j['attempts'],
                'resumed_count': j['resumed_count'],
                'last_error_code': j['last_error_code'],
                'last_error_origin': j['last_error_origin'],
                'entry_id': j['entry_id'],
                'deadline_at': j['deadline_at'],
                'updated_at': j['updated_at'],
            })
        return out

    def find_completed_for_url(self, channel: str, raw_url: str, *, before_message_id: str) -> dict | None:
        """Return a ready, same-channel completed download visible strictly before *before_message_id*.

        Enforces ``memory_context_floor < result_message.rowid < current_message.rowid``
        plus live ``inbox_entries.parse_status='ready'`` and ``channel_objects(kind='file')``
        membership in one read-only SQLite join using the ``(channel, url_hash, status)`` index.
        """
        ch = str(channel or '').strip()
        cur_mid = str(before_message_id or '').strip()
        if not ch or not cur_mid:
            return None
        cands = canonical_archive_url_candidates(raw_url)
        if not cands:
            return None
        # Match the indexed hash and the actual stored URL as a pair, including legacy rows.
        keys = [(hashlib.sha256(u.encode('utf-8')).hexdigest(), u) for u in cands]
        placeholders = ','.join('(?, ?)' for _ in keys)
        sql = f"""
            SELECT dj.id AS job_id, dj.entry_id, dj.url, dj.url_hash, dj.title AS job_title,
                   dj.finished_at, dj.result_message_id, dj.seq AS job_seq,
                   ie.filename, ie.title AS entry_title, ie.content_type, ie.parse_status,
                   ie.size AS size_bytes, length(ie.extracted_text) AS text_len,
                   substr(ie.extracted_text, 1, 300) AS text_head,
                   co.extracted_chars AS obj_chars, co.preview AS obj_preview,
                   m_res.rowid AS res_rowid
            FROM messages m_cur
            JOIN download_jobs dj
              ON dj.channel = m_cur.channel
             AND dj.status = 'done'
             AND (dj.url_hash, dj.url) IN (VALUES {placeholders})
             AND dj.entry_id != ''
             AND dj.result_message_id != ''
            JOIN messages m_res
              ON m_res.id = dj.result_message_id
             AND m_res.channel = m_cur.channel
            JOIN inbox_entries ie
              ON ie.id = dj.entry_id
             AND ie.parse_status = 'ready'
            JOIN channel_objects co
              ON co.channel = m_cur.channel
             AND co.kind = 'file'
             AND co.object_ref = dj.entry_id
             AND (
                  co.message_id = m_res.id
                  OR (co.message_id IS NULL AND co.parent_message_id = m_res.external_id)
             )
            WHERE m_cur.id = ?
              AND m_cur.channel = ?
              AND m_res.rowid > COALESCE(
                    (SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'memory_context_floor'), 0
                  )
              AND m_res.rowid < m_cur.rowid
            ORDER BY m_res.rowid DESC, dj.seq DESC
            LIMIT 1
        """
        try:
            with self.store.read_connection() as conn:
                params = [value for key in keys for value in key]
                row = conn.execute(sql, (*params, cur_mid, ch)).fetchone()
        except sqlite3.OperationalError:
            return None
        if row is not None:
            fname = str(row['filename'] or row['entry_title'] or row['job_title'] or 'document')[:160]
            ext_chars = int(row['obj_chars'] or row['text_len'] or 0)
            preview = str(row['obj_preview'] or row['text_head'] or '')[:300]
            return {
                'job_id': str(row['job_id']),
                'entry_id': str(row['entry_id']),
                'url': str(row['url']),
                'filename': fname,
                'title': str(row['entry_title'] or row['job_title'] or fname)[:160],
                'content_type': str(row['content_type'] or ''),
                'parse_status': str(row['parse_status']),
                'size_bytes': int(row['size_bytes'] or 0),
                'extracted_chars': ext_chars,
                'preview': preview,
                'finished_at': str(row['finished_at'] or ''),
                'result_message_id': str(row['result_message_id']),
                'candidate_urls': list(cands),
            }
        return None

    def verify_channel_file_visible(self, channel: str, entry_id: str, *, before_message_id: str) -> bool:
        """Re-verify that *entry_id* remains inside the channel's current visibility window."""
        ch = str(channel or '').strip()
        eid = str(entry_id or '').strip()
        cur_mid = str(before_message_id or '').strip()
        if not ch or not eid or not cur_mid:
            return False
        sql = """
            SELECT 1
            FROM messages m_cur
            JOIN inbox_entries ie
              ON ie.id = ?
             AND ie.parse_status = 'ready'
            JOIN channel_objects co
              ON co.channel = m_cur.channel
             AND co.kind = 'file'
             AND co.object_ref = ie.id
            JOIN messages m_res
              ON m_res.channel = m_cur.channel
             AND (
                  co.message_id = m_res.id
                  OR (co.message_id IS NULL AND co.parent_message_id = m_res.external_id)
             )
            WHERE m_cur.id = ?
              AND m_cur.channel = ?
              AND m_res.rowid > COALESCE(
                    (SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'memory_context_floor'), 0
                  )
              AND m_res.rowid < m_cur.rowid
            LIMIT 1
        """
        try:
            with self.store.read_connection() as conn:
                return conn.execute(sql, (eid, cur_mid, ch)).fetchone() is not None
        except sqlite3.OperationalError:
            return False

    def cancel(self, job_id: str, *, channel: str | None = None) -> tuple[dict, str]:
        key = normalize_job_id(job_id)
        if not key:
            raise KeyError(f'下载任务 {job_id} 不存在')
        cleanup_job = None
        with self.store.transaction():
            row = self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
            if row is None or (channel is not None and row['channel'] != channel):
                raise KeyError(f'下载任务 {key} 不存在')
            cur = row['status']
            if cur == 'cancelled':
                return self._row_to_dict(row), 'already_cancelled'
            if cur in ('done', 'failed'):
                raise ValueError(f'下载任务 {key} 已结束（{STATUS_LABELS.get(cur, cur)}），无需取消。')
            now_s = self._now_iso()
            if cur == 'queued':
                self.store.db.execute(
                    """UPDATE download_jobs
                       SET status='cancelled', cancel_requested=1, finished_at=?, updated_at=?,
                           last_error_code='cancelled', last_error_origin='local', last_error_stage='cancelled'
                       WHERE id=?""",
                    (now_s, now_s, key),
                )
                updated = self._row_to_dict(
                    self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
                )
                cleanup_job = updated
                state = 'cancelled'
            else:
                self.store.db.execute(
                    'UPDATE download_jobs SET cancel_requested=1, updated_at=? WHERE id=?',
                    (now_s, key),
                )
                updated = self._row_to_dict(
                    self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
                )
                state = 'cancelling'
        if cleanup_job is not None:
            self._cleanup_part(cleanup_job)
        self.notify()
        return updated, state

    def retry(self, job_id: str, *, channel: str | None = None) -> tuple[dict | None, str]:
        if not self.enabled:
            return None, 'disabled'
        key = normalize_job_id(job_id)
        if not key:
            raise KeyError(f'下载任务 {job_id} 不存在')
        now_dt = self._now_dt()
        now_s = _fmt_utc(now_dt)
        deadline_s = _fmt_utc(now_dt + timedelta(seconds=self.ddl_seconds))
        with self.store.transaction():
            row = self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
            if row is None or (channel is not None and row['channel'] != channel):
                raise KeyError(f'下载任务 {key} 不存在')
            cur = row['status']
            if cur in ACTIVE_STATUSES:
                return self._row_to_dict(row), 'already_active'
            if cur == 'done':
                raise ValueError(f'下载任务 {key} 已完成，无需重试。')
            dup = self.store.db.execute(
                """SELECT * FROM download_jobs
                   WHERE channel=? AND url_hash=? AND id<>?
                     AND status IN ('queued','downloading','parsing','summarizing')
                   ORDER BY seq DESC LIMIT 1""",
                (row['channel'], row['url_hash'], key),
            ).fetchone()
            if dup is not None:
                return self._row_to_dict(dup), 'deduplicated'
            active_cnt = self.store.db.execute(
                "SELECT COUNT(*) FROM download_jobs WHERE status IN ('queued','downloading','parsing','summarizing')"
            ).fetchone()[0]
            if active_cnt >= self.max_active:
                return None, 'capacity_full'
            part_p, meta_p = self._part_paths(dict(row))
            dl_sz, _, _ = self._read_part_state(part_p, meta_p)
            self.store.db.execute(
                """UPDATE download_jobs
                   SET status='queued', cancel_requested=0,
                       last_error_code='', last_error_origin='', last_error_stage='', last_error_message='',
                       http_status=NULL, attempts=0, resumed_count=0,
                       downloaded_bytes=?, entry_id='', result_text='', result_message_id='',
                       deadline_at=?, next_retry_at=?, started_at='', finished_at='', updated_at=?,
                       window_seconds=?
                   WHERE id=?""",
                (dl_sz, deadline_s, now_s, now_s, int(self.ddl_seconds), key),
            )
            updated = self._row_to_dict(
                self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
            )
        self.notify()
        return updated, 'requeued'

    def _maybe_enqueue_wechat_notification_in_tx(self, job_id: str, channel: str, text: str, *, dedupe_key: str) -> None:
        if not isinstance(channel, str):
            return
        if channel.startswith('wechat:') and self.tenant_mode and not self.tenant_wechat_enabled:
            return
        if channel.startswith('wechat:'):
            cid = 'wechat'
            sender_hash = channel[len('wechat:'):]
        elif channel.startswith('im:'):
            parts = channel.split(':', 2)
            if len(parts) != 3:
                return
            cid, sender_hash = parts[1], parts[2]
        else:
            return
        if not cid or not sender_hash:
            return
        conn_row = self.store.db.execute(
            'SELECT platform, bound_sender_id, capabilities_json, metadata_json FROM im_connectors WHERE connector_id=?',
            (cid,),
        ).fetchone()
        if conn_row is not None:
            plat = str(conn_row['platform'] or '').strip().lower()
            try:
                meta = json.loads(conn_row['metadata_json'] or '{}')
            except ValueError:
                meta = {}
            if plat == 'grokbot' or (isinstance(meta, dict) and str(meta.get('connector_kind') or '').strip().lower() == 'automation'):
                return
            try:
                caps = json.loads(conn_row['capabilities_json'] or '[]')
            except ValueError:
                caps = []
            bound_val = str(conn_row['bound_sender_id'] or '').strip()
            if 'push_outbox' not in caps or not bound_val:
                return
            if hashlib.sha256(bound_val.encode('utf-8')).hexdigest() != sender_hash:
                return
        elif cid == 'wechat':
            bound = self.store.db.execute("SELECT value FROM meta WHERE key='wechat_sender'").fetchone()
            bound_val = str(bound['value'] or '').strip() if bound else ''
            if not bound_val or hashlib.sha256(bound_val.encode('utf-8')).hexdigest() != sender_hash:
                return
        else:
            return
        self.store.enqueue_system_notification('download_job', job_id, safe_text_prefix(text, 4000), dedupe_key=dedupe_key)

    def _insert_synthetic_message_in_tx(
        self,
        job: dict,
        result_text: str,
        *,
        entry: dict | None = None,
        when_utc: str,
        suffix: str = '',
    ) -> str:
        channel = str(job.get('channel') or '')
        if not channel:
            return ''
        job_id = job['id']
        ext_id = f'dl-result:{job_id}' + (f':{suffix}' if suffix else '')
        existing = self.store.db.execute(
            'SELECT id FROM messages WHERE channel=? AND external_id=?',
            (channel, ext_id),
        ).fetchone()
        if existing is not None:
            hist_mid = existing['id']
        else:
            hist_mid = uid()
            label = _short_label(job)
            q_hint = str(job.get('user_question') or '').strip()[:160]
            hist_text = f'[异步下载 {job_id}] {q_hint or label}'[:300]
            modality = 'file' if entry is not None else 'text'
            obj_summary = None
            if entry is not None:
                obj_summary = {
                    'kind': 'file',
                    'entry_id': entry['id'],
                    'filename': entry.get('filename') or label,
                    'parse_status': entry.get('parse_status') or 'ready',
                    'extracted_chars': int(entry.get('extracted_chars') or 0),
                    'preview': (entry.get('extracted_preview') or '')[:160] if entry.get('parse_status') == 'ready' else '',
                    'preview_truncated': bool(entry.get('preview_truncated')) if entry.get('parse_status') == 'ready' else False,
                }
            hist_result = {
                'reply': safe_text_prefix(result_text, 5800),
                'mode': 'model',
                'items': [],
                'replayed': False,
                'modality': modality,
            }
            if obj_summary is not None:
                hist_result['objects'] = [obj_summary]
            when_local = current_now_iso()
            self.store.db.execute(
                'INSERT INTO messages VALUES (?,?,?,?,?,?)',
                (hist_mid, channel, ext_id, hist_text, when_local, json.dumps(hist_result, ensure_ascii=False)),
            )
            self.store.db.execute('INSERT OR REPLACE INTO memory_turns VALUES (?,?)', (hist_mid, 1))
            self.store.record_message_provenance(
                hist_mid, channel,
                verified_owner=False,
                modality=modality,
                is_standalone=False,
                is_synthetic=True,
                memory_eligible=False,
                created_at=when_utc,
            )
        if entry is not None:
            fb_preview = (entry.get('extracted_preview') or '')[:300] if entry.get('parse_status') == 'ready' else ''
            obj_summary = {
                'kind': 'file',
                'entry_id': entry['id'],
                'filename': entry.get('filename') or _short_label(job),
                'parse_status': entry.get('parse_status') or 'ready',
                'extracted_chars': int(entry.get('extracted_chars') or 0),
                'preview': fb_preview[:160],
                'preview_truncated': bool(entry.get('preview_truncated')) if entry.get('parse_status') == 'ready' else False,
            }
            self.store.register_channel_object(
                channel=channel,
                parent_message_id=ext_id,
                seq=0,
                kind='file',
                object_ref=entry['id'],
                message_id=hist_mid,
                filename=entry.get('filename') or _short_label(job),
                parse_status=entry.get('parse_status') or 'ready',
                extracted_chars=int(entry.get('extracted_chars') or 0),
                preview=fb_preview,
                summary=obj_summary,
            )
        return hist_mid

    def _finalize_failed_in_tx(
        self,
        job: dict,
        *,
        code: str,
        origin: str,
        stage: str,
        message: str,
        http_status: int | None,
        downloaded_bytes: int,
        total_bytes: int | None,
        resumed_count: int,
        range_supported: bool,
        when_utc: str,
        expired: bool = False,
    ) -> dict:
        job_id = job['id']
        eff_code = code or job.get('last_error_code') or job.get('trigger_code') or 'local_budget_timeout'
        eff_origin = origin or job.get('last_error_origin') or job.get('trigger_origin') or 'local'
        eff_stage = stage or job.get('last_error_stage') or 'budget'
        eff_msg = str(message or job.get('last_error_message') or '')[:500]
        eff_http = http_status if http_status is not None else job.get('http_status')
        def _safe_i64(val):
            if val is None or isinstance(val, bool):
                return None
            try:
                iv = int(val)
            except (TypeError, ValueError):
                return None
            return iv if 0 <= iv <= 9223372036854775807 else None

        safe_dl = _safe_i64(downloaded_bytes)
        safe_total = _safe_i64(total_bytes if total_bytes is not None else job.get('total_bytes'))
        snapshot = dict(job)
        snapshot.update(
            status='failed',
            last_error_code=eff_code,
            last_error_origin=eff_origin,
            last_error_stage=eff_stage,
            last_error_message=eff_msg,
            http_status=eff_http,
            downloaded_bytes=0 if safe_dl is None else safe_dl,
            total_bytes=safe_total,
            resumed_count=int(resumed_count),
            range_supported=bool(range_supported),
            finished_at=when_utc,
            updated_at=when_utc,
        )
        notice = format_failure_notice(snapshot, expired=expired)
        # Allow a fresh synthetic message / notification if a failed job was later retried manually.
        base_dedupe = f'dl:{job_id}:failed'
        dup_notif = self.store.db.execute(
            'SELECT 1 FROM system_notifications WHERE dedupe_key=?', (base_dedupe,),
        ).fetchone()
        dedupe_key = base_dedupe if dup_notif is None else f'{base_dedupe}:{when_utc}'
        hist_mid = self._insert_synthetic_message_in_tx(
            snapshot, notice, entry=None, when_utc=when_utc,
            suffix=('failed' if dup_notif is None else f'failed-{when_utc}'),
        )
        self.store.db.execute(
            """UPDATE download_jobs
               SET status='failed', last_error_code=?, last_error_origin=?, last_error_stage=?,
                   last_error_message=?, http_status=?, downloaded_bytes=?, total_bytes=?,
                   resumed_count=?, range_supported=?, result_text=?, result_message_id=?,
                   finished_at=?, updated_at=?
               WHERE id=?""",
            (
                eff_code[:64], eff_origin[:32], eff_stage[:32], eff_msg, eff_http,
                snapshot['downloaded_bytes'], snapshot['total_bytes'],
                snapshot['resumed_count'], 1 if snapshot['range_supported'] else 0,
                notice, hist_mid, when_utc, when_utc, job_id,
            ),
        )
        self._maybe_enqueue_wechat_notification_in_tx(job_id, snapshot['channel'], notice, dedupe_key=dedupe_key)
        row = self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (job_id,)).fetchone()
        return self._row_to_dict(row)

    def _finalize_cancelled_in_tx(self, job_id: str, when_utc: str) -> dict:
        self.store.db.execute(
            """UPDATE download_jobs
               SET status='cancelled', cancel_requested=1,
                   last_error_code='cancelled', last_error_origin='local', last_error_stage='cancelled',
                   finished_at=?, updated_at=?
               WHERE id=?""",
            (when_utc, when_utc, job_id),
        )
        row = self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (job_id,)).fetchone()
        return self._row_to_dict(row)

    def recover_stale_jobs(self) -> list[str]:
        """Requeue interrupted active jobs preserving `.part` for Range resume; expire overdue ones."""
        now_dt = self._now_dt()
        now_s = _fmt_utc(now_dt)
        touched = []
        to_cleanup = []
        with self.store.transaction():
            rows = self.store.db.execute(
                """SELECT * FROM download_jobs
                   WHERE status IN ('downloading','parsing','summarizing','queued')
                   ORDER BY seq ASC"""
            ).fetchall()
            for r in rows:
                job = self._row_to_dict(r)
                st = job['status']
                dl_dt = _to_utc_dt(job['deadline_at'])
                if job['cancel_requested']:
                    done_j = self._finalize_cancelled_in_tx(job['id'], now_s)
                    to_cleanup.append(done_j)
                    touched.append(job['id'])
                    continue
                if now_dt >= dl_dt:
                    part_p, meta_p = self._part_paths(job)
                    cur_sz, tot_sz, rsup = self._read_part_state(part_p, meta_p)
                    done_j = self._finalize_failed_in_tx(
                        job,
                        code=job['last_error_code'] or job['trigger_code'] or 'local_budget_timeout',
                        origin=job['last_error_origin'] or job['trigger_origin'] or 'local',
                        stage=job['last_error_stage'] or 'budget',
                        message=job['last_error_message'] or '已到达异步下载截止时间。',
                        http_status=job['http_status'],
                        downloaded_bytes=max(int(job['downloaded_bytes'] or 0), cur_sz),
                        total_bytes=tot_sz if tot_sz is not None else job['total_bytes'],
                        resumed_count=int(job['resumed_count'] or 0),
                        range_supported=bool(job['range_supported'] or rsup),
                        when_utc=now_s,
                        expired=True,
                    )
                    to_cleanup.append(done_j)
                    touched.append(job['id'])
                    continue
                if st in ('downloading', 'parsing', 'summarizing'):
                    part_p, meta_p = self._part_paths(job)
                    cur_sz, tot_sz, rsup = self._read_part_state(part_p, meta_p)
                    self.store.db.execute(
                        """UPDATE download_jobs
                           SET status='queued', next_retry_at=?, updated_at=?,
                               downloaded_bytes=?, total_bytes=?, range_supported=?
                           WHERE id=?""",
                        (
                            now_s,
                            now_s,
                            max(int(job['downloaded_bytes'] or 0), cur_sz),
                            tot_sz if tot_sz is not None else job['total_bytes'],
                            1 if (job['range_supported'] or rsup) else 0,
                            job['id'],
                        ),
                    )
                    touched.append(job['id'])
        for j in to_cleanup:
            self._cleanup_part(j)
        return touched

    def _observe(self, metric_name: str, result: str) -> None:
        if self.metrics is None:
            return
        try:
            self.metrics.inc(metric_name, {'result': result})
        except Exception:
            pass

    def process_one(self, job_id: str | None = None, *, ignore_backoff: bool = False) -> dict | None:
        """Execute ONE download slice / completion pipeline for one due job."""
        with self._work_lock:
            now_dt = self._now_dt()
            now_s = _fmt_utc(now_dt)
            cleanup_job = None
            job = None
            with self.store.transaction():
                if job_id is not None:
                    key = normalize_job_id(job_id) or str(job_id)
                    row = self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (key,)).fetchone()
                    if row is None or row['status'] in TERMINAL_STATUSES:
                        return None
                    if row['status'] != 'queued':
                        return None
                    if (not ignore_backoff and not row['cancel_requested']
                            and _to_utc_dt(row['deadline_at']) > now_dt
                            and _to_utc_dt(row['next_retry_at']) > now_dt):
                        return None
                else:
                    row = self.store.db.execute(
                        """SELECT * FROM download_jobs
                           WHERE status='queued'
                             AND (cancel_requested=1 OR deadline_at <= ? OR next_retry_at <= ?)
                           ORDER BY deadline_at ASC, seq ASC LIMIT 1""",
                        (now_s, now_s),
                    ).fetchone()
                    if row is None:
                        return None

                cand = self._row_to_dict(row)
                if cand['cancel_requested']:
                    done_j = self._finalize_cancelled_in_tx(cand['id'], now_s)
                    cleanup_job = done_j
                elif now_dt >= _to_utc_dt(cand['deadline_at']):
                    part_p, meta_p = self._part_paths(cand)
                    cur_sz, tot_sz, rsup = self._read_part_state(part_p, meta_p)
                    done_j = self._finalize_failed_in_tx(
                        cand,
                        code=cand['last_error_code'] or cand['trigger_code'] or 'local_budget_timeout',
                        origin=cand['last_error_origin'] or cand['trigger_origin'] or 'local',
                        stage=cand['last_error_stage'] or 'budget',
                        message=cand['last_error_message'] or '已到达异步下载截止时间。',
                        http_status=cand['http_status'],
                        downloaded_bytes=max(int(cand['downloaded_bytes'] or 0), cur_sz),
                        total_bytes=tot_sz if tot_sz is not None else cand['total_bytes'],
                        resumed_count=int(cand['resumed_count'] or 0),
                        range_supported=bool(cand['range_supported'] or rsup),
                        when_utc=now_s,
                        expired=True,
                    )
                    cleanup_job = done_j
                else:
                    started = cand['started_at'] or now_s
                    new_attempts = int(cand['attempts'] or 0) + 1
                    self.store.db.execute(
                        """UPDATE download_jobs
                           SET status='downloading', attempts=?, started_at=?, updated_at=?
                           WHERE id=?""",
                        (new_attempts, started, now_s, cand['id']),
                    )
                    job = self._row_to_dict(
                        self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (cand['id'],)).fetchone()
                    )

            if cleanup_job is not None:
                self._cleanup_part(cleanup_job)
                return cleanup_job
            assert job is not None

            jid = job['id']
            deadline_dt = _to_utc_dt(job['deadline_at'])
            part_p, meta_p = self._part_paths(job)

            # Enforce managed-billing access BEFORE streaming, parsing, or summarizing.
            if self.billing_access_checker is not None:
                try:
                    self.billing_access_checker()
                except Exception as exc:
                    now2 = self._now_dt()
                    now2_s = _fmt_utc(now2)
                    nxt_s = _fmt_utc(min(now2 + timedelta(seconds=60), deadline_dt)) if now2 < deadline_dt else now2_s
                    b_msg = str(exc)[:300] or '计费账户暂停或额度不足，已暂停后台下载'
                    with self.store.transaction():
                        self.store.db.execute(
                            """UPDATE download_jobs
                               SET status='queued', attempts=MAX(0, attempts - 1),
                                   last_error_code='billing_blocked', last_error_origin='policy',
                                   last_error_stage='billing', last_error_message=?,
                                   next_retry_at=?, updated_at=?
                               WHERE id=? AND status='downloading'""",
                            (b_msg, nxt_s, now2_s, jid),
                        )
                        paused_j = self._row_to_dict(
                            self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                        )
                    return paused_j

            # Enforce tenant 64 MiB shared inbox + 32 MiB temp download quota BEFORE network streaming.
            eff_max_bytes = int(job['max_bytes'])
            if self.tenant_mode and hasattr(self.inbox, 'check_tenant_download_quota'):
                try:
                    planned_min = int(job['total_bytes'] or 1)
                    allowed_cap = self.inbox.check_tenant_download_quota(
                        current_part_path=part_p,
                        min_needed_bytes=max(1, min(planned_min, eff_max_bytes)),
                    )
                    eff_max_bytes = min(eff_max_bytes, allowed_cap)
                except (OverflowError, ValueError) as exc:
                    now2_s = self._now_iso()
                    with self.store.transaction():
                        done_j = self._finalize_failed_in_tx(
                            job,
                            code='size_limit',
                            origin='policy',
                            stage='quota',
                            message=str(exc),
                            http_status=None,
                            downloaded_bytes=int(job['downloaded_bytes'] or 0),
                            total_bytes=job['total_bytes'],
                            resumed_count=int(job['resumed_count'] or 0),
                            range_supported=bool(job['range_supported']),
                            when_utc=now2_s,
                            expired=False,
                        )
                    self._cleanup_part(done_j)
                    self._observe('pa_async_download_total', 'failed')
                    return done_j

            # Check local disk headroom before network streaming.
            try:
                disk_free = shutil.disk_usage(str(self.dir)).free
            except OSError:
                disk_free = self.min_disk_free_bytes
            if disk_free < self.min_disk_free_bytes:
                now2 = self._now_dt()
                now2_s = _fmt_utc(now2)
                low_msg = f'下载服务侧磁盘可用空间不足（剩余 {_fmt_bytes(disk_free)}）。'
                failed_j = None
                with self.store.transaction():
                    if now2 >= deadline_dt:
                        failed_j = self._finalize_failed_in_tx(
                            job,
                            code='local_disk_low',
                            origin='local',
                            stage='disk',
                            message=low_msg,
                            http_status=None,
                            downloaded_bytes=int(job['downloaded_bytes'] or 0),
                            total_bytes=job['total_bytes'],
                            resumed_count=int(job['resumed_count'] or 0),
                            range_supported=bool(job['range_supported']),
                            when_utc=now2_s,
                            expired=True,
                        )
                    else:
                        nxt_s = _fmt_utc(min(now2 + timedelta(seconds=60), deadline_dt))
                        self.store.db.execute(
                            """UPDATE download_jobs
                               SET status='queued', last_error_code='local_disk_low', last_error_origin='local',
                                   last_error_stage='disk', last_error_message=?, next_retry_at=?, updated_at=?
                               WHERE id=?""",
                            (low_msg, nxt_s, now2_s, jid),
                        )
                        requeued_j = self._row_to_dict(
                            self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                        )
                if failed_j is not None:
                    self._cleanup_part(failed_j)
                    return failed_j
                return requeued_j

            prev_size, prev_total, prev_rsup = self._read_part_state(part_p, meta_p)
            rem_ddl = max(0.5, (deadline_dt - self._now_dt()).total_seconds())
            eff_slice = min(self.slice_timeout, rem_ddl)
            last_cancel_poll = [0.0]

            def _cancel_check() -> bool:
                if self._stop.is_set():
                    return True
                t_now = time.monotonic()
                if t_now - last_cancel_poll[0] < 0.25:
                    return False
                last_cancel_poll[0] = t_now
                return self._is_cancel_requested(jid)

            last_prog_db = [0.0]

            def _on_progress(cur_sz: int, tot_sz: int | None) -> None:
                t_now = time.monotonic()
                if t_now - last_prog_db[0] < 1.5:
                    return
                last_prog_db[0] = t_now
                try:
                    with self.store.transaction():
                        self.store.db.execute(
                            'UPDATE download_jobs SET downloaded_bytes=?, total_bytes=COALESCE(?, total_bytes), updated_at=? WHERE id=?',
                            (int(cur_sz), tot_sz, self._now_iso(), jid),
                        )
                except sqlite3.Error:
                    pass

            # Stream one bounded slice directly to disk (outside store.lock).
            web = self._web_factory()
            try:
                dl_info = web.stream_download_to_file(
                    job['url'],
                    part_p,
                    meta_path=meta_p,
                    max_bytes=eff_max_bytes,
                    non_pdf_max_bytes=min(self.max_doc_bytes, eff_max_bytes),
                    slice_timeout=eff_slice,
                    reject_secret_query=True,
                    on_progress=_on_progress,
                    cancel_check=_cancel_check,
                    require_pdf=(job.get('kind') == 'pdf'),
                )
            except web_access.WebError as exc:
                now2 = self._now_dt()
                now2_s = _fmt_utc(now2)
                if exc.code == 'cancelled':
                    if self._stop.is_set() and not self._is_cancel_requested(jid):
                        cur_sz, tot_sz, rsup = self._read_part_state(part_p, meta_p)
                        with self.store.transaction():
                            self.store.db.execute(
                                """UPDATE download_jobs
                                   SET status='queued', next_retry_at=?, updated_at=?,
                                       downloaded_bytes=?, total_bytes=?, range_supported=?
                                   WHERE id=?""",
                                (
                                    now2_s, now2_s,
                                    cur_sz,
                                    tot_sz if tot_sz is not None else job['total_bytes'],
                                    1 if (job['range_supported'] or rsup) else 0,
                                    jid,
                                ),
                            )
                            return self._row_to_dict(
                                self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                            )
                    with self.store.transaction():
                        done_j = self._finalize_cancelled_in_tx(jid, now2_s)
                    self._cleanup_part(done_j)
                    return done_j

                cur_sz, tot_sz, rsup = self._read_part_state(part_p, meta_p)
                reported_sz = cur_sz if part_p.exists() else max(0, int(exc.downloaded_bytes or 0))
                raw_total = (
                    tot_sz if tot_sz is not None
                    else (exc.declared_bytes if exc.declared_bytes is not None else (prev_total or job['total_bytes']))
                )
                eff_total = raw_total if (isinstance(raw_total, int) and not isinstance(raw_total, bool) and 0 <= raw_total <= 9223372036854775807) else None
                eff_rsup = bool(job['range_supported'] or prev_rsup or rsup)
                bytes_added = max(0, reported_sz - prev_size)
                did_resume = bool(prev_size > 0 and reported_sz > prev_size)
                new_resumed = int(job['resumed_count'] or 0) + (1 if did_resume else 0)
                err_code = exc.code or 'remote_connection_drop'
                err_origin = exc.origin or ('local' if err_code.startswith('local_') else ('policy' if err_code in {'size_limit', 'blocked', 'not_pdf'} else 'remote'))
                err_stage = exc.stage or 'body'
                retryable = bool(exc.retryable or err_code in web_access.ASYNC_RETRYABLE_CODES)
                expired = now2 >= deadline_dt

                if (not retryable) or expired:
                    with self.store.transaction():
                        done_j = self._finalize_failed_in_tx(
                            job,
                            code=err_code,
                            origin=err_origin,
                            stage=err_stage,
                            message=str(exc),
                            http_status=exc.http_status,
                            downloaded_bytes=reported_sz,
                            total_bytes=eff_total,
                            resumed_count=new_resumed,
                            range_supported=eff_rsup,
                            when_utc=now2_s,
                            expired=expired and retryable,
                        )
                    self._cleanup_part(done_j)
                    self._observe('pa_async_download_total', 'failed')
                    return done_j

                if exc.retry_after is not None:
                    ra_s = max(1.0, float(exc.retry_after))
                    if now2 + timedelta(seconds=ra_s) >= deadline_dt:
                        ra_msg = f'{str(exc)}（远端 Retry-After={int(round(ra_s))} 秒已超出剩余下载窗口，停止重试）'
                        with self.store.transaction():
                            done_j = self._finalize_failed_in_tx(
                                job,
                                code=err_code,
                                origin=err_origin,
                                stage=err_stage,
                                message=ra_msg,
                                http_status=exc.http_status,
                                downloaded_bytes=reported_sz,
                                total_bytes=eff_total,
                                resumed_count=new_resumed,
                                range_supported=eff_rsup,
                                when_utc=now2_s,
                                expired=True,
                            )
                        self._cleanup_part(done_j)
                        self._observe('pa_async_download_total', 'failed')
                        return done_j
                    delay = ra_s
                elif bytes_added > 0:
                    delay = 5.0
                else:
                    idx = min(max(0, int(job['attempts'] or 1) - 1), len(_BACKOFF_SECONDS) - 1)
                    delay = float(_BACKOFF_SECONDS[idx])
                nxt_s = _fmt_utc(min(now2 + timedelta(seconds=delay), deadline_dt))
                with self.store.transaction():
                    self.store.db.execute(
                        """UPDATE download_jobs
                           SET status='queued', downloaded_bytes=?, total_bytes=?,
                               resumed_count=?, range_supported=?,
                               last_error_code=?, last_error_origin=?, last_error_stage=?,
                               last_error_message=?, http_status=?,
                               next_retry_at=?, updated_at=?
                           WHERE id=?""",
                        (
                            reported_sz, eff_total,
                            new_resumed, 1 if eff_rsup else 0,
                            err_code[:64], err_origin[:32], err_stage[:32],
                            str(exc)[:500], exc.http_status,
                            nxt_s, now2_s, jid,
                        ),
                    )
                    return self._row_to_dict(
                        self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                    )
            except Exception:
                now2 = self._now_dt()
                now2_s = _fmt_utc(now2)
                cur_sz, tot_sz, rsup = self._read_part_state(part_p, meta_p)
                done_j = None
                with self.store.transaction():
                    if now2 >= deadline_dt:
                        done_j = self._finalize_failed_in_tx(
                            job,
                            code='remote_connection_drop',
                            origin='remote',
                            stage='body',
                            message='后台下载发生意外中断。',
                            http_status=None,
                            downloaded_bytes=cur_sz,
                            total_bytes=tot_sz if tot_sz is not None else job['total_bytes'],
                            resumed_count=int(job['resumed_count'] or 0),
                            range_supported=bool(job['range_supported'] or rsup),
                            when_utc=now2_s,
                            expired=True,
                        )
                    else:
                        nxt_s = _fmt_utc(min(now2 + timedelta(seconds=20), deadline_dt))
                        self.store.db.execute(
                            """UPDATE download_jobs
                               SET status='queued', downloaded_bytes=?, total_bytes=?,
                                   range_supported=?, last_error_code='remote_connection_drop',
                                   last_error_origin='remote', last_error_stage='body',
                                   last_error_message='后台下载发生意外中断，将重试续传。',
                                   next_retry_at=?, updated_at=?
                               WHERE id=?""",
                            (
                                cur_sz,
                                tot_sz if tot_sz is not None else job['total_bytes'],
                                1 if (job['range_supported'] or rsup) else 0,
                                nxt_s, now2_s, jid,
                            ),
                        )
                        requeued_j = self._row_to_dict(
                            self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                        )
                if done_j is not None:
                    self._cleanup_part(done_j)
                    return done_j
                return requeued_j

            # Download finished -> verify cancellation & arXiv paper/version match, then parse & summarize.
            new_resumed = int(job['resumed_count'] or 0) + (1 if dl_info.get('resumed') else 0)
            eff_rsup = bool(job['range_supported'] or dl_info.get('range_supported'))
            final_size = int(dl_info.get('size') or 0)
            final_total = int(dl_info.get('total_bytes') or final_size)
            final_url = str(dl_info.get('final_url') or job['url'])

            cancelled_job = None
            with self.store.transaction():
                chk = self.store.db.execute(
                    'SELECT cancel_requested, status FROM download_jobs WHERE id=?', (jid,),
                ).fetchone()
                if chk is None or chk['cancel_requested'] or chk['status'] == 'cancelled':
                    cancelled_job = self._finalize_cancelled_in_tx(jid, self._now_iso())
                else:
                    self.store.db.execute(
                        """UPDATE download_jobs
                           SET status='parsing', downloaded_bytes=?, total_bytes=?,
                               resumed_count=?, range_supported=?, updated_at=?
                           WHERE id=?""",
                        (final_size, final_total, new_resumed, 1 if eff_rsup else 0, self._now_iso(), jid),
                    )
                    job = self._row_to_dict(
                        self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                    )
            if cancelled_job is not None:
                self._cleanup_part(cancelled_job)
                return cancelled_job

            expected_arxiv = _expected_arxiv_paper_id(job)
            if expected_arxiv:
                exp_rep = 'pdf' if (job.get('kind') == 'pdf' or bool(dl_info.get('is_pdf'))) else 'abs'
                if not (
                    web_access._arxiv_representation_matches(final_url, exp_rep, expected_arxiv)
                    or (exp_rep == 'abs' and web_access._arxiv_representation_matches(final_url, 'html', expected_arxiv))
                ):
                    with self.store.transaction():
                        done_j = self._finalize_failed_in_tx(
                            job,
                            code='arxiv_version_mismatch',
                            origin='policy',
                            stage='verify',
                            message=f'arXiv 链接跳转后无法核实论文 {expected_arxiv} 及版本，已拒绝导入。',
                            http_status=None,
                            downloaded_bytes=final_size,
                            total_bytes=final_total,
                            resumed_count=new_resumed,
                            range_supported=eff_rsup,
                            when_utc=self._now_iso(),
                            expired=False,
                        )
                    self._cleanup_part(done_j)
                    self._observe('pa_async_download_total', 'failed')
                    return done_j

            cur_phase = 'parse'
            try:
                rem_parse = max(1.0, (deadline_dt - self._now_dt()).total_seconds())
                if self.tenant_mode:
                    pdf_timeout = min(60.0, max(15.0, rem_parse))
                    pdf_cpu = min(45, max(15, int(pdf_timeout * 0.75)))
                else:
                    pdf_timeout = min(180.0, max(30.0, rem_parse))
                    pdf_cpu = min(120, max(30, int(pdf_timeout * 0.75)))

                is_pdf = bool(dl_info.get('is_pdf'))
                ct = str(dl_info.get('content_type') or ('application/pdf' if is_pdf else 'text/html'))
                filename = _guess_filename(final_url, ct, is_pdf=is_pdf)
                import_title = (job.get('title') or filename)[:160]
                try:
                    imported = self.inbox.import_file_from_path(
                        part_p,
                        request_id=f'async-dl:{jid}',
                        title=import_title,
                        filename=filename,
                        source='web_download',
                        content_type=ct,
                        max_bytes=int(job['max_bytes']),
                        pdf_timeout=pdf_timeout,
                        pdf_cpu_limit=pdf_cpu,
                        isolated_public=True,
                    )
                except (OverflowError, ValueError) as exc:
                    now2_s = self._now_iso()
                    with self.store.transaction():
                        done_j = self._finalize_failed_in_tx(
                            job,
                            code='size_limit',
                            origin='policy',
                            stage='import',
                            message=str(exc),
                            http_status=None,
                            downloaded_bytes=final_size,
                            total_bytes=final_total,
                            resumed_count=new_resumed,
                            range_supported=eff_rsup,
                            when_utc=now2_s,
                            expired=False,
                        )
                    self._cleanup_part(done_j)
                    self._observe('pa_async_download_total', 'failed')
                    return done_j

                # Free temporary .part/.meta immediately after durable import so tenant 64 MiB headroom recovers before summarizing.
                self._cleanup_part(job)

                # Honor cancellation requested during import before optional retry-parse or summarizing.
                if self._is_cancel_requested(jid):
                    with self.store.transaction():
                        done_j = self._finalize_cancelled_in_tx(jid, self._now_iso())
                    self._cleanup_part(done_j)
                    return done_j

                # Single safe parse retry on local_parse_timeout when attempts == 1 and > 60s left before DDL.
                if (is_pdf and imported.get('parse_error_code') == 'local_parse_timeout'
                        and int(job.get('attempts') or 0) == 1
                        and (deadline_dt - self._now_dt()).total_seconds() > 60.0):
                    entry_id_saved = imported['entry']['id']
                    saved_bin = self.inbox.files / f'{entry_id_saved}.bin'
                    if saved_bin.is_file() and not saved_bin.is_symlink():
                        rem_retry = max(15.0, (deadline_dt - self._now_dt()).total_seconds())
                        r_timeout = min(60.0 if self.tenant_mode else 180.0, rem_retry)
                        r_cpu = min(45 if self.tenant_mode else 120, max(15, int(r_timeout * 0.75)))
                        r_mem = inbox_mod.TENANT_PDF_MEMORY if self.tenant_mode else inbox_mod.PDF_MEMORY
                        raw_retry = pdf_worker_mod.extract_pdf_structured(
                            saved_bin,
                            memory_limit=r_mem,
                            timeout=r_timeout,
                            cpu_limit=r_cpu,
                            isolated_public=True,
                        )
                        imported['parse_error_code'] = str(raw_retry.get('error_code') or '')
                        if raw_retry.get('status') in {'ready', 'empty'}:
                            conv = inbox_mod._structured_to_inbox_result(raw_retry)
                            ts_upd = current_now_iso()
                            with self.store.transaction():
                                self.store.db.execute(
                                    'UPDATE inbox_entries SET parse_status=?, parse_message=?, extracted_text=? WHERE id=?',
                                    (conv['parse_status'], conv['parse_message'], conv['extracted_text'], entry_id_saved),
                                )
                                if conv.get('pdf_meta') and conv.get('pdf_pages') is not None:
                                    self.inbox._save_pdf_index_in_tx(entry_id_saved, conv['pdf_meta'], conv['pdf_pages'], ts_upd)
                            imported['entry'] = self.inbox.get(entry_id_saved)
                            imported['pdf_meta'] = conv.get('pdf_meta')
                            imported['pdf_pages'] = conv.get('pdf_pages') or []

                entry = imported['entry']
                entry_id = entry['id']
                parse_err = str(imported.get('parse_error_code') or '')

                # Transition to summarizing (rechecking cancel_requested atomically).
                cur_phase = 'summarize'
                cancelled_job = None
                with self.store.transaction():
                    chk = self.store.db.execute(
                        'SELECT cancel_requested, status FROM download_jobs WHERE id=?', (jid,),
                    ).fetchone()
                    if chk is None or chk['cancel_requested'] or chk['status'] == 'cancelled':
                        cancelled_job = self._finalize_cancelled_in_tx(jid, self._now_iso())
                    else:
                        self.store.db.execute(
                            "UPDATE download_jobs SET status='summarizing', entry_id=?, updated_at=? WHERE id=?",
                            (entry_id, self._now_iso(), jid),
                        )
                        job = self._row_to_dict(
                            self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                        )
                if cancelled_job is not None:
                    self._cleanup_part(cancelled_job)
                    return cancelled_job

                summary = ''
                if entry.get('parse_status') == 'ready' and self.summarizer is not None:
                    try:
                        cand_sum = self.summarizer(job, imported)
                        if isinstance(cand_sum, str) and cand_sum.strip():
                            summary = safe_text_prefix(cand_sum.strip(), 2800)
                    except Exception:
                        summary = ''
                if not summary:
                    summary = build_fallback_summary(imported, parse_error_code=parse_err)

                notice_text = format_completion_notice(job, summary, imported)
                final_title = str(entry.get('title') or job['title'])[:160]
                when_utc = self._now_iso()

                was_cancelled = False
                with self.store.transaction():
                    chk = self.store.db.execute(
                        'SELECT cancel_requested, status FROM download_jobs WHERE id=?', (jid,),
                    ).fetchone()
                    if chk is None or chk['cancel_requested'] or chk['status'] == 'cancelled':
                        done_job = self._finalize_cancelled_in_tx(jid, when_utc)
                        was_cancelled = True
                    else:
                        hist_mid = self._insert_synthetic_message_in_tx(
                            job, notice_text, entry=entry, when_utc=when_utc,
                        )
                        if parse_err == 'local_parse_timeout':
                            err_cols = ('local_parse_timeout', 'local', 'parse', str(entry.get('parse_message') or '')[:500])
                        else:
                            err_cols = ('', '', '', '')
                        self.store.db.execute(
                            """UPDATE download_jobs
                               SET status='done', title=?, entry_id=?, result_text=?, result_message_id=?,
                                   last_error_code=?, last_error_origin=?, last_error_stage=?, last_error_message=?,
                                   finished_at=?, updated_at=?
                               WHERE id=?""",
                            (
                                final_title, entry_id, notice_text, hist_mid,
                                err_cols[0], err_cols[1], err_cols[2], err_cols[3],
                                when_utc, when_utc, jid,
                            ),
                        )
                        self._maybe_enqueue_wechat_notification_in_tx(
                            jid, job['channel'], notice_text, dedupe_key=f'dl:{jid}:done',
                        )
                        done_job = self._row_to_dict(
                            self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                        )

                self._cleanup_part(done_job)
                if not was_cancelled:
                    self._observe('pa_async_download_total', 'done')
                return done_job
            except sqlite3.ProgrammingError:
                raise
            except Exception as exc:
                # Never leave a job stranded in `parsing` or `summarizing` on unexpected OSError/exception.
                now_err = self._now_dt()
                now_err_s = _fmt_utc(now_err)
                is_transient_local = isinstance(exc, (OSError, sqlite3.OperationalError))
                err_code = 'local_storage_error'
                err_msg = f'本地文件导入或收尾处理失败：{str(exc)[:220]}'
                cleanup_needed = None
                with self.store.transaction():
                    chk = self.store.db.execute(
                        'SELECT cancel_requested, status FROM download_jobs WHERE id=?', (jid,),
                    ).fetchone()
                    if chk is None or chk['cancel_requested'] or chk['status'] == 'cancelled':
                        cleanup_needed = self._finalize_cancelled_in_tx(jid, now_err_s)
                    elif (not is_transient_local) or now_err >= deadline_dt:
                        cleanup_needed = self._finalize_failed_in_tx(
                            job,
                            code=err_code,
                            origin='local',
                            stage=cur_phase,
                            message=err_msg,
                            http_status=None,
                            downloaded_bytes=final_size,
                            total_bytes=final_total,
                            resumed_count=new_resumed,
                            range_supported=eff_rsup,
                            when_utc=now_err_s,
                            expired=(is_transient_local and now_err >= deadline_dt),
                        )
                    else:
                        idx = min(max(0, int(job['attempts'] or 1) - 1), len(_BACKOFF_SECONDS) - 1)
                        delay = float(_BACKOFF_SECONDS[idx])
                        nxt_s = _fmt_utc(min(now_err + timedelta(seconds=delay), deadline_dt))
                        self.store.db.execute(
                            """UPDATE download_jobs
                               SET status='queued', last_error_code=?, last_error_origin='local',
                                   last_error_stage=?, last_error_message=?,
                                   next_retry_at=?, updated_at=?
                               WHERE id=?""",
                            (err_code, cur_phase, err_msg[:500], nxt_s, now_err_s, jid),
                        )
                        requeued_job = self._row_to_dict(
                            self.store.db.execute('SELECT * FROM download_jobs WHERE id=?', (jid,)).fetchone()
                        )
                if cleanup_needed is not None:
                    self._cleanup_part(cleanup_needed)
                    if cleanup_needed.get('status') == 'failed':
                        self._observe('pa_async_download_total', 'failed')
                    return cleanup_needed
                return requeued_job

    def start(self) -> None:
        """Start daemon worker thread (never invoked inside `__init__`)."""
        if not self.enabled:
            return
        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            try:
                self.recover_stale_jobs()
            except Exception:
                pass
            self._stop.clear()
            self._wake.clear()

            def _loop():
                while not self._stop.is_set():
                    did_work = False
                    try:
                        res = self.process_one()
                        did_work = res is not None
                    except sqlite3.ProgrammingError:
                        break
                    except Exception:
                        did_work = False
                    if self._stop.is_set():
                        break
                    if did_work:
                        continue
                    self._wake.wait(timeout=self.poll_interval)
                    self._wake.clear()

            self._thread = threading.Thread(target=_loop, name='pa-async-downloads', daemon=True)
            self._thread.start()

    def stop(self, timeout: float | None = 5.0) -> None:
        with self._lifecycle_lock:
            self._stop.set()
            self._wake.set()
            if self._thread is not None:
                self._thread.join(timeout=timeout)
                if not self._thread.is_alive():
                    self._thread = None

    def notify(self) -> None:
        self._wake.set()
