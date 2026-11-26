#!/usr/bin/env python3
"""Bounded, secret-redacted AWS diagnostic log collector for /feature auto & on-demand checks."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

_REDACT_PATTERNS = (
    (re.compile(r'Bearer\s+[A-Za-z0-9._-]{12,}', re.IGNORECASE), 'Bearer [REDACTED]'),
    (re.compile(r'\b(?:ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|gho_[A-Za-z0-9]{12,}|ghs_[A-Za-z0-9]{12,})\b'), '[REDACTED_GH_TOKEN]'),
    (re.compile(r'\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b'), '[REDACTED_API_KEY]'),
    (re.compile(r'\bAIza[0-9A-Za-z_-]{24,}\b'), '[REDACTED_GOOGLE_KEY]'),
    (re.compile(r'\bAKIA[0-9A-Z]{16}\b'), '[REDACTED_AWS_KEY]'),
    (re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----'), '[REDACTED_PRIVATE_KEY]'),
    (re.compile(r'(?i)(token|secret|password|api[_-]?key)\s*[:=]\s*["\']?[A-Za-z0-9._-]{12,}["\']?'), r'\1=[REDACTED]'),
    (re.compile(r'\[([^\]]+)\]\(file://[^)]+\)'), r'\1'),
)

_NOISE_RE = re.compile(
    r'GET /healthz|GET /metrics|pam_unix\(sudo:session\)|COMMAND=/usr/bin/docker',
    re.IGNORECASE,
)

_ERROR_RE = re.compile(
    r'traceback|error|exception|fatal|oom|killed process|out of memory|failed|unhealthy|restarting|brokenpipe|timeout|deadline_exceeded|errno',
    re.IGNORECASE,
)

CONTAINERS_TO_CHECK = (
    'personal-agent-backend-1',
    'personal-agent-wechat-1',
    'personal-agent-harnesses-deepseekharness-1',
    'personal-agent-harnesses-antigravity-1',
    'personal-agent-harnesses-gemini-proxy-1',
)


def redact_text(text, *, max_chars=2800):
    clean = str(text or '')
    for pat, repl in _REDACT_PATTERNS:
        clean = pat.sub(repl, clean)
    clean = re.sub(r'\r\n?', '\n', clean).strip()
    if len(clean) > max_chars:
        clean = clean[:max_chars] + '\n…（诊断日志已截断）'
    return clean


def _run(cmd, *, timeout=15):
    try:
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or '') + ('\n' + res.stderr if res.stderr else '')
    except Exception as exc:
        return 1, f'命令执行失败：{exc}'


def _filter_error_lines(raw_text, *, max_lines=8):
    hits = []
    for line in (raw_text or '').splitlines():
        s = line.strip()
        if not s or _NOISE_RE.search(s):
            continue
        if _ERROR_RE.search(s):
            hits.append(s[:220])
    if len(hits) > max_lines:
        hits = hits[-max_lines:]
    return hits


def collect_task_failure_excerpt(agy_coding_home, worktree=None):
    """Collect redacted excerpts from latest agy task log and regression failure report."""
    parts = []
    if worktree:
        rep = Path(worktree) / 'regression/reports/latest.md'
        if rep.is_file():
            txt = rep.read_text(encoding='utf-8', errors='replace')
            idx = txt.find('## 自动检查失败或未执行')
            if idx != -1:
                parts.append('【回归失败片段】\n' + txt[idx + len('## 自动检查失败或未执行'):idx + 1200].strip())
    brain = Path(agy_coding_home) / '.gemini/antigravity-cli/brain'
    if brain.is_dir():
        task_logs = sorted(
            brain.glob('*/.system_generated/tasks/*.log'),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if task_logs:
            tail = task_logs[0].read_text(encoding='utf-8', errors='replace').splitlines()[-18:]
            if tail:
                parts.append(f'【最近 agy 子任务日志 {task_logs[0].name}】\n' + '\n'.join(tail))
    return redact_text('\n\n'.join(parts), max_chars=2200)


def collect_live_diagnostics(*, since_minutes=10, backend_origin='http://127.0.0.1:8765',
                             admin_token_file=None, docker_prefix=('sudo', '-n', 'docker')):
    """Inspect live AWS container health, error logs, runner journal, and host memory/OOM."""
    lines = []
    has_issues = False

    # 1. Container status & restart counts
    rc, ps_out = _run([*docker_prefix, 'ps', '-a', '--format', '{{.Names}}|{{.Status}}'])
    if rc == 0:
        statuses = {}
        for ln in ps_out.splitlines():
            if '|' in ln:
                name, st = ln.split('|', 1)
                statuses[name.strip()] = st.strip()
        bad_ct = []
        ok_ct = 0
        for name in CONTAINERS_TO_CHECK:
            st = statuses.get(name, 'MISSING')
            if st.startswith('Up ') and 'unhealthy' not in st.lower() and 'restarting' not in st.lower():
                ok_ct += 1
            else:
                has_issues = True
                bad_ct.append(f'{name}: {st}')
        if bad_ct:
            lines.append('容器异常：' + '；'.join(bad_ct))
        else:
            lines.append(f'容器状态：核心 {ok_ct}/{len(CONTAINERS_TO_CHECK)} 运行正常')
    else:
        has_issues = True
        lines.append('容器检查失败：' + ps_out.strip()[:160])

    # 2. Backend /health probe
    try:
        with urllib.request.urlopen(backend_origin.rstrip('/') + '/health', timeout=6) as resp:
            health_ok = (resp.status == 200)
            lines.append('后端 /health：200 OK' if health_ok else f'后端 /health：HTTP {resp.status}')
            if not health_ok:
                has_issues = True
    except Exception as exc:
        has_issues = True
        lines.append(f'后端 /health 不可达：{exc}')

    # 3. Container recent error logs (since N minutes)
    since_arg = f'{max(1, int(since_minutes))}m'
    error_hits = []
    for name in ('personal-agent-backend-1', 'personal-agent-wechat-1',
                 'personal-agent-harnesses-deepseekharness-1', 'personal-agent-harnesses-antigravity-1'):
        rc_l, out_l = _run([*docker_prefix, 'logs', '--since', since_arg, '--tail', '80', name], timeout=10)
        if rc_l == 0:
            hits = _filter_error_lines(out_l, max_lines=4)
            if hits:
                has_issues = True
                short = name.replace('personal-agent-', '')
                error_hits.append(f'[{short}] ' + ' | '.join(hits[-3:]))

    # 4. pa-feature-runner systemd status & recent errors
    rc_j, j_out = _run([
        'journalctl', '-u', 'pa-feature-runner.service',
        '--since', f'{max(1, int(since_minutes))} min ago', '--no-pager', '-n', '60',
    ], timeout=10)
    if rc_j == 0:
        jhits = _filter_error_lines(j_out, max_lines=4)
        if jhits:
            has_issues = True
            error_hits.append('[feature-runner] ' + ' | '.join(jhits[-3:]))

    # 5. Memory & OOM check
    rc_m, m_out = _run(['free', '-m'], timeout=5)
    if rc_m == 0:
        for ln in m_out.splitlines():
            if ln.startswith('Mem:'):
                cols = ln.split()
                if len(cols) >= 7:
                    lines.append(f'主机内存：可用 {cols[6]} MiB / 总计 {cols[1]} MiB')
            elif ln.startswith('Swap:'):
                cols = ln.split()
                if len(cols) >= 4:
                    lines.append(f'Swap：已用 {cols[2]} MiB / 总计 {cols[1]} MiB')
    rc_d, d_out = _run(['dmesg', '-T'], timeout=5)
    if rc_d == 0:
        oom_lines = [ln.strip() for ln in d_out.splitlines() if 'out of memory' in ln.lower() or 'killed process' in ln.lower()]
        if oom_lines:
            has_issues = True
            error_hits.append('[kernel-oom] ' + oom_lines[-1][:180])

    if error_hits:
        lines.append(f'近 {since_minutes} 分钟异常日志：')
        lines.extend('· ' + h for h in error_hits[:6])
    else:
        lines.append(f'近 {since_minutes} 分钟日志：核心容器与 runner 0 异常报错')

    summary = redact_text('\n'.join(lines), max_chars=2600)
    return {'ok': not has_issues, 'summary': summary}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--since-minutes', type=int, default=10)
    parser.add_argument('--backend', default='http://127.0.0.1:8765')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    res = collect_live_diagnostics(since_minutes=args.since_minutes, backend_origin=args.backend)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res['summary'])
    sys.exit(0 if res['ok'] else 1)


if __name__ == '__main__':
    main()
