#!/usr/bin/env python3
"""Bounded, secret-redacted diagnostic log collector for OpenPersonalAgent operations."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.request

_REDACT_PATTERNS = (
    (re.compile(r'Bearer\s+[A-Za-z0-9._-]{12,}', re.IGNORECASE), 'Bearer [REDACTED]'),
    (re.compile(r'\b(?:ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|gho_[A-Za-z0-9]{12,}|ghs_[A-Za-z0-9]{12,})\b'), '[REDACTED_GH_TOKEN]'),
    (re.compile(r'\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b'), '[REDACTED_API_KEY]'),
    (re.compile(r'\bAIza[0-9A-Za-z_-]{24,}\b'), '[REDACTED_GOOGLE_KEY]'),
    (re.compile(r'\bAKIA[0-9A-Z]{16}\b'), '[REDACTED_AWS_KEY]'),
    (re.compile(r'rv[0-9a-f]{48}'), '[REDACTED_REVIEW_TOKEN]'),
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
    'open-personal-agent-backend-1',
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


_ALLOWED_BACKUP_STATUS = frozenset({'ok', 'failed', 'unconfigured'})
_BACKUP_ISO_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')
_BACKUP_STALE_HOURS = 36.0
_BACKUP_CLOCK_SKEW_HOURS = 1.0


def _default_backup_status_path():
    env_path = os.environ.get('OPA_BACKUP_STATUS_FILE', '').strip()
    if env_path:
        return Path(env_path)
    return Path.home() / '.open-personal-agent/backup-meta/backup_status.json'


def collect_backup_health(status_file=None, *, now_utc=None):
    """Return strictly bounded, enum/numeric-only backup freshness summary (zero raw strings/paths/errors)."""
    path = Path(status_file) if status_file is not None else _default_backup_status_path()
    if path.is_symlink():
        return {'ok': False, 'line': '备份状态：invalid'}
    if not path.exists():
        return {'ok': True, 'line': '备份状态：local=unconfigured s3=unconfigured remote=unconfigured'}
    try:
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(str(path), flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 256 * 1024:
                return {'ok': False, 'line': '备份状态：invalid'}
            with os.fdopen(fd, 'rb') as fh:
                fd = -1
                raw = fh.read(256 * 1024 + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        data = json.loads(raw.decode('utf-8'))
        if not isinstance(data, dict) or data.get('version') != 1:
            return {'ok': False, 'line': '备份状态：invalid'}
    except Exception:
        return {'ok': False, 'line': '备份状态：invalid'}

    now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    parts = []
    healthy = True
    for dest in ('local', 's3', 'remote'):
        slot = data.get(dest)
        if not isinstance(slot, dict) or not slot.get('configured'):
            parts.append(f'{dest}=unconfigured')
            continue
        raw_st = slot.get('last_attempt_status')
        st_enum = raw_st if isinstance(raw_st, str) and raw_st in _ALLOWED_BACKUP_STATUS else 'failed'
        age_str = 'age=none'
        size_str = ''
        last_v = slot.get('last_verified_at')
        if isinstance(last_v, str) and _BACKUP_ISO_RE.fullmatch(last_v):
            try:
                vdt = datetime.strptime(last_v, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
                age_h = (now_dt - vdt).total_seconds() / 3600.0
                if age_h < -_BACKUP_CLOCK_SKEW_HOURS:
                    st_enum = 'failed'
                else:
                    age_str = f'age={max(0.0, min(9999.9, age_h)):.1f}h'
                    if age_h > _BACKUP_STALE_HOURS and st_enum == 'ok':
                        st_enum = 'stale'
            except ValueError:
                st_enum = 'failed'
        elif st_enum == 'ok':
            st_enum = 'stale'
        vbytes = slot.get('last_verified_bytes')
        if type(vbytes) is int and 0 <= vbytes <= 1024 * 1024 * 1024 * 10:
            size_str = f'/{vbytes / (1024 * 1024):.2f}MiB'
        if st_enum in ('failed', 'stale'):
            healthy = False
        parts.append(f'{dest}={st_enum}({age_str}{size_str})')
    return {'ok': healthy, 'line': '备份状态：' + ' '.join(parts)}


def collect_structured_diagnostics(
    *,
    since_minutes=10,
    backend_origin='http://127.0.0.1:8765',
    docker_prefix=('docker',),
    backup_status_file=None,
    containers_to_check=CONTAINERS_TO_CHECK,
    runner_fn=_run,
):
    """Strict fixed-schema diagnostics (bounded enums and counts only — zero raw log lines or paths)."""
    minutes = max(1, min(60, int(since_minutes)))
    since_arg = f'{minutes}m'
    has_issues = False

    containers = {}
    rc, ps_out = runner_fn(
        [*docker_prefix, 'inspect', '--format',
         '{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}',
         *containers_to_check],
        timeout=10,
    )
    inspected = {}
    if rc == 0:
        for ln in (ps_out or '').splitlines():
            parts = ln.strip().split('|')
            if len(parts) == 4:
                cname = parts[0].lstrip('/')
                cstate = parts[1] if parts[1] in ('running', 'exited', 'restarting', 'paused', 'created', 'dead') else 'unknown'
                chealth = parts[2] if parts[2] in ('healthy', 'unhealthy', 'starting', 'none') else 'unknown'
                try:
                    restarts = max(0, min(9999, int(parts[3])))
                except ValueError:
                    restarts = -1
                inspected[cname] = {'state': cstate, 'health': chealth, 'restarts': restarts}
    ok_ct = 0
    for name in containers_to_check:
        info = inspected.get(name, {'state': 'missing' if rc == 0 else 'unavailable', 'health': 'unknown', 'restarts': -1})
        containers[name] = info
        if info['state'] == 'running' and info['health'] in ('healthy', 'none'):
            ok_ct += 1
        else:
            has_issues = True

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    health_code = 0
    health_ok = False
    try:
        with opener.open(backend_origin.rstrip('/') + '/health', timeout=6) as resp:
            health_code = int(resp.status)
            health_ok = (health_code == 200)
    except Exception:
        health_code = 0
        health_ok = False
    if not health_ok:
        has_issues = True

    error_counts = {}
    for cname in containers_to_check:
        rc_l, out_l = runner_fn([*docker_prefix, 'logs', '--since', since_arg, '--tail', '120', cname], timeout=10)
        if rc_l == 0:
            cnt = len(_filter_error_lines(out_l, max_lines=100))
            error_counts[cname] = cnt
            if cnt > 0:
                has_issues = True
        else:
            error_counts[cname] = -1
            has_issues = True

    rc_d, d_out = runner_fn(['dmesg', '-T'], timeout=5)
    if rc_d == 0:
        oom_cnt = sum(
            1 for ln in (d_out or '').splitlines()
            if 'out of memory' in ln.lower() or 'killed process' in ln.lower()
        )
        error_counts['kernel_oom'] = min(9999, oom_cnt)
        if oom_cnt > 0:
            has_issues = True
    else:
        error_counts['kernel_oom'] = -1

    mem_mib = {'available': -1, 'total': -1, 'swap_used': -1, 'swap_total': -1}
    rc_m, m_out = runner_fn(['free', '-m'], timeout=5)
    if rc_m == 0:
        for ln in (m_out or '').splitlines():
            cols = ln.split()
            if ln.startswith('Mem:') and len(cols) >= 7:
                try:
                    mem_mib['total'] = int(cols[1])
                    mem_mib['available'] = int(cols[6])
                except ValueError:
                    pass
            elif ln.startswith('Swap:') and len(cols) >= 4:
                try:
                    mem_mib['swap_total'] = int(cols[1])
                    mem_mib['swap_used'] = int(cols[2])
                except ValueError:
                    pass

    bk = collect_backup_health(backup_status_file)
    if not bk['ok']:
        has_issues = True

    total_errors = sum(v for v in error_counts.values() if isinstance(v, int) and v > 0)
    summary_lines = [
        f'容器状态：核心 {ok_ct}/{len(containers_to_check)} 运行正常',
        f'后端 /health：{"200 OK" if health_ok else f"HTTP {health_code or 0} 异常"}',
        f'主机内存：可用 {mem_mib["available"]} MiB / 总计 {mem_mib["total"]} MiB'
        if mem_mib['total'] >= 0 else '主机内存：unavailable',
        f'Swap：已用 {mem_mib["swap_used"]} MiB / 总计 {mem_mib["swap_total"]} MiB'
        if mem_mib['swap_total'] >= 0 else 'Swap：unavailable',
        f'近 {minutes} 分钟异常计数：{total_errors}（oom={error_counts["kernel_oom"]}）',
        bk['line'],
    ]
    return {
        'ok': not has_issues,
        'since_minutes': minutes,
        'containers': containers,
        'backend_health': {'ok': health_ok, 'status_code': health_code},
        'error_counts': error_counts,
        'memory_mib': mem_mib,
        'backup': bk,
        'summary': '\n'.join(summary_lines),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--since-minutes', type=int, default=10)
    parser.add_argument('--backend', default='http://127.0.0.1:8765')
    parser.add_argument('--backup-status-file', type=Path)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    res = collect_structured_diagnostics(
        since_minutes=args.since_minutes,
        backend_origin=args.backend,
        backup_status_file=args.backup_status_file,
    )
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(res['summary'])
    sys.exit(0 if res['ok'] else 1)


if __name__ == '__main__':
    main()
