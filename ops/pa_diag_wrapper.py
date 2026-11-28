#!/usr/bin/python3 -I
"""Root-owned immutable read-only diagnostic wrapper (/usr/local/sbin/opa-diag).

Allowed as the ONLY read-only sudoers command for an unprivileged runner account.
Accepts strictly `--since-minutes <1..60>` and `--json`. Never exposes raw logs,
paths, environment overrides, or untrusted strings.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import sys

TRUSTED_LIB_DIR = Path('/usr/local/lib/open-personal-agent-runner')
if TRUSTED_LIB_DIR.is_dir():
    sys.path.insert(0, str(TRUSTED_LIB_DIR))
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ops import feature_diag

FIXED_BACKEND_ORIGIN = 'http://127.0.0.1:8765'
FIXED_DOCKER_BIN = '/usr/bin/docker'
FIXED_BACKUP_STATUS_FILE = Path('/var/lib/open-personal-agent/backup-meta/backup_status.json')
FIXED_LOCK_FILE = Path('/run/opa-diag.lock')


def parse_strict_args(argv):
    """Strict parser rejecting unknown, repeated, abbreviated, positional, non-ASCII, or oversized args."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if len(args_list) > 6:
        raise ValueError('参数数量超过上限')
    for tok in args_list:
        if not isinstance(tok, str) or len(tok) > 64 or not tok.isascii():
            raise ValueError('参数包含非法字符或超出长度限制')
    since_seen = False
    json_seen = False
    since_minutes = 10
    as_json = False
    i = 0
    while i < len(args_list):
        tok = args_list[i]
        if tok == '--json':
            if json_seen:
                raise ValueError('重复的 --json 参数')
            json_seen = True
            as_json = True
            i += 1
        elif tok == '--since-minutes':
            if since_seen or i + 1 >= len(args_list):
                raise ValueError('重复或缺少值的 --since-minutes 参数')
            raw_val = args_list[i + 1]
            if not re.fullmatch(r'[0-9]{1,2}', raw_val):
                raise ValueError('--since-minutes 必须是 1..60 的整数')
            val = int(raw_val)
            if not (1 <= val <= 60):
                raise ValueError('--since-minutes 必须在 1..60 范围内')
            since_seen = True
            since_minutes = val
            i += 2
        else:
            raise ValueError(f'不允许的参数：{tok}')
    return {'since_minutes': since_minutes, 'json': as_json}


def run_diag(
    argv=None,
    *,
    backend_origin=FIXED_BACKEND_ORIGIN,
    docker_prefix=(FIXED_DOCKER_BIN,),
    backup_status_file=FIXED_BACKUP_STATUS_FILE,
    lock_file=FIXED_LOCK_FILE,
    runner_fn=None,
):
    opts = parse_strict_args(argv)
    os.umask(0o077)
    lpath = Path(lock_file)
    lpath.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(str(lpath), os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        kwargs = {
            'since_minutes': opts['since_minutes'],
            'backend_origin': backend_origin,
            'docker_prefix': docker_prefix,
            'backup_status_file': backup_status_file,
        }
        if runner_fn is not None:
            kwargs['runner_fn'] = runner_fn
        result = feature_diag.collect_structured_diagnostics(**kwargs)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    return result, opts


def main(argv=None):
    try:
        result, opts = run_diag(argv)
    except ValueError:
        print(json.dumps({'ok': False, 'error': 'invalid_arguments'}, ensure_ascii=False), file=sys.stderr)
        return 2
    except Exception:
        print(json.dumps({'ok': False, 'error': 'diag_unavailable'}, ensure_ascii=False), file=sys.stderr)
        return 1
    if opts['json']:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(result['summary'])
    return 0 if result.get('ok') else 1


if __name__ == '__main__':
    sys.exit(main())
