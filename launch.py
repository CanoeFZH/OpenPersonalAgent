#!/usr/bin/env python3
"""Launch the personal agent without shell-evaluating configuration."""
import os
import re
import sys
from pathlib import Path


def load_env(path):
    if not path.is_file():
        return
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        key, value = key.strip(), value.strip()
        if not sep or not re.fullmatch(r'PA_[A-Z0-9_]+', key):
            raise ValueError('Invalid configuration key on line %d' % number)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        if value:
            os.environ.setdefault(key, value)


def run(root, argv):
    if not any(arg == '--state-dir' or arg.startswith('--state-dir=') for arg in argv):
        from ops.local_dev import main as develop
        return develop(argv)
    load_env(root / '.env')
    from server.http_server import main as serve
    return serve(argv)


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    # Prefer this project's prepared interpreter without modifying global Python.
    local_python = root / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if local_python.is_file() and Path(sys.prefix).resolve() != (root / '.venv').resolve():
        os.execv(str(local_python), [str(local_python), str(Path(__file__).resolve()), *sys.argv[1:]])
    os.chdir(root)
    run(root, sys.argv[1:])
