"""Read an operator-configured outbound service credential from the runtime directory."""
import hmac
import os
from pathlib import Path
import re
import stat


_ROLE_FILES = ('admin.token', 'metrics.token', 'runner.token', 'mcp.token')
_RESERVED_FILES = {
    *_ROLE_FILES, 'model.json', 'harnesses.json',
    'gemini_api.json', 'mcp_policy.json', 'state.sqlite3', 'backup.key',
}


def _read_token_file(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError('Invalid service token file')
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('Invalid service token file')
    return raw.strip(), info


def read_service_token(directory, relative_name):
    name = Path(relative_name)
    if name.is_absolute() or '..' in name.parts or not name.parts or name.name.casefold() in _RESERVED_FILES:
        raise ValueError('Invalid service token path')
    path = directory / name
    if path.resolve() != path:
        raise ValueError('Invalid service token path')
    token, info = _read_token_file(path)
    if not re.fullmatch(rb'[!-~]{16,4096}', token):
        raise ValueError('Invalid service token')
    for role in _ROLE_FILES:
        try:
            role_token, _ = _read_token_file(directory / role)
        except FileNotFoundError:
            continue
        if hmac.compare_digest(token, role_token):
            raise ValueError('Role credential cannot be used as a service token')
    if info.st_nlink > 1:
        for reserved in _RESERVED_FILES.difference(_ROLE_FILES):
            try:
                if os.path.samestat(info, (directory / reserved).stat()):
                    raise ValueError('Reserved service token file')
            except FileNotFoundError:
                continue
    return token.decode('ascii')
