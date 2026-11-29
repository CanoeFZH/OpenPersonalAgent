"""Literal, allowlisted GrokBot settings shared by the local and Compose workers."""
import os
import stat


GROKBOT_OPTIONS = (
    'PA_GROKBOT_BASE_URL', 'PA_GROKBOT_API_BACKEND', 'PA_GROKBOT_MODEL',
    'PA_GROKBOT_AUTH_HEADER', 'PA_GROKBOT_ALLOW_LOOPBACK_HTTP',
    'PA_GROKBOT_CONFIG', 'PA_GROKBOT_EXTRA_HEADERS', 'PA_GROKBOT_MAX_TOKENS',
)
GROKBOT_ENV_KEYS = ('GROKBOT_API_KEY', *GROKBOT_OPTIONS)
MAX_ENV_BYTES = 64 * 1024


def invalid_env_value(value):
    return any(ord(ch) < 32 or ord(ch) == 127 or ch in '\x85\u2028\u2029' for ch in value)


def read_grokbot_env(path, *, missing_ok=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > MAX_ENV_BYTES:
                raise ValueError()
            raw = stream.read(MAX_ENV_BYTES + 1)
            if len(raw) > MAX_ENV_BYTES:
                raise ValueError()
            data = raw.decode('utf-8')
    except FileNotFoundError:
        if missing_ok:
            return {}
        raise
    except (ValueError, OSError):
        raise ValueError('grokbot.env 需要仅属主可读且不超过 64 KiB 的普通 UTF-8 文件。') from None
    values = {}
    for line in data.replace('\r\n', '\n').split('\n'):
        if invalid_env_value(line):
            raise ValueError('grokbot.env 包含非法控制字符。')
        key, separator, value = line.partition('=')
        if separator and key.strip() in GROKBOT_ENV_KEYS:
            values[key.strip()] = value
    return values
