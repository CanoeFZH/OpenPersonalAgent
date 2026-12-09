"""Strict offline network/socket guard for OpenPersonalAgent offline evaluation suites."""
from __future__ import annotations

from contextlib import contextmanager
import socket
from unittest.mock import patch


@contextmanager
def strict_offline_guard():
    """Block AND record any external DNS, connect, or TCP/UDP bind attempt; fail on exit even if caught."""
    violations: list[str] = []
    orig_connect = socket.socket.connect
    orig_connect_ex = socket.socket.connect_ex
    orig_bind = socket.socket.bind

    def _blocked_getaddrinfo(host, port, *args, **kwargs):
        violations.append(f'getaddrinfo({host!r}, {port!r})')
        raise OSError(f'Offline guard blocked DNS lookup: {host}:{port}')

    def _blocked_dns(fn_name):
        def _inner(*args, **kwargs):
            violations.append(f'{fn_name}({args!r})')
            raise OSError(f'Offline guard blocked {fn_name}: {args}')
        return _inner

    def _blocked_create_conn(address, *args, **kwargs):
        violations.append(f'create_connection({address!r})')
        raise OSError(f'Offline guard blocked connection: {address}')

    def _guarded_connect(self, address):
        if self.family != getattr(socket, 'AF_UNIX', -1):
            violations.append(f'connect({address!r})')
            raise OSError(f'Offline guard blocked connect: {address}')
        return orig_connect(self, address)

    def _guarded_connect_ex(self, address):
        if self.family != getattr(socket, 'AF_UNIX', -1):
            violations.append(f'connect_ex({address!r})')
            raise OSError(f'Offline guard blocked connect_ex: {address}')
        return orig_connect_ex(self, address)

    def _guarded_bind(self, address):
        if self.family != getattr(socket, 'AF_UNIX', -1):
            violations.append(f'bind({address!r})')
            raise OSError(f'Offline guard blocked bind: {address}')
        return orig_bind(self, address)

    with patch.object(socket, 'getaddrinfo', _blocked_getaddrinfo), \
         patch.object(socket, 'gethostbyname', _blocked_dns('gethostbyname')), \
         patch.object(socket, 'gethostbyname_ex', _blocked_dns('gethostbyname_ex')), \
         patch.object(socket, 'gethostbyaddr', _blocked_dns('gethostbyaddr')), \
         patch.object(socket, 'getfqdn', _blocked_dns('getfqdn')), \
         patch.object(socket, 'getnameinfo', _blocked_dns('getnameinfo')), \
         patch.object(socket, 'create_connection', _blocked_create_conn), \
         patch.object(socket.socket, 'connect', _guarded_connect), \
         patch.object(socket.socket, 'connect_ex', _guarded_connect_ex), \
         patch.object(socket.socket, 'bind', _guarded_bind):
        yield violations
    if violations:
        raise AssertionError(f'Unauthorized network/bind attempt(s) during offline scenario: {violations}')
