#!/usr/bin/env python3
"""Configure the public HTTPS API gateway (Caddy) for OpenPersonalAgent."""
import argparse
import ipaddress
import os
from pathlib import Path
import re
import shlex
import sys
import tempfile

DOMAIN_RE = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
DISALLOWED_SUFFIXES = ('.local', '.localhost', '.internal', '.invalid', '.example')
DEFAULT_DATA_DIR = Path.home() / '.open-personal-agent' / 'https'


def validate_domain(value):
    if not isinstance(value, str):
        raise ValueError('请提供有效的公网域名（例如 agent.example.com）。')
    domain = value.strip().lower().rstrip('.')
    if not domain or '://' in domain or '/' in domain or ':' in domain:
        raise ValueError('域名只需主机名本身，不要包含 https://、端口或路径。')
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        pass
    else:
        raise ValueError('公网 HTTPS 证书签发需要正式域名，不支持直接填 IP 地址。')
    if domain == 'localhost' or any(domain.endswith(s) for s in DISALLOWED_SUFFIXES) or not DOMAIN_RE.fullmatch(domain):
        raise ValueError('域名格式无效，请提供可用于 HTTPS 证书签发的公网域名。')
    return domain


def private_write(path, text):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False, encoding='utf-8') as stream:
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            os.chmod(stream.name, 0o600)
            os.replace(stream.name, path)
        finally:
            Path(stream.name).unlink(missing_ok=True)


def configure(domain, data_dir):
    host = validate_domain(domain)
    root = Path(data_dir).expanduser()
    if root.is_symlink():
        raise ValueError('数据目录不能经过符号链接。')
    root_value = str(root.resolve())
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in root_value):
        raise ValueError('HTTPS 数据目录名称不能包含控制字符。')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.stat().st_mode & 0o022:
        raise ValueError('HTTPS 数据目录不允许组或其他用户写入。')
    for sub in ('caddy-data', 'caddy-config'):
        target = root / sub
        if target.is_symlink():
            raise ValueError(f'{sub} 不能是符号链接。')
        target.mkdir(mode=0o700, exist_ok=True)
    env_file = root / 'https.env'
    quoted_root = root_value.replace("'", "\\'")
    private_write(env_file, f"PA_PUBLIC_DOMAIN={host}\nPA_DATA_DIR='{quoted_root}'\n")
    return host, env_file


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    cfg = subs.add_parser('configure', help='校验公网域名并生成 Caddy HTTPS 配置')
    cfg.add_argument('domain', help='指向本机公网 IP 的域名（不含 https://）')
    cfg.add_argument('--data-dir', default=str(DEFAULT_DATA_DIR), help='HTTPS 持久化数据目录')
    subs.add_parser('pair-command', help='显示生成主实例一次性配对码的命令')
    args = parser.parse_args(argv)
    if args.command == 'pair-command':
        print('docker compose exec backend python -m server.http_server pair --state-dir /data/runtime')
        return
    host, env_file = configure(args.domain, args.data_dir)
    print(f'已写入公网 HTTPS 配置：{env_file}（域名：{host}）')
    print('接下来按顺序完成：')
    print(f'1. DNS：将 {host} 的 A 记录指向服务器公网 IP；在防火墙放行 TCP 80 和 443。')
    print(f'2. 启动 HTTPS 网关：docker compose -f ops/compose.https.yaml --env-file {shlex.quote(str(env_file))} up -d')
    print('3. 如需接入隔离多租户，运行：python3 ops/tenants.py create <tenant_id> && python3 ops/tenants.py apply')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
