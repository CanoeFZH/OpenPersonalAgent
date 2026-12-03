#!/usr/bin/env python3
"""Send explicitly selected content to your own authenticated backend inbox."""
import argparse
import base64
import hashlib
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import sys
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def server_origin(value):
    value = value.rstrip('/')
    parts = urllib.parse.urlsplit(value)
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment or parts.path:
        raise ValueError('请填写不带路径、查询参数或账号密码的服务地址')
    loopback = parts.hostname == 'localhost'
    try:
        loopback = loopback or ipaddress.ip_address(parts.hostname).is_loopback
    except ValueError:
        pass
    if parts.scheme != 'https' and not (parts.scheme == 'http' and loopback):
        raise ValueError('远程服务需要 HTTPS；本地开发服务为 http://127.0.0.1:8767')
    try:
        parts.port
    except ValueError:
        raise ValueError('服务端口无效')
    return value


def main():
    root = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description='把选定文字或文件交给自己的后端收件箱')
    parser.add_argument('--server', default='http://127.0.0.1:8767')
    parser.add_argument('--token-file', type=Path,
                        help='本地访问令牌文件；不会显示令牌')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--file', type=Path, help='明确选择的本地文件（普通文件最大 8 MiB，PDF 最大 16 MiB）')
    group.add_argument('--text', help='导入一段文字或链接，不自动打开网页')
    parser.add_argument('--title')
    parser.add_argument('--request-id', help='可选幂等ID；默认按本次内容生成')
    parser.add_argument('--analyze', action='store_true', help='上传后明确请求模型整理，可能产生模型服务费用')
    args = parser.parse_args()
    try:
        base = server_origin(args.server)
        if base != 'http://127.0.0.1:8767' and not args.token_file:
            raise ValueError('导入到其他服务时请用 --token-file 指定该服务的令牌。')
        token_path = args.token_file.expanduser() if args.token_file else root / '.dev' / 'runtime' / 'admin.token'
        if token_path.is_symlink() or not token_path.is_file():
            raise ValueError('令牌文件不存在或为符号链接')
        if os.name != 'nt' and token_path.stat().st_mode & 0o077:
            raise ValueError('令牌文件权限应为0600')
        token = token_path.read_text().strip()
        if not token or '\n' in token or '\r' in token:
            raise ValueError('令牌文件格式无效')
        payload = {'source': 'manual'}
        if args.title:
            payload['title'] = args.title
        if args.file:
            path = args.file.expanduser()
            is_pdf = path.suffix.lower() == '.pdf'
            max_bytes = 16 * 1024 * 1024 if is_pdf else 8 * 1024 * 1024
            limit_mib = max_bytes // (1024 * 1024)
            if not path.is_file() or path.stat().st_size > max_bytes:
                raise ValueError(f'请选择不超过{limit_mib} MiB的文件')
            with path.open('rb') as stream:
                content = stream.read(max_bytes + 1)
            if len(content) > max_bytes:
                raise ValueError(f'文件超过{limit_mib} MiB')
            if len(content) > 8 * 1024 * 1024 and not content.startswith(b'%PDF-'):
                raise ValueError('非 PDF 文件不能超过8 MiB')
            payload['file'] = {'name': path.name,
                               'content_type': mimetypes.guess_type(path.name)[0] or 'application/octet-stream',
                               'data_base64': base64.b64encode(content).decode('ascii')}
        else:
            if not args.text or len(args.text) > 40000:
                raise ValueError('文字需为1至40000个字符')
            payload['text'] = args.text
        canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
        payload['request_id'] = args.request_id or 'cli-' + hashlib.sha256(canonical).hexdigest()
        opener = urllib.request.build_opener(NoRedirect())

        def post(path, data):
            request = urllib.request.Request(base + path, data=json.dumps(data, ensure_ascii=False).encode(),
                                             headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token},
                                             method='POST')
            try:
                with opener.open(request, timeout=100) as response:
                    raw = response.read(2 * 1024 * 1024 + 1)
                if len(raw) > 2 * 1024 * 1024:
                    raise ValueError('服务响应超出限制')
                return json.loads(raw)
            except urllib.error.HTTPError as exc:
                try:
                    detail = json.loads(exc.read(65536)).get('error', {}).get('message', '')
                except (ValueError, AttributeError):
                    detail = ''
                raise ValueError(detail or '后端请求失败，HTTP %d' % exc.code) from None

        result = post('/api/inbox', payload)
        entry = result['entry']
        if args.analyze:
            entry = post('/api/inbox/' + urllib.parse.quote(entry['id'], safe='') + '/analyze', {})['entry']
        print(json.dumps({'id': entry['id'], 'title': entry['title'], 'parse_status': entry['parse_status'],
                          'parse_message': entry['parse_message'], 'replayed': result.get('replayed', False),
                          'summary': entry.get('summary', ''), 'suggested_tasks': entry.get('suggested_tasks', [])},
                         ensure_ascii=False, indent=2))
        return 0
    except (ValueError, OSError, urllib.error.URLError, KeyError) as exc:
        message = str(exc) if isinstance(exc, ValueError) else '导入失败，请检查本地文件、服务地址与网络；未显示凭据。'
        print(message, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
