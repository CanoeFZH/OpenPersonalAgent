"""Minimal stdlib-only GitHub REST API and ephemeral-auth Git helper for /feature."""
import base64
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_GITHUB_REPO = os.environ.get('OPA_GITHUB_REPO', 'CanoeFZH/OpenPersonalAgent')
REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')


class GitHubError(RuntimeError):
    """Raised when GitHub API returns an error or unexpected payload."""

    def __init__(self, message, *, status=None):
        super().__init__(message)
        self.status = status


def read_token(token_file):
    path = Path(token_file)
    if path.is_symlink() or not path.is_file():
        raise GitHubError(f'未配置 GitHub Fine-Grained PAT（缺少 {path}）')
    token = path.read_text(encoding='utf-8').strip()
    if not token or len(token) < 20 or any(ch.isspace() for ch in token):
        raise GitHubError('GitHub PAT 格式无效')
    return token


def git_auth_env(token, base_env=None):
    """Build subprocess env passing GitHub PAT via ephemeral git http.extraheader (never written to disk)."""
    env = dict(base_env if base_env is not None else os.environ)
    basic = base64.b64encode(('x-access-token:' + token).encode('utf-8')).decode('ascii')
    env['GIT_TERMINAL_PROMPT'] = '0'
    env['GIT_CONFIG_COUNT'] = '1'
    env['GIT_CONFIG_KEY_0'] = 'http.https://github.com/.extraheader'
    env['GIT_CONFIG_VALUE_0'] = 'AUTHORIZATION: basic ' + basic
    return env


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHubClient:
    def __init__(self, repo, token, *, api_base='https://api.github.com', timeout=25):
        if not isinstance(repo, str) or not REPO_RE.fullmatch(repo):
            raise ValueError('GitHub 仓库名格式无效（应为 owner/repo）')
        if not token or not isinstance(token, str):
            raise ValueError('缺少 GitHub 令牌')
        self.repo = repo
        self.token = token.strip()
        self.api_base = api_base.rstrip('/')
        self.timeout = float(timeout)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _request(self, method, path, body=None):
        url = self.api_base + path
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
        headers = {
            'Accept': 'application/vnd.github+json',
            'Authorization': 'Bearer ' + self.token,
            'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'open-personal-agent-feature-runner/1.0',
        }
        if data is not None:
            headers['Content-Type'] = 'application/json; charset=utf-8'
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(4 * 1024 * 1024).decode('utf-8', errors='replace')
                return resp.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read(2400).decode('utf-8', errors='replace')[:600]
            exc.close()
            msg = raw
            try:
                doc = json.loads(raw)
                if isinstance(doc, dict) and doc.get('message'):
                    msg = str(doc['message'])
            except ValueError:
                pass
            raise GitHubError(f'GitHub API {method} {path} 失败（HTTP {exc.code}）：{msg}', status=exc.code) from None
        except urllib.error.URLError as exc:
            raise GitHubError(f'无法连接 GitHub API：{exc.reason}') from None

    def verify_repo_access(self):
        _, doc = self._request('GET', f'/repos/{self.repo}')
        perms = doc.get('permissions') or {}
        return {
            'full_name': doc.get('full_name', self.repo),
            'default_branch': doc.get('default_branch', 'main'),
            'push': bool(perms.get('push')),
        }

    def create_pr(self, *, head, base='main', title, body):
        _, doc = self._request('POST', f'/repos/{self.repo}/pulls', {
            'title': title[:240],
            'head': head,
            'base': base,
            'body': body[:30000],
        })
        num = doc.get('number')
        url = doc.get('html_url')
        sha = (doc.get('head') or {}).get('sha') or ''
        if not isinstance(num, int) or not url:
            raise GitHubError('GitHub 创建 PR 响应缺少编号或链接')
        return {'number': num, 'url': url, 'head_sha': sha}

    def get_pr(self, pr_number):
        _, doc = self._request('GET', f'/repos/{self.repo}/pulls/{int(pr_number)}')
        head = doc.get('head') or {}
        base = doc.get('base') or {}
        head_repo = (head.get('repo') or {}).get('full_name') or ''
        base_repo = (base.get('repo') or {}).get('full_name') or ''
        return {
            'number': doc.get('number'),
            'state': doc.get('state'),
            'merged': bool(doc.get('merged')),
            'head_sha': head.get('sha') or '',
            'head_ref': head.get('ref') or '',
            'head_repo': head_repo,
            'base_sha': base.get('sha') or '',
            'base_ref': base.get('ref') or '',
            'base_repo': base_repo,
            'merge_commit_sha': doc.get('merge_commit_sha') or '',
            'url': doc.get('html_url') or '',
        }

    def list_pr_files(self, pr_number, *, max_pages=5):
        files = []
        for page in range(1, max_pages + 1):
            _, doc = self._request('GET', f'/repos/{self.repo}/pulls/{int(pr_number)}/files?per_page=100&page={page}')
            if not isinstance(doc, list):
                raise GitHubError('GitHub PR 文件列表格式无效')
            for item in doc:
                if not isinstance(item, dict) or not isinstance(item.get('filename'), str) or not item['filename']:
                    raise GitHubError('GitHub PR 文件记录缺少路径')
                if item.get('status') == 'renamed' and not item.get('previous_filename'):
                    raise GitHubError('GitHub PR 重命名记录缺少原路径')
                files.append({
                    'filename': item['filename'],
                    'previous_filename': item.get('previous_filename') or '',
                    'status': item.get('status') or '',
                    'patch': item.get('patch') or '',
                })
            if len(doc) < 100:
                if not files:
                    raise GitHubError('GitHub PR 文件列表为空')
                return files
        raise GitHubError('GitHub PR 文件列表超过检查上限')

    def merge_pr(self, pr_number, *, expected_sha, commit_title):
        _, doc = self._request('PUT', f'/repos/{self.repo}/pulls/{int(pr_number)}/merge', {
            'sha': expected_sha,
            'merge_method': 'squash',
            'commit_title': commit_title[:200],
        })
        if not doc.get('merged'):
            raise GitHubError(f'GitHub 未完成 PR #{pr_number} 合并：{doc.get("message") or "未知原因"}')
        return {'sha': doc.get('sha') or '', 'message': doc.get('message') or 'merged'}

    def delete_branch(self, branch_name):
        if not branch_name or branch_name in ('main', 'master'):
            return False
        quoted = urllib.parse.quote(branch_name, safe='/')
        try:
            self._request('DELETE', f'/repos/{self.repo}/git/refs/heads/{quoted}')
            return True
        except GitHubError as exc:
            if exc.status in (404, 422):
                return False
            raise
