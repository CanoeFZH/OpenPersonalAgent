"""Tests for official `gemini-api` CLI integration:
- Isolated CLI runner (`server/gemini_api_cli.py`): chat_plan, media_analyze, all tools, error mapping, model fallback
- Private proxy endpoints (`server/gemini_proxy.py`): /v1/gemini-api/health, /chat, /media, /tool
- Backend client (`server/gemini_api_client.py`): strict origin/token validation
- 3-tier failover (`antigravity-cloud` -> `gemini-api` -> `deepseekharness-cloud` as final fallback)
- AI-Native tools (`gemini_analyze`, `gemini_deep_research`, `gemini_generate` + DS fallback, `gemini_create_media` + Inbox save + read-only guard)
- `WechatMedia` priority routing (`gemini-api` before `deepseekharness`, DS always final fallback)
- `ops/harness_services.py` `enable-gemini-api` / `disable-gemini-api` & Dockerfile check
"""
import base64
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime
from email.message import Message
import io
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from ops import harness_services
from server import gemini_api_cli, gemini_proxy
from server.agent import ModelError, ZONE
from server.gemini_api_client import GeminiAPIClient, GeminiAPIClientError, validate_proxy_origin
from server.harnesses import HarnessError
from server.http_server import Application
from server.wechat_media import WechatMedia


FIXED_NOW = datetime(2026, 11, 24, 9, 0, tzinfo=ZONE)
PNG_TINY = (
    b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01'
    b'\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00\x00\x04\x00\x01'
    b'\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82'
)
WAV_TINY = b'RIFF$\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x80>\x00\x00\x00}\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00'


@contextmanager
def _serving(srv):
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=3)


def _write_fake_gemini_api_cli(directory: Path, script_body: str) -> str:
    path = directory / 'fake-gemini-api'
    path.write_text(f'#!{sys.executable}\n' + script_body, encoding='utf-8')
    path.chmod(0o755)
    return str(path)


FAKE_CLI_SCRIPT = r'''
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
# Strip global flags
cmd = []
i = 0
while i < len(args):
    a = args[i]
    if a in ('--no-interactive', '--no-keyring'):
        i += 1
    elif a in ('--color', '--timeout', '--output-format'):
        i += 2
    else:
        cmd.append(a)
        i += 1

if cmd and cmd[0] == 'version':
    print('gemini-api v0.5.0-fake')
    sys.exit(0)

if not os.environ.get('GEMINI_API_KEY'):
    print('API key not valid (401)', file=sys.stderr)
    sys.exit(3)

if os.environ.get('GEMINI_NO_KEYRING') != 'true':
    print('missing GEMINI_NO_KEYRING', file=sys.stderr)
    sys.exit(2)

sub = cmd[0] if cmd else ''
if sub == 'generate':
    body_path = None
    for idx, tok in enumerate(cmd):
        if tok == '--body' and idx + 1 < len(cmd):
            body_path = cmd[idx + 1].lstrip('@')
    req = json.loads(Path(body_path).read_text(encoding='utf-8'))
    # Mirror real `gemini-api v0.5.0`: reject duplicate `stream` across --stream and --body.
    if any(t == '--stream' or t.startswith('--stream=') for t in cmd) and 'stream' in req:
        print('key "stream" is set both by --stream and by --body; pass exactly one', file=sys.stderr)
        sys.exit(2)
    if req.get('model') in ('gemini-fail-503', 'gemini-fail-503-b'):
        print('{"error":{"code":"service_unavailable","message":"high demand"}}', file=sys.stderr)
        sys.exit(1)
    if req.get('model') == 'gemini-fail-429-zero':
        print('{"error":{"code":"too_many_requests","message":"Rate limit exceeded (limit: 0 input tokens per minute on Free Tier)"}}', file=sys.stderr)
        sys.exit(1)
    if 'FORCE_AUTH_ERR' in req.get('input', ''):
        print('403 PERMISSION_DENIED', file=sys.stderr)
        sys.exit(3)
    if 'FORCE_QUOTA_ERR' in req.get('input', ''):
        print('429 RESOURCE_EXHAUSTED quota', file=sys.stderr)
        sys.exit(1)
    if '返回 JSON' in req.get('system_instruction', '') or '"reply"' in req.get('system_instruction', ''):
        text = json.dumps({'reply': f'来自 gemini-api ({req.get("model")}) 的回复', 'actions': []}, ensure_ascii=False)
    else:
        text = f'生成完成（模型 {req.get("model")}）：{req.get("input", "")[:60]}'
    # Mirror real `gemini-api v0.5.0` Interactions API `steps` payload (including a thought step to skip).
    print(json.dumps({
        'object': 'interaction',
        'status': 'completed',
        'model': req.get('model'),
        'steps': [
            {'type': 'thought', 'signature': 'sig-ignore-me'},
            {'type': 'model_output', 'content': [{'type': 'text', 'text': text}]},
        ],
    }, ensure_ascii=False))
    sys.exit(0)

if sub == 'analyze':
    inputs = [cmd[idx + 1] for idx, tok in enumerate(cmd) if tok == '-i' and idx + 1 < len(cmd)]
    system = ''
    model = ''
    for idx, tok in enumerate(cmd):
        if tok == '--system' and idx + 1 < len(cmd):
            system = cmd[idx + 1]
        elif tok == '--model' and idx + 1 < len(cmd):
            model = cmd[idx + 1]
    if 'visible_text' in system:
        out = json.dumps({
            'description': '一张合成测试图片',
            'visible_text': '菜单：菌菇豆腐 36元',
            'key_entities': ['菜单', '菌菇豆腐'],
            'uncertainties': '',
        }, ensure_ascii=False)
    elif 'analysis' in system:
        out = json.dumps({'analysis': '这是一张通过 gemini-api 分析的图片资料。'}, ensure_ascii=False)
    else:
        out = f'已通过 gemini-api 深度分析 {len(inputs)} 个输入（首项：{Path(inputs[0]).name if not inputs[0].startswith("http") else inputs[0]}）。'
    # Mirror real `gemini-api v0.5.0` analyze JSON output (`text` at top level).
    print(json.dumps({'model': model or 'gemini-4-hydrogen', 'text': out}, ensure_ascii=False))
    sys.exit(0)

if sub == 'transcribe':
    out_path = cmd[cmd.index('--out') + 1]
    Path(out_path).write_text('明天上午十点提醒我开会', encoding='utf-8')
    print(out_path)
    sys.exit(0)

if sub == 'image':
    out_dir = Path(cmd[cmd.index('--out') + 1])
    img_model = cmd[cmd.index('--model') + 1] if '--model' in cmd else ''
    if img_model == 'gemini-nano-banana-2.1' and any('FALLBACK_IMG_MODEL' in t for t in cmd):
        print('{"error":{"code":"too_many_requests","message":"Rate limit exceeded (limit: 0 on Free Tier)"}}', file=sys.stderr)
        sys.exit(1)
    img_file = out_dir / 'poster.png'
    img_file.write_bytes(
        b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01'
        b'\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00\x00\x04\x00\x01'
        b'\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82'
    )
    print(json.dumps({'kind': 'image', 'model': img_model, 'mime_type': 'image/png', 'path': str(img_file), 'size_bytes': img_file.stat().st_size, 'status': 'completed'}))
    sys.exit(0)

if sub == 'tts':
    out_dir = Path(cmd[cmd.index('--out') + 1])
    wav_file = out_dir / 'speech.wav'
    wav_file.write_bytes(b'RIFF$\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x80>\x00\x00\x00}\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00')
    print(str(wav_file))
    sys.exit(0)

if sub == 'video':
    print(json.dumps({'id': 'int-vid-99', 'status': 'in_progress', 'outputs': []}))
    sys.exit(0)

if sub == 'agent' and len(cmd) > 1 and cmd[1] == 'run':
    print(json.dumps({'id': 'int-dr-42', 'status': 'in_progress', 'outputs': []}))
    sys.exit(0)

if sub == 'agent' and len(cmd) > 1 and cmd[1] == 'status':
    iid = cmd[2]
    print(json.dumps({'id': iid, 'status': 'completed', 'outputs': [{'type': 'text', 'text': '深度调研报告：结论一、结论二。'}]}, ensure_ascii=False))
    sys.exit(0)

print('unknown command: ' + ' '.join(cmd), file=sys.stderr)
sys.exit(2)
'''


class GeminiAPICLIIntegrationTests(unittest.TestCase):
    def test_outbound_clients_reject_role_token_aliases(self):
        with tempfile.TemporaryDirectory() as tmp, closing(Application(tmp, demo=True)) as app:
            root = Path(tmp)
            runner = root / 'runner.token'
            runner.write_text('synthetic-runner-credential')
            alias = root / 'service.token'
            alias.hardlink_to(runner)
            for name in (alias.name, 'RUNNER.TOKEN', 'runner.token', 'copied.token'):
                with self.subTest(name=name):
                    # Also exercise the case-insensitive denylist on a case-sensitive filesystem.
                    if not (root / name).exists():
                        (root / name).write_text('synthetic-runner-credential')
                    endpoint = {'origin': 'https://example.org', 'token_file': name}
                    (root / 'harnesses.json').write_text(json.dumps({'targets': {'codex-local': endpoint}}))
                    (root / 'gemini_api.json').write_text(json.dumps(endpoint))
                    with self.assertRaises(HarnessError):
                        app.harnesses.endpoint('codex-local')
                    with self.assertRaises(GeminiAPIClientError):
                        GeminiAPIClient(root)._endpoint()

    def test_cli_runner_fallback_errors_and_proxy_endpoints(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            fake_bin = _write_fake_gemini_api_cli(tmp, FAKE_CLI_SCRIPT)

            # 1. Health & fallback from 503 primary model to fallback_model
            h = gemini_api_cli.health(binary=fake_bin, api_key='fake-key', model='gemini-4-hydrogen', fallback_model='gemini-3.5-flash')
            self.assertTrue(h['ready'])
            self.assertIn('0.5.0-fake', h['version'])
            self.assertFalse(gemini_api_cli.health(binary=fake_bin, api_key='')['ready'])

            plan = gemini_api_cli.chat_plan(
                [{'role': 'system', 'content': '只返回 JSON {"reply":"...","actions":[]}'},
                 {'role': 'user', 'content': '你好'}],
                api_key='fake-key', model='gemini-fail-503', fallback_model='gemini-3.5-flash', binary=fake_bin,
            )
            self.assertIn('gemini-3.5-flash', plan['reply'])

            # Double 503 (both primary & fallback overloaded) cascades to built-in alias (`gemini-flash-latest`).
            plan2 = gemini_api_cli.chat_plan(
                [{'role': 'system', 'content': '只返回 JSON {"reply":"...","actions":[]}'},
                 {'role': 'user', 'content': '再试一次'}],
                api_key='fake-key', model='gemini-fail-503', fallback_model='gemini-fail-503-b', binary=fake_bin,
            )
            self.assertIn('gemini-flash-latest', plan2['reply'])

            # Real v0.5.0 `steps` extraction ignores thought blocks and maps response_id -> id.
            extracted_txt, extracted_meta = gemini_api_cli.extract_text_from_cli_json(json.dumps({
                'status': 'completed',
                'response_id': 'v1_resp_abc',
                'model': 'gemini-3.5-flash-lite',
                'steps': [
                    {'type': 'thought', 'signature': 'hidden-thought'},
                    {'type': 'model_output', 'content': [{'type': 'text', 'text': '最终答案'}]},
                ],
            }).encode('utf-8'))
            self.assertEqual(extracted_txt, '最终答案')
            self.assertEqual(extracted_meta['id'], 'v1_resp_abc')
            self.assertNotIn('hidden-thought', extracted_txt)

            # Auth (403) and Quota (429) errors map accurately without masking.
            with self.assertRaises(gemini_api_cli.GeminiCLIError) as auth_err:
                gemini_api_cli.chat_plan([{'role': 'user', 'content': 'FORCE_AUTH_ERR'}], api_key='fake-key', binary=fake_bin)
            self.assertEqual(auth_err.exception.kind, 'provider_auth')
            with self.assertRaises(gemini_api_cli.GeminiCLIError) as quota_err:
                gemini_api_cli.chat_plan([{'role': 'user', 'content': 'FORCE_QUOTA_ERR'}], api_key='fake-key', binary=fake_bin)
            self.assertEqual(quota_err.exception.kind, 'provider_quota')
            # Clear simulated quota cooldowns before testing proxy happy paths with the same fake binary.
            gemini_api_cli.reset_model_cooldowns()
            self.assertEqual(quota_err.exception.status, 429)

            # YouTube URL validation blocks non-YouTube / SSRF hosts.
            with self.assertRaises(gemini_api_cli.GeminiCLIError):
                gemini_api_cli.run_tool('analyze', {'youtube_url': 'http://127.0.0.1:8765/admin'}, api_key='fake-key', binary=fake_bin)

            # 2. End-to-end through real GeminiServer proxy + GeminiAPIClient
            key_file = tmp / 'gemini.key'
            key_file.write_text('fake-gemini-key\n')
            key_file.chmod(0o600)
            (tmp / 'model').write_text('gemini-4-hydrogen\n')
            (tmp / 'model').chmod(0o600)
            tok = b'gapi-proxy-token-' + b'x' * 24
            proxy = gemini_proxy.GeminiServer(('127.0.0.1', 0), tok, key_file, gemini_api_bin=fake_bin)
            stack.enter_context(_serving(proxy))

            state_dir = tmp / 'runtime'
            state_dir.mkdir(mode=0o700)
            (state_dir / 'gemini-api.token').write_bytes(tok + b'\n')
            (state_dir / 'gemini-api.token').chmod(0o600)
            (state_dir / 'gemini_api.json').write_text(json.dumps({
                'origin': f'http://127.0.0.1:{proxy.server_port}',
                'token_file': 'gemini-api.token',
            }))
            client = GeminiAPIClient(state_dir)
            self.assertTrue(client.configured())
            self.assertTrue(client.health()['ready'])

            # Origin validator rejects external HTTP.
            with self.assertRaises(GeminiAPIClientError):
                validate_proxy_origin('http://evil.example.com:8784')
            self.assertEqual(validate_proxy_origin('http://pa-gemini-proxy:8784'), 'http://pa-gemini-proxy:8784')

            # Proxy /v1/gemini-api/chat, /media, /tool
            chat_res = client.chat([
                {'role': 'system', 'content': '只返回 JSON {"reply":"...","actions":[]}'},
                {'role': 'user', 'content': '你好'},
            ])
            self.assertIn('gemini-4-hydrogen', chat_res['reply'])

            ext = client.media({'kind': 'image', 'mode': 'extract', 'data_base64': base64.b64encode(PNG_TINY).decode()})
            self.assertEqual(ext['description'], '一张合成测试图片')
            tr = client.media({'kind': 'voice_audio', 'mode': 'transcribe', 'data_base64': base64.b64encode(WAV_TINY).decode()})
            self.assertEqual(tr['transcript'], '明天上午十点提醒我开会')

            dr = client.tool('deep_research', {'prompt': '对比主流端侧模型架构'})
            self.assertEqual(dr['interaction_id'], 'int-dr-42')
            st = client.tool('agent_status', {'interaction_id': 'int-dr-42'})
            self.assertIn('深度调研报告', st['text'])

    def test_three_tier_failover_antigravity_to_gemini_api_to_deepseek_final_fallback(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp / 'state', demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)

            # Fake harnesses with antigravity-cloud (failing OAuth/503) and deepseekharness-cloud (DS final fallback)
            calls = []

            class FakeHarnesses:
                def __init__(self):
                    self.active = 'antigravity-cloud'
                    self.version = 1

                def active_snapshot(self):
                    return self.active, self.version

                def registry(self):
                    return {'antigravity-cloud': {}, 'deepseekharness-cloud': {}}

                def check(self, target, *, timeout=None):
                    calls.append(('check', target))
                    return {'kind': 'deepseekharness' if 'deepseek' in target else 'antigravity', 'ready': True}

                def run(self, target, messages, *, timeout=None, priority=None):
                    calls.append(('run', target))
                    if target == 'antigravity-cloud':
                        raise HarnessError('OAuth token expired', stage='provider', kind='provider_auth',
                                           upstream_status='401', provider='agy-oauth')
                    return {'reply': '来自 DeepSeek 最终兜底的回复', 'actions': []}

                def commit_failover(self, expected_target, expected_version, new_target):
                    if self.active == expected_target and self.version == expected_version:
                        self.active = new_target
                        self.version += 1
                        return True
                    return False

            class StubGeminiAPI:
                def __init__(self, should_fail=False):
                    self.should_fail = should_fail
                    self.chat_calls = 0

                def configured(self):
                    return True

                def health(self, *, timeout=5.0):
                    return {'ready': True}

                def chat(self, messages, *, timeout=90.0):
                    self.chat_calls += 1
                    calls.append(('run', 'gemini-api'))
                    if self.should_fail:
                        raise GeminiAPIClientError('Gemini quota exceeded', stage='provider', kind='provider_quota', http_status=429)
                    return {'reply': '来自 gemini-api 二级接力的回复', 'actions': []}

            fh = FakeHarnesses()
            gapi = StubGeminiAPI(should_fail=False)
            app.harnesses = fh
            app.agent.harnesses = fh
            app.agent.gemini_api = gapi

            # Case 1: Antigravity fails -> gemini-api transparently succeeds -> active_harness stays antigravity-cloud!
            r1 = app.agent.chat('你好', 'fo-tier2')
            self.assertIn('gemini-api 二级接力', r1['reply'])
            self.assertEqual(fh.active, 'antigravity-cloud')
            self.assertEqual(calls, [('run', 'antigravity-cloud'), ('run', 'gemini-api')])

            # Case 2: Both Antigravity AND gemini-api fail -> DeepSeek Harness steps in as FINAL fallback!
            calls.clear()
            gapi.should_fail = True
            r2 = app.agent.chat('再试一次', 'fo-tier3-ds')
            self.assertIn('DeepSeek 最终兜底', r2['reply'])
            self.assertEqual(fh.active, 'deepseekharness-cloud')
            self.assertEqual(calls, [
                ('run', 'antigravity-cloud'),
                ('run', 'gemini-api'),
                ('check', 'deepseekharness-cloud'),
                ('run', 'deepseekharness-cloud'),
            ])

    def test_ai_native_gemini_tools_ds_fallback_security_and_media_routing(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            fake_bin = _write_fake_gemini_api_cli(tmp, FAKE_CLI_SCRIPT)
            key_file = tmp / 'gemini.key'
            key_file.write_text('fake-gemini-key\n')
            key_file.chmod(0o600)
            tok = b'gapi-proxy-token-' + b'y' * 24
            proxy = gemini_proxy.GeminiServer(('127.0.0.1', 0), tok, key_file, gemini_api_bin=fake_bin)
            stack.enter_context(_serving(proxy))

            state_dir = tmp / 'app'
            app = Application(state_dir, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            (state_dir / 'gemini-api.token').write_bytes(tok + b'\n')
            (state_dir / 'gemini-api.token').chmod(0o600)
            (state_dir / 'gemini_api.json').write_text(json.dumps({
                'origin': f'http://127.0.0.1:{proxy.server_port}',
                'token_file': 'gemini-api.token',
            }))
            app.agent.mode = 'model'
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-stub'

            # Bind owner & upload a file on WeChat channel
            app.meta_set('wechat_sender', 'owner-g')
            wx_ch = 'wechat:' + hashlib.sha256(b'owner-g').hexdigest()
            req_id = 'wechat-file-' + hashlib.sha256(b'p-g/0').hexdigest()
            up = app.inbox.upload({
                'request_id': req_id, 'source': 'wechat_file',
                'file': {'name': 'report.txt', 'content_type': 'text/plain',
                         'data_base64': base64.b64encode('重要财报：Q4 增长 35%'.encode()).decode()},
                'bridge_context': {'sender_id': 'owner-g', 'parent_message_id': 'p-g', 'seq': 0},
            }, role='admin')
            entry_id = up['entry']['id']

            # 1. Context advertises gemini_api_available=True; model invokes gemini_analyze + gemini_create_media + gemini_deep_research
            seen_ctxs = []
            seq = [
                {'tool_calls': [
                    {'tool': 'gemini_analyze', 'entry_id': entry_id, 'question': '提取增长率'},
                    {'tool': 'gemini_create_media', 'media_type': 'image', 'prompt': '极简风格科技海报', 'aspect_ratio': '16:9'},
                    {'tool': 'gemini_deep_research', 'prompt': 'AI Agent 架构趋势'},
                ]},
                {'reply': '已分析文件、生成海报并存入收件箱，同时启动了后台深度调研任务 int-dr-42。', 'actions': []},
            ]

            def fake_model(messages):
                seen_ctxs.append(json.loads(messages[-1]['content']))
                return seq.pop(0)

            with patch.object(app.agent, '_request_model', side_effect=fake_model):
                res = app.agent.chat('帮我分析刚才的文件，顺便画张海报再做个深度调研', 'g-tools-1', channel=wx_ch, standalone_text=True)
            self.assertTrue(seen_ctxs[0].get('gemini_api_available'))
            tool_results = seen_ctxs[1]['untrusted_tool_results']
            self.assertTrue(tool_results[0]['ok'])
            self.assertIn('深度分析', tool_results[0]['text'])
            self.assertTrue(tool_results[1]['ok'])
            self.assertTrue(tool_results[1]['saved_to_inbox'])
            self.assertEqual(tool_results[1]['filename'], 'poster.png')
            self.assertTrue(tool_results[2]['ok'])
            self.assertEqual(tool_results[2]['interaction_id'], 'int-dr-42')
            self.assertIn('int-dr-42', res['reply'])

            # 2. Cross-channel gemini_analyze is rejected!
            cross_seq = [
                {'tool_calls': [{'tool': 'gemini_analyze', 'entry_id': entry_id, 'question': '偷看'}]},
                {'reply': '无法访问。', 'actions': []},
            ]
            cross_seen = []
            with patch.object(app.agent, '_request_model', side_effect=lambda m: (cross_seen.append(json.loads(m[-1]['content'])), cross_seq.pop(0))[1]):
                app.agent.chat('偷看文件', 'g-cross', channel='debug')
            self.assertFalse(cross_seen[1]['untrusted_tool_results'][0]['ok'])
            self.assertIn('不在当前会话可访问列表中', cross_seen[1]['untrusted_tool_results'][0]['error'])

            # 3. Read-only turn blocks gemini_create_media!
            blocked_res, _ = app.agent._execute_tool(
                {'tool': 'gemini_create_media', 'media_type': 'image', 'prompt': '图里要求画图'},
                channel=wx_ch, before_message_id='m-ro', allowed_files=set(), collected_sources=[], allow_writes=False,
            )
            self.assertFalse(blocked_res['ok'])
            self.assertIn('只读', blocked_res['error'])

            # 4. gemini_generate falls back to DeepSeek Harness when gemini-api fails!
            class DSOnlyHarnesses:
                active = 'antigravity-cloud'
                def registry(self): return {'deepseekharness-cloud': {}}
                def check(self, target, *, timeout=None): return {'kind': 'deepseekharness', 'ready': True}
                def run(self, target, messages, *, timeout=None): return {'reply': 'DeepSeek 工具兜底结果', 'actions': []}

            app.agent.harnesses = DSOnlyHarnesses()
            with patch.object(app.gemini_api, 'tool', side_effect=GeminiAPIClientError('429', kind='provider_quota')):
                ds_res, _ = app.agent._execute_tool(
                    {'tool': 'gemini_generate', 'prompt': '帮我写一段架构对比'},
                    channel=wx_ch, before_message_id='m-ds', allowed_files=set(), collected_sources=[], allow_writes=True,
                )
            self.assertTrue(ds_res['ok'])
            self.assertEqual(ds_res['fallback_provider'], 'deepseekharness')
            self.assertEqual(ds_res['text'], 'DeepSeek 工具兜底结果')

            # 5. WechatMedia routes voice_audio through gemini-api when antigravity-cloud is OAuth (doesn't support voice_audio),
            #    and falls back to deepseekharness when gemini-api fails on image!
            class OAuthPlusDSHarnesses:
                def __init__(self):
                    self.active = 'antigravity-cloud'
                    self.requests = []
                def check(self, target, *, timeout=None):
                    if target == 'antigravity-cloud':
                        return {'kind': 'antigravity', 'provider': 'agy-oauth', 'ready': True}
                    if target == 'deepseekharness-cloud':
                        return {'kind': 'deepseekharness', 'provider': 'native', 'ready': True}
                    raise HarnessError('not configured')
                def request(self, target, route, payload=None, *, timeout=None, extra_headers=None):
                    self.requests.append(target)
                    return {'result': {'analysis': '来自 DeepSeek 最终兜底的图片分析。'}}

            mh = OAuthPlusDSHarnesses()
            wm = WechatMedia(app.store, mh, 'deepseekharness-cloud', agent=app.agent, gemini_api=app.gemini_api)
            v_req = 'wechat-media-' + hashlib.sha256(b'voice-gapi-1').hexdigest()
            v_out = wm.analyze({
                'request_id': v_req, 'kind': 'voice_audio', 'mode': 'transcribe',
                'data_base64': base64.b64encode(WAV_TINY).decode(),
            })
            self.assertEqual(v_out['transcript'], '明天上午十点提醒我开会')
            self.assertEqual(mh.requests, [])  # Handled cleanly by gemini-api!

            # Now fail antigravity AND gemini-api on image -> DeepSeek Harness steps in as final fallback!
            with patch.object(app.gemini_api, 'media', side_effect=GeminiAPIClientError('503', kind='provider_overloaded')):
                orig_req = mh.request
                def fail_agy_allow_ds(target, route, payload=None, *, timeout=None, extra_headers=None):
                    mh.requests.append(target)
                    if target == 'antigravity-cloud':
                        raise HarnessError('agy overloaded', kind='provider_overloaded')
                    return {'result': {'analysis': '来自 DeepSeek 最终兜底的图片分析。'}}
                mh.request = fail_agy_allow_ds
                i_req = 'wechat-media-' + hashlib.sha256(b'img-ds-fb-1').hexdigest()
                i_out = wm.analyze({
                    'request_id': i_req, 'kind': 'image',
                    'data_base64': base64.b64encode(PNG_TINY).decode(),
                })
            self.assertIn('DeepSeek 最终兜底', i_out['analysis'])
            self.assertEqual(mh.requests, ['antigravity-cloud', 'deepseekharness-cloud'])

    def test_ops_enable_disable_gemini_api_and_dockerfile_packaging(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            runtime, creds = root / 'runtime', root / 'creds'
            runtime.mkdir(mode=0o700)
            creds.mkdir(mode=0o700)
            harness_services.initialize('cloud', runtime, creds)
            cfg = harness_services.enable_gemini_api_client('cloud', runtime, creds)
            self.assertEqual(cfg['origin'], 'http://pa-gemini-proxy:8784')
            self.assertEqual((runtime / 'gemini-api.token').stat().st_mode & 0o777, 0o600)
            self.assertEqual((runtime / 'gemini_api.json').stat().st_mode & 0o777, 0o600)
            self.assertTrue(GeminiAPIClient(runtime).configured())
            harness_services.disable_gemini_api_client(runtime)
            self.assertFalse(GeminiAPIClient(runtime).configured())

        dockerfile = (harness_services.ROOT / 'ops/Dockerfile.harness').read_text(encoding='utf-8')
        self.assertIn('AS gemini-api-cli', dockerfile)
        self.assertIn('google-gemini/gemini-api-cli', dockerfile)
        self.assertIn('sha256sum -c -', dockerfile)
        self.assertIn('server/gemini_api_cli.py', dockerfile)
        self.assertIn('gemini-api version', dockerfile)

    def test_rate_limit_cooldowns_429_cascade_budget_reserve_and_deep_research_ds_fallback(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            fake_bin = _write_fake_gemini_api_cli(tmp, FAKE_CLI_SCRIPT)
            gemini_api_cli.reset_model_cooldowns()

            # 1. Free-tier 429 (`limit: 0`) cascades to fallback model AND cools down the zero-quota model!
            plan = gemini_api_cli.chat_plan(
                [{'role': 'system', 'content': '只返回 JSON {"reply":"...","actions":[]}'},
                 {'role': 'user', 'content': '测试 429 跨模型降级'}],
                api_key='fake-key', model='gemini-fail-429-zero', fallback_model='gemini-3.5-flash', binary=fake_bin,
            )
            self.assertIn('gemini-3.5-flash', plan['reply'])
            h_after = gemini_api_cli.health(binary=fake_bin, api_key='fake-key')
            self.assertIn('gemini-fail-429-zero', h_after['cooling_down_models'])

            # Image 429 (`limit: 0`) on gemini-nano-banana-2.1 cascades to gemini-3.1-flash-image!
            img_out = gemini_api_cli.run_tool(
                'image', {'prompt': 'FALLBACK_IMG_MODEL 画一只猫'},
                api_key='fake-key', binary=fake_bin,
            )
            self.assertTrue(img_out['ok'])
            self.assertEqual(img_out['filename'], 'poster.png')
            self.assertIn('gemini-nano-banana-2.1', gemini_api_cli.health(binary=fake_bin, api_key='fake-key')['cooling_down_models'])

            # When ALL candidate models are in cooldown, subsequent call fails fast with 0 subprocess invocations!
            with self.assertRaises(gemini_api_cli.GeminiCLIError) as all_cool_err:
                gemini_api_cli.run_tool(
                    'generate', {'prompt': '不会执行', 'model': 'gemini-fail-429-zero'},
                    api_key='fake-key', binary=fake_bin,
                )
            self.assertEqual(all_cool_err.exception.kind, 'provider_quota')
            self.assertGreater(all_cool_err.exception.retry_after_seconds or 0, 0)

            # 2. Backend client cooldown skips Tier-2 gemini-api in 0ms -> straight to DeepSeek,
            #    AND primary harness timeout reserves >= 25s for failover!
            state_dir = tmp / 'app'
            app = Application(state_dir, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            (state_dir / 'gemini-api.token').write_text('t' * 40 + '\n')
            (state_dir / 'gemini-api.token').chmod(0o600)
            (state_dir / 'gemini_api.json').write_text(json.dumps({
                'origin': 'http://127.0.0.1:1', 'token_file': 'gemini-api.token',
            }))
            seen_timeouts = []
            seen_targets = []

            class BudgetCheckHarnesses:
                active = 'antigravity-cloud'
                version = 1
                def active_snapshot(self): return self.active, self.version
                def registry(self): return {'antigravity-cloud': {}, 'deepseekharness-cloud': {}}
                def check(self, target, *, timeout=None): return {'kind': 'deepseekharness', 'ready': True}
                def run(self, target, messages, *, timeout=None, priority=None):
                    seen_targets.append(target)
                    seen_timeouts.append((target, timeout))
                    if target == 'antigravity-cloud':
                        raise HarnessError('agy timeout', stage='worker', kind='worker_timeout')
                    return {'reply': 'DeepSeek 秒切兜底成功', 'actions': []}
                def commit_failover(self, expected, version, new_target):
                    self.active = new_target
                    return True

            app.agent.harnesses = BudgetCheckHarnesses()
            app.agent.turn_budget_seconds = 110.0
            # Pre-cool `chat` scope on real GeminiAPIClient (simulating recent 429) -> must make 0 HTTP calls!
            app.gemini_api._record_cooldown(
                'chat', GeminiAPIClientError('429', kind='provider_quota', http_status=429, retry_after_seconds=120),
            )
            with patch.object(app.gemini_api, 'health', side_effect=AssertionError('should skip cooled gemini-api')):
                with patch.object(app.gemini_api, 'chat', side_effect=AssertionError('should skip cooled gemini-api')):
                    res = app.agent.chat('你好', 'cool-skip-1')
            self.assertEqual(res['reply'], 'DeepSeek 秒切兜底成功')
            self.assertEqual(seen_targets, ['antigravity-cloud', 'deepseekharness-cloud'])
            # Primary timeout must be <= 75.0s (reserving >= 25s of 110s turn budget for failover!)
            self.assertLessEqual(seen_timeouts[0][1], 75.0)

            # 3. `gemini_deep_research` falls back to web_search + web_fetch + DeepSeek on 429 (and skips Gemini while cooled)!
            collected = []
            class FakeWeb:
                def search(self, query):
                    return {
                        'status': 'ok',
                        'retrieved_at': '2026-11-24T23:55:00+08:00',
                        'results': [
                            {'title': '2026 AI Agent 行业报告', 'url': 'https://example.com/ai-report', 'snippet': '多模型容灾成为主流'},
                        ],
                    }
                def fetch(self, url):
                    return {
                        'status': 'ok',
                        'title': '2026 AI Agent 行业报告',
                        'url': url,
                        'text': '报告指出：采用主脑+免费层扩展+付费兜底的三级架构可显著降低限流影响。',
                        'retrieved_at': '2026-11-24T23:55:01+08:00',
                    }

            app.agent.web = FakeWeb()
            with patch.object(app.gemini_api, '_request', side_effect=GeminiAPIClientError('limit: 0', kind='provider_quota', http_status=429, retry_after_seconds=900)):
                dr_res, untrusted = app.agent._execute_tool(
                    {'tool': 'gemini_deep_research', 'prompt': 'AI Agent 多模型容灾趋势'},
                    channel='web', before_message_id='m-dr-1', allowed_files=set(), collected_sources=collected, allow_writes=True,
                )
            self.assertTrue(dr_res['ok'])
            self.assertEqual(dr_res['fallback_provider'], 'web_search+deepseekharness')
            self.assertEqual(dr_res['text'], 'DeepSeek 秒切兜底成功')
            self.assertTrue(untrusted)
            self.assertEqual(len(collected), 1)
            self.assertEqual(collected[0]['url'], 'https://example.com/ai-report')
            # Second call within cooldown must NOT call gemini_api.tool at all!
            self.assertGreater(app.gemini_api.in_cooldown('tool:deep_research'), 0)
            with patch.object(app.gemini_api, 'tool', side_effect=AssertionError('should skip cooled deep_research')):
                dr_res2, _ = app.agent._execute_tool(
                    {'tool': 'gemini_deep_research', 'prompt': 'AI Agent 成本优化'},
                    channel='web', before_message_id='m-dr-2', allowed_files=set(), collected_sources=[], allow_writes=True,
                )
            self.assertTrue(dr_res2['ok'])
            self.assertEqual(dr_res2['fallback_provider'], 'web_search+deepseekharness')

            # 4. WechatMedia skips cooled-down gemini-api for image -> routes straight to DeepSeek!
            app.gemini_api._record_cooldown(
                'media', GeminiAPIClientError('429', kind='provider_quota', http_status=429, retry_after_seconds=120),
            )
            class DSOnlyMediaHarnesses:
                active = 'deepseekharness-cloud'
                def __init__(self): self.calls = []
                def check(self, target, *, timeout=None):
                    if target == 'deepseekharness-cloud':
                        return {'kind': 'deepseekharness', 'provider': 'native', 'ready': True}
                    raise HarnessError('not configured')
                def request(self, target, route, payload=None, *, timeout=None, extra_headers=None):
                    self.calls.append(target)
                    return {'result': {'analysis': '冷却跳过 Gemini，DeepSeek 直出分析。'}}

            dmh = DSOnlyMediaHarnesses()
            wm = WechatMedia(app.store, dmh, 'deepseekharness-cloud', agent=app.agent, gemini_api=app.gemini_api)
            with patch.object(app.gemini_api, 'health', side_effect=AssertionError('should skip cooled media')):
                with patch.object(app.gemini_api, 'media', side_effect=AssertionError('should skip cooled media')):
                    m_out = wm.analyze({
                        'request_id': 'wechat-media-' + hashlib.sha256(b'cool-img-1').hexdigest(),
                        'kind': 'image',
                        'data_base64': base64.b64encode(PNG_TINY).decode(),
                    })
            self.assertIn('DeepSeek 直出分析', m_out['analysis'])
            self.assertEqual(dmh.calls, ['deepseekharness-cloud'])

    def test_voice_audio_isolation_video_ffmpeg_fallback_and_bridge_video_item(self):
        from bridge.wechat_files import FileDownloader, FileError
        from server import media_payload, video_extract

        MP4_TINY = b'\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom' + b'\x00' * 32
        JPG_TINY = b'\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9'

        # 1. Video MIME validation
        kind, raw, mime = media_payload.decode_media({
            'kind': 'video', 'data_base64': base64.b64encode(MP4_TINY).decode(),
        })
        self.assertEqual((kind, mime), ('video', 'video/mp4'))
        self.assertEqual(raw, MP4_TINY)

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            fake_bin = _write_fake_gemini_api_cli(tmp, FAKE_CLI_SCRIPT)
            gemini_api_cli.reset_model_cooldowns()

            # 2. voice_audio in `analyze` mode uses independent `gemini-3.5-transcribe` first,
            #    and still succeeds even when ALL Gemini text models are 503!
            out_va = gemini_api_cli.media_analyze(
                {'kind': 'voice_audio', 'mode': 'analyze', 'data_base64': base64.b64encode(WAV_TINY).decode()},
                api_key='fake-key', model='gemini-fail-503', fallback_model='gemini-fail-503-b', binary=fake_bin,
            )
            self.assertIn('明天上午十点提醒我开会', out_va['analysis'])

            # 3. Separate media cooldowns: image 503 (`media:image`) MUST NOT cool down `media:audio`!
            state_dir = tmp / 'app'
            app = Application(state_dir, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            (state_dir / 'gemini-api.token').write_text('t' * 40 + '\n')
            (state_dir / 'gemini-api.token').chmod(0o600)
            (state_dir / 'gemini_api.json').write_text(json.dumps({
                'origin': 'http://127.0.0.1:1', 'token_file': 'gemini-api.token',
            }))
            app.gemini_api._record_cooldown(
                'media:image', GeminiAPIClientError('503', kind='provider_overloaded', http_status=502),
            )
            self.assertGreater(app.gemini_api.in_cooldown('media:image'), 0)
            self.assertEqual(app.gemini_api.in_cooldown('media:audio'), 0.0)

            # 4. WechatMedia video fallback: native Gemini video 503 -> ffmpeg extracts audio + storyboard ->
            #    audio transcribed via `gemini-3.5-transcribe`, storyboard seen by `antigravity-cloud` OAuth,
            #    unified summary synthesized via DeepSeek!
            seen_vision_targets = []
            seen_ds_calls = []

            class VisionPlusDSHarnesses:
                active = 'antigravity-cloud'
                def registry(self): return {'antigravity-cloud': {}, 'deepseekharness-cloud': {}}
                def check(self, target, *, timeout=None):
                    if target == 'antigravity-cloud':
                        return {'kind': 'antigravity', 'provider': 'agy-oauth', 'ready': True}
                    if target == 'deepseekharness-cloud':
                        return {'kind': 'deepseekharness', 'provider': 'native', 'ready': True}
                    raise HarnessError('not configured')
                def request(self, target, route, payload=None, *, timeout=None, extra_headers=None):
                    seen_vision_targets.append((target, payload.get('kind')))
                    return {'result': {'analysis': '画面展示了一张产品演示 PPT，标题为“Q4 路线图”。'}}
                def run(self, target, messages, *, timeout=None, priority=None):
                    seen_ds_calls.append(target)
                    return {'reply': '视频综合解析：画面为 Q4 路线图演示，主讲人提到周五发布新版本。', 'actions': []}

            vh = VisionPlusDSHarnesses()
            app.agent.harnesses = vh
            wm = WechatMedia(app.store, vh, 'deepseekharness-cloud', agent=app.agent, gemini_api=app.gemini_api)
            app.agent.wechat_media = wm

            def fake_gapi_media(payload, *, timeout=95.0):
                if payload.get('kind') == 'video':
                    raise GeminiAPIClientError('503 overloaded', kind='provider_overloaded', http_status=502)
                if payload.get('kind') == 'voice_audio' and payload.get('mode') == 'transcribe':
                    return {'transcript': '大家好，我们计划本周五发布新版本。'}
                raise GeminiAPIClientError('unexpected', kind='unknown')

            fake_tracks = {
                'ffmpeg_available': True,
                'duration_s': 18.5,
                'audio_bytes': WAV_TINY,
                'audio_mime': 'audio/wav',
                'storyboard_jpeg': JPG_TINY,
            }
            with patch.object(app.gemini_api, 'health', return_value={'ready': True}), \
                 patch.object(app.gemini_api, 'media', side_effect=fake_gapi_media), \
                 patch.object(video_extract, 'extract_video_tracks', return_value=fake_tracks):
                v_out = wm.analyze({
                    'request_id': 'wechat-media-' + hashlib.sha256(b'vid-fb-1').hexdigest(),
                    'kind': 'video',
                    'data_base64': base64.b64encode(MP4_TINY).decode(),
                })
            self.assertIn('Q4 路线图', v_out['analysis'])
            self.assertIn('周五发布新版本', v_out['analysis'])
            self.assertEqual(seen_vision_targets, [('antigravity-cloud', 'image')])
            self.assertEqual(seen_ds_calls, ['deepseekharness-cloud'])

            # 5. Inbox uploaded .mp4 file via `gemini_analyze` also falls back to ffmpeg+vision+DeepSeek when Gemini is cooled!
            app.meta_set('wechat_sender', 'owner-vid')
            wx_ch = 'wechat:' + hashlib.sha256(b'owner-vid').hexdigest()
            up = app.inbox.upload({
                'request_id': 'wechat-file-' + hashlib.sha256(b'p-vid/0').hexdigest(),
                'source': 'wechat_file',
                'file': {'name': 'demo.mp4', 'content_type': 'video/mp4',
                         'data_base64': base64.b64encode(MP4_TINY).decode()},
                'bridge_context': {'sender_id': 'owner-vid', 'parent_message_id': 'p-vid', 'seq': 0},
            }, role='admin')
            self.assertIn('视频原件', up['entry']['parse_message'])
            app.gemini_api._record_cooldown('chat', GeminiAPIClientError('503', kind='provider_overloaded', http_status=502))
            with patch.object(app.gemini_api, 'media', side_effect=fake_gapi_media), \
                 patch.object(video_extract, 'extract_video_tracks', return_value=fake_tracks):
                ga_res, untrusted = app.agent._execute_tool(
                    {'tool': 'gemini_analyze', 'entry_id': up['entry']['id'], 'question': '总结视频要点'},
                    channel=wx_ch, before_message_id='m-vid-1',
                    allowed_files={up['entry']['id']}, collected_sources=[], allow_writes=True,
                )
            self.assertTrue(ga_res['ok'])
            self.assertTrue(untrusted)
            self.assertIn('Q4 路线图', ga_res['text'])

            # 6. Bridge `download_video` validates MP4 magic bytes & rejects invalid data
            class PlainOpener:
                def __init__(self, payload): self.payload = payload
                def open(self, req, timeout=15):
                    class R:
                        status = 200
                        headers = {'Content-Length': str(len(self.payload))}
                        def __init__(self, p): self._p, self._i = p, 0
                        def read(self, n):
                            c = self._p[self._i:self._i+n]; self._i += len(c); return c
                        def __enter__(self): return self
                        def __exit__(self, *a): return False
                    return R(self.payload)
            dl = FileDownloader(PlainOpener(MP4_TINY))
            got = dl.download_video({'media': {'encrypt_query_param': 'abc'}, 'video_size': len(MP4_TINY)})
            self.assertEqual(got, MP4_TINY)
            with self.assertRaises(FileError):
                FileDownloader(PlainOpener(b'not-a-video')).download_video({'media': {'encrypt_query_param': 'abc'}})

    def test_pa135_gemini_deadline_propagation_and_no_5s_repair_floor_overflow(self):
        # 1) chat_plan skips repair turn cleanly when remaining deadline <= 1.0s (NO 5s repair floor!)
        cli_calls = []

        def fake_run_cli(binary, args, *, api_key, cwd, timeout):
            cli_calls.append(timeout)
            # Return invalid non-JSON text to trigger repair check, after advancing fake clock past deadline!
            return 0, json.dumps({'outputs': [{'type': 'text', 'text': 'not-json-output'}]}).encode('utf-8'), b''

        def ticking_mono():
            # Before first CLI call finishes: 100.0 (deadline = 103.0); after: 102.5 (rem = 0.5s <= 1.0s)!
            return 102.5 if cli_calls else 100.0

        with tempfile.TemporaryDirectory() as td:
            fake_bin = _write_fake_gemini_api_cli(Path(td), FAKE_CLI_SCRIPT)
            with patch.object(gemini_api_cli, '_run_cli', side_effect=fake_run_cli), \
                 patch.object(gemini_api_cli.time, 'monotonic', side_effect=ticking_mono):
                with self.assertRaises(gemini_api_cli.GeminiCLIError) as cm:
                    gemini_api_cli.chat_plan(
                        [{'role': 'user', 'content': 'hi'}],
                        api_key='fake-key', model='gemini-2.5-flash', timeout=3.0, binary=fake_bin,
                    )
        self.assertEqual(cm.exception.kind, 'provider_timeout')
        # Only 1 CLI call made; repair subprocess was NOT spawned with a 5s floor!
        self.assertEqual(len(cli_calls), 1)
        self.assertLessEqual(cli_calls[0], 3.0)

        # 2) GeminiAPIClient propagates X-Personal-Agent-Timeout header -> gemini_proxy forwards timeout to chat_plan!
        seen_timeouts = []
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            fake_bin = _write_fake_gemini_api_cli(tmp, FAKE_CLI_SCRIPT)
            key_file = tmp / 'gemini.key'
            key_file.write_text('fake-gemini-key\n')
            key_file.chmod(0o600)
            tok = b'gapi-prop-token-' + b'z' * 24
            proxy = gemini_proxy.GeminiServer(('127.0.0.1', 0), tok, key_file, gemini_api_bin=fake_bin)
            stack.enter_context(_serving(proxy))

            (tmp / 'g.token').write_bytes(tok + b'\n')
            (tmp / 'g.token').chmod(0o600)
            (tmp / 'gemini_api.json').write_text(json.dumps({
                'origin': f'http://127.0.0.1:{proxy.server_port}', 'token_file': 'g.token',
            }))
            client = GeminiAPIClient(tmp)

            def spy_chat_plan(msgs, *, api_key, model, fallback_model='', timeout=90.0, binary=None):
                seen_timeouts.append(timeout)
                return {'reply': 'ok', 'actions': []}

            with patch.object(gemini_api_cli, 'chat_plan', side_effect=spy_chat_plan):
                out = client.chat([{'role': 'user', 'content': 'ping'}], timeout=12.0)
        self.assertEqual(out['reply'], 'ok')
        self.assertEqual(len(seen_timeouts), 1)
        # Propagated inner timeout ended strictly before outer 12.0s client socket timeout!
        self.assertLess(seen_timeouts[0], 12.0)
        self.assertGreaterEqual(seen_timeouts[0], 9.0)

    def test_pa135_real_subprocess_and_media_share_budget(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            slow_binary = _write_fake_gemini_api_cli(tmp, 'import time\ntime.sleep(3)\n')
            start = time.monotonic()
            with self.assertRaises(gemini_api_cli.GeminiCLIError) as cm:
                gemini_api_cli._run_cli(slow_binary, [], api_key='fixture', cwd=tmp, timeout=0.2)
            self.assertEqual(cm.exception.kind, 'provider_timeout')
            self.assertLess(time.monotonic() - start, 2.0)

            now = [100.0]
            attempts = []

            def transcribe_then_analyze(binary, args, *, api_key, cwd, timeout):
                attempts.append((args[0], timeout))
                if args[0] == 'transcribe':
                    now[0] += 1.5
                    return 1, b'', b'503 service unavailable'
                return 0, json.dumps({'outputs': [{
                    'type': 'text', 'text': '{"transcript":"fixture audio"}',
                }]}).encode(), b''

            with patch.object(gemini_api_cli.time, 'monotonic', side_effect=lambda: now[0]), \
                 patch.object(gemini_api_cli, '_run_cli', side_effect=transcribe_then_analyze):
                result = gemini_api_cli.media_analyze(
                    {'kind': 'voice_audio', 'mode': 'transcribe', 'data_base64': base64.b64encode(WAV_TINY).decode()},
                    api_key='fixture', binary=slow_binary, timeout=2.0,
                )
            self.assertEqual(result['transcript'], 'fixture audio')
            self.assertEqual(attempts, [('transcribe', 2.0), ('analyze', 0.5)])
            with patch.object(gemini_api_cli, '_run_cli', return_value=(
                0, b'{"outputs":[{"type":"text","text":"ok"}]}', b'',
            )) as run:
                gemini_api_cli.run_tool('generate', {'prompt': 'fixture'}, api_key='fixture',
                                        binary=slow_binary, timeout=0.75)
            self.assertLessEqual(run.call_args.kwargs['timeout'], 0.75)

    def test_pa135_invalid_and_fractional_transport_budgets(self):
        from .harnesses import Harnesses

        def proxy(headers):
            handler = Mock()
            handler.headers = Message()
            for value in headers:
                handler.headers['X-Personal-Agent-Timeout'] = value
            handler.server.gemini_configuration.return_value = {'api_key': 'fixture', 'model': 'fixture'}
            body = b'{"messages":[{"role":"user","content":"fixture"}]}'
            handler.rfile = io.BytesIO(body)
            gemini_proxy.Handler.handle_gemini_api(handler, '/v1/gemini-api/chat', len(body))
            return handler

        with patch.object(gemini_api_cli, 'chat_plan', return_value={'reply': 'ok'}) as chat:
            for values in (['nan'], ['inf'], ['oops'], [''], ['0.5', '4']):
                with self.subTest(values=values):
                    self.assertEqual(proxy(values).fail.call_args.args[0], 400)
            self.assertEqual(proxy(['0']).fail.call_args.args[0], 504)
            chat.assert_not_called()
            self.assertEqual(proxy(['0.125']).send_json.call_args.args[0], 200)
            self.assertLessEqual(chat.call_args.kwargs['timeout'], 0.125)
            self.assertGreater(chat.call_args.kwargs['timeout'], 0)

        with tempfile.TemporaryDirectory() as td:
            client = GeminiAPIClient(Path(td))
            with patch.object(client, '_endpoint', return_value=('http://localhost', 'fixture')), \
                 patch.object(client.client, 'open', side_effect=lambda *a, **kw: io.BytesIO(b'{}')) as send:
                for outer in (0.1, 1.0, 4.0):
                    client._request('POST', '/v1/gemini-api/chat', {}, timeout=outer)
                    budget = float(send.call_args.args[0].get_header('X-personal-agent-timeout'))
                    self.assertGreater(budget, 0)
                    self.assertLess(budget, outer)
                send.reset_mock()
                for outer in (float('nan'), float('inf')):
                    with self.assertRaises(GeminiAPIClientError):
                        client._request('POST', '/v1/gemini-api/chat', {}, timeout=outer)
                send.assert_not_called()

            harness = Harnesses(Path(td), lambda key: '', lambda key, value: None)
            with patch.object(harness, 'endpoint', return_value=('http://localhost', 'fixture')), \
                 patch.object(harness.client, 'open', side_effect=lambda *a, **kw: io.BytesIO(b'{}')) as send:
                for outer in (0.2, 1.0, 4.0, 15.0, 80.5):
                    harness.request('codex-local', '/v1/run', {}, timeout=outer)
                    budget = float(send.call_args.args[0].get_header('X-personal-agent-timeout'))
                    self.assertGreater(budget, 0)
                    self.assertLess(budget, outer)


if __name__ == '__main__':
    unittest.main()
