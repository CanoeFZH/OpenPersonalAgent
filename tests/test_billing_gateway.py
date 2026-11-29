"""Regression tests for managed multi-tenant billing & quota gateway (`PA-123`)."""
from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import stat
from subprocess import CompletedProcess
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import urlsplit

import ops.feature_guard as feature_guard
import ops.tenants as tenants
import server.billing_gateway as bg
from server.http_server import Application, Server
from server.tenant_boundary import resolve_tenant_billing_env


def _write_private(path: Path, text: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    os.chmod(path, mode)
    return path


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: dict | bytes | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=10.0)
    try:
        hdrs = dict(headers or {})
        raw: bytes | None = None
        if isinstance(body, dict):
            raw = json.dumps(body).encode('utf-8')
            hdrs.setdefault('Content-Type', 'application/json')
        elif isinstance(body, (bytes, bytearray)):
            raw = bytes(body)
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        try:
            parsed = json.loads(data.decode('utf-8')) if data else {}
        except ValueError:
            parsed = {'_raw': data.decode('utf-8', errors='replace')}
        return resp.status, parsed
    finally:
        conn.close()


class _BillingApplyDocker:
    """Minimal stateful Docker CLI double covering billing-gateway + tenant backends + Caddy."""

    def __init__(self, test: unittest.TestCase, root: Path, data_dir: Path):
        self.test = test
        self.root = root
        self.data_dir = data_dir
        self.gateway_name = 'personal-agent-https-https-gateway-1'
        self.gateway = None
        self.containers: dict[str, dict] = {}
        self.networks: dict[str, dict] = {}
        self.events: list[str] = []
        self.image_id = 'sha256:' + 'b' * 64
        self._cid_seq = 0
        self.domain = 'agent.example.org'

    def _next_cid(self, name: str) -> str:
        self._cid_seq += 1
        return hashlib.sha256(f'{name}:{self._cid_seq}'.encode('utf-8')).hexdigest()

    def _resolve_container_name(self, ref: str) -> str | None:
        if ref in self.containers:
            return ref
        for cname, rec in self.containers.items():
            if rec.get('Id') == ref:
                return cname
        return None

    def model(self) -> dict:
        path = self.root / 'generated' / 'compose.https.tenants.yaml'
        config = json.loads(path.read_text())
        config['name'] = tenants.DEFAULT_HTTPS_PROJECT
        service = config['services']['https-gateway']
        service['volumes'][0]['source'] = service['volumes'][0]['source'].replace('$$', '$')
        service['image'] = 'caddy:2.9-alpine'
        service['environment'] = {'PA_PUBLIC_DOMAIN': self.domain}
        service['ports'] = [{'target': port, 'published': str(port), 'protocol': 'tcp'} for port in (80, 443)]
        service['networks'] = dict.fromkeys(service['networks'])
        for sub in ('data', 'config'):
            service['volumes'].append({'type': 'bind', 'source': str(self.data_dir / ('caddy-' + sub)),
                                       'target': '/' + sub})
        service['volumes'].append({'type': 'bind', 'source': str(tenants.REPO_ROOT / 'ops/Caddyfile'),
                                   'target': '/etc/caddy/Caddyfile', 'read_only': True})
        return config

    def tenants_model(self, compose_path: str) -> dict:
        config = json.loads(Path(compose_path).read_text())
        for service in config.get('services', {}).values():
            for vol in service.get('volumes', ()):
                if isinstance(vol, dict) and 'source' in vol:
                    vol['source'] = vol['source'].replace('$$', '$')
        return config

    def __call__(self, cmd: list[str], **kwargs):
        args = cmd[1:]
        response = ''
        if args[:2] in (['container', 'inspect'], ['network', 'inspect']):
            kind, _, name = args
            if kind == 'container':
                cname = self._resolve_container_name(name)
                record = self.gateway if name == self.gateway_name else (self.containers.get(cname) if cname else None)
            else:
                record = self.networks.get(name)
            if record is None:
                return CompletedProcess(cmd, 1, '', f'No such {kind}: {name}')
            response = json.dumps([json.loads(json.dumps(record))])
        elif args[:2] == ['image', 'inspect']:
            response = self.image_id
        elif args[:2] == ['inspect', '--format']:
            response = 'true' if args[-1] in self.containers else 'false'
        elif args[0] == 'run':
            self.events.append('validate caddy')
        elif 'config' in args and args[-2:] == ['--format', 'json']:
            proj = args[args.index('-p') + 1] if '-p' in args else ''
            if proj == tenants.DEFAULT_TENANTS_PROJECT:
                self.events.append('config tenants')
                response = json.dumps(self.tenants_model(args[args.index('-f') + 1]))
            else:
                self.events.append('config')
                response = json.dumps(self.model())
        elif args[0] == 'compose' and 'up' in args:
            if 'https-gateway' in args:
                self.events.append('handover')
                model = self.model()
                service = model['services']['https-gateway']
                self.gateway = {
                    'Id': self._next_cid(self.gateway_name),
                    'State': {'Running': True},
                    'HostConfig': {'PortBindings': {
                        f"{p['target']}/tcp": [{'HostIp': p.get('host_ip', ''), 'HostPort': str(p['published'])}]
                        for p in service['ports']
                    }},
                    'Config': {'Cmd': service['command'], 'Image': service['image'],
                               'Labels': {'com.docker.compose.project': model['name'],
                                          'com.docker.compose.service': 'https-gateway'},
                               'Env': ['PA_PUBLIC_DOMAIN=' + service['environment']['PA_PUBLIC_DOMAIN']]},
                    'NetworkSettings': {'Networks': {n['name']: {} for n in model['networks'].values()}},
                    'Mounts': [{'Type': v['type'], 'Source': v['source'], 'Destination': v['target'],
                                'RW': not v.get('read_only', False)} for v in service['volumes']],
                }
            else:
                doc = json.loads(Path(args[args.index('-f') + 1]).read_text())
                up_idx = args.index('up')
                requested = [a for a in args[up_idx + 1:] if not a.startswith('-')]
                target_svcs = requested if requested else list(doc['services'].keys())
                if target_svcs == [tenants.BILLING_SERVICE_NAME]:
                    self.events.append('up billing')
                else:
                    self.events.append('up tenants')
                for net_key, network in doc['networks'].items():
                    nname = network['name']
                    ipam_cfg = ((network.get('ipam') or {}).get('config') or [])
                    if nname not in self.networks:
                        self.networks[nname] = {
                            'Labels': network['labels'],
                            'IPAM': {'Config': [{'Subnet': c['subnet']} for c in ipam_cfg]},
                            'Driver': network['driver'], 'EnableIPv6': network.get('enable_ipv6', False),
                            'Containers': {},
                        }
                for svc_name in target_svcs:
                    service = doc['services'][svc_name]
                    name = service['container_name']
                    role = service['labels'].get('pa.tenant_role', 'backend')
                    cid = self._next_cid(name)
                    mounts = [{
                        'Type': 'bind',
                        'RW': not v.get('read_only', False),
                        'Destination': v['target'],
                        'Source': v['source'].replace('$$', '$'),
                    } for v in service['volumes']]
                    if role == 'billing':
                        # Remove old attachments before re-attaching exact desired networks.
                        for net_rec in self.networks.values():
                            net_rec['Containers'].pop(name, None)
                        attached = {}
                        for nkey, nspec in (service.get('networks') or {}).items():
                            nname = doc['networks'][nkey]['name']
                            attached[nname] = {'Aliases': (nspec or {}).get('aliases') or [],
                                               'IPAddress': (nspec or {}).get('ipv4_address', '')}
                            self.networks[nname]['Containers'][name] = {'Name': name}
                        self.containers[name] = {
                            'Id': cid,
                            'Config': {
                                'Labels': {**service['labels'], 'com.docker.compose.project': doc['name']},
                                'User': service['user'],
                                'Image': service['image'], 'Cmd': service['command'],
                            },
                            'State': {'Running': True},
                            'HostConfig': {
                                'ReadonlyRootfs': True, 'Privileged': False,
                                'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true'],
                            },
                            'NetworkSettings': {'Networks': attached},
                            'Mounts': mounts,
                        }
                    else:
                        tid = service['labels']['pa.tenant_id']
                        nkey = service['networks'][0]
                        nname = doc['networks'][nkey]['name']
                        self.networks[nname]['Containers'][name] = {'Name': name}
                        self.containers[name] = {
                            'Id': cid,
                            'Config': {
                                'Labels': {**service['labels'], 'com.docker.compose.project': doc['name']},
                                'User': service['user'],
                                'Image': service['image'],
                            },
                            'State': {'Running': True},
                            'HostConfig': {
                                'ReadonlyRootfs': True, 'Privileged': False,
                                'CapDrop': ['ALL'], 'SecurityOpt': ['no-new-privileges:true'],
                            },
                            'NetworkSettings': {'Networks': {nname: {'Aliases': [svc_name]}}},
                            'Mounts': mounts,
                        }
        elif args[:2] == ['network', 'connect']:
            self.events.append('connect ' + args[2])
            self.gateway['NetworkSettings']['Networks'][args[2]] = {}
            self.networks[args[2]]['Containers'][args[3]] = {'Name': args[3]}
        elif args[:2] == ['network', 'disconnect']:
            self.events.append('disconnect ' + args[2])
            self.gateway['NetworkSettings']['Networks'].pop(args[2], None)
            self.networks[args[2]]['Containers'].pop(args[3], None)
        elif args[:2] == ['network', 'rm']:
            self.events.append('rm net ' + args[2])
            self.test.assertFalse(self.networks[args[2]]['Containers'])
            del self.networks[args[2]]
        elif args[:2] == ['rm', '-f']:
            cname = self._resolve_container_name(args[2]) or args[2]
            self.events.append('rm ' + cname)
            self.containers.pop(cname, None)
            for net_rec in self.networks.values():
                net_rec['Containers'].pop(cname, None)
        elif args[0] == 'exec':
            if 'caddy' in args:
                self.events.append('reload')
            elif '127.0.0.1:8790/health' in args[-1]:
                self.events.append('health billing')
            elif '127.0.0.1:8765/health' in args[-1]:
                self.events.append('health tenant')
            else:
                raise AssertionError(f'unexpected exec: {args}')
        else:
            raise AssertionError(f'unexpected docker call: {cmd}')
        return CompletedProcess(cmd, 0, response, '')


class TestBillingStoreAccountingAndConcurrency(unittest.TestCase):
    def test_budget_and_supported_request_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            bg.save_upstream_config(directory, base_url='https://model.example/v1', model='fixed', api_key='fixture-key')
            transport = mock.Mock(return_value=(200, b'{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}'))
            app = bg.BillingGatewayApp(directory, upstream_transport=transport)
            key = 'pa-vk-' + 'a' * 40
            app.store.upsert_account('friend', virtual_key=key, initial_microcredits=1_000_000, daily_token_limit=100)
            body = {'messages': [{'role': 'user', 'content': 'hi'}]}
            for extra in ({'n': 2}, {'tools': []}, {'max_tokens': True}, {'max_tokens': 1025}):
                with self.subTest(extra=extra):
                    self.assertEqual(app.handle_chat_completions(key, {**body, **extra})[0], 400)
            with self.assertRaises(bg.QuotaDeniedError):
                app.handle_chat_completions(key, body)
            transport.assert_not_called()
            self.assertEqual(app.handle_chat_completions(key, {**body, 'max_tokens': 10})[0], 200)
            self.assertEqual(json.loads(transport.call_args.args[1])['max_tokens'], 10)
            self.assertEqual(bg._extract_usage_tokens({'usage': {'prompt_tokens': True, 'completion_tokens': False}}, fallback_prompt_tokens=50), (50, 16))

    def test_exact_pricing_concurrent_overdraft_prevention_rollback_and_limits(self):
        now = [datetime(2026, 11, 29, 8, 0, 0, tzinfo=timezone.utc)]
        with tempfile.TemporaryDirectory() as tmp:
            bdir = Path(tmp) / 'billing'
            bg.save_upstream_config(
                bdir,
                base_url='https://api.deepseek.com/v1',
                model='deepseek-chat',
                api_key='fixture-master-key-do-not-expose-123456',
                currency='CNY',
                default_input_price_micro=bg.amount_to_microcredits(2.0),
                default_output_price_micro=bg.amount_to_microcredits(3.0),
            )
            self.assertEqual(stat.S_IMODE((bdir / 'upstream.json').stat().st_mode), 0o600)

            store = bg.BillingStore(bdir, clock=lambda: now[0])
            self.assertEqual(stat.S_IMODE((bdir / 'billing.sqlite3').stat().st_mode), 0o600)

            vkey = 'pa-vk-' + 'a' * 40
            # Pricing: input 1,000,000 micro/1M (1.00), output 2,000,000 micro/1M (2.00)
            # Small balance = 0.0045 (4500 microcredits). Each reservation with est_prompt=500, reserve_out=1000
            # reserves: 500*1 + 1000*2 = 2500 -> floor 2500, wait: 4500 / 2500 = ONLY 1 concurrent reservation?
            # Let's give 5200 microcredits so strictly at most 2 concurrent reservations (2*2500=5000 <= 5200 < 7500) succeed!
            acct = store.upsert_account(
                'friend',
                virtual_key=vkey,
                currency='CNY',
                input_price_per_1m_micro=1_000_000,
                output_price_per_1m_micro=2_000_000,
                rpm_limit=50,
                initial_microcredits=5_200,
                note='race test',
            )
            self.assertEqual(acct['balance_microcredits'], 5_200)

            # 10 concurrent threads race against 5200 microcredits (each reserves 2500) -> strictly 2 win, 8 get 402!
            barrier = threading.Barrier(10)
            winners: list[str] = []
            denials: list[tuple[int, str]] = []
            lock = threading.Lock()

            def _worker():
                barrier.wait()
                try:
                    rid, _ = store.reserve_for_request(
                        vkey,
                        estimated_prompt_tokens=500,
                        reserve_output_tokens=1000,
                    )
                    with lock:
                        winners.append(rid)
                except bg.QuotaDeniedError as exc:
                    with lock:
                        denials.append((exc.status, exc.code))

            threads = [threading.Thread(target=_worker) for _ in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(len(winners), 2)
            self.assertEqual(len(denials), 8)
            self.assertTrue(all(st == 402 and code == 'insufficient_quota' for st, code in denials))

            # Winner 1 fails upstream -> ZERO charge!
            store.release_reservation(winners[0])
            # Winner 2 succeeds with 1000 prompt + 500 completion tokens -> exact cost = 1000*1 + 500*2 = 2000 microcredits!
            settled = store.settle_reservation(
                winners[1],
                model='deepseek-chat',
                prompt_tokens=1000,
                completion_tokens=500,
                status_code=200,
            )
            self.assertEqual(settled['cost_microcredits'], 2_000)
            self.assertEqual(settled['balance_microcredits'], 3_200)

            # Stale reservation reaping: hold 2500, verify second 2500 denied, advance clock > 120s, now succeeds!
            stale_rid, _ = store.reserve_for_request(vkey, estimated_prompt_tokens=500, reserve_output_tokens=1000)
            with self.assertRaises(bg.QuotaDeniedError) as ctx:
                store.reserve_for_request(vkey, estimated_prompt_tokens=500, reserve_output_tokens=1000)
            self.assertEqual(ctx.exception.status, 402)
            now[0] += timedelta(seconds=130)
            fresh_rid, _ = store.reserve_for_request(vkey, estimated_prompt_tokens=500, reserve_output_tokens=1000)
            store.release_reservation(fresh_rid)
            self.assertNotEqual(stale_rid, fresh_rid)

            # Freeze / unfreeze enforcement
            store.set_status('friend', 'frozen')
            with self.assertRaises(bg.QuotaDeniedError) as ctx:
                store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (402, 'account_frozen'))
            store.set_status('friend', 'active')

            # Expiry enforcement + live extension via topup
            past_iso = (now[0] - timedelta(minutes=5)).isoformat(timespec='seconds')
            store.set_plan('friend', expires_at=past_iso)
            with self.assertRaises(bg.QuotaDeniedError) as ctx:
                store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (402, 'subscription_expired'))
            store.topup('friend', delta_microcredits=0, extend_days=7, note='续期7天')

            # Daily token limit enforcement (already used 1500 tokens today; cap at 1500 -> denied!)
            store.set_plan('friend', daily_token_limit=1500)
            with self.assertRaises(bg.QuotaDeniedError) as ctx:
                store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (402, 'daily_limit_reached'))
            store.set_plan('friend', clear_daily_limit=True)

            # RPM limit enforcement
            store.set_plan('friend', rpm_limit=1)
            r_ok, _ = store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            store.settle_reservation(r_ok, model='deepseek-chat', prompt_tokens=10, completion_tokens=10, status_code=200)
            with self.assertRaises(bg.QuotaDeniedError) as ctx:
                store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (429, 'rate_limit_exceeded'))
            store.set_plan('friend', rpm_limit=50)

            # Key rotation invalidates old virtual key immediately
            new_vkey = 'pa-vk-' + 'b' * 40
            store.rotate_virtual_key('friend', new_vkey)
            with self.assertRaises(bg.QuotaDeniedError) as ctx:
                store.reserve_for_request(vkey, estimated_prompt_tokens=10, reserve_output_tokens=10)
            self.assertEqual((ctx.exception.status, ctx.exception.code), (401, 'invalid_api_key'))

            # Usage ledger report
            report = store.usage_report('friend')
            acct_rep = report['accounts'][0]
            self.assertEqual(acct_rep['tenant_id'], 'friend')
            self.assertEqual(acct_rep['input_tokens_total'], 1010)
            self.assertEqual(acct_rep['output_tokens_total'], 510)
            self.assertGreater(len(acct_rep['recent_topups']), 0)


class TestBillingGatewayHttpAndDualChannelE2E(unittest.TestCase):
    def test_grokbot_and_wechat_managed_billing_deduct_cutoff_402_and_live_topup_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            bdir = base / 'billing'
            master_key = 'fixture-owner-deepseek-master-key-999999'
            bg.save_upstream_config(
                bdir,
                base_url='https://api.deepseek.com/v1',
                model='deepseek-chat',
                api_key=master_key,
                currency='CNY',
                default_input_price_micro=1_000_000,   # 1.00 / 1M input tokens
                default_output_price_micro=2_000_000,  # 2.00 / 1M output tokens
            )

            upstream_calls: list[dict] = []
            fail_upstream = [False]

            def _fake_upstream(url: str, payload: bytes, headers: dict[str, str], timeout: float):
                parsed = json.loads(payload.decode('utf-8'))
                upstream_calls.append({'url': url, 'headers': dict(headers), 'body': parsed})
                if fail_upstream[0]:
                    return 502, b'{"error":{"message":"upstream down"}}'
                resp = {
                    'id': 'chatcmpl-test',
                    'object': 'chat.completion',
                    'model': parsed.get('model'),
                    'choices': [{
                        'index': 0,
                        'message': {
                            'role': 'assistant',
                            'content': json.dumps({'reply': '托管计费回复：收到！', 'actions': []}, ensure_ascii=False),
                        },
                        'finish_reason': 'stop',
                    }],
                    'usage': {'prompt_tokens': 3000, 'completion_tokens': 1000, 'total_tokens': 4000},
                }
                return 200, json.dumps(resp).encode('utf-8')

            gw_app = bg.BillingGatewayApp(bdir, upstream_transport=_fake_upstream)
            # Initial balance = 10500 microcredits (0.0105 CNY):
            # - Call 1 (GrokBot): costs 3000*1 + 1000*2 = 5000 -> remaining 5500
            # - Call 2 (WeChat):  costs 5000 -> remaining 500 (< DEFAULT_MIN_RESERVE_MICRO=1000) -> Call 3 BLOCKED with 402!
            vkey = 'pa-vk-' + 'c' * 40
            gw_app.store.upsert_account(
                'friend',
                virtual_key=vkey,
                currency='CNY',
                input_price_per_1m_micro=10_000,
                output_price_per_1m_micro=4_970_000,
                rpm_limit=30,
                initial_microcredits=10_500,
                note='E2E starter',
            )
            gw_srv = bg.BillingGatewayServer(('127.0.0.1', 0), gw_app)
            gw_port = gw_srv.server_address[1]
            gw_thread = threading.Thread(target=gw_srv.serve_forever, daemon=True)
            gw_thread.start()

            # Bootstrap isolated tenant runtime dir
            troot = base / 'tenants-root'
            created = tenants.create_tenant(
                troot, 'friend',
                grants=['chat', 'memory:read'],
                image='personal-agent:local',
                offline_bootstrap=True,
            )
            rt = Path(created['runtime_dir'])
            admin_tok = (rt / 'admin.token').read_text(encoding='utf-8').strip()
            mcp_tok = (rt / 'mcp.token').read_text(encoding='utf-8').strip()
            bridge_tok = 'br-' + 'd' * 40
            _write_private(rt / 'bridge.token', bridge_tok + '\n', mode=0o600)
            bkey_path = _write_private(rt / 'billing.key', vkey + '\n', mode=0o600)

            billing_url = f'http://127.0.0.1:{gw_port}/v1'
            # Validate env resolver rejects loopback by default and accepts with allow_loopback=True
            env_billing = {
                'PA_TENANT_BILLING_URL': billing_url,
                'PA_TENANT_BILLING_MODEL': 'deepseek-chat',
                'PA_TENANT_BILLING_KEY_FILE': str(bkey_path),
            }
            with self.assertRaises(ValueError):
                resolve_tenant_billing_env(env_billing, tenant_mode=True, allow_loopback=False)
            resolved_cfg = resolve_tenant_billing_env(env_billing, tenant_mode=True, allow_loopback=True)

            app = Application(
                rt,
                demo=False,
                tenant_id='friend',
                tenant_mode=True,
                tenant_wechat_enabled=True,
                tenant_billing=resolved_cfg,
            )
            app_srv = Server(('127.0.0.1', 0), app)
            app_port = app_srv.server_address[1]
            app_thread = threading.Thread(target=app_srv.serve_forever, daemon=True)
            app_thread.start()

            try:
                # 1. Gateway health & hardening checks
                st, h = _http_json(gw_port, 'GET', '/health')
                self.assertEqual((st, h.get('ok'), h.get('service')), (200, True, 'billing-gateway'))
                st, _ = _http_json(gw_port, 'POST', '/v1/chat/completions',
                                   headers={'Authorization': f'Bearer {vkey}'},
                                   body={'model': 'spoofed', 'stream': True, 'messages': [{'role': 'user', 'content': 'hi'}]})
                self.assertEqual(st, 400)
                st, _ = _http_json(gw_port, 'POST', '/v1/chat/completions',
                                   headers={'Authorization': f'Bearer {vkey}'},
                                   body=b'x' * (bg.MAX_GATEWAY_BODY_BYTES + 10))
                self.assertEqual(st, 413)
                st, _ = _http_json(gw_port, 'GET', '/v1/models', headers={'Authorization': 'Bearer wrong-key'})
                self.assertEqual(st, 401)

                # 2. Tenant /health & /api/settings/model expose managed_billing=True and block BYOK edits
                st, th = _http_json(app_port, 'GET', '/health')
                self.assertEqual(st, 200)
                self.assertTrue(th['managed_billing'])
                self.assertTrue(th['tenant_wechat'])
                st, ms = _http_json(app_port, 'GET', '/api/settings/model', headers={'Authorization': f'Bearer {admin_tok}'})
                self.assertEqual(st, 200)
                self.assertTrue(ms['managed_billing'])
                self.assertEqual(ms['base_url'], 'managed-billing')
                self.assertNotIn(master_key, json.dumps(ms))
                self.assertNotIn('deepseek.com', json.dumps(ms))
                st, _ = _http_json(app_port, 'POST', '/api/settings/model',
                                   headers={'Authorization': f'Bearer {admin_tok}'},
                                   body={'base_url': 'https://api.openai.com/v1', 'model': 'gpt-4o-mini', 'api_key': 'fixture-byok-key-123456'})
                self.assertEqual(st, 403)

                # 3. Call 1 via GrokBot succeeds, upstream gets master_key & pinned model, balance drops 4500 -> 2500
                st, gb1 = _http_json(
                    app_port, 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': f'Bearer {mcp_tok}'},
                    body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': '你好，介绍一下你自己'}]},
                )
                self.assertEqual(st, 200, gb1)
                self.assertIn('托管计费回复', gb1['choices'][0]['message']['content'])
                self.assertEqual(len(upstream_calls), 1)
                self.assertEqual(upstream_calls[0]['headers']['Authorization'], f'Bearer {master_key}')
                self.assertEqual(upstream_calls[0]['body']['model'], 'deepseek-chat')
                self.assertEqual(gw_app.store.usage_report('friend')['accounts'][0]['balance_microcredits'], 5_500)

                # 4. Upstream 502 error charges ZERO microcredits
                fail_upstream[0] = True
                st, gb_err = _http_json(
                    app_port, 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': f'Bearer {mcp_tok}'},
                    body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': '测试故障回滚'}]},
                )
                self.assertIn(st, (502, 503), gb_err)
                self.assertEqual(gw_app.store.usage_report('friend')['accounts'][0]['balance_microcredits'], 5_500)
                fail_upstream[0] = False

                # 5. Call 2 via WeChat bridge succeeds, balance drops 5500 -> 500
                st, wx1 = _http_json(
                    app_port, 'POST', '/api/messages',
                    headers={'Authorization': f'Bearer {bridge_tok}'},
                    body={'channel': 'wechat', 'standalone_text': True, 'message_id': 'wx-msg-1', 'sender_id': 'wx-friend-001', 'text': '微信测试一下'},
                )
                self.assertEqual(st, 200, wx1)
                self.assertIn('托管计费回复', wx1['reply'])
                self.assertEqual(gw_app.store.usage_report('friend')['accounts'][0]['balance_microcredits'], 500)

                # 6. Call 3: Balance exhausted (500 < 1000 reserve floor) -> GrokBot gets HTTP 402, WeChat gets renewal notice!
                st, gb_402 = _http_json(
                    app_port, 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': f'Bearer {mcp_tok}'},
                    body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': '额度用光测试'}]},
                )
                self.assertEqual(st, 402, gb_402)
                self.assertEqual(gb_402['error']['code'], 'insufficient_quota')
                self.assertIn('余额不足', gb_402['error']['message'])

                st, wx_402 = _http_json(
                    app_port, 'POST', '/api/messages',
                    headers={'Authorization': f'Bearer {bridge_tok}'},
                    body={'channel': 'wechat', 'standalone_text': True, 'message_id': 'wx-msg-2', 'sender_id': 'wx-friend-001', 'text': '微信额度用光测试'},
                )
                self.assertEqual(st, 200, wx_402)
                self.assertIn('余额不足', wx_402['reply'])
                self.assertNotIn(master_key, wx_402['reply'])
                for reason in ('freeze', 'expired'):
                    if reason == 'freeze':
                        gw_app.store.set_status('friend', 'frozen')
                    else:
                        gw_app.store.set_status('friend', 'active')
                        gw_app.store.set_plan('friend', expires_at='2020-01-01T00:00:00Z')
                    with mock.patch.object(app.agent, 'chat') as chat, mock.patch.object(app.inbox, 'upload') as upload:
                        st, reply = _http_json(app_port, 'POST', '/api/messages', headers={'Authorization': f'Bearer {bridge_tok}'},
                                               body={'channel': 'wechat', 'standalone_text': True, 'sender_id': 'wx-friend-001',
                                                     'message_id': 'note-' + reason, 'text': '记一下：周五开会'})
                        self.assertEqual(st, 200)
                        self.assertIn('暂停' if reason == 'freeze' else '到期', reply['reply'])
                        self.assertEqual(_http_json(app_port, 'POST', '/api/inbox', headers={'Authorization': f'Bearer {bridge_tok}'}, body={})[0], 402)
                        chat.assert_not_called()
                        upload.assert_not_called()
                gw_app.store.set_plan('friend', clear_expires=True)

                # 6b. MCP paywall: BOTH chat and non-LLM tools (list_memories) return isError=True with clear Chinese message,
                # while read-only get_billing_status still lets the user check remaining balance!
                mcp_hdrs = {'Authorization': f'Bearer {mcp_tok}', 'Accept': 'application/json'}
                st, mcp_tools = _http_json(
                    app_port, 'POST', '/api/v1/mcp', headers=mcp_hdrs,
                    body={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}},
                )
                self.assertEqual(st, 200, mcp_tools)
                tool_names = [t['name'] for t in mcp_tools['result']['tools']]
                self.assertIn('get_billing_status', tool_names)

                st, mcp_chat_402 = _http_json(
                    app_port, 'POST', '/api/v1/mcp', headers=mcp_hdrs,
                    body={'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'chat', 'arguments': {'text': 'MCP 欠费测试'}}},
                )
                self.assertEqual(st, 200, mcp_chat_402)
                self.assertTrue(mcp_chat_402['result']['isError'])
                self.assertIn('余额不足', mcp_chat_402['result']['content'][0]['text'])

                st, mcp_mem_402 = _http_json(
                    app_port, 'POST', '/api/v1/mcp', headers=mcp_hdrs,
                    body={'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'list_memories', 'arguments': {}}},
                )
                self.assertEqual(st, 200, mcp_mem_402)
                self.assertTrue(mcp_mem_402['result']['isError'])
                self.assertIn('余额不足', mcp_mem_402['result']['content'][0]['text'])

                st, mcp_st = _http_json(
                    app_port, 'POST', '/api/v1/mcp', headers=mcp_hdrs,
                    body={'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {'name': 'get_billing_status', 'arguments': {}}},
                )
                self.assertEqual(st, 200, mcp_st)
                self.assertFalse(mcp_st['result']['isError'])
                st_doc = json.loads(mcp_st['result']['content'][0]['text'])
                self.assertFalse(st_doc['allowed'])
                self.assertEqual(st_doc['deny_code'], 'insufficient_quota')
                self.assertNotIn(master_key, json.dumps(st_doc))

                # 7. Live topup recovers GrokBot, WeChat AND MCP IMMEDIATELY with ZERO restart!
                gw_app.store.topup('friend', delta_microcredits=20_000, note='续费充值')
                st, gb_ok = _http_json(
                    app_port, 'POST', '/api/v1/grokbot/chat/completions',
                    headers={'Authorization': f'Bearer {mcp_tok}'},
                    body={'model': 'open-personal-agent', 'messages': [{'role': 'user', 'content': '充值后恢复测试'}]},
                )
                self.assertEqual(st, 200, gb_ok)
                self.assertIn('托管计费回复', gb_ok['choices'][0]['message']['content'])

                st, wx_ok = _http_json(
                    app_port, 'POST', '/api/messages',
                    headers={'Authorization': f'Bearer {bridge_tok}'},
                    body={'channel': 'wechat', 'standalone_text': True, 'message_id': 'wx-msg-3', 'sender_id': 'wx-friend-001', 'text': '充值后微信恢复测试'},
                )
                self.assertEqual(st, 200, wx_ok)
                self.assertIn('托管计费回复', wx_ok['reply'])

                st, mcp_mem_ok = _http_json(
                    app_port, 'POST', '/api/v1/mcp', headers=mcp_hdrs,
                    body={'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call', 'params': {'name': 'list_memories', 'arguments': {}}},
                )
                self.assertEqual(st, 200, mcp_mem_ok)
                self.assertFalse(mcp_mem_ok['result']['isError'])
            finally:
                app_srv.shutdown()
                app_srv.server_close()
                app.close()
                gw_srv.shutdown()
                gw_srv.server_close()


class TestBillingOpsLifecycleAndIsolation(unittest.TestCase):
    def test_delete_and_purge_isolate_account_generations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            owner = Path(tmp) / 'owner'
            owner.mkdir()
            def create():
                tenants.create_tenant(root, 'friend', grants=['chat'], owner_state_dir=owner, offline_bootstrap=True)
            create()
            tenants.billing_init(root, base_url='https://model.example/v1', model='fixture', api_key='fixture-key', offline=True)
            tenants.billing_enable(root, 'friend', amount=1, daily_tokens=100, days=2, owner_state_dir=owner, offline=True)
            store = bg.BillingStore(root / 'billing')
            key = (tenants.tenant_runtime_dir(root, 'friend') / 'billing.key').read_text().strip()
            tenants.delete_tenant(root, 'friend', offline=True)
            with self.assertRaises(bg.QuotaDeniedError) as denied:
                store.check_account_access(key, require_active=False)
            self.assertEqual(denied.exception.status, 401)
            tenants.purge_tenant_data(root, 'friend', confirm_tenant_id='friend', offline=True)
            self.assertEqual(store.usage_report()['accounts'], [])
            create()
            acct = tenants.billing_enable(root, 'friend', amount=0, owner_state_dir=owner, offline=True)['account']
            self.assertEqual((acct['balance_microcredits'], acct['daily_token_limit'], acct['expires_at']), (0, None, None))

    def test_ops_tenants_has_zero_server_imports_and_feature_guard_protects_billing_files(self):
        tree = ast.parse((tenants.REPO_ROOT / 'ops' / 'tenants.py').read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith(('server', 'bridge')), alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ''
                self.assertFalse(mod.startswith(('server', 'bridge')), mod)
        for protected in ('server/billing_gateway.py', 'tests/test_billing_gateway.py'):
            allowed, _ = feature_guard.is_path_allowed(protected)
            self.assertFalse(allowed, f'{protected} must be protected by feature_guard')

    def test_billing_cli_lifecycle_apply_isolation_firewall_and_clean_retirement(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            owner_dir = base / 'owner'
            owner_rt = owner_dir / 'runtime'
            owner_app = Application(owner_rt, demo=True)
            owner_app.ensure_mcp_token()
            owner_app.close()
            master_key = 'fixture-owner-master-deepseek-key-777777'
            _write_private(
                owner_rt / 'model.json',
                json.dumps({'base_url': 'https://api.deepseek.com/v1', 'model': 'deepseek-chat', 'api_key': master_key}) + '\n',
                mode=0o600,
            )
            https_env = base / 'https.env'
            _write_private(https_env, f'PA_PUBLIC_DOMAIN=agent.example.org\nPA_DATA_DIR={owner_dir}\n', mode=0o600)

            troot = base / 'tenants-root'
            tenants.create_tenant(
                troot, 'friend',
                grants=['chat'],
                image='personal-agent:local',
                owner_state_dir=owner_dir,
                offline_bootstrap=True,
            )

            # Reject non-ASCII placeholder API key in BYOK set_tenant_model
            with self.assertRaises(tenants.TenantError):
                tenants.set_tenant_model(
                    troot, 'friend',
                    base_url='https://api.deepseek.com/v1',
                    model='deepseek-chat',
                    api_key='<朋友的API_Key>',
                    restart_if_running=False,
                )

            # 1. billing_init --from-owner-model writes upstream ONLY under <tenants_root>/billing/
            init_res = tenants.billing_init(
                troot,
                from_owner_model=True,
                owner_state_dir=owner_dir,
                currency='CNY',
                input_price=2.0,
                output_price=3.0,
                image='personal-agent:local',
                offline=True,
            )
            self.assertTrue(init_res['ok'])
            self.assertTrue((troot / 'billing' / 'upstream.json').is_file())
            self.assertTrue((troot / 'billing' / 'billing.sqlite3').is_file())
            self.assertFalse((troot / 'tenants' / 'friend' / 'runtime' / 'upstream.json').exists())

            # 2. billing_enable issues unique 0600 virtual key and blocks BYOK set_tenant_model
            en_res = tenants.billing_enable(
                troot, 'friend',
                amount=5.0,
                rpm=20,
                daily_tokens=200_000,
                days=30,
                owner_state_dir=owner_dir,
                offline=True,
            )
            self.assertEqual(en_res['billing_mode'], 'managed')
            bk_path = troot / 'tenants' / 'friend' / 'runtime' / 'billing.key'
            self.assertEqual(stat.S_IMODE(bk_path.stat().st_mode), 0o600)
            vkey = bk_path.read_text(encoding='utf-8').strip()
            self.assertTrue(vkey.startswith('pa-vk-'))
            self.assertNotIn(master_key, vkey)

            with self.assertRaises(tenants.TenantError):
                tenants.set_tenant_model(
                    troot, 'friend',
                    base_url='https://api.deepseek.com/v1',
                    model='deepseek-chat',
                    api_key='fixture-byok-key-123456',
                    restart_if_running=False,
                )

            # 3. apply_tenants starts billing-gateway (Phase 0) -> tenant backend (Phase A) -> Caddy (Phase C)
            docker = _BillingApplyDocker(self, troot, owner_dir)
            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                ap1 = tenants.apply_tenants(
                    troot,
                    https_env_file=https_env,
                    owner_state_dir=owner_dir,
                    skip_admission_check=True,
                )
            self.assertEqual(ap1['managed_billing_tenants'], ['friend'])
            self.assertIn(tenants.BILLING_CONTAINER_NAME, docker.containers)
            self.assertIn(tenants.BILLING_EGRESS_NETWORK_NAME, docker.networks)
            # Phase ordering: billing BEFORE tenant backend!
            self.assertLess(docker.events.index('up billing'), docker.events.index('up tenants'))
            self.assertIn('health billing', docker.events)
            # Caddy MUST NOT connect to pa-billing-egress!
            self.assertNotIn(tenants.BILLING_EGRESS_NETWORK_NAME, docker.gateway['NetworkSettings']['Networks'])
            tenants.create_tenant(troot, 'other', grants=['chat'], owner_state_dir=owner_dir, offline_bootstrap=True)
            tenants.billing_enable(troot, 'other', amount=1, owner_state_dir=owner_dir, offline=True)
            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                def reconcile():
                    return tenants.apply_tenants(troot, https_env_file=https_env, owner_state_dir=owner_dir, skip_admission_check=True)
                with mock.patch.object(tenants, '_wait_billing_gateway_health', side_effect=tenants.TenantError('phase zero')):
                    with self.assertRaisesRegex(tenants.TenantError, 'phase zero'):
                        reconcile()
                self.assertIsNotNone(tenants.load_applied(troot)['in_progress_generation'])
                self.assertEqual(reconcile()['managed_billing_tenants'], ['friend', 'other'])
                tenants.set_tenant_status(troot, 'other', 'suspended')
                self.assertEqual(reconcile()['managed_billing_tenants'], ['friend'])
                nets = docker.containers[tenants.BILLING_CONTAINER_NAME]['NetworkSettings']['Networks']
                self.assertEqual(set(nets), {tenants.BILLING_EGRESS_NETWORK_NAME, tenants.tenant_network_name('friend')})
            # Zero master key or virtual key leaked in rendered Compose / Caddyfile / registry / applied!
            for fname in ('registry.json', 'applied.json', 'generated/compose.tenants.yaml', 'generated/Caddyfile'):
                txt = (troot / fname).read_text(encoding='utf-8')
                self.assertNotIn(master_key, txt, f'master key leaked into {fname}')
                self.assertNotIn(vkey, txt, f'virtual key leaked into {fname}')

            # 4. Live topup / plan / freeze / unfreeze / usage work without apply
            tp = tenants.billing_topup(troot, 'friend', amount=10.0, note='续费10元', offline=True)
            self.assertFalse(tp['apply_required'])
            self.assertEqual(tp['account']['balance_microcredits'], 15_000_000)
            tenants.billing_set_plan(troot, 'friend', rpm=30, offline=True)
            fr = tenants.billing_set_status(troot, 'friend', 'freeze', offline=True)
            self.assertEqual(fr['account']['status'], 'frozen')
            uf = tenants.billing_set_status(troot, 'friend', 'unfreeze', offline=True)
            self.assertEqual(uf['account']['status'], 'active')
            us = tenants.billing_usage(troot, 'friend', offline=True)
            self.assertEqual(us['accounts'][0]['rpm_limit'], 30)

            # 5. Rotate virtual key revokes old hash
            rot = tenants.billing_rotate_key(troot, 'friend', owner_state_dir=owner_dir, offline=True)
            self.assertTrue(rot['apply_required'])
            new_vkey = bk_path.read_text(encoding='utf-8').strip()
            self.assertNotEqual(new_vkey, vkey)

            # 6. Disable managed billing & apply retires pa-billing-gateway AND pa-billing-egress cleanly!
            dis = tenants.billing_disable(troot, 'friend', offline=True)
            self.assertEqual(dis['billing_mode'], 'byok')
            self.assertFalse(bk_path.exists())
            with mock.patch.object(tenants, '_run_cmd', side_effect=docker):
                ap2 = tenants.apply_tenants(
                    troot,
                    https_env_file=https_env,
                    owner_state_dir=owner_dir,
                    skip_admission_check=True,
                )
            self.assertEqual(ap2['managed_billing_tenants'], [])
            self.assertNotIn(tenants.BILLING_CONTAINER_NAME, docker.containers)
            self.assertNotIn(tenants.BILLING_EGRESS_NETWORK_NAME, docker.networks)
            self.assertIn(tenants.BILLING_CONTAINER_NAME, ap2['retired_containers'])
            self.assertIn(tenants.BILLING_EGRESS_NETWORK_NAME, ap2['retired_networks'])

            # 7. Firewall script allows bridged port 8790 while keeping RFC1918/metadata/default-DROP
            fw = tenants.render_firewall_rules()
            self.assertIn('--physdev-is-bridged -d 172.30.0.0/16 -p tcp --dport 8790 -j RETURN', fw)
            self.assertIn('-d "$blocked" -j DROP', fw)
            self.assertIn('iptables -A PA_TENANT_EGRESS -j DROP', fw)


if __name__ == '__main__':
    unittest.main()
