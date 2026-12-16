"""PA-155 offline regression suite: smart MOA auto-routing, default-off contract, and channel-scoped local context protection."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from server import memory, moa_commands
from server.agent import ZONE
from server.http_server import Application
from server.im_gateway import channel_for


class _ModelEnv:
    def __init__(self, *, now=None, tenant_mode=False, enable_auto_route=True):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cur = [now or datetime(2026, 12, 15, 20, 0, tzinfo=ZONE)]
        if tenant_mode:
            tdir = self.root / 'tenant-runtime'
            tdir.mkdir(parents=True, exist_ok=True)
            policy = {'grants': ['chat'], 'allowed_origins': [], 'allow_admin_access': False,
                      'external_model_target': 'default', 'max_concurrency': 2}
            for fname, val in (
                ('mcp_policy.json', json.dumps(policy)),
                ('bridge.token', 'fixture-ten-moa-bridge-' + 'b' * 32),
                ('mcp.token', 'fixture-ten-moa-mcp-' + 'm' * 32),
            ):
                p = tdir / fname
                p.write_text(val, encoding='ascii')
                p.chmod(0o600)
            self.app = Application(
                tdir, demo=False, now=lambda: self.cur[0],
                tenant_mode=True, tenant_id='ten-moa', tenant_wechat_enabled=True,
                allow_tenant_bootstrap=True,
            )
        else:
            self.app = Application(self.root / 'runtime', demo=False, now=lambda: self.cur[0])
        self.app.agent.mode = 'model'
        self.app.agent.base = 'http://127.0.0.1:9'
        self.app.agent.model = 'mock-model'
        self.app.agent.key = 'synthetic-key'
        self.owner_id = 'wx-owner-pa155'
        self.channel = channel_for('wechat', self.owner_id)
        if not tenant_mode:
            self.app.meta_set('wechat_sender', self.owner_id)
            self.app.store.register_im_connector('wechat', platform='wechat', display_name='WeChat')
            self.app.store.bind_im_connector_sender('wechat', self.owner_id)
            if enable_auto_route:
                self.app.store.set_moa_auto_route(True)
        self.fast_calls = []
        self.main_calls = []
        self.main_contexts = []
        self._fast_hook = None
        self._main_reply = {'reply': '本地常规回复', 'actions': []}

        def _fake_fast(req_text, *, timeout=3.6):
            self.fast_calls.append((req_text, timeout))
            if self._fast_hook is not None:
                self._fast_hook(req_text)
            return f'快速思路：{req_text[:20]}'

        def _fake_request_model(messages, *, allow_tools=True, timeout=None, **kw):
            self.main_calls.append(messages)
            for msg in messages:
                if msg.get('role') == 'user':
                    self.main_contexts.append(msg.get('content', ''))
            if callable(self._main_reply):
                return self._main_reply(messages)
            return dict(self._main_reply)

        self._p1 = patch.object(self.app.agent, '_generate_moa_fast_reply', side_effect=_fake_fast)
        self._p2 = patch.object(self.app.agent, '_request_model', side_effect=_fake_request_model)
        self._p3 = patch.object(self.app.agent, '_default_model_request', return_value={'reply': '外部回复', 'actions': []})
        self._p1.start()
        self._p2.start()
        self._p3.start()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self._p3.stop()
        self._p2.stop()
        self._p1.stop()
        self.app.close()
        self._tmp.cleanup()

    def chat(self, text, mid, *, channel=None, standalone_text=True, input_modality='text',
             standalone_voice=False, case_quote_verified=False, pending_file_import=False,
             item_id=None, allow_proactive_run=False):
        return self.app.agent.chat(
            text,
            mid,
            channel=channel or self.channel,
            item_id=item_id,
            standalone_text=standalone_text,
            input_modality=input_modality,
            standalone_voice=standalone_voice,
            case_quote_verified=case_quote_verified,
            pending_file_import=pending_file_import,
            allow_proactive_run=allow_proactive_run,
        )


class TestPA155MoaSmartRouting(unittest.TestCase):
    def test_fresh_install_defaults_auto_route_off(self):
        # B01: OpenPersonalAgent keeps moa_auto_route=False by default on fresh installs.
        with _ModelEnv(enable_auto_route=False) as env:
            self.assertFalse(env.app.store.moa_auto_route())
            res = env.chat('如何看amd的发展前景', 'default-off-1')
            self.assertNotIn('moa_job_id', res)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.main_calls), 1)

    def test_all_six_confirmed_short_positive_prompts(self):
        prompts = [
            '如何看amd的发展前景',
            '对比一下A和B',
            '帮我分析下DeepSeek最新动态',
            '怎么看美债收益率飙升',
            '为什么最近金价涨这么多',
            '给我一个一周减脂方案',
        ]
        for idx, text in enumerate(prompts):
            with self.subTest(text=text), _ModelEnv() as env:
                self.assertTrue(moa_commands.should_auto_route_moa(text), text)
                res = env.chat(text, f'pos-{idx}')
                self.assertEqual(res.get('moa_job_id'), 'M-001')
                self.assertEqual(len(env.app.store.list_moa_jobs()), 1)
                self.assertEqual(len(env.fast_calls), 1)
                self.assertEqual(len(env.main_calls), 0)
                self.assertEqual(env.app.store.get_moa_job('M-001')['trigger_source'], 'auto')

    def test_original_auto_route_contract(self):
        positives = [
            '请帮我从性能和成本角度深度对比一下 SQLite 和 PostgreSQL 的选型方案',
            '帮我做一次深度调研：2026年单机个人助手用轻量数据库有哪些优缺点',
            '帮我写一份本地部署向量检索系统的可行性方案对比，给具体建议',
            '请多维度评估一下把定时任务迁移到 systemd 和 docker 的利弊',
        ]
        for txt in positives:
            self.assertTrue(moa_commands.should_auto_route_moa(txt), txt)
        negatives = [
            '你好',
            '明天上午九点提醒我开会讨论技术方案对比',
            '上海明天天气怎么样，顺便分析一下穿什么',
            '帮我分析刚才的文件，顺便画张海报再做个深度调研',
            '帮我看看 https://example.com 的全面对比报告',
            '记住我平时喜欢简洁回答，不要写太长的深度分析',
            '/moa 深度对比 SQLite 和 PostgreSQL',
        ]
        for txt in negatives:
            self.assertFalse(moa_commands.should_auto_route_moa(txt), txt)

    def test_open_questions_and_independent_topics(self):
        for txt in (
            '为什么大模型推理越来越依赖 KV Cache 优化',
            '怎么评价国产 GPU 生态的护城河',
            '制定一个后端微服务渐进式迁移方案',
            '分析一下 AI Agent 框架的竞争格局与优缺点',
            '梳理一下高并发消息队列选型的底层原理',
        ):
            with self.subTest(txt=txt):
                self.assertTrue(moa_commands.should_auto_route_moa(txt), txt)

    def test_standalone_topic_required_and_extra_opa_negatives(self):
        # B04/B05/B06 including Codex R1 OpenPersonalAgent corpus counterexamples under model + auto=True.
        bare_prompts = [
            '分析',
            '总结一下',
            '解读他',
            '给我一些建议',
            '帮我分析一下方案',
            '这个怎么看',
            '那下一步先做什么比较好？',
            '我在对比 Ollama 和 Llama，不急，明年再定',
            '在对比 Ollama 和 Llama，不急，明年再定',
            '你好，最近在研究 DeepSeek',
            '帮我慢慢分析一下',
            '不要委派给多代理，帮我分析AMD',
            '先别查，帮我分析一下AMD的走势',
            '我一直对城市交通和轨道交通规划很感兴趣',
        ]
        with _ModelEnv() as env:
            for idx, txt in enumerate(bare_prompts):
                with self.subTest(txt=txt):
                    self.assertFalse(moa_commands.should_auto_route_moa(txt), txt)
                    res = env.chat(txt, f'bare-{idx}')
                    self.assertNotIn('moa_job_id', res)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.fast_calls), 0)
            self.assertEqual(len(env.main_calls), len(bare_prompts))

    def test_past_statements_short_references_and_opt_out(self):
        prompts = (
            '我对比了一下 A 和 B，觉得 A 更好', '我对比了一下A和B，觉得A更好',
            '我刚分析了一下 DeepSeek，挺不错的', '我刚刚比较了A与B', '我已经调研过了',
            '帮我分析一下我刚说的那段话', '帮我分析一下上面的观点', '帮我评估一下你说的建议',
            '帮我分析这段话', '请帮我分析一下', '继续深度分析一下', '帮我深度分析一下',
            '帮我分析下这两个方案', '不要用多代理，用常规模式分析一下AMD', '关闭多代理',
            '普通模式帮我分析AMD',
            '结合你对我的了解，帮我分析我的性格', '帮我评估一下我该不该买房',
            '对比一下Claude和Gemini的API价格',
            '帮我梳理下周例会重点', '分析下明天会议要点', '帮我梳理下周客户会的议程',
        )
        with _ModelEnv() as env:
            for i, prompt in enumerate(prompts):
                with self.subTest(prompt=prompt):
                    self.assertFalse(moa_commands.should_auto_route_moa(prompt))
                    self.assertNotIn('moa_job_id', env.chat(prompt, f'local-{i}'))
            self.assertNotIn('moa_job_id', env.chat('我同事说“帮我分析一下AMD”', 'quoted'))
            self.assertNotIn('moa_job_id', env.chat('分析AMD的未来走势，no web', 'offline'))
            self.assertEqual(env.fast_calls, [])
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            for i, prompt in enumerate(('帮我调研一下刚发布的GPU架构', '请帮我分析一下AMD的未来走势',
                                        '帮我分析一下下周美债走势', '帮我梳理一份年度行业分析报告')):
                self.assertIn('moa_job_id', env.chat(prompt, f'independent-{i}'))

    def test_recent_read_urls_with_verified_owner_and_pa152_deictics(self):
        # R05 + B22: _recent_channel_read_urls MUST receive verified_owner on wechat:* and im:*!
        with _ModelEnv() as env:
            store = env.app.store
            tg_ch = channel_for('telegram', 'tg-owner-1')

            def seed(channel, mid, *, read_urls=None, extra_result=None):
                raw, _ = store.ingest(channel, mid, '请读这条报道')
                store.record_message_provenance(
                    raw['id'], channel, verified_owner=True, modality='text',
                    is_standalone=True, is_synthetic=False, memory_eligible=True,
                )
                payload = {'reply': '已阅读'}
                if read_urls is not None:
                    payload['read_public_urls'] = read_urls
                if extra_result:
                    payload.update(extra_result)
                store.finish(raw['id'], payload)

            # Seed in another channel -> does NOT block WeChat!
            seed(tg_ch, 'tg-read-1', read_urls=['https://github.com/org/repo'])
            self.assertIn('moa_job_id', env.chat('请分析一下网站的盈利模式', 'wx-indep-1'))

            # Seed saved-only / search-snippet-only (NO read_public_urls) -> does NOT block follow-up!
            seed(env.channel, 'wx-snippet-only', extra_result={'search_snippets': ['https://press.example.org/a']})
            self.assertIn('moa_job_id', env.chat('帮我分析一下开源架构演进趋势', 'wx-indep-2'))

            # Seed real read URL in WeChat AND Telegram -> PA-152 deictic follow-ups stay local!
            seed(env.channel, 'wx-read-1', read_urls=['https://github.com/org/repo'])
            for idx, q in enumerate((
                '怎么看这条报道',
                '详细解读下仓库代码',
                '详细分析这份课件',
                '上面的原文最后讲了什么',
            )):
                with self.subTest(ch='wechat', q=q):
                    self.assertNotIn('moa_job_id', env.chat(q, f'wx-url-fu-{idx}'))

            # Verify Telegram channel also sees its own read URL via verified_owner=True!
            self.assertNotIn('moa_job_id', env.chat('详细解读下仓库代码', 'tg-url-fu-1', channel=tg_ch))

            # Independent topic after read URL still routes to MOA!
            self.assertIn('moa_job_id', env.chat('怎么看美债收益率飙升', 'wx-indep-3'))

    def test_image_references_old_preview_and_six_positives_after_recent_file(self):
        # B20 + B21: Neither file previews nor unrelated recent files block the 6 confirmed positives!
        with _ModelEnv() as env:
            for kind in ('image', 'file'):
                obj, _ = env.app.store.ingest(env.channel, kind, '合成材料')
                env.app.store.register_channel_object(
                    channel=env.channel, parent_message_id=kind, seq=0, kind=kind,
                    object_ref=f'entry-{kind}', message_id=obj['id'],
                    filename='old_report.pdf' if kind == 'file' else '',
                    summary={'preview': 'DeepSeek 年报及 AMD 分析'},
                )
            for i, prompt in enumerate(('帮我分析图中各指标变化趋势', '如何看待这幅图', '分析这份报告')):
                self.assertNotIn('moa_job_id', env.chat(prompt, f'prior-image-{i}'))
            self.assertEqual(env.fast_calls, [])

            # Even IMMEDIATELY after a file upload (within 30 min!), self-contained 10-char plan
            # "给我一个一周减脂方案" and other confirmed positives MUST still route to MOA!
            for i, prompt in enumerate((
                '给我一个一周减脂方案',
                '如何看amd的发展前景',
                '对比一下A和B',
                '为什么最近金价涨这么多',
            )):
                with self.subTest(prompt=prompt):
                    # Cancel prior active jobs so we stay below 5-job cap
                    for j in env.app.store.list_moa_jobs():
                        if j['status'] == 'queued':
                            env.app.store.request_cancel_moa_job(j['id'])
                    self.assertIn('moa_job_id', env.chat(prompt, f'pos-after-file-{i}'), prompt)

            # Naming the file stem still stays local!
            self.assertNotIn('moa_job_id', env.chat('帮我分析一下 old_report 的内容', 'old-name'))

    def test_chinese_filename_topic_stays_local_only_in_its_own_channel(self):
        with _ModelEnv() as env:
            obj, _ = env.app.store.ingest(env.channel, 'topic-file', '[微信文件]')
            env.app.store.register_channel_object(
                channel=env.channel, parent_message_id='topic-file', seq=0, kind='file',
                object_ref='entry-topic', message_id=obj['id'], filename='星海项目方案.pdf',
                preview='北斗项目', summary={'preview': '北斗项目'},
            )
            prompt = '帮我分析一下星海项目的核心风险'
            self.assertTrue(moa_commands.should_auto_route_moa(prompt))
            self.assertNotIn('moa_job_id', env.chat(prompt, 'topic-local'))
            self.assertEqual(env.fast_calls, [])
            self.assertEqual(len(env.main_calls), 1)
            self.assertIn('moa_job_id', env.chat('帮我分析一下北斗项目的核心风险', 'topic-unrelated'))
            self.assertIn('moa_job_id', env.chat(prompt, 'topic-other', channel=channel_for('telegram', 'tg')))

    def test_personal_visits_and_public_forecasts(self):
        with _ModelEnv() as env:
            for idx, prompt in enumerate((
                '分析一下我明天要见的客户背景', '帮我梳理一下我周五要拜访的公司',
                '帮我分析下我下周和客户面谈的策略', '分析我明早约见的供应商背景',
                '分析一下我周三约张总的沟通要点',
            )):
                with self.subTest(prompt=prompt):
                    self.assertFalse(moa_commands.should_auto_route_moa(prompt))
                    self.assertNotIn('moa_job_id', env.chat(prompt, f'visit-{idx}'))
            self.assertEqual(env.fast_calls, [])
            for idx, prompt in enumerate((
                '帮我分析一下下周美债走势', '请分析一下下周的美联储议息会议对A股的影响',
                '帮我分析一下下周纽约股市的走势',
            )):
                with self.subTest(prompt=prompt):
                    self.assertTrue(moa_commands.should_auto_route_moa(prompt))
                    self.assertIn('moa_job_id', env.chat(prompt, f'public-{idx}'))

    def test_opt_out_and_local_actions_override_analysis_intent(self):
        with _ModelEnv() as env:
            for idx, prompt in enumerate((
                '请勿使用多代理，分析下 AMD', '请不要自动委派给多代理，分析一下AMD',
                '不使用多代理，分析下AMD', '帮我分析一下AMD，明天下午三点提醒',
                '分析最新行业趋势，顺便给我设一个提醒', '请分析2026年新趋势，并记到日程里',
                '帮我分析我的体检报告', '请分析我的收入和负债',
            )):
                with self.subTest(prompt=prompt):
                    self.assertFalse(moa_commands.should_auto_route_moa(prompt))
                    self.assertNotIn('moa_job_id', env.chat(prompt, f'opt-out-{idx}'))
            self.assertEqual(env.fast_calls, [])
            self.assertEqual(env.app.store.list_moa_jobs(), [])

    def test_same_channel_upload_references_and_independent_technical_topics(self):
        with _ModelEnv() as env:
            obj, _ = env.app.store.ingest(env.channel, 'sheet', '[微信文件]')
            env.app.store.register_channel_object(
                channel=env.channel, parent_message_id='sheet', seq=0, kind='file',
                object_ref='sheet', message_id=obj['id'], filename='明细表.xlsx',
            )
            for idx, text in enumerate(('帮我分析一下刚上传的表格数据', '分析一下里面的数据趋势', '如何看待其中的结论')):
                with self.subTest(text=text):
                    self.assertNotIn('moa_job_id', env.chat(text, f'sheet-{idx}'))
            self.assertEqual(env.fast_calls, [])
            self.assertIn('moa_job_id', env.chat('请分析一下 Docker 的优缺点', 'docker'))

    def test_commands_and_watch_precedence(self):
        with _ModelEnv() as env:
            res_help = env.chat('/help', 'cmd-1')
            self.assertNotIn('moa_job_id', res_help)
            res_watch = env.chat('帮我盯着点 Stripe 最新动态', 'cmd-2', allow_proactive_run=True)
            self.assertNotIn('moa_job_id', res_watch)
            self.assertIsNotNone(env.app.store.find_watch_topic('Stripe'))
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.fast_calls), 0)

    def test_personal_operations_and_routines(self):
        cases = [
            '明天要交季度方案',
            '明天要交方案',
            '提交一条建议',
            '给你提个建议',
            '帮我规划下上午沟通节奏',
            '不用联网，按你印象说说最近大模型发展的趋势',
            '每天早上9点把 NVDA 股价和行情走势发给我',
            '帮我追踪某公司 IPO 每天九点发我',
            '北京今天冷不冷',
        ]
        with _ModelEnv() as env:
            for idx, txt in enumerate(cases):
                with self.subTest(txt=txt):
                    self.assertFalse(moa_commands.should_auto_route_moa(txt), txt)
                    res = env.chat(txt, f'pers-{idx}')
                    self.assertNotIn('moa_job_id', res)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.fast_calls), 0)
            self.assertEqual(len(env.main_calls), len(cases))

    def test_recent_file_followup_and_channel_scoped_reminders_and_items(self):
        # R07 + B23/B24/B25: Channel filter happens BEFORE LIMIT 1 (reminders) and BEFORE LIMIT 20 (items)!
        with _ModelEnv() as env:
            tg_ch = channel_for('telegram', 'tg-owner-9')
            # 1) Telegram reminder sent 10 minutes ago; WeChat reminder sent 1 minute ago (newer globally!).
            m_tg, _ = env.app.store.ingest(tg_ch, 'tg-rem-seed', '跟进季度报价')
            env.app.store.create_item(
                m_tg['id'], title='季度报价跟进',
                next_followup=(env.cur[0] - timedelta(minutes=10)).astimezone(timezone.utc).isoformat(timespec='seconds'),
            )
            env.app.store.queue_due(now=(env.cur[0] - timedelta(minutes=10)).astimezone(timezone.utc).isoformat(timespec='seconds'))
            for d in env.app.store.list_outbox('queued'):
                env.app.store.mark_delivery(d['id'], 'sent')

            m_wx, _ = env.app.store.ingest(env.channel, 'wx-rem-seed', '更新设计稿')
            env.app.store.create_item(
                m_wx['id'], title='设计稿评审',
                next_followup=(env.cur[0] - timedelta(minutes=1)).astimezone(timezone.utc).isoformat(timespec='seconds'),
            )
            env.app.store.queue_due(now=(env.cur[0] - timedelta(minutes=1)).astimezone(timezone.utc).isoformat(timespec='seconds'))
            for d in env.app.store.list_outbox('queued'):
                env.app.store.mark_delivery(d['id'], 'sent')

            # Backdate Telegram outbox updated_at to 10 min ago while WeChat outbox stays newer.
            t10 = (env.cur[0] - timedelta(minutes=10)).astimezone(timezone.utc).isoformat(timespec='seconds')
            t1 = (env.cur[0] - timedelta(minutes=1)).astimezone(timezone.utc).isoformat(timespec='seconds')
            with env.app.store.transaction():
                env.app.store.db.execute(
                    "UPDATE outbox SET updated_at=? WHERE item_id IN (SELECT id FROM items WHERE title='季度报价跟进')", (t10,)
                )
                env.app.store.db.execute(
                    "UPDATE outbox SET updated_at=? WHERE item_id IN (SELECT id FROM items WHERE title='设计稿评审')", (t1,)
                )

            # Telegram's own reminder MUST still be found despite newer WeChat reminder!
            tg_rem = env.app.store.recent_sent_reminder(within_seconds=1800, now=env.cur[0], channel=tg_ch)
            self.assertIsNotNone(tg_rem)
            self.assertEqual(tg_rem['title'], '季度报价跟进')
            reply = env.chat('先暂停，帮我分析一下延期风险', 'tg-rem-followup', channel=tg_ch)
            self.assertNotIn('moa_job_id', reply)
            recent = json.loads(env.main_contexts[-1])['recent_reminded_item']
            self.assertEqual(recent['id'], tg_rem['id'])

            # WeChat should NOT see Telegram's reminder as its own; unrelated WeChat query routes to MOA!
            self.assertIn('moa_job_id', env.chat('如何看amd的发展前景', 'wx-ind-after-tg-rem'))

            # B25: Create 25 newer open items in WeChat -> must NOT push out Telegram's active item beyond LIMIT 20!
            m_tg2, _ = env.app.store.ingest(tg_ch, 'tg-item-old', '推进星海项目')
            env.app.store.create_item(m_tg2['id'], title='星海核心架构')
            for idx in range(25):
                mw, _ = env.app.store.ingest(env.channel, f'wx-flood-{idx}', f'杂项{idx}')
                env.app.store.create_item(mw['id'], title=f'微信杂项{idx}')

            # Telegram referencing '星海核心架构' stays local!
            res_tg = env.chat('帮我分析一下星海核心架构的推进风险', 'tg-item-ref', channel=tg_ch)
            self.assertNotIn('moa_job_id', res_tg)

            # B24: After 1800s window expires, expired reminder does not block unrelated query.
            env.cur[0] = env.cur[0] + timedelta(minutes=45)
            self.assertIsNone(env.app.store.recent_sent_reminder(within_seconds=1800, now=env.cur[0], channel=tg_ch))

    def test_memory_preservation_and_personal_decision(self):
        with _ModelEnv() as env:
            m0, _ = env.app.store.ingest(env.channel, 'mem-seed', '我平时喜欢简洁回复')
            env.app.store.add_memory(m0['id'], '我平时喜欢简洁回复，预算有限', topic='preference')
            res1 = env.chat('帮我分析一下要不要换电脑？', 'sc155')
            res2 = env.chat('给我一些建议', 'sc158')
            self.assertNotIn('moa_job_id', res1)
            self.assertNotIn('moa_job_id', res2)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.main_calls), 2)
            self.assertIn('预算有限', env.main_contexts[0])
            for i, prompt in enumerate((
                '帮我挑个周末晚上请客户吃饭的餐厅方向，顺便约个周六晚8点的复盘电话',
                '帮我安排下周五的项目复盘电话',
                '帮我分析下最近客户的需求，顺便约一下明天的会议',
            )):
                self.assertFalse(moa_commands.should_auto_route_moa(prompt), prompt)
                self.assertNotIn('moa_job_id', env.chat(prompt, f'mixed-meeting-{i}'))
            self.assertEqual(env.fast_calls, [])
            self.assertIn('moa_job_id', env.chat('请分析一下下周的美联储议息会议对A股的影响', 'public-meeting'))

    def test_web_evidence_and_pricing_contract(self):
        with _ModelEnv() as env:
            for idx, q in enumerate((
                '帮我对比一下 Claude 和 Gemini 在长文本和写代码上的 API 定价差异。',
                '搜索一下今天国际金价走势',
                '最近 Gemini 有什么新版本',
            )):
                with self.subTest(q=q):
                    self.assertFalse(moa_commands.should_auto_route_moa(q), q)
                    res = env.chat(q, f'web-{idx}')
                    self.assertNotIn('moa_job_id', res)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.main_calls), 3)

    def test_demo_tenant_group_forward_voice_and_automation_isolation(self):
        prompt = '如何看amd的发展前景'
        with _ModelEnv(tenant_mode=True) as tenv:
            res_t = tenv.chat(prompt, 'ten-1', channel='debug')
            self.assertNotIn('moa_job_id', res_t)
            self.assertEqual(tenv.app.store.list_moa_jobs(), [])
            self.assertEqual(len(tenv.fast_calls), 0)

        with _ModelEnv() as env:
            for tag, kw in (
                ('forward', {'standalone_text': False}),
                ('voice', {'input_modality': 'voice', 'standalone_voice': True, 'standalone_text': False}),
                ('quote', {'case_quote_verified': True}),
                ('pending_file', {'pending_file_import': True}),
            ):
                with self.subTest(tag=tag):
                    res = env.chat(prompt, f'guard-{tag}', **kw)
                    self.assertNotIn('moa_job_id', res)

            # B16: Automation connectors (grokbot & metadata connector_kind=automation) NEVER create MOA jobs.
            env.app.im_gateway.register_connector({
                'connector_id': 'grok-auto', 'platform': 'grokbot',
                'display_name': 'GrokBot', 'capabilities': ['text'],
            })
            env.app.im_gateway.register_connector({
                'connector_id': 'custom-auto', 'platform': 'slack',
                'display_name': 'AutoBot', 'capabilities': ['text'],
                'metadata': {'connector_kind': 'automation'},
            })
            for cid in ('grok-auto', 'custom-auto'):
                r_auto = env.app.im_gateway.receive_message({
                    'connector_id': cid, 'platform': 'grokbot' if cid == 'grok-auto' else 'slack',
                    'sender_id': 'bot-sender', 'message_id': f'auto-msg-{cid}',
                    'text': prompt, 'direct_message': True,
                })
                self.assertNotIn('moa_job_id', r_auto)

            env.app.agent.mode = 'demo'
            res_demo = env.chat(prompt, 'guard-demo')
            self.assertNotIn('moa_job_id', res_demo)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.fast_calls), 0)

    def test_sensitive_prompts_never_dispatch(self):
        secrets_prompts = [
            '请深度分析 password=syntheticdummyvalue 的风险',
            '请深度分析 Authorization: Bearer syntheticdummyvalue 架构',
            '如何看 auth_token=0123456789abcdef0123456789abcdef01234567 ct0=abcdef0123456789abcdef0123456789',
        ]
        with _ModelEnv() as env:
            for idx, txt in enumerate(secrets_prompts):
                self.assertFalse(moa_commands.should_auto_route_moa(txt))
                res = env.chat(txt, f'sec-{idx}')
                self.assertNotIn('moa_job_id', res)
                self.assertEqual(moa_commands.parse_moa_command('/moa ' + txt), ('sensitive', ''))
                self.assertEqual(moa_commands.parse_moa_command('/moa @codex ' + txt), ('sensitive', ''))
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.fast_calls), 0)

    def test_quoted_credentials_and_spaced_mobile_never_reach_moa(self):
        self.assertNotIn('9', memory.redact_for_case('138 0013 8000 9')[0])
        with _ModelEnv() as env:
            for i, (text, private) in enumerate((
                ('帮我分析这条日志 {"refresh_token":"dummyExample"}', 'dummyExample'),
                ("分析一下配置 {'client_secret': 'dummyExample'}", 'dummyExample'),
                ('分析一下138 0013 8000的资费套餐', '138 0013 8000'),
            )):
                with self.subTest(i=i):
                    self.assertNotIn(private, memory.redact_for_case(text)[0])
                    self.assertFalse(moa_commands.should_auto_route_moa(text))
                    self.assertEqual(moa_commands.parse_moa_command('/moa ' + text), ('sensitive', ''))
                    for j, prefix in enumerate(('', '/moa @codex ')):
                        self.assertNotIn('moa_job_id', env.chat(prefix + text, f'private-{i}-{j}'))
            self.assertEqual(env.fast_calls, [])
            self.assertEqual(env.app.store.list_moa_jobs(), [])

    def test_toggle_and_capacity_races_during_fast_reply(self):
        # R08 + B28/B29/B30: Re-check toggles & capacity inside commit tx; auto falls back to normal Assistant!
        with _ModelEnv() as env:
            # 1) auto_route flipped OFF during fast reply -> auto falls back cleanly!
            env._fast_hook = lambda _req: env.app.store.set_moa_auto_route(False)
            res = env.chat('如何看amd的发展前景', 'toggle-auto-1')
            self.assertNotIn('moa_job_id', res)
            self.assertEqual(res['reply'], '本地常规回复')
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            self.assertEqual(len(env.main_calls), 1)

            # 2) moa_enabled flipped OFF during fast reply (auto vs explicit /moa).
            env.app.store.set_moa_auto_route(True)
            env._fast_hook = lambda _req: env.app.store.set_moa_enabled(False)
            res_auto = env.chat('对比一下A和B', 'toggle-moa-auto')
            self.assertNotIn('moa_job_id', res_auto)
            self.assertEqual(res_auto['reply'], '本地常规回复')
            self.assertEqual(env.app.store.list_moa_jobs(), [])

            env.app.store.set_moa_enabled(True)
            res_cmd = env.chat('/moa 深度分析 AMD 与 Intel', 'toggle-moa-cmd')
            self.assertNotIn('moa_job_id', res_cmd)
            self.assertIn('已关闭', res_cmd['reply'])
            self.assertEqual(env.app.store.list_moa_jobs(), [])

            # 3) Capacity hits 5 DURING fast reply -> auto falls back cleanly!
            env.app.store.set_moa_enabled(True)
            env.app.store.set_moa_auto_route(True)

            def _fill_to_5(_req):
                for i in range(5):
                    r, _ = env.app.store.ingest(env.channel, f'fill-{i}', f'fill {i}')
                    env.app.store.create_moa_job(r['id'], env.channel, f'fill {i}')

            env._fast_hook = _fill_to_5
            res_cap_race = env.chat('怎么看美债收益率飙升', 'cap-race-auto')
            self.assertNotIn('moa_job_id', res_cap_race)
            self.assertEqual(res_cap_race['reply'], '本地常规回复')
            self.assertEqual(len(env.app.store.list_moa_jobs()), 5)

            # Explicit /moa still reports explicit capacity error.
            env._fast_hook = None
            res_cap_cmd = env.chat('/moa 深度对比 A 和 B', 'cap-cmd')
            self.assertIn('上限（5 个）', res_cap_cmd['reply'])

    def test_replay_engine_freeze_and_retry_provenance_no_escalation(self):
        # B31/B33/B35: Replay idempotency, engine freeze, and low-provenance retry cannot escalate.
        with _ModelEnv() as env:
            env.app.store.set_moa_engine('codex')
            r1 = env.chat('如何看amd的发展前景', 'cap-1')
            self.assertEqual(r1['moa_job_id'], 'M-001')
            self.assertEqual(r1['moa_engine'], 'codex')
            r1_rep = env.chat('如何看amd的发展前景', 'cap-1')
            self.assertTrue(r1_rep['replayed'])
            self.assertEqual(len(env.app.store.list_moa_jobs()), 1)

            # B35: Failed turn originally ingested as non-standalone (e.g. forwarded) cannot escalate on retry!
            raw_low, _ = env.app.store.ingest(env.channel, 'low-prov-1', '对比一下A和B')
            env.app.store.record_message_provenance(
                raw_low['id'], env.channel, verified_owner=False, modality='text',
                is_standalone=False, is_synthetic=False, memory_eligible=False,
            )
            res_retry = env.chat('对比一下A和B', 'low-prov-1', standalone_text=True)
            self.assertNotIn('moa_job_id', res_retry)
            self.assertEqual(len(env.app.store.list_moa_jobs()), 1)

    def test_prior_conversation_and_case_capture_order(self):
        with _ModelEnv() as env:
            r1 = env.chat('上午要和客户开需求会，下午评审接口', 'hist-1')
            self.assertNotIn('moa_job_id', r1)
            r2 = env.chat('帮我规划下上午沟通节奏', 'hist-2')
            self.assertNotIn('moa_job_id', r2)
            self.assertEqual(env.app.store.list_moa_jobs(), [])
            hist = env.app.store.memory_history(env.channel)
            user_texts = [h['text'] for h in hist if h['role'] == 'user']
            self.assertIn('上午要和客户开需求会，下午评审接口', user_texts)
            self.assertIn('帮我规划下上午沟通节奏', user_texts)


if __name__ == '__main__':
    unittest.main()
