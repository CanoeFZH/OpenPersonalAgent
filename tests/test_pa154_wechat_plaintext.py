"""PA-154 offline regression suite: WeChat-native plain-text formatting, R10 security hardenings, and Bridge outbound safety."""
from __future__ import annotations

from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from bridge.wechat_bridge import Bridge, RequestError, StateStore, initial_state
from ops import feature_guard, moa_runner
from server import async_downloads, download_commands
from server.agent import SYSTEM, _LEAN_SYNTHESIS_MORE_TOOLS_NOTE, _LEAN_SYNTHESIS_SYSTEM, explicit_urls
from server.http_server import Application
from server.wechat_format import format_wechat_text, safe_text_prefix, scrub_file_links


class _FakeWeChatAPI:
    def __init__(self):
        self.sent = []

    def send(self, account, recipient, text, context, client_id):
        self.sent.append({
            'recipient': recipient,
            'text': text,
            'context': context,
            'client_id': client_id,
        })
        return {'message_id': f'wx-sent-{len(self.sent)}'}


class _FakeBackend:
    def __init__(self, *, reply='', outbox_items=None, ack_fail_once=False):
        self.reply = reply
        self.outbox_items = list(outbox_items or [])
        self.acks = []
        self.ack_fail_once = ack_fail_once
        self._failed_ack = False

    def chat(self, payload):
        return {'reply': self.reply, 'mode': 'model', 'items': [], 'replayed': False}

    def outbox(self):
        return list(self.outbox_items)

    def outbox_item(self, item_id):
        for it in self.outbox_items:
            if it['id'] == item_id:
                return {
                    'id': it['id'],
                    'active': True,
                    'authorized': True,
                    'recipient_id': it['recipient_id'],
                    'text': it['text'],
                    'attempt_id': it.get('attempt_id', ''),
                    'scheduled_for': it.get('scheduled_for', '2026-12-15T12:00:00+00:00'),
                }
        raise RequestError(404, 'not found')

    def result(self, item_id, status, reason, client_id, attempt_id=''):
        if self.ack_fail_once and not self._failed_ack:
            self._failed_ack = True
            raise RequestError('ack timeout', uncertain=True, code=504)
        self.acks.append((item_id, status, reason, attempt_id))
        return {'ok': True}


class TestPA154WeChatPlaintext(unittest.TestCase):
    def test_headings_emphasis_lists_and_blank_lines(self):
        raw = (
            '以下为你整理 **lecture-10-deep-research-agents.pdf**（主题 *Deep Research Agents*）：\n\n'
            '### 文档覆盖说明\n'
            '- **文件**：`lecture-10-deep-research-agents.pdf`（共 124 页）\n'
            '- **依据范围**：综合全册 124 页与 [第 63–78 页] 原文摘录。\n\n'
            '---\n\n'
            '## **一、全篇章节结构**\n'
            '1. **范式转移**：界定深度研究 Agent 与传统 QA 差异。\n'
            '   - 子要点：~~旧方式~~ 改为多步规划与反思\n'
            '> 关键提示：请结合实际场景评估。'
        )
        out = format_wechat_text(raw)
        self.assertIn('【文档覆盖说明】', out)
        self.assertIn('【一、全篇章节结构】', out)
        self.assertIn('· 文件：lecture-10-deep-research-agents.pdf（共 124 页）', out)
        self.assertIn('1. 范式转移：界定深度研究 Agent 与传统 QA 差异。', out)
        self.assertIn('  · 子要点：旧方式 改为多步规划与反思', out)
        self.assertIn('关键提示：请结合实际场景评估。', out)
        self.assertIn('[第 63–78 页]', out)
        for bad in ('###', '## ', '**', '`', '---', '~~'):
            self.assertNotIn(bad, out)
        self.assertNotIn('【【', out)
        self.assertNotIn('\n\n\n', out)

    def test_code_blocks_and_literal_operators(self):
        raw = (
            '表达式：2 * 3 = 6，2 ** 3 = 8，位运算 a | b，语言 C#，编号 #42，变量 foo_bar，通配 *.pdf，涨幅 -3.2%，日期 2026-12-16 ✅👨‍👩‍👧‍👦。\n\n'
            '```python\n'
            '# 计算价格\n'
            'def total(a, b):\n'
            '    return a * b ** 2 | 1\n'
            '```'
        )
        out = format_wechat_text(raw)
        for literal in ('2 * 3 = 6', '2 ** 3 = 8', 'a | b', 'C#', '#42', 'foo_bar', '*.pdf', '-3.2%', '2026-12-16', '✅👨‍👩‍👧‍👦'):
            self.assertIn(literal, out)
        self.assertIn('【代码】\n    # 计算价格\n    def total(a, b):\n        return a * b ** 2 | 1', out)
        self.assertNotIn('```', out)

    def test_table_conversion_and_escaped_pipes(self):
        dim_tbl = (
            '| 维度 | AMD | NVIDIA |\n'
            '| --- | --- | --- |\n'
            '| 生态 | **ROCm** | **CUDA** |\n'
            '| 表达式 | `a \\| b` | 成熟度高 |'
        )
        out_dim = format_wechat_text(dim_tbl)
        self.assertIn('【生态】\n· AMD：ROCm\n· NVIDIA：CUDA', out_dim)
        self.assertIn('【表达式】\n· AMD：a | b\n· NVIDIA：成熟度高', out_dim)
        self.assertNotIn('---', out_dim)

        flat_tbl = (
            '| 产品 | 价格 | 特点 |\n'
            '| --- | --- | --- |\n'
            '| A | 99 元 | 轻量 |\n'
            '| B | 129 元 | 完整 |'
        )
        out_flat = format_wechat_text(flat_tbl)
        self.assertIn('· 产品：A，价格：99 元，特点：轻量', out_flat)
        self.assertIn('· 产品：B，价格：129 元，特点：完整', out_flat)

    def test_verified_urls_citations_and_footer(self):
        raw = (
            '请参考 [官方报告](https://example.org/a_b?q=x%2By#part) 与 **https://paper.example.org/article** [S1, S2] 以及混合 [S1, 2]。\n\n'
            '来源：\n'
            '[S1] 官方报告（已读正文）\n'
            'https://example.org/a_b?q=x%2By#part\n'
            '[S2] 论文页面（已读正文）\n'
            'https://paper.example.org/article'
        )
        out = format_wechat_text(raw)
        self.assertIn('官方报告（https://example.org/a_b?q=x%2By#part）', out)
        self.assertIn('https://paper.example.org/article [S1, S2]', out)
        self.assertIn('[S1, 2]', out)
        self.assertIn('来源：\n[S1] 官方报告（已读正文）\nhttps://example.org/a_b?q=x%2By#part', out)
        self.assertEqual(format_wechat_text(out), out)

        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=True)
            self.addCleanup(app.close)
            srcs = [{'url': 'https://paper.example.org/article', 'title': 'Paper', 'kind': 'page_text', 'source_id': 'S1'}]
            rendered = app.agent._format_sources_footer(
                '结论见 **https://paper.example.org/article** [S1]',
                '帮我查这篇论文',
                srcs,
                web_attempted=True,
            )
            self.assertIn('https://paper.example.org/article', rendered)
            self.assertNotIn('未核实链接已省略', rendered)

    def test_wrapped_urls_without_footer_and_split_schemes(self):
        url = 'https://paper.example.org/article'
        for marker in ('**', '*', '`', '``'):
            for dest in (url, url + '_(v2)?q=A%2Bb#part'):
                with self.subTest(marker=marker, url=dest):
                    raw = f'详见 {marker}{dest}{marker}。'
                    self.assertEqual(format_wechat_text(raw), f'详见 {dest}。')
                    self.assertEqual(explicit_urls(f'({marker}{dest}{marker}).'), [dest])
        self.assertEqual(format_wechat_text(url + '**'), url + '**')
        self.assertEqual(format_wechat_text(url + '*'), url + '*')
        self.assertNotIn(url, explicit_urls('**' + url + '*'))
        self.assertEqual(format_wechat_text(f'**{url}**以及后续'), f'{url} 以及后续')
        self.assertEqual(format_wechat_text(f'**{url}**/phish'), f'{url} /phish')
        self.assertEqual(format_wechat_text(f'**{url}**.evil.com'), f'{url} .evil.com')
        self.assertEqual(format_wechat_text(f'[报告]({url})和[论文]({url}/v2)'),
                         f'报告（{url}）和论文（{url}/v2）')
        for fake in ('h**tt**ps', 'ht`tp`s', 'htt~~p~~s'):
            out = format_wechat_text(f'**{url}** 与 {fake}://evil.example 和 [**S9**]')
            self.assertIn(url, out)
            self.assertNotIn('https://evil.example', out)
            self.assertNotIn('[S9]', out)

    def test_position_based_anti_synthesis_cannot_borrow_genuine_sibling(self):
        # A10: Same URL or citation legitimately present elsewhere must NEVER authorize a synthesized copy.
        out_url = format_wechat_text('h**tt**ps://evil.example 与 https://evil.example')
        self.assertEqual(out_url.count('https://evil.example'), 1)
        self.assertIn('https ://evil.example', out_url)
        self.assertEqual(format_wechat_text(out_url), out_url)

        out_cite = format_wechat_text('[**S9**] 以及 [S9]')
        self.assertEqual(out_cite.count('[S9]'), 1)
        self.assertIn('S9 以及 [S9]', out_cite)
        self.assertEqual(format_wechat_text(out_cite), out_cite)

        out_mixed = format_wechat_text('[S**1**, 2]')
        self.assertNotIn('[S1, 2]', out_mixed)
        self.assertEqual(format_wechat_text(out_mixed), out_mixed)

        out_mixed_pair = format_wechat_text('[S**1**, 2] 以及 [S1, 2]')
        self.assertEqual(out_mixed_pair.count('[S1, 2]'), 1)
        self.assertEqual(format_wechat_text(out_mixed_pair), out_mixed_pair)

        # Label and cross-token boundary synthesis must also be neutralized.
        for raw, forbidden in (
            ('[h**tt**ps://evil.example](https://good.example)', 'https://evil.example'),
            ('[[**S9**]](https://good.example)', '[S9]'),
            ('`https`://evil.example', 'https://evil.example'),
            ('`https://``evil.example`', 'https://evil.example'),
            ('`[S`1]', '[S1]'),
        ):
            with self.subTest(raw=raw):
                once = format_wechat_text(raw)
                self.assertNotIn(forbidden, once)
                self.assertEqual(format_wechat_text(once), once)

    def test_nested_examples_compact_tables_and_literal_markers(self):
        url = 'https://example.org/a_b'
        table = f'|维度|代码|出处|\n|---|---|---|\n|位运算|`a | b`|{url}|'
        for raw, expected in (
            (table, '【位运算】\n· 代码：a | b\n· 出处：' + url),
            ('> ' + table.replace('\n', '\n> '), '【位运算】\n· 代码：a | b\n· 出处：' + url),
            ('````md\n```\n来源：\n[S1] 示例\n```\n````',
             '【代码】\n    ```\n    来源：\n    [S1] 示例\n    ```'),
            ('> ```py\n> # comment\n> \n> \n>     a | b\n> ```',
             '【代码】\n    # comment\n\n\n        a | b'),
            ('> ```sh\n> > literal\n> ```', '【代码】\n    > literal'),
            ('`foo` **and** `bar`', 'foo and bar'),
            ('### C# ###', '【C#】'),
            ('**### 结论**', '【结论】'),
            ('**### `C#` ###**', '【C#】'),
            ('**- 要点**', '· 要点'),
            ('**> ### 嵌套标题**', '【嵌套标题】'),
            ('记录 `**literal**` 内容', '记录 `**literal**` 内容'),
            ('`# comment`', '【代码】\n    # comment'),
            ('`**literal**`', '【代码】\n    **literal**'),
            ('-' * 4000 + ' 月报', '-' * 4000 + ' 月报'),
            ('\ue000**WF**:999\ue001', '\ue000WF:999\ue001'),
        ):
            with self.subTest(raw=raw[:50]):
                self.assertEqual(format_wechat_text(raw), expected)
                self.assertEqual(format_wechat_text(expected), expected)

    def test_extreme_budgets_keep_links_and_source_groups_whole(self):
        url = 'https://long.example/' + 'x' * 12000
        for cap in (0, 1, 9, 24, 32, 900, 4000, 6000):
            for raw in (url, '详见 ' + url, '结论\n\n来源：\n[S1] 资料\n' + url):
                with self.subTest(cap=cap, lead=raw[:8]):
                    out = format_wechat_text(raw, max_chars=cap)
                    self.assertLessEqual(len(out), cap)
                    self.assertNotIn('http', out)
                    self.assertNotIn('来源：', out)
                    self.assertNotIn('[S1]', out)
                    if cap:
                        self.assertTrue(out)
        self.assertEqual(moa_runner.sanitize_final_text('结论\n' + url), '结论')
        self.assertEqual(format_wechat_text('观点 [S12345] 其余', max_chars=8), '观点…')
        self.assertEqual(safe_text_prefix('观点 [第 12–15 页] 其余', 6), '观点')

    def test_file_links_spaces_chinese_parens_and_redaction_boundaries(self):
        raw = (
            '见 [内部附件](file:///tmp/secret.pdf) 和 FILE:///etc/passwd 与 [已脱敏] 及 （未核实链接已省略）。\n'
            '```text\nfile:///home/user/private.key\n```'
        )
        out = format_wechat_text(raw)
        self.assertIn('内部附件', out)
        self.assertNotIn('file://', out.lower())
        self.assertIn('（本地链接已省略）', out)
        self.assertIn('[已脱敏]', out)
        self.assertIn('（未核实链接已省略）', out)

        tricky_paths = (
            ('[内部附件](file:///tmp/abc(x)/private.pdf)', 'private.pdf'),
            ('[报告](file:///Users/Test User/private.pdf)', 'private.pdf'),
            ('[深层](file:///tmp/a(b(c))/private.pdf)', 'private.pdf'),
            ('file:///tmp/xxx（备份）/private.pdf', 'private.pdf'),
            ('（见 file:///tmp/xxx（备份）/private.pdf）', 'private.pdf'),
            ('`FILE:///tmp/abc(x)/private.pdf`', 'private.pdf'),
            ('`file:///Users/Test User/My Report.pdf`', 'Report.pdf'),
        )
        for sample, leak in tricky_paths:
            for fn in (format_wechat_text, moa_runner.sanitize_final_text, scrub_file_links):
                with self.subTest(sample=sample, fn=fn.__name__):
                    cleaned = fn(sample)
                    self.assertNotIn('file://', cleaned.lower())
                    self.assertNotIn(leak, cleaned)
                    self.assertNotIn('User/', cleaned)

    def test_bare_spaced_file_paths_stop_before_prose_and_remote_links(self):
        for path, tail in (
            ('file:///Users/Test User/My Report.pdf', ' 结束'),
            ('file:///Users/Test User/My Report.pdf', '，请查看'),
            ('file:///Users/Test User/My Report.pdf', ',please read'),
            ('file:///Users/Test User/My Report.pdf', '[S1] 结束'),
            ('file:///Users/Test User/My Report.pdf?download=1', ' 结束'),
            ('file:///Users/Test User/My Annual Report.pdf', ' see below'),
            ('file:///Users/John.Doe Jones/My Report.pdf', ' 结束'),
            ('file:///Users/Test User/季度 总结（终稿）.docx', '。下一段'),
            ('file:///tmp/预算 和 成本.xlsx', '，请查看'),
            ('FILE:///etc/passwd', ' 与 [已脱敏]'),
            ('file:///a.pdf', ' 结束'),
            ('file:///a.pdf', ' https://example.org/docs'),
            ('file:///a.pdf', ' /downloads'),
            ('file:///a.pdf', ' see report.pdf for details'),
        ):
            for fn in (scrub_file_links, format_wechat_text, moa_runner.sanitize_final_text):
                with self.subTest(path=path, tail=tail, fn=fn.__name__):
                    once = fn('见 ' + path + tail)
                    self.assertEqual(once, '见 （本地链接已省略）' + tail)
                    self.assertEqual(fn(once), once)
        self.assertEqual(format_wechat_text('见 **file:///tmp/My Report.pdf** 并确认'), '见 （本地链接已省略） 并确认')

    def test_local_markdown_cannot_synthesize_links_or_citations(self):
        for fn in (scrub_file_links, format_wechat_text):
            with self.subTest(fn=fn.__name__):
                raw = 'h[tt](file:///tmp/a)ps://evil.example 和 [S[1](file:///tmp/b)]'
                once = fn(raw)
                self.assertNotIn('https://', once)
                self.assertNotIn('[S1]', once)
                self.assertEqual(fn(once), once)
                self.assertEqual(fn('见 [摘要](<file:///tmp/My Report.pdf> "原文") 结束'), '见 摘要 结束')
        for fragment in ('file:///tmp/a (file:///x ', '[x](file:///tmp/a '):
            once = scrub_file_links(fragment * 2000)
            self.assertNotIn('file://', once)
            self.assertEqual(scrub_file_links(once), once)

    def test_inline_code_markers_cannot_pair_across_prose(self):
        for marker in ('*', '_', '~', '**', '__', '~~'):
            with self.subTest(marker=marker):
                text = f'见 `{marker}a` 与 `b{marker}`'
                once = format_wechat_text(text)
                self.assertEqual(once, text)
                self.assertEqual(format_wechat_text(once), once)
        self.assertEqual(format_wechat_text('见 `*.pdf`'), '见 *.pdf')
        self.assertEqual(format_wechat_text('见`*.pdf` 和 `*.txt`'), '见*.pdf 和 *.txt')
        self.assertEqual(format_wechat_text('见 `*.pdf`\n另一行 *重点*'), '见 *.pdf\n另一行 重点')
        for text in ('见 `*a` 与 `b* c`', '|甲|乙|\n|---|---|\n|`*a`|`b*`|'):
            once = format_wechat_text(text)
            self.assertIn('`*a`', once)
            self.assertEqual(format_wechat_text(once), once)

    def test_idempotence_malformed_and_randomized_combinations(self):
        samples = [
            '### 核心结论\n- **要点一**：`cmd --flag`\n\n```python\n# keep\nfor x in [1, 2]:\n    print(x * 2)\n```\n\n| 维度 | A | B |\n| --- | --- | --- |\n| 成本 | 低 | 高 |',
            '```python\ndef unclosed(x):\n    return x * 2',
            '未闭合的 **粗体 与 *斜体 和 `反引号',
            '【已有标题】\n· 已有要点\n\n【代码】\n    # already formatted\n    x = 2 ** 3',
            '**### 结论**\n记录 `**literal**` 内容\n**---**\n**- 子项**',
        ]
        rng = random.Random(154)
        pieces = [
            '### 标题', '**### 嵌套**', '- **项目**', '1. 编号', '> 引用', '---',
            '记录 `**literal**` 内容', '`cmd --flag`', '[官网](https://example.org/a)',
            'h**tt**ps://evil.example', '[**S9**]', '[S1, 2]', '2 * 3 = 6',
            '[报告](file:///Users/Test User/private.pdf)', 'file:///tmp/xxx（备份）/private.pdf',
            '```py\nx = 2 ** 3\n```',
        ]
        for _ in range(40):
            samples.append('\n'.join(rng.sample(pieces, k=5)))
        for s in samples:
            once = format_wechat_text(s)
            twice = format_wechat_text(once)
            self.assertEqual(twice, once, f'Not idempotent for: {s!r}')
        self.assertEqual(format_wechat_text('---\n###   \n```\n```'), '')

    def test_length_budget_and_complete_urls(self):
        para = '这是第一段核心结论，信息密度高。'
        url = 'https://example.org/very/long/verified/path/article-2026'
        raw = '### 结论\n' + '\n'.join([f'- 第 {i} 条：{para}' for i in range(1, 120)]) + f'\n\n来源：\n[S1] 报告（已读正文）\n{url}'
        for limit in (6000, 4000, 3200, 900):
            out = format_wechat_text(raw, max_chars=limit)
            self.assertLessEqual(len(out), limit)
            self.assertIn(url, out)

    def test_bridge_sync_async_outbox_empty_and_progress(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            st = initial_state()
            st['account'] = {
                'owner_id': 'wx-owner', 'bot_id': 'bot-1',
                'bot_token': 'tok-1', 'baseurl': 'https://ilinkai.weixin.qq.com',
            }
            st['contexts'] = {'wx-owner': {'token': 'ctx-1', 'updated_at': 1000, 'invalid': False}}
            store.save(st)
            api = _FakeWeChatAPI()
            raw_md = '### 结论\n- **重点**：查看 `/downloads` 并参考 [报告](https://example.org/r)'
            ob_item = {
                'id': 'sn-1',
                'recipient_id': 'wx-owner',
                'authorized': True,
                'text': '### 后台完成\n- 任务 **D-002** 已完成',
                'attempt_id': 'att-v1',
                'scheduled_for': '2026-12-15T12:00:00+00:00',
            }
            backend = _FakeBackend(reply=raw_md, outbox_items=[ob_item])
            br = Bridge(store, api, backend)

            # A14: Sync reply formats outbound text WITHOUT mutating record["reply"].
            rec = {'id': 'm-1', 'sender_id': 'wx-owner', 'reply': raw_md, 'client_id': 'cid-1', 'status': 'replied'}
            br.send_record(rec)
            self.assertEqual(rec['reply'], raw_md)
            self.assertEqual(len(api.sent), 1)
            self.assertIn('【结论】', api.sent[0]['text'])
            self.assertIn('· 重点：查看 /downloads 并参考 报告（https://example.org/r）', api.sent[0]['text'])
            self.assertNotIn('###', api.sent[0]['text'])
            self.assertNotIn('**', api.sent[0]['text'])

            # A15: Pure markup formatting to empty string blocks cleanly without calling WeChat API.
            empty_rec = {'id': 'm-empty', 'sender_id': 'wx-owner', 'reply': '---\n###   \n```\n```', 'client_id': 'cid-e', 'status': 'replied'}
            br.send_record(empty_rec)
            self.assertEqual(empty_rec['status'], 'blocked')
            self.assertEqual(len(api.sent), 1)

            # A14 + A17: Outbox revalidation uses latest text & attempt_id while preserving raw record['reply'].
            ob_item['text'] = '### 更新后的授权正文\n- **关键变化**'
            ob_item['attempt_id'] = 'att-v2'
            br.drain_outbox()
            self.assertEqual(len(api.sent), 2)
            self.assertIn('【更新后的授权正文】', api.sent[1]['text'])
            self.assertIn('· 关键变化', api.sent[1]['text'])
            self.assertNotIn('**', api.sent[1]['text'])
            self.assertEqual(br.state['outbox']['sn-1']['reply'], '### 更新后的授权正文\n- **关键变化**')
            self.assertEqual(backend.acks, [('sn-1', 'sent', '', 'att-v2')])

            # A14: Slow download progress bypass path also goes through formatter.
            exc = type('E', (), {'code': 'timeout', 'origin': 'upstream'})()
            att = {'downloaded_bytes': 1024, 'total_bytes': 4096}
            ok = br._maybe_send_download_progress_notice(
                {'id': 'm-2', 'sender_id': 'wx-owner'},
                att,
                '**大文件**',
                exc,
                action_text='解析',
            )
            self.assertTrue(ok)
            self.assertNotIn('**', api.sent[-1]['text'])
            self.assertIn('大文件', api.sent[-1]['text'])

    def test_outbox_ack_timeout_replays_without_resending(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp))
            st = initial_state()
            st['account'] = {
                'owner_id': 'wx-owner', 'bot_id': 'bot-1',
                'bot_token': 'tok-1', 'baseurl': 'https://ilinkai.weixin.qq.com',
            }
            st['contexts'] = {'wx-owner': {'token': 'ctx-1', 'updated_at': 1000, 'invalid': False}}
            store.save(st)
            api = _FakeWeChatAPI()
            raw_ob = '### 提醒\n- **核对进度**'
            backend = _FakeBackend(
                outbox_items=[{'id': 'sn-ack', 'recipient_id': 'wx-owner', 'authorized': True, 'text': raw_ob}],
                ack_fail_once=True,
            )
            br = Bridge(store, api, backend)
            with self.assertRaises(RequestError):
                br.drain_outbox()
            self.assertEqual(len(api.sent), 1)
            self.assertEqual(br.state['outbox']['sn-ack']['reply'], raw_ob)
            self.assertIn('【提醒】', api.sent[0]['text'])
            br.drain_outbox()
            self.assertEqual(len(api.sent), 1)
            self.assertEqual(backend.acks, [('sn-ack', 'sent', '', '')])

    def test_debug_prompts_packaging_and_isolated_stdlib_import(self):
        # A19: Prompt budgets & IM-neutral clauses preserved.
        self.assertIn('【回复排版】', SYSTEM)
        self.assertIn('第一人称“我”均指用户本人', SYSTEM)
        self.assertIn('briefing', SYSTEM)
        self.assertIn('/watch add', SYSTEM)
        self.assertLess(len(_LEAN_SYNTHESIS_SYSTEM) + len(_LEAN_SYNTHESIS_MORE_TOOLS_NOTE), 600)

        # A18: Backend API / debug preserves verified Markdown link contract.
        with tempfile.TemporaryDirectory() as tmp:
            app = Application(Path(tmp), demo=False)
            self.addCleanup(app.close)
            app.agent.mode = 'model'
            md_reply = '### 测试\n查看 [报告](https://example.org/doc) [S1]'
            srcs = [{'url': 'https://example.org/doc', 'title': '报告', 'kind': 'page_text', 'source_id': 'S1'}]
            with patch.object(app.agent, '_run_ai_loop', return_value=({'reply': md_reply, 'actions': []}, srcs, False)):
                res = app.agent.chat('查一下报告', 'dbg-fmt-1', channel='debug')
            self.assertIn('[报告](https://example.org/doc)', res['reply'])
            stored = app.store.message_result(
                app.store.db.execute("SELECT id FROM messages WHERE external_id='dbg-fmt-1'").fetchone()['id']
            )
            self.assertEqual(stored['reply'], res['reply'])

        # A20: Deploy classification & isolated stdlib-only `-I -S` import.
        deploy = feature_guard.classify_deploy_targets([
            'server/wechat_format.py', 'server/agent.py', 'server/moa_commands.py',
            'server/store_jobs.py', 'server/store_items.py', 'server/im_gateway.py',
            'bridge/wechat_bridge.py', 'ops/moa_runner.py',
        ])
        self.assertTrue(deploy['needs_app_rollout'])
        self.assertEqual(deploy['harness_services'], [])
        repo_root = str(Path(__file__).resolve().parents[1])
        proc = subprocess.run(
            [sys.executable, '-I', '-S', '-B', '-c',
             'import sys; sys.path.insert(0, sys.argv[1]); '
             'from server.wechat_format import format_wechat_text; '
             'assert format_wechat_text("### 结论\\n- **重点**") == "【结论】\\n· 重点"',
             repo_root],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_download_notices_do_not_publish_partially_clipped_urls(self):
        url = 'https://example.org/intended-reference-article'
        job = {
            'id': 'D-005', 'title': '文档',
            'created_at': '2026-12-15T12:00:00+00:00', 'deadline_at': '2026-12-15T12:20:00+00:00',
            'last_error_message': 'x' * 179 + ' ' + url,
        }
        entry = {'title': '文档', 'parse_status': 'ready', 'extracted_text': 'x' * 679 + ' ' + url}
        self.assertNotIn('https://', async_downloads.format_completion_notice(job, '', {'entry': entry}))
        self.assertNotIn('https://', async_downloads.format_failure_notice(job))
        entry['extracted_text'] = '完整引用 ' + url
        self.assertIn(url, async_downloads.format_completion_notice(job, '', {'entry': entry}))

    def test_download_and_watch_command_receipts(self):
        fake_job = {
            'id': 'D-002',
            'url': 'https://example.org/lecture-10.pdf',
            'filename': 'lecture-10.pdf',
            'created_at': '2026-12-15T12:00:00+00:00',
            'deadline_at': '2026-12-15T12:20:00+00:00',
            'window_seconds': 1200,
            'trigger_code': 'pdf_timeout',
            'trigger_origin': 'local_pdf',
            '_enqueue_state': 'queued',
        }
        queued_msg = async_downloads.format_enqueued_reply([fake_job])
        self.assertIn('D-002', queued_msg)
        self.assertIn('/downloads', queued_msg)
        self.assertIn('/downloads cancel D-002', queued_msg)
        self.assertNotIn('**', queued_msg)
        self.assertNotIn('`', queued_msg)

        dl_help = download_commands.format_help()
        self.assertIn('/downloads status <编号>', dl_help)
        self.assertNotIn('`', dl_help)

        watch_clean = format_wechat_text('请发送 `/watch add DeepSeek` 查看，或 `/watch digest`。')
        self.assertIn('/watch add DeepSeek', watch_clean)
        self.assertIn('/watch digest', watch_clean)
        self.assertNotIn('`', watch_clean)


if __name__ == '__main__':
    unittest.main()
