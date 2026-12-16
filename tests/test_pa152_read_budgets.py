"""Regression tests for PA-152: host anti-truncation reading budgets, excerpt backfill,
same-source follow-up, download integrity, and exact pre-send wire-byte protection.
"""
from __future__ import annotations

import base64
from contextlib import ExitStack
from datetime import datetime, timezone
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

import ops.tenants as tenants
import server.agent as agent_mod
from server.agent import (
    HOST_HARNESS_BODY_WORK_LIMIT_BYTES,
    HOST_TIER4_MAX_PROMPT_CHARS,
    HOST_TIER4_SINGLE_SOURCE_CAP,
    HOST_WEB_CANDIDATE_CHARS,
    HOST_WEB_SINGLE_CHARS,
    HOST_WEB_TURN_CHARS,
    MANAGED_BILLING_BODY_WORK_LIMIT_BYTES,
    MAX_DEEP_READ_SINGLE_CHARS,
    MAX_FOLLOWUP_FILE_CHARS,
    MAX_TOOL_ROUNDS,
    MAX_TOOLS_PER_ROUND,
    MAX_TURN_WEB_EVIDENCE_CHARS,
    ModelError,
    _TurnWebSources,
    select_deep_read_excerpts,
    select_file_excerpts,
)
import server.billing_gateway as bg
import server.harness_worker as harness_worker
import server.harnesses as harnesses
from server.http_server import Application, Handler
import server.inbox as inbox_mod
from server.tenant_boundary import resolve_tenant_billing_env
import server.web_access as web_access
from server.web_access import WebAccess, WebError
import server.x_public as x_public
from server.im_gateway import channel_for
from tests.test_memory_atomic_boundaries import http_socketpair_call


def _seed_archived_doc(app, *, channel, url='https://archive.example.org/docs/paper-74p.pdf'):
    """Seed a completed same-channel async download archive entry using OPA's public helpers."""
    entry = app.inbox.upload({
        'source': 'manual',
        'title': 'Archived Lecture PDF',
        'text': '归档文档正文：第七十四页结论 VERIFIED_ARCHIVED_TAIL_74。',
        'request_id': f'pa152-arch-{channel}-{abs(hash(url)) % 100000}',
    })['entry']
    src_raw, _ = app.store.ingest(channel, f'arch-src-{abs(hash(url)) % 100000}', f'下载 {url}')
    job, _ = app.downloads.enqueue(
        request_key=f'pa152-dl-{channel}-{abs(hash(url)) % 100000}',
        channel=channel,
        source_message_id=src_raw['id'],
        url=url,
        requested_url=url,
        kind='pdf',
        title='Archived Lecture PDF',
        trigger_code='remote_timeout',
        trigger_origin='remote',
        trigger_stage='body',
        trigger_message='timeout',
    )
    with app.store.transaction():
        res_mid = app.downloads._insert_synthetic_message_in_tx(
            job, '已完成下载', entry=entry, when_utc='2026-12-10T01:00:00+00:00',
        )
        app.store.db.execute(
            "UPDATE download_jobs SET status='done', entry_id=?, result_message_id=?, "
            "finished_at='2026-12-10T01:00:00+00:00' WHERE id=?",
            (entry['id'], res_mid, job['id']),
        )
    return entry['id'], job['id'], url


FIXED_NOW = datetime(2026, 12, 10, 14, 0, 0, tzinfo=timezone.utc)
WX_OWNER = 'wechat:pa152-owner'


def _build_fx_article_payload(article_blocks: list[str], *, title: str = 'Synthetic Deep Article',
                              preview_only: bool = False) -> bytes:
    """Build a realistic FxTwitter JSON payload for an X Article status."""
    if preview_only:
        article = {
            'title': title,
            'preview_text': '\n\n'.join(article_blocks)[:900],
            'content': {'blocks': []},
        }
    else:
        article = {
            'title': title,
            'preview_text': article_blocks[0][:240] if article_blocks else '',
            'content': {
                'blocks': [
                    {'type': 'unstyled', 'text': blk}
                    for blk in article_blocks
                ],
            },
        }
    doc = {
        'code': 200,
        'tweet': {
            'id': '2130198795678015606',
            'author': {'name': 'Synth Author', 'screen_name': 'synthauthor'},
            'created_at': 'Thu Dec 10 01:00:00 +0000 2026',
            'text': 'https://t.co/syntharticle',
            'article': article,
            'likes': 123,
            'retweets': 45,
            'replies': 12,
        },
    }
    return json.dumps(doc, ensure_ascii=False).encode('utf-8')


def _build_lecture_html(num_sections: int, chars_per_section: int,
                        special_markers: dict[int, str]) -> bytes:
    """Synthesize a multi-section public HTML lecture page."""
    parts = ['<!doctype html><html><head><meta charset="utf-8"><title>Synthetic RLHF Lecture</title></head><body><main><article>']
    for sec in range(1, num_sections + 1):
        marker = special_markers.get(sec, '')
        body = f'Section {sec} overview discussing policy optimization and reward modeling. '
        repeat = max(1, (chars_per_section - len(marker)) // len(body))
        para = (body * repeat)
        if marker:
            para = f'{marker} {para}'
        parts.append(f'<h2>Chapter {sec}</h2><p>{para}</p>')
    parts.append('</article></main></body></html>')
    return '\n'.join(parts).encode('utf-8')


class _FakeRawSocket:
    """In-memory raw HTTP stream for real http.client.HTTPResponse parsing (zero network)."""

    def __init__(self, raw_wire: bytes):
        self._buf = io.BytesIO(raw_wire)

    def makefile(self, mode='rb', buffering=-1):
        return self._buf

    def settimeout(self, timeout):
        pass

    def close(self):
        pass


def _run_wire(url: str, wire_response: bytes, *, pdf_max_bytes: int | None = None, status_override=None):
    resp = http.client.HTTPResponse(_FakeRawSocket(wire_response), method='GET')
    resp.begin()
    if status_override is not None:
        resp.status = status_override

    class _FakeConn:
        def __init__(self, *a, **kw):
            self.sock = None
        def request(self, *a, **kw):
            pass
        def getresponse(self):
            return resp
        def close(self):
            pass

    cap = web_access.MAX_WECHAT_HTML_BYTES if web_access._is_wechat_article_url(url) else web_access.MAX_BYTES
    with mock.patch.object(web_access, 'open_socket', return_value=_FakeRawSocket(b'')), \
         mock.patch.object(web_access.http.client, 'HTTPConnection', _FakeConn), \
         mock.patch.object(web_access.ssl, 'create_default_context') as ssl_ctx:
        ssl_ctx.return_value.wrap_socket.side_effect = lambda s, **kw: s
        return web_access.transport(url, '93.184.216.34', 5.0, cap, pdf_max_bytes=pdf_max_bytes)


class _WireCapturingServer:
    """Local loopback HTTP stub recording exact wire Content-Length and parsed JSON bodies."""

    def __init__(self, responder):
        self.records: list[dict] = []
        self._responder = responder
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == '/health':
                    out = json.dumps({'ready': True}).encode('utf-8')
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    return
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()

            def do_POST(self):
                cl = int(self.headers.get('Content-Length') or '0')
                raw = self.rfile.read(cl) if cl > 0 else b''
                parsed = json.loads(raw.decode('utf-8')) if raw else {}
                rec = {
                    'path': self.path,
                    'content_length': cl,
                    'wire_bytes': len(raw),
                    'headers': {k.lower(): v for k, v in self.headers.items()},
                    'body': parsed,
                }
                outer.records.append(rec)
                status, resp_obj = outer._responder(rec)
                out = json.dumps(resp_obj, ensure_ascii=False).encode('utf-8')
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self._srv = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()

    @property
    def origin(self) -> str:
        return f'http://127.0.0.1:{self.port}'

    def close(self):
        self._srv.shutdown()
        self._srv.server_close()


class TestPA152HostReadBudgetsAndTransport(unittest.TestCase):
    """PA-152 full 8-group acceptance matrix (A through H)."""

    # ------------------------------------------------------------------
    # Group A: 14,800-char public X Article verbatim + preview-only + private X merge
    # ------------------------------------------------------------------
    def test_a_public_x_article_14800_verbatim_and_preview_only_flag(self):
        # Construct realistic ~14,800-char multi-block X Article with head, mid, tail markers.
        blocks = ['XART_HEAD_001 Opening thesis on agentic engineering workflows and reliability.']
        filler_unit = 'Detailed architectural note on context management, prompt boundaries, and verification. '
        for i in range(1, 41):
            if i == 20:
                blocks.append('XART_MID_7400 Mid-article finding: structured evidence beats blind prefix slicing. ' + filler_unit * 4)
            else:
                blocks.append(f'Section {i}: ' + filler_unit * 4)
        blocks.append('XART_TAIL_14800 Closing takeaway: verify wire payload budgets before sending to workers.')
        fx_body = _build_fx_article_payload(blocks)
        x_url = 'https://x.com/synthauthor/status/2130198795678015606'

        # First run real x_public directly with host candidate cap to get the canonical full normalized text.
        direct_pub = x_public.fetch_public_x_status(
            lambda url, dl: (url, 'application/json', fx_body),
            x_url,
            deadline=9999999999.0,
            max_text=HOST_WEB_CANDIDATE_CHARS,
        )
        self.assertEqual(direct_pub['status'], 'ok')
        self.assertFalse(direct_pub['truncated'])
        self.assertGreaterEqual(len(direct_pub['text']), 14500)
        self.assertIn('XART_HEAD_001', direct_pub['text'])
        self.assertIn('XART_MID_7400', direct_pub['text'])
        self.assertIn('XART_TAIL_14800', direct_pub['text'])
        expected_full_text = direct_pub['text']

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-pa152'
            app.agent.mode = 'model'

            fetch_calls = []

            def fake_x_requester(url, address, timeout, max_bytes, **kw):
                fetch_calls.append(url)
                return {'status': 200, 'headers': {'content-type': 'application/json'}, 'body': fx_body}

            web = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=fake_x_requester)
            app.agent.web = web

            seen_messages = []

            def stub_model(messages, **kw):
                seen_messages.append(messages)
                user_doc = json.loads(messages[-1]['content'])
                page_txt = user_doc['untrusted_tool_results'][0]['page']['text']
                found = re.findall(r'XART_(?:HEAD|MID|TAIL)_\d+', page_txt)
                return {'reply': f'提取到标记：{", ".join(found)} [S1]。', 'actions': []}

            recorded_metas = []
            orig_record_meta = app.agent._record_web_summary
            app.agent._record_web_summary = lambda m: (recorded_metas.append(dict(m or {})) or orig_record_meta(m))

            with mock.patch.object(app.agent, '_request_model', side_effect=stub_model):
                res = app.agent.chat(
                    f'帮我详细解读这篇长文 {x_url}',
                    'pa152-a-1',
                    channel=WX_OWNER,
                    standalone_text=True,
                )

            # Exactly 1 network fetch to FxTwitter API, verbatim full normalized Article delivered!
            self.assertEqual(len(fetch_calls), 1)
            self.assertEqual(len(seen_messages), 1)
            r1_doc = json.loads(seen_messages[0][-1]['content'])
            page_obj = r1_doc['untrusted_tool_results'][0]['page']
            self.assertEqual(page_obj['text'], expected_full_text)
            self.assertFalse(page_obj['truncated'])
            self.assertIn('XART_HEAD_001', res['reply'])
            self.assertIn('XART_MID_7400', res['reply'])
            self.assertIn('XART_TAIL_14800', res['reply'])

            # Summary metadata recorded source_truncated=False for clean verbatim delivery.
            self.assertTrue(recorded_metas)
            self.assertFalse(recorded_metas[-1]['source_truncated'])

            # Preview-only X Article MUST mark truncated=True and never claim full text!
            prev_body = _build_fx_article_payload(blocks, preview_only=True)
            app.agent.web = WebAccess(
                timeout=10,
                resolver=lambda *a: ['93.184.216.34'],
                requester=lambda url, address, timeout, max_bytes, **kw: {
                    'status': 200, 'headers': {'content-type': 'application/json'}, 'body': prev_body,
                },
            )
            prev_seen = []
            with mock.patch.object(app.agent, '_request_model', side_effect=lambda msgs, **kw: (prev_seen.append(msgs) or {'reply': '仅收到预览 [S1]。', 'actions': []})):
                app.agent.chat(f'帮我解读 {x_url}', 'pa152-a-prev', channel=WX_OWNER, standalone_text=True)
            prev_page = json.loads(prev_seen[0][-1]['content'])['untrusted_tool_results'][0]['page']
            self.assertTrue(prev_page['truncated'])
            self.assertNotIn('完整送入全文', prev_page.get('coverage_note', ''))
            self.assertTrue(recorded_metas[-1]['source_truncated'])

            # Defensive non-public X filtering: OpenPersonalAgent is public-web-only, and any source_kind='x_private'
            # returned by a stub MUST be registered as private (never public or eligible for Tier 4).
            self.assertTrue(hasattr(app.agent, 'web'))
            app.agent.web = mock.Mock()
            app.agent.web.fetch.return_value = {
                'status': 'ok',
                'url': x_url,
                'title': 'Synthetic Private Marker',
                'text': 'PRIVATE_REPLY_MARKER_99 续楼回复正文',
                'truncated': True,
                'source_kind': 'x_private',
                'coverage_note': '非公开内容有截断。',
            }
            sources = _TurnWebSources()
            priv_res, _ = app.agent._prefetch_explicit_urls(
                f'看看这篇帖子 {x_url}',
                sources,
                channel=WX_OWNER,
                wechat_owner_standalone=True,
                verified_owner=True,
            )
            self.assertTrue(priv_res[0]['ok'])
            self.assertTrue(priv_res[0]['page']['truncated'])
            self.assertEqual(len(sources.private_source_ids), 1)
            self.assertEqual(len(sources.public_source_ids), 0)
            self.assertEqual(agent_mod._collect_tier4_public_sources(sources), [])

    # ------------------------------------------------------------------
    # Group B: 77-section public HTML lecture (55k, >64k, TOC-only, arXiv HTML note)
    # ------------------------------------------------------------------
    def test_b_public_html_77_section_lecture_55k_over64k_and_directory_only(self):
        # Version 1: ~55,000-char 77-section HTML with facts after 10k, after 40k, and at tail.
        html_55k = _build_lecture_html(
            77, 720,
            {
                1: 'LEC_HEAD_S01_INTRO',
                18: 'LEC_AFTER10K_S18_KL_PENALTY',
                58: 'LEC_AFTER40K_S58_GRPO_ADVANTAGE',
                77: 'LEC_TAIL_S77_FINAL_VERDICT',
            },
        )
        # Version 2: > 64,000-char (~96k) single-page lecture.
        html_96k = _build_lecture_html(
            77, 1260,
            {
                1: 'BIG_HEAD_S01_START',
                60: 'BIG_QUERY_S60_ALPHA_BETA_REWARD_TARGET',
                77: 'BIG_TRUE_TAIL_S77_ENDNOTE',
            },
        )
        # Version 3: Directory-only TOC HTML linking to chapter subpages.
        toc_html = (
            b'<html><head><title>Lecture TOC</title></head><body>'
            b'<h1>Table of Contents</h1>'
            b'<ul><li><a href="/ch1">Chapter 1</a></li><li><a href="/ch77">Chapter 77</a></li></ul>'
            b'<p>TOC_ONLY_PAGE_BODY This page only lists chapter links.</p></body></html>'
        )
        # Version 4: Oversized arXiv HTML (> 12,000 default / > 40,000 tenant) truncated note honesty.
        arxiv_html = ('<html><head><title>Arxiv Paper</title></head><body><article>'
                      + ('Academic derivation paragraph with equation tokens. ' * 900)
                      + '</article></body></html>').encode('utf-8')

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-pa152'
            app.agent.mode = 'model'

            pages_by_url = {
                'https://lecture.example.org/rlhf-55k': html_55k,
                'https://lecture.example.org/rlhf-96k': html_96k,
                'https://lecture.example.org/toc': toc_html,
                'https://arxiv.org/html/2601.12345': arxiv_html,
            }
            fetched_urls = []

            def fake_requester(url, address, timeout, max_bytes, **kw):
                fetched_urls.append(url)
                body = pages_by_url.get(url)
                if body is None:
                    return {'status': 404, 'headers': {'content-type': 'text/plain'}, 'body': b'not found'}
                return {'status': 200, 'headers': {'content-type': 'text/html; charset=utf-8'}, 'body': body}

            app.agent.web = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=fake_requester)

            # 1) ~55k 77-section lecture -> ALL four markers delivered verbatim, not truncated!
            msgs_55k = []

            def model_extract(messages, **kw):
                msgs_55k.append(messages)
                doc = json.loads(messages[-1]['content'])
                txt = doc['untrusted_tool_results'][0]['page']['text']
                marks = re.findall(r'(?:LEC|BIG|TOC)_[A-Z0-9_]+', txt)
                return {'reply': '命中：' + ', '.join(marks) + ' [S1]', 'actions': []}

            with mock.patch.object(app.agent, '_request_model', side_effect=model_extract):
                res_55k = app.agent.chat(
                    '帮我详细解读这篇讲义 https://lecture.example.org/rlhf-55k',
                    'pa152-b-55k',
                    channel=WX_OWNER,
                    standalone_text=True,
                )
            p55 = json.loads(msgs_55k[0][-1]['content'])['untrusted_tool_results'][0]['page']
            self.assertGreater(len(p55['text']), 45000)
            self.assertLessEqual(len(p55['text']), HOST_WEB_SINGLE_CHARS)
            self.assertFalse(p55['truncated'])
            for m in ('LEC_HEAD_S01_INTRO', 'LEC_AFTER10K_S18_KL_PENALTY',
                      'LEC_AFTER40K_S58_GRPO_ADVANTAGE', 'LEC_TAIL_S77_FINAL_VERDICT'):
                self.assertIn(m, p55['text'])
                self.assertIn(m, res_55k['reply'])

            # 2) >64k (~96k) lecture -> hits queried late section AND true tail, coverage note states fetched & sent!
            msgs_55k.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=model_extract):
                res_96k = app.agent.chat(
                    '详细解读这篇讲义里关于 ALPHA_BETA_REWARD_TARGET 的章节 https://lecture.example.org/rlhf-96k',
                    'pa152-b-96k',
                    channel=WX_OWNER,
                    standalone_text=True,
                )
            p96 = json.loads(msgs_55k[0][-1]['content'])['untrusted_tool_results'][0]['page']
            self.assertLessEqual(len(p96['text']), HOST_WEB_SINGLE_CHARS)
            self.assertTrue(p96['truncated'])
            self.assertIn('BIG_HEAD_S01_START', p96['text'])
            self.assertIn('BIG_QUERY_S60_ALPHA_BETA_REWARD_TARGET', p96['text'])
            self.assertIn('BIG_TRUE_TAIL_S77_ENDNOTE', p96['text'])
            self.assertIn('BIG_QUERY_S60_ALPHA_BETA_REWARD_TARGET', res_96k['reply'])
            self.assertIn('BIG_TRUE_TAIL_S77_ENDNOTE', res_96k['reply'])
            cov96 = p96.get('coverage_note', '')
            self.assertIn('已取得', cov96)
            self.assertIn('送入', cov96)

            # 3) Directory-only TOC page -> only fetches the TOC page itself, never crawls sub-links.
            fetched_urls.clear()
            msgs_55k.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=model_extract):
                app.agent.chat(
                    '看看这个讲义目录 https://lecture.example.org/toc',
                    'pa152-b-toc',
                    channel=WX_OWNER,
                    standalone_text=True,
                )
            self.assertEqual(fetched_urls, ['https://lecture.example.org/toc'])
            ptoc = json.loads(msgs_55k[0][-1]['content'])['untrusted_tool_results'][0]['page']
            self.assertIn('TOC_ONLY_PAGE_BODY', ptoc['text'])

            # 4) arXiv HTML truncated must NOT falsely say "HTML 全文"!
            arx_res = app.agent.web.fetch('https://arxiv.org/abs/2601.12345', max_text=12000)
            self.assertEqual(arx_res['status'], 'ok')
            self.assertTrue(arx_res['truncated'])
            self.assertNotIn('HTML 全文', arx_res.get('coverage_note', ''))

    # ------------------------------------------------------------------
    # Group C: Same-source 2nd question (re-pasted & omitted URL), archive denominator, & 6 counter-examples
    # ------------------------------------------------------------------
    def test_c_same_source_followup_archive_denominator_and_counterexamples(self):
        lecture_url = 'https://lecture.example.org/rlhf-seq'
        other_url = 'https://lecture.example.org/other-doc'
        live_url = 'https://lecture.example.org/live-45k'
        archived_url = 'https://lecture.example.org/archived-paper.pdf'

        html_seq = _build_lecture_html(
            77, 720,
            {1: 'SEQ_HEAD_S01', 77: 'SEQ_TAIL_S77_UNIQUE_FACT'},
        )
        html_live = _build_lecture_html(
            62, 740,
            {1: 'LIVE_HEAD_01', 62: 'LIVE_TAIL_62_FULL_SHARE'},
        )

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-pa152'
            app.agent.mode = 'model'

            pages = {
                lecture_url: html_seq,
                other_url: html_seq,
                live_url: html_live,
            }
            fetch_log = []

            def fake_requester(url, address, timeout, max_bytes, **kw):
                fetch_log.append(url)
                return {'status': 200, 'headers': {'content-type': 'text/html; charset=utf-8'}, 'body': pages[url]}

            app.agent.web = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=fake_requester)
            captured = []

            def extract_stub(messages, **kw):
                captured.append(messages)
                doc = json.loads(messages[-1]['content'])
                utr = doc.get('untrusted_tool_results') or []
                txt = utr[0]['page']['text'] if utr and isinstance(utr[0].get('page'), dict) else ''
                marks = re.findall(r'(?:SEQ|LIVE)_[A-Z0-9_]+', txt)
                return {'reply': ('回答：' + ', '.join(marks) + ' [S1]') if marks else '请告知具体链接。', 'actions': []}

            # Turn 1: owner reads lecture_url on WX_OWNER.
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                r1 = app.agent.chat(f'帮我解读 {lecture_url}', 'pa152-c-1', channel=WX_OWNER, standalone_text=True)
            self.assertIn('SEQ_TAIL_S77_UNIQUE_FACT', r1['reply'])
            self.assertNotIn('read_public_urls', r1)  # internal field stripped from public response

            # Turn 2: re-paste same URL with non-deep-read phrasing ("第77节的尾注是什么？ <url>") -> host long-read hits tail!
            captured.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                r2 = app.agent.chat(f'第77节的尾注是什么？ {lecture_url}', 'pa152-c-2', channel=WX_OWNER, standalone_text=True)
            self.assertIn('SEQ_TAIL_S77_UNIQUE_FACT', r2['reply'])
            p2 = json.loads(captured[0][-1]['content'])['untrusted_tool_results'][0]['page']
            self.assertGreater(len(p2['text']), 40000)

            # Turn 3: omit URL completely on same verified direct channel -> auto-resolves unique prior URL & hits tail!
            captured.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                r3 = app.agent.chat('那篇讲义第77节最后说了什么？', 'pa152-c-3', channel=WX_OWNER, standalone_text=True)
            self.assertIn('SEQ_TAIL_S77_UNIQUE_FACT', r3['reply'])
            self.assertTrue(json.loads(captured[0][-1]['content']).get('untrusted_tool_results'))

            # Archive-hit + live-fetch in same turn: live URL gets FULL available share (denominator = len(fetch_candidates) = 1!).
            fake_dl = mock.Mock()
            fake_dl.find_completed_for_url.side_effect = lambda ch, u, before_message_id=None: (
                {
                    'entry_id': 'arch-e1',
                    'filename': 'archived-paper.pdf',
                    'parse_status': 'ready',
                    'extracted_chars': 20000,
                    'preview': 'archived preview',
                    'job_id': 'dl-1',
                    'url': archived_url,
                    'candidate_urls': [archived_url],
                }
                if u == archived_url else None
            )
            fake_dl.verify_channel_file_visible.return_value = True
            orig_dl = app.agent.downloads
            app.agent.downloads = fake_dl
            try:
                archived_out = []
                arch_sources = _TurnWebSources()
                # Ensure provenance exists for raw_id='pa152-c-arch'
                raw_arch, _ = app.store.ingest(WX_OWNER, 'pa152-c-arch', f'对比 {archived_url} 和 {live_url}')
                app.store.record_message_provenance(
                    raw_arch['id'], WX_OWNER, verified_owner=True, modality='text',
                    is_standalone=True, is_synthetic=False, memory_eligible=True, created_at=FIXED_NOW.isoformat(),
                )
                arch_res, _ = app.agent._prefetch_explicit_urls(
                    f'帮我对比分析 {archived_url} 和 {live_url}',
                    arch_sources,
                    channel=WX_OWNER,
                    raw_id=raw_arch['id'],
                    verified_owner=True,
                    wechat_owner_standalone=True,
                    archived_hits_out=archived_out,
                )
            finally:
                app.agent.downloads = orig_dl
            self.assertEqual(len(archived_out), 1)
            self.assertEqual(len(arch_res), 1)
            self.assertIn('LIVE_TAIL_62_FULL_SHARE', arch_res[0]['page']['text'])
            self.assertGreater(len(arch_res[0]['page']['text']), 40000)

            # ---- Independent Counter-Examples ----
            # 1) Cross-channel omitted URL -> ZERO auto-prefetch!
            fetch_log.clear()
            captured.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat('那篇讲义第77节最后说了什么？', 'pa152-c-xchan', channel='wechat:other-user', standalone_text=True)
            self.assertEqual(fetch_log, [])
            self.assertNotIn('untrusted_tool_results', json.loads(captured[0][-1]['content']))

            # 2) Third-party quote -> ZERO prefetch!
            fetch_log.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat(f'朋友发来这个链接让我看 {lecture_url}', 'pa152-c-quote', channel=WX_OWNER, standalone_text=True)
            self.assertEqual(fetch_log, [])

            # 3) Opt-out ("只保存") -> ZERO prefetch AND does not grant prior read on fresh channel!
            fetch_log.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat(f'只保存这个链接 {lecture_url}', 'pa152-c-opt1', channel='wechat:optout-ch', standalone_text=True)
            self.assertEqual(fetch_log, [])
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat('那篇讲义第77节说了什么？', 'pa152-c-opt2', channel='wechat:optout-ch', standalone_text=True)
            self.assertEqual(fetch_log, [])

            # 4) Unverified link card (standalone_text=False) -> ZERO prefetch!
            fetch_log.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat(f'[链接] 讲义标题 {lecture_url}', 'pa152-c-card', channel=WX_OWNER, standalone_text=False)
            self.assertEqual(fetch_log, [])

            # 5) Ambiguous 2 prior URLs in same channel -> omitted URL does NOT auto-prefetch!
            ambig_ch = 'wechat:ambig-owner'
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat(f'帮我对比 {lecture_url} 和 {other_url}', 'pa152-c-amb1', channel=ambig_ch, standalone_text=True)
            fetch_log.clear()
            captured.clear()
            with mock.patch.object(app.agent, '_request_model', side_effect=extract_stub):
                app.agent.chat('那篇文章最后说了什么？', 'pa152-c-amb2', channel=ambig_ch, standalone_text=True)
            self.assertEqual(fetch_log, [])
            self.assertNotIn('untrusted_tool_results', json.loads(captured[0][-1]['content']))

            # 6) Tenant mode & managed_billing -> stay on legacy deep-read/HTML cap (<= 10000), ZERO host expansion!
            for flag_name in ('tenant_mode', 'managed_billing'):
                t_tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                if flag_name == 'tenant_mode':
                    created = tenants.create_tenant(
                        t_tmp / 'tenants', 'pa152tenant', grants=['chat'],
                        image='personal-agent:local', offline_bootstrap=True,
                    )
                    t_state = Path(created['runtime_dir'])
                    t_cfg = Path(created['config_dir'])
                    t_app = Application(
                        t_state, config_dir=t_cfg, demo=False, now=lambda: FIXED_NOW,
                        tenant_id='pa152tenant', tenant_mode=True,
                    )
                else:
                    t_app = Application(t_tmp, demo=False, now=lambda: FIXED_NOW)
                stack.callback(t_app.close)
                t_app.agent.base = 'https://example.invalid/v1'
                t_app.agent.model = 'stub'
                t_app.agent.key = 'sk-synth-tenant'
                t_app.agent.mode = 'model'
                if flag_name == 'managed_billing':
                    t_app.agent.managed_billing = True
                t_app.agent.web = WebAccess(
                    timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=fake_requester,
                    strict_tenant_egress=(flag_name == 'tenant_mode'),
                )
                t_seen = []
                with mock.patch.object(t_app.agent, '_request_model', side_effect=lambda msgs, **kw: (t_seen.append(msgs) or {'reply': '租户完成 [S1]', 'actions': []})):
                    t_app.agent.chat(f'帮我详细解读 {lecture_url}', f'pa152-c-{flag_name}-1', channel=WX_OWNER, standalone_text=True)
                tp = json.loads(t_seen[0][-1]['content'])['untrusted_tool_results'][0]['page']
                self.assertLessEqual(len(tp['text']), 10000, flag_name)
                # Omitted-URL follow-up must also NOT auto-prefetch for tenant/managed_billing!
                fetch_log.clear()
                with mock.patch.object(t_app.agent, '_request_model', side_effect=lambda msgs, **kw: {'reply': '请提供链接', 'actions': []}):
                    t_app.agent.chat('那篇讲义第77节说了什么？', f'pa152-c-{flag_name}-2', channel=WX_OWNER, standalone_text=True)
                self.assertEqual(fetch_log, [], flag_name)

    # ------------------------------------------------------------------
    # Group D: GitHub multi-file code reading across 2 tool rounds, indentation, dedup & quota
    # ------------------------------------------------------------------
    def test_d_github_multifile_code_two_rounds_indentation_dedup_and_quota(self):
        self.assertEqual(MAX_TOOL_ROUNDS, 2)
        self.assertEqual(MAX_TOOLS_PER_ROUND, 3)

        def _make_py_file(idx: int, marker: str) -> bytes:
            lines = [f'# Synthetic source file {idx}', f'class EngineModule{idx}:']
            for k in range(1, 62):
                lines.append(f'    def helper_{k}(self, x):')
                lines.append(f'        if x > {k}:')
                lines.append(f'            return x + {k}  # comment padding for realistic ~7.5k file size')
            lines.append('    def final_hook(self, ready):')
            lines.append('        if ready:')
            lines.append(f'            return "{marker}"')
            return ('\n'.join(lines) + '\n').encode('utf-8')

        u1 = 'https://raw.githubusercontent.example/synth/repo/main/f1.py'
        u2_short = 'https://short.example.org/f2'
        u2_final = 'https://raw.githubusercontent.example/synth/repo/main/f2.py'
        u3 = 'https://raw.githubusercontent.example/synth/repo/main/f3.py'
        u4 = 'https://raw.githubusercontent.example/synth/repo/main/f4.py'
        raw_files = {
            u1: _make_py_file(1, 'CODE_MARK_F1'),
            u2_final: _make_py_file(2, 'CODE_MARK_F2'),
            u3: _make_py_file(3, 'CODE_MARK_F3'),
            u4: _make_py_file(4, 'CODE_MARK_F4'),
        }
        for b in raw_files.values():
            self.assertGreaterEqual(len(b), 6500)
            self.assertLessEqual(len(b), 8500)

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-pa152'
            app.agent.mode = 'model'

            def code_requester(url, address, timeout, max_bytes, **kw):
                if url == u2_short:
                    return {'status': 302, 'headers': {'location': u2_final}, 'body': b''}
                if url in raw_files:
                    return {'status': 200, 'headers': {'content-type': 'text/plain; charset=utf-8'}, 'body': raw_files[url]}
                return {'status': 404, 'headers': {'content-type': 'text/plain'}, 'body': b'missing'}

            web = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=code_requester)
            # Stub search() to return u1 so search upgrade exercises real fetch() on u1.
            web.search = lambda q, **kw: {
                'status': 'ok',
                'results': [{'title': 'f1.py', 'url': u1, 'snippet': 'EngineModule1 entry'}],
            }
            app.agent.web = web

            all_model_rounds = []
            round_plan = [
                {'tool_calls': [
                    {'tool': 'web_search', 'query': 'synth repo EngineModule1'},
                    {'tool': 'web_fetch', 'url': u2_short},
                ]},
                {'tool_calls': [
                    {'tool': 'web_fetch', 'url': u3},
                    {'tool': 'web_fetch', 'url': u4},
                    {'tool': 'web_fetch', 'url': u2_short},  # duplicate alias -> reused ref only!
                ]},
            ]

            def multi_model(messages, **kw):
                all_model_rounds.append(messages)
                if round_plan:
                    return round_plan.pop(0)
                combined_prompt = '\n'.join(str(m.get('content') or '') for m in messages)
                found = sorted(set(re.findall(r'CODE_MARK_F\d', combined_prompt)))
                return {'reply': '读完四个源码文件：' + ', '.join(found) + ' [S1, S2, S3, S4]', 'actions': []}

            with mock.patch.object(app.agent, '_request_model', side_effect=multi_model):
                res = app.agent.chat(
                    '帮我读一下这个仓库的源码实现和几个核心文件',
                    'pa152-d-1',
                    channel=WX_OWNER,
                    standalone_text=True,
                )

            self.assertEqual(len(all_model_rounds), 3)
            final_msgs = all_model_rounds[-1]
            # Deserialize all user messages sent to final synthesis round!
            all_tool_results = []
            for m in final_msgs:
                if m.get('role') == 'user' and str(m.get('content', '')).lstrip().startswith('{'):
                    doc = json.loads(m['content'])
                    all_tool_results.extend(doc.get('untrusted_tool_results') or [])

            search_body = next(r['results'][0] for r in all_tool_results if r['tool'] == 'web_search')
            self.assertEqual(search_body['text'], raw_files[u1].decode().rstrip('\n'))
            self.assertFalse(search_body['truncated'])
            full_evidence_blob = json.dumps(all_tool_results, ensure_ascii=False)
            for mk in ('CODE_MARK_F1', 'CODE_MARK_F2', 'CODE_MARK_F3', 'CODE_MARK_F4'):
                self.assertIn(mk, full_evidence_blob)
                self.assertIn(mk, res['reply'])
            # Indentation preserved for text/plain raw source code!
            self.assertIn('        if ready:\\n            return \\"CODE_MARK_F2\\"', full_evidence_blob)

            # Duplicate redirect alias returned reused reference with stable source_id and no body!
            reused_entries = [
                r['page'] for r in all_tool_results
                if isinstance(r, dict) and isinstance(r.get('page'), dict) and r['page'].get('reused')
            ]
            self.assertEqual(len(reused_entries), 1)
            self.assertEqual(reused_entries[0]['url'], u2_final)
            self.assertNotIn('text', reused_entries[0])

            # Real budget exhaustion returns exact quota error '本轮网页证据已达上限'.
            exhausted_sources = _TurnWebSources(
                budget_limit=HOST_WEB_TURN_CHARS, host_long_read=True,
                fetch_page_budget=16000, fetch_max_text=HOST_WEB_CANDIDATE_CHARS,
            )
            exhausted_sources.evidence_chars = HOST_WEB_TURN_CHARS
            q_res, _ = app.agent._execute_tool(
                {'tool': 'web_fetch', 'url': u3},
                channel=WX_OWNER, before_message_id='m-ex', allowed_files=set(),
                collected_sources=exhausted_sources, allow_writes=False, user_text='读源码',
            )
            self.assertFalse(q_res['ok'])
            self.assertIn('本轮网页证据已达上限', q_res['error'])

    # ------------------------------------------------------------------
    # Group E: Excerpt selectors, 14,036-char single-page PDF, and 40k non-PDF preview boundary
    # ------------------------------------------------------------------
    def test_e_excerpts_single_page_pdf_and_40k_preview_boundary(self):
        # 1) Excerpt selectors: below, equal, above budget; single-line & multi-paragraph; no-match & query-match.
        for budget in (1000, 3600, 10000):
            below = 'A' * (budget - 1)
            exact = 'B' * budget
            above_single = 'S' * (budget + 300)
            above_multi = '\n'.join(f'段落 {i:03d}：这是合成测试正文内容，用于验证选段回填与分隔符长度计算。' for i in range(400))

            for label, fn in (('file', select_file_excerpts), ('deep', lambda t, q, budget: select_deep_read_excerpts(t, q, budget=budget)[:2])):
                out_b, tr_b = fn(below, '', budget=budget)
                self.assertEqual(out_b, below, f'{label} below {budget}')
                self.assertFalse(tr_b)

                out_e, tr_e = fn(exact, '', budget=budget)
                self.assertEqual(out_e, exact, f'{label} exact {budget}')
                self.assertFalse(tr_e)

                out_s, tr_s = fn(above_single, '', budget=budget)
                self.assertLessEqual(len(out_s), budget, f'{label} single {budget}')
                self.assertTrue(tr_s)

                out_m, tr_m = fn(above_multi, '', budget=budget)
                self.assertLessEqual(len(out_m), budget, f'{label} multi {budget}')
                self.assertTrue(tr_m)
                # Backfill must utilize >= 85% of budget (eliminating the old 1,532-char early-break bug!).
                self.assertGreaterEqual(len(out_m), int(budget * 0.85), f'{label} backfill {budget}: got {len(out_m)}')

        # Query match on multi-paragraph doc hits middle marker cleanly.
        doc_12k = ('背景段落内容说明。\n' * 600) + 'TARGET_MARKER_888 核心指标达成 99.4%。\n' + ('附录说明内容。\n' * 300)
        q_file, q_tr = select_file_excerpts(doc_12k, 'TARGET_MARKER_888 核心指标', budget=4000)
        self.assertTrue(q_tr)
        self.assertLessEqual(len(q_file), 4000)
        self.assertIn('TARGET_MARKER_888', q_file)
        self.assertGreaterEqual(len(q_file), 3200)

        # 2) 14,036-char single-page PDF in 8,000 budget hits HEAD + MID(query) + TAIL, not old 3,595 prefix!
        p_head = 'PDF_HEAD_001 开篇摘要段落。'
        p_mid = 'PDF_MID_FACT_7200 关键实验指标 gamma_delta=42.7%。'
        p_tail = 'PDF_TAIL_FACT_13950 结论：方案已通过最终复核。'
        pad_line = '普通正文铺垫内容用于构造 14036 字单页 PDF 文本。\n'
        p1_text = p_head + '\n' + (pad_line * 240) + p_mid + '\n' + (pad_line * 235) + p_tail
        if len(p1_text) < 14036:
            p1_text = p1_text[:-len(p_tail)] + ('补' * (14036 - len(p1_text))) + p_tail
        else:
            p1_text = p1_text[:14036 - len(p_tail)] + p_tail
        self.assertEqual(len(p1_text), 14036)

        sampled, cov, trunc, pages_sel = inbox_mod.sample_pdf_pages_with_selection(
            {'total_pages': 3, 'pages_parsed': 1, 'nonempty_pages': 1, 'sparse_pages': 0},
            [{'page': 1, 'text': p1_text}],
            MAX_FOLLOWUP_FILE_CHARS,
            query='gamma_delta PDF_MID_FACT_7200',
        )
        self.assertTrue(trunc)
        self.assertLessEqual(len(sampled), MAX_FOLLOWUP_FILE_CHARS)
        self.assertGreaterEqual(len(sampled), 6500)
        self.assertEqual(pages_sel, [1])
        self.assertIn('PDF_HEAD_001', sampled)
        self.assertIn('PDF_MID_FACT_7200', sampled)
        self.assertIn('PDF_TAIL_FACT_13950', sampled)
        self.assertIn('第 1 页', cov)
        self.assertIn('3 页', cov)

        # 3) 40,000-char non-PDF preview boundary via read_file(offset): NEVER falsely claims whole original file read!
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            raw_big_txt = ('Line of huge synthetic log file with details.\n' * 1200).encode('utf-8')
            self.assertGreater(len(raw_big_txt), inbox_mod.MAX_TEXT + 5000)
            saved = app.inbox.upload({
                'request_id': 'pa152-e-big-txt',
                'source': 'manual',
                'file': {
                    'name': 'huge_log.txt',
                    'content_type': 'text/plain',
                    'data_base64': base64.b64encode(raw_big_txt).decode('ascii'),
                },
            })
            eid = saved['entry']['id']
            res_end, _ = app.agent._execute_tool(
                {'tool': 'read_file', 'entry_id': eid, 'offset': 32000, 'limit': 8000},
                channel=WX_OWNER, before_message_id='m-rf', allowed_files={eid},
                collected_sources=[], allow_writes=False, user_text='继续看文件末尾',
            )
            self.assertTrue(res_end['ok'])
            f_info = res_end['file']
            self.assertFalse(f_info['has_more'])
            self.assertTrue(f_info['preview_truncated'])
            self.assertTrue(f_info['excerpt_truncated'])
            self.assertIn('预览', f_info.get('coverage_note', ''))

    # ------------------------------------------------------------------
    # Group F: Compact retry binding, Tier 4 isolation/host budget, file truncation & reply clip
    # ------------------------------------------------------------------
    def test_f_compact_retry_tier4_isolation_file_truncation_and_reply_clip(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-pa152'
            app.agent.mode = 'model'

            # 1) Compact retry: 4 sources fetched (S1..S4), compact sends ONLY S1..S3 (<=2400 chars).
            # Malicious compact reply cites [S1] and [S4] -> [S4] MUST NOT produce a phantom footer entry!
            srcs_4 = {
                f'https://s{i}.example.org/doc': {
                    'status': 'ok',
                    'url': f'https://s{i}.example.org/doc',
                    'title': f'Source {i} Title',
                    'text': f'SOURCE_{i}_FACT ' + ('正文内容填充。' * 420),
                    'truncated': False,
                }
                for i in range(1, 5)
            }
            app.agent.web = mock.Mock()
            app.agent.web.fetch.side_effect = lambda u, **kw: srcs_4[u]

            compact_calls = []
            step = [0]

            def compact_model(messages, **kw):
                step[0] += 1
                if step[0] == 1:
                    return {'tool_calls': [
                        {'tool': 'web_fetch', 'url': 'https://s1.example.org/doc'},
                        {'tool': 'web_fetch', 'url': 'https://s2.example.org/doc'},
                        {'tool': 'web_fetch', 'url': 'https://s3.example.org/doc'},
                    ]}
                if step[0] == 2:
                    return {'tool_calls': [{'tool': 'web_fetch', 'url': 'https://s4.example.org/doc'}]}
                if step[0] == 3:
                    raise ModelError('primary timed out', stage='worker', kind='worker_timeout', failover_state='not_attempted')
                # Step 4 is the compact retry!
                compact_calls.append(messages)
                return {'reply': '结论来自 [S1] 和未见过的 [S4]。', 'actions': []}

            with mock.patch.object(app.agent, '_request_model', side_effect=compact_model):
                res_c = app.agent.chat('帮我查四份资料的源码实现', 'pa152-f-compact', channel=WX_OWNER, standalone_text=True)

            self.assertEqual(len(compact_calls), 1)
            compact_total_len = sum(len(str(m.get('content') or '')) for m in compact_calls[0])
            self.assertLessEqual(compact_total_len, 2400)
            self.assertNotIn('[S4]', compact_calls[0][-1]['content'])
            self.assertIn('https://s1.example.org/doc', res_c['reply'])
            self.assertNotIn('https://s4.example.org/doc', res_c['reply'])
            self.assertNotIn('[S4]', res_c['reply'])

            # 2) Tier 4 host long-read: receives >40k public excerpt, sent_sources[*].text matches actual excerpt,
            # and ZERO private X / files / history / secrets leak!
            secret_token = 'SECRET_OWNER_PRIVATE_999'
            t4_sources = _TurnWebSources(budget_limit=HOST_WEB_TURN_CHARS, host_long_read=True)
            pub_70k = 'PUB_HEAD_01 ' + ('公开网页技术论述。' * 7500) + ' PUB_TAIL_70K_END'
            t4_sources.append({
                'source_id': 'S1',
                'title': 'Public 70k Doc',
                'url': 'https://public.example.org/70k',
                'kind': 'page_text',
                'text': pub_70k,
                'truncated': False,
            })
            t4_sources.public_source_ids.add('S1')
            t4_sources.append({
                'source_id': 'S2',
                'title': 'Private X Thread',
                'url': 'https://x.com/private/status/999',
                'kind': 'page_text',
                'text': f'PRIVATE_X_LEAK_FORBIDDEN {secret_token}',
                'truncated': False,
            })
            t4_sources.private_source_ids.add('S2')

            # Mixed public + private X MUST block Tier 4 completely!
            self.assertEqual(agent_mod._collect_tier4_public_sources(t4_sources), [])

            # Pure public source on host long-read uses 66k/64k Tier 4 budget, records exact sent excerpt,
            # and NEVER leaks secret owner text / history / memories!
            t4_public = _TurnWebSources(budget_limit=HOST_WEB_TURN_CHARS, host_long_read=True)
            t4_public.append({
                'source_id': 'S1',
                'title': 'Public 70k Doc',
                'url': 'https://public.example.org/70k',
                'kind': 'page_text',
                'text': pub_70k,
                'truncated': False,
            })
            t4_public.public_source_ids.add('S1')

            t4_msgs, sent_srcs = app.agent._build_tier4_public_web_messages(
                f'帮我详细解读这篇公开文档 {secret_token}',
                agent_mod._collect_tier4_public_sources(t4_public),
                host_long_read=True,
            )
            t4_blob = '\n'.join(m['content'] for m in t4_msgs)
            self.assertLessEqual(len(t4_blob), HOST_TIER4_MAX_PROMPT_CHARS)
            self.assertGreater(len(sent_srcs[0]['text']), 40000)
            self.assertLessEqual(len(sent_srcs[0]['text']), HOST_TIER4_SINGLE_SOURCE_CAP)
            self.assertIn('PUB_HEAD_01', sent_srcs[0]['text'])
            self.assertIn('PUB_TAIL_70K_END', sent_srcs[0]['text'])
            self.assertIn(sent_srcs[0]['text'], t4_msgs[-1]['content'])
            self.assertTrue(sent_srcs[0]['truncated'])
            self.assertNotIn('PRIVATE_X_LEAK_FORBIDDEN', t4_blob)
            self.assertNotIn(secret_token, t4_blob)
            self.assertEqual(len(sent_srcs), 1)

            # 3) Normal (non-degraded) file synthesis records file_source_truncated & source_truncated!
            raw_big = ('Big text file line for truncation flag test.\n' * 1200).encode('utf-8')
            saved = app.inbox.upload({
                'request_id': 'pa152-f-big-txt',
                'source': 'manual',
                'file': {
                    'name': 'notes.txt',
                    'content_type': 'text/plain',
                    'data_base64': base64.b64encode(raw_big).decode('ascii'),
                },
            })
            eid = saved['entry']['id']
            raw_up, _ = app.store.ingest(WX_OWNER, 'm-up', '[文件] notes.txt')
            app.store.register_channel_object(
                channel=WX_OWNER, parent_message_id='m-up', seq=1, kind='file',
                object_ref=eid, message_id=raw_up['id'], summary={'filename': 'notes.txt'},
            )
            file_step = [0]

            def file_model(messages, **kw):
                file_step[0] += 1
                if file_step[0] == 1:
                    return {'tool_calls': [{'tool': 'read_file', 'entry_id': eid, 'offset': 0, 'limit': 4000}]}
                return {'reply': '已读取文件开头摘要。', 'actions': []}

            f_metas = []
            orig_rec_f = app.agent._record_web_summary
            app.agent._record_web_summary = lambda m: (f_metas.append(dict(m or {})) or orig_rec_f(m))
            with mock.patch.object(app.agent, '_request_model', side_effect=file_model):
                app.agent.chat('看看我刚发的文件', 'pa152-f-file', channel=WX_OWNER, standalone_text=True)
            self.assertTrue(f_metas)
            self.assertTrue(f_metas[-1]['file_source_truncated'])
            self.assertTrue(f_metas[-1]['source_truncated'])
            self.assertFalse(f_metas[-1].get('degraded_file', False))

            # 4) Footer reply clip sets reply_clipped=True while enforcing <= 6000 chars and keeping footer!
            long_reply = '甲' * 5940 + ' [S1]'
            app.agent._turn.reply_clipped = False
            clipped = app.agent._format_sources_footer(
                long_reply,
                '总结 https://public.example.org/70k',
                t4_sources,
                web_attempted=True,
            )
            self.assertTrue(app.agent._turn.reply_clipped)
            self.assertLessEqual(len(clipped), 6000)
            self.assertIn('…\n\n来源：\n', clipped)
            self.assertIn('https://public.example.org/70k', clipped)

    # ------------------------------------------------------------------
    # Group G: Exact wire Content-Length, adversarial payloads, worker 512 KiB 413, billing 256 KiB / 402 / BYOK
    # ------------------------------------------------------------------
    def test_g_wire_byte_limits_adversarial_payloads_worker_413_and_billing(self):
        # 1) Adversarial harness request: Chinese + emoji + quotes + backslashes + \u0001 control chars + history + prefetch + 2 tool rounds!
        adversarial_page = (
            'ADV_HEAD_MARK '
            + ('中文🚀"\\"' + ('\u0001' * 12)) * 10000
            + ' ADV_TAIL_MARK'
        )
        # Verify raw JSON escaping of this text alone easily exceeds 512 KiB if unguarded!
        raw_probe = harnesses.encode_run_payload([{'role': 'user', 'content': json.dumps({'t': adversarial_page}, ensure_ascii=False)}])
        self.assertGreater(len(raw_probe), harness_worker.MAX_BODY)

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)

            round_counter = [0]

            def harness_responder(rec):
                round_counter[0] += 1
                msgs = rec['body']['messages']
                if round_counter[0] == 1:
                    return 200, {'result': {'tool_calls': [{'tool': 'web_fetch', 'url': 'https://adv.example.org/r2'}]}}
                if round_counter[0] == 2:
                    return 200, {'result': {'tool_calls': [{'tool': 'web_fetch', 'url': 'https://adv.example.org/r3'}]}}
                # Check mixed-write preservation: allow_writes must stay True!
                ctx0 = json.loads(msgs[1]['content'])
                return 200, {'result': {
                    'reply': f'混合写入保留={ctx0.get("allow_writes")} [S1]',
                    'actions': [],
                }}

            wire_srv = _WireCapturingServer(harness_responder)
            stack.callback(wire_srv.close)

            # Configure real Harnesses client pointing at our local wire-capturing loopback server.
            h_dir = tmp / 'harnesses'
            h_dir.mkdir(parents=True, exist_ok=True)
            tok_file = h_dir / 'worker.token'
            tok_file.write_text('synth-worker-tok\n', encoding='utf-8')
            os.chmod(tok_file, 0o600)
            (h_dir / 'harnesses.json').write_text(json.dumps({
                'targets': {'antigravity-local': {'origin': wire_srv.origin, 'token_file': 'worker.token'}},
            }), encoding='utf-8')
            h_meta = {}
            router = harnesses.Harnesses(h_dir, lambda k: h_meta.get(k, ''), lambda k, v: h_meta.__setitem__(k, v))
            router.select_checked('antigravity-local')
            app.agent.harnesses = router
            app.agent.mode = 'model'

            # Seed bulky history before the turn.
            for idx in range(6):
                r_old, _ = app.store.ingest(WX_OWNER, f'hist-{idx}', f'历史消息 {idx} ' + ('🚀' * 200))
                app.store.finish(r_old['id'], {'reply': f'历史回复 {idx} ' + ('说明' * 200), 'mode': 'model', 'items': []})

            app.agent.web = mock.Mock()
            app.agent.web.fetch.side_effect = lambda u, **kw: {
                'status': 'ok', 'url': u, 'title': f'Adversarial {u}', 'text': adversarial_page, 'truncated': False,
            }

            g_metas = []
            orig_rec_g = app.agent._record_web_summary
            app.agent._record_web_summary = lambda m: (g_metas.append(dict(m or {})) or orig_rec_g(m))
            res_adv = app.agent.chat(
                '帮我详细解读并顺便记住这件事 https://adv.example.org/r1',
                'pa152-g-adv',
                channel=WX_OWNER,
                standalone_text=True,
            )
            self.assertEqual(len(wire_srv.records), 3)
            for idx, rec in enumerate(wire_srv.records):
                self.assertEqual(rec['content_length'], rec['wire_bytes'])
                self.assertLessEqual(rec['content_length'], HOST_HARNESS_BODY_WORK_LIMIT_BYTES, f'round {idx + 1}')
            self.assertIn('混合写入保留=True', res_adv['reply'])
            self.assertTrue(g_metas)
            self.assertTrue(g_metas[-1]['byte_budget_trimmed'])
            self.assertTrue(g_metas[-1]['source_truncated'])

            # 2) Direct compatible harness_worker.py boundary: 524,288 B allowed past size gate vs 524,289 B -> 413!
            with mock.patch.dict(os.environ, {'DEEPSEEK_API_KEY': 'synth-key'}, clear=False), \
                 mock.patch.object(harness_worker.Harness, 'prepare', return_value=None):
                w_inst = harness_worker.Harness('deepseekharness')
            with mock.patch.object(harness_worker.Server, 'server_bind'), \
                 mock.patch.object(harness_worker.Server, 'server_activate'), \
                 mock.patch.object(w_inst, 'run', return_value={'reply': 'ok', 'actions': []}):
                wsrv = harness_worker.Server(('127.0.0.1', 0), w_inst, b'tok')
                try:
                    prefix = b'{"messages":[{"role":"user","content":"'
                    suffix = b'"}]}'
                    exact_512k = prefix + (b'a' * (harness_worker.MAX_BODY - len(prefix) - len(suffix))) + suffix
                    self.assertEqual(len(exact_512k), harness_worker.MAX_BODY)
                    st_ok, _, _ = http_socketpair_call(
                        harness_worker.Handler, wsrv, 'POST', '/v1/run',
                        headers={'Authorization': 'Bearer tok', 'Content-Type': 'application/json'},
                        body=exact_512k,
                    )
                    self.assertEqual(st_ok, 200)

                    over_512k = prefix + (b'a' * (harness_worker.MAX_BODY + 1 - len(prefix) - len(suffix))) + suffix
                    self.assertEqual(len(over_512k), harness_worker.MAX_BODY + 1)
                    st_413, _, _ = http_socketpair_call(
                        harness_worker.Handler, wsrv, 'POST', '/v1/run',
                        headers={'Authorization': 'Bearer tok', 'Content-Type': 'application/json'},
                        body=over_512k,
                    )
                    self.assertEqual(st_413, 413)
                finally:
                    wsrv.server_close()

            # 3) Managed billing gateway (240 KiB work limit vs 256 KiB hard limit, 1024 max_tokens, 402 zero-upstream, BYOK zero-host-cred)!
            bdir = tmp / 'billing'
            bg.save_upstream_config(bdir, base_url='https://upstream.example/v1', model='deepseek-chat', api_key='synth-up-key')
            upstream_calls = []

            def fake_upstream(url, raw_payload, headers, timeout):
                upstream_calls.append(json.loads(raw_payload.decode('utf-8')))
                resp = {
                    'choices': [{'message': {'content': json.dumps({'reply': '托管完成 [S1]', 'actions': []}, ensure_ascii=False)}, 'finish_reason': 'stop'}],
                    'usage': {'prompt_tokens': 500, 'completion_tokens': 100, 'total_tokens': 600},
                }
                return 200, json.dumps(resp).encode('utf-8')

            gw_app = bg.BillingGatewayApp(bdir, upstream_transport=fake_upstream)
            vkey_ok = 'pa-vk-' + '1' * 40
            vkey_empty = 'pa-vk-' + '2' * 40
            gw_app.store.upsert_account(
                't-rich', virtual_key=vkey_ok, currency='CNY',
                input_price_per_1m_micro=10_000, output_price_per_1m_micro=20_000,
                rpm_limit=30, initial_microcredits=5_000_000, note='rich',
            )
            gw_app.store.upsert_account(
                't-empty', virtual_key=vkey_empty, currency='CNY',
                input_price_per_1m_micro=10_000, output_price_per_1m_micro=20_000,
                rpm_limit=30, initial_microcredits=0, note='empty',
            )
            gw_srv = bg.BillingGatewayServer(('127.0.0.1', 0), gw_app)
            gw_port = gw_srv.server_address[1]
            gw_thread = threading.Thread(target=gw_srv.serve_forever, daemon=True)
            gw_thread.start()
            stack.callback(gw_srv.server_close)
            stack.callback(gw_srv.shutdown)

            # 24,000 emoji payload on managed billing -> shrunk <= 240 KiB, passes real 256 KiB gateway, upstream max_tokens <= 1024!
            t_root = tmp / 'tenants-g'
            c_rich = tenants.create_tenant(t_root, 't-rich', grants=['chat'], image='personal-agent:local', offline_bootstrap=True)
            rich_rt = Path(c_rich['runtime_dir'])
            rich_cfg_dir = Path(c_rich['config_dir'])
            rich_key = rich_cfg_dir / 'billing.key'
            rich_key.write_text(vkey_ok + '\n', encoding='utf-8')
            os.chmod(rich_key, 0o600)
            rich_cfg = resolve_tenant_billing_env({
                'PA_TENANT_BILLING_URL': f'http://127.0.0.1:{gw_port}/v1',
                'PA_TENANT_BILLING_MODEL': 'deepseek-chat',
                'PA_TENANT_BILLING_KEY_FILE': str(rich_key),
            }, tenant_mode=True, allow_loopback=True)
            t_app = Application(
                rich_rt, config_dir=rich_cfg_dir, demo=False, now=lambda: FIXED_NOW,
                tenant_id='t-rich',
                tenant_mode=True,
                tenant_billing=rich_cfg,
            )
            stack.callback(t_app.close)
            emoji_12k = '🚀' * 12000
            t_app.agent.web = mock.Mock()
            t_app.agent.web.fetch.side_effect = lambda u, **kw: {
                'status': 'ok', 'url': u, 'title': f'Emoji {u}',
                'text': emoji_12k, 'truncated': False, 'source_kind': 'x_public', 'x_meta': {'has_article': True},
            }
            # Verify raw unguarded 24,000-emoji default-JSON body exceeds billing gateway 256 KiB hard limit!
            raw_managed_probe = agent_mod.Agent._encode_request_bytes(
                [{'role': 'user', 'content': json.dumps({'a': emoji_12k, 'b': emoji_12k}, ensure_ascii=False)}],
                route_kind='managed', model_name='deepseek-chat',
            )
            self.assertGreater(len(raw_managed_probe), bg.MAX_GATEWAY_BODY_BYTES)
            orig_urlopen = agent_mod.urllib.request.OpenerDirector.open
            managed_wire_sizes = []

            def spy_open(self_opener, req, *a, **kw):
                if isinstance(req, agent_mod.urllib.request.Request) and req.data is not None:
                    managed_wire_sizes.append(len(req.data))
                return orig_urlopen(self_opener, req, *a, **kw)

            with mock.patch.object(agent_mod.urllib.request.OpenerDirector, 'open', spy_open):
                res_m = t_app.agent.chat(
                    '帮我对比解读 https://emoji.example.org/p1 和 https://emoji.example.org/p2',
                    'pa152-g-managed', channel=WX_OWNER, standalone_text=True,
                )
            self.assertIn('托管完成', res_m['reply'])
            self.assertTrue(managed_wire_sizes)
            self.assertLessEqual(managed_wire_sizes[0], MANAGED_BILLING_BODY_WORK_LIMIT_BYTES)
            self.assertEqual(len(upstream_calls), 1)
            self.assertLessEqual(int(upstream_calls[0].get('max_tokens', 1024)), 1024)

            # Insufficient balance -> HTTP 402 and ZERO new upstream calls!
            c_empty = tenants.create_tenant(t_root, 't-empty', grants=['chat'], image='personal-agent:local', offline_bootstrap=True)
            empty_rt = Path(c_empty['runtime_dir'])
            empty_cfg_dir = Path(c_empty['config_dir'])
            empty_key = empty_cfg_dir / 'billing.key'
            empty_key.write_text(vkey_empty + '\n', encoding='utf-8')
            os.chmod(empty_key, 0o600)
            empty_cfg = resolve_tenant_billing_env({
                'PA_TENANT_BILLING_URL': f'http://127.0.0.1:{gw_port}/v1',
                'PA_TENANT_BILLING_MODEL': 'deepseek-chat',
                'PA_TENANT_BILLING_KEY_FILE': str(empty_key),
            }, tenant_mode=True, allow_loopback=True)
            t_empty = Application(
                empty_rt, config_dir=empty_cfg_dir, demo=False, now=lambda: FIXED_NOW,
                tenant_id='t-empty',
                tenant_mode=True,
                tenant_billing=empty_cfg,
            )
            stack.callback(t_empty.close)
            before_up = len(upstream_calls)
            with self.assertRaises(ModelError) as ctx_402:
                t_empty.agent.chat('你好', 'pa152-g-402', channel=WX_OWNER, standalone_text=True)
            self.assertEqual(ctx_402.exception.http_status, 402)
            self.assertEqual(len(upstream_calls), before_up)

            # BYOK tenant: uses ONLY tenant's own API key/endpoint, respects 240 KiB limit, ZERO host credential calls!
            c_byok = tenants.create_tenant(t_root, 't-byok', grants=['chat'], image='personal-agent:local', offline_bootstrap=True)
            byok_app = Application(
                Path(c_byok['runtime_dir']), config_dir=Path(c_byok['config_dir']),
                demo=False, now=lambda: FIXED_NOW, tenant_id='t-byok', tenant_mode=True,
            )
            stack.callback(byok_app.close)
            byok_app.agent.base = 'https://byok.example.org/v1'
            byok_app.agent.model = 'byok-model'
            byok_app.agent.key = 'sk-tenant-byok-only'
            byok_app.agent.mode = 'model'
            byok_app.agent.web = mock.Mock()
            byok_app.agent.web.fetch.side_effect = lambda u, **kw: {
                'status': 'ok', 'url': u, 'title': 'BYOK Emoji',
                'text': emoji_12k, 'truncated': False, 'source_kind': 'x_public', 'x_meta': {'has_article': True},
            }
            byok_sent = []

            def fake_pinned(target_info, method, *, body=None, headers=None, **kw):
                byok_sent.append((len(body), dict(headers or {})))
                resp = {'choices': [{'message': {'content': '{"reply": "BYOK完成 [S1]", "actions": []}'}, 'finish_reason': 'stop'}]}
                return 200, {'content-type': 'application/json'}, json.dumps(resp).encode('utf-8')

            with mock.patch('server.net_security.resolve_and_validate_target', return_value=object()), \
                 mock.patch('server.net_security.pinned_request', side_effect=fake_pinned):
                res_byok = byok_app.agent.chat(
                    '帮我对比解读 https://emoji.example.org/b1 和 https://emoji.example.org/b2',
                    'pa152-g-byok', channel=WX_OWNER, standalone_text=True,
                )
            self.assertIn('BYOK完成', res_byok['reply'])
            self.assertEqual(len(byok_sent), 1)
            self.assertLessEqual(byok_sent[0][0], MANAGED_BILLING_BODY_WORK_LIMIT_BYTES)
            self.assertEqual(byok_sent[0][1]['Authorization'], 'Bearer sk-tenant-byok-only')
            self.assertEqual(len(upstream_calls), before_up)  # ZERO host billing gateway calls!

    # ------------------------------------------------------------------
    # Group H: Download integrity (short-read 8192->77, valid no-CL EOF, exact CL, gzip, 304, 2 MiB / 6 MiB / 16 MiB)
    # ------------------------------------------------------------------
    def test_h_download_integrity_short_read_gzip_limits_and_304(self):
        # 1) HTTP 200 declaring Content-Length: 8192 closing after 77 bytes -> remote_connection_drop, NEVER ok!
        short_body = b'<html><body><p>Truncated body after 77 bytes on wire...</p></body></html>'.ljust(77, b'x')[:77]
        self.assertEqual(len(short_body), 77)
        wire_short = (
            b'HTTP/1.1 200 OK\r\n'
            b'Content-Type: text/html; charset=utf-8\r\n'
            b'Content-Length: 8192\r\n'
            b'\r\n' + short_body
        )
        with self.assertRaises(WebError) as ctx_short:
            _run_wire('https://example.org/short', wire_short)
        self.assertEqual(ctx_short.exception.code, 'remote_connection_drop')
        self.assertEqual(ctx_short.exception.declared_bytes, 8192)
        self.assertEqual(ctx_short.exception.downloaded_bytes, 77)

        # End-to-end via WebAccess.fetch() -> status='error', NEVER registered as ok!
        web_e2e = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'])

        def _short_http_conn(*a, **kw):
            r = http.client.HTTPResponse(_FakeRawSocket(wire_short), method='GET')
            r.begin()
            c = mock.Mock()
            c.sock = None
            c.getresponse.return_value = r
            return c

        with mock.patch.object(web_access, 'open_socket', return_value=_FakeRawSocket(b'')), \
             mock.patch.object(web_access.http.client, 'HTTPConnection', side_effect=_short_http_conn), \
             mock.patch.object(web_access.ssl, 'create_default_context') as ssl_ctx:
            ssl_ctx.return_value.wrap_socket.side_effect = lambda s, **kw: s
            fetch_short = web_e2e.fetch('https://example.org/short')
        self.assertEqual(fetch_short['status'], 'error')
        self.assertEqual(fetch_short.get('error_kind'), 'remote_connection_drop')
        self.assertEqual(fetch_short.get('declared_bytes'), 8192)
        self.assertEqual(fetch_short.get('downloaded_bytes'), 77)

        # 2) Valid no-Content-Length EOF -> ok!
        ok_html = b'<html><body><p>Valid body with no Content-Length header.</p></body></html>'
        wire_nocl = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n' + ok_html
        res_nocl = _run_wire('https://example.org/nocl', wire_nocl)
        self.assertEqual(res_nocl['body'], ok_html)

        # 3) Exact Content-Length match -> ok!
        wire_exact = (
            b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n'
            + f'Content-Length: {len(ok_html)}\r\n\r\n'.encode('ascii')
            + ok_html
        )
        res_exact = _run_wire('https://example.org/exact', wire_exact)
        self.assertEqual(res_exact['body'], ok_html)

        # 4) Valid gzip -> ok! Truncated gzip (missing trailer) -> remote_connection_drop!
        gz_ok = gzip.compress(ok_html)
        wire_gz_ok = (
            b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n'
            + f'Content-Length: {len(gz_ok)}\r\n\r\n'.encode('ascii')
            + gz_ok
        )
        self.assertEqual(_run_wire('https://example.org/gz', wire_gz_ok)['body'], ok_html)

        gz_bad = gz_ok[:-6]
        wire_gz_bad = (
            b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\n'
            + f'Content-Length: {len(gz_bad)}\r\n\r\n'.encode('ascii')
            + gz_bad
        )
        with self.assertRaises(WebError) as ctx_gz:
            _run_wire('https://example.org/gzbad', wire_gz_bad)
        self.assertEqual(ctx_gz.exception.code, 'remote_connection_drop')

        # 5) HTTP 304 Not Modified with declared Content-Length and empty body -> NOT a short-read error!
        wire_304 = b'HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n'
        res_304 = _run_wire('https://example.org/cached', wire_304)
        self.assertEqual(res_304['status'], 304)
        self.assertEqual(res_304['body'], b'')

        # 6) Size boundaries: normal HTML > 2 MiB fails, WeChat HTML 2.5 MiB succeeds, PDF > 16 MiB fails!
        over_2m = b'<html><body>' + (b'A' * (web_access.MAX_BYTES + 1024)) + b'</body></html>'
        wire_over_2m = (
            b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n'
            + f'Content-Length: {len(over_2m)}\r\n\r\n'.encode('ascii')
            + over_2m
        )
        with self.assertRaises(WebError) as ctx_2m:
            _run_wire('https://example.org/huge.html', wire_over_2m)
        self.assertEqual(ctx_2m.exception.code, 'size_limit')

        wx_2_5m = b'<html><body><div id="js_content">' + (b'B' * (2_500_000)) + b'</div></body></html>'
        wire_wx = (
            b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n'
            + f'Content-Length: {len(wx_2_5m)}\r\n\r\n'.encode('ascii')
            + wx_2_5m
        )
        res_wx = _run_wire('https://mp.weixin.qq.com/s/valid-big-wx', wire_wx)
        self.assertEqual(len(res_wx['body']), len(wx_2_5m))

        wire_pdf_over = (
            b'HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n'
            + f'Content-Length: {web_access.MAX_PDF_BYTES + 1024}\r\n\r\n'.encode('ascii')
            + b'%PDF-1.7\n'
        )
        with self.assertRaises(WebError) as ctx_pdf:
            _run_wire('https://example.org/huge.pdf', wire_pdf_over, pdf_max_bytes=web_access.MAX_PDF_BYTES)
        self.assertEqual(ctx_pdf.exception.code, 'size_limit')


class TestPA152SecondRound(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        tmp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.app = Application(Path(tmp), demo=False, now=lambda: FIXED_NOW)
        self.addCleanup(self.app.close)
        self.agent = self.app.agent
        self.agent.default_mode = self.agent.mode = 'model'
        self.agent.base, self.agent.model, self.agent.key = 'https://synthetic.invalid/v1', 'stub', 'fixture'
        self.agent.harnesses = None
        self.agent.web = mock.Mock()

    def capture_default(self, reply='整理完成'):
        captured = []
        def respond(req, **kwargs):
            captured.append(req.data)
            plan = json.dumps({'reply': reply, 'actions': []})
            return io.BytesIO(json.dumps({'choices': [
                {'message': {'content': plan}, 'finish_reason': 'stop'},
            ]}).encode())
        self.stack.enter_context(mock.patch.object(agent_mod.urllib.request.OpenerDirector, 'open', side_effect=respond))
        return captured

    def recent_for_next_turn(self, channel, *, limit=4):
        store = self.app.store
        # Unfinished probes give the history query a real cursor and never enter its results.
        seq = store.db.execute('SELECT count(*) FROM messages').fetchone()[0]
        raw, _ = store.ingest(channel, f'cursor-{seq}', '追问')
        store.record_message_provenance(raw['id'], channel, verified_owner=True, is_standalone=True)
        return self.agent._recent_channel_read_urls(channel, raw_id=raw['id'], verified_owner=True, limit=limit)

    def test_tier4_transport_binds_exact_multisource_excerpts(self):
        a = self.agent
        a.harnesses = mock.Mock()
        a.harnesses.active_snapshot.return_value = ('antigravity-local', 1)
        a._saved_host_model_config = (a.base, a.model, a.key)
        captured = self.capture_default('第一份 [S1] 和第二份 [S2]')
        for short in (False, True):
            sources = _TurnWebSources(host_long_read=True)
            for i in (1, 2):
                text = (('😀' * 12 + '中\x01') * 2240) + f'TAIL-{i}'
                if short:
                    text = '短' if i == 1 else ('😀' * 64000 + 'TAIL-2')
                a._register_web_source(sources, {
                    'kind': 'page_text', 'url': f'https://fixture.example/{i}',
                    'text': text, 'title': f'Doc{i}', 'truncated': False,
                }, public_source=True)
            result, sent = a._attempt_tier4_public_web_fallback(
                user_text='OWNER_NOTE', collected_sources=sources,
                orig_attempt={'active_target': 'antigravity-local', 'active_version': 1},
                outer_exc=ModelError('fixture', kind='provider_timeout'),
                failure_hops=[{'kind': 'provider_timeout'}], allow_failover=True,
            )
            self.assertIn('[S2]', result['reply'])
            wire = captured[-1]
            self.assertLessEqual(len(wire), agent_mod.HOST_DEFAULT_BODY_WORK_LIMIT_BYTES)
            user = json.loads(wire)['messages'][1]['content']
            self.assertNotIn('OWNER_NOTE', user)
            header1, header2 = '\n\n[S1] 网页正文 · Doc1\n', '\n\n[S2] 网页正文 · Doc2\n'
            self.assertEqual(user.split(header1)[1].split(header2), [src['text'] for src in sent])
            for original, src in zip(sources, sent):
                self.assertEqual(src['truncated'], src['text'] != original['text'])
                self.assertTrue(src['text'].endswith(original['text'][-6:]))
            if not short:
                self.assertTrue(all(src['truncated'] for src in sent))
                self.assertTrue(a._turn.byte_budget_trimmed)
        self.assertEqual(len(captured), 2)

        verbose = [dict(source_id=f'S{i}', title='t' * 140, text='x' * 50000) for i in range(1, 4)]
        msgs, sent = a._build_tier4_public_web_messages('', verbose, host_long_read=True)
        self.assertEqual(len(sent), 3)
        self.assertLessEqual(len('\n'.join(m['content'] for m in msgs)), HOST_TIER4_MAX_PROMPT_CHARS)

    def test_fitter_prefetch_two_pairs_lean_and_protected_minimum(self):
        a = self.agent
        text = ('\x01😀\\"' * 1800) + 'END'
        sid = {'url': 'https://fixture.example/page', 'source_id': 'S1', 'kind': 'page_text',
               'text': text, 'coverage_note': '完整送入全文'}
        ctx = {'allow_writes': True, 'message': '保留原问题', 'history': []}
        result = [{'tool': 'web_fetch', 'page': sid}]
        pairs = []
        for entry in ({'tool': 'read_file', 'file': {'entry_id': 'f', 'excerpt': text}},
                      {'tool': 'gemini_analyze', 'entry_id': 'f', 'text': text[::-1]}):
            pairs.append(({'role': 'assistant', 'content': json.dumps({'tool_calls': [{'tool': entry['tool']}]})},
                          {'role': 'user', 'content': json.dumps({'untrusted_tool_results': [entry]}, ensure_ascii=False)}))
        full = [{'role': 'system', 'content': agent_mod.SYSTEM},
                {'role': 'user', 'content': json.dumps({**ctx, 'untrusted_tool_results': result}, ensure_ascii=False)}]
        for pair in pairs:
            full.extend(pair)
        lean = a._build_lean_synthesis_messages(ctx, pairs, prefetch_results=result)
        for msgs in (full[:2], full[:4], full, lean):
            for route in ('default', 'harness'):
                sources = [sid.copy()]
                files = [{'entry_id': 'f', 'text': value, 'source_truncated': False} for value in (text, text[::-1])]
                before = json.dumps(msgs)
                limit = len(a._encode_request_bytes([msgs[0]], route_kind=route)) + 3600
                fitted, changed = a._fit_messages_to_byte_limit(
                    msgs, max_bytes=limit, route_kind=route, collected_sources=sources, file_evidence=files)
                self.assertTrue(changed)
                self.assertEqual(before, json.dumps(msgs))
                self.assertEqual([m['role'] for m in fitted], [m['role'] for m in msgs])
                self.assertEqual(fitted[::2], msgs[::2])  # system and both assistant plans
                doc = json.loads(fitted[1]['content'])
                self.assertEqual(doc['allow_writes'], msgs is not lean)
                self.assertEqual(doc['message'], ctx['message'])
                seen = doc['untrusted_tool_results'][0]['page']
                self.assertEqual(sources[0], seen)
                self.assertTrue(seen['truncated'])
                self.assertNotIn('完整送入', seen['coverage_note'])
                self.assertEqual([e['source_truncated'] for e in files], [len(msgs) >= 4, len(msgs) >= 6])
                self.assertLessEqual(len(a._encode_request_bytes(fitted, route_kind=route)), limit)
                with self.assertRaises(ModelError) as small:
                    a._fit_messages_to_byte_limit(msgs, max_bytes=8, route_kind=route, collected_sources=[sid])
                self.assertEqual(small.exception.http_status, 413)
                self.assertNotIn('truncated', sid)
        doc = dict(ctx, history=[{'text': '😀' * 5000}],
                   untrusted_tool_results=[{'tool': 'web_fetch', 'page': dict(sid, text='exact evidence')}])
        messages = [{'role': 'user', 'content': json.dumps(doc, ensure_ascii=False)}]
        fitted, _ = a._fit_messages_to_byte_limit(messages, max_bytes=1200, route_kind='default')
        sent = json.loads(fitted[0]['content'])
        self.assertEqual(sent['untrusted_tool_results'], doc['untrusted_tool_results'])
        self.assertTrue(sent['allow_writes'])
        protected = [{'role': 'user', 'content': '用户原话' * 500}]
        with self.assertRaises(ModelError):
            a._fit_messages_to_byte_limit(protected, max_bytes=400, route_kind='default')

    def test_image_turn_wire_budget_preserves_caption_authority(self):
        captured = self.capture_default()
        items = [{'seq': i, 'request_id': f'r{i}', 'fingerprint': f'fp{i}', 'analysis': '图片',
                  'extract': {'description': '图片' + '😀' * 1998, 'visible_text': '😀' * 4000,
                              'uncertainties': '中' * 500, 'key_entities': ['对象']}} for i in range(8)]
        for trusted in (False, True):
            self.agent.image_turn(channel=WX_OWNER, message_id=f'img-{trusted}',
                                  extracted_items=items, caption='图片上有什么', caption_trusted=trusted)
            self.assertEqual(len(captured), 1 + int(trusted))
            self.assertLessEqual(len(captured[-1]), agent_mod.HOST_DEFAULT_BODY_WORK_LIMIT_BYTES)
            messages = json.loads(captured[-1])['messages']
            self.assertEqual(messages[0]['content'], agent_mod.SYSTEM)
            ctx = json.loads(messages[1]['content'])
            self.assertEqual(ctx['allow_writes'], trusted)
            self.assertEqual(ctx['message'], '图片上有什么' if trusted else '')
            objs = ctx['untrusted_content_object']
            self.assertEqual([obj['seq'] for obj in objs if obj['kind'] == 'image'], list(range(8)))
            self.assertTrue(all(obj['truncated'] for obj in objs if obj['kind'] == 'image'))
            if not trusted:
                self.assertEqual(objs[-1]['kind'], 'untrusted_caption')

    def test_character_budgets_and_page_coverage(self):
        single = '  HEADER' + 'a' * 6000 + 'NEEDLE' + 'b' * 2500 + 'END  '
        for text in (single, single.replace('bbb', 'b\nb')):
            for budget in (-1, 0, 1, 7, 8, 23, 379, 380, 999, 1200, 1599, 8096, len(text), 256000):
                for query in ('', 'NEEDLE'):
                    for fn in (select_deep_read_excerpts, select_file_excerpts,
                               lambda t, q, budget: inbox_mod._sample_single_page_text(t, budget, query=q)):
                        out, clipped = fn(text, query, budget=budget)[:2]
                        self.assertLessEqual(len(out), max(0, budget))
                        self.assertEqual(clipped, budget < len(text))
                        if not clipped:
                            self.assertEqual(out, text)
                        elif budget >= 1000:
                            self.assertGreaterEqual(len(out), int(.95 * budget))
                            if query:
                                self.assertIn(query, out)
        for fn, width in ((select_file_excerpts, 380), (select_deep_read_excerpts, 480)):
            text = 'A' * (25 * width - 4) + 'QUERYMARK' + 'B' * 9000 + 'FARHIT' + 'C' * 15000 + 'TAIL'
            out = fn(text, 'QUERYMARK FARHIT', budget=3200)[0]
            self.assertIn('QUERYMARK', out)
            self.assertIn('FARHIT', out)
            self.assertTrue(out.endswith('TAIL'))
            self.assertTrue(all(span in text for span in out.split('\n...\n')))
        for n in (1, 2, 3, 10, 74):
            hit = max(1, n // 3)
            pages = [{'page': i, 'text': (single if i == 1 else 'text' * 35) + (' FINDME' if i == hit else '')}
                     for i in range(1, n + 1)]
            complete = '\n\n'.join(f"[第 {p['page']} 页]\n{p['text'].strip()}" for p in pages)
            for budget in (0, 1, 8, 9, 20, 800, 1200, len(complete) - 1, len(complete), 256000):
                out, cov, clipped, nums = inbox_mod.sample_pdf_pages_with_selection({}, pages, budget, query='FINDME')
                self.assertLessEqual(len(out), budget)
                self.assertEqual(clipped, len(complete) > budget)
                actual = [int(x) for x in re.findall(r'^\[第 (\d+) 页\]\n(?=[^\n])', out, re.M)]
                self.assertEqual(actual, nums if clipped else list(range(1, n + 1)))
                if clipped:
                    self.assertIn(f'{len(out):,} 字', cov)
                    if budget >= 800:
                        self.assertGreaterEqual(len(out), budget - 2)
                        self.assertIn('FINDME', out)
                else:
                    self.assertEqual(out, complete)

        # The physical byte size of a BOM-bearing file cannot prove its extraction was cut.
        raw_file = b'\xef\xbb\xbf' + b'A' * inbox_mod.MAX_TEXT
        saved = self.app.inbox.upload({'source': 'manual', 'request_id': 'exact-bom',
            'file': {'name': 'exact.txt', 'content_type': 'text/plain',
                     'data_base64': base64.b64encode(raw_file).decode()}})
        eid = saved['entry']['id']
        result, _ = self.agent._execute_tool({'tool': 'read_file', 'entry_id': eid, 'offset': 32000},
                channel=WX_OWNER, before_message_id='fixture', allowed_files={eid}, collected_sources=[])
        self.assertEqual(result['file']['excerpt'], 'A' * 8000)
        self.assertFalse(result['file']['excerpt_truncated'])
        self.assertFalse(result['file'].get('preview_truncated', False))
        pdf = {'status': 'ready', 'total_pages': 1, 'pages_parsed': 1, 'stop_reason': 'char_limit',
               'pages': [{'page': 1, 'text': 'available fragment', 'truncated': True}]}
        with mock.patch('server.pdf_worker.extract_pdf_structured', return_value=pdf):
            page = WebAccess()._extract_public_pdf(b'%PDF-fixture', 'https://fixture.example/p.pdf', 10**10)
        self.assertTrue(page['truncated'])
        self.assertIn('available fragment', page['text'])

    def test_redirect_history_and_legacy_footer_provenance(self):
        a = self.agent
        original, final = 'https://fixture.example/original', 'https://fixture.example/final'
        def requester(u, *args, **kw):
            if u == original:
                return {'status': code, 'headers': {'location': final}, 'body': b''}
            self.assertEqual(u, final)
            return {'status': 200, 'headers': {'content-type': 'text/plain'}, 'body': b'R' * 45000}
        a.web = WebAccess(resolver=lambda *args: ['93.184.216.34'], requester=requester)
        model = self.stack.enter_context(mock.patch.object(a, '_request_model', return_value={'reply': '材料 [S1]', 'actions': []}))
        for code in (301, 302):
            for i, follow in enumerate((original, final, '')):
                ch = f'wechat:r2-{code}-{i}'
                a.chat('解读 ' + original, 'first', channel=ch, standalone_text=True)
                self.assertEqual(self.recent_for_next_turn(ch), ([final], {original, final}))
                a.chat('第77节尾注 ' + follow, 'next', channel=ch, standalone_text=True)
                doc = json.loads(model.call_args.args[0][1]['content'])
                self.assertEqual(doc['untrusted_tool_results'][0]['page']['text'], 'R' * 45000)
        ch = 'wechat:legacy'
        url = 'https://fixture.example/real'
        private = 'https://x.com/owner/status/123'
        def record(mid, result):
            row, _ = self.app.store.ingest(ch, mid, '读资料')
            self.app.store.record_message_provenance(row['id'], ch, verified_owner=True, modality='text',
                    is_standalone=True, is_synthetic=False, memory_eligible=True, created_at=FIXED_NOW.isoformat())
            self.app.store.finish(row['id'], result)
            return row['id']
        footer = f'回答\n\n来源：\n[S1] 已读正文（仅搜索摘要）\n{original}\n[S2] 标题（已读正文，有截断）\n{url}\n[S3] 帖子（已读正文）\n{private}'
        record('legacy', {'reply': footer})
        self.assertEqual(self.recent_for_next_turn(ch), ([], set()))
        record('legacy-read', {'reply': footer, 'untrusted_object_used': True})
        self.assertEqual(self.recent_for_next_turn(ch), ([url], {url}))
        current = record('empty', {'read_public_urls': [], 'reply': footer})
        self.assertEqual(self.recent_for_next_turn(ch, limit=1), ([], set()))
        self.assertFalse(a._channel_owner_standalone_verified(channel=WX_OWNER, verified_owner=True, message_id=current))
        source, _ = self.app.store.ingest('debug', 'item-source', '事项')
        item = self.app.store.create_item(source['id'], '事项')
        model.side_effect = [{'tool_calls': [{'tool': 'web_fetch', 'url': final}]},
                             {'reply': '资料 [S1]', 'actions': []}]
        selected = a.chat('查看事项相关资料', 'item-read', item_id=item['id'])
        self.assertIn('（已读正文', selected['reply'])
        self.assertEqual(self.recent_for_next_turn('debug'), ([], set()))
        self.app.meta_set('memory_context_floor', '99999')
        self.assertEqual(self.recent_for_next_turn(ch), ([], set()))

    def test_archive_direct_return_and_private_x_history(self):
        a = self.agent
        gateway = self.app.im_gateway
        def send(connector, mid, text):
            return gateway.receive_message({'connector_id': connector, 'sender_id': 'owner',
                                            'message_id': mid, 'text': text})
        for connector in ('telegram', 'slack'):
            with mock.patch.object(a, '_request_model', return_value={'reply': '你好', 'actions': []}):
                send(connector, 'bind', '你好')
        channel = channel_for('telegram', 'owner')
        eid, _, arch_url = _seed_archived_doc(self.app, channel=channel)
        calls = []
        def model(msgs, **kw):
            doc = json.loads(msgs[1]['content'])
            calls.append(doc.get('archived_files', []))
            if len(calls) == 1:
                return {'tool_calls': [{'tool': 'gemini_analyze', 'entry_id': eid}]}
            return {'reply': '已整理', 'actions': []}
        # Finding the archive only places a short preview in context.
        with mock.patch.object(a, '_request_model', return_value={'reply': '文件已归档', 'actions': []}):
            send('telegram', 'preview', arch_url)
        self.assertEqual(self.recent_for_next_turn(channel), ([], set()))
        provider = mock.Mock()
        provider.in_cooldown.return_value = 0
        def analyze(operation, params, **kwargs):
            self.assertEqual(operation, 'analyze')
            self.assertIn('VERIFIED_ARCHIVED_TAIL_74', base64.b64decode(params['data_base64']).decode())
            return {'text': '第七十四页结论 VERIFIED_ARCHIVED_TAIL_74'}
        provider.tool.side_effect = analyze
        with mock.patch.object(a, '_request_model', side_effect=model), mock.patch.object(a, 'gemini_api', provider):
            direct = send('telegram', 'first', arch_url)
            self.assertIn('VERIFIED_ARCHIVED_TAIL_74', direct['reply'])
            self.assertEqual(len(calls), 1)
            self.assertEqual([f['entry_id'] for f in calls[0]], [eid])
            provider.tool.assert_called_once()
            self.assertEqual(self.recent_for_next_turn(channel)[0], [arch_url])
            self.assertTrue(send('telegram', 'first', arch_url)['replayed'])
            for connector in ('telegram', 'slack'):
                send(connector, 'follow', '那篇讲义最后说了什么？')
            self.assertEqual([f['entry_id'] for f in calls[1]], [eid])
            self.assertEqual(calls[2], [])
            a.web.fetch.assert_not_called()

        # Non-public x_private source MUST write read_public_urls=[] and never enter follow-up history.
        url = 'https://x.com/owner/status/123'
        a.web.fetch.return_value = {'status': 'ok', 'url': url, 'text': '私有回复', 'source_kind': 'x_private', 'x_meta': {}}
        with mock.patch.object(a, '_request_model', return_value={'reply': '回复 [S1]', 'actions': []}):
            a.chat('读正文 ' + url, 'private', channel='wechat:r2-private', standalone_text=True)
        self.assertEqual(self.recent_for_next_turn('wechat:r2-private'), ([], set()))
        with self.app.store.read_connection() as conn:
            row = conn.execute("SELECT result FROM messages WHERE external_id='private'").fetchone()
        self.assertEqual(json.loads(row['result'])['read_public_urls'], [])

    def test_im_save_only_and_search_snippet_do_not_establish_a_read(self):
        a = self.agent
        url = 'https://fixture.example/resource'
        def send(mid, text):
            return self.app.im_gateway.receive_message({
                'connector_id': 'feishu', 'sender_id': 'owner', 'message_id': mid, 'text': text,
            })
        reply = {'reply': '已收到', 'actions': []}
        with mock.patch.object(a, '_request_model', return_value=reply):
            send('bind', '你好')
        a.web.search.return_value = {'status': 'ok', 'results': [
            {'url': url, 'title': '讲义', 'snippet': '只有检索摘要'},
        ]}
        a.web.fetch.return_value = {'status': 'error', 'url': url, 'error': '正文不可用'}
        channel = channel_for('feishu', 'owner')
        for i, instruction in enumerate(('只保存这个链接', '请仅保存，不要打开')):
            with self.subTest(instruction=instruction), mock.patch.object(a, '_request_model', side_effect=[
                    {'tool_calls': [{'tool': 'web_fetch', 'url': url}, {'tool': 'web_search', 'query': '讲义'}]},
                    {'reply': '已保存', 'actions': [
                        {'op': 'create_item', 'kind': 'note', 'title': '讲义', 'facts': [url]},
                    ]},
            ]):
                saved = send(f'save-{i}', instruction + ' ' + url)
                self.assertEqual(saved['items'][0]['facts'], [url])
        a.web.fetch.assert_not_called()
        a.web.search.assert_not_called()
        self.assertEqual(self.recent_for_next_turn(channel), ([], set()))
        with mock.patch.object(a, '_request_model', side_effect=[
                {'tool_calls': [{'tool': 'web_search', 'query': '讲义'}]}, {'reply': '摘要 [S1]', 'actions': []},
        ]):
            summary = send('snippet', '搜索讲义')
        self.assertIn('（仅搜索摘要）', summary['reply'])
        a.web.search.assert_called_once()
        a.web.fetch.assert_called_once()
        self.assertEqual(self.recent_for_next_turn(channel), ([], set()))
        a.web.fetch.reset_mock()
        with mock.patch.object(a, '_request_model', return_value=reply):
            send('follow', '那篇讲义最后说了什么？')
        a.web.fetch.assert_not_called()
        a.web.fetch.return_value = {'status': 'ok', 'url': url, 'text': '实际正文'}
        with mock.patch.object(a, '_request_model', side_effect=[
                {'tool_calls': [{'tool': 'web_fetch', 'url': url}]}, {'reply': '正文 [S1]', 'actions': []},
        ]):
            send('read-then-save', '阅读后只保存结论 ' + url)
        a.web.fetch.assert_called_once()

    def test_im_file_replay_and_preview_end_at_40000_characters(self):
        channel = channel_for('dingtalk', 'owner')
        def send(mid, text):
            return self.app.im_gateway.receive_message({
                'connector_id': 'dingtalk', 'sender_id': 'owner', 'message_id': mid, 'text': text,
            })
        with mock.patch.object(self.agent, '_request_model', return_value={'reply': '你好', 'actions': []}):
            send('bind', '你好')
        for size in (39999, 40000, 40001):
            with self.subTest(size=size):
                body = '字' * (size - 1) + '尾'
                payload = {'connector_id': 'dingtalk', 'request_id': f'preview-{size}', 'file': {
                    'name': '讲义.txt', 'content_type': 'text/plain',
                    'data_base64': base64.b64encode(body.encode('utf-8-sig')).decode('ascii'),
                }}
                upload = self.app.im_gateway.upload_file(payload)
                eid = upload['entry']['id']
                self.assertEqual(upload['entry']['source'], 'im_file')
                retry = self.app.im_gateway.upload_file(payload)
                self.assertTrue(retry['replayed'])
                self.assertEqual(retry['entry']['id'], eid)
                # Upload targets the shared inbox. Seed the channel's file receipt separately.
                parent, _ = self.app.store.ingest(channel, f'attachment-{size}', '收到讲义')
                self.app.store.register_channel_object(
                    channel=channel, parent_message_id=parent['external_id'], message_id=parent['id'],
                    seq=0, kind='file', object_ref=eid, filename='讲义.txt', parse_status='ready',
                )
                offset = 32000
                with mock.patch.object(self.agent, '_request_model', side_effect=[
                        {'tool_calls': [{'tool': 'read_file', 'entry_id': eid, 'offset': offset}]},
                        {'reply': '已读取文件结尾', 'actions': []},
                ]) as model:
                    send(f'read-{size}', '继续看讲义文件末尾')
                result, = json.loads(model.call_args.args[0][-1]['content'])['untrusted_tool_results']
                self.assertTrue(result['ok'])
                info = result['file']
                self.assertEqual(info['extracted_chars'], min(size, 40000))
                self.assertEqual(info['excerpt'], body[offset:40000])
                self.assertFalse(info['has_more'])
                self.assertIsNone(info['next_offset'])
                self.assertEqual(info['excerpt_truncated'], size > 40000)
                self.assertEqual(info.get('preview_truncated', False), size > 40000)
                self.assertEqual('预览' in info.get('coverage_note', ''), size > 40000)

    def test_incomplete_im_turns_retain_original_read_permissions(self):
        a, store = self.agent, self.app.store
        channel = channel_for('slack', 'owner')
        def send(mid, text, **flags):
            return self.app.im_gateway.receive_message({
                'connector_id': 'slack', 'sender_id': 'owner', 'message_id': mid, 'text': text, **flags,
            })
        text = '解读 https://fixture.example/doc'
        with mock.patch.object(a, '_request_model', side_effect=ModelError('离线测试中断', kind='bad_json')):
            with self.assertRaises(ModelError):
                send('bind', text)
            with self.assertRaises(ModelError):
                send('pending', text, modality='voice', pending_file_import=True)
        with mock.patch.object(a, '_request_model', return_value={'reply': '请提供链接', 'actions': []}):
            send('bind', text)
            send('pending', text, modality='voice')
            for label, origin, synthetic, verified in (
                    ('old-pending', channel, False, False),
                    ('synthetic', channel, True, True),
                    ('wrong-channel', WX_OWNER, False, True)):
                row, _ = store.ingest(channel, label, text)
                store.record_message_provenance(row['id'], origin, verified_owner=verified,
                                                is_standalone=True, is_synthetic=synthetic, modality='voice')
                self.assertFalse(a._channel_owner_standalone_verified(
                    channel=origin, message_id=row['id'], verified_owner=True))
                send(label, text, modality='voice')
                self.assertEqual(store.message_result(row['id'])['read_public_urls'], [])
        a.web.fetch.assert_not_called()

    def test_http_framing_and_harness_exact_encoder(self):
        url = 'http://fixture.example/doc'
        for code in (101, 103, 204, 304):
            hdr = f'HTTP/1.1 {code} empty\r\nContent-Length: 99999999\r\nContent-Encoding: gzip\r\n\r\n'
            self.assertEqual(_run_wire(url, hdr.encode(), status_override=str(code))['body'], b'')
        chunked = (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 99999999\r\n\r\n'
                   b'4\r\nbody\r\n0\r\n\r\n')
        self.assertEqual(_run_wire(url, chunked)['body'], b'body')
        for coding in ('identity', 'x-chunked'):
            hdr = f'HTTP/1.1 200 OK\r\nTransfer-Encoding: {coding}\r\nContent-Length: 99\r\n\r\n'
            with self.assertRaises(WebError):
                _run_wire(url, hdr.encode() + b'body')
        compressed = gzip.compress(b'body' * 60)
        for received in (compressed, compressed[:-5]):
            declared = len(compressed) + 17
            hdr = f'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {declared}\r\n\r\n'
            with self.assertRaises(WebError) as exc:
                _run_wire(url, hdr.encode() + received, status_override=object())
            self.assertEqual(exc.exception.code, 'remote_connection_drop')
            self.assertEqual(exc.exception.declared_bytes, declared)
            self.assertEqual(exc.exception.downloaded_bytes, len(received))
        h = harnesses.Harnesses(Path(self.app.store.path).parent, lambda k: '', lambda k, v: None)
        self.assertEqual(harnesses.HARNESS_RUN_MAX_BODY_BYTES, harness_worker.MAX_BODY)
        msgs = [{'role': 'user', 'content': '中😀\x01"'}]
        msgs[0]['content'] += 'x' * (harness_worker.MAX_BODY - len(harnesses.encode_run_payload(msgs)))
        with mock.patch.object(h, 'endpoint', return_value=('https://synthetic.invalid', 'fixture')) as endpoint, \
             mock.patch.object(h, '_request_direct_resilient', return_value={'result': {}}) as transport:
            h.run('antigravity-local', msgs)
            wire = transport.call_args.args[2]
            self.assertEqual(wire, harnesses.encode_run_payload(msgs))
            self.assertEqual(len(wire), harness_worker.MAX_BODY)
            msgs[0]['content'] += 'x'
            with self.assertRaises(harnesses.HarnessError) as exc:
                h.run('antigravity-local', msgs)
            self.assertEqual(exc.exception.http_status, 413)
            self.assertFalse(exc.exception.body_sent)
            self.assertEqual((endpoint.call_count, transport.call_count), (1, 1))

    def test_large_article_both_providers_and_unknown_preview_size(self):
        url = 'https://x.com/author/status/2130198795678015606'
        for provider in ('fx', 'syndication'):
            def read(blocks, *, preview=False):
                fx = _build_fx_article_payload(blocks, preview_only=preview)
                syn = json.dumps({'id_str': '2130198795678015606', 'user': {'name': 'Author'},
                                  'article': json.loads(fx)['tweet']['article']}).encode()
                def download(u, d):
                    if provider == 'syndication' and 'api.fxtwitter' in u:
                        raise WebError('fixture')
                    return u, 'application/json', fx if provider == 'fx' else syn
                return x_public.fetch_public_x_status(download, url, 10**10, max_text=256000)
            lead, tail = 'Opening', 'TRUE_ARTICLE_TAIL'
            pad = 'A' * 305000
            # Keep preview_text and outer header identical when calculating the exact omitted length.
            small = read([lead, 'A', tail])
            for blocks in ([lead, pad, tail], [lead, pad + '\n\n' + tail]):
                big = read(blocks)
                self.assertTrue(big['truncated'])
                self.assertEqual(big['full_chars'], len(small['text']) + len(pad) - 1)
                self.assertLessEqual(len(big['text']), 256000)
                self.assertIn(tail, big['text'])
            preview = read([lead], preview=True)
            self.assertTrue(preview['truncated'])
            self.assertIsNone(preview['full_chars'])

    def test_tool_parameters_cannot_select_host_profile(self):
        a = self.agent
        url = 'https://fixture.example/file'
        for tenant, managed in ((False, False), (True, False), (False, True)):
            a.tenant_mode, a.managed_billing = tenant, managed
            a.web.fetch.return_value = {'status': 'ok', 'url': url, 'text': 'R' * 100000}
            a.web.search.return_value = {'status': 'ok', 'results': [{'url': url, 'title': '文件'}]}
            for tool, cap in (('web_search', 1800), ('web_fetch', 3600)):
                sources = _TurnWebSources()
                call = {'tool': tool, 'url': url, 'query': 'docs', 'max_text': 256000,
                        'host_long_read': True, 'budget_limit': 96000, 'page_budget': 64000}
                result, _ = a._execute_tool(call, channel=WX_OWNER, before_message_id='synthetic',
                                            allowed_files=set(), collected_sources=sources)
                page = result['results'][0] if tool == 'web_search' else result['page']
                self.assertLessEqual(len(page['text']), cap)
                self.assertTrue(page['truncated'])
                self.assertEqual(sources.budget_limit, 6000)
                self.assertFalse(sources.host_long_read)
                self.assertNotEqual(a.web.fetch.call_args.kwargs.get('max_text'), 256000)


class TestPA152UniversalIMBoundaries(unittest.TestCase):
    """OpenPersonalAgent multi-IM connector boundaries (Telegram/Discord/Feishu/Slack/DingTalk) & debug channel."""

    def test_universal_im_same_source_followup_and_connector_isolation(self):
        lecture_url = 'https://lecture.example.org/im-rlhf-77'
        other_url = 'https://lecture.example.org/im-other-doc'
        html_55k = _build_lecture_html(
            77, 720,
            {1: 'IM_HEAD_S01', 77: 'IM_TAIL_S77_UNIQUE'},
        )
        platforms = ('telegram', 'discord', 'feishu', 'slack', 'dingtalk')

        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-im'
            app.agent.mode = 'model'

            fetch_log = []

            def requester(url, address, timeout, max_bytes, **kw):
                fetch_log.append(url)
                if url == lecture_url:
                    return {'status': 302, 'headers': {'location': lecture_url + '/final'}, 'body': b''}
                return {'status': 200, 'headers': {'content-type': 'text/html; charset=utf-8'}, 'body': html_55k}

            app.agent.web = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=requester)
            captured = []

            def model_stub(messages, **kw):
                captured.append(messages)
                doc = json.loads(messages[-1]['content'])
                utr = doc.get('untrusted_tool_results') or []
                txt = utr[0]['page']['text'] if utr and isinstance(utr[0].get('page'), dict) else ''
                marks = re.findall(r'IM_(?:HEAD|TAIL)_[A-Z0-9_]+', txt)
                return {'reply': ('命中：' + ', '.join(marks) + ' [S1]') if marks else '请提供链接。', 'actions': []}

            sender_id = 'shared-owner-id-42'
            for plat in platforms:
                app.im_gateway.register_connector({
                    'connector_id': plat, 'platform': plat,
                    'display_name': plat.title(), 'capabilities': ['text', 'push_outbox'],
                })

            with mock.patch.object(app.agent, '_request_model', side_effect=model_stub):
                for plat in platforms:
                    with self.subTest(platform=plat):
                        # 1) First bind message + its duplicate replay MUST NOT elevate to verified_owner!
                        fetch_log.clear()
                        bind_payload = {
                            'connector_id': plat, 'platform': plat,
                            'sender_id': sender_id, 'message_id': f'{plat}-bind-0',
                            'text': f'帮我解读 {lecture_url}',
                        }
                        res_bind = app.im_gateway.receive_message(bind_payload)
                        self.assertEqual(fetch_log, [])  # First bind is NOT standalone verified!
                        self.assertNotIn('read_public_urls', res_bind)
                        res_bind_dup = app.im_gateway.receive_message(bind_payload)
                        self.assertTrue(res_bind_dup['replayed'])
                        self.assertEqual(fetch_log, [])
                        self.assertNotIn('read_public_urls', res_bind_dup)

                        # 2) Stranger on same connector rejected with PermissionError (401 in HTTP)!
                        with self.assertRaises(PermissionError):
                            app.im_gateway.receive_message({
                                'connector_id': plat, 'platform': plat,
                                'sender_id': 'stranger-999', 'message_id': f'{plat}-stranger',
                                'text': '那篇讲义第77节说了什么？',
                            })

                        # 3) Bound owner reads 55k lecture -> full tail delivered, internal fields stripped (live & replay)!
                        fetch_log.clear()
                        captured.clear()
                        read_payload = {
                            'connector_id': plat, 'platform': plat,
                            'sender_id': sender_id, 'message_id': f'{plat}-read-1',
                            'text': f'帮我详细解读 {lecture_url}',
                        }
                        r1 = app.im_gateway.receive_message(read_payload)
                        self.assertIn('IM_TAIL_S77_UNIQUE', r1['reply'])
                        self.assertEqual(fetch_log, [lecture_url, lecture_url + '/final'])
                        row = app.store.db.execute('SELECT result FROM messages WHERE channel=? AND external_id=?',
                                (channel_for(plat, sender_id), read_payload['message_id'])).fetchone()
                        stored = json.loads(row['result'])
                        self.assertEqual(stored['read_public_urls'], [lecture_url + '/final'])
                        self.assertEqual(stored['read_public_url_aliases'], {lecture_url: lecture_url + '/final'})
                        self.assertNotIn('read_public_urls', r1)
                        self.assertNotIn('read_public_url_aliases', r1)
                        r1_dup = app.im_gateway.receive_message(read_payload)
                        self.assertTrue(r1_dup['replayed'])
                        self.assertNotIn('read_public_urls', r1_dup)
                        self.assertNotIn('read_public_url_aliases', r1_dup)
                        self.assertEqual(fetch_log, [lecture_url, lecture_url + '/final'])

                        # 4) Same connector + same sender re-pasting URL -> host long-read hits tail!
                        captured.clear()
                        r2 = app.im_gateway.receive_message({
                            'connector_id': plat, 'platform': plat,
                            'sender_id': sender_id, 'message_id': f'{plat}-follow-repaste',
                            'text': f'第77节尾注是什么？ {lecture_url}',
                        })
                        self.assertIn('IM_TAIL_S77_UNIQUE', r2['reply'])
                        p2 = json.loads(captured[-1][-1]['content'])['untrusted_tool_results'][0]['page']
                        self.assertGreater(len(p2['text']), 40000)

                        # 5) Same connector + same sender omitting unique URL -> auto-resolves & hits tail!
                        captured.clear()
                        r3 = app.im_gateway.receive_message({
                            'connector_id': plat, 'platform': plat,
                            'sender_id': sender_id, 'message_id': f'{plat}-follow-omit',
                            'text': '那篇讲义第77节最后说了什么？',
                        })
                        self.assertIn('IM_TAIL_S77_UNIQUE', r3['reply'])

                        # 6) Group (direct_message=False) and quoted (quoted_assistant=True) MUST NOT auto-prefetch!
                        fetch_log.clear()
                        app.im_gateway.receive_message({
                            'connector_id': plat, 'platform': plat,
                            'sender_id': sender_id, 'message_id': f'{plat}-group',
                            'text': '那篇讲义第77节说了什么？',
                            'direct_message': False,
                        })
                        self.assertEqual(fetch_log, [])
                        app.im_gateway.receive_message({
                            'connector_id': plat, 'platform': plat,
                            'sender_id': sender_id, 'message_id': f'{plat}-quote',
                            'text': '那篇讲义第77节说了什么？',
                            'quoted_assistant': True,
                        })
                        self.assertEqual(fetch_log, [])

                        # Standalone owner voice may follow up. A pending import cannot reuse that read.
                        voice = {**read_payload, 'modality': 'voice', 'message_id': f'{plat}-voice',
                                 'text': '那篇讲义最后说了什么？'}
                        self.assertIn('IM_TAIL_S77_UNIQUE', app.im_gateway.receive_message(voice)['reply'])
                        self.assertEqual(fetch_log, [lecture_url + '/final'])
                        for modality in ('text', 'voice'):
                            fetch_log.clear()
                            app.im_gateway.receive_message({**voice, 'modality': modality, 'pending_file_import': True,
                                                           'message_id': f'{plat}-pending-{modality}'})
                            self.assertEqual(fetch_log, [])

                # 7) Same sender_id on a FRESH connector (never read lecture_url) MUST NOT inherit from telegram!
                app.im_gateway.register_connector({
                    'connector_id': 'fresh-tg', 'platform': 'telegram',
                    'display_name': 'Fresh TG', 'capabilities': ['text'],
                })
                app.im_gateway.receive_message({
                    'connector_id': 'fresh-tg', 'platform': 'telegram',
                    'sender_id': sender_id, 'message_id': 'ftg-bind', 'text': '你好',
                })
                fetch_log.clear()
                app.im_gateway.receive_message({
                    'connector_id': 'fresh-tg', 'platform': 'telegram',
                    'sender_id': sender_id, 'message_id': 'ftg-omit',
                    'text': '那篇讲义第77节说了什么？',
                })
                self.assertEqual(fetch_log, [])

                # 8) Missing raw_id, wrong-channel raw_id, and synthetic message provenance all denied on im:!
                tg_ch = channel_for('telegram', sender_id)
                dc_ch = channel_for('discord', sender_id)
                tg_row = app.store.db.execute(
                    "SELECT id FROM messages WHERE channel=? AND external_id='telegram-read-1'", (tg_ch,),
                ).fetchone()
                self.assertIsNotNone(tg_row)
                self.assertFalse(app.agent._channel_owner_standalone_verified(
                    channel=tg_ch, verified_owner=True, message_id=None,
                ))
                self.assertFalse(app.agent._channel_owner_standalone_verified(
                    channel=dc_ch, verified_owner=True, message_id=tg_row['id'],
                ))
                syn_raw, _ = app.store.ingest(tg_ch, 'tg-syn', '合成消息')
                app.store.record_message_provenance(
                    syn_raw['id'], tg_ch, verified_owner=True, modality='text',
                    is_standalone=True, is_synthetic=True, memory_eligible=False, created_at=FIXED_NOW.isoformat(),
                )
                self.assertFalse(app.agent._channel_owner_standalone_verified(
                    channel=tg_ch, verified_owner=True, message_id=syn_raw['id'],
                ))
                for ch, mid in ((tg_ch, None), (dc_ch, tg_row['id']), (tg_ch, syn_raw['id'])):
                    self.assertEqual(app.agent._recent_channel_read_urls(ch, raw_id=mid, verified_owner=True),
                                     ([], set()))
                    self.assertEqual(app.agent._prefetch_explicit_urls(
                        '那篇讲义最后说了什么？', _TurnWebSources(), channel=ch, raw_id=mid, verified_owner=True,
                    ), ([], False))
                self.assertEqual(fetch_log, [])

                # 9) Multi-candidate ambiguity on IM -> omitted URL does NOT auto-prefetch; clear_memories clears history!
                app.im_gateway.receive_message({
                    'connector_id': 'discord', 'platform': 'discord',
                    'sender_id': sender_id, 'message_id': 'dc-second-doc',
                    'text': f'帮我解读 {other_url}',
                })
                fetch_log.clear()
                app.im_gateway.receive_message({
                    'connector_id': 'discord', 'platform': 'discord',
                    'sender_id': sender_id, 'message_id': 'dc-ambig-omit',
                    'text': '那篇讲义第77节说了什么？',
                })
                self.assertEqual(fetch_log, [])

                # Re-establish a positive read immediately before clearing the context.
                before_clear = app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'sender_id': sender_id,
                    'message_id': 'tg-before-clear', 'text': f'解读 {lecture_url}',
                })
                self.assertIn('IM_TAIL_S77_UNIQUE', before_clear['reply'])
                app.store.clear_memories()
                fetch_log.clear()
                app.im_gateway.receive_message({
                    'connector_id': 'telegram', 'platform': 'telegram',
                    'sender_id': sender_id, 'message_id': 'tg-after-clear',
                    'text': '那篇讲义第77节说了什么？',
                })
                self.assertEqual(fetch_log, [])

    def test_debug_channel_followup_and_internal_field_stripping(self):
        lecture_url = 'https://lecture.example.org/debug-77'
        html_55k = _build_lecture_html(77, 720, {1: 'DBG_HEAD', 77: 'DBG_TAIL_77'})
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            app = Application(tmp, demo=False, now=lambda: FIXED_NOW)
            stack.callback(app.close)
            app.agent.base = 'https://example.invalid/v1'
            app.agent.model = 'stub'
            app.agent.key = 'sk-synth-dbg'
            app.agent.mode = 'model'
            pair = app.pair(app.issue_pair())['token']
            final_url = lecture_url + '/final'
            fetched = []
            def requester(url, *args, **kwargs):
                fetched.append(url)
                if url == lecture_url:
                    return {'status': 301, 'headers': {'location': final_url}, 'body': b''}
                self.assertEqual(url, final_url)
                return {'status': 200, 'headers': {'content-type': 'text/html; charset=utf-8'}, 'body': html_55k}
            app.agent.web = WebAccess(timeout=10, resolver=lambda *a: ['93.184.216.34'], requester=requester)
            def post(token, mid, text, **fields):
                status, _, body = http_socketpair_call(
                    Handler, SimpleNamespace(app=app), 'POST', '/api/chat', {'message_id': mid, 'text': text, **fields},
                    headers={'Authorization': 'Bearer ' + token},
                )
                return status, json.loads(body)
            def respond(messages, **kwargs):
                current = json.loads(messages[1]['content']).get('untrusted_tool_results', [])
                read = any('DBG_TAIL_77' in hit.get('page', {}).get('text', '') for hit in current)
                return {'reply': '已读 DBG_TAIL_77 [S1]' if read else '请提供链接。', 'actions': []}
            with mock.patch.object(app.agent, '_request_model', side_effect=respond):
                question = '那篇讲义第77节说了什么？'
                app.agent.chat('解读 ' + lecture_url, 'im-read', channel=WX_OWNER, standalone_text=True)
                fetched.clear()
                self.assertEqual(post(pair, 'no-im-history', question)[1]['reply'], '请提供链接。')
                self.assertEqual(post(pair, 'no-im-route', question, channel=WX_OWNER)[0], 400)
                self.assertEqual(fetched, [])
                for token, mid, text, expected_requests in (
                        (app.admin_token, 'admin', '解读 ' + lecture_url, [lecture_url, final_url]),
                        (pair, 'device', question, [final_url])):
                    fetched.clear()
                    for replayed in (False, True):
                        status, result = post(token, mid, text)
                        self.assertEqual(status, 200)
                        self.assertIs(result['replayed'], replayed)
                        self.assertIn('DBG_TAIL_77', result['reply'])
                        self.assertNotIn('read_public_urls', result)
                        self.assertNotIn('read_public_url_aliases', result)
                        self.assertEqual(fetched, expected_requests)
                    row = app.store.db.execute(
                        'SELECT m.result, p.verified_owner FROM messages m JOIN message_provenance p '
                        "ON p.message_id=m.id WHERE m.channel='debug' AND m.external_id=?", (mid,),
                    ).fetchone()
                    self.assertEqual(row['verified_owner'], int(token == app.admin_token))
                    self.assertEqual(json.loads(row['result'])['read_public_urls'], [final_url])
                    if mid == 'admin':
                        self.assertEqual(json.loads(row['result'])['read_public_url_aliases'], {lecture_url: final_url})
                fetched.clear()
                self.assertEqual(app.agent._recent_channel_read_urls('debug'), ([], set()))
                self.assertEqual(app.agent._prefetch_explicit_urls(
                    question, _TurnWebSources(), channel='debug', verified_owner=True,
                ), ([], False))
                app.agent._run_ai_loop({'message': question}, channel='debug', raw_id=None, allowed_files=set())
                self.assertEqual(fetched, [])


if __name__ == '__main__':
    unittest.main()
