import copy
from pathlib import Path
import tempfile
import unittest
from bridge.wechat_bridge import (API_ORIGIN, BackendAPI, Bridge, BridgeError,
                                  MEDIA_NOTICE, RequestError, StateStore, VIDEO_NOTICE, VOICE_NOTICE,
                                  WeixinAPI, official_origin)
NOW=1800000000
ACCOUNT={'owner_id':'owner-1','bot_id':'bot-1','bot_token':'test-only-token','baseurl':API_ORIGIN}
def incoming(mid=1,sender='owner-1',context='ctx',created=NOW):
    return {'message_id':mid,'from_user_id':sender,'message_type':1,'context_token':context,
            'create_time_ms':created*1000,'item_list':[{'type':1,'text_item':{'text':'周五跟进报价'}}]}
class FakeAPI:
    def __init__(self):
        self.batch={'ret':0,'msgs':[],'get_updates_buf':'cursor-1'}
        self.sent=[];self.failure=None
        self.login_response={'status':'confirmed','bot_token':'test-only-token','ilink_bot_id':'bot-1',
                             'ilink_user_id':'owner-1','baseurl':API_ORIGIN}
    def updates(self,account,cursor):
        if self.failure and self.failure[0]=='poll':raise self.failure[1]
        return self.batch
    def send(self,account,recipient,text,context,client_id):
        self.sent.append((recipient,text,context,client_id))
        if self.failure and self.failure[0]=='send':raise self.failure[1]
        return {'ret':0}
    def qr(self,tokens):return {'qrcode':'test-qr','qrcode_img_content':'https://weixin.qq.com/test-qr'}
    def qr_status(self,login,pin):return self.login_response
class FakeBackend:
    def __init__(self):
        self.messages={};self.items=[];self.acks=[];self.failure=False;self.inactive=False;self.ack_failure=False
    def message(self,record):
        if self.failure:raise RequestError('backend timeout')
        self.messages.setdefault(record['id'],record['text'])
        return '已记下：'+record['text']
    def outbox(self):return self.items
    def outbox_item(self,mid):return dict(next(i for i in self.items if str(i['id'])==str(mid)),active=not self.inactive)
    def result(self,mid,state,reason,cid):
        if self.ack_failure:raise RequestError('ack timeout')
        self.acks.append((mid,state,reason,cid))
class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.store=StateStore(Path(self.tmp.name)/'runtime');self.api=FakeAPI();self.backend=FakeBackend()
        self.bridge=Bridge(self.store,self.api,self.backend,clock=lambda:NOW)
        self.bridge.state['account']=copy.deepcopy(ACCOUNT);self.bridge.save()
    def queue(self,messages=None):
        self.api.batch['msgs']=messages if messages is not None else [incoming()]
        self.bridge.poll_messages()
    def followup(self,**kwargs):
        item={'id':'f1','recipient_id':'owner-1','text':'报价有进展了吗？','authorized':True};item.update(kwargs)
        self.backend.items=[item]
        self.bridge.state['contexts']['owner-1']={'token':'ctx','received_at':NOW}
    def test_retryable_outbox_denial_defers_delivery_without_terminal_ack(self):
        self.followup()
        self.backend.inactive = True
        self.backend.items[0]['retryable'] = True
        self.bridge.drain_outbox()
        self.assertFalse(self.api.sent)
        self.assertFalse(self.backend.acks)
        self.backend.inactive = False
        self.bridge.drain_outbox()
        self.assertEqual(len(self.api.sent), 1)
        self.assertEqual(self.backend.acks[0][1], 'sent')

    def test_atomic_inbox_cursor_survive_before_processing(self):
        self.queue();restored=Bridge(self.store,self.api,self.backend,clock=lambda:NOW)
        self.assertEqual(restored.state['cursor'],'cursor-1')
        self.assertEqual(restored.state['inbox']['bot-1:1']['status'],'pending')
        restored.drain_inbox();self.assertEqual(len(self.api.sent),1)
        self.assertEqual(restored.state['inbox']['bot-1:1']['status'],'sent')
    def test_repoll_never_resends(self):
        self.queue();self.bridge.drain_inbox();self.queue();self.bridge.drain_inbox()
        self.assertEqual(len(self.api.sent),1);self.assertEqual(len(self.backend.messages),1)
    def test_stranger_and_group_ignored(self):
        group=incoming(mid=3);group['group_id']='group1'
        self.queue([incoming(sender='stranger'),group])
        self.assertEqual(self.bridge.state['inbox'],{});self.assertEqual(self.bridge.state['contexts'],{})
        self.assertEqual(self.bridge.state['cursor'],'cursor-1')
    def test_missing_owner_fails_closed(self):
        self.bridge.state['account'].pop('owner_id')
        with self.assertRaises(BridgeError):self.bridge.poll_messages()
        self.assertEqual(self.api.sent,[])
    def test_failed_atomic_save_does_not_advance(self):
        self.api.batch['msgs']=[incoming()];original=self.store.save
        def fail(_):raise OSError('disk full')
        self.store.save=fail
        with self.assertRaises(OSError):self.bridge.poll_messages()
        self.store.save=original
        self.assertEqual(self.bridge.state['cursor'],'');self.assertEqual(self.store.load()['inbox'],{})
    def test_network_send_uncertain_no_retry(self):
        self.queue();self.api.failure=('send',RequestError('timeout',uncertain=True));self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'uncertain')
        self.api.failure=None;Bridge(self.store,self.api,self.backend,clock=lambda:NOW).drain_inbox()
        self.assertEqual(len(self.api.sent),1)
    def test_crash_during_send_is_uncertain(self):
        self.queue();self.bridge.state['inbox']['bot-1:1'].update(status='sending',reply='test');self.bridge.save()
        restored=Bridge(self.store,self.api,self.backend,clock=lambda:NOW);restored.drain_inbox()
        self.assertEqual(restored.state['inbox']['bot-1:1']['status'],'uncertain');self.assertEqual(self.api.sent,[])
    def test_backend_failure_keeps_pending(self):
        self.queue();self.backend.failure=True
        with self.assertRaises(RequestError):self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'pending')
        self.backend.failure=False;self.bridge.drain_inbox();self.assertEqual(len(self.api.sent),1)
    def test_failed_chat_does_not_block_due_reminder_or_incoming_poll(self):
        self.queue();self.followup();self.backend.failure=True
        self.api.batch['msgs']=[incoming(mid=2)]
        with self.assertRaises(BridgeError):self.bridge.cycle()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'pending')
        self.assertIn('bot-1:2',self.bridge.state['inbox'])
        self.assertEqual(self.bridge.state['outbox']['f1']['status'],'sent')
        self.assertEqual(len(self.api.sent),1)
        self.assertEqual(self.api.sent[0][1],'报价有进展了吗？')
        with self.assertRaises(BridgeError):self.bridge.cycle()
        self.assertEqual(len(self.api.sent),1,'Failed conversation must not trigger a duplicate reminder')
    def test_failed_chat_does_not_block_later_reminder_command(self):
        self.queue([incoming(mid=1),incoming(mid=2)])
        original=self.backend.message
        def receive(record):
            if record['id'].endswith(':1'):raise RequestError('model temporarily unavailable',code=502)
            return original(record)
        self.backend.message=receive
        with self.assertRaises(RequestError):self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'pending')
        self.assertEqual(self.bridge.state['inbox']['bot-1:2']['status'],'sent')
        self.assertEqual(len(self.api.sent),1)
    def test_permanent_invalid_input_does_not_block_later_messages(self):
        first=incoming();first['item_list'][0]['text_item']['text']='x'*12001
        self.queue([first,incoming(mid=2)])
        original=self.backend.message
        def receive(record):
            if len(record['text'])>12000:raise RequestError('HTTP 400',uncertain=False,code=400)
            return original(record)
        self.backend.message=receive
        self.bridge.drain_inbox()
        failed=self.bridge.state['inbox']['bot-1:1']
        self.assertEqual(failed['input_status'],'failed_input')
        self.assertEqual(len(failed['text']),12001)
        self.assertIn('未能记录',self.api.sent[0][1])
        self.assertEqual(self.bridge.state['inbox']['bot-1:2']['status'],'sent')
        self.assertEqual(len(self.api.sent),2)
        self.bridge.drain_inbox();self.assertEqual(len(self.api.sent),2)
        self.assertEqual(self.bridge.summary()['failed_inputs'],1)

    def test_persistent_backend_502_sends_honest_notice_after_bounded_retries(self):
        self.queue([incoming(mid=1)])
        def fail_502(record):
            raise RequestError('HTTP 502', uncertain=False, code=502)
        self.backend.message = fail_502
        # Attempts 1 and 2 retry cleanly without giving up prematurely.
        with self.assertRaises(RequestError):
            self.bridge.drain_inbox()
        with self.assertRaises(RequestError):
            self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'], 'pending')
        self.assertEqual(self.api.sent, [])
        # Attempt 3 sends an honest Chinese error notice with switch instructions instead of freezing silently.
        self.bridge.drain_inbox()
        rec = self.bridge.state['inbox']['bot-1:1']
        self.assertEqual(rec['status'], 'sent')
        self.assertEqual(rec['input_status'], 'failed_backend')
        self.assertEqual(len(self.api.sent), 1)
        self.assertIn('HTTP 502', self.api.sent[0][1])
        self.assertIn('/harness', self.api.sent[0][1])

    def test_media_only_honest_notice(self):
        video=incoming(mid=1);video['item_list']=[{'type':5,'video_item':{}}]
        voice=incoming(mid=2);voice['item_list']=[{'type':3,'voice_item':{}}]
        other=incoming(mid=3);other['item_list']=[{'type':99,'unknown':{}}]
        self.queue([video,voice,other]);self.bridge.drain_inbox()
        self.assertEqual([s[1] for s in self.api.sent],[VIDEO_NOTICE,VOICE_NOTICE,MEDIA_NOTICE])
        self.assertEqual(self.backend.messages,{})
    def test_mixed_media_retains_text(self):
        msg=incoming();msg['item_list'].append({'type':5,'video_item':{}});self.queue([msg]);self.bridge.drain_inbox()
        self.assertIn('已记下',self.api.sent[0][1]);self.assertIn(VIDEO_NOTICE,self.api.sent[0][1])
    def test_missing_context_blocks(self):
        self.queue([incoming(context='')]);self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'blocked');self.assertEqual(self.api.sent,[])
    def test_old_replay_not_fresh_context(self):
        self.bridge.context_max_age=21600
        self.queue([incoming(created=NOW-30000)]);self.bridge.drain_inbox();self.assertEqual(self.api.sent,[])
    def test_followup_requires_explicit_authorization(self):
        self.followup(authorized=False);self.bridge.drain_outbox()
        self.assertEqual(self.backend.acks[0][1],'blocked');self.assertEqual(self.api.sent,[])
    def test_followup_requires_owner(self):
        self.followup(recipient_id='stranger');self.bridge.drain_outbox()
        self.assertEqual(self.api.sent,[]);self.assertEqual(self.backend.acks[0][1],'blocked')
    def test_followup_revalidated_before_send(self):
        self.followup();self.backend.inactive=True;self.bridge.drain_outbox()
        self.assertEqual(self.api.sent,[]);self.assertEqual(self.backend.acks[0][1],'blocked')

    def test_proactive_send_uses_revalidated_text_and_attempt(self):
        self.followup(id='proact-1')
        current = dict(self.backend.items[0], active=True, text='fresh text', attempt_id='attempt-1')
        self.backend.outbox_item = lambda _: current
        receipts = []
        self.backend.result = lambda mid, state, reason, cid, **kwargs: receipts.append((state, kwargs))
        self.bridge.drain_outbox()
        self.assertEqual(self.api.sent[0][1], 'fresh text')
        self.assertEqual(receipts, [('sent', {'attempt_id': 'attempt-1'})])

    def test_proactive_dispatch_loser_does_not_ack(self):
        self.followup(id='proact-1')
        self.backend.inactive = True
        self.bridge.drain_outbox()
        self.assertEqual(self.api.sent, [])
        self.assertEqual(self.backend.acks, [])
        self.assertNotIn('proact-1', self.bridge.state['outbox'])
    def test_ack_timeout_does_not_resend(self):
        self.followup();self.backend.ack_failure=True
        with self.assertRaises(RequestError):self.bridge.drain_outbox()
        self.backend.ack_failure=False;self.bridge.drain_outbox()
        self.assertEqual(len(self.api.sent),1);self.assertEqual(self.backend.acks[0][1],'sent')
    def test_expired_context_blocks_followup(self):
        self.bridge.context_max_age=21600
        self.followup();self.bridge.state['contexts']['owner-1']['received_at']=NOW-21601;self.bridge.drain_outbox()
        self.assertEqual(self.api.sent,[]);self.assertEqual(self.backend.acks[0][1],'blocked')
    def test_next_day_reminder_uses_persisted_context_once_by_default(self):
        self.followup();self.bridge.state['contexts']['owner-1']['received_at']=NOW-86400
        self.bridge.save()
        restored=Bridge(self.store,self.api,self.backend,clock=lambda:NOW)
        restored.drain_outbox();restored.drain_outbox()
        self.assertEqual(len(self.api.sent),1)
        self.assertEqual(self.api.sent[0][2],'ctx')
        self.assertEqual(restored.state['outbox']['f1']['status'],'sent')
    def test_invalid_context_still_blocks_next_day_reminder(self):
        self.followup();self.bridge.state['contexts']['owner-1'].update(received_at=NOW-86400,invalid=True)
        self.bridge.drain_outbox()
        self.assertEqual(self.api.sent,[]);self.assertEqual(self.backend.acks[0][1],'blocked')
    def test_definite_rejection_invalidates_context(self):
        self.queue();self.api.failure=('send',RequestError('rejected',uncertain=False,code=-1));self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'failed')
        self.assertTrue(self.bridge.state['contexts']['owner-1']['invalid'])
    def test_rate_limit_429_does_not_invalidate_context(self):
        self.queue();self.api.failure=('send',RequestError('HTTP 429',uncertain=False,code=429));self.bridge.drain_inbox()
        self.assertEqual(self.bridge.state['inbox']['bot-1:1']['status'],'failed')
        self.assertFalse(self.bridge.state['contexts']['owner-1'].get('invalid',False))
    def test_auth_error_pauses_one_hour(self):
        self.api.failure=('poll',RequestError('invalid',uncertain=False,code=-14))
        with self.assertRaises(RequestError):self.bridge.poll_messages()
        self.assertEqual(self.bridge.state['pause_until'],NOW+3600)
    def test_login_requires_owner_and_cannot_replace_existing(self):
        self.bridge.state['account']=None;self.bridge.start_login();self.api.login_response.pop('ilink_user_id')
        with self.assertRaises(BridgeError):self.bridge.poll_login()
        self.assertIsNone(self.bridge.state['account'])
        self.api.login_response['ilink_user_id']='owner-1';self.assertEqual(self.bridge.poll_login(),'confirmed')
        self.bridge.start_login();self.api.login_response['ilink_user_id']='stranger'
        with self.assertRaises(BridgeError):self.bridge.poll_login()
        self.assertEqual(self.bridge.account()['owner_id'],'owner-1')
    def test_state_private_and_corruption_fails_closed(self):
        self.assertEqual(self.store.path.stat().st_mode&0o777,0o600)
        self.assertEqual(self.store.directory.stat().st_mode&0o777,0o700)
        self.store.path.write_text('broken')
        with self.assertRaises(BridgeError):self.store.load()
        self.assertEqual(self.store.path.read_text(),'broken')
class HTTPTests(unittest.TestCase):
    class FakeHTTP:
        def __init__(self,response=None):self.calls=[];self.response=response if response is not None else {'ret':0}
        def request(self,*args,**kwargs):self.calls.append((args,kwargs));return self.response
    def test_qr_payload_matches_protocol(self):
        fake=self.FakeHTTP({'qrcode':'q','qrcode_img_content':'https://weixin.qq.com/q'});WeixinAPI(fake).qr([])
        args=fake.calls[0][0]
        self.assertEqual(args[1],API_ORIGIN+'/ilink/bot/get_bot_qrcode?bot_type=3')
        self.assertEqual(args[3],{'local_token_list':[]});self.assertNotIn('Authorization',args[2])
        self.assertNotIn('base_info',args[3])
    def test_poll_pin_and_no_bot_auth(self):
        fake=self.FakeHTTP({'status':'wait'});WeixinAPI(fake).qr_status({'baseurl':API_ORIGIN,'qrcode':'a&b'},'1234')
        args=fake.calls[0][0];self.assertIn('qrcode=a%26b',args[1]);self.assertIn('verify_code=1234',args[1])
        self.assertNotIn('Authorization',args[2]);self.assertNotIn('AuthorizationType',args[2])
    def test_send_accepts_official_optional_ret_responses(self):
        for response in [{'ret':0},{'message_id':'18446744073709551615'},
                         {'message_id':18446744073709551615},{},{'errmsg':''},{'errcode':0}]:
            with self.subTest(response=response):
                fake=self.FakeHTTP(response)
                self.assertEqual(WeixinAPI(fake).send(ACCOUNT,'owner-1','hello','ctx','cid'),response)
                self.assertEqual(len(fake.calls),1)
                self.assertEqual(fake.calls[0][0][3]['msg']['context_token'],'ctx')
    def test_send_explicit_failure_wins_over_message_id(self):
        for response in [{'ret':-14,'message_id':'1'},{'errcode':1,'message_id':'1'}]:
            with self.subTest(response=response):
                fake=self.FakeHTTP(response)
                with self.assertRaises(RequestError) as caught:
                    WeixinAPI(fake).send(ACCOUNT,'owner-1','hello','ctx','cid')
                self.assertFalse(caught.exception.uncertain)
                self.assertEqual(len(fake.calls),1)
    def test_send_malformed_or_unexplained_response_is_not_accepted(self):
        for response in [{'ret':False},{'ret':0.0},{'ret':'0'},{'ret':None},
                         {'message_id':''},{'message_id':[]},{'message_id':True},
                         {'ret':0,'message_id':None},{'errmsg':False},
                         {'message_id':'1','errmsg':'unexplained error'},{'unknown':'shape'}]:
            with self.subTest(response=response):
                fake=self.FakeHTTP(response)
                with self.assertRaises(RequestError):WeixinAPI(fake).send(ACCOUNT,'owner-1','hello','ctx','cid')
                self.assertEqual(len(fake.calls),1)
    def test_send_timeout_stays_uncertain_without_retry(self):
        class TimeoutHTTP(self.FakeHTTP):
            def request(self,*args,**kwargs):
                self.calls.append((args,kwargs));raise RequestError('timeout')
        fake=TimeoutHTTP()
        with self.assertRaises(RequestError) as caught:WeixinAPI(fake).send(ACCOUNT,'owner-1','hello','ctx','cid')
        self.assertTrue(caught.exception.uncertain)
        self.assertEqual(len(fake.calls),1)
    def test_untrusted_and_insecure_origins_rejected(self):
        for url in ['http://ilinkai.weixin.qq.com','https://evil.test','https://ilinkai.weixin.qq.com.evil.test',
                    'https://user@ilinkai.weixin.qq.com','https://ilinkai.weixin.qq.com/path']:
            with self.subTest(url=url),self.assertRaises(BridgeError):official_origin(url)
    def test_demo_reply_is_explicitly_labelled_but_model_reply_is_not(self):
        record={'id':'mid','sender_id':'owner','text':'hello','received_at':NOW}
        for mode,expected in [('demo','【规则演示模式，尚未连接模型】\n已记下'),('model','已记下')]:
            with self.subTest(mode=mode):
                fake=self.FakeHTTP({'reply':'已记下','mode':mode})
                backend=BackendAPI('http://127.0.0.1:8765','test-key',fake)
                self.assertEqual(backend.message(record),expected)

    def test_backend_contract_iso_and_result(self):
        fake=self.FakeHTTP({'reply':'ok'});backend=BackendAPI('http://127.0.0.1:8765','test-key',fake)
        backend.message({'id':'mid','sender_id':'owner','text':'hello','received_at':NOW})
        args=fake.calls[0][0];self.assertTrue(args[1].endswith('/api/messages'))
        self.assertEqual(args[3]['channel'],'wechat');self.assertTrue(args[3]['received_at'].endswith('+00:00'))
        backend.result('id/unsafe','uncertain','timeout','cid');args=fake.calls[-1][0]
        self.assertTrue(args[1].endswith('/api/outbox/id%2Funsafe/result'))
        self.assertEqual(args[3],{'state':'uncertain','error':'timeout'})


class LoginProtocolAndPinStdinTests(unittest.TestCase):
    """PA-128: Real CLI parser --pin-stdin contract, upstream error rejection & full login state machine."""

    def test_qr_status_checks_upstream_business_errors_and_rejects_bad_pin(self):
        for bad_resp in ({'ret': -14, 'errmsg': 'expired'}, {'errcode': 50001}, {'ret': 1, 'status': 'wait'}):
            with self.subTest(bad_resp=bad_resp):
                fake = HTTPTests.FakeHTTP(bad_resp)
                with self.assertRaises(RequestError):
                    WeixinAPI(fake).qr_status({'baseurl': API_ORIGIN, 'qrcode': 'q1'})
        for bad_pin in ('', 'abc123', '12345678901234567', '12 34', '１２３４'):
            with self.subTest(bad_pin=bad_pin):
                fake = HTTPTests.FakeHTTP({'status': 'wait'})
                with self.assertRaises(BridgeError) as caught:
                    WeixinAPI(fake).qr_status({'baseurl': API_ORIGIN, 'qrcode': 'q1'}, bad_pin)
                if bad_pin.strip():
                    self.assertNotIn(bad_pin, str(caught.exception))
                self.assertEqual(fake.calls, [])

    def test_real_cli_parser_pin_stdin_and_full_login_state_machine(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock
        from bridge import wechat_bridge as wb

        responses = [
            {'qrcode': 'qr-tok-1', 'qrcode_img_content': 'https://weixin.qq.com/qr/test-1'},
            {'status': 'wait'},
            {'status': 'scaned'},
            {'status': 'scaned_but_redirect', 'redirect_host': 'ilinkai.weixin.qq.com'},
            {'status': 'need_verifycode'},
            {
                'status': 'confirmed',
                'bot_token': 'btok-real-parser-1',
                'ilink_bot_id': 'bot-real-parser-1',
                'baseurl': API_ORIGIN,
                'ilink_user_id': 'owner-real-parser-1',
            },
        ]
        seen_urls = []

        class MockClient:
            def __init__(self, *args, **kwargs):
                pass
            def request(self, method, url, headers=None, payload=None, timeout=15):
                seen_urls.append(url)
                return responses.pop(0)

        with tempfile.TemporaryDirectory() as tmp:
            sdir = tmp + '/wx'

            def run_cli(argv, stdin_text=''):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(wb, 'JsonHTTP', MockClient), \
                     mock.patch.object(wb.sys, 'stdin', io.StringIO(stdin_text)), \
                     redirect_stdout(out), redirect_stderr(err):
                    rc = wb.main(['--tenant-mode', '--state-dir', sdir, *argv])
                return rc, out.getvalue(), err.getvalue()

            rc, out, _ = run_cli(['login', '--json-output'])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)['qr_url'], 'https://weixin.qq.com/qr/test-1')

            for expected in ('wait', 'scaned', 'scaned_but_redirect', 'need_verifycode'):
                rc, out, _ = run_cli(['poll', '--login', '--json-output'])
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)['status'], expected)

            # Mutual exclusion & validation on real parser
            secret_bad_pin = '9988abc'
            rc, out, err = run_cli(['poll', '--login', '--pin', '--pin-stdin', '--json-output'], '123456\n')
            self.assertEqual(rc, 1)
            self.assertNotIn('123456', out + err)

            rc, out, err = run_cli(['poll', '--pin-stdin', '--json-output'], '123456\n')
            self.assertEqual(rc, 1)

            rc, out, err = run_cli(['poll', '--login', '--pin-stdin', '--json-output'], secret_bad_pin + '\n')
            self.assertEqual(rc, 1)
            self.assertNotIn(secret_bad_pin, out + err)

            # Valid --pin-stdin delivers PIN via stdin and never echoes it
            secret_pin = '654321'
            rc, out, err = run_cli(['poll', '--login', '--pin-stdin', '--json-output'], secret_pin + '\n')
            self.assertEqual(rc, 0, err)
            self.assertEqual(json.loads(out)['status'], 'confirmed')
            self.assertNotIn(secret_pin, out + err)
            self.assertIn('verify_code=' + secret_pin, seen_urls[-1])

    def test_unknown_status_unseeded_binded_redirect_and_terminal_statuses(self):
        import io
        import json
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock
        from bridge import wechat_bridge as wb

        with tempfile.TemporaryDirectory() as tmp:
            sdir = tmp + '/wx2'
            seq = [
                {'qrcode': 'q2', 'qrcode_img_content': 'https://weixin.qq.com/qr/test-2'},
                {'status': 'unexpected_new_state'},
                {},
                {'status': 'scaned_but_redirect', 'redirect_host': None},
                {'status': 'wait', 'ret': False},
                {'ret': -99, 'errmsg': 'upstream_err'},
                {'status': 'binded_redirect'},
                {'status': 'binded_redirect'},
                {'qrcode': 'q3', 'qrcode_img_content': 'https://weixin.qq.com/qr/test-3'},
                {'status': 'expired'},
                {'qrcode': 'q4', 'qrcode_img_content': 'https://weixin.qq.com/qr/test-4'},
                {'status': 'verify_code_blocked'},
            ]

            class SeqClient:
                def __init__(self, *args, **kwargs):
                    pass
                def request(self, *args, **kwargs):
                    return seq.pop(0)

            def run_cli(argv):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(wb, 'JsonHTTP', SeqClient), redirect_stdout(out), redirect_stderr(err):
                    rc = wb.main(['--tenant-mode', '--state-dir', sdir, *argv])
                return rc, out.getvalue(), err.getvalue()

            self.assertEqual(run_cli(['login', '--json-output'])[0], 0)
            for _ in range(5):
                rc, out, _ = run_cli(['poll', '--login', '--json-output'])
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out), {'error_code': 'login_rejected'})
            # binded_redirect on unseeded dir rejected by default
            self.assertEqual(run_cli(['poll', '--login', '--json-output'])[0], 1)
            # binded_redirect allowed ONLY with --allow-unseeded-binded-redirect (and clears login state)
            rc, out, _ = run_cli(['poll', '--login', '--allow-unseeded-binded-redirect', '--json-output'])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)['status'], 'binded_redirect')
            # expired & verify_code_blocked returned explicitly on active login challenges
            self.assertEqual(run_cli(['login', '--json-output'])[0], 0)
            rc, out, _ = run_cli(['poll', '--login', '--json-output'])
            self.assertEqual((rc, json.loads(out)['status']), (0, 'expired'))
            self.assertEqual(run_cli(['login', '--json-output'])[0], 0)
            rc, out, _ = run_cli(['poll', '--login', '--json-output'])
            self.assertEqual((rc, json.loads(out)['status']), (0, 'verify_code_blocked'))

    def test_wait_rechecks_challenge_without_replaying_uncertain_pin(self):
        import io
        import tempfile
        from contextlib import redirect_stdout
        from unittest import mock
        from bridge import wechat_bridge as wb

        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(wb.Bridge, 'start_login', return_value='https://weixin.qq.com/qr/test'), \
             mock.patch.object(wb.Bridge, 'poll_login', side_effect=[
                 'need_verifycode', RequestError('timeout'), 'confirmed'
             ]) as poll, \
             mock.patch.object(wb.getpass, 'getpass', return_value='012345'), \
             mock.patch.object(wb.time, 'sleep'), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(wb.main(['--state-dir', tmp, 'login', '--wait', '--json-output']), 0)
            self.assertEqual(poll.call_args_list, [mock.call(None), mock.call('012345'), mock.call(None)])
            self.assertNotIn('012345', output.getvalue())


if __name__=='__main__':unittest.main()
