"""Exercise paired-device memory controls against a temporary HTTP service."""
import unittest
from unittest.mock import patch

from . import test_server


class MemoryControlTests(unittest.TestCase):
    setUp = test_server.ServerTests.setUp
    tearDown = test_server.ServerTests.tearDown
    req = test_server.ServerTests.req

    def test_edit_keeps_source_and_delete_removes_memory(self):
        original = '请记住，我习惯先看结论。'
        self.app.agent.mode = 'model'
        # First-bind WeChat message must NOT persist memories; bind owner first.
        with patch.object(self.app.agent, '_request_model', return_value={
            'reply': '你好，已绑定。',
            'actions': [{'op': 'add_memory', 'text': '我习惯先看结论', 'topic': 'response_style', 'kind': 'explicit'}],
        }):
            bind_status, _ = self.req('POST', '/api/messages', {
                'channel': 'wechat', 'sender_id': 'mock-owner', 'message_id': 'bind-0',
                'text': original, 'standalone_text': True,
            }, self.admin)
        self.assertEqual(bind_status, 200)
        self.assertEqual(self.req('GET', '/api/memories', token=self.token)[1]['memories'], [])
        with patch.object(self.app.agent, '_request_model', return_value={
            'reply': '好的，记住了你习惯先看结论。',
            'actions': [{'op': 'add_memory', 'text': '我习惯先看结论', 'topic': 'response_style', 'kind': 'explicit'}],
        }):
            status, result = self.req('POST', '/api/messages', {
                'channel': 'wechat', 'sender_id': 'mock-owner', 'message_id': 'source',
                'text': original, 'standalone_text': True,
            }, self.admin)
        self.assertEqual(status, 200, result)
        state = self.req('GET', '/api/memories', token=self.token)[1]
        memory, = state['memories']
        self.assertEqual((memory['source_text'], memory['source_channel']), (original, 'wechat'))
        self.assertEqual(memory['kind'], 'explicit')
        self.assertTrue(state['memory_enabled'])
        path = '/api/memories/' + memory['id']
        edit = {'text': '我现在想先看两个具体例子。'}
        self.assertEqual(self.req('POST', path, edit)[0], 401)
        self.assertEqual(self.req('POST', path, edit, self.token)[0], 200)
        edited, = self.req('GET', '/api/state', token=self.token)[1]['memories']
        self.assertEqual((edited['id'], edited['text'], edited['kind']), (memory['id'], edit['text'], 'edited'))
        self.assertEqual(edited['source_text'], original)
        self.assertTrue(edited['updated_at'])
        self.assertEqual(self.req('DELETE', path, token=self.token)[0], 200)
        self.assertEqual(self.req('GET', '/api/memories', token=self.token)[1]['memories'], [])
        self.assertEqual(self.req('POST', path, edit, self.token)[0], 404)

    def test_migrated_memory_lists_expose_only_current_location(self):
        store = self.app.store
        with store.transaction():
            r1, _ = store.ingest('debug', 'old', '我住在北京')
            store.add_memory(r1['id'], '我住在北京', kind='explicit', topic='location')
            r2, _ = store.ingest('debug', 'latest', '我住在上海')
            store.add_memory(r2['id'], '我住在上海', kind='explicit', topic='location')
        self.assertEqual([m['text'] for m in store.list_memories()], ['我住在上海'])
        for route in ('/api/state', '/api/memories'):
            status, state = self.req('GET', route, token=self.token)
            self.assertEqual(status, 200)
            self.assertEqual([(m['text'], m['source_text']) for m in state['memories']],
                             [('我住在上海', '我住在上海')])

    def test_pause_resumes_with_retained_memory_and_validates_inputs(self):
        self.assertEqual(self.req('POST', '/api/memories', {'text': '我习惯先看结论'}, self.token)[0], 200)
        path = '/api/settings/memory'
        self.assertEqual(self.req('POST', path, {'enabled': False})[0], 401)
        for invalid in ({'enabled': 'false'}, {'enabled': 0}, {'enabled': True, 'extra': 1}, {}):
            self.assertEqual(self.req('POST', path, invalid, self.token)[0], 400)
        status, paused = self.req('POST', path, {'enabled': False}, self.token)
        self.assertEqual(status, 200)
        self.assertFalse(paused['memory_enabled'])
        saved, = paused['memories']
        self.assertFalse(self.req('GET', '/api/state', token=self.token)[1]['memory_enabled'])
        edit_path = '/api/memories/' + saved['id']
        for bad in ({'text': ''}, {'text': ' '}, {'text': 'x' * 2001}, {'text': 'Example', 'source_text': 'fabricated'}):
            self.assertEqual(self.req('POST', edit_path, bad, self.token)[0], 400)
        self.assertEqual(self.req('POST', edit_path, {'text': '我周五晚上看周报'}, self.token)[0], 200)
        resumed = self.req('POST', path, {'enabled': True}, self.token)[1]
        self.assertTrue(resumed['memory_enabled'])
        self.assertEqual(resumed['memories'][0]['text'], '我周五晚上看周报')
