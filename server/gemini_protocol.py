"""Translate the private, text-only Codex and Claude Code planner calls to Gemini."""
import math
import time
import uuid


# The assistant consumes a single JSON object. Claude can request more tokens
# than a Gemini model supports even for a one-line plan.
MAX_PLAN_TOKENS = 8192


class GeminiResponseError(Exception):
    """Fixed, client-safe error describing an unusable provider response."""


def _text_parts(value):
    if isinstance(value, str):
        return [{'text': value}]
    if not isinstance(value, list):
        raise ValueError('需要文本消息。')
    parts = []
    for block in value:
        if (not isinstance(block, dict) or block.get('type') not in ('text', 'input_text', 'output_text')
                or not isinstance(block.get('text'), str)):
            raise ValueError('代理仅支持文本消息。')
        parts.append({'text': block['text']})
    return parts


def to_gemini(kind, payload):
    """Build a native generateContent body, discarding CLI metadata and credentials."""
    if kind not in ('codex', 'cc') or not isinstance(payload, dict):
        raise ValueError('未知的客户端请求。')
    tools = payload.get('tools', [])
    if not isinstance(tools, list) or any(
        kind != 'codex' or not isinstance(tool, dict) or tool.get('type') != 'function'
        or tool.get('name') != 'request_user_input' for tool in tools
    ):
        raise ValueError('助手代理仅支持无工具对话。')
    choice = payload.get('tool_choice', 'auto')
    if isinstance(choice, dict):
        choice = choice.get('type')
    if choice not in ('auto', 'none') or payload.get('previous_response_id'):
        raise ValueError('代理需要完整的无工具对话。')
    initial = payload.get('instructions') if kind == 'codex' else payload.get('system')
    system = _text_parts(initial) if initial is not None else []
    if kind == 'cc':
        # This CLI bookkeeping line is for Anthropic's own billing service.
        system = [part for part in system if not part['text'].startswith('x-anthropic-billing-header:')]
    messages = payload.get('input' if kind == 'codex' else 'messages')
    if kind == 'codex' and isinstance(messages, str):
        messages = [{'role': 'user', 'content': messages}]
    if not isinstance(messages, list):
        raise ValueError('需要完整的消息数组。')
    contents = []
    for message in messages:
        if not isinstance(message, dict) or message.get('type', 'message') != 'message':
            raise ValueError('代理仅支持文本消息。')
        role = message.get('role')
        parts = _text_parts(message.get('content'))
        if role in ('system', 'developer'):
            system.extend(parts)
        elif role in ('user', 'assistant') and parts:
            native_role = 'user' if role == 'user' else 'model'
            if contents and contents[-1]['role'] == native_role:
                contents[-1]['parts'].extend(parts)
            else:
                contents.append({'role': native_role, 'parts': parts})
        else:
            raise ValueError('消息角色或正文无效。')
    if not contents or contents[-1]['role'] != 'user':
        raise ValueError('需要用户的最后一条消息。')
    limit = payload.get('max_output_tokens' if kind == 'codex' else 'max_tokens', MAX_PLAN_TOKENS)
    if type(limit) is not int or limit <= 0:
        raise ValueError('输出 token 数量无效。')
    generation = {'responseMimeType': 'application/json', 'maxOutputTokens': min(limit, MAX_PLAN_TOKENS)}
    for field, native, upper in [('temperature', 'temperature', 2), ('top_p', 'topP', 1)]:
        val = payload.get(field)
        if val is not None:
            if type(val) not in (float, int) or not 0 <= val <= upper or not math.isfinite(val):
                raise ValueError('采样参数无效。')
            generation[native] = val
    request = {'contents': contents, 'generationConfig': generation}
    if system:
        request['systemInstruction'] = {'parts': system}
    return request


def _native_parts(parts):
    if not isinstance(parts, list) or not parts:
        raise ValueError('代理仅支持文本消息。')
    cleaned = []
    for part in parts:
        if not isinstance(part, dict) or set(part) != {'text'} or not isinstance(part['text'], str):
            raise ValueError('代理仅支持纯文本内容。')
        cleaned.append({'text': part['text']})
    return cleaned


def sanitize_native_gemini(payload):
    """Validate and strip an Antigravity native Gemini request down to text-only JSON generation."""
    if not isinstance(payload, dict):
        raise ValueError('需要受支持的纯文本对话请求。')
    tools = payload.get('tools')
    if tools is not None and tools != []:
        raise ValueError('助手代理仅支持无工具对话。')
    raw_contents = payload.get('contents')
    if not isinstance(raw_contents, list) or not raw_contents:
        raise ValueError('需要完整的消息数组。')
    contents = []
    for item in raw_contents:
        if not isinstance(item, dict) or item.get('role') not in ('user', 'model'):
            raise ValueError('消息角色无效。')
        parts = _native_parts(item.get('parts'))
        contents.append({'role': item['role'], 'parts': parts})
    if contents[-1]['role'] != 'user':
        raise ValueError('需要用户的最后一条消息。')
    raw_gen = payload.get('generationConfig')
    if raw_gen is not None and not isinstance(raw_gen, dict):
        raise ValueError('生成参数无效。')
    raw_gen = raw_gen or {}
    limit = raw_gen.get('maxOutputTokens', MAX_PLAN_TOKENS)
    if type(limit) is not int or limit <= 0:
        raise ValueError('输出 token 数量无效。')
    generation = {'responseMimeType': 'application/json', 'maxOutputTokens': min(limit, MAX_PLAN_TOKENS)}
    for field, upper in [('temperature', 2), ('topP', 1)]:
        val = raw_gen.get(field)
        if val is not None:
            if type(val) not in (float, int) or not 0 <= val <= upper or not math.isfinite(val):
                raise ValueError('采样参数无效。')
            generation[field] = val
    cleaned = {'contents': contents, 'generationConfig': generation}
    raw_system = payload.get('systemInstruction')
    if raw_system is not None:
        if not isinstance(raw_system, dict):
            raise ValueError('系统指令格式无效。')
        cleaned['systemInstruction'] = {'parts': _native_parts(raw_system.get('parts'))}
    return cleaned


def _count(metadata, field, default=0):
    value = metadata.get(field, default)
    if type(value) is not int or value < 0:
        raise GeminiResponseError('Gemini 返回了无效的用量统计。')
    return value


def from_gemini(kind, result, model):
    """Render one buffered native reply, including truncation and provider usage."""
    if kind not in ('codex', 'cc'):
        raise ValueError('未知的客户端。')
    if (not isinstance(result, dict) or result.get('error') or
            not isinstance(result.get('candidates'), list) or not result['candidates']):
        raise GeminiResponseError('Gemini 没有返回可用回复。')
    candidate = result['candidates'][0]
    if not isinstance(candidate, dict) or candidate.get('finishReason') not in ('STOP', 'MAX_TOKENS'):
        raise GeminiResponseError('Gemini 未完成生成或拒绝了请求。')
    incomplete = candidate['finishReason'] == 'MAX_TOKENS'
    content = candidate.get('content', {})
    parts = content.get('parts', []) if isinstance(content, dict) else None
    if not isinstance(parts, list):
        raise GeminiResponseError('Gemini 回复格式无效。')
    visible = []
    for part in parts:
        if not isinstance(part, dict):
            raise GeminiResponseError('Gemini 回复格式无效。')
        if part.get('thought') is True:
            continue
        if not isinstance(part.get('text'), str) or set(part) - {'text', 'thought', 'thoughtSignature'}:
            raise GeminiResponseError('Gemini 返回了非文本内容。')
        visible.append(part['text'])
    text = ''.join(visible)
    if not text.strip() and not incomplete:
        raise GeminiResponseError('Gemini 没有返回可用正文。')
    usage = result.get('usageMetadata', {})
    if not isinstance(usage, dict):
        raise GeminiResponseError('Gemini 返回了无效的用量统计。')
    inputs = _count(usage, 'promptTokenCount')
    thoughts = _count(usage, 'thoughtsTokenCount')
    outputs = _count(usage, 'candidatesTokenCount') + thoughts
    message_id = 'msg_' + uuid.uuid4().hex
    if kind == 'cc':
        return {'id': message_id, 'type': 'message', 'role': 'assistant', 'model': model,
                'content': [{'type': 'text', 'text': text}],
                'stop_reason': 'max_tokens' if incomplete else 'end_turn', 'stop_sequence': None,
                'usage': {'input_tokens': inputs, 'output_tokens': outputs}}
    status = 'incomplete' if incomplete else 'completed'
    return {'id': 'resp_' + uuid.uuid4().hex, 'object': 'response', 'created_at': int(time.time()),
            'model': model, 'status': status, 'error': None,
            'incomplete_details': {'reason': 'max_output_tokens'} if incomplete else None,
            'output': [{'id': message_id, 'type': 'message', 'role': 'assistant', 'status': status,
                        'content': [{'type': 'output_text', 'text': text, 'annotations': []}]}],
            'usage': {'input_tokens': inputs, 'output_tokens': outputs,
                      'total_tokens': _count(usage, 'totalTokenCount', inputs + outputs),
                      'input_tokens_details': {'cached_tokens': _count(usage, 'cachedContentTokenCount')},
                      'output_tokens_details': {'reasoning_tokens': thoughts}}}


def stream_events(kind, reply):
    """Yield SSE event names and JSON payloads after the Gemini call completes."""
    if kind == 'cc':
        part = reply['content'][0]
        start = dict(reply, content=[], stop_reason=None, usage=dict(reply['usage'], output_tokens=0))
        events = [
            ('message_start', {'message': start}),
            ('content_block_start', {'index': 0, 'content_block': {'type': 'text', 'text': ''}}),
            ('content_block_delta', {'index': 0, 'delta': {'type': 'text_delta', 'text': part['text']}}),
            ('content_block_stop', {'index': 0}),
            ('message_delta', {'delta': {'stop_reason': reply['stop_reason'], 'stop_sequence': None},
                               'usage': {'output_tokens': reply['usage']['output_tokens']}}),
            ('message_stop', {}),
        ]
        for name, data in events:
            yield name, dict(data, type=name)
        return
    if kind != 'codex':
        raise ValueError('未知的客户端。')
    item = reply['output'][0]
    part = item['content'][0]
    start = dict(reply, status='in_progress', output=[], usage=None, incomplete_details=None)
    position = {'item_id': item['id'], 'output_index': 0, 'content_index': 0}
    events = [
        ('response.created', {'response': start}),
        ('response.in_progress', {'response': start}),
        ('response.output_item.added', {'output_index': 0, 'item': dict(item, status='in_progress', content=[])}),
        ('response.content_part.added', dict(position, part=dict(part, text=''))),
        ('response.output_text.delta', dict(position, delta=part['text'], logprobs=[])),
        ('response.output_text.done', dict(position, text=part['text'], logprobs=[])),
        ('response.content_part.done', dict(position, part=part)),
        ('response.output_item.done', {'output_index': 0, 'item': item}),
        ('response.' + reply['status'], {'response': reply}),
    ]
    for sequence, (name, data) in enumerate(events):
        yield name, dict(data, type=name, sequence_number=sequence)
