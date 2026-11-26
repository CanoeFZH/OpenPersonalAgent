"""Amazon Bedrock Converse API translation for the two private text-only workers."""
import re
from .gemini_protocol import GeminiResponseError, from_gemini, stream_events, to_gemini

REGION_RE = re.compile(r'^[a-z]{2}(?:-[a-z]+)+-\d$')
MODEL_RE = re.compile(r'^(?:(?:[a-z]{2}|global)\.)?[a-z0-9-]+\.[a-zA-Z0-9._:-]{1,120}$')
DEFAULT_REGION = 'us-east-1'
DEFAULT_MODEL = 'us.anthropic.claude-sonnet-4-5-20250929-v1:0'


class BedrockResponseError(Exception):
    """Client-safe error that never includes provider diagnostics or chat content."""


def valid_region(value):
    return isinstance(value, str) and bool(REGION_RE.fullmatch(value))


def valid_model(value):
    return isinstance(value, str) and bool(MODEL_RE.fullmatch(value))


def to_bedrock(kind, payload):
    """Build an Amazon Bedrock Converse request body from a text-only CLI payload."""
    parsed = to_gemini(kind, payload)
    system = [{'text': part['text']} for part in parsed.get('systemInstruction', {}).get('parts', [])]
    system.append({'text': '请只返回助手指令要求的 JSON 对象。'})
    messages = []
    for turn in parsed['contents']:
        role = 'assistant' if turn['role'] == 'model' else 'user'
        content = [{'text': part['text']} for part in turn['parts']]
        messages.append({'role': role, 'content': content})
    generation = parsed['generationConfig']
    inference = {'maxTokens': generation['maxOutputTokens']}
    # Claude models on Bedrock reject requests specifying both temperature and topP.
    if 'temperature' in generation:
        inference['temperature'] = generation['temperature']
    elif 'topP' in generation:
        inference['topP'] = generation['topP']
    return {'system': system, 'messages': messages, 'inferenceConfig': inference}


def _tokens(usage, key, default=0):
    value = usage.get(key, default)
    if type(value) is not int or value < 0:
        raise BedrockResponseError('Bedrock 返回了无效的用量统计。')
    return value


def from_bedrock(kind, result, model):
    """Translate a complete Bedrock Converse reply for the caller and its SSE stream."""
    if not isinstance(result, dict) or result.get('error') or result.get('message'):
        raise BedrockResponseError('Bedrock 没有返回可用回复。')
    stop_reason = result.get('stopReason')
    if stop_reason not in ('end_turn', 'max_tokens', 'stop_sequence'):
        raise BedrockResponseError('Bedrock 未完成生成或拒绝了请求。')
    output = result.get('output')
    message = output.get('message') if isinstance(output, dict) else None
    if (not isinstance(message, dict) or message.get('role', 'assistant') != 'assistant'
            or not isinstance(message.get('content'), list)):
        raise BedrockResponseError('Bedrock 没有返回可用的文本回复。')
    truncated = stop_reason == 'max_tokens'
    visible = []
    for block in message['content']:
        if not isinstance(block, dict):
            raise BedrockResponseError('Bedrock 回复格式无效。')
        if 'reasoningContent' in block and len(block) == 1:
            continue
        if 'text' not in block or not isinstance(block['text'], str) or set(block) - {'text'}:
            raise BedrockResponseError('Bedrock 返回了非文本内容。')
        visible.append(block['text'])
    text = ''.join(visible)
    if not truncated and not text.strip():
        raise BedrockResponseError('Bedrock 没有返回可用正文。')

    usage = result.get('usage', {})
    if not isinstance(usage, dict):
        raise BedrockResponseError('Bedrock 返回了无效的用量统计。')
    inputs = _tokens(usage, 'inputTokens')
    outputs = _tokens(usage, 'outputTokens')
    cached = _tokens(usage, 'cacheReadInputTokens')
    total = _tokens(usage, 'totalTokens', inputs + outputs)
    normalized = {
        'candidates': [{'finishReason': 'MAX_TOKENS' if truncated else 'STOP', 'content': {'parts': [{'text': text}]}}],
        'usageMetadata': {
            'promptTokenCount': inputs,
            'candidatesTokenCount': outputs,
            'thoughtsTokenCount': 0,
            'cachedContentTokenCount': cached,
            'totalTokenCount': total,
        },
    }
    try:
        return from_gemini(kind, normalized, model)
    except GeminiResponseError:
        raise BedrockResponseError('Bedrock 回复格式无效。') from None
