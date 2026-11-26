"""DeepSeek Chat Completions translation for the two private text-only workers."""
from .gemini_protocol import GeminiResponseError, from_gemini, stream_events, to_gemini


class DeepSeekResponseError(Exception):
    """Client-safe error that never includes provider diagnostics or chat content."""


def to_deepseek(kind, payload, model):
    """Build the upstream request using only the operator-selected model."""
    parsed = to_gemini(kind, payload)
    rules = [part['text'] for part in parsed.get('systemInstruction', {}).get('parts', [])]
    rules.append('请只返回助手指令要求的 JSON 对象。')
    messages = [{'role': 'system', 'content': '\n\n'.join(rules)}]
    for turn in parsed['contents']:
        role = 'assistant' if turn['role'] == 'model' else 'user'
        messages.append({'role': role, 'content': '\n\n'.join(part['text'] for part in turn['parts'])})
    generation = parsed['generationConfig']
    body = {'model': model, 'messages': messages, 'max_tokens': generation['maxOutputTokens'],
            'response_format': {'type': 'json_object'}, 'stream': False}
    if 'temperature' in generation:
        body['temperature'] = generation['temperature']
    if 'topP' in generation:
        body['top_p'] = generation['topP']
    return body


def _tokens(usage, key, default=0):
    value = usage.get(key, default)
    if type(value) is not int or value < 0:
        raise DeepSeekResponseError('DeepSeek 返回了无效的用量统计。')
    return value


def from_deepseek(kind, result, model):
    """Translate a complete Chat Completions reply for the caller and its SSE stream."""
    if (not isinstance(result, dict) or result.get('error')
            or not isinstance(result.get('choices'), list) or not result['choices']):
        raise DeepSeekResponseError('DeepSeek 没有返回可用回复。')
    choice = result['choices'][0]
    if not isinstance(choice, dict) or choice.get('finish_reason') not in ('stop', 'length'):
        raise DeepSeekResponseError('DeepSeek 未完成生成或拒绝了请求。')
    message = choice.get('message')
    if (not isinstance(message, dict) or message.get('role', 'assistant') != 'assistant'
            or message.get('tool_calls') or message.get('function_call') or message.get('refusal')):
        raise DeepSeekResponseError('DeepSeek 没有返回可用的文本回复。')
    truncated = choice['finish_reason'] == 'length'
    text = message.get('content')
    if text is None and truncated:
        text = ''
    if not isinstance(text, str) or (not truncated and not text.strip()):
        raise DeepSeekResponseError('DeepSeek 没有返回可用正文。')

    usage = result.get('usage', {})
    if not isinstance(usage, dict):
        raise DeepSeekResponseError('DeepSeek 返回了无效的用量统计。')
    details = usage.get('completion_tokens_details')
    if details is None:
        details = {}
    if not isinstance(details, dict):
        raise DeepSeekResponseError('DeepSeek 返回了无效的用量统计。')
    prompt = _tokens(usage, 'prompt_tokens')
    completion = _tokens(usage, 'completion_tokens')
    reasoning = _tokens(details, 'reasoning_tokens')
    if reasoning > completion:
        raise DeepSeekResponseError('DeepSeek 返回了无效的用量统计。')
    # Chat Completions counts thought tokens inside completion_tokens. The shared
    # renderer expects separate visible-candidate and thought token counters.
    normalized = {
        'candidates': [{'finishReason': 'MAX_TOKENS' if truncated else 'STOP', 'content': {'parts': [{'text': text}]}}],
        'usageMetadata': {'promptTokenCount': prompt, 'candidatesTokenCount': completion - reasoning,
                          'thoughtsTokenCount': reasoning, 'cachedContentTokenCount': _tokens(usage, 'prompt_cache_hit_tokens'),
                          'totalTokenCount': _tokens(usage, 'total_tokens', prompt + completion)},
    }
    try:
        return from_gemini(kind, normalized, model)
    except GeminiResponseError:
        raise DeepSeekResponseError('DeepSeek 回复格式无效。') from None
