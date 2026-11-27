"""Strictly allowlisted multi-agent Responses API protocol for Codex MOA.

Supports bidirectional translation between Codex CLI's OpenAI Responses API
(`multi_agent_v1` / `collaboration` namespace tools, `function_call`,
`function_call_output`, and multi-item SSE streams) and three upstream providers:
- Google Gemini (`generateContent` with `functionDeclarations`/`functionCall`/`functionResponse`
  and bounded per-(call_id, model) `thoughtSignature` preservation)
- DeepSeek Chat Completions (`tools`/`tool_calls`/`role: tool`)
- Amazon Bedrock Converse (`toolConfig`/`toolUse`/`toolResult`)

Only native Codex collaboration tools are exposed upstream. Codex may declare
`request_user_input`, which is filtered for unattended jobs. Shell, filesystem,
patch, MCP, and web-search tools are rejected before any upstream call.
"""
from collections import OrderedDict
import json
import math
import threading
import time
import uuid

try:
    from .bedrock_protocol import BedrockResponseError
except ImportError:
    class BedrockResponseError(Exception):
        pass

try:
    from .deepseek_protocol import DeepSeekResponseError
except ImportError:
    class DeepSeekResponseError(Exception):
        pass

try:
    from .gemini_protocol import GeminiResponseError
except ImportError:
    class GeminiResponseError(Exception):
        pass

MAX_MOA_TOKENS = 8192
MAX_TOOL_CALLS_PER_TURN = 16
MAX_SIGNATURE_ENTRIES = 256
MAX_SIGNATURE_TOTAL_BYTES = 2 * 1024 * 1024
SKIP_THOUGHT_SIGNATURE = 'skip_thought_signature_validator'

IGNORED_TOPLEVEL_TOOLS = frozenset({'request_user_input'})
ALLOWED_NAMESPACES = {
    'multi_agent_v1': frozenset({
        'spawn_agent',
        'send_input',
        'wait_agent',
        'resume_agent',
        'close_agent',
    }),
    'collaboration': frozenset({
        'spawn_agent',
        'followup_task',
        'send_message',
        'list_agents',
        'interrupt_agent',
        'wait_agent',
    }),
}

_GEMINI_ALLOWED_SCHEMA_KEYS = frozenset({
    'type', 'description', 'enum', 'properties', 'required', 'items', 'nullable',
})
_JSON_ALLOWED_SCHEMA_KEYS = frozenset({
    'type', 'description', 'enum', 'properties', 'required', 'items',
    'additionalProperties', 'minimum', 'maximum', 'minItems', 'maxItems',
})


class ThoughtSignatureCache:
    """Thread-safe bounded LRU cache mapping (call_id, model) -> Gemini thoughtSignature."""

    def __init__(self, *, max_entries=MAX_SIGNATURE_ENTRIES, max_bytes=MAX_SIGNATURE_TOTAL_BYTES):
        self._lock = threading.Lock()
        self._max_entries = max(1, int(max_entries))
        self._max_bytes = max(1024, int(max_bytes))
        self._items = OrderedDict()
        self._total_bytes = 0

    def _entry_size(self, key, value):
        return len(key[0].encode('utf-8')) + len(key[1].encode('utf-8')) + len(value.encode('utf-8'))

    def put(self, call_id, model, signature):
        if not isinstance(call_id, str) or not call_id or not isinstance(model, str) or not model:
            return
        if not isinstance(signature, str) or not signature:
            return
        key = (call_id, model)
        size = self._entry_size(key, signature)
        if size > self._max_bytes:
            return
        with self._lock:
            old = self._items.pop(key, None)
            if old is not None:
                self._total_bytes -= self._entry_size(key, old)
            while self._items and (
                len(self._items) >= self._max_entries or self._total_bytes + size > self._max_bytes
            ):
                ev_k, ev_v = self._items.popitem(last=False)
                self._total_bytes -= self._entry_size(ev_k, ev_v)
            self._items[key] = signature
            self._total_bytes += size

    def get(self, call_id, model):
        if not isinstance(call_id, str) or not isinstance(model, str):
            return None
        key = (call_id, model)
        with self._lock:
            val = self._items.get(key)
            if val is not None:
                self._items.move_to_end(key)
            return val

    def find_model_for_calls(self, call_ids):
        """Return the model that issued the most recent cached thoughtSignature among `call_ids`."""
        if not call_ids:
            return None
        with self._lock:
            for cid in reversed(call_ids):
                if not isinstance(cid, str) or not cid:
                    continue
                for (k_cid, k_model) in reversed(self._items):
                    if k_cid == cid:
                        return k_model
        return None


def encode_tool_name(namespace, name):
    if namespace:
        return f'ns__{namespace}__{name}'
    return name


def _extract_agent_message_parts(value):
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise ValueError('MOA agent_message 内容格式无效。')
    out = []
    for block in value:
        if not isinstance(block, dict):
            raise ValueError('MOA agent_message 块格式无效。')
        btype = block.get('type')
        if btype in ('text', 'input_text', 'output_text') and isinstance(block.get('text'), str):
            out.append(block['text'])
        elif btype == 'encrypted_content' and isinstance(block.get('encrypted_content'), str):
            out.append(block['encrypted_content'])
        else:
            raise ValueError('MOA agent_message 仅支持纯文本与受控协同载荷。')
    return out


def _extract_text_parts(value):
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise ValueError('MOA 代理仅支持文本内容。')
    out = []
    for block in value:
        if not isinstance(block, dict):
            raise ValueError('MOA 消息块格式无效。')
        btype = block.get('type')
        if btype in ('text', 'input_text', 'output_text') and isinstance(block.get('text'), str):
            out.append(block['text'])
        else:
            raise ValueError('MOA 代理仅支持纯文本消息块。')
    return out


def _sanitize_schema(schema, *, for_gemini=False):
    if not isinstance(schema, dict):
        return {'type': 'object', 'properties': {}}
    allowed = _GEMINI_ALLOWED_SCHEMA_KEYS if for_gemini else _JSON_ALLOWED_SCHEMA_KEYS
    cleaned = {}
    for k, v in schema.items():
        if k not in allowed:
            continue
        if k == 'properties' and isinstance(v, dict):
            cleaned['properties'] = {
                str(pk): _sanitize_schema(pv, for_gemini=for_gemini)
                for pk, pv in v.items()
                if isinstance(pk, str)
            }
        elif k == 'items' and isinstance(v, dict):
            cleaned['items'] = _sanitize_schema(v, for_gemini=for_gemini)
        elif k == 'required' and isinstance(v, list):
            cleaned['required'] = [str(x) for x in v if isinstance(x, str)]
        elif k == 'enum' and isinstance(v, list):
            cleaned['enum'] = [x for x in v if isinstance(x, (str, int, float, bool))]
        elif k == 'type':
            if isinstance(v, str):
                cleaned['type'] = v.lower()
            elif isinstance(v, list):
                non_null = [t.lower() for t in v if isinstance(t, str) and t.lower() != 'null']
                cleaned['type'] = non_null[0] if non_null else 'string'
                if for_gemini and any(isinstance(t, str) and t.lower() == 'null' for t in v):
                    cleaned['nullable'] = True
        elif k == 'description' and isinstance(v, str):
            cleaned['description'] = v[:1024]
        elif k in ('nullable', 'additionalProperties') and isinstance(v, bool):
            cleaned[k] = v
        elif k in ('minimum', 'maximum', 'minItems', 'maxItems') and isinstance(v, (int, float)) and not isinstance(v, bool):
            cleaned[k] = v
    if 'type' not in cleaned:
        cleaned['type'] = 'object' if 'properties' in cleaned else 'string'
    if cleaned['type'] == 'object' and 'properties' not in cleaned:
        cleaned['properties'] = {}
    if cleaned['type'] == 'array' and 'items' not in cleaned:
        cleaned['items'] = {'type': 'string'}
    if for_gemini and cleaned.get('type') == 'object' and 'required' in cleaned:
        props = cleaned.get('properties') or {}
        cleaned['required'] = [r for r in cleaned['required'] if r in props]
        if not cleaned['required']:
            del cleaned['required']
    return cleaned


def validate_codex_moa_tools(raw_tools):
    """Validate and flatten strictly allowlisted Codex MOA tools.

    Returns:
        declared_tools: list of dicts `{flat_name, namespace, name, description, parameters}`
        declared_map: dict `flat_name -> (namespace, name)`
        pair_map: dict `(namespace, name) -> flat_name`
    """
    if raw_tools is None:
        raw_tools = []
    if not isinstance(raw_tools, list):
        raise ValueError('MOA tools 必须为数组。')

    declared_tools = []
    declared_map = {}
    pair_map = {}
    seen_namespaces = set()
    seen_tools = set()

    def _register(namespace, spec):
        if not isinstance(spec, dict) or spec.get('type') != 'function':
            raise ValueError('MOA 工具声明仅允许受控 function 类型。')
        name = spec.get('name')
        if not isinstance(name, str) or not name.strip():
            raise ValueError('MOA 工具缺少有效名称。')
        name = name.strip()
        if namespace:
            allowed_members = ALLOWED_NAMESPACES.get(namespace)
            if allowed_members is None or name not in allowed_members:
                raise ValueError(f'MOA 代理拒绝未授权的协作工具：{namespace}.{name}')
        elif name not in IGNORED_TOPLEVEL_TOOLS:
            raise ValueError(f'MOA 代理拒绝未授权的顶层工具：{name}')
        flat = encode_tool_name(namespace, name)
        if flat in seen_tools:
            raise ValueError(f'MOA 工具声明存在重名冲突：{flat}')
        seen_tools.add(flat)
        params = spec.get('parameters')
        if params is not None and not isinstance(params, dict):
            raise ValueError('MOA 工具参数 Schema 无效。')
        if not namespace:
            return
        desc = str(spec.get('description') or '')[:1024]
        declared_map[flat] = (namespace, name)
        pair_map[(namespace, name)] = flat
        declared_tools.append({
            'flat_name': flat,
            'namespace': namespace,
            'name': name,
            'description': desc,
            'parameters': params if isinstance(params, dict) else {'type': 'object', 'properties': {}},
        })

    for entry in raw_tools:
        if not isinstance(entry, dict):
            raise ValueError('MOA 工具条目必须为对象。')
        etype = entry.get('type')
        if etype == 'function':
            _register('', entry)
        elif etype == 'namespace':
            ns_name = entry.get('name')
            if not isinstance(ns_name, str) or ns_name not in ALLOWED_NAMESPACES:
                raise ValueError('MOA 代理拒绝未授权的工具命名空间。')
            if ns_name in seen_namespaces:
                raise ValueError('MOA 工具命名空间重复声明。')
            seen_namespaces.add(ns_name)
            if len(seen_namespaces) > 1:
                raise ValueError('单次 MOA 作业仅允许启用一套协作命名空间。')
            members = entry.get('tools')
            if not isinstance(members, list) or not members:
                raise ValueError('MOA 工具命名空间成员不能为空。')
            for sub in members:
                _register(ns_name, sub)
        else:
            raise ValueError('MOA 代理拒绝非白名单工具类型。')

    return declared_tools, declared_map, pair_map


def parse_codex_moa_request(payload):
    """Validate and normalize a Codex Responses API MOA request into canonical IR."""
    if not isinstance(payload, dict):
        raise ValueError('MOA 请求必须为 JSON 对象。')
    declared_tools, declared_map, pair_map = validate_codex_moa_tools(payload.get('tools', []))

    choice = payload.get('tool_choice', 'auto')
    if isinstance(choice, dict):
        choice = choice.get('type')
    if choice not in ('auto', 'none') or payload.get('previous_response_id'):
        raise ValueError('MOA 代理仅支持完整无状态对话与 auto/none tool_choice。')

    system_texts = []
    if payload.get('instructions') is not None:
        system_texts.extend(_extract_text_parts(payload['instructions']))

    raw_input = payload.get('input')
    if isinstance(raw_input, str):
        raw_input = [{'type': 'message', 'role': 'user', 'content': raw_input}]
    if not isinstance(raw_input, list) or not raw_input:
        raise ValueError('MOA 请求需要非空 input 数组。')

    events = []
    seen_call_ids = {}
    for item in raw_input:
        if not isinstance(item, dict):
            raise ValueError('MOA input 项必须为对象。')
        itype = item.get('type', 'message')
        if itype == 'message':
            role = item.get('role')
            texts = _extract_text_parts(item.get('content'))
            if role in ('system', 'developer'):
                system_texts.extend(texts)
            elif role in ('user', 'assistant'):
                joined = '\n'.join(t for t in texts if t)
                if joined:
                    events.append({'kind': 'message', 'role': role, 'text': joined})
            else:
                raise ValueError('MOA 消息角色无效。')
        elif itype == 'function_call':
            call_id = item.get('call_id')
            name = item.get('name')
            namespace = item.get('namespace') or ''
            args_raw = item.get('arguments')
            if (not isinstance(call_id, str) or not call_id.strip()
                    or not isinstance(name, str) or not name.strip()
                    or not isinstance(namespace, str)):
                raise ValueError('MOA function_call 缺少 call_id 或 name。')
            call_id = call_id.strip()
            name = name.strip()
            namespace = namespace.strip()
            flat = pair_map.get((namespace, name))
            if flat is None and not namespace:
                # Some callers omit namespace in echoed history; resolve uniquely if declared.
                matches = [f for f, (ns, nm) in declared_map.items() if nm == name]
                if len(matches) == 1:
                    flat = matches[0]
                    namespace = declared_map[flat][0]
            if flat is None:
                raise ValueError(f'MOA 历史包含未授权或未声明的工具调用：{namespace}.{name}')
            if isinstance(args_raw, dict):
                args_obj = args_raw
            elif isinstance(args_raw, str):
                try:
                    args_obj = json.loads(args_raw) if args_raw.strip() else {}
                except ValueError:
                    raise ValueError('MOA function_call arguments 必须为合法 JSON。')
                if not isinstance(args_obj, dict):
                    raise ValueError('MOA function_call arguments 必须为 JSON 对象。')
            else:
                raise ValueError('MOA function_call arguments 格式无效。')
            if call_id in seen_call_ids:
                raise ValueError(f'MOA 历史包含重复的 call_id：{call_id}')
            seen_call_ids[call_id] = (flat, namespace, name)
            events.append({
                'kind': 'function_call',
                'call_id': call_id,
                'flat_name': flat,
                'namespace': namespace,
                'name': name,
                'arguments': args_obj,
            })
        elif itype == 'function_call_output':
            call_id = item.get('call_id')
            if not isinstance(call_id, str) or not call_id.strip():
                raise ValueError('MOA function_call_output 缺少 call_id。')
            call_id = call_id.strip()
            if call_id not in seen_call_ids:
                raise ValueError(f'MOA function_call_output 引用了不存在的 call_id：{call_id}')
            raw_out = item.get('output')
            if isinstance(raw_out, str):
                out_text = raw_out
            elif isinstance(raw_out, list):
                out_text = '\n'.join(_extract_text_parts(raw_out))
            elif isinstance(raw_out, dict):
                out_text = json.dumps(raw_out, ensure_ascii=False)
            else:
                raise ValueError('MOA function_call_output.output 格式无效。')
            flat, namespace, name = seen_call_ids[call_id]
            events.append({
                'kind': 'function_call_output',
                'call_id': call_id,
                'flat_name': flat,
                'namespace': namespace,
                'name': name,
                'output': out_text,
            })
        elif itype == 'agent_message':
            # Codex multi_agent_v2 (`collaboration` / swarm) delivers inter-agent task and
            # final-answer envelopes as `agent_message` input items.
            texts = _extract_agent_message_parts(item.get('content'))
            body_text = '\n'.join(t for t in texts if t)
            if body_text:
                author = item.get('author') if isinstance(item.get('author'), str) else ''
                recipient = item.get('recipient') if isinstance(item.get('recipient'), str) else ''
                header_parts = []
                if author.strip():
                    header_parts.append(f'from={author.strip()}')
                if recipient.strip():
                    header_parts.append(f'to={recipient.strip()}')
                prefix = f"[agent_message {' '.join(header_parts)}]\n" if header_parts else ''
                events.append({'kind': 'message', 'role': 'user', 'text': prefix + body_text})
        elif itype == 'reasoning':
            # Codex may echo opaque reasoning summary items in history; safely ignore non-executable summaries.
            continue
        else:
            raise ValueError(f'MOA 代理不支持 input 类型：{itype}')

    if not events:
        raise ValueError('MOA 请求缺少有效对话内容。')
    if events[-1]['kind'] == 'message' and events[-1]['role'] != 'user':
        raise ValueError('MOA 对话最后一条消息必须来自用户或工具结果。')
    if events[-1]['kind'] == 'function_call':
        raise ValueError('MOA 对话不能以未返回结果的 function_call 结尾。')

    limit = payload.get('max_output_tokens', MAX_MOA_TOKENS)
    if type(limit) is not int or limit <= 0:
        raise ValueError('MOA max_output_tokens 无效。')
    gen = {'max_tokens': min(limit, MAX_MOA_TOKENS)}
    for field, upper in (('temperature', 2), ('top_p', 1)):
        val = payload.get(field)
        if val is not None:
            if type(val) not in (int, float) or not 0 <= val <= upper or not math.isfinite(val):
                raise ValueError('MOA 采样参数无效。')
            gen[field] = val

    return {
        'system': [t for t in system_texts if t],
        'events': events,
        'tools': declared_tools,
        'declared_map': declared_map,
        'tool_choice': choice,
        'generation': gen,
    }


def _output_payload_for_gemini(text):
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
        return {'result': parsed}
    except ValueError:
        return {'output': text}


def _build_responses_envelope(model, output_items, *, incomplete=False, usage=None):
    status = 'incomplete' if incomplete else 'completed'
    u = usage or {}
    inputs = int(u.get('input_tokens', 0))
    outputs = int(u.get('output_tokens', 0))
    cached = int(u.get('cached_tokens', 0))
    reasoning = int(u.get('reasoning_tokens', 0))
    total = int(u.get('total_tokens', inputs + outputs))
    return {
        'id': 'resp_' + uuid.uuid4().hex,
        'object': 'response',
        'created_at': int(time.time()),
        'model': model,
        'status': status,
        'error': None,
        'incomplete_details': {'reason': 'max_output_tokens'} if incomplete else None,
        'output': output_items,
        'usage': {
            'input_tokens': inputs,
            'output_tokens': outputs,
            'total_tokens': total,
            'input_tokens_details': {'cached_tokens': cached},
            'output_tokens_details': {'reasoning_tokens': reasoning},
        },
    }


def _make_function_call_item(flat_name, args_obj, declared_map, *, call_id=None):
    if flat_name not in declared_map:
        raise ValueError(f'上游返回了未声明或未授权的工具调用：{flat_name}')
    namespace, name = declared_map[flat_name]
    cid = (call_id or '').strip() or ('call_' + uuid.uuid4().hex[:24])
    if isinstance(args_obj, str):
        try:
            parsed = json.loads(args_obj) if args_obj.strip() else {}
        except ValueError:
            raise ValueError('上游工具调用参数不是合法 JSON。')
        if not isinstance(parsed, dict):
            raise ValueError('上游工具调用参数必须为 JSON 对象。')
        args_json = json.dumps(parsed, ensure_ascii=False, separators=(',', ':'))
    elif isinstance(args_obj, dict):
        args_json = json.dumps(args_obj, ensure_ascii=False, separators=(',', ':'))
    else:
        raise ValueError('上游工具调用参数格式无效。')
    item = {
        'id': 'fc_' + uuid.uuid4().hex[:24],
        'type': 'function_call',
        'status': 'completed',
        'call_id': cid,
        'name': name,
        'arguments': args_json,
    }
    if namespace:
        item['namespace'] = namespace
    return item


# ── Gemini MOA Translation ─────────────────────────────────────────────────

def to_gemini_moa(payload, *, model='', sig_cache=None, allow_skip_signature=False):
    ir = parse_codex_moa_request(payload)
    contents = []

    def _append_part(role, part):
        if contents and contents[-1]['role'] == role:
            contents[-1]['parts'].append(part)
        else:
            contents.append({'role': role, 'parts': [part]})

    for ev in ir['events']:
        if ev['kind'] == 'message':
            role = 'model' if ev['role'] == 'assistant' else 'user'
            _append_part(role, {'text': ev['text']})
        elif ev['kind'] == 'function_call':
            part = {'functionCall': {'name': ev['flat_name'], 'args': ev['arguments']}}
            is_first_fc_in_turn = (
                not contents
                or contents[-1]['role'] != 'model'
                or not any('functionCall' in p for p in contents[-1]['parts'])
            )
            sig = sig_cache.get(ev['call_id'], model) if (sig_cache is not None and model) else None
            if sig:
                part['thoughtSignature'] = sig
            elif is_first_fc_in_turn:
                prior_model = sig_cache.find_model_for_calls([ev['call_id']]) if sig_cache is not None else None
                is_cross_model = allow_skip_signature or (bool(prior_model) and bool(model) and prior_model != model)
                if is_cross_model:
                    # Confirmed cross-model replay: pass Gemini's documented sentinel on the first
                    # functionCall in the turn without ever leaking the other model's signature.
                    part['thoughtSignature'] = SKIP_THOUGHT_SIGNATURE
            _append_part('model', part)
        elif ev['kind'] == 'function_call_output':
            part = {
                'functionResponse': {
                    'name': ev['flat_name'],
                    'response': _output_payload_for_gemini(ev['output']),
                }
            }
            _append_part('user', part)

    gen = {'maxOutputTokens': ir['generation']['max_tokens']}
    if 'temperature' in ir['generation']:
        gen['temperature'] = ir['generation']['temperature']
    if 'top_p' in ir['generation']:
        gen['topP'] = ir['generation']['top_p']

    body = {'contents': contents, 'generationConfig': gen}
    if ir['system']:
        body['systemInstruction'] = {'parts': [{'text': t} for t in ir['system']]}
    if ir['tools'] and ir['tool_choice'] != 'none':
        decls = []
        for t in ir['tools']:
            decls.append({
                'name': t['flat_name'],
                'description': t['description'] or t['name'],
                'parameters': _sanitize_schema(t['parameters'], for_gemini=True),
            })
        body['tools'] = [{'functionDeclarations': decls}]
        body['toolConfig'] = {'functionCallingConfig': {'mode': 'AUTO'}}
    return body, ir['declared_map']


def _nonneg_int(mapping, key, default=0, err_cls=GeminiResponseError):
    val = mapping.get(key, default)
    if type(val) is not int or val < 0:
        raise err_cls('上游返回了无效的用量统计。')
    return val


def from_gemini_moa(result, response_model, declared_map, *, upstream_model='', sig_cache=None):
    if (not isinstance(result, dict) or result.get('error')
            or not isinstance(result.get('candidates'), list) or not result['candidates']):
        raise GeminiResponseError('Gemini 没有返回可用回复。')
    candidate = result['candidates'][0]
    if not isinstance(candidate, dict) or candidate.get('finishReason') not in ('STOP', 'MAX_TOKENS'):
        raise GeminiResponseError('Gemini 未完成生成或拒绝了请求。')
    incomplete = candidate['finishReason'] == 'MAX_TOKENS'
    content = candidate.get('content', {})
    parts = content.get('parts', []) if isinstance(content, dict) else None
    if not isinstance(parts, list):
        raise GeminiResponseError('Gemini 回复格式无效。')

    output_items = []
    text_buf = []
    fc_count = 0

    def _flush_text():
        if not text_buf:
            return
        text = ''.join(text_buf)
        text_buf.clear()
        if text.strip() or incomplete:
            output_items.append({
                'id': 'msg_' + uuid.uuid4().hex,
                'type': 'message',
                'role': 'assistant',
                'status': 'incomplete' if incomplete else 'completed',
                'content': [{'type': 'output_text', 'text': text, 'annotations': []}],
            })

    for part in parts:
        if not isinstance(part, dict):
            raise GeminiResponseError('Gemini 回复格式无效。')
        if part.get('thought') is True:
            continue
        if 'functionCall' in part:
            fc = part['functionCall']
            if not isinstance(fc, dict) or not isinstance(fc.get('name'), str):
                raise GeminiResponseError('Gemini 返回了无效的 functionCall。')
            fc_count += 1
            if fc_count > MAX_TOOL_CALLS_PER_TURN:
                raise GeminiResponseError('单轮工具调用数量超过安全上限。')
            _flush_text()
            try:
                fc_item = _make_function_call_item(fc['name'], fc.get('args') or {}, declared_map)
            except ValueError as exc:
                raise GeminiResponseError(str(exc)) from None
            sig = part.get('thoughtSignature')
            if sig_cache is not None and isinstance(sig, str) and sig and upstream_model:
                sig_cache.put(fc_item['call_id'], upstream_model, sig)
            output_items.append(fc_item)
        elif isinstance(part.get('text'), str):
            text_buf.append(part['text'])
        elif set(part) <= {'thoughtSignature'}:
            continue
        else:
            raise GeminiResponseError('Gemini 返回了不受支持的响应块。')

    _flush_text()
    if not output_items and not incomplete:
        raise GeminiResponseError('Gemini 没有返回可用文本或工具调用。')

    usage = result.get('usageMetadata', {})
    if not isinstance(usage, dict):
        raise GeminiResponseError('Gemini 返回了无效的用量统计。')
    inputs = _nonneg_int(usage, 'promptTokenCount', 0, GeminiResponseError)
    thoughts = _nonneg_int(usage, 'thoughtsTokenCount', 0, GeminiResponseError)
    cand_out = _nonneg_int(usage, 'candidatesTokenCount', 0, GeminiResponseError)
    outputs = cand_out + thoughts
    return _build_responses_envelope(
        response_model,
        output_items,
        incomplete=incomplete,
        usage={
            'input_tokens': inputs,
            'output_tokens': outputs,
            'total_tokens': _nonneg_int(usage, 'totalTokenCount', inputs + outputs, GeminiResponseError),
            'cached_tokens': _nonneg_int(usage, 'cachedContentTokenCount', 0, GeminiResponseError),
            'reasoning_tokens': thoughts,
        },
    )


# ── DeepSeek Chat Completions MOA Translation ─────────────────────────────

def to_deepseek_moa(payload, model, *, sig_cache=None):
    ir = parse_codex_moa_request(payload)
    messages = []
    if ir['system']:
        messages.append({'role': 'system', 'content': '\n\n'.join(ir['system'])})

    i = 0
    evs = ir['events']
    while i < len(evs):
        ev = evs[i]
        if ev['kind'] == 'message':
            if ev['role'] == 'assistant' and messages and messages[-1]['role'] == 'assistant' and 'tool_calls' not in messages[-1]:
                messages[-1]['content'] = (messages[-1]['content'] + '\n' + ev['text']).strip()
            else:
                messages.append({'role': ev['role'], 'content': ev['text']})
            i += 1
        elif ev['kind'] == 'function_call':
            # Group adjacent function_calls into a single assistant message with tool_calls.
            tcalls = []
            while i < len(evs) and evs[i]['kind'] == 'function_call':
                fc = evs[i]
                tcalls.append({
                    'id': fc['call_id'],
                    'type': 'function',
                    'function': {
                        'name': fc['flat_name'],
                        'arguments': json.dumps(fc['arguments'], ensure_ascii=False, separators=(',', ':')),
                    },
                })
                i += 1
            reasoning = ''
            if sig_cache is not None and model:
                for tc in tcalls:
                    cached = sig_cache.get(tc['id'], model)
                    if cached:
                        reasoning = cached
                        break
            if messages and messages[-1]['role'] == 'assistant' and 'tool_calls' not in messages[-1]:
                messages[-1]['tool_calls'] = tcalls
                messages[-1]['reasoning_content'] = reasoning
            else:
                messages.append({
                    'role': 'assistant',
                    'content': '',
                    'reasoning_content': reasoning,
                    'tool_calls': tcalls,
                })
        elif ev['kind'] == 'function_call_output':
            messages.append({
                'role': 'tool',
                'tool_call_id': ev['call_id'],
                'content': ev['output'],
            })
            i += 1

    body = {
        'model': model,
        'messages': messages,
        'max_tokens': ir['generation']['max_tokens'],
        'stream': False,
    }
    if 'temperature' in ir['generation']:
        body['temperature'] = ir['generation']['temperature']
    if 'top_p' in ir['generation']:
        body['top_p'] = ir['generation']['top_p']
    if ir['tools'] and ir['tool_choice'] != 'none':
        body['tools'] = [
            {
                'type': 'function',
                'function': {
                    'name': t['flat_name'],
                    'description': t['description'] or t['name'],
                    'parameters': _sanitize_schema(t['parameters'], for_gemini=False),
                },
            }
            for t in ir['tools']
        ]
        body['tool_choice'] = 'auto'
    return body, ir['declared_map']


def from_deepseek_moa(result, response_model, declared_map, *, upstream_model='', sig_cache=None):
    if (not isinstance(result, dict) or result.get('error')
            or not isinstance(result.get('choices'), list) or not result['choices']):
        raise DeepSeekResponseError('DeepSeek 没有返回可用回复。')
    choice = result['choices'][0]
    finish = choice.get('finish_reason') if isinstance(choice, dict) else None
    if finish not in ('stop', 'length', 'tool_calls'):
        raise DeepSeekResponseError('DeepSeek 未完成生成或拒绝了请求。')
    message = choice.get('message')
    if not isinstance(message, dict) or message.get('role', 'assistant') != 'assistant' or message.get('refusal'):
        raise DeepSeekResponseError('DeepSeek 回复格式无效。')

    incomplete = finish == 'length'
    output_items = []
    text = message.get('content')
    if isinstance(text, str) and (text.strip() or (incomplete and not message.get('tool_calls'))):
        output_items.append({
            'id': 'msg_' + uuid.uuid4().hex,
            'type': 'message',
            'role': 'assistant',
            'status': 'incomplete' if incomplete else 'completed',
            'content': [{'type': 'output_text', 'text': text, 'annotations': []}],
        })
    tool_calls = message.get('tool_calls') or []
    if not isinstance(tool_calls, list) or len(tool_calls) > MAX_TOOL_CALLS_PER_TURN:
        raise DeepSeekResponseError('DeepSeek tool_calls 格式无效或数量超限。')
    fc_ids = []
    for tc in tool_calls:
        if not isinstance(tc, dict) or tc.get('type', 'function') != 'function':
            raise DeepSeekResponseError('DeepSeek tool_calls 条目无效。')
        fn = tc.get('function')
        if not isinstance(fn, dict) or not isinstance(fn.get('name'), str):
            raise DeepSeekResponseError('DeepSeek tool_calls 缺少函数名。')
        try:
            fc_item = _make_function_call_item(
                fn['name'], fn.get('arguments') or '{}', declared_map, call_id=tc.get('id'),
            )
            fc_ids.append(fc_item['call_id'])
            output_items.append(fc_item)
        except ValueError as exc:
            raise DeepSeekResponseError(str(exc)) from None
    rc_text = message.get('reasoning_content')
    if fc_ids and sig_cache is not None and upstream_model and isinstance(rc_text, str) and rc_text:
        for cid in fc_ids:
            sig_cache.put(cid, upstream_model, rc_text)

    if not output_items and not incomplete:
        raise DeepSeekResponseError('DeepSeek 没有返回可用正文或工具调用。')

    usage = result.get('usage', {})
    if not isinstance(usage, dict):
        raise DeepSeekResponseError('DeepSeek 返回了无效的用量统计。')
    details = usage.get('completion_tokens_details') or {}
    if not isinstance(details, dict):
        raise DeepSeekResponseError('DeepSeek 返回了无效的用量统计。')
    prompt = _nonneg_int(usage, 'prompt_tokens', 0, DeepSeekResponseError)
    completion = _nonneg_int(usage, 'completion_tokens', 0, DeepSeekResponseError)
    reasoning = _nonneg_int(details, 'reasoning_tokens', 0, DeepSeekResponseError)
    return _build_responses_envelope(
        response_model,
        output_items,
        incomplete=incomplete,
        usage={
            'input_tokens': prompt,
            'output_tokens': completion,
            'total_tokens': _nonneg_int(usage, 'total_tokens', prompt + completion, DeepSeekResponseError),
            'cached_tokens': _nonneg_int(usage, 'prompt_cache_hit_tokens', 0, DeepSeekResponseError),
            'reasoning_tokens': reasoning,
        },
    )


# ── Amazon Bedrock Converse MOA Translation ────────────────────────────────

def to_bedrock_moa(payload):
    ir = parse_codex_moa_request(payload)
    messages = []

    def _append_block(role, block):
        if messages and messages[-1]['role'] == role:
            messages[-1]['content'].append(block)
        else:
            messages.append({'role': role, 'content': [block]})

    for ev in ir['events']:
        if ev['kind'] == 'message':
            _append_block(ev['role'], {'text': ev['text']})
        elif ev['kind'] == 'function_call':
            _append_block('assistant', {
                'toolUse': {
                    'toolUseId': ev['call_id'],
                    'name': ev['flat_name'],
                    'input': ev['arguments'],
                }
            })
        elif ev['kind'] == 'function_call_output':
            _append_block('user', {
                'toolResult': {
                    'toolUseId': ev['call_id'],
                    'content': [{'text': ev['output']}],
                }
            })

    inference = {'maxTokens': ir['generation']['max_tokens']}
    if 'temperature' in ir['generation']:
        inference['temperature'] = ir['generation']['temperature']
    elif 'top_p' in ir['generation']:
        inference['topP'] = ir['generation']['top_p']

    body = {'messages': messages, 'inferenceConfig': inference}
    if ir['system']:
        body['system'] = [{'text': t} for t in ir['system']]
    if ir['tools'] and ir['tool_choice'] != 'none':
        body['toolConfig'] = {
            'tools': [
                {
                    'toolSpec': {
                        'name': t['flat_name'],
                        'description': t['description'] or t['name'],
                        'inputSchema': {'json': _sanitize_schema(t['parameters'], for_gemini=False)},
                    }
                }
                for t in ir['tools']
            ],
            'toolChoice': {'auto': {}},
        }
    return body, ir['declared_map']


def from_bedrock_moa(result, response_model, declared_map):
    if not isinstance(result, dict) or result.get('error') or result.get('message'):
        raise BedrockResponseError('Bedrock 没有返回可用回复。')
    stop_reason = result.get('stopReason')
    if stop_reason not in ('end_turn', 'max_tokens', 'stop_sequence', 'tool_use'):
        raise BedrockResponseError('Bedrock 未完成生成或拒绝了请求。')
    output = result.get('output')
    message = output.get('message') if isinstance(output, dict) else None
    if (not isinstance(message, dict) or message.get('role', 'assistant') != 'assistant'
            or not isinstance(message.get('content'), list)):
        raise BedrockResponseError('Bedrock 回复格式无效。')

    incomplete = stop_reason == 'max_tokens'
    output_items = []
    text_buf = []
    fc_count = 0

    def _flush_text():
        if not text_buf:
            return
        text = ''.join(text_buf)
        text_buf.clear()
        if text.strip() or incomplete:
            output_items.append({
                'id': 'msg_' + uuid.uuid4().hex,
                'type': 'message',
                'role': 'assistant',
                'status': 'incomplete' if incomplete else 'completed',
                'content': [{'type': 'output_text', 'text': text, 'annotations': []}],
            })

    for block in message['content']:
        if not isinstance(block, dict):
            raise BedrockResponseError('Bedrock 回复块格式无效。')
        if 'reasoningContent' in block and len(block) == 1:
            continue
        if 'toolUse' in block:
            tu = block['toolUse']
            if not isinstance(tu, dict) or not isinstance(tu.get('name'), str):
                raise BedrockResponseError('Bedrock 返回了无效的 toolUse。')
            fc_count += 1
            if fc_count > MAX_TOOL_CALLS_PER_TURN:
                raise BedrockResponseError('单轮工具调用数量超过安全上限。')
            _flush_text()
            try:
                output_items.append(_make_function_call_item(
                    tu['name'], tu.get('input') or {}, declared_map, call_id=tu.get('toolUseId'),
                ))
            except ValueError as exc:
                raise BedrockResponseError(str(exc)) from None
        elif 'text' in block and isinstance(block['text'], str):
            text_buf.append(block['text'])
        else:
            raise BedrockResponseError('Bedrock 返回了不受支持的内容块。')

    _flush_text()
    if not output_items and not incomplete:
        raise BedrockResponseError('Bedrock 没有返回可用正文或工具调用。')

    usage = result.get('usage', {})
    if not isinstance(usage, dict):
        raise BedrockResponseError('Bedrock 返回了无效的用量统计。')
    inputs = _nonneg_int(usage, 'inputTokens', 0, BedrockResponseError)
    outputs = _nonneg_int(usage, 'outputTokens', 0, BedrockResponseError)
    cached = _nonneg_int(usage, 'cacheReadInputTokens', 0, BedrockResponseError)
    total = _nonneg_int(usage, 'totalTokens', inputs + outputs, BedrockResponseError)
    return _build_responses_envelope(
        response_model,
        output_items,
        incomplete=incomplete,
        usage={
            'input_tokens': inputs,
            'output_tokens': outputs,
            'total_tokens': total,
            'cached_tokens': cached,
            'reasoning_tokens': 0,
        },
    )


# ── OpenAI Responses SSE Renderer (Multi-Item: Text + Parallel Function Calls) ──

def stream_moa_events(reply):
    """Yield (event_name, event_dict) pairs for an OpenAI Responses MOA reply."""
    start = dict(reply, status='in_progress', output=[], usage=None, incomplete_details=None)
    events = [
        ('response.created', {'response': start}),
        ('response.in_progress', {'response': start}),
    ]
    for out_idx, item in enumerate(reply.get('output') or []):
        itype = item.get('type')
        if itype == 'function_call':
            in_prog = dict(item, status='in_progress', arguments='')
            events.append(('response.output_item.added', {'output_index': out_idx, 'item': in_prog}))
            args_str = item.get('arguments') or '{}'
            events.append(('response.function_call_arguments.delta', {
                'item_id': item['id'], 'output_index': out_idx, 'delta': args_str,
            }))
            events.append(('response.function_call_arguments.done', {
                'item_id': item['id'], 'output_index': out_idx, 'arguments': args_str,
            }))
            events.append(('response.output_item.done', {'output_index': out_idx, 'item': item}))
        elif itype == 'message':
            parts = item.get('content') or []
            events.append(('response.output_item.added', {
                'output_index': out_idx,
                'item': dict(item, status='in_progress', content=[]),
            }))
            for c_idx, part in enumerate(parts):
                pos = {'item_id': item['id'], 'output_index': out_idx, 'content_index': c_idx}
                text = part.get('text') or ''
                events.append(('response.content_part.added', dict(pos, part=dict(part, text=''))))
                events.append(('response.output_text.delta', dict(pos, delta=text, logprobs=[])))
                events.append(('response.output_text.done', dict(pos, text=text, logprobs=[])))
                events.append(('response.content_part.done', dict(pos, part=part)))
            events.append(('response.output_item.done', {'output_index': out_idx, 'item': item}))
    events.append(('response.' + reply['status'], {'response': reply}))
    for seq, (name, data) in enumerate(events):
        yield name, dict(data, type=name, sequence_number=seq)
