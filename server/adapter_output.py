"""Read one complete JSON plan from a conversation adapter's response."""
import json
import math
import re

FENCE_MARKER = re.compile(r'`{3,}|~{3,}')


class AdapterOutputError(ValueError):
    """The response does not contain one unambiguous, finite JSON object."""


def _finite_float(raw):
    number = float(raw)
    if not math.isfinite(number):
        raise ValueError('非有限数值')
    return number


def _object_span(text):
    """Find the sole outer object without considering any of its children."""
    closers = []
    start = None
    span = None
    quoted = escaped = False
    for pos, char in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        # A leading quote can start a JSON string root. Elsewhere in wrapper
        # prose it may just denote inches, including immediately before a plan.
        elif char == '"' and (closers or pos == 0):
            quoted = True
        elif char in '{[':
            if not closers:
                start = pos
                if char == '{' and span is not None:
                    raise AdapterOutputError('输出中存在多个 JSON 对象')
            closers.append('}' if char == '{' else ']')
        elif char in '}]':
            if not closers or closers.pop() != char:
                raise AdapterOutputError('输出中的括号不匹配')
            if not closers and text[start] == '{':
                span = start, pos + 1
    if closers or span is None:
        raise AdapterOutputError('输出中缺少完整的顶层 JSON 对象')
    return span


DEFAULT_REPAIR_PROMPT = (
    '上一轮未输出有效内容。请直接依据系统指令和对话记录回应最后一条用户消息，'
    '只输出一个合法的裸 JSON 对象，不要包含 Markdown 代码块、解释说明或任何额外前后缀。'
)


def build_repair_prompt(previous_text, *, max_chars=16000):
    """Build a self-contained JSON repair prompt that embeds the Turn-1 draft verbatim."""
    draft = previous_text.strip() if isinstance(previous_text, str) else ''
    if not draft:
        return DEFAULT_REPAIR_PROMPT
    if len(draft) > max_chars:
        draft = draft[:max_chars] + '\n…（以下过长部分已截断）'
    return (
        '请把下面这段上一轮草稿严格改写为一个合法的裸 JSON 对象输出，'
        '忠实保留原有意思并遵守系统指令规定的字段格式；'
        '不要包含 Markdown 代码块、解释说明或任何额外前后缀，'
        '也不要反问或要求重新提供内容。\n\n'
        '上一轮草稿（JSON 字符串字面量）：\n'
        + json.dumps(draft, ensure_ascii=False)
    )


def parse_plan(text):
    if not isinstance(text, str):
        raise AdapterOutputError('输出必须为文本')
    text = text.strip()
    start, end = _object_span(text)
    before, after = text[:start], text[end:]
    # Fence markers inside a plan's JSON strings are ordinary response text.
    openings = list(FENCE_MARKER.finditer(before))
    closings = list(FENCE_MARKER.finditer(after))
    if openings or closings:
        if len(openings) != 1 or len(closings) != 1:
            raise AdapterOutputError('输出必须只含一个完整 JSON 代码块')
        opening, closing = openings[0], closings[0]
        if (not closing.group().startswith(opening.group()) or after[:closing.start()].strip()
                or not re.fullmatch(r'[^\r\n]*\r?\n\s*', before[opening.end():])):
            raise AdapterOutputError('JSON 代码块围栏或内容不完整')
    try:
        return json.loads(text[start:end], parse_float=_finite_float, parse_constant=_finite_float)
    except (ValueError, RecursionError) as exc:
        raise AdapterOutputError('输出不是合法的有限 JSON 对象') from exc
