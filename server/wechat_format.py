"""Deterministic, pure-stdlib WeChat plain-text formatter (PA-154).

Converts raw Markdown-heavy model or system text into clean, WeChat-native plain text
using `【模块标题】`, `· 要点`, and readable blank-line spacing while preserving:
- verified URLs, `[S1]`/`[1]`/`[S1, 2]` citations, PDF page markers, and trailing `来源：` footers;
- numeric lists, emojis, math/technical literals (`2 * 3`, `2 ** 3`, `a | b`, `C#`, `#42`,
  `foo_bar`, `*.pdf`, `-3.2%`, `2026-12-16`);
- fenced code block contents with preserved relative indentation;
- redaction/security boundaries (`file://` scrubbing including spaces/Chinese/nested parens,
  position-based anti-synthesis so stripped Markdown can never construct new URLs or citations
  even when the same URL/citation legitimately exists elsewhere in the message).

Strict idempotence: `format_wechat_text(format_wechat_text(s)) == format_wechat_text(s)`.
Zero non-stdlib imports so isolated host runners (`python3 -I -S`) can import safely.
"""
from __future__ import annotations

import re

_FENCE_OPEN_RE = re.compile(r'^[ \t]*(`{3,}|~{3,})([^\n]*)$')
_HEADING_RE = re.compile(r'^[ \t]*#{1,6}[ \t]+(.*)$')
# One marker per iteration. Nested runs of markers backtrack exponentially on "----... text".
_HR_RE = re.compile(r'^[ \t]*([-*_—─])(?:[ \t]*\1){2,}[ \t]*$')
_BLOCKQUOTE_RE = re.compile(r'^[ \t]*(?:>[ \t]?)+')
_UL_RE = re.compile(r'^([ \t]*)[-*+•][ \t]+(.*)$')
_OL_RE = re.compile(r'^([ \t]*)(\d+[.、)])[ \t]+(.*)$')
_TABLE_SEP_RE = re.compile(r'^[ \t]*\|?[ \t]*:?-{2,}:?(?:[ \t]*\|[ \t]*:?-{2,}:?)+[ \t]*\|?[ \t]*$')
_SOURCE_FOOTER_START_RE = re.compile(r'^[ \t]*来源[：:][ \t]*$')
_SOURCE_ITEM_RE = re.compile(r'^[ \t]*\[(?:S?\d+)\][ \t]+')

_FILE_SCHEME_RE = re.compile(r'file://', re.I)
_FILE_STOP_CHARS = frozenset('\r\n\t<>|"\'`“”「」【】，。！？；：')
_FILE_EXTENSION_RE = re.compile(r'\.[A-Za-z][A-Za-z0-9]{0,11}(?=$|[?#,;!、\[])')
_FILE_MD_START_RE = re.compile(r'!?\[([^\[\]\n]*)\](\()[ \t]*(?=<?file://)', re.I)
_FILE_MD_ANGLE_RE = re.compile(r"""<file://[^<>\n]*>[ \t]*(?:(?:"[^"\n]*"|'[^'\n]*')[ \t]*)?\)""", re.I)

_HTTP_MD_LINK_RE = re.compile(
    r'!?\[([^\]\n]*)\]\(\s*(?:<((?:https?://)[^<>\n]*)>|((?:https?://)(?:[^()\s]|\([^()\n]*\))+))'
    r'(?:\s+(?:"[^"\n]*"|\'[^\'\n]*\'))?\s*\)',
    re.I,
)
_WRAPPED_HTTP_URL_RE = re.compile(
    r'(?:(?<!\*)\*\*(https?://[^\s<>|"\'*`“”「」【】，。！？；：（）]+)\*\*(?!\*)'
    r'|(?<!`)(`+)(https?://[^\s<>|"\'`“”「」【】，。！？；：（）]+)\2(?!`)'
    r'|(?<![A-Za-z0-9*])\*(https?://[^\s<>|"\'*`“”「」【】，。！？；：（）]+)\*(?![A-Za-z0-9*]))',
    re.I,
)
_BARE_HTTP_URL_RE = re.compile(r'https?://[^\s<>|"\'“”「」【】，。！？；：（）]+', re.I)
# Aligned with server/agent.py `_CITATION_RE`: supports `[S1]`, `[1]`, `[S1, S2]`, and mixed `[S1, 2]`.
_CITATION_TAG_RE = re.compile(r'\[[Ss]?\d+(?:\s*[,，、]\s*[Ss]?\d+)*\]')
_PAGE_MARKER_RE = re.compile(r'\[第\s*\d+(?:\s*[-–—]\s*\d+)?\s*页\]')
_REDACTED_MARKER_RE = re.compile(r'\[已脱敏\]|（(?:未核实链接已省略|本地链接已省略|受拦截链接已省略)）')

_INLINE_CODE_RE = re.compile(r'(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)')
_BOLD_STAR_RE = re.compile(r'(?<!\*)\*\*(?=\S)(.+?)(?<=\S)\*\*(?!\*)')
_BOLD_UNDER_RE = re.compile(r'(?<![A-Za-z0-9_])__(?=\S)(.+?)(?<=\S)__(?![A-Za-z0-9_])')
_STRIKE_RE = re.compile(r'(?<!~)~~(?=\S)(.+?)(?<=\S)~~(?!~)')
_ITALIC_STAR_RE = re.compile(r'(?<![A-Za-z0-9*])\*(?=\S)([^*\n]+?)(?<=\S)\*(?![A-Za-z0-9*])')
_ITALIC_UNDER_RE = re.compile(r'(?<![A-Za-z0-9_])_(?=\S)([^_\n]+?)(?<=\S)_(?![A-Za-z0-9_])')
_PURE_EMPH_DELIM_RE = re.compile(r'^[*_~]+$')
_EMPH_OPEN_RE = re.compile(r'(?<![A-Za-z0-9])([*_~])(?=\S)')
_EMPH_CLOSE_RE = re.compile(r'(?<=\S)([*_~])(?![A-Za-z0-9])')

_DIM_HEADER_RE = re.compile(
    r'^(?:维度|对比维度|项目|对比项|指标|核心指标|方面|分类|类别|属性|阶段|模块|主题|特点|方向|场景|对象|层级|类型|item|dimension|feature|metric|aspect|category)$',
    re.I,
)


def _strip_url_trailing_punct(url: str) -> tuple[str, str]:
    core = url.rstrip('.,;!?、')
    excess = max(0, core.count(')') - core.count('('))
    trailing = len(core) - len(core.rstrip(')'))
    if excess and trailing:
        core = core[:-min(excess, trailing)]
    return core, url[len(core):]


def _wrapped_url(m: re.Match) -> str:
    return m.group(1) or m.group(3) or m.group(4)


def url_in_match(match: re.Match) -> str:
    """Use the same paired delimiters for agent verification and outbound rendering."""
    core, _ = _strip_url_trailing_punct(match.group())
    start = match.start()
    if start and match.string[start - 1] in '*`':
        marker = match.string[start - 1]
        left = start - 1
        while left and match.string[left - 1] == marker:
            left -= 1
        wrapped = _WRAPPED_HTTP_URL_RE.match(match.string, left)
        if wrapped and wrapped.end() == start + len(core):
            return _strip_url_trailing_punct(_wrapped_url(wrapped))[0]
    return core


def _scrub_file_md_links(text: str) -> str:
    """Linear-time Markdown `!?[label](file://...)` scrubber handling spaces & nested parens."""
    if '](' not in text or 'file://' not in text.lower():
        return text
    # Index balanced destinations once. Searching for the close of every malformed
    # nested link separately would repeatedly scan the rest of the line.
    stack: list[int] = []
    ends: dict[int, int] = {}
    for idx, ch in enumerate(text):
        if ch == '(':
            stack.append(idx)
        elif ch == ')' and stack:
            ends[stack.pop()] = idx + 1
        elif ch == '\n':
            stack.clear()

    out: list[str] = []
    pos = 0
    for link in _FILE_MD_START_RE.finditer(text):
        if link.start() < pos:
            continue
        if text[link.end()] == '<':
            enclosed = _FILE_MD_ANGLE_RE.match(text, link.end())
            if not enclosed:
                continue
            end = enclosed.end()
        else:
            end = ends.get(link.start(2))
            if end is None:
                continue
        out.append(text[pos:link.start()])
        label = link.group(1).strip()
        # A stripped local destination must not splice its label into an adjacent
        # scheme, URL path, or citation before the outbound verifier sees it.
        edges = text[max(0, link.start() - 1):link.start()] + text[end:end + 1]
        if label and any(c.isascii() and not c.isspace() and c not in '.,;!?' for c in edges):
            label = f'（{label}）'
        out.append(label or '（本地链接已省略）')
        pos = end
    out.append(text[pos:])
    return ''.join(out)


def _scrub_file_bare_urls(text: str) -> str:
    """Linear-time bare `file://...` scrubber handling balanced ASCII/Chinese parens and spaced paths."""
    if 'file://' not in text.lower():
        return text
    out: list[str] = []
    n = len(text)
    pos = 0
    for m in _FILE_SCHEME_RE.finditer(text):
        start = m.start()
        if start < pos:
            continue
        out.append(text[pos:start])
        k = m.end()
        word_start = path_end = k
        extension = None
        paren_depth = 0
        cn_paren_depth = 0
        while k <= n:
            ch = text[k] if k < n else ''
            # Stop at the next URI even inside an unclosed parenthesis. Otherwise
            # consecutive malformed paths could rescan the entire remaining line.
            if word_start != m.end() and ch == ':' and text.startswith('://', k):
                break
            stop = (not ch or ch in _FILE_STOP_CHARS or (ch == ')' and not paren_depth)
                    or (ch == '）' and not cn_paren_depth))
            if stop or (ch == ' ' and not paren_depth and not cn_paren_depth):
                # Each word is inspected once. Spaces remain tentative until a directory
                # separator or filename extension confirms that the words belong to the path.
                word = text[word_start:k]
                if extension and ('/' not in word or word.startswith('/')):
                    break
                if word_start != m.end() and word.startswith('[') and word.endswith(']'):
                    break
                core = word.rstrip('.,;!?、*_~')
                # A dotted directory name can precede another path component.
                extension = _FILE_EXTENSION_RE.search(core)
                if extension:
                    # Remove a query/fragment with the path, but leave punctuation,
                    # closing Markdown marks and adjacent citations for the renderer.
                    suffix = core[extension.end():extension.end() + 1]
                    path_end = word_start + (len(core) if suffix in ('?', '#') else extension.end())
                    if path_end < k:
                        break
                elif word_start == m.end() or '/' in word:
                    path_end = k
                if stop:
                    break
                word_start = k + 1
            if ch == '(':
                paren_depth += 1
            elif ch == ')':
                paren_depth -= 1
            elif ch == '（':
                cn_paren_depth += 1
            elif ch == '）':
                cn_paren_depth -= 1
            k += 1
        out.append('（本地链接已省略）')
        pos = path_end
    out.append(text[pos:])
    return ''.join(out)


def _scrub_file_code_spans(text: str) -> str:
    """Scrub backticked `file://...` spans wholesale so spaced filenames never leak out."""
    if '`' not in text or 'file://' not in text.lower():
        return text

    def _repl(m: re.Match) -> str:
        if m.group(2).lstrip().lower().startswith('file://'):
            return '（本地链接已省略）'
        return m.group(0)

    return _INLINE_CODE_RE.sub(_repl, text)


def scrub_file_links(code_text: str) -> str:
    if not code_text or 'file://' not in code_text.lower():
        return code_text
    return _scrub_file_bare_urls(_scrub_file_md_links(_scrub_file_code_spans(code_text)))


def _split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith('|'):
        s = s[1:]
    if s.endswith('|') and not s.endswith('\\|'):
        s = s[:-1]
    cells: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '`' and (span := _INLINE_CODE_RE.match(s, i)):
            cur.append(span.group().replace('\\|', '|'))
            i = span.end()
            continue
        if ch == '\\' and i + 1 < n and s[i + 1] == '|':
            cur.append('|')
            i += 2
            continue
        if ch == '|':
            cells.append(''.join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    cells.append(''.join(cur).strip())
    return cells


def _has_unescaped_pipe(line: str) -> bool:
    i = 0
    n = len(line)
    while i < n:
        if line[i] == '\\' and i + 1 < n:
            i += 2
            continue
        if line[i] == '|':
            return True
        i += 1
    return False


class _Vault:
    """Store protected spans behind collision-free tokens and track per-character leaf origins."""

    def __init__(self, source: str):
        # Pick two characters absent from `source` so stripping Markdown can never
        # join fragments of user text into a valid vault token.
        used = set(source)
        avail = (chr(i) for i in range(0xe000, 0x110000) if chr(i) not in used)
        self._prefix = next(avail)
        self._suffix = next(avail)
        self._token_re = re.compile(re.escape(self._prefix) + r'(\d+)' + re.escape(self._suffix))
        self._items: list[str] = []
        self._marker_spans: dict[str, tuple[str, str]] = {}

    def put(self, value: str) -> str:
        idx = len(self._items)
        self._items.append(value)
        return f'{self._prefix}{idx}{self._suffix}'

    def put_inline_code(self, inner: str, ticks: str) -> str:
        token = self.put(inner)
        if _EMPH_OPEN_RE.search(inner) or _EMPH_CLOSE_RE.search(inner):
            self._marker_spans[token] = (inner, ticks)
        return token

    def _protect_inline_markers(self, line: str) -> str:
        """Check the rendered line, since separate table cells can become one sentence."""
        spans = self._marker_spans
        literal = self._token_re.sub(lambda m: spans[m[0]][0] if m[0] in spans else m[0], line)
        openings = {}
        for m in _EMPH_OPEN_RE.finditer(literal):
            openings.setdefault(m[1], m.start())
        paired = {m[1] for m in _EMPH_CLOSE_RE.finditer(literal) if openings.get(m[1], len(literal)) < m.start()}
        if not paired:
            return line

        def protect(m: re.Match) -> str:
            token = m.group()
            if token in spans:
                inner, ticks = spans[token]
                if any(ch in inner for ch in paired):
                    return self.put(ticks + inner + ticks)
            return token

        return self._token_re.sub(protect, line)

    def _expand(self, text: str, parent_origin: int, depth: int) -> tuple[list[str], list[int]]:
        if depth <= 0 or self._prefix not in text:
            return [text], [parent_origin] * len(text)
        chunks: list[str] = []
        origins: list[int] = []
        pos = 0
        for m in self._token_re.finditer(text):
            if m.start() > pos:
                seg = text[pos:m.start()]
                chunks.append(seg)
                origins.extend([parent_origin] * len(seg))
            idx = int(m.group(1))
            val = self._items[idx]
            sub_chunks, sub_origins = self._expand(val, idx, depth - 1)
            chunks.extend(sub_chunks)
            origins.extend(sub_origins)
            pos = m.end()
        if pos < len(text):
            seg = text[pos:]
            chunks.append(seg)
            origins.extend([parent_origin] * len(seg))
        return chunks, origins

    def restore_with_origins(self, text: str) -> tuple[str, list[int]]:
        if self._marker_spans:
            text = '\n'.join(self._protect_inline_markers(line) for line in text.split('\n'))
        chunks, origins = self._expand(text, -1, 6)
        return ''.join(chunks), origins


def _neutralize_unvaulted(text: str) -> str:
    """Neutralize any URL, citation, or file:// visible outside vault tokens before restore."""
    if not text:
        return ''
    out = scrub_file_links(text)

    def _break_url(m: re.Match) -> str:
        core, tail = _strip_url_trailing_punct(m.group(0))
        return core.replace('://', ' ://', 1) + tail

    out = _BARE_HTTP_URL_RE.sub(_break_url, out)
    out = _CITATION_TAG_RE.sub(lambda m: m.group(0)[1:-1], out)
    return out


def _neutralize_cross_boundary(restored: str, origins: list[int]) -> str:
    """Defense-in-depth: neutralize any URL/citation assembled across distinct vault/prose boundaries."""
    if not restored:
        return ''

    def _single_vault_origin(start: int, end: int) -> bool:
        if start >= end or end > len(origins):
            return False
        first = origins[start]
        if first < 0:
            return False
        for k in range(start + 1, end):
            if origins[k] != first:
                return False
        return True

    def _check_url(m: re.Match) -> str:
        core, tail = _strip_url_trailing_punct(m.group(0))
        if _single_vault_origin(m.start(), m.start() + len(core)):
            return m.group(0)
        return core.replace('://', ' ://', 1) + tail

    # Recompute/apply edits carefully so offsets remain valid: compute replacements in a single pass.
    edits: list[tuple[int, int, str]] = []
    for m in _BARE_HTTP_URL_RE.finditer(restored):
        core, tail = _strip_url_trailing_punct(m.group(0))
        if not _single_vault_origin(m.start(), m.start() + len(core)):
            edits.append((m.start(), m.end(), core.replace('://', ' ://', 1) + tail))
    for m in _CITATION_TAG_RE.finditer(restored):
        if not _single_vault_origin(m.start(), m.end()):
            edits.append((m.start(), m.end(), m.group(0)[1:-1]))

    if edits:
        edits.sort(key=lambda item: item[0])
        parts: list[str] = []
        pos = 0
        for s_idx, e_idx, repl in edits:
            if s_idx < pos:
                continue
            parts.append(restored[pos:s_idx])
            parts.append(repl)
            pos = e_idx
        parts.append(restored[pos:])
        out = ''.join(parts)
    else:
        out = restored

    return scrub_file_links(out)


def _format_code_block(code_lines: list[str]) -> str:
    start = 0
    while start < len(code_lines) and not code_lines[start].strip():
        start += 1
    while code_lines and not code_lines[-1].strip():
        code_lines.pop()
    code_lines = code_lines[start:]
    if not code_lines:
        return ''
    sanitized = [scrub_file_links(ln) for ln in code_lines]
    indented = [('    ' + ln) if ln else '' for ln in sanitized]
    return '【代码】\n' + '\n'.join(indented)


def _strip_basic_emphasis(text: str) -> str:
    s = text
    for _ in range(3):
        prev = s
        s = _BOLD_STAR_RE.sub(r'\1', s)
        s = _BOLD_UNDER_RE.sub(r'\1', s)
        s = _STRIKE_RE.sub(r'\1', s)
        s = _ITALIC_STAR_RE.sub(r'\1', s)
        s = _ITALIC_UNDER_RE.sub(r'\1', s)
        if s == prev:
            break
    return s


def _strip_outer_brackets(title: str) -> str:
    out = title.strip()
    while out.startswith('【') and out.endswith('】') and len(out) > 2:
        inner = out[1:-1].strip()
        if '】' in inner:
            break
        out = inner
    return out


def _needs_inline_code_backticks(inner: str, *, at_line_start: bool) -> bool:
    """Keep backticks on inline code only when stripping them would break idempotence on pass 2."""
    if not inner:
        return False
    if '`' in inner:
        return True
    if _strip_basic_emphasis(inner) != inner:
        return True
    if _PURE_EMPH_DELIM_RE.match(inner):
        return True
    if _HTTP_MD_LINK_RE.search(inner):
        return True
    if 'file://' in inner.lower():
        return True
    if at_line_start and any(
        p.match(inner) for p in (_HEADING_RE, _BLOCKQUOTE_RE, _UL_RE, _HR_RE, _FENCE_OPEN_RE)
    ):
        return True
    return False


def _clean_inline(text: str, vault: _Vault) -> str:
    if not text:
        return ''
    s = text
    first_nonspace = len(text) - len(text.lstrip())

    # 1. Protect inline code spans first (scrubbing file:// inside them), so backticked
    #    file:// paths with spaces are removed completely without leaking trailing path pieces.
    def _protect_url(url: str, m: re.Match) -> str:
        # Removing closing markup must not merge adjacent prose/path fragments into the URL.
        next_char = m.string[m.end():m.end() + 1]
        separate = next_char.isalnum() or next_char in (
            '[', '`', '*', '/', '?', '#', '&', '=', '%', '_', '-', '~', '+', ':', '@',
        )
        if not separate and next_char == '.' and m.end() + 1 < len(m.string):
            after_dot = m.string[m.end() + 1]
            if after_dot.isalnum() or after_dot in ('/', '_', '-', '~'):
                separate = True
        return vault.put(url) + (' ' if separate else '')

    def _protect_code_span(m: re.Match) -> str:
        raw_inner = m.group(2)
        if raw_inner.lstrip().lower().startswith('file://'):
            return vault.put('（本地链接已省略）')
        inner = scrub_file_links(raw_inner)
        if _BARE_HTTP_URL_RE.fullmatch(inner):
            return _protect_url(inner, m)
        at_line_start = m.start() == first_nonspace
        if _needs_inline_code_backticks(inner, at_line_start=at_line_start):
            return vault.put(m.group(1) + inner + m.group(1))
        return vault.put_inline_code(inner, m.group(1))

    s = _INLINE_CODE_RE.sub(_protect_code_span, s)

    # 2. Scrub remaining file:// links outside inline code (never expose local paths).
    s = _scrub_file_md_links(s)
    if 'file://' in s.lower():
        s = _scrub_file_bare_urls(s)
    s = _REDACTED_MARKER_RE.sub(lambda m: vault.put(m.group(0)), s)

    # 3. Convert Markdown http(s) links to plain text and protect URLs.
    def _replace_http_md_link(m: re.Match) -> str:
        raw_label = (m.group(1) or '').strip()
        url = (m.group(2) or m.group(3) or '').strip()
        if not url:
            return raw_label
        if not raw_label or raw_label == url:
            return _protect_url(url, m)
        wrapped_lbl = _WRAPPED_HTTP_URL_RE.fullmatch(raw_label)
        if wrapped_lbl and _wrapped_url(wrapped_lbl) == url:
            return _protect_url(url, m)
        cleaned_label = _neutralize_unvaulted(_clean_inline(raw_label, vault)).strip()
        if not cleaned_label:
            return _protect_url(url, m)
        # Check if label reduced to the exact same URL token (e.g. [**url**](url))
        u_tok = vault.put(url)
        return vault.put(f'{cleaned_label}（{u_tok}）')

    s = _HTTP_MD_LINK_RE.sub(_replace_http_md_link, s)

    # 4. Unwrap symmetric emphasis around verified URLs (e.g. **https://example.org/a**).
    def _replace_wrapped_url(m: re.Match) -> str:
        core, tail = _strip_url_trailing_punct(_wrapped_url(m))
        return _protect_url(core, m) + tail

    s = _WRAPPED_HTTP_URL_RE.sub(_replace_wrapped_url, s)

    # 5. Protect bare http(s) URLs verbatim.
    def _replace_bare_url(m: re.Match) -> str:
        core, tail = _strip_url_trailing_punct(m.group(0))
        return vault.put(core) + tail

    s = _BARE_HTTP_URL_RE.sub(_replace_bare_url, s)

    # 6. Protect citations, PDF page markers, and redaction placeholders verbatim.
    s = _CITATION_TAG_RE.sub(lambda m: vault.put(m.group(0)), s)
    s = _PAGE_MARKER_RE.sub(lambda m: vault.put(m.group(0)), s)
    s = _REDACTED_MARKER_RE.sub(lambda m: vault.put(m.group(0)), s)

    # 7. Strip paired inline Markdown styles without touching math or literals.
    return _strip_basic_emphasis(s)


def _clean_heading_title(raw_title: str, vault: _Vault) -> str:
    title = _clean_inline(raw_title.strip(), vault).strip()
    return _strip_outer_brackets(title)


def _render_table(header_line: str, data_lines: list[str], vault: _Vault) -> list[str]:
    headers = [_clean_inline(c, vault).strip() for c in _split_table_row(header_line)]
    col_count = len(headers)
    rows: list[list[str]] = []
    for dl in data_lines:
        cells = [_clean_inline(c, vault).strip() for c in _split_table_row(dl)]
        if len(cells) < col_count:
            cells.extend([''] * (col_count - len(cells)))
        elif len(cells) > col_count:
            cells = cells[:col_count - 1] + [' | '.join(cells[col_count - 1:])]
        if any(cells):
            rows.append(cells)
    if not rows:
        return []

    out: list[str] = []
    use_dimension_blocks = (
        col_count >= 3
        and bool(headers[0])
        and bool(_DIM_HEADER_RE.match(headers[0]))
    )
    if use_dimension_blocks:
        for r_idx, cells in enumerate(rows):
            title = cells[0] or f'第 {r_idx + 1} 项'
            if out and out[-1] != '':
                out.append('')
            out.append(f'【{title}】')
            for c_idx in range(1, col_count):
                val = cells[c_idx]
                hdr = headers[c_idx]
                if not val:
                    continue
                out.append(f'· {hdr}：{val}' if hdr else f'· {val}')
        return out

    if col_count == 2:
        for cells in rows:
            left, right = cells[0], cells[1]
            if left and right:
                out.append(f'· {left}：{right}')
            elif left or right:
                out.append(f'· {left or right}')
        return out

    for cells in rows:
        parts = []
        for hdr, val in zip(headers, cells):
            if not val:
                continue
            parts.append(f'{hdr}：{val}' if hdr else val)
        if parts:
            out.append('· ' + '，'.join(parts))
    return out


def _split_trailing_sources_footer(lines: list[str]) -> tuple[list[str], list[str]]:
    """Detach an existing verified trailing `来源：` footer so its structure and URLs stay intact."""
    found_item = False
    for idx in range(len(lines) - 1, -1, -1):
        line = lines[idx]
        if not line.strip():
            continue
        if line.startswith('    '):
            break
        if _SOURCE_ITEM_RE.match(line):
            found_item = True
        elif found_item and _SOURCE_FOOTER_START_RE.match(line):
            return lines[:idx], lines[idx:]
        elif not _BARE_HTTP_URL_RE.fullmatch(line.strip()) and not line.strip().lower().startswith('file://'):
            break
    return lines, []


def _format_sources_footer(footer_lines: list[str], vault: _Vault) -> str:
    cleaned = ['来源：']
    for ln in footer_lines[1:]:
        stripped = ln.strip()
        if not stripped:
            continue
        if _BARE_HTTP_URL_RE.fullmatch(stripped):
            cleaned.append(vault.put(stripped))
        else:
            cleaned.append(_clean_inline(stripped, vault))
    return '\n'.join(cleaned)


def safe_text_prefix(text: str, limit: int) -> str:
    """Clip raw or rendered text without creating a partial URL, citation, or page marker."""
    if limit <= 0:
        return ''
    if len(text) <= limit:
        return text
    for pattern in (_BARE_HTTP_URL_RE, _CITATION_TAG_RE, _PAGE_MARKER_RE):
        for match in pattern.finditer(text):
            if match.start() >= limit:
                break
            if match.end() > limit:
                limit = match.start()
                break
    return text[:limit].rstrip()


def _trim_atomically(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ''
    if len(text) <= max_chars:
        return text
    suffix = '\n…（内容较长，已按段落精简）'
    if max_chars <= len(suffix) + 16:
        suffix = '…'
    budget = max_chars - len(suffix)

    # Keep any trailing verified `来源：` footer intact when possible.
    lines = text.split('\n')
    body_lines, footer_lines = _split_trailing_sources_footer(lines)
    footer_block = ('\n\n' + '\n'.join(footer_lines)) if footer_lines else ''
    if footer_block and len(footer_block) <= budget:
        body_budget = budget - len(footer_block)
    else:
        footer_block = ''
        body_budget = budget

    kept: list[str] = []
    used = 0
    for ln in body_lines:
        add_len = len(ln) + (1 if kept else 0)
        if used + add_len > body_budget:
            break
        kept.append(ln)
        used += add_len

    # Avoid leaving a dangling section header `【...】` at the cut edge.
    while kept and (not kept[-1].strip() or (kept[-1].startswith('【') and kept[-1].endswith('】'))):
        kept.pop()

    if not kept:
        # Single oversized line: trim without splitting inside a URL or [S1] token.
        body_out = safe_text_prefix('\n'.join(body_lines), body_budget)
    else:
        body_out = '\n'.join(kept).rstrip()

    return (body_out + suffix + footer_block).strip()


def _emit_post_inline_line(cleaned_line: str, out_lines: list[str]) -> None:
    """Handle block-level markers revealed by stripping outer emphasis (e.g. `**### 结论**`)."""
    cur = cleaned_line
    for _ in range(4):
        if not cur.strip():
            return
        if quote := _BLOCKQUOTE_RE.match(cur):
            cur = cur[quote.end():]
            continue
        if _HR_RE.match(cur):
            if out_lines and out_lines[-1] != '':
                out_lines.append('')
            return
        if m_head := _HEADING_RE.match(cur):
            title = _strip_outer_brackets(re.sub(r'(?:^|[ \t]+)#+[ \t]*$', '', m_head.group(1)))
            if title:
                if out_lines and out_lines[-1] != '':
                    out_lines.append('')
                out_lines.append(f'【{title}】')
            return
        if m_ul := _UL_RE.match(cur):
            indent = len(m_ul.group(1).expandtabs(2))
            item_text = m_ul.group(2).strip()
            if item_text:
                prefix = '  · ' if indent >= 2 else '· '
                out_lines.append(prefix + item_text)
            return
        if m_fence := _FENCE_OPEN_RE.match(cur):
            rest = m_fence.group(2).strip()
            if rest:
                out_lines.append(rest)
            return
        break
    if cur.strip():
        out_lines.append(cur.rstrip())


def format_wechat_text(text: str, *, max_chars: int | None = None) -> str:
    """Render already-authorized content as clean, idempotent WeChat plain text."""
    if not isinstance(text, str) or not text:
        return ''
    normalized = text.replace('\r\n', '\n').replace('\r', '\n')
    if not normalized.strip():
        return ''

    vault = _Vault(normalized)

    body_lines = normalized.split('\n')
    body, footer_lines = _split_trailing_sources_footer(body_lines)
    footer_start = len(body)

    out_lines: list[str] = []
    i = 0
    n = len(body_lines)
    while i < n and i != footer_start:
        line = body_lines[i]
        # Remove the quoting layer only outside code. A quoted example can
        # itself contain a table, a shorter fence, or literal '>' operators.
        if quote := _BLOCKQUOTE_RE.match(line):
            depth = quote.group().count('>')
            prefix = re.compile(rf'^[ \t]*(?:>[ \t]?){{1,{depth}}}')
            j = i
            while j < n and (quoted := prefix.match(body_lines[j])):
                body_lines[j] = body_lines[j][quoted.end():]
                j += 1
            continue

        # 1. Already-formatted `【代码】` indented block (idempotence guard).
        if line.strip() == '【代码】' and i + 1 < n and body_lines[i + 1].startswith('    '):
            j = i + 1
            code_block_lines = ['【代码】']
            while j < n:
                nxt = body_lines[j]
                if nxt.startswith('    '):
                    code_block_lines.append(scrub_file_links(nxt))
                    j += 1
                elif not nxt.strip():
                    code_block_lines.append('')
                    j += 1
                else:
                    break
            if out_lines and out_lines[-1] != '':
                out_lines.append('')
            out_lines.append(vault.put('\n'.join(code_block_lines).rstrip('\n')))
            out_lines.append('')
            i = j
            continue

        # 2. Fenced code block (closed or unclosed to EOF).
        m_fence = _FENCE_OPEN_RE.match(line)
        if m_fence:
            fence_marker = m_fence.group(1)
            fence_char = fence_marker[0]
            fence_len = len(fence_marker)
            close_re = re.compile(rf'^[ \t]*{re.escape(fence_char)}{{{fence_len},}}[ \t]*$')
            code_lines: list[str] = []
            j = i + 1
            while j < n:
                if close_re.match(body_lines[j]):
                    j += 1
                    break
                code_lines.append(body_lines[j])
                j += 1
            rendered_code = _format_code_block(code_lines)
            if rendered_code:
                if out_lines and out_lines[-1] != '':
                    out_lines.append('')
                out_lines.append(vault.put(rendered_code))
                out_lines.append('')
            i = j
            continue

        # 3. Blank line.
        if not line.strip():
            if out_lines and out_lines[-1] != '':
                out_lines.append('')
            i += 1
            continue

        # 4. Horizontal rule -> clean paragraph break.
        if _HR_RE.match(line):
            if out_lines and out_lines[-1] != '':
                out_lines.append('')
            i += 1
            continue

        # 5. Markdown table (header + separator + data rows).
        if (
            i + 1 < n
            and _has_unescaped_pipe(line)
            and _TABLE_SEP_RE.match(body_lines[i + 1])
            and len(_split_table_row(line)) >= 2
        ):
            sep_cols = len(_split_table_row(body_lines[i + 1]))
            hdr_cols = len(_split_table_row(line))
            if sep_cols >= 2 and abs(sep_cols - hdr_cols) <= 1:
                j = i + 2
                data_rows: list[str] = []
                while j < n and body_lines[j].strip() and _has_unescaped_pipe(body_lines[j]):
                    if _TABLE_SEP_RE.match(body_lines[j]):
                        break
                    data_rows.append(body_lines[j])
                    j += 1
                if data_rows:
                    rendered_tbl = _render_table(line, data_rows, vault)
                    if rendered_tbl:
                        if out_lines and out_lines[-1] != '':
                            out_lines.append('')
                        out_lines.extend(rendered_tbl)
                        out_lines.append('')
                    i = j
                    continue

        # 6. A standalone code span that looks like block/emphasis markup needs
        # the same protection on the next pass through the bridge.
        work = line
        span = _INLINE_CODE_RE.match(work.strip())
        if span and span.end() == len(span.string):
            inner = span.group(2)
            if not inner.lstrip().lower().startswith('file://') and (
                _strip_basic_emphasis(inner) != inner
                or any(p.match(inner) for p in (_HEADING_RE, _BLOCKQUOTE_RE, _UL_RE, _HR_RE, _FENCE_OPEN_RE))
            ):
                rendered_span = _format_code_block([inner])
                if rendered_span:
                    if out_lines and out_lines[-1]:
                        out_lines.append('')
                    out_lines.extend([vault.put(rendered_span), ''])
                i += 1
                continue

        # 7. ATX heading.
        m_head = _HEADING_RE.match(work)
        if m_head:
            title = _clean_heading_title(re.sub(r'(?:^|[ \t]+)#+[ \t]*$', '', m_head.group(1)), vault)
            if title:
                if out_lines and out_lines[-1] != '':
                    out_lines.append('')
                out_lines.append(f'【{title}】')
            i += 1
            continue

        # 8. Unordered list item.
        m_ul = _UL_RE.match(work)
        if m_ul:
            indent = len(m_ul.group(1).expandtabs(2))
            item_text = _clean_inline(m_ul.group(2).strip(), vault)
            if item_text:
                prefix = '  · ' if indent >= 2 else '· '
                out_lines.append(prefix + item_text)
            i += 1
            continue

        # 9. Ordered list item (preserve numeric label).
        m_ol = _OL_RE.match(work)
        if m_ol:
            indent = len(m_ol.group(1).expandtabs(2))
            num_tok = m_ol.group(2)
            item_text = _clean_inline(m_ol.group(3).strip(), vault)
            if item_text:
                prefix = ('  ' if indent >= 2 else '') + num_tok + ' '
                out_lines.append(prefix + item_text)
            i += 1
            continue

        # 10. Regular line (also re-normalize any block markers revealed by stripping outer emphasis).
        cleaned_line = _clean_inline(work, vault).rstrip()
        if cleaned_line.strip():
            _emit_post_inline_line(cleaned_line, out_lines)
        i += 1

    # Collapse trailing blank lines before attaching footer.
    while out_lines and out_lines[-1] == '':
        out_lines.pop()

    if footer_lines and i == footer_start:
        footer_text = _format_sources_footer(footer_lines, vault)
        if out_lines:
            out_lines.append('')
        out_lines.append(footer_text)

    joined = '\n'.join(out_lines)
    # Position-based anti-synthesis BEFORE restore: any URL/citation outside vault tokens was
    # synthesized by stripping Markdown and must be neutralized regardless of genuine copies elsewhere.
    joined = _neutralize_unvaulted(joined)
    restored, origins = vault.restore_with_origins(joined)
    # Defense-in-depth AFTER restore: neutralize any URL/citation assembled across token boundaries.
    restored = _neutralize_cross_boundary(restored, origins)

    # Final blank-line normalization outside code blocks (strip trailing blanks cleanly).
    final_lines: list[str] = []
    in_code = False
    blank_run = 0
    for ln in restored.split('\n'):
        if ln == '【代码】':
            in_code = True
            blank_run = 0
            final_lines.append(ln)
            continue
        if in_code:
            if ln.startswith('    '):
                final_lines.append(ln)
                continue
            if not ln.strip():
                final_lines.append('')
                blank_run += 1
                continue
            in_code = False
        if not ln.strip():
            blank_run += 1
            if blank_run <= 1 and final_lines:
                final_lines.append('')
        else:
            blank_run = 0
            final_lines.append(ln.rstrip())
    while final_lines and not final_lines[-1].strip():
        final_lines.pop()

    result = '\n'.join(final_lines)
    if max_chars is not None and len(result) > max_chars:
        result = _trim_atomically(result, max_chars)
    return result
