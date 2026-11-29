#!/usr/bin/env python3
"""Pure-stdlib ISO/IEC 18004 QR Code (Byte Mode, ECC Level M, Versions 1-14) PNG & terminal renderer.

Security & dependency invariants:
- Pure Python 3.10+ stdlib ONLY (zero pip dependencies, zero `server/` or `bridge/` imports).
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Refuses symlinks, existing target files, control characters, and oversized inputs.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import struct
import zlib

# ISO/IEC 18004 Table 7 (ECC Level M) for Versions 1-14:
# version: (total_data_cw, ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)
_VERSION_M_SPECS: dict[int, tuple[int, int, int, int, int, int]] = {
    1:  (16,  10, 1, 16, 0, 0),
    2:  (28,  16, 1, 28, 0, 0),
    3:  (44,  26, 1, 44, 0, 0),
    4:  (64,  18, 2, 32, 0, 0),
    5:  (86,  24, 2, 43, 0, 0),
    6:  (108, 16, 4, 27, 0, 0),
    7:  (124, 18, 4, 31, 0, 0),
    8:  (154, 22, 2, 38, 2, 39),
    9:  (182, 22, 3, 36, 2, 37),
    10: (216, 26, 4, 43, 1, 44),
    11: (254, 30, 1, 50, 4, 51),
    12: (290, 22, 6, 36, 2, 37),
    13: (334, 22, 8, 37, 1, 38),
    14: (365, 24, 4, 40, 5, 41),
}

# ISO/IEC 18004 Annex E alignment pattern center coordinates (Versions 1-14).
_ALIGNMENT_COORDS: dict[int, tuple[int, ...]] = {
    1:  (),
    2:  (6, 18),
    3:  (6, 22),
    4:  (6, 26),
    5:  (6, 30),
    6:  (6, 34),
    7:  (6, 22, 38),
    8:  (6, 24, 42),
    9:  (6, 26, 46),
    10: (6, 28, 50),
    11: (6, 30, 54),
    12: (6, 32, 58),
    13: (6, 34, 62),
    14: (6, 26, 46, 66),
}

# Byte-mode maximum UTF-8 byte payload per version at ECC Level M:
# Versions 1-9 use 4-bit mode + 8-bit count (12 bits -> 2 overhead bytes).
# Versions 10-14 use 4-bit mode + 16-bit count (20 bits -> 3 overhead bytes).
VERSION_MAX_BYTES: dict[int, int] = {
    v: spec[0] - (2 if v <= 9 else 3)
    for v, spec in _VERSION_M_SPECS.items()
}
MAX_QR_BYTES = VERSION_MAX_BYTES[14]
MIN_PNG_SCALE = 1
MAX_PNG_SCALE = 16
QUIET_ZONE = 4

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256


def _init_gf() -> None:
    x = 1
    for i in range(255):
        _GF_EXP[i] = x
        _GF_LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _GF_EXP[i] = _GF_EXP[i - 255]


_init_gf()


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, root)
        poly = nxt
    return poly


def _rs_encode(data: bytes, ec_len: int) -> bytes:
    gen = _rs_generator(ec_len)
    rem = [0] * ec_len
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        if factor != 0:
            for j in range(ec_len):
                rem[j] ^= _gf_mul(gen[j + 1], factor)
    return bytes(rem)


def _format_bits_m(mask_id: int) -> int:
    """BCH(15,5) format info for ECC Level M (indicator 0b00) and mask 0..7."""
    data = (0b00 << 3) | (mask_id & 0x7)
    rem = data << 10
    poly = 0x537
    for bit in range(14, 9, -1):
        if rem & (1 << bit):
            rem ^= poly << (bit - 10)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    """BCH(18,6) version info for Versions >= 7."""
    rem = version << 12
    poly = 0x1F25
    for bit in range(17, 11, -1):
        if rem & (1 << bit):
            rem ^= poly << (bit - 12)
    return (version << 12) | rem


def select_version(payload_len: int) -> int:
    if payload_len <= 0:
        raise ValueError('二维码内容不能为空')
    for version in range(1, 15):
        if payload_len <= VERSION_MAX_BYTES[version]:
            return version
    raise ValueError(f'二维码内容超过最大容量上限（{payload_len} > {MAX_QR_BYTES} 字节）')


def _encode_codewords(payload: bytes, version: int) -> bytes:
    total_data_cw, ec_len, g1_cnt, g1_len, g2_cnt, g2_len = _VERSION_M_SPECS[version]
    bits: list[int] = []

    def append_bits(val: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Byte mode indicator = 0100
    append_bits(0b0100, 4)
    append_bits(len(payload), 8 if version <= 9 else 16)
    for b in payload:
        append_bits(b, 8)

    cap_bits = total_data_cw * 8
    # Terminator (up to 4 zero bits)
    term = min(4, cap_bits - len(bits))
    append_bits(0, term)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    data_bytes = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        data_bytes.append(byte)

    pad_cycle = (0xEC, 0x11)
    pad_idx = 0
    while len(data_bytes) < total_data_cw:
        data_bytes.append(pad_cycle[pad_idx])
        pad_idx ^= 1

    # Split into RS blocks (Group 1 + Group 2) and interleave
    data_blocks: list[bytes] = []
    ec_blocks: list[bytes] = []
    offset = 0
    for _ in range(g1_cnt):
        blk = bytes(data_bytes[offset:offset + g1_len])
        offset += g1_len
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    for _ in range(g2_cnt):
        blk = bytes(data_bytes[offset:offset + g2_len])
        offset += g2_len
        data_blocks.append(blk)
        ec_blocks.append(_rs_encode(blk, ec_len))
    if offset != total_data_cw:
        raise RuntimeError('QR codewords block split mismatch')

    out = bytearray()
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for blk in ec_blocks:
            out.append(blk[i])
    return bytes(out)


def _build_function_grid(version: int) -> tuple[list[list[int]], list[list[bool]]]:
    size = 17 + 4 * version
    grid = [[0] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        grid[r][c] = val
        func[r][c] = True

    # Finder patterns + separators (top-left, top-right, bottom-left)
    for fr, fc in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = fr + dr, fc + dc
                if 0 <= r < size and 0 <= c < size:
                    in_finder = 0 <= dr <= 6 and 0 <= dc <= 6
                    dark = in_finder and (
                        dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4)
                    )
                    set_func(r, c, 1 if dark else 0)

    # Alignment patterns (skip corners overlapping finders)
    coords = _ALIGNMENT_COORDS[version]
    for ar in coords:
        for ac in coords:
            if (ar == 6 and ac == 6) or (ar == 6 and ac == size - 7) or (ar == size - 7 and ac == 6):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(ar + dr, ac + dc, 1 if dark else 0)

    # Timing patterns (row 6 and col 6)
    for i in range(8, size - 8):
        if not func[6][i]:
            set_func(6, i, 1 if (i % 2 == 0) else 0)
        if not func[i][6]:
            set_func(i, 6, 1 if (i % 2 == 0) else 0)

    # Dark module
    set_func(size - 8, 8, 1)

    # Reserve format info modules (populated per mask)
    for i in range(9):
        if i != 6:
            set_func(8, i, 0)
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
    for i in range(7):
        set_func(size - 1 - i, 8, 0)

    # Version info blocks (Versions >= 7)
    if version >= 7:
        vbits = _version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, bit)
            set_func(c, r, bit)

    return grid, func


def _place_codewords(grid: list[list[int]], func: list[list[bool]], codewords: bytes) -> None:
    size = len(grid)
    bit_stream = [(byte >> shift) & 1 for byte in codewords for shift in range(7, -1, -1)]
    bit_idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not func[row][c]:
                    grid[row][c] = bit_stream[bit_idx] if bit_idx < len(bit_stream) else 0
                    bit_idx += 1
        col -= 2
        upward = not upward


def _mask_condition(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _apply_format_info(grid: list[list[int]], mask_id: int) -> None:
    size = len(grid)
    fbits = _format_bits_m(mask_id)
    # Bit 14 (MSB) -> index 0, Bit 0 (LSB) -> index 14
    seq = [(fbits >> (14 - i)) & 1 for i in range(15)]

    # Copy 1: around top-left finder
    tl_coords = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    for (r, c), bit in zip(tl_coords, seq):
        grid[r][c] = bit

    # Copy 2: bottom-left (bits 0..6 -> seq[0..6]) & top-right (bits 7..14 -> seq[7..14])
    for i in range(7):
        grid[size - 1 - i][8] = seq[i]
    for i in range(8):
        grid[8][size - 8 + i] = seq[7 + i]


def _penalty_score(grid: list[list[int]]) -> int:
    size = len(grid)
    score = 0

    # N1: 5+ consecutive same-color modules in rows and columns
    for r in range(size):
        run_val = grid[r][0]
        run_len = 1
        for c in range(1, size):
            if grid[r][c] == run_val:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_val = grid[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    for c in range(size):
        run_val = grid[0][c]
        run_len = 1
        for r in range(1, size):
            if grid[r][c] == run_val:
                run_len += 1
            else:
                if run_len >= 5:
                    score += 3 + (run_len - 5)
                run_val = grid[r][c]
                run_len = 1
        if run_len >= 5:
            score += 3 + (run_len - 5)

    # N2: 2x2 blocks of same color
    for r in range(size - 1):
        row0 = grid[r]
        row1 = grid[r + 1]
        for c in range(size - 1):
            v = row0[c]
            if row0[c + 1] == v and row1[c] == v and row1[c + 1] == v:
                score += 3

    # N3: finder-like 1:1:3:1:1 patterns with 4-module light margin
    pat1 = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
    pat2 = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)
    for r in range(size):
        row = tuple(grid[r])
        for c in range(size - 10):
            seg = row[c:c + 11]
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(size):
        col = tuple(grid[r][c] for r in range(size))
        for r in range(size - 10):
            seg = col[r:r + 11]
            if seg == pat1 or seg == pat2:
                score += 40

    # N4: dark ratio balance
    dark = sum(sum(row) for row in grid)
    total = size * size
    pct = (dark * 100) / total
    k = int(abs(pct - 50) // 5)
    score += k * 10
    return score


def encode_qr_matrix(text: str, *, forced_mask: int | None = None) -> tuple[int, int, list[list[int]]]:
    """Encode UTF-8 text into an ISO/IEC 18004 QR matrix (ECC M, Byte Mode, V1-V14).

    Returns `(version, mask_id, matrix)` where `matrix[r][c]` is 1 (dark) or 0 (light).
    """
    if not isinstance(text, str) or not text:
        raise ValueError('二维码内容必须为非空字符串')
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError('二维码内容不允许包含控制字符')
    payload = text.encode('utf-8')
    version = select_version(len(payload))
    codewords = _encode_codewords(payload, version)
    base_grid, func = _build_function_grid(version)
    _place_codewords(base_grid, func, codewords)

    if forced_mask is not None:
        if type(forced_mask) is not int or not 0 <= forced_mask <= 7:
            raise ValueError('mask_id 必须为 0..7 的整数')
        masks = (forced_mask,)
    else:
        masks = tuple(range(8))

    size = len(base_grid)
    best_mask = 0
    best_score: int | None = None
    best_grid: list[list[int]] = []
    for mask_id in masks:
        cand = [row[:] for row in base_grid]
        for r in range(size):
            for c in range(size):
                if not func[r][c] and _mask_condition(mask_id, r, c):
                    cand[r][c] ^= 1
        _apply_format_info(cand, mask_id)
        sc = _penalty_score(cand)
        if best_score is None or sc < best_score:
            best_score = sc
            best_mask = mask_id
            best_grid = cand
    return version, best_mask, best_grid


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', crc)


def render_png_bytes(text: str, *, scale: int = 8, quiet_zone: int = QUIET_ZONE) -> bytes:
    """Render scannable 8-bit grayscale PNG bytes (0=black, 255=white) with quiet zone."""
    if type(scale) is not int or not MIN_PNG_SCALE <= scale <= MAX_PNG_SCALE:
        raise ValueError(f'scale 必须为 {MIN_PNG_SCALE}..{MAX_PNG_SCALE} 的整数')
    if type(quiet_zone) is not int or not 4 <= quiet_zone <= 16:
        raise ValueError('quiet_zone 必须为 4..16 的整数')
    _, _, matrix = encode_qr_matrix(text)
    mod_size = len(matrix)
    full_mods = mod_size + 2 * quiet_zone
    px_size = full_mods * scale

    white_row = b'\x00' + (b'\xff' * px_size)
    rows: list[bytes] = []
    for _ in range(quiet_zone * scale):
        rows.append(white_row)

    quiet_px = b'\xff' * (quiet_zone * scale)
    dark_px = b'\x00' * scale
    light_px = b'\xff' * scale
    for row in matrix:
        line = bytearray(b'\x00')
        line.extend(quiet_px)
        for cell in row:
            line.extend(dark_px if cell else light_px)
        line.extend(quiet_px)
        line_bytes = bytes(line)
        for _ in range(scale):
            rows.append(line_bytes)

    for _ in range(quiet_zone * scale):
        rows.append(white_row)

    ihdr = struct.pack('>IIBBBBB', px_size, px_size, 8, 0, 0, 0, 0)
    idat = zlib.compress(b''.join(rows), level=9)
    return (
        b'\x89PNG\r\n\x1a\n'
        + _png_chunk(b'IHDR', ihdr)
        + _png_chunk(b'IDAT', idat)
        + _png_chunk(b'IEND', b'')
    )


def render_terminal_qr(text: str, *, quiet_zone: int = QUIET_ZONE, invert: bool = False) -> str:
    """Render a scannable compact Unicode half-block QR string (standard light background).

    When `invert=False` (default), light modules are rendered with filled blocks (so dark-background
    terminals still display a dark-on-light QR code). Set `invert=True` for light-background terminals.
    """
    if type(quiet_zone) is not int or not 4 <= quiet_zone <= 8:
        raise ValueError('quiet_zone 必须为 4..8 的整数')
    _, _, matrix = encode_qr_matrix(text)
    mod_size = len(matrix)
    full = mod_size + 2 * quiet_zone
    padded = [[0] * full for _ in range(full)]
    for r in range(mod_size):
        for c in range(mod_size):
            padded[r + quiet_zone][c + quiet_zone] = matrix[r][c]

    lines: list[str] = []
    for r in range(0, full, 2):
        row_top = padded[r]
        row_bot = padded[r + 1] if (r + 1) < full else [0] * full
        chars: list[str] = []
        for c in range(full):
            top = row_top[c]
            bot = row_bot[c]
            if not invert:
                # Light module -> filled white pixel in dark terminal; dark module -> empty space
                top ^= 1
                bot ^= 1
            if top and bot:
                chars.append('\u2588')  # █
            elif top and not bot:
                chars.append('\u2580')  # ▀
            elif not top and bot:
                chars.append('\u2584')  # ▄
            else:
                chars.append(' ')
        lines.append(''.join(chars))
    return '\n'.join(lines) + '\n'


def write_qr_png(
    path: Path,
    text: str,
    *,
    scale: int = 8,
    forbidden_roots: tuple[Path, ...] = (),
) -> Path:
    """Create a brand-new 0600 QR PNG file exclusively (refuses symlinks, overwrites & forbidden roots)."""
    raw_path = Path(path).expanduser()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in str(raw_path)):
        raise ValueError('二维码输出路径不能包含控制字符')
    if raw_path.is_symlink() or os.path.lexists(raw_path):
        raise ValueError(f'拒绝覆盖已存在或为符号链接的二维码输出文件：{raw_path}')
    parent = raw_path.parent
    if not parent.exists() or parent.is_symlink() or not parent.is_dir():
        raise ValueError(f'二维码输出父目录不存在或为符号链接：{parent}')
    # Reject symlinked path components along parent chain (except Darwin UID-0 /var, /tmp, /etc).
    cur = Path(parent.anchor) if parent.is_absolute() else Path.cwd()
    for part in (parent.parts[1:] if parent.is_absolute() else parent.parts):
        cur = cur / part
        if cur.is_symlink():
            st = os.lstat(cur)
            if not (os.uname().sysname == 'Darwin' and st.st_uid == 0 and str(cur) in ('/var', '/tmp', '/etc')):
                raise ValueError(f'二维码输出路径经过符号链接：{cur}')
    resolved_parent = parent.resolve()
    target = resolved_parent / raw_path.name
    if target.name in ('', '.', '..'):
        raise ValueError('二维码输出文件名无效')
    for root in forbidden_roots:
        if root is None:
            continue
        rroot = Path(root).expanduser().resolve()
        if target == rroot or rroot in target.parents:
            raise ValueError(f'拒绝将二维码输出写入受保护目录：{target}')

    png = render_png_bytes(text, scale=scale)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(str(target), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('二维码输出目标不是普通文件')
        with os.fdopen(fd, 'wb') as stream:
            fd = -1
            stream.write(png)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        dir_fd = os.open(str(resolved_parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass
    return target
