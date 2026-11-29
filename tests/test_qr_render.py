"""Pure-stdlib ISO/IEC 18004 QR renderer & PNG/terminal/file-safety tests."""
import ast
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
import zlib

from ops import qr_render


def _decode_png_gray(raw: bytes) -> tuple[int, int, list[list[int]]]:
    """Independent minimal PNG parser verifying signature, chunk CRCs, IHDR, and grayscale pixels."""
    if not raw.startswith(b'\x89PNG\r\n\x1a\n'):
        raise AssertionError('Invalid PNG signature')
    pos = 8
    width = height = 0
    idat = bytearray()
    seen_iend = False
    while pos < len(raw):
        length = struct.unpack('>I', raw[pos:pos + 4])[0]
        tag = raw[pos + 4:pos + 8]
        data = raw[pos + 8:pos + 8 + length]
        crc_actual = struct.unpack('>I', raw[pos + 8 + length:pos + 12 + length])[0]
        crc_expected = zlib.crc32(tag + data) & 0xFFFFFFFF
        if crc_actual != crc_expected:
            raise AssertionError(f'PNG chunk {tag!r} CRC mismatch')
        pos += 12 + length
        if tag == b'IHDR':
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack('>IIBBBBB', data)
            if (bit_depth, color_type, comp, flt, interlace) != (8, 0, 0, 0, 0):
                raise AssertionError('Unexpected PNG header format')
        elif tag == b'IDAT':
            idat.extend(data)
        elif tag == b'IEND':
            seen_iend = True
            break
    if not seen_iend or pos != len(raw):
        raise AssertionError('Malformed PNG stream ending')
    decompressed = zlib.decompress(bytes(idat))
    stride = width + 1
    if len(decompressed) != height * stride:
        raise AssertionError('Decompressed scanline length mismatch')
    pixels = []
    for y in range(height):
        row = decompressed[y * stride:(y + 1) * stride]
        if row[0] != 0:
            raise AssertionError('Expected filter type 0')
        pixels.append(list(row[1:]))
    return width, height, pixels


def _decode_qr_matrix_offline(matrix: list[list[int]]) -> tuple[int, int, bytes]:
    """Independent ISO/IEC 18004 ECC-M byte-mode matrix reader verifying format, version, RS & payload."""
    size = len(matrix)
    version = (size - 17) // 4
    if 17 + 4 * version != size or version not in qr_render._VERSION_M_SPECS:
        raise AssertionError(f'Invalid QR dimension {size}')

    # Read BOTH format copies and verify identical valid BCH(15,5)
    tl_coords = (
        (8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8),
        (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8),
    )
    fmt1 = 0
    for r, c in tl_coords:
        fmt1 = (fmt1 << 1) | matrix[r][c]
    fmt2 = 0
    for i in range(7):
        fmt2 = (fmt2 << 1) | matrix[size - 1 - i][8]
    for i in range(8):
        fmt2 = (fmt2 << 1) | matrix[8][size - 8 + i]
    if fmt1 != fmt2:
        raise AssertionError(f'Format copies differ: {fmt1:#x} != {fmt2:#x}')
    unmasked_fmt = fmt1 ^ 0x5412
    ec_level = (unmasked_fmt >> 13) & 0x3
    mask_id = (unmasked_fmt >> 10) & 0x7
    if ec_level != 0b00:
        raise AssertionError(f'Expected ECC Level M (0b00), got {ec_level:#b}')
    if fmt1 != qr_render._format_bits_m(mask_id):
        raise AssertionError('Format BCH check failed')

    # Verify version BCH copies for V >= 7
    if version >= 7:
        v1 = v2 = 0
        for i in range(18):
            r = i // 3
            c = size - 11 + (i % 3)
            v1 |= (matrix[r][c] << i)
            v2 |= (matrix[c][r] << i)
        expected_v = qr_render._version_bits(version)
        if v1 != expected_v or v2 != expected_v:
            raise AssertionError(f'Version BCH mismatch: {v1:#x}, {v2:#x} vs {expected_v:#x}')

    # Unmask & extract bitstream
    _, func = qr_render._build_function_grid(version)
    bits = []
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
                    val = matrix[row][c]
                    if qr_render._mask_condition(mask_id, row, c):
                        val ^= 1
                    bits.append(val)
        col -= 2
        upward = not upward

    total_data_cw, ec_len, g1_cnt, g1_len, g2_cnt, g2_len = qr_render._VERSION_M_SPECS[version]
    total_cw = total_data_cw + (g1_cnt + g2_cnt) * ec_len
    codewords = bytearray()
    for i in range(total_cw):
        b = 0
        for bit in bits[i * 8:(i + 1) * 8]:
            b = (b << 1) | bit
        codewords.append(b)
    # Remainder bits must be zero
    if any(bits[total_cw * 8:]):
        raise AssertionError('Non-zero remainder bits')

    # De-interleave blocks & verify Reed-Solomon syndromes == 0!
    block_lens = [g1_len] * g1_cnt + [g2_len] * g2_cnt
    data_blocks = [bytearray() for _ in block_lens]
    pos = 0
    for idx in range(max(block_lens)):
        for b_i, blen in enumerate(block_lens):
            if idx < blen:
                data_blocks[b_i].append(codewords[pos])
                pos += 1
    ec_blocks = [bytearray() for _ in block_lens]
    for _ in range(ec_len):
        for b_i in range(len(block_lens)):
            ec_blocks[b_i].append(codewords[pos])
            pos += 1
    for dblk, eblk in zip(data_blocks, ec_blocks):
        if qr_render._rs_encode(bytes(dblk), ec_len) != bytes(eblk):
            raise AssertionError('Reed-Solomon verification failed')

    stream = b''.join(bytes(b) for b in data_blocks)
    dbits = [(byte >> s) & 1 for byte in stream for s in range(7, -1, -1)]
    mode = 0
    for b in dbits[:4]:
        mode = (mode << 1) | b
    if mode != 0b0100:
        raise AssertionError(f'Expected Byte mode 0b0100, got {mode:#b}')
    len_bits = 8 if version <= 9 else 16
    length = 0
    for b in dbits[4:4 + len_bits]:
        length = (length << 1) | b
    payload = bytearray()
    start = 4 + len_bits
    for i in range(length):
        byte = 0
        for b in dbits[start + i * 8:start + (i + 1) * 8]:
            byte = (byte << 1) | b
        payload.append(byte)
    return version, mask_id, bytes(payload)


class TestQrRender(unittest.TestCase):
    def test_qr_render_has_zero_server_or_bridge_imports(self):
        src = (Path(__file__).resolve().parents[1] / 'ops' / 'qr_render.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith(('server', 'bridge')))
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertFalse(node.module.startswith(('server', 'bridge')))

    def test_all_versions_capacity_boundaries_and_overflow_rejection(self):
        expected_caps = {
            1: 14, 2: 26, 3: 42, 4: 62, 5: 84, 6: 106, 7: 122,
            8: 152, 9: 180, 10: 213, 11: 251, 12: 287, 13: 331, 14: 362,
        }
        self.assertEqual(qr_render.VERSION_MAX_BYTES, expected_caps)
        for version, max_bytes in expected_caps.items():
            payload = 'https://weixin.qq.com/' + ('a' * max(0, max_bytes - 22))
            if len(payload) > max_bytes:
                payload = 'x' * max_bytes
            with self.subTest(version=version, nbytes=len(payload)):
                ver, mask, mat = qr_render.encode_qr_matrix(payload)
                self.assertEqual(ver, version)
                dec_v, dec_m, dec_bytes = _decode_qr_matrix_offline(mat)
                self.assertEqual((dec_v, dec_m, dec_bytes), (version, mask, payload.encode('utf-8')))

        # Overflow (> 362 bytes) must fail cleanly without creating any PNG file
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'overflow.png'
            with self.assertRaises(ValueError):
                qr_render.write_qr_png(target, 'a' * (qr_render.MAX_QR_BYTES + 1))
            self.assertFalse(target.exists())

    def test_all_eight_masks_and_deterministic_selection(self):
        url = 'https://weixin.qq.com/test-qr?code=abc123'
        for m in range(8):
            ver, mask, mat = qr_render.encode_qr_matrix(url, forced_mask=m)
            self.assertEqual(mask, m)
            _, dec_m, dec_bytes = _decode_qr_matrix_offline(mat)
            self.assertEqual(dec_m, m)
            self.assertEqual(dec_bytes, url.encode('utf-8'))
        first = qr_render.encode_qr_matrix(url)
        second = qr_render.encode_qr_matrix(url)
        self.assertEqual(first, second)

    def test_png_and_terminal_roundtrip_quiet_zone_and_polarity(self):
        url = 'https://weixin.qq.com/test-qr'
        ver, _, mat = qr_render.encode_qr_matrix(url)
        mod_size = len(mat)
        self.assertEqual(mod_size % 2, 1)  # Always odd, testing odd last half-block row!

        scale = 4
        qz = 4
        png = qr_render.render_png_bytes(url, scale=scale, quiet_zone=qz)
        w, h, pixels = _decode_png_gray(png)
        expected_px = (mod_size + 2 * qz) * scale
        self.assertEqual((w, h), (expected_px, expected_px))
        # Verify 4-module quiet zone is pure white (255)
        for y in range(qz * scale):
            self.assertTrue(all(p == 255 for p in pixels[y]))
        # Downsample PNG back to QR matrix and decode!
        recovered = []
        for r in range(mod_size):
            row = []
            for c in range(mod_size):
                px = pixels[(r + qz) * scale + 1][(c + qz) * scale + 1]
                row.append(1 if px == 0 else 0)
            recovered.append(row)
        self.assertEqual(_decode_qr_matrix_offline(recovered)[2], url.encode('utf-8'))

        # Verify terminal half-block QR reconstructs exact original matrix (including odd bottom row!)
        for invert in (False, True):
            term = qr_render.render_terminal_qr(url, quiet_zone=qz, invert=invert)
            lines = term.splitlines()
            full = mod_size + 2 * qz
            self.assertEqual(len(lines), (full + 1) // 2)
            self.assertTrue(all(len(line) == full for line in lines))
            rebuilt = [[0] * full for _ in range(full)]
            for idx, line in enumerate(lines):
                r_top = idx * 2
                r_bot = r_top + 1
                for c, ch in enumerate(line):
                    top = ch in ('\u2588', '\u2580')
                    bot = ch in ('\u2588', '\u2584')
                    if not invert:
                        top = not top
                        bot = not bot
                    rebuilt[r_top][c] = 1 if top else 0
                    if r_bot < full:
                        rebuilt[r_bot][c] = 1 if bot else 0
            core = [row[qz:qz + mod_size] for row in rebuilt[qz:qz + mod_size]]
            self.assertEqual(core, mat)

    def test_write_qr_png_security_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            forbidden = base / 'protected'
            forbidden.mkdir()
            out = qr_render.write_qr_png(base / 'qr.png', 'https://weixin.qq.com/test-qr', scale=4)
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            # Refuses overwrite
            with self.assertRaises(ValueError):
                qr_render.write_qr_png(out, 'https://weixin.qq.com/test-qr')
            # Refuses symlink target & symlink parent
            link = base / 'link.png'
            link.symlink_to(base / 'nonexistent.png')
            with self.assertRaises(ValueError):
                qr_render.write_qr_png(link, 'https://weixin.qq.com/test-qr')
            symdir = base / 'symdir'
            symdir.symlink_to(base)
            with self.assertRaises(ValueError):
                qr_render.write_qr_png(symdir / 'via-sym.png', 'https://weixin.qq.com/test-qr')
            # Refuses forbidden root, control chars, bad scale
            with self.assertRaises(ValueError):
                qr_render.write_qr_png(forbidden / 'bad.png', 'https://weixin.qq.com/test-qr', forbidden_roots=(forbidden,))
            with self.assertRaises(ValueError):
                qr_render.render_png_bytes('https://weixin.qq.com/a\nb')
            with self.assertRaises(ValueError):
                qr_render.render_png_bytes('https://weixin.qq.com/test-qr', scale=17)


if __name__ == '__main__':
    unittest.main()
