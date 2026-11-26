"""Isolated, resource-bounded video audio + keyframe storyboard extraction via ffmpeg.

Used as a resilient fallback when direct video multimodal analysis hits upstream rate limits:
1. Audio track -> 16 kHz mono WAV/MP3 (transcribed by `gemini-3.5-transcribe`, separate quota bucket).
2. Keyframe storyboard -> 3x2 JPEG contact sheet (analyzed visually by `antigravity-cloud` personal OAuth).
Zero idle RAM; each run executes in a private temp directory with process-group cleanup.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

MAX_VIDEO_SECONDS = 180
MAX_AUDIO_OUT_BYTES = 7 * 1024 * 1024
MAX_STORYBOARD_BYTES = 2 * 1024 * 1024
SAFE_VIDEO_EXTS = frozenset({'.mp4', '.mov', '.webm', '.mkv', '.avi', '.flv', '.m4v', '.3gp'})


def _find_bin(name: str) -> str | None:
    for cand in (f'/usr/bin/{name}', f'/usr/local/bin/{name}', f'/opt/homebrew/bin/{name}'):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which(name)


def _run_bounded(args: list[str], *, cwd: Path, timeout: float = 18.0) -> tuple[int, bytes, bytes]:
    env = {
        'PATH': '/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin',
        'HOME': str(cwd),
        'TMPDIR': str(cwd),
        'LANG': 'C.UTF-8',
    }
    proc = subprocess.Popen(
        args,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=max(2.0, float(timeout)))
        return proc.returncode, out or b'', err or b''
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.communicate(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass
        return 124, b'', b'timeout'


def _probe_duration(ffprobe: str | None, video_path: Path, cwd: Path) -> float | None:
    if not ffprobe:
        return None
    rc, out, _ = _run_bounded(
        [ffprobe, '-v', 'error', '-show_entries', 'format=duration', '-of', 'json', str(video_path)],
        cwd=cwd,
        timeout=5.0,
    )
    if rc != 0:
        return None
    try:
        val = float((json.loads(out.decode('utf-8', errors='replace')).get('format') or {}).get('duration') or 0)
        return val if val > 0 else None
    except (ValueError, TypeError, AttributeError):
        return None


def extract_video_tracks(video_bytes: bytes, *, ext: str = '.mp4', timeout: float = 22.0) -> dict:
    """Extract bounded mono audio and a 3x2 keyframe storyboard JPEG from `video_bytes`."""
    ffmpeg = _find_bin('ffmpeg')
    ffprobe = _find_bin('ffprobe')
    if not ffmpeg:
        return {
            'ffmpeg_available': False,
            'duration_s': None,
            'audio_bytes': None,
            'audio_mime': '',
            'storyboard_jpeg': None,
        }
    clean_ext = ext.lower() if isinstance(ext, str) and ext.lower() in SAFE_VIDEO_EXTS else '.mp4'
    deadline = time.monotonic() + max(6.0, float(timeout))
    with tempfile.TemporaryDirectory(prefix='pa-vid-') as td:
        tmp = Path(td)
        in_file = tmp / ('input' + clean_ext)
        in_file.write_bytes(video_bytes)

        duration = _probe_duration(ffprobe, in_file, tmp)
        eff_dur = min(float(MAX_VIDEO_SECONDS), duration) if duration else 30.0

        # 1. Extract mono 16 kHz audio track (WAV if short/small, else compact 32k MP3/AAC).
        audio_bytes = None
        audio_mime = ''
        rem = deadline - time.monotonic()
        if rem >= 3.0:
            wav_path = tmp / 'audio.wav'
            rc_a, _, _ = _run_bounded(
                [
                    ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-y',
                    '-i', str(in_file), '-vn', '-t', str(MAX_VIDEO_SECONDS),
                    '-ac', '1', '-ar', '16000', '-c:a', 'pcm_s16le', str(wav_path),
                ],
                cwd=tmp,
                timeout=min(12.0, rem),
            )
            if rc_a == 0 and wav_path.is_file() and 44 < wav_path.stat().st_size <= MAX_AUDIO_OUT_BYTES:
                audio_bytes = wav_path.read_bytes()
                audio_mime = 'audio/wav'
            elif rc_a == 0 and wav_path.is_file() and wav_path.stat().st_size > MAX_AUDIO_OUT_BYTES:
                mp3_path = tmp / 'audio.mp3'
                rem2 = deadline - time.monotonic()
                if rem2 >= 3.0:
                    rc_m, _, _ = _run_bounded(
                        [
                            ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-y',
                            '-i', str(wav_path), '-ac', '1', '-ar', '16000', '-b:a', '32k', str(mp3_path),
                        ],
                        cwd=tmp,
                        timeout=min(10.0, rem2),
                    )
                    if rc_m == 0 and mp3_path.is_file() and 100 < mp3_path.stat().st_size <= MAX_AUDIO_OUT_BYTES:
                        audio_bytes = mp3_path.read_bytes()
                        audio_mime = 'audio/mpeg'

        # 2. Extract evenly-spaced keyframes into a crisp 3x2 (or single-frame) JPEG storyboard.
        storyboard_jpeg = None
        rem = deadline - time.monotonic()
        if rem >= 3.0:
            sb_path = tmp / 'storyboard.jpg'
            # Choose fps so ~6 frames span the clip cleanly; fall back to first frame if very short.
            if eff_dur >= 2.5:
                fps = max(0.03, min(2.0, 6.0 / eff_dur))
                vf = f'fps={fps:.4f},scale=480:-2:flags=fast_bilinear,tile=3x2:padding=4:margin=4'
                rc_v, _, _ = _run_bounded(
                    [
                        ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-y',
                        '-i', str(in_file), '-an', '-t', str(MAX_VIDEO_SECONDS),
                        '-vf', vf, '-frames:v', '1', '-q:v', '4', str(sb_path),
                    ],
                    cwd=tmp,
                    timeout=min(12.0, rem),
                )
            else:
                rc_v = 1
            if rc_v != 0 or not sb_path.is_file() or sb_path.stat().st_size <= 100:
                rem2 = deadline - time.monotonic()
                if rem2 >= 2.0:
                    rc_v, _, _ = _run_bounded(
                        [
                            ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error', '-y',
                            '-i', str(in_file), '-an', '-frames:v', '1',
                            '-vf', 'scale=720:-2:flags=fast_bilinear', '-q:v', '4', str(sb_path),
                        ],
                        cwd=tmp,
                        timeout=min(8.0, rem2),
                    )
            if rc_v == 0 and sb_path.is_file() and 100 < sb_path.stat().st_size <= MAX_STORYBOARD_BYTES:
                data = sb_path.read_bytes()
                if data.startswith(b'\xff\xd8\xff'):
                    storyboard_jpeg = data

        return {
            'ffmpeg_available': True,
            'duration_s': round(duration, 1) if duration is not None else None,
            'audio_bytes': audio_bytes,
            'audio_mime': audio_mime,
            'storyboard_jpeg': storyboard_jpeg,
        }
