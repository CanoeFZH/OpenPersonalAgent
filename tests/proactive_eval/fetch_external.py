#!/usr/bin/env python3
"""Reproducible downloader and deterministic normalizer for external proactive agent benchmarks.

Reads tracked commit/URL/license/SHA-256 pins from `upstream_pins.json`, downloads allowlisted
data + license files into a temporary staging directory, verifies exact byte length and SHA-256
BEFORE publishing into gitignored `external/raw/<id>/`, and builds deterministic normalized JSONL
subsets into `external/normalized/<id>.jsonl` with `external/manifest.json`.

Never runs during offline regression tests (`regression/run.py`).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.proactive_eval import adapters

DEFAULT_EXTERNAL_DIR = Path(__file__).resolve().with_name('external')


def _download_file(url: str, dst: Path, *, retries: int = 4, timeout: float = 60.0) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname:
        raise ValueError('download URL must be an absolute https:// URL')
    dst.parent.mkdir(parents=True, exist_ok=True)
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        part = dst.with_name(dst.name + '.part')
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'muse-proactive-fetch/1.0'})
            with urllib.request.urlopen(req, timeout=timeout) as resp, part.open('wb') as out:
                shutil.copyfileobj(resp, out, length=65536)
            if part.stat().st_size == 0 and dst.name not in ('.gitattributes',):
                raise IOError(f'empty response for {url}')
            part.replace(dst)
            return
        except (OSError, urllib.error.URLError, urllib.error.HTTPError) as exc:
            last_err = exc
            if part.exists():
                part.unlink()
            if attempt < retries:
                time.sleep(min(4.0, attempt * 1.0))
    raise RuntimeError(f'failed downloading {url}: {last_err}')


def fetch_dataset_staged(pin: dict, raw_root: Path, *, force: bool = False) -> dict:
    """Download and verify a single dataset in a sibling staging directory before atomic publish."""
    ds_id = str(pin['id'])
    if not force:
        existing = adapters.verify_raw_dataset(pin, raw_root)
        if existing['ok']:
            return {'ok': True, 'dataset_id': ds_id, 'action': 'cached_verified', 'files': existing['checked_files']}

    raw_root.mkdir(parents=True, exist_ok=True)
    stage_parent = Path(tempfile.mkdtemp(prefix=f'.stage_{ds_id}_', dir=str(raw_root)))
    try:
        stage_ds = stage_parent / ds_id
        stage_ds.mkdir(parents=True, exist_ok=True)
        for fspec in pin.get('files', []):
            rel = str(fspec['path'])
            if not adapters._is_safe_rel_path(rel) or rel.endswith('.py'):
                raise ValueError(f'disallowed pin path: {rel!r}')
            dst = stage_ds / PurePosixPath(rel)
            _download_file(str(fspec['url']), dst)
        ver = adapters.verify_raw_dataset(pin, stage_parent)
        if not ver['ok']:
            raise RuntimeError(f"verification failed for {ds_id}: {'; '.join(ver['errors'])}")
        final_dir = raw_root / ds_id
        backup_dir = None
        if final_dir.exists():
            backup_dir = raw_root / f'.old_{ds_id}_{os.getpid()}'
            if backup_dir.exists():
                shutil.rmtree(backup_dir)
            final_dir.rename(backup_dir)
        try:
            stage_ds.rename(final_dir)
        except Exception:
            if backup_dir and backup_dir.exists() and not final_dir.exists():
                backup_dir.rename(final_dir)
            raise
        if backup_dir and backup_dir.exists():
            shutil.rmtree(backup_dir)
        return {'ok': True, 'dataset_id': ds_id, 'action': 'downloaded_verified', 'files': ver['checked_files']}
    finally:
        if stage_parent.exists():
            shutil.rmtree(stage_parent, ignore_errors=True)


def build_all_normalized(
    pins_doc: dict,
    *,
    external_dir: Path,
    selected_ids: list[str] | None = None,
    sample_size: int | None = None,
    seed: int | None = None,
    verify: bool = True,
    pins_path: Path | None = None,
) -> dict:
    raw_root = external_dir / 'raw'
    norm_root = external_dir / 'normalized'
    norm_root.mkdir(parents=True, exist_ok=True)
    use_seed = int(seed if seed is not None else pins_doc.get('default_seed', 20261208))
    actual_pins = Path(pins_path) if pins_path is not None else adapters.PINS_PATH
    pins_hash = adapters.sha256_file(actual_pins)

    manifest_path = external_dir / 'manifest.json'
    prior_entries: dict[str, dict] = {}
    if manifest_path.is_file():
        try:
            old = json.loads(manifest_path.read_text(encoding='utf-8'))
            if (isinstance(old, dict) and old.get('adapter_version') == adapters.ADAPTER_VERSION
                    and old.get('pins_sha256') == pins_hash):
                for entry in old.get('datasets', []):
                    if isinstance(entry, dict) and entry.get('dataset_id'):
                        prior_entries[str(entry['dataset_id'])] = entry
        except (OSError, ValueError):
            prior_entries = {}

    pins_by_id = {str(p['id']): p for p in pins_doc.get('datasets', [])}
    target_ids = list(selected_ids) if selected_ids else list(pins_by_id.keys())
    unknown = [tid for tid in target_ids if tid not in pins_by_id]
    if unknown:
        return {'ok': False, 'errors': [f'unknown dataset id(s): {", ".join(unknown)}'], 'datasets': []}

    results = []
    errors = []
    for ds_id in target_ids:
        pin = pins_by_id[ds_id]
        built = adapters.build_normalized_subset(
            pin, raw_root=raw_root, sample_size=sample_size, seed=use_seed, verify=verify,
        )
        if not built['ok']:
            errors.append(f"{ds_id}: {built.get('error', 'build failed')}")
            results.append({'dataset_id': ds_id, 'ok': False, 'error': built.get('error'), 'verification': built.get('verification')})
            continue
        out_path = norm_root / f'{ds_id}.jsonl'
        tmp_out = norm_root / f'.{ds_id}.jsonl.tmp.{os.getpid()}'
        tmp_out.write_bytes(built['normalized_bytes'])
        tmp_out.replace(out_path)
        meta = {
            'dataset_id': ds_id,
            'name': built['name'],
            'edition': built['edition'],
            'split': built['split'],
            'revision': built['revision'],
            'license': built['license'],
            'license_evidence': built['license_evidence'],
            'adapter_version': built['adapter_version'],
            'seed': built['seed'],
            'raw_verified': bool(verify),
            'requested_count': built['requested_count'],
            'actual_count': built['actual_count'],
            'total_valid_records': built['total_valid_records'],
            'dropped_records': built['dropped_records'],
            'drop_reasons': built['drop_reasons'],
            'stratum_counts': built['stratum_counts'],
            'projection_status_counts': built['projection_status_counts'],
            'selected_ids': built['selected_ids'],
            'normalized_file': f'normalized/{ds_id}.jsonl',
            'normalized_sha256': built['normalized_sha256'],
            'normalized_bytes_len': len(built['normalized_bytes']),
        }
        prior_entries[ds_id] = meta
        results.append({'dataset_id': ds_id, 'ok': True, 'actual_count': meta['actual_count'],
                        'total_valid_records': meta['total_valid_records'], 'normalized_sha256': meta['normalized_sha256']})

    ordered_manifest = [prior_entries[k] for k in pins_by_id if k in prior_entries]
    manifest = {
        'schema_version': 1,
        'adapter_version': adapters.ADAPTER_VERSION,
        'generated_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'pins_sha256': pins_hash,
        'datasets': ordered_manifest,
    }
    tmp_m = external_dir / f'.manifest.json.tmp.{os.getpid()}'
    tmp_m.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    tmp_m.replace(manifest_path)
    return {'ok': not errors, 'errors': errors, 'datasets': results, 'manifest_path': str(manifest_path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Fetch, verify, and normalize pinned external proactive datasets.')
    parser.add_argument('--dataset', default='all', help='Comma-separated dataset IDs or "all"')
    parser.add_argument('--pins', type=Path, default=adapters.PINS_PATH)
    parser.add_argument('--external-dir', type=Path, default=DEFAULT_EXTERNAL_DIR)
    parser.add_argument('--sample-size', type=int, default=None, help='Override default sample size per dataset')
    parser.add_argument('--seed', type=int, default=None, help='Deterministic sampling seed')
    parser.add_argument('--build-only', action='store_true', help='Offline: verify existing raw/ and rebuild normalized/')
    parser.add_argument('--verify-only', action='store_true', help='Offline: verify existing raw/ files against pins')
    parser.add_argument('--force', action='store_true', help='Re-download even when existing raw/ matches pin SHA-256')
    args = parser.parse_args(argv)

    pins_doc = adapters.load_upstream_pins(args.pins)
    pins_by_id = {str(p['id']): p for p in pins_doc.get('datasets', [])}
    if args.dataset.strip().lower() == 'all':
        selected = list(pins_by_id.keys())
    else:
        selected = [x.strip() for x in args.dataset.split(',') if x.strip()]
    unknown = [x for x in selected if x not in pins_by_id]
    if unknown:
        print(f'ERROR: unknown dataset id(s): {", ".join(unknown)}', file=sys.stderr)
        return 2

    raw_root = args.external_dir / 'raw'
    if args.verify_only:
        all_ok = True
        for ds_id in selected:
            ver = adapters.verify_raw_dataset(pins_by_id[ds_id], raw_root)
            status = 'OK' if ver['ok'] else 'FAIL'
            print(f"{status:4s} {ds_id:16s} files={ver['checked_files']}/{ver['expected_files']} errors={ver['errors']}")
            if not ver['ok']:
                all_ok = False
        return 0 if all_ok else 1

    if not args.build_only:
        for ds_id in selected:
            res = fetch_dataset_staged(pins_by_id[ds_id], raw_root, force=args.force)
            print(f"FETCH {res['dataset_id']:16s} {res['action']} ({res['files']} files)")

    summary = build_all_normalized(
        pins_doc,
        external_dir=args.external_dir,
        selected_ids=selected,
        sample_size=args.sample_size,
        seed=args.seed,
        verify=True,
        pins_path=args.pins,
    )
    for row in summary['datasets']:
        if row['ok']:
            print(f"NORM  {row['dataset_id']:16s} selected={row['actual_count']:3d}/{row['total_valid_records']:4d} sha256={row['normalized_sha256'][:16]}")
        else:
            print(f"ERR   {row['dataset_id']:16s} {row.get('error')} {row.get('verification')}", file=sys.stderr)
    if not summary['ok']:
        return 1
    print(f"Manifest written: {summary['manifest_path']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
