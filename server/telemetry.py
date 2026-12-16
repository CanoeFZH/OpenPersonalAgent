"""Lightweight bounded Prometheus + JSON telemetry and circuit breaker (stdlib only).

Designed for low-memory single-owner deployments (~909 MiB host):
- Fixed allow-listed low-cardinality label values (never logs prompts, user text,
  URLs, query strings, filenames, cities, IDs, tokens, or raw exception messages).
- Hard series cap per registry to guarantee bounded memory.
- Independent lock per registry (never nests with store.lock or agent.lock).
"""
import math
import threading
import time

DURATION_BUCKETS = (0.05, 0.25, 1.0, 5.0, 15.0, 30.0, 60.0, 120.0)
BREAKER_STATE_VALUES = {'closed': 0, 'open': 1, 'half_open': 2}
MAX_SERIES_PER_METRIC = 256
MAX_TOTAL_SERIES = 1024

LABEL_ALLOWLISTS = {
    'component': {'backend', 'bridge', 'gemini_proxy', 'codex', 'cc', 'antigravity', 'deepseekharness', 'grokbot', 'worker'},
    'method': {'GET', 'POST', 'DELETE', 'PUT', 'PATCH', 'OTHER'},
    'route': {
        '/health', '/metrics', '/api/metrics', '/api/metrics/bridge', '/api/pair',
        '/api/state', '/api/chat', '/api/chat/history', '/api/messages',
        '/api/downloads', '/api/downloads/:id',
        '/api/items', '/api/items/:id', '/api/reminders', '/api/routines', '/api/routines/:id',
        '/api/memories', '/api/memories/:id', '/api/settings/memory', '/api/settings/model',
        '/api/settings/model/test', '/api/harnesses', '/api/harnesses/status',
        '/api/inbox', '/api/inbox/:id', '/api/inbox/:id/analyze', '/api/inbox/:id/convert',
        '/api/outbox', '/api/outbox/:id', '/api/outbox/:id/result', '/api/wechat/media',
        '/api/feedback', '/api/feedback/:id',
        '/api/settings/feature-dev',
        '/api/feature-diag/request',
        '/api/feature-jobs', '/api/feature-jobs/:id',
        '/api/feature-jobs/:id/deploy', '/api/feature-jobs/:id/cancel',
        '/api/feature-runner/claim', '/api/feature-runner/recover',
        '/api/feature-runner/diag/claim', '/api/feature-runner/diag/:id/finish',
        '/api/feature-runner/jobs/:id', '/api/feature-runner/jobs/:id/update',
        '/api/feature-coordinator/prepare-deploy', '/api/feature-coordinator/redeem-deploy', '/api/feature-coordinator/finalize-deploy',
        '/api/settings/moa',
        '/api/moa-jobs', '/api/moa-jobs/:id', '/api/moa-jobs/:id/cancel',
        '/api/moa-runner/claim', '/api/moa-runner/recover',
        '/api/moa-runner/jobs/:id', '/api/moa-runner/jobs/:id/update',
        '/api/settings/proactive',
        '/api/proactive/state', '/api/proactive/settings', '/api/proactive/undo', '/api/proactive/run',
        '/api/proactive/actions/:id/confirm', '/api/proactive/actions/:id/dismiss', '/api/proactive/actions/:id/undo',
        '/api/watch/state', '/api/watch/topics', '/api/watch/topics/:id',
        '/api/watch/topics/:id/mute', '/api/watch/topics/:id/unmute',
        '/api/watch/digest', '/api/watch/bootstrap', '/api/watch/run',
        '/api/v1/im/schema', '/api/v1/im/connectors', '/api/v1/im/connectors/register',
        '/api/v1/im/connectors/:id', '/api/v1/im/connectors/:id/push',
        '/api/v1/im/routing', '/api/v1/im/messages', '/api/v1/im/media',
        '/api/v1/im/image-turn', '/api/v1/im/files',
        '/api/v1/im/outbox', '/api/v1/im/outbox/:id', '/api/v1/im/outbox/:id/ack',
        '/api/v1/im/moa/settings', '/api/v1/im/moa/jobs', '/api/v1/im/moa/jobs/:id', '/api/v1/im/moa/jobs/:id/cancel',
        '/api/v1/im/proactive/state', '/api/v1/im/proactive/settings', '/api/v1/im/proactive/run', '/api/v1/im/proactive/undo',
        '/api/v1/im/proactive/actions/:id/confirm', '/api/v1/im/proactive/actions/:id/dismiss', '/api/v1/im/proactive/actions/:id/undo',
        '/api/v1/im/watch/state', '/api/v1/im/watch/digest', '/api/v1/im/watch/bootstrap', '/api/v1/im/watch/run',
        '/api/v1/im/watch/topics', '/api/v1/im/watch/topics/:id',
        '/api/v1/im/watch/topics/:id/mute', '/api/v1/im/watch/topics/:id/unmute',
        '/api/admin/rsi/status', '/api/admin/rsi/revisions', '/api/admin/rsi/cases',
        '/api/admin/rsi/run', '/api/admin/rsi/apply', '/api/admin/rsi/rollback',
        '/api/admin/rsi/config',
        '/api/v1/mcp', '/api/v1/grokbot/models', '/api/v1/grokbot/chat/completions',
        '/v1/run', '/v1/media', '/v1/moa', '/v1/moa/cancel', '/v1/moa/health', '/v1/moa/responses', '/v1/responses',
        '/v1/messages', '/v1beta/generate', '/v1/gemini-api/health', '/v1/gemini-api/chat',
        '/v1/gemini-api/media', '/v1/gemini-api/tool', '/static', '/other',
    },
    'status': {'200', '202', '304', '400', '401', '402', '403', '404', '405', '406', '408', '409', '413', '415', '422', '429', '500', '502', '503', '504', 'none', 'unknown', 'other'},
    'status_class': {'2xx', '3xx', '4xx', '5xx', 'err'},
    'stage': {
        'dedup_wait', 'rule', 'web_search', 'web_fetch', 'weather_geo', 'weather_forecast',
        'web_summarize', 'gemini_api', 'model', 'commit', 'total', 'poll', 'backend_message', 'file_import',
        'media', 'wx_send', 'outbox_revalidate', 'outbox_ack', 'proactive', 'watch', 'watch_fetch', 'watch_editorial',
        'provider', 'proxy', 'worker', 'backend', 'other',
    },
    'target': {
        'default', 'codex-local', 'codex-cloud', 'cc-local', 'cc-cloud',
        'antigravity-local', 'antigravity-cloud', 'deepseekharness-local', 'deepseekharness-cloud',
        'grokbot-local', 'grokbot-cloud', 'gemini-api', 'other',
    },
    'provider': {'gemini', 'deepseek', 'bedrock', 'grokbot', 'native', 'default', 'agy-oauth', 'other'},
    'role': {'primary', 'fallback', 'media', 'other'},
    'kind': {
        'ok', 'provider_quota', 'provider_auth', 'provider_balance', 'billing_exhausted', 'provider_overloaded',
        'provider_timeout', 'provider_http', 'provider_bad_response', 'proxy_busy',
        'proxy_config', 'proxy_upstream_mismatch', 'breaker_open', 'worker_busy',
        'home_busy', 'security_guard', 'worker_not_ready', 'worker_timeout', 'cli_exit', 'bad_json', 'network',
        'backend_auth', 'invalid_input', 'remember_auto', 'remember_draft', 'memory_hygiene', 'research', 'followup_draft',
        'watch_alert', 'watch_suggest', 'baseline', 'incremental', 'editorial', 'fallback', 'unknown', 'other',
    },
    'result': {'ok', 'error', 'degraded', 'replayed', 'rejected', 'timeout', 'blocked', 'billing_blocked', 'failed', 'other'},
    'media_kind': {'image', 'voice_transcript', 'voice_audio', 'video', 'other'},
    'queue': {'inbox', 'outbox', 'other'},
    'state': {'pending', 'ready', 'sending', 'sent', 'failed', 'blocked', 'uncertain', 'failed_input', 'failed_backend', 'queued', 'l0', 'l1', 'l2', 'other'},
    'source': {'backend', 'bridge', 'gemini_proxy', 'codex-cloud', 'cc-cloud', 'antigravity-cloud', 'deepseekharness-cloud', 'grokbot-cloud',
               'codex-local', 'cc-local', 'antigravity-local', 'deepseekharness-local', 'grokbot-local', 'other'},
    'model': {
        'gemini-4-hydrogen', 'gemini-4-neon', 'gemini-4-argon', 'gemini-4-carbon',
        'gemini-3.8-flash', 'gemini-3.5-flash', 'gemini-3.5-flash-lite', 'gemini-3-flash-preview',
        'deepseek-flash', 'deepseek-chat', 'deepseek-reasoner', 'bedrock', 'default', 'other',
    },
}


def sanitize_model_alias(value):
    if not isinstance(value, str):
        return 'other'
    cleaned = value.strip().lower()
    if cleaned in LABEL_ALLOWLISTS['model']:
        return cleaned
    if cleaned.startswith('gemini-4'):
        return 'other'
    if 'deepseek' in cleaned:
        return 'deepseek-chat'
    if 'anthropic.' in cleaned or 'amazon.' in cleaned or 'bedrock' in cleaned:
        return 'bedrock'
    return 'other'


def sanitize_label(name, value):
    raw = str(value) if value is not None else 'none'
    if name == 'model':
        return sanitize_model_alias(raw)
    allowed = LABEL_ALLOWLISTS.get(name)
    if allowed is not None:
        if raw in allowed:
            return raw
        low = raw.lower()
        if low in allowed:
            return low
        return 'other' if 'other' in allowed else 'none'
    return 'other'


def normalize_route(path):
    if not isinstance(path, str):
        return '/other'
    clean = path.partition('?')[0].rstrip('/') or '/'
    if clean in LABEL_ALLOWLISTS['route']:
        return clean
    if clean in ('/', '/app.js', '/app.css', '/inbox.js', '/memory.js', '/metrics-ui'):
        return '/static'
    parts = clean.strip('/').split('/')
    if len(parts) == 3 and parts[:2] == ['api', 'downloads']:
        return '/api/downloads/:id'
    if len(parts) == 3 and parts[:2] == ['api', 'items']:
        return '/api/items/:id'
    if len(parts) == 3 and parts[:2] == ['api', 'routines']:
        return '/api/routines/:id'
    if len(parts) == 3 and parts[:2] == ['api', 'memories']:
        return '/api/memories/:id'
    if len(parts) == 3 and parts[:2] == ['api', 'feedback']:
        return '/api/feedback/:id'
    if len(parts) == 3 and parts[:2] == ['api', 'feature-jobs']:
        return '/api/feature-jobs/:id'
    if len(parts) == 4 and parts[:2] == ['api', 'feature-jobs'] and parts[3] in ('deploy', 'cancel'):
        return f'/api/feature-jobs/:id/{parts[3]}'
    if len(parts) == 4 and parts[:3] == ['api', 'feature-runner', 'jobs']:
        return '/api/feature-runner/jobs/:id'
    if len(parts) == 5 and parts[:3] == ['api', 'feature-runner', 'jobs'] and parts[4] == 'update':
        return '/api/feature-runner/jobs/:id/update'
    if len(parts) == 5 and parts[:3] == ['api', 'feature-runner', 'diag'] and parts[4] == 'finish':
        return '/api/feature-runner/diag/:id/finish'
    if len(parts) == 3 and parts[:2] == ['api', 'moa-jobs']:
        return '/api/moa-jobs/:id'
    if len(parts) == 4 and parts[:2] == ['api', 'moa-jobs'] and parts[3] == 'cancel':
        return '/api/moa-jobs/:id/cancel'
    if len(parts) == 4 and parts[:3] == ['api', 'moa-runner', 'jobs']:
        return '/api/moa-runner/jobs/:id'
    if len(parts) == 5 and parts[:3] == ['api', 'moa-runner', 'jobs'] and parts[4] == 'update':
        return '/api/moa-runner/jobs/:id/update'
    if len(parts) == 3 and parts[:2] == ['api', 'inbox']:
        return '/api/inbox/:id'
    if len(parts) == 4 and parts[:2] == ['api', 'inbox'] and parts[3] in ('analyze', 'convert'):
        return f'/api/inbox/:id/{parts[3]}'
    if len(parts) == 3 and parts[:2] == ['api', 'outbox']:
        return '/api/outbox/:id'
    if len(parts) == 4 and parts[:2] == ['api', 'outbox'] and parts[3] == 'result':
        return '/api/outbox/:id/result'
    if len(parts) == 5 and parts[:4] == ['api', 'v1', 'im', 'connectors']:
        return '/api/v1/im/connectors/:id'
    if len(parts) == 6 and parts[:4] == ['api', 'v1', 'im', 'connectors'] and parts[5] == 'push':
        return '/api/v1/im/connectors/:id/push'
    if len(parts) == 5 and parts[:4] == ['api', 'v1', 'im', 'outbox']:
        return '/api/v1/im/outbox/:id'
    if len(parts) == 6 and parts[:4] == ['api', 'v1', 'im', 'outbox'] and parts[5] == 'ack':
        return '/api/v1/im/outbox/:id/ack'
    if len(parts) == 6 and parts[:5] == ['api', 'v1', 'im', 'moa', 'jobs']:
        return '/api/v1/im/moa/jobs/:id'
    if len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'moa', 'jobs'] and parts[6] == 'cancel':
        return '/api/v1/im/moa/jobs/:id/cancel'
    if len(parts) == 5 and parts[:3] == ['api', 'proactive', 'actions'] and parts[4] in ('confirm', 'dismiss', 'undo'):
        return f'/api/proactive/actions/:id/{parts[4]}'
    if len(parts) == 4 and parts[:3] == ['api', 'watch', 'topics']:
        return '/api/watch/topics/:id'
    if len(parts) == 5 and parts[:3] == ['api', 'watch', 'topics'] and parts[4] in ('mute', 'unmute'):
        return f'/api/watch/topics/:id/{parts[4]}'
    if len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'proactive', 'actions'] and parts[6] in ('confirm', 'dismiss', 'undo'):
        return f'/api/v1/im/proactive/actions/:id/{parts[6]}'
    if len(parts) == 6 and parts[:5] == ['api', 'v1', 'im', 'watch', 'topics']:
        return '/api/v1/im/watch/topics/:id'
    if len(parts) == 7 and parts[:5] == ['api', 'v1', 'im', 'watch', 'topics'] and parts[6] in ('mute', 'unmute'):
        return f'/api/v1/im/watch/topics/:id/{parts[6]}'
    if len(parts) == 4 and parts[:3] == ['api', 'admin', 'rsi'] and parts[3] in ('status', 'revisions', 'cases', 'run', 'apply', 'rollback', 'config'):
        return f'/api/admin/rsi/{parts[3]}'
    if clean.startswith('/v1beta/models/'):
        return '/v1beta/generate'
    return '/other'


def status_class(code):
    try:
        num = int(code)
    except (TypeError, ValueError):
        return 'err'
    if 200 <= num < 300:
        return '2xx'
    if 300 <= num < 400:
        return '3xx'
    if 400 <= num < 500:
        return '4xx'
    if 500 <= num < 600:
        return '5xx'
    return 'err'


def _label_key(labels):
    if not labels:
        return ()
    return tuple(sorted((k, sanitize_label(k, v)) for k, v in labels.items() if k in LABEL_ALLOWLISTS))


def _prom_escape(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')


def _fmt_labels(items):
    if not items:
        return ''
    return '{' + ','.join(f'{k}="{_prom_escape(v)}"' for k, v in items) + '}'


class MetricsRegistry:
    """Thread-safe, fixed-cardinality metrics store with Prometheus + JSON export."""

    def __init__(self, component):
        self.component = sanitize_label('component', component)
        self.started_at = time.time()
        self._lock = threading.Lock()
        self._counters = {}    # (name, key) -> float
        self._gauges = {}      # (name, key) -> float
        self._histograms = {}  # (name, key) -> {'counts': [int]*len(BUCKETS), 'count': int, 'sum': float}
        self._metric_series = {}  # name -> int

    def _can_add_series(self, name):
        total = len(self._counters) + len(self._gauges) + len(self._histograms)
        if total >= MAX_TOTAL_SERIES:
            return False
        return self._metric_series.get(name, 0) < MAX_SERIES_PER_METRIC

    def _track_new(self, name):
        self._metric_series[name] = self._metric_series.get(name, 0) + 1

    def inc(self, name, labels=None, value=1):
        if value < 0 or not math.isfinite(value):
            return
        key = (name, _label_key(labels))
        with self._lock:
            if key not in self._counters:
                if not self._can_add_series(name):
                    return
                self._counters[key] = 0.0
                self._track_new(name)
            self._counters[key] += float(value)

    def set_gauge(self, name, value, labels=None):
        if not math.isfinite(value):
            return
        key = (name, _label_key(labels))
        with self._lock:
            if key not in self._gauges:
                if not self._can_add_series(name):
                    return
                self._track_new(name)
            self._gauges[key] = float(value)

    def observe(self, name, seconds, labels=None):
        val = max(0.0, float(seconds)) if math.isfinite(seconds) else 0.0
        key = (name, _label_key(labels))
        with self._lock:
            bucket = self._histograms.get(key)
            if bucket is None:
                if not self._can_add_series(name):
                    return
                bucket = {'counts': [0] * len(DURATION_BUCKETS), 'count': 0, 'sum': 0.0}
                self._histograms[key] = bucket
                self._track_new(name)
            for idx, bound in enumerate(DURATION_BUCKETS):
                if val <= bound:
                    bucket['counts'][idx] += 1
            bucket['count'] += 1
            bucket['sum'] += val

    def snapshot(self):
        with self._lock:
            counters = [
                {'name': name, 'labels': dict(k), 'value': val}
                for (name, k), val in sorted(self._counters.items())
            ]
            gauges = [
                {'name': name, 'labels': dict(k), 'value': val}
                for (name, k), val in sorted(self._gauges.items())
            ]
            histograms = [
                {
                    'name': name,
                    'labels': dict(k),
                    'buckets': list(DURATION_BUCKETS),
                    'counts': list(entry['counts']),
                    'count': entry['count'],
                    'sum': round(entry['sum'], 6),
                }
                for (name, k), entry in sorted(self._histograms.items())
            ]
            series_count = len(self._counters) + len(self._gauges) + len(self._histograms)
        return {
            'component': self.component,
            'started_at': round(self.started_at, 3),
            'collected_at': round(time.time(), 3),
            'series_count': series_count,
            'counters': counters,
            'gauges': gauges,
            'histograms': histograms,
        }


def sanitize_snapshot(raw, default_source='other'):
    """Validate and bound a remote component metrics snapshot before aggregation."""
    if not isinstance(raw, dict):
        raise ValueError('Invalid metrics snapshot')
    comp = sanitize_label('component', raw.get('component', default_source))
    started = float(raw.get('started_at', 0.0) or 0.0)
    collected = float(raw.get('collected_at', time.time()) or time.time())
    counters, gauges, histograms = [], [], []
    for item in (raw.get('counters') or [])[:MAX_TOTAL_SERIES]:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str) or not item['name'].startswith('pa_'):
            continue
        val = float(item.get('value', 0.0))
        if math.isfinite(val) and val >= 0:
            counters.append({'name': item['name'][:80], 'labels': dict(_label_key(item.get('labels'))), 'value': val})
    for item in (raw.get('gauges') or [])[:MAX_TOTAL_SERIES]:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str) or not item['name'].startswith('pa_'):
            continue
        # Older proxies emitted one series per state, with no way to infer which was last.
        if item['name'] == 'pa_upstream_breaker_state' and 'breaker_state' in (item.get('labels') or {}):
            continue
        val = float(item.get('value', 0.0))
        if math.isfinite(val):
            gauges.append({'name': item['name'][:80], 'labels': dict(_label_key(item.get('labels'))), 'value': val})
    for item in (raw.get('histograms') or [])[:MAX_TOTAL_SERIES]:
        if not isinstance(item, dict) or not isinstance(item.get('name'), str) or not item['name'].startswith('pa_'):
            continue
        counts = item.get('counts')
        if not isinstance(counts, list) or len(counts) != len(DURATION_BUCKETS):
            continue
        clean_counts = [max(0, int(c)) for c in counts]
        total_count = max(clean_counts[-1] if clean_counts else 0, int(item.get('count', 0)))
        total_sum = max(0.0, float(item.get('sum', 0.0)))
        if math.isfinite(total_sum):
            histograms.append({
                'name': item['name'][:80],
                'labels': dict(_label_key(item.get('labels'))),
                'buckets': list(DURATION_BUCKETS),
                'counts': clean_counts,
                'count': total_count,
                'sum': round(total_sum, 6),
            })
    return {
        'component': comp,
        'started_at': round(started, 3),
        'collected_at': round(collected, 3),
        'series_count': len(counters) + len(gauges) + len(histograms),
        'counters': counters,
        'gauges': gauges,
        'histograms': histograms,
    }


def render_prometheus(source_entries):
    """Render aggregated source snapshots into Prometheus exposition format 0.0.4."""
    lines = []
    emitted_types = set()

    def ensure_type(name, kind):
        if name not in emitted_types:
            lines.append(f'# TYPE {name} {kind}')
            emitted_types.add(name)

    ensure_type('pa_source_stale', 'gauge')
    ensure_type('pa_source_last_scrape_timestamp_seconds', 'gauge')
    ensure_type('pa_process_start_time_seconds', 'gauge')

    for source_name, meta in sorted(source_entries.items()):
        src = sanitize_label('source', source_name)
        stale = 1 if meta.get('stale') else 0
        last_ok = float(meta.get('last_ok_at', 0.0) or 0.0)
        lines.append(f'pa_source_stale{_fmt_labels([("source", src)])} {stale}')
        lines.append(f'pa_source_last_scrape_timestamp_seconds{_fmt_labels([("source", src)])} {last_ok:.3f}')
        snap = meta.get('snapshot')
        if not isinstance(snap, dict):
            continue
        lines.append(
            f'pa_process_start_time_seconds{_fmt_labels([("component", snap["component"]), ("source", src)])} '
            f'{float(snap.get("started_at", 0.0)):.3f}'
        )
        for item in snap.get('counters', []):
            name = item['name']
            ensure_type(name, 'counter')
            lbls = sorted({**item.get('labels', {}), 'source': src}.items())
            lines.append(f'{name}{_fmt_labels(lbls)} {item["value"]:g}')
        for item in snap.get('gauges', []):
            name = item['name']
            ensure_type(name, 'gauge')
            lbls = sorted({**item.get('labels', {}), 'source': src}.items())
            lines.append(f'{name}{_fmt_labels(lbls)} {item["value"]:g}')
        for item in snap.get('histograms', []):
            name = item['name']
            ensure_type(name, 'histogram')
            base_labels = {**item.get('labels', {}), 'source': src}
            prev = 0
            for bound, cnt in zip(DURATION_BUCKETS, item.get('counts', [])):
                cur = max(prev, int(cnt))
                prev = cur
                lbls = sorted(base_labels.items()) + [('le', f'{bound:g}')]
                lines.append(f'{name}_bucket{_fmt_labels(lbls)} {cur}')
            total_count = max(prev, int(item.get('count', 0)))
            lbls_inf = sorted(base_labels.items()) + [('le', '+Inf')]
            lines.append(f'{name}_bucket{_fmt_labels(lbls_inf)} {total_count}')
            lbls_base = sorted(base_labels.items())
            lines.append(f'{name}_sum{_fmt_labels(lbls_base)} {float(item.get("sum", 0.0)):.6f}')
            lines.append(f'{name}_count{_fmt_labels(lbls_base)} {total_count}')
    return '\n'.join(lines) + '\n'


class CircuitBreaker:
    """Per-(provider, model) circuit breaker with a single half-open probe."""

    def __init__(self, *, threshold=3, default_cooldown=30.0, min_cooldown=5.0, max_cooldown=120.0, clock=None):
        self.threshold = max(1, int(threshold))
        self.default_cooldown = float(default_cooldown)
        self.min_cooldown = float(min_cooldown)
        self.max_cooldown = float(max_cooldown)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries = {}  # key -> {'failures': int, 'open_until': float, 'half_open_busy': bool}
        self.metrics = None

    def _publish_state(self, key, state):
        # Called under the breaker lock so racing requests cannot publish an older state last.
        if self.metrics is not None:
            provider, model = key
            self.metrics.set_gauge('pa_upstream_breaker_state', BREAKER_STATE_VALUES[state],
                                   {'provider': provider, 'model': model})

    def refresh_metrics(self):
        # Cooldown can expire between requests, even while the proxy is idle.
        with self._lock:
            now = self._clock()
            for key, entry in self._entries.items():
                self._publish_state(key, self._state_of(entry, now))

    def allow(self, key):
        """Return (allowed, retry_after_seconds, probe_flag)."""
        with self._lock:
            now = self._clock()
            entry = self._entries.get(key)
            state = self._state_of(entry, now) if entry else 'closed'
            self._publish_state(key, state)
            if state == 'open':
                return False, max(1.0, entry['open_until'] - now), False
            if state == 'half_open':
                if entry['half_open_busy']:
                    return False, self.min_cooldown, False
                entry['half_open_busy'] = True
                return True, 0.0, True
            return True, 0.0, False

    def record_success(self, key):
        with self._lock:
            self._entries.pop(key, None)
            self._publish_state(key, 'closed')

    def record_failure(self, key, *, retry_after=None, immediate_open=False):
        cooldown = self.default_cooldown if retry_after is None else float(retry_after)
        cooldown = max(self.min_cooldown, min(self.max_cooldown, cooldown))
        with self._lock:
            now = self._clock()
            entry = self._entries.setdefault(key, {'failures': 0, 'open_until': 0.0, 'half_open_busy': False})
            was_half_open = entry['half_open_busy']
            entry['half_open_busy'] = False
            entry['failures'] = self.threshold if (immediate_open or was_half_open) else (entry['failures'] + 1)
            if entry['failures'] >= self.threshold:
                entry['open_until'] = now + cooldown
            state = self._state_of(entry, now)
            self._publish_state(key, state)
            return state

    def state(self, key):
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            return self._state_of(entry, now) if entry else 'closed'

    def _state_of(self, entry, now):
        if entry['open_until'] > now:
            return 'open'
        if entry['failures'] >= self.threshold:
            return 'half_open'
        return 'closed'


def parse_retry_after(header_value, *, minimum=5.0, maximum=120.0):
    if header_value is None:
        return None
    text = str(header_value).strip()
    if not text:
        return None
    try:
        secs = float(text)
    except ValueError:
        return None
    if not math.isfinite(secs) or secs <= 0:
        return None
    return max(float(minimum), min(float(maximum), secs))
