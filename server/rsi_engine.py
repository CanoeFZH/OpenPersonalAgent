"""Host-only Recursive Self-Improvement (RSI) Engine for PA-151.

Pure deterministic SQLite + policy engine (zero network/LLM calls during L1/L2 cycles):
- Refuses instantiation in tenant_mode.
- Aggregates strictly privacy-filtered owner behavioral signals from SQLite.
- Synthesizes bounded L1 policy & Playbook adaptations within immutable hard redlines.
- Synthesizes 100% zero-PII L2 synthetic regression candidate cases (`RS-NNN`) for
  offline L3 Base-vs-Head Proactive metric-gate evaluation (`tests/eval_proactive.py`).
"""
from __future__ import annotations

from datetime import datetime, timezone
import threading

from . import rsi_policy
from .store_base import current_now_iso as now_iso
from .store_rsi import memory_paused_result


class RsiEngine:
    """Host-only bounded RSI coordinator (L1 policy + L2 synthetic cases + offline L3 gate)."""

    def __init__(self, store, *, metrics=None, clock=None):
        if getattr(store, 'tenant_mode', False):
            raise RuntimeError('RsiEngine 禁止在租户模式下初始化')
        self.store = store
        self.metrics = metrics
        self.clock = clock or now_iso
        self._run_lock = threading.Lock()

    def _current_iso(self) -> str:
        val = self.clock()
        if isinstance(val, datetime):
            dt = val if val.tzinfo is not None else val.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat(timespec='seconds')
        return str(val or now_iso())

    def _observe(self, status: str) -> None:
        if self.metrics is None:
            return
        try:
            self.metrics.inc('pa_rsi_cycles_total', {'status': str(status or 'ok')[:32]})
        except Exception:
            pass

    def run_cycle(self, *, trigger: str = 'scheduler', force: bool = False, now: str | None = None) -> dict:
        """Execute one bounded, lock-protected RSI cycle (non-blocking if already running)."""
        if getattr(self.store, 'tenant_mode', False):
            raise PermissionError('隔离租户永久禁用 RSI 自进化')
        if not self.store.memory_enabled():
            self._observe('memory_paused')
            return memory_paused_result()
        if not self._run_lock.acquire(blocking=False):
            return {'ok': True, 'status': 'busy', 'revision': None, 'cases': [], 'created_reviews': []}
        try:
            when = now or self._current_iso()
            cfg = self.store.rsi_config()
            if cfg['mode'] == 'off':
                self._observe('disabled')
                return {'ok': True, 'status': 'disabled', 'mode': 'off', 'revision': None, 'cases': [], 'created_reviews': []}

            signals = self.store.collect_rsi_signals(now=when)
            if signals.get('status') == 'memory_paused':
                self._observe('memory_paused')
                return memory_paused_result()
            current_profile = self.store.active_rsi_profile()
            proposal = rsi_policy.synthesize_policy_proposal(signals, current_profile)
            out = self.store.commit_rsi_cycle_result(
                signals=signals,
                proposal=proposal,
                trigger=trigger,
                force=force,
                now=when,
            )
            self._observe(out.get('status') or 'ok')
            return out
        except Exception:
            self._observe('error')
            raise
        finally:
            self._run_lock.release()
