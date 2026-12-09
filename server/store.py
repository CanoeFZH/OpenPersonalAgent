"""SQLite storage facade for a single authenticated owner.

Public API compatibility:
- `Store` exposes the items, memory, proactive, Watch, jobs and IM connector repositories.
- Read-only queries run concurrently via a bounded WAL read-only connection pool (`read_connection()`).
- Schema changes use atomic `PRAGMA user_version` numbered migrations (`server/store_migrations.py`).
- All `proactive_deliveries` state transitions are validated by `server/store_delivery_fsm.py`.
"""
from __future__ import annotations

from .store_base import (
    KINDS,
    LOCAL_ZONE,
    MAX_READ_POOL,
    ROUTINE_KINDS,
    ROUTINE_SCHEDULES,
    STATUSES,
    StoreBase,
    TURN_MODALITIES,
    UNSET,
    _FOLLOWUP_ANCHOR,
    _STUCK_TASK,
    _STUCK_TASK_AGE,
    _blocking_followup_sql,
    _proactive_after,
    clean_optional_string,
    compute_next_routine_run,
    iso,
    now_iso,
    string,
    strings,
    uid,
)
from .store_delivery_fsm import (
    ALLOWED_DELIVERY_TRANSITIONS,
    ALLOWED_TRANSITIONS_BY_OP,
    DELIVERY_STATES,
    DISPATCHED_STATES,
    InvalidDeliveryTransitionError,
    PRE_DISPATCH_NORMAL_STATES,
    PRE_DISPATCH_STATES,
    PRE_DISPATCH_WATCH_STATES,
    TERMINAL_DELIVERY_STATES,
    cancel_proactive_deliveries,
    transition_proactive_delivery,
    validate_delivery_transition,
)
from .store_im import ImConnectorsRepository
from .store_items import ItemsRepository
from .store_jobs import JobsRepository
from .store_memory import MemoryRepository
from .store_migrations import MIGRATIONS, SCHEMA_VERSION
from .store_proactive import ProactiveRepository
from .store_rsi import RsiRepository
from .store_watch import WatchRepository


class Store(
    RsiRepository,
    ItemsRepository,
    MemoryRepository,
    ProactiveRepository,
    WatchRepository,
    JobsRepository,
    ImConnectorsRepository,
    StoreBase,
):
    """Backward-compatible storage facade assembling the 7 domain repositories."""
