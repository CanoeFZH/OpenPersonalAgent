"""Single authoritative finite state machine for proactive_deliveries lifecycle transitions."""
from __future__ import annotations

from .store_base import UNSET

PRE_DISPATCH_NORMAL_STATES = frozenset({'pending', 'reserved'})
PRE_DISPATCH_WATCH_STATES = frozenset({'watch_pending', 'watch_reserved'})
PRE_DISPATCH_STATES = PRE_DISPATCH_NORMAL_STATES | PRE_DISPATCH_WATCH_STATES
DISPATCHED_STATES = frozenset({'dispatched', 'watch_dispatched'})
TERMINAL_DELIVERY_STATES = frozenset({'sent', 'failed', 'blocked', 'uncertain'})

DELIVERY_STATES = (
    PRE_DISPATCH_STATES
    | DISPATCHED_STATES
    | frozenset({'cancelled'})
    | TERMINAL_DELIVERY_STATES
)

# Authoritative state transition table: every proactive_deliveries status mutation MUST be in this table.
ALLOWED_DELIVERY_TRANSITIONS = {
    'pending': frozenset({'reserved', 'dispatched', 'cancelled', 'sent', 'failed', 'blocked', 'uncertain'}),
    'reserved': frozenset({'pending', 'reserved', 'dispatched', 'cancelled', 'sent', 'failed', 'blocked', 'uncertain'}),
    'dispatched': frozenset({'sent', 'failed', 'blocked', 'uncertain'}),
    'watch_pending': frozenset({'watch_reserved', 'watch_dispatched', 'cancelled', 'sent', 'failed', 'blocked', 'uncertain'}),
    'watch_reserved': frozenset({'watch_pending', 'watch_reserved', 'watch_dispatched', 'cancelled', 'sent', 'failed', 'blocked', 'uncertain'}),
    'watch_dispatched': frozenset({'sent', 'failed', 'blocked', 'uncertain'}),
    'cancelled': frozenset({'sent', 'failed', 'blocked', 'uncertain'}),
    'sent': frozenset({'sent'}),
    'failed': frozenset({'failed'}),
    'blocked': frozenset({'blocked'}),
    'uncertain': frozenset({'uncertain'}),
}

# Operation-specific transition guards prevent one operation from taking another operation's edge.
ALLOWED_TRANSITIONS_BY_OP = {
    'reserve': {
        'pending': frozenset({'reserved'}),
        'reserved': frozenset({'reserved'}),
        'watch_pending': frozenset({'watch_reserved'}),
        'watch_reserved': frozenset({'watch_reserved'}),
    },
    'release': {
        'reserved': frozenset({'pending'}),
        'watch_reserved': frozenset({'watch_pending'}),
    },
    'authorize': {
        'pending': frozenset({'dispatched'}),
        'reserved': frozenset({'dispatched'}),
        'watch_pending': frozenset({'watch_dispatched'}),
        'watch_reserved': frozenset({'watch_dispatched'}),
    },
    'cancel': {
        state: frozenset({'cancelled'})
        for state in PRE_DISPATCH_STATES
    },
    'settle': {
        **{
            state: TERMINAL_DELIVERY_STATES
            for state in (PRE_DISPATCH_STATES | DISPATCHED_STATES | frozenset({'cancelled'}))
        },
        **{state: frozenset({state}) for state in TERMINAL_DELIVERY_STATES},
    },
}


class InvalidDeliveryTransitionError(ValueError):
    """Raised when a proactive_deliveries state change violates ALLOWED_DELIVERY_TRANSITIONS."""


def validate_delivery_transition(from_status, to_status, *, operation=None):
    """Validate (from_status -> to_status) against the FSM table and optional operation guard."""
    if from_status not in DELIVERY_STATES:
        raise InvalidDeliveryTransitionError(f'未知的推送源状态：{from_status!r}')
    if to_status not in DELIVERY_STATES:
        raise InvalidDeliveryTransitionError(f'未知的推送目标状态：{to_status!r}')
    allowed_targets = ALLOWED_DELIVERY_TRANSITIONS.get(from_status, frozenset())
    if to_status not in allowed_targets:
        raise InvalidDeliveryTransitionError(f'不允许的推送状态转移：{from_status} -> {to_status}')
    if operation is not None:
        op_map = ALLOWED_TRANSITIONS_BY_OP.get(operation)
        if op_map is None:
            raise InvalidDeliveryTransitionError(f'未知的推送状态操作：{operation!r}')
        if to_status not in op_map.get(from_status, frozenset()):
            raise InvalidDeliveryTransitionError(
                f'操作 {operation} 不允许推送状态转移：{from_status} -> {to_status}'
            )


def transition_proactive_delivery(
    conn,
    delivery_id,
    to_status,
    *,
    operation,
    when,
    error=UNSET,
    reserved_at=UNSET,
    authorized_at=UNSET,
    sent_at=UNSET,
    engaged_at=UNSET,
    dispatch_connector_id=UNSET,
    dispatch_recipient_id=UNSET,
    dispatch_attempt_id=UNSET,
):
    """Validate and atomically execute one proactive_deliveries state transition inside a write transaction."""
    row = conn.execute('SELECT * FROM proactive_deliveries WHERE id=?', (delivery_id,)).fetchone()
    if row is None:
        raise KeyError('发送记录不存在')
    old_status = row['status']
    validate_delivery_transition(old_status, to_status, operation=operation)
    if old_status in TERMINAL_DELIVERY_STATES and old_status == to_status:
        return dict(row)

    sets = ['status=?', 'updated_at=?']
    params = [to_status, when]
    for col, val in (
        ('error', error),
        ('reserved_at', reserved_at),
        ('authorized_at', authorized_at),
        ('sent_at', sent_at),
        ('engaged_at', engaged_at),
        ('dispatch_connector_id', dispatch_connector_id),
        ('dispatch_recipient_id', dispatch_recipient_id),
        ('dispatch_attempt_id', dispatch_attempt_id),
    ):
        if val is not UNSET:
            sets.append(f'{col}=?')
            params.append(val)
    params.extend((delivery_id, old_status))
    cur = conn.execute(
        f"UPDATE proactive_deliveries SET {', '.join(sets)} WHERE id=? AND status=?",
        params,
    )
    if cur.rowcount != 1:
        raise InvalidDeliveryTransitionError(f'推送状态并发冲突：{delivery_id} ({old_status} -> {to_status})')
    return dict(conn.execute('SELECT * FROM proactive_deliveries WHERE id=?', (delivery_id,)).fetchone())


def cancel_proactive_deliveries(conn, *, lane, reason, when, where_sql='', params=()):
    """Validate and atomically cancel matching pre-dispatch proactive_deliveries rows in the given lane."""
    if lane == 'normal':
        eligible = sorted(PRE_DISPATCH_NORMAL_STATES)
    elif lane == 'watch':
        eligible = sorted(PRE_DISPATCH_WATCH_STATES)
    elif lane == 'all':
        eligible = sorted(PRE_DISPATCH_STATES)
    else:
        raise ValueError(f'无效的推送取消通道：{lane!r}')
    # Lane states are fixed FSM constants. Leave the caller's bind names and
    # positional indexes intact, including numbered placeholders such as ?1.
    states_sql = ','.join(f"'{state}'" for state in eligible)
    sql = f'SELECT id FROM proactive_deliveries WHERE status IN ({states_sql})'
    if where_sql:
        sql += f' AND ({where_sql})'
    rows = conn.execute(sql, params).fetchall()

    cancelled = []
    for row in rows:
        updated = transition_proactive_delivery(
            conn,
            row['id'],
            'cancelled',
            operation='cancel',
            when=when,
            error=reason,
        )
        cancelled.append(updated)
    return cancelled
