"""Domain repository: ImConnectorsRepository (universal /api/v1/im/* connector registry & routing)."""
from __future__ import annotations

import json

from .store_base import current_now_iso as now_iso, string


class ImConnectorsRepository:
    @staticmethod
    def _im_connector_row(row):
        if row is None:
            return None
        d = dict(row)
        try:
            caps = json.loads(d.pop('capabilities_json', '[]'))
        except ValueError:
            caps = []
        try:
            meta = json.loads(d.pop('metadata_json', '{}'))
        except ValueError:
            meta = {}
        d['capabilities'] = caps if isinstance(caps, list) else []
        d['metadata'] = meta if isinstance(meta, dict) else {}
        return d

    def register_im_connector(
        self,
        connector_id,
        *,
        platform,
        display_name,
        capabilities=None,
        webhook_url='',
        webhook_secret='',
        metadata=None,
    ):
        cid = string(connector_id, 'connector_id', 48).lower()
        plat = string(platform, 'platform', 32).lower()
        name = string(display_name, 'display_name', 80)
        caps = list(capabilities) if capabilities is not None else ['text', 'push_outbox']
        meta = metadata if isinstance(metadata, dict) else {}
        when = now_iso()
        with self.transaction():
            existing = self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            if existing is None:
                self.db.execute(
                    'INSERT INTO im_connectors VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                    (
                        cid, plat, name,
                        json.dumps(caps, ensure_ascii=False),
                        '', webhook_url or '', webhook_secret or '',
                        json.dumps(meta, ensure_ascii=False),
                        when, when, when, None,
                    ),
                )
            else:
                next_secret = webhook_secret if webhook_secret else (existing['webhook_secret'] if webhook_url else '')
                self.db.execute(
                    '''UPDATE im_connectors
                       SET platform=?, display_name=?, capabilities_json=?,
                           webhook_url=?, webhook_secret=?, metadata_json=?,
                           updated_at=?, last_seen_at=?
                       WHERE connector_id=?''',
                    (
                        plat, name,
                        json.dumps(caps, ensure_ascii=False),
                        webhook_url or '', next_secret,
                        json.dumps(meta, ensure_ascii=False),
                        when, when, cid,
                    ),
                )
            if cid == 'wechat':
                self.db.execute("DELETE FROM meta WHERE key='im_wechat_connector_deleted'")
            return self._im_connector_row(
                self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            )

    def get_im_connector(self, connector_id, *, required=True):
        cid = string(connector_id, 'connector_id', 48).lower()
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            if row is None:
                if required:
                    raise KeyError(f'IM 连接器 {cid} 不存在')
                return None
            return self._im_connector_row(row)

    def list_im_connectors(self):
        with self.read_connection() as conn:
            rows = conn.execute(
                'SELECT * FROM im_connectors ORDER BY CASE WHEN connector_id="wechat" THEN 0 ELSE 1 END, created_at ASC'
            ).fetchall()
            return [self._im_connector_row(r) for r in rows]

    def delete_im_connector(self, connector_id):
        cid = string(connector_id, 'connector_id', 48).lower()
        with self.transaction():
            cur = self.db.execute('DELETE FROM im_connectors WHERE connector_id=?', (cid,))
            if cur.rowcount == 0:
                raise KeyError(f'IM 连接器 {cid} 不存在')
            row = self.db.execute("SELECT value FROM meta WHERE key='im_primary_connector'").fetchone()
            if row and row['value'] == cid:
                self.db.execute("DELETE FROM meta WHERE key='im_primary_connector'")
            if cid == 'wechat':
                self.db.execute("INSERT OR REPLACE INTO meta VALUES ('im_wechat_connector_deleted', '1')")

    def bind_im_connector_sender(self, connector_id, sender_id, *, touch_message=True):
        cid = string(connector_id, 'connector_id', 48).lower()
        sender = string(sender_id, 'sender_id', 200)
        when = now_iso()
        with self.transaction():
            row = self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            if row is None:
                raise KeyError(f'IM 连接器 {cid} 不存在')
            if row['bound_sender_id'] and row['bound_sender_id'] != sender:
                raise PermissionError(f'IM 连接器 {cid} 已绑定其他主人身份')
            if touch_message:
                self.db.execute(
                    '''UPDATE im_connectors
                       SET bound_sender_id=?, updated_at=?, last_seen_at=?, last_message_at=?
                       WHERE connector_id=?''',
                    (sender, when, when, when, cid),
                )
            else:
                self.db.execute(
                    '''UPDATE im_connectors
                       SET bound_sender_id=?, updated_at=?, last_seen_at=?
                       WHERE connector_id=?''',
                    (sender, when, when, cid),
                )
            if cid == 'wechat':
                self.db.execute("DELETE FROM meta WHERE key='im_wechat_connector_deleted'")
            return self._im_connector_row(
                self.db.execute('SELECT * FROM im_connectors WHERE connector_id=?', (cid,)).fetchone()
            )

    def sync_legacy_wechat_connector(self, sender_id=None):
        """Explicit write-path reconciliation of legacy meta.wechat_sender into im_connectors."""
        with self.transaction():
            if sender_id is None:
                deleted = self.db.execute("SELECT value FROM meta WHERE key='im_wechat_connector_deleted'").fetchone()
                if deleted and deleted['value'] == '1':
                    return None
                row = self.db.execute("SELECT value FROM meta WHERE key='wechat_sender'").fetchone()
                sender = (row['value'] or '').strip() if row else ''
            else:
                sender = string(sender_id, 'sender_id', 200)
                self.db.execute("DELETE FROM meta WHERE key='im_wechat_connector_deleted'")
            if not sender:
                return None
            existing = self.db.execute("SELECT * FROM im_connectors WHERE connector_id='wechat'").fetchone()
            if existing is None:
                self.register_im_connector(
                    'wechat',
                    platform='wechat',
                    display_name='WeChat',
                    capabilities=['text', 'voice', 'image', 'video', 'file', 'push_outbox'],
                )
                return self.bind_im_connector_sender('wechat', sender, touch_message=False)
            if not existing['bound_sender_id']:
                return self.bind_im_connector_sender('wechat', sender, touch_message=False)
            return self._im_connector_row(existing)

    def im_primary_connector(self):
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='im_primary_connector'").fetchone()
            return row['value'] if row else ''

    def set_im_primary_connector(self, connector_id):
        val = '' if not connector_id else string(connector_id, 'connector_id', 48).lower()
        with self.transaction():
            if not val:
                self.db.execute("DELETE FROM meta WHERE key='im_primary_connector'")
            else:
                self.db.execute(
                    "INSERT INTO meta VALUES ('im_primary_connector',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (val,),
                )
        return val
