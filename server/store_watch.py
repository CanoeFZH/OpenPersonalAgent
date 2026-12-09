"""Domain repository: WatchRepository."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

from . import memory as personal
from . import proactive_commands
from . import proactive_policy
from . import store_delivery_fsm as delivery_fsm
from . import watch_commands
from . import watch_presets
from . import watch_radar
from . import web_access
from .store_base import (
    KINDS,
    LOCAL_ZONE,
    ROUTINE_KINDS,
    ROUTINE_SCHEDULES,
    STATUSES,
    TURN_MODALITIES,
    UNSET,
    _FOLLOWUP_ANCHOR,
    _STUCK_TASK,
    _STUCK_TASK_AGE,
    _blocking_followup_sql,
    clean_optional_string,
    compute_next_routine_run,
    current_now_iso,
    current_now_iso as now_iso,
    iso,
    string,
    strings,
    uid,
)


class WatchRepository:
    def _reconcile_watch_lifecycle(self):
        """Repair mismatched Round 1 records using committed receipts and L1 surfacing evidence."""
        self.db.execute(
            """UPDATE proactive_actions SET status='invalidated'
               WHERE kind='watch_alert' AND status IN ('pending_delivery','ready') AND id IN
                 (SELECT action_id FROM proactive_deliveries WHERE status='cancelled'
                    AND error IN ('topic_muted','watch_topic_muted','watch_topic_removed'))"""
        )
        self.db.execute(
            """UPDATE watch_events SET status='delivered', editorial_decision='surface_reconciled'
               WHERE (status IN ('hold_l0','queued_l2') OR (status='drop' AND editorial_decision='topic_removed'))
                 AND action_id IN (
                    SELECT a.id FROM proactive_actions a LEFT JOIN proactive_deliveries d ON d.action_id=a.id
                    WHERE a.kind='watch_alert' AND
                       (d.status='sent' OR ((d.id IS NULL OR d.status='cancelled')
                        AND (a.status='consumed' OR (a.tier='L1' AND a.surfaced_at IS NOT NULL)))))"""
        )
        self.db.execute(
            """UPDATE watch_events SET status='hold_l0', editorial_decision='delivery_reconciled'
               WHERE status='queued_l2' AND action_id IN
                   (SELECT action_id FROM proactive_deliveries WHERE status IN ('cancelled','failed','blocked','uncertain'))"""
        )

    def _seed_default_watch_topics(self):
        """Idempotently seed the 9 default Watch Radar presets (pure local DB; respects tombstones/mutes)."""
        row = self.db.execute("SELECT value FROM meta WHERE key='watch_seed_version'").fetchone()
        cur_ver = int(row['value']) if row and str(row['value']).isdigit() else 0
        if cur_ver >= watch_presets.WATCH_SEED_VERSION:
            return
        when = now_iso()
        for preset in watch_presets.DEFAULT_WATCH_PRESETS:
            existing = self.db.execute(
                'SELECT topic_key, status FROM watch_topics WHERE topic_key=?', (preset['topic_key'],)
            ).fetchone()
            if existing is None:
                self.db.execute(
                    """INSERT INTO watch_topics(
                         topic_key, display_name, kind, auth_origin, aliases_json,
                         status, revision, created_at, updated_at
                       ) VALUES (?,?,?,?,?,'active',1,?,?)""",
                    (
                        preset['topic_key'], preset['display_name'], preset['kind'], 'preset',
                        json.dumps(list(preset['aliases']), ensure_ascii=False), when, when,
                    ),
                )
            if existing is None or existing['status'] == 'active':
                for src in preset['sources']:
                    self.db.execute(
                        """INSERT OR IGNORE INTO watch_sources(
                             id, topic_key, adapter, url, query, tier, expected_owner,
                             revision, created_at, updated_at
                           ) VALUES (?,?,?,?,?,?,?,1,?,?)""",
                        (
                            'wsrc-' + uid()[:12], preset['topic_key'], src['adapter'],
                            src.get('url') or '', src.get('query') or '', int(src.get('tier', 2)),
                            src.get('expected_owner') or '', when, when,
                        ),
                    )
        self.db.execute(
            "INSERT OR REPLACE INTO meta VALUES ('watch_seed_version', ?)",
            (str(watch_presets.WATCH_SEED_VERSION),),
        )

    def _watch_topic_row(self, row, now_sh=None):
        d = dict(row)
        try:
            d['aliases'] = json.loads(d.pop('aliases_json') or '[]')
        except ValueError:
            d['aliases'] = []
        ref = proactive_policy.to_shanghai(now_sh) if now_sh is not None else proactive_policy.to_shanghai(None)
        d['muted'] = bool(d.get('muted_until') and ref < proactive_policy.to_shanghai(d['muted_until']))
        return d

    def get_watch_topic(self, topic_key, *, now=None):
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM watch_topics WHERE topic_key=?', (topic_key,)).fetchone()
            return self._watch_topic_row(row, now) if row is not None else None

    def find_watch_topic(self, query, *, include_removed=False, now=None):
        raw = str(query or '').strip()
        if not raw:
            return None
        if re.match(r'^https?://', raw, re.I):
            key = watch_presets.resolve_watch_spec(raw)['topic_key']
            topic = self.get_watch_topic(key, now=now)
            return topic if topic and (include_removed or topic['status'] == 'active') else None

        low = raw.casefold()
        preset = watch_presets.lookup_preset(raw)
        with self.read_connection() as conn:
            sql = 'SELECT * FROM watch_topics' if include_removed else "SELECT * FROM watch_topics WHERE status='active'"
            topics = [self._watch_topic_row(r, now) for r in conn.execute(sql)]
        matches = [t for t in topics if low == t['topic_key'].casefold()]
        if not matches:
            matches = [t for t in topics if low == t['display_name'].casefold()]
        if not matches:
            matches = [t for t in topics if (preset and t['topic_key'] == preset['topic_key'])
                       or any(low == str(alias).casefold() for alias in t['aliases'])]
        if not matches:
            matches = [t for t in topics if low in t['display_name'].casefold() or low in t['topic_key'].casefold()]
        if len(matches) > 1:
            raise ValueError('匹配到多个盯盘话题，请使用完整名称、链接或话题标识。')
        return matches[0] if matches else None

    def list_watch_topics(self, *, include_removed=False, now=None):
        now_sh = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            sql = 'SELECT * FROM watch_topics ORDER BY created_at ASC, topic_key ASC' if include_removed else "SELECT * FROM watch_topics WHERE status='active' ORDER BY created_at ASC, topic_key ASC"
            rows = conn.execute(sql).fetchall()
            out = []
            for r in rows:
                t = self._watch_topic_row(r, now_sh)
                s_rows = conn.execute(
                    'SELECT baselined_at, last_status, last_attempt_at, last_success_at, last_item_count, adapter, tier, url, query, id, last_error, next_due_at FROM watch_sources WHERE topic_key=?',
                    (t['topic_key'],),
                ).fetchall()
                t['sources'] = [dict(sr) for sr in s_rows]
                t['source_count'] = len(s_rows)
                t['baselined_sources'] = sum(1 for sr in s_rows if sr['baselined_at'])
                out.append(t)
            return out

    def add_watch_topic(self, raw_target, *, auth_origin='explicit', now_iso=None):
        spec = watch_presets.resolve_watch_spec(raw_target)
        when = now_iso or current_now_iso()
        with self.transaction():
            existing = self.db.execute('SELECT * FROM watch_topics WHERE topic_key=?', (spec['topic_key'],)).fetchone()
            created = False
            reactivated = False
            if existing is None:
                created = True
                self.db.execute(
                    """INSERT INTO watch_topics(
                         topic_key, display_name, kind, auth_origin, aliases_json,
                         status, revision, created_at, updated_at
                       ) VALUES (?,?,?,?,?,'active',1,?,?)""",
                    (
                        spec['topic_key'], spec['display_name'], spec['kind'], auth_origin,
                        json.dumps(spec['aliases'], ensure_ascii=False), when, when,
                    ),
                )
                new_rev = 1
            elif existing['status'] == 'removed':
                reactivated = True
                new_rev = int(existing['revision'] or 1) + 1
                self.db.execute(
                    """UPDATE watch_topics SET status='active', display_name=?, kind=?, auth_origin=?,
                       aliases_json=?, muted_until=NULL, revision=?, updated_at=? WHERE topic_key=?""",
                    (
                        spec['display_name'], spec['kind'], auth_origin,
                        json.dumps(spec['aliases'], ensure_ascii=False), new_rev, when, spec['topic_key'],
                    ),
                )
                self.db.execute('UPDATE proactive_threads SET muted_until=NULL, updated_at=? WHERE topic_key=?',
                                (when, spec['topic_key']))
                self.db.execute(
                    """UPDATE watch_sources SET baselined_at=NULL, etag='', last_modified='',
                       last_status='pending', last_error='', consecutive_failures=0, next_due_at=NULL,
                       revision=?, updated_at=? WHERE topic_key=?""",
                    (new_rev, when, spec['topic_key']),
                )
            else:
                new_rev = int(existing['revision'] or 1)
                if auth_origin == 'explicit' and existing['auth_origin'] != 'explicit':
                    self.db.execute(
                        'UPDATE watch_topics SET auth_origin=?, updated_at=? WHERE topic_key=?',
                        ('explicit', when, spec['topic_key']),
                    )
            for src in spec['sources']:
                self.db.execute(
                    """INSERT OR IGNORE INTO watch_sources(
                         id, topic_key, adapter, url, query, tier, expected_owner,
                         revision, created_at, updated_at
                       ) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (
                        'wsrc-' + uid()[:12], spec['topic_key'], src['adapter'],
                        src.get('url') or '', src.get('query') or '', int(src.get('tier', 2)),
                        src.get('expected_owner') or '', new_rev, when, when,
                    ),
                )
            topic = self.get_watch_topic(spec['topic_key'], now=when)
            topic['source_count'] = int(
                self.db.execute('SELECT COUNT(*) FROM watch_sources WHERE topic_key=?', (spec['topic_key'],)).fetchone()[0]
            )
            return {'topic': topic, 'created': created, 'reactivated': reactivated}

    def remove_watch_topic(self, query, *, now_iso=None):
        when = now_iso or current_now_iso()
        with self.transaction():
            found = self.find_watch_topic(query, include_removed=False, now=when)
            if found is None:
                raise KeyError(f'未找到活跃盯盘话题「{query}」')
            tkey = found['topic_key']
            new_rev = int(found['revision'] or 1) + 1
            self.db.execute(
                "UPDATE watch_topics SET status='removed', revision=?, updated_at=? WHERE topic_key=?",
                (new_rev, when, tkey),
            )
            self.db.execute(
                'UPDATE watch_sources SET revision=?, updated_at=? WHERE topic_key=?',
                (new_rev, when, tkey),
            )
            self._invalidate_watch_topic_actions(tkey, when, 'watch_topic_removed')
            self.db.execute(
                """UPDATE watch_events SET status='drop', editorial_decision='topic_removed', updated_at=?
                   WHERE primary_topic_key=? AND status IN ('candidate','hold_l0')""", (when, tkey),
            )
            return {'removed': tkey, 'display_name': found['display_name']}

    def mute_watch_topic(self, query, *, days=7, now=None):
        now_dt = proactive_policy.to_shanghai(now).astimezone(timezone.utc)
        now_str = now_dt.isoformat(timespec='seconds')
        until_str = (now_dt + timedelta(days=max(1, int(days)))).isoformat(timespec='seconds')
        with self.transaction():
            found = self.find_watch_topic(query, include_removed=False, now=now_dt)
            if found is None:
                raise KeyError(f'未找到活跃盯盘话题「{query}」')
            tkey = found['topic_key']
            self.db.execute(
                'UPDATE watch_topics SET muted_until=?, updated_at=? WHERE topic_key=?',
                (until_str, now_str, tkey),
            )
            self._mute_proactive_key(tkey, found['display_name'], until_str, now_str)
            return {'topic_key': tkey, 'display_name': found['display_name'], 'muted_until': until_str}

    def unmute_watch_topic(self, query, *, now_iso=None):
        when = now_iso or current_now_iso()
        with self.transaction():
            found = self.find_watch_topic(query, include_removed=False, now=when)
            if found is None:
                raise KeyError(f'未找到活跃盯盘话题「{query}」')
            tkey = found['topic_key']
            self.db.execute('UPDATE watch_topics SET muted_until=NULL, updated_at=? WHERE topic_key=?', (when, tkey))
            self.db.execute('UPDATE proactive_threads SET muted_until=NULL, updated_at=? WHERE topic_key=?', (when, tkey))
            return {'topic_key': tkey, 'display_name': found['display_name']}

    def is_watch_topic_deliverable(self, topic_key, *, now=None, cooldown_multiplier=1.0):
        now_sh = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            trow = conn.execute('SELECT status, muted_until FROM watch_topics WHERE topic_key=?', (topic_key,)).fetchone()
            if trow is None or trow['status'] != 'active':
                return False
            if trow['muted_until'] and now_sh < proactive_policy.to_shanghai(trow['muted_until']):
                return False
            tstate = self.get_proactive_thread(topic_key)
            if tstate and tstate.get('muted_until') and now_sh < proactive_policy.to_shanghai(tstate['muted_until']):
                return False
            if tstate and tstate.get('last_surfaced_at'):
                elapsed = (now_sh - proactive_policy.to_shanghai(tstate['last_surfaced_at'])).total_seconds()
                if elapsed < proactive_policy.topic_cooldown_seconds(tstate, multiplier=cooldown_multiplier):
                    return False
            return True

    def get_watch_source(self, source_id):
        with self.read_connection() as conn:
            row = conn.execute(
                """SELECT s.*, t.display_name, t.kind AS topic_kind, t.status AS topic_status
                   FROM watch_sources s JOIN watch_topics t ON t.topic_key = s.topic_key
                   WHERE s.id=?""",
                (source_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def select_due_watch_sources(self, *, now=None, only_unbaselined=False, topic_key=None, limit=8, ignore_due=False):
        now_sh = proactive_policy.to_shanghai(now)
        now_utc = now_sh.astimezone(timezone.utc).isoformat(timespec='seconds')
        with self.read_connection() as conn:
            conds = ["t.status='active'"]
            params = []
            if topic_key:
                conds.append('s.topic_key=?')
                params.append(topic_key)
            if only_unbaselined:
                conds.append('s.baselined_at IS NULL')
            else:
                conds.append('(t.muted_until IS NULL OR NOT proactive_after(t.muted_until, ?))')
                params.append(now_utc)
                if not ignore_due:
                    conds.append('(s.next_due_at IS NULL OR NOT proactive_after(s.next_due_at, ?))')
                    params.append(now_utc)
            sql = (
                """SELECT s.*, t.display_name, t.kind AS topic_kind, t.status AS topic_status, t.muted_until
                   FROM watch_sources s JOIN watch_topics t ON t.topic_key = s.topic_key
                   WHERE """
                + ' AND '.join(conds)
                + " ORDER BY (s.baselined_at IS NOT NULL) ASC, COALESCE(s.last_attempt_at, '') ASC, s.tier ASC LIMIT ?"
            )
            params.append(max(1, min(int(limit), 40 if only_unbaselined else 30)))
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [dict(r) for r in rows]

    def update_watch_source_after_fetch(self, source_id, *, status, now=None, etag='', last_modified='',
                                        item_count=0, error='', mark_baselined=False):
        now_dt = proactive_policy.to_shanghai(now).astimezone(timezone.utc)
        now_str = now_dt.isoformat(timespec='seconds')
        with self.transaction():
            row = self.db.execute('SELECT * FROM watch_sources WHERE id=?', (source_id,)).fetchone()
            if row is None:
                return
            if status in ('ok', 'not_modified'):
                next_due = (now_dt + timedelta(hours=3)).isoformat(timespec='seconds')
                base_at = row['baselined_at'] or (now_str if mark_baselined else None)
                self.db.execute(
                    """UPDATE watch_sources
                       SET etag=?, last_modified=?, baselined_at=?, last_attempt_at=?, last_success_at=?,
                           last_status=?, last_error='', last_item_count=?, consecutive_failures=0,
                           next_due_at=?, updated_at=?
                       WHERE id=?""",
                    (
                        etag or (row['etag'] if status == 'not_modified' else ''),
                        last_modified or (row['last_modified'] if status == 'not_modified' else ''),
                        base_at, now_str, now_str, status, int(item_count), next_due, now_str, source_id,
                    ),
                )
            else:
                fails = int(row['consecutive_failures'] or 0) + 1
                backoff_min = min(360, 15 * (2 ** min(fails - 1, 5)))
                next_due = (now_dt + timedelta(minutes=backoff_min)).isoformat(timespec='seconds')
                self.db.execute(
                    """UPDATE watch_sources
                       SET last_attempt_at=?, last_status='error', last_error=?,
                           consecutive_failures=?, next_due_at=?, updated_at=?
                       WHERE id=?""",
                    (now_str, str(error or 'error')[:200], fails, next_due, now_str, source_id),
                )

    def record_watch_source_items_and_events(self, *, source, items, now_dt, effective_tier, is_baseline=False):
        """Idempotently persist fetched source items and cluster into watch_events."""
        now_sh = proactive_policy.to_shanghai(now_dt)
        now_str = now_sh.astimezone(timezone.utc).isoformat(timespec='seconds')
        created_or_updated = []
        tkey = source['topic_key']
        entity_name = source.get('display_name') or tkey
        topic_kind = source.get('topic_kind') or 'general_topic'

        with self.transaction():
            for raw in items[:25]:
                raw_url = str(raw.get('url') or '').strip()
                try:
                    web_access.validate_public_url(raw_url, reject_secret_query=True)
                except web_access.WebError:
                    continue
                # Preserve the complete evidence link, including release-specific fragments.
                url = raw_url
                ext_id = str(raw.get('external_id') or url).strip()
                if len(ext_id) > 240:
                    ext_id = 'sha256:' + hashlib.sha256(ext_id.encode('utf-8')).hexdigest()
                title = watch_radar._clean_text(raw.get('title') or '', 240)
                if not title:
                    continue
                summary = watch_radar._clean_text(raw.get('summary') or '', 500)
                pub_at = str(raw.get('published_at') or '').strip()[:40]
                if int(effective_tier) == 2 and source['adapter'] != 'news_rss':
                    # Multiple bylines on a single subscribed feed are one publisher.
                    publisher = watch_radar._normalize_publisher('', source.get('url') or url)
                else:
                    publisher = watch_radar._normalize_publisher(raw.get('author') or '', url)

                exists_item = self.db.execute(
                    'SELECT id FROM watch_source_items WHERE source_id=? AND external_id=?',
                    (source['id'], ext_id),
                ).fetchone()
                if exists_item is not None:
                    continue

                ev_key, ev_kind, ver_tok = watch_radar.build_event_cluster_key(
                    tkey, title, summary, published_at=pub_at, topic_kind=topic_kind,
                )
                self.db.execute(
                    """INSERT INTO watch_source_items(
                         id, source_id, external_id, canonical_url, event_key,
                         title, summary, published_at, publisher, first_seen_at
                       ) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    ('wsi-' + uid()[:12], source['id'], ext_id, url, ev_key, title, summary, pub_at, publisher, now_str),
                )

                ev_row = self.db.execute('SELECT * FROM watch_events WHERE event_key=?', (ev_key,)).fetchone()
                ev_entry = {
                    'title': title, 'url': url, 'publisher': publisher,
                    'tier': int(effective_tier), 'published_at': pub_at,
                }
                if ev_row is not None:
                    try:
                        evidence = json.loads(ev_row['evidence_json'] or '[]')
                    except ValueError:
                        evidence = []
                    try:
                        pubs = json.loads(ev_row['publishers_json'] or '[]')
                    except ValueError:
                        pubs = []
                    if not any(e.get('url') == url for e in evidence if isinstance(e, dict)):
                        evidence.append(ev_entry)
                        if publisher not in pubs:
                            pubs.append(publisher)
                    best_tier = min(int(ev_row['tier']), int(effective_tier))
                    new_score = max(
                        int(ev_row['materiality_score']),
                        watch_radar.compute_watch_materiality(
                            tier=best_tier, event_kind=ev_row['event_kind'], title=ev_row['title'],
                            summary=ev_row['summary'] or summary, published_at=ev_row['published_at'] or pub_at,
                            now_dt=now_sh, publisher_count=len(pubs), version_token=ev_row['version_key'],
                            is_official_verified=(best_tier == 1),
                        ),
                    )
                    new_status = ev_row['status']
                    if not is_baseline and not ev_row['action_id'] and ev_row['status'] in ('drop', 'hold_l0') and new_score >= 60 and new_score > int(ev_row['materiality_score']):
                        new_status = 'candidate'
                    self.db.execute(
                        """UPDATE watch_events
                           SET evidence_json=?, publishers_json=?, tier=?, materiality_score=?, status=?, updated_at=?
                           WHERE id=?""",
                        (
                            json.dumps(evidence[:8], ensure_ascii=False),
                            json.dumps(pubs[:12], ensure_ascii=False),
                            best_tier, int(new_score), new_status, now_str, ev_row['id'],
                        ),
                    )
                    if not is_baseline and new_status == 'candidate':
                        created_or_updated.append(self._watch_event_row(
                            self.db.execute('SELECT * FROM watch_events WHERE id=?', (ev_row['id'],)).fetchone()
                        ))
                else:
                    pubs = [publisher]
                    score = watch_radar.compute_watch_materiality(
                        tier=int(effective_tier), event_kind=ev_kind, title=title, summary=summary,
                        published_at=pub_at, now_dt=now_sh, publisher_count=1, version_token=ver_tok,
                        is_official_verified=(int(effective_tier) == 1),
                    )
                    if is_baseline:
                        init_st = 'baseline'
                    elif score < 35:
                        init_st = 'drop'
                    else:
                        init_st = 'candidate'
                    ev_id = 'wev-' + uid()[:12]
                    self.db.execute(
                        """INSERT INTO watch_events(
                             id, event_key, primary_topic_key, entity_name, event_kind, version_key,
                             title, summary, evidence_json, tier, materiality_score, publishers_json,
                             status, editorial_decision, action_id, published_at, first_seen_at, updated_at
                           ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'','',?,?,?)""",
                        (
                            ev_id, ev_key, tkey, entity_name, ev_kind, ver_tok, title, summary,
                            json.dumps([ev_entry], ensure_ascii=False), int(effective_tier), int(score),
                            json.dumps(pubs, ensure_ascii=False), init_st, pub_at, now_str, now_str,
                        ),
                    )
                    if not is_baseline and init_st == 'candidate':
                        created_or_updated.append(self._watch_event_row(
                            self.db.execute('SELECT * FROM watch_events WHERE id=?', (ev_id,)).fetchone()
                        ))
        return created_or_updated

    def _watch_event_row(self, row):
        d = dict(row)
        try:
            d['evidence'] = json.loads(d.pop('evidence_json') or '[]')
        except ValueError:
            d['evidence'] = []
        try:
            d['publishers'] = json.loads(d.pop('publishers_json') or '[]')
        except ValueError:
            d['publishers'] = []
        return d

    def list_watch_pending_candidates(self, *, now, topic_key=None, limit=8):
        """Recover fresh committed candidates after a lease expires before editorial commit."""
        stamp = proactive_policy.to_shanghai(now)
        cutoff = stamp - timedelta(days=watch_radar.FRESH_EVENT_MAX_AGE_DAYS)
        with self.read_connection() as conn:
            rows = conn.execute(
                """SELECT e.* FROM watch_events e JOIN watch_topics t ON t.topic_key=e.primary_topic_key
                   WHERE e.status='candidate' AND t.status='active'
                     AND (t.muted_until IS NULL OR NOT proactive_after(t.muted_until, :now))
                     AND (:topic IS NULL OR e.primary_topic_key=:topic)
                     AND julianday(e.first_seen_at) BETWEEN julianday(:cutoff) AND julianday(:now)
                     AND julianday(COALESCE(NULLIF(e.published_at,''), e.first_seen_at))
                         BETWEEN julianday(:cutoff) AND julianday(:now)
                   ORDER BY e.materiality_score DESC, e.id LIMIT :limit""",
                {'topic': topic_key, 'now': stamp.isoformat(), 'cutoff': cutoff.isoformat(),
                 'limit': max(0, min(int(limit), 30))},
            ).fetchall()
            return [self._watch_event_row(row) for row in rows]

    def get_watch_event(self, event_id):
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM watch_events WHERE id=?', (event_id,)).fetchone()
            return self._watch_event_row(row) if row else None

    def update_watch_event_status(self, event_id, status, *, editorial_decision='', action_id='', now_iso=None):
        when = now_iso or current_now_iso()
        with self.transaction():
            if action_id:
                self.db.execute(
                    'UPDATE watch_events SET status=?, editorial_decision=?, action_id=?, updated_at=? WHERE id=?',
                    (status, editorial_decision[:64], action_id, when, event_id),
                )
            else:
                self.db.execute(
                    'UPDATE watch_events SET status=?, editorial_decision=?, updated_at=? WHERE id=?',
                    (status, editorial_decision[:64], when, event_id),
                )

    def record_watch_action_members(self, action_id, pairs):
        with self.transaction():
            for tkey, ev_id in pairs:
                self.db.execute(
                    'INSERT OR IGNORE INTO proactive_action_members(action_id, topic_key, event_id) VALUES (?,?,?)',
                    (action_id, tkey, ev_id or ''),
                )

    def list_watch_digest_events(self, *, topic_query='', limit=10):
        """Read-only list of recent qualified unsurfaced events (excludes baseline, drop, delivered)."""
        with self.read_connection() as conn:
            target_tkey = None
            if topic_query and str(topic_query).strip():
                found = self.find_watch_topic(topic_query, include_removed=False)
                if found is None:
                    return []
                target_tkey = found['topic_key']
            if target_tkey:
                rows = conn.execute(
                    """SELECT e.* FROM watch_events e
                       JOIN watch_topics t ON t.topic_key = e.primary_topic_key
                       WHERE t.status='active' AND e.primary_topic_key=?
                         AND e.status IN ('hold_l0', 'candidate', 'queued_l2')
                       ORDER BY e.first_seen_at DESC, e.materiality_score DESC LIMIT ?""",
                    (target_tkey, max(1, min(int(limit), 20))),
                ).fetchall()
            else:
                rows = conn.execute(
                    """SELECT e.* FROM watch_events e
                       JOIN watch_topics t ON t.topic_key = e.primary_topic_key
                       WHERE t.status='active'
                         AND e.status IN ('hold_l0', 'candidate', 'queued_l2')
                       ORDER BY e.first_seen_at DESC, e.materiality_score DESC LIMIT ?""",
                    (max(1, min(int(limit), 20)),),
                ).fetchall()
            return [self._watch_event_row(r) for r in rows]

    def lookup_watch_chat_excerpts(self, text, *, now=None, limit=2, skip_if_contended=True):
        """Backend-rendered L0 Watch excerpts matched by topic/alias (NEVER injected into tool-capable LLM prompts!)."""
        raw = str(text or '').strip()
        if not raw or raw.startswith('/'):
            return []
        with self.read_connection(blocking=not skip_if_contended) as conn:
            if conn is None:
                return []
            if self.proactive_config()['level'] == 'off':
                return []
            now_sh = proactive_policy.to_shanghai(now)
            cutoff = (now_sh - timedelta(days=7)).astimezone(timezone.utc).isoformat(timespec='seconds')
            low = raw.casefold()
            t_rows = conn.execute("SELECT * FROM watch_topics WHERE status='active'").fetchall()
            matched_keys = []
            for r in t_rows:
                t = self._watch_topic_row(r, now_sh)
                if t['muted']:
                    continue
                terms = [t['display_name'], *t['aliases']]
                for term in terms:
                    tl = str(term or '').strip().casefold()
                    if len(tl) < 2:
                        continue
                    if re.search(r'[a-z0-9]', tl) and not re.search(r'[\u3400-\u9fff]', tl):
                        if re.search(r'(?<![A-Za-z0-9])' + re.escape(tl) + r'(?![A-Za-z0-9])', low):
                            matched_keys.append(t['topic_key'])
                            break
                    elif tl in low:
                        matched_keys.append(t['topic_key'])
                        break
            if not matched_keys:
                return []
            placeholders = ','.join('?' for _ in matched_keys)
            rows = conn.execute(
                f"""SELECT * FROM watch_events
                    WHERE primary_topic_key IN ({placeholders})
                      AND status IN ('hold_l0', 'delivered')
                      AND materiality_score >= 55
                      AND first_seen_at >= ?
                    ORDER BY first_seen_at DESC, materiality_score DESC LIMIT ?""",
                (*matched_keys, cutoff, max(1, min(int(limit), 3))),
            ).fetchall()
            return [self._watch_event_row(r) for r in rows]

    def watch_state(self, *, now=None, editorial_available=False):
        now_sh = proactive_policy.to_shanghai(now)
        with self.read_connection() as conn:
            topics = self.list_watch_topics(include_removed=False, now=now_sh)
            total_sources = sum(t['source_count'] for t in topics)
            baselined_sources = sum(t['baselined_sources'] for t in topics)
            ev_rows = conn.execute(
                """SELECT * FROM watch_events
                   WHERE status <> 'baseline'
                   ORDER BY first_seen_at DESC LIMIT 12"""
            ).fetchall()
            recent_events = [self._watch_event_row(r) for r in ev_rows]
            base_count = conn.execute("SELECT COUNT(*) FROM watch_events WHERE status='baseline'").fetchone()[0]
            last_run = self.latest_proactive_run(trigger_prefix='watch:')
            cfg = self.proactive_config()
            quota = self.proactive_quota_state(now_sh)
        return {
            'config': cfg,
            'quota': quota,
            'editorial_available': bool(editorial_available),
            'summary': {
                'active_topics': len(topics),
                'total_sources': total_sources,
                'baselined_sources': baselined_sources,
                'baseline_events': int(base_count),
            },
            'last_run': {
                'trigger': last_run['trigger'],
                'status': last_run['status'],
                'reason': last_run['reason'],
                'completed_at': last_run['completed_at'],
            } if last_run else None,
            'topics': topics,
            'recent_events': recent_events,
        }
