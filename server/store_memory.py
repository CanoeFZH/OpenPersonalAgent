"""Domain repository: MemoryRepository."""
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


class ExternalMemoryDuplicate(ValueError):
    """Let an MCP retry roll back its synthetic source and return an empty duplicate receipt."""


_LEGACY_PUBLIC_CITY = '|'.join(re.escape(c) for c in proactive_policy.PUBLIC_CITIES if not c.isascii())
# Require the *whole* legacy value to describe the owner's residence. A quote
# or a narrative such as “我住在南京的朋友喜欢登山” is a different fact.
_LEGACY_OWNER_RESIDENCE = re.compile(
    r'我(?:目前|现在|长期|平时|已经|刚刚?|最近|上个?月|今年|去年)?'
    r'(?:(?:住在|常住在?|定居在?|搬到|搬去)(?:[\u3400-\u9fff]{2,4}|[\u3400-\u9fff]{2,9}[市省区县州旗]|[A-Za-z]{2,16})'
    rf'|住(?:{_LEGACY_PUBLIC_CITY})(?:市)?(?:[\u3400-\u9fff]{{1,6}}[区县市])?)(?:定居|生活|常住)?了?'
)


class MemoryRepository:
    def _migrate_memory(self):
        from . import store_migrations
        store_migrations._migrate_v2_memory_schema(self.db, self.owner)

    def memory_context_version(self):
        with self.read_connection() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key='memory_context_version'").fetchone()
            try:
                return int(row['value']) if row else 0
            except (TypeError, ValueError):
                return 0

    def _bump_memory_context_version(self):
        row = self.db.execute("SELECT value FROM meta WHERE key='memory_context_version'").fetchone()
        cur = int(row['value']) if row and str(row['value']).isdigit() else 0
        self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_context_version', ?)", (str(cur + 1),))

    @staticmethod
    def _memory_row(row):
        if row is None:
            return None
        d = dict(row)
        d.pop('source_order', None)
        raw_tags = d.get('tags')
        if isinstance(raw_tags, str):
            try:
                parsed = json.loads(raw_tags)
                d['tags'] = parsed if isinstance(parsed, list) else []
            except ValueError:
                d['tags'] = []
        elif not isinstance(raw_tags, list):
            d['tags'] = []
        try:
            d['importance'] = int(d.get('importance') if d.get('importance') is not None else 3)
        except (TypeError, ValueError):
            d['importance'] = 3
        try:
            d['access_count'] = int(d.get('access_count') if d.get('access_count') is not None else 0)
        except (TypeError, ValueError):
            d['access_count'] = 0
        d['last_accessed_at'] = str(d.get('last_accessed_at') or '')
        return d

    def memory_enabled(self):
        with self.read_connection() as conn:
            return self._memory_enabled(conn)

    @staticmethod
    def _memory_enabled(conn):
        row = conn.execute("SELECT value FROM meta WHERE key='memory_enabled'").fetchone()
        return not row or row[0] == '1'

    def _reset_conversation_context(self):
        # Prior replies can paraphrase an old fact. Keep chat history for the owner,
        # but start model context fresh when a fact changes or personalization pauses.
        self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_context_floor', (SELECT COALESCE(MAX(rowid),0) FROM messages))")
        self._bump_memory_context_version()

    def set_memory_enabled(self, enabled):
        if type(enabled) is not bool:
            raise ValueError('记忆开关必须为布尔值')
        with self.transaction():
            if self.memory_enabled() != enabled:
                self._reset_conversation_context()
                if not enabled:
                    self._invalidate_proactive_on_memory_change('memory_paused')
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_enabled', ?)", ('1' if enabled else '0',))
        return enabled

    def _exclude_past(self, slot):
        self.db.execute("""INSERT OR REPLACE INTO memory_exclusions VALUES
            (?,(SELECT COALESCE(MAX(rowid),0) FROM messages))""", (slot,))

    @staticmethod
    def _next_memory_revision(previous):
        """Keep updated_at distinct across edits even with a seconds-resolution clock."""
        stamp = now_iso()
        if previous:
            try:
                before = proactive_policy.to_shanghai(previous)
            except (TypeError, ValueError, OverflowError):
                return stamp
            if proactive_policy.to_shanghai(stamp) <= before:
                return (before + timedelta(microseconds=1)).astimezone(timezone.utc).isoformat()
        return stamp

    def _record_memory_version(self, row, valid_until, reason='superseded'):
        self.db.execute(
            """INSERT INTO memory_versions(id,memory_id,slot,topic,text,source_message_id,valid_from,valid_until,reason)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (
                uid(),
                row['id'],
                row['slot'],
                row['topic'],
                row['text'],
                row['source_message_id'] or '',
                row['updated_at'] or row['created_at'] or valid_until,
                valid_until,
                reason,
            ),
        )

    def add_memory(self, source_message_id, text, kind='explicit', topic=None, historical=False):
        text = string(text, 'memory', 2000)
        if personal.contains_secret(text):
            return None
        fact = personal.make_fact(text, topic or 'other')
        with self.transaction():
            self._source(source_message_id)
            if not self.memory_enabled():
                return None
            # Old turns must never resurrect a superseded or forgotten preference.
            if historical and self.db.execute("""SELECT 1 FROM memory_exclusions e, messages m
                WHERE e.slot=? AND m.id=? AND m.rowid<=e.through_rowid""",
                (fact.slot, source_message_id)).fetchone():
                return None
            existing = self.db.execute("""SELECT memories.*, m.rowid AS source_order FROM memories
                JOIN messages m ON m.id=source_message_id WHERE superseded='0' AND (slot=? OR memories.text=?)
                ORDER BY m.rowid DESC LIMIT 1""", (fact.slot, text)).fetchone()
            consolidated = False
            if not existing and not historical and fact.topic not in personal.SINGLETON_TOPICS:
                candidates = self.db.execute("""SELECT memories.*, m.rowid AS source_order FROM memories
                    JOIN messages m ON m.id=source_message_id WHERE superseded='0' AND topic=?
                    ORDER BY memories.updated_at DESC, memories.rowid DESC""", (fact.topic,)).fetchall()
                norm_new = personal.normalized(text)
                for cand in candidates:
                    if personal.is_near_duplicate(cand['text'], text, fact.topic):
                        norm_old = personal.normalized(cand['text'])
                        # Keep the richer existing fact if the incoming statement is merely a shorter restatement.
                        if norm_new in norm_old and len(norm_new) < len(norm_old):
                            return self._memory_row(cand)
                        existing = cand
                        consolidated = True
                        break
            if existing:
                if historical:
                    source_order = self.db.execute('SELECT rowid FROM messages WHERE id=?', (source_message_id,)).fetchone()[0]
                    if existing['kind'] == 'edited' or source_order <= existing['source_order']:
                        return None
                if personal.normalized(existing['text']) == personal.normalized(text):
                    return None if historical else self._memory_row(existing)
                stamp = self._next_memory_revision(existing['updated_at'])
                self._record_memory_version(existing, stamp, reason='consolidated' if consolidated else 'superseded')
                self._reset_conversation_context()
                self._exclude_past(existing['slot'])
                imp = personal.compute_importance(text, fact.topic, kind)
                tags_json = json.dumps(personal.extract_keywords(text, fact.topic), ensure_ascii=False)
                self.db.execute(
                    """UPDATE memories SET text=?,source_message_id=?,kind=?,topic=?,slot=?,updated_at=?,
                       importance=?,tags=? WHERE id=?""",
                    (text, source_message_id, kind, fact.topic, fact.slot, stamp, imp, tags_json, existing['id']),
                )
                memory_id = existing['id']
            else:
                return self._insert_memory_row(source_message_id, fact, kind)
            return self._memory_row(self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone())

    def _insert_memory_row(self, source_message_id, fact, kind):
        memory_id, stamp = uid(), now_iso()
        imp = personal.compute_importance(fact.text, fact.topic, kind)
        tags_json = json.dumps(personal.extract_keywords(fact.text, fact.topic), ensure_ascii=False)
        self.db.execute(
            """INSERT INTO memories(id,text,source_message_id,created_at,kind,topic,slot,updated_at,importance,tags)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (memory_id, fact.text, source_message_id, stamp, kind, fact.topic, fact.slot, stamp, imp, tags_json),
        )
        self._bump_memory_context_version()
        return self._memory_row(self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone())

    def insert_external_memory(self, source_message_id, text, topic='other'):
        """Atomically insert an explicit external fact, honoring owner controls and preserving history."""
        text = string(text, 'text', 1000)
        if not isinstance(topic, str) or topic not in personal.VALID_TOPICS:
            raise ValueError('记忆分类不支持')
        if personal.contains_secret(text):
            raise ValueError('拒绝将密码、密钥或敏感号码写入长期记忆')
        fact = personal.make_fact(text, topic)
        with self.transaction():
            self._source(source_message_id)
            if not self._memory_enabled(self.db):
                raise ValueError('长期记忆当前已暂停')
            excluded = self.db.execute('SELECT 1 FROM memory_exclusions WHERE slot=?', (fact.slot,)).fetchone()
            forgotten = self.db.execute(
                """SELECT 1 FROM memory_forgotten_terms WHERE source_message_id=? OR
                   (term != '' AND (instr(?, term) > 0 OR instr(?, term) > 0)) LIMIT 1""",
                (source_message_id, personal.normalized(text), text.casefold()),
            ).fetchone()
            if excluded or forgotten:
                raise ValueError('该内容已被用户排除或遗忘，拒绝写入')
            outcome = self._classify_memory_candidate(self.db, fact)['outcome']
            if outcome == 'duplicate':
                raise ExternalMemoryDuplicate()
            if outcome != 'new':
                raise ValueError('与已有长期记忆槽位冲突，外部写入不得静默覆盖主人记忆')
            return self._insert_memory_row(source_message_id, fact, 'explicit')

    def list_memories(self, *, limit=None):
        with self.read_connection() as conn:
            rows = conn.execute("SELECT * FROM memories WHERE superseded='0' ORDER BY updated_at,rowid LIMIT ?",
                                (-1 if limit is None else limit,))
            return [self._memory_row(r) for r in rows]

    def update_memory(self, memory_id, text, topic=None, *, require_enabled=False, source_message_id=None):
        text = string(text, 'memory', 2000)
        if personal.contains_secret(text):
            raise ValueError('凭据和个人号码不适合保存为长期记忆')
        with self.transaction():
            if require_enabled and not self._memory_enabled(self.db):
                raise ValueError('长期记忆当前已暂停')
            old = self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone()
            if not old:
                raise KeyError('记忆不存在')
            if source_message_id is not None:
                self._source(source_message_id)
            fact = personal.make_fact(text, topic or old['topic'] or 'other')
            clash = self.db.execute("SELECT 1 FROM memories WHERE superseded='0' AND id<>? AND (text=? OR slot=?)",
                                    (memory_id, text, fact.slot)).fetchone()
            if clash:
                raise ValueError('记忆中已有同一项内容，请编辑对应条目')
            stamp = self._next_memory_revision(old['updated_at'])
            if personal.normalized(old['text']) != personal.normalized(text):
                self._record_memory_version(old, stamp, reason='edited')
            self._exclude_past(old['slot'])
            self._exclude_past(fact.slot)
            self._reset_conversation_context()
            imp = personal.compute_importance(text, fact.topic, 'edited')
            tags_json = json.dumps(personal.extract_keywords(text, fact.topic), ensure_ascii=False)
            self.db.execute(
                """UPDATE memories SET text=?,topic=?,slot=?,kind='edited',updated_at=?,importance=?,tags=?,
                   source_message_id=? WHERE id=?""",
                (text, fact.topic, fact.slot, stamp, imp, tags_json, source_message_id or old['source_message_id'], memory_id),
            )
            return self._memory_row(self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone())

    def delete_memory(self, memory_id):
        with self.transaction():
            row = self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone()
            if not row:
                raise KeyError('记忆不存在')
            versions = self.db.execute(
                'SELECT text, topic, source_message_id FROM memory_versions WHERE memory_id=? OR slot=?',
                (memory_id, row['slot']),
            ).fetchall()
            legacy_sup = self.db.execute(
                "SELECT text, topic, source_message_id FROM memories WHERE superseded='1' AND slot=?",
                (row['slot'],),
            ).fetchall()
            max_rowid = self.db.execute('SELECT COALESCE(MAX(rowid),0) FROM messages').fetchone()[0]
            stamp = now_iso()
            source_ids = set()
            terms = set()
            for item in [row, *versions, *legacy_sup]:
                sid = (item['source_message_id'] or '').strip()
                if sid:
                    source_ids.add(sid)
                for term in personal.extract_forgotten_terms(item['text'], item['topic']):
                    terms.add(term)
            for sid in sorted(source_ids):
                self.db.execute(
                    """INSERT INTO memory_forgotten_terms(id,slot,term,source_message_id,through_rowid,created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (uid(), row['slot'], '', sid, max_rowid, stamp),
                )
            for term in sorted(terms):
                self.db.execute(
                    """INSERT INTO memory_forgotten_terms(id,slot,term,source_message_id,through_rowid,created_at)
                       VALUES (?,?,?,?,?,?)""",
                    (uid(), row['slot'], term, '', max_rowid, stamp),
                )
            self._exclude_past(row['slot'])
            self._reset_conversation_context()
            self._invalidate_proactive_on_memory_change('memory_deleted', memory_id=memory_id, forgotten_text=row['text'])
            if hasattr(self, '_on_rsi_privacy_revocation_in_tx'):
                self._on_rsi_privacy_revocation_in_tx('memory_deleted', now=stamp)
            self.db.execute('DELETE FROM memory_versions WHERE memory_id=? OR slot=?', (memory_id, row['slot']))
            self.db.execute("DELETE FROM memories WHERE id=? OR (superseded='1' AND slot=?)", (memory_id, row['slot']))
            return {'deleted': memory_id}

    def clear_memories(self):
        with self.transaction():
            rows = self.db.execute("SELECT id, slot FROM memories WHERE superseded='0'").fetchall()
            for row in rows:
                self._exclude_past(row['slot'])
            max_rowid = self.db.execute('SELECT COALESCE(MAX(rowid),0) FROM messages').fetchone()[0]
            self.db.execute("INSERT OR REPLACE INTO meta VALUES ('memory_cleared_floor', ?)", (str(max_rowid),))
            self.db.execute('DELETE FROM memory_versions')
            self.db.execute('DELETE FROM memory_forgotten_terms')
            self.db.execute('DELETE FROM memories')
            self._reset_conversation_context()
            self._invalidate_proactive_on_memory_change('memory_cleared')
            if hasattr(self, '_on_rsi_privacy_revocation_in_tx'):
                self._on_rsi_privacy_revocation_in_tx('memory_cleared')
            return {'cleared': len(rows)}

    def search_memory(self, query, *, channel, before_message_id=None, scope='all',
                      include_history=False, topic=None, limit=6):
        """Active hybrid recall over active memories, bi-temporal history, and cross-session episodes."""
        with self.read_connection() as conn:
            if not self.memory_enabled():
                return {
                    'ok': False,
                    'memory_enabled': False,
                    'memories': [],
                    'episodes': [],
                    'history': [],
                    'error': '长期记忆已暂停，未执行回忆检索。',
                }
            clean_query = str(query or '').strip()
            if not 1 <= len(clean_query) <= 400:
                return {
                    'ok': False,
                    'memory_enabled': True,
                    'memories': [],
                    'episodes': [],
                    'history': [],
                    'error': '检索词长度无效',
                }
            clean_scope = str(scope or 'all').strip().lower()
            if clean_scope not in {'all', 'memories', 'episodes'}:
                clean_scope = 'all'
            try:
                clean_limit = max(1, min(12, int(limit or 6)))
            except (TypeError, ValueError):
                clean_limit = 6
            clean_topic = topic if topic in personal.VALID_TOPICS else None
            q_feat = personal.analyze_query(clean_query)

            mem_hits = []
            matched_mem_ids = set()
            if clean_scope in {'all', 'memories'}:
                if clean_topic:
                    rows = conn.execute(
                        "SELECT * FROM memories WHERE superseded='0' AND topic=? ORDER BY updated_at DESC, rowid DESC",
                        (clean_topic,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM memories WHERE superseded='0' ORDER BY updated_at DESC, rowid DESC"
                    ).fetchall()
                threshold = 0.5 if clean_topic else 2.0
                scored = []
                for row in rows:
                    m = self._memory_row(row)
                    sc = personal.score_memory(m, q_feat)
                    if sc >= threshold:
                        scored.append((sc, m['importance'], m['updated_at'], m))
                scored.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
                for sc, _, _, m in scored[:clean_limit]:
                    matched_mem_ids.add(m['id'])
                    mem_hits.append({
                        'id': m['id'],
                        'text': m['text'],
                        'topic': m['topic'],
                        'importance': m['importance'],
                        'tags': m['tags'],
                        'created_at': m['created_at'],
                        'updated_at': m['updated_at'],
                        'score': round(sc, 2),
                    })

            hist_hits = []
            if include_history and clean_scope in {'all', 'memories'}:
                if clean_topic:
                    vrows = conn.execute(
                        'SELECT * FROM memory_versions WHERE topic=? ORDER BY valid_from ASC, valid_until ASC, rowid ASC',
                        (clean_topic,),
                    ).fetchall()
                else:
                    vrows = conn.execute(
                        'SELECT * FROM memory_versions ORDER BY valid_from ASC, valid_until ASC, rowid ASC'
                    ).fetchall()
                threshold = 0.5 if clean_topic else 2.0
                for v in vrows:
                    cand = {
                        'text': v['text'],
                        'topic': v['topic'],
                        'tags': personal.extract_keywords(v['text'], v['topic']),
                        'importance': 3,
                        'access_count': 0,
                    }
                    sc = personal.score_memory(cand, q_feat)
                    if v['memory_id'] in matched_mem_ids or sc >= threshold:
                        hist_hits.append({
                            'memory_id': v['memory_id'],
                            'topic': v['topic'],
                            'text': v['text'],
                            'valid_from': v['valid_from'],
                            'valid_until': v['valid_until'],
                            'reason': v['reason'],
                        })
                hist_hits = hist_hits[-min(12, clean_limit * 2):]

            ep_hits = []
            if clean_scope in {'all', 'episodes'}:
                cleared_row = conn.execute("SELECT value FROM meta WHERE key='memory_cleared_floor'").fetchone()
                cleared_floor = int(cleared_row[0]) if cleared_row and str(cleared_row[0]).isdigit() else 0
                before_rowid = None
                if before_message_id:
                    b_row = conn.execute('SELECT rowid FROM messages WHERE id=?', (before_message_id,)).fetchone()
                    if b_row is not None:
                        before_rowid = int(b_row[0])
                forgotten = conn.execute(
                    'SELECT term, source_message_id, through_rowid FROM memory_forgotten_terms'
                ).fetchall()
                if before_rowid is not None:
                    msg_rows = conn.execute(
                        """SELECT m.rowid AS row_ord, m.* FROM messages m
                           JOIN memory_turns t ON t.message_id=m.id
                           WHERE m.channel=? AND m.result IS NOT NULL AND t.conversational >= 1
                             AND m.rowid > ? AND m.rowid < ?
                           ORDER BY m.rowid DESC LIMIT 600""",
                        (channel, cleared_floor, before_rowid),
                    ).fetchall()
                else:
                    msg_rows = conn.execute(
                        """SELECT m.rowid AS row_ord, m.* FROM messages m
                           JOIN memory_turns t ON t.message_id=m.id
                           WHERE m.channel=? AND m.result IS NOT NULL AND t.conversational >= 1
                             AND m.rowid > ?
                           ORDER BY m.rowid DESC LIMIT 600""",
                        (channel, cleared_floor),
                    ).fetchall()

                scored_eps = []
                for row in msg_rows:
                    if before_message_id and row['id'] == before_message_id:
                        continue
                    try:
                        res = json.loads(row['result'])
                    except ValueError:
                        continue
                    reply = watch_commands.reply_for_model(res)
                    row_ord = int(row['row_ord'])
                    combined_norm = personal.normalized(f"{row['text']} {reply}")
                    blocked = False
                    for fg in forgotten:
                        if row_ord <= int(fg['through_rowid']):
                            if fg['source_message_id'] and row['id'] == fg['source_message_id']:
                                blocked = True
                                break
                            if fg['term'] and fg['term'] in combined_norm:
                                blocked = True
                                break
                    if blocked:
                        continue
                    sc = personal.score_episode(row['text'], reply, q_feat)
                    if sc >= 2.0:
                        u_clean, _, _ = personal.redact_for_case(row['text'], max_bytes=500)
                        a_clean, _, _ = personal.redact_for_case(reply, max_bytes=500)
                        modality = res.get('modality') or 'text'
                        untrusted = bool(res.get('untrusted_object_used') or modality in ('image', 'file'))
                        ep = {
                            'message_id': row['id'],
                            'created_at': row['created_at'],
                            'user': u_clean,
                            'assistant': a_clean,
                            'score': round(sc, 2),
                        }
                        if untrusted:
                            ep['untrusted_material'] = True
                            ep['source_modality'] = modality
                        scored_eps.append((sc, row_ord, ep))
                scored_eps.sort(key=lambda item: (item[0], item[1]), reverse=True)
                ep_hits = [item[2] for item in scored_eps[:clean_limit]]

        # Update access tracking for matched active memories without bumping memory_context_version.
        if mem_hits:
            stamp = now_iso()
            with self.transaction():
                if self.memory_enabled():
                    self.db.executemany(
                        """UPDATE memories SET access_count = access_count + 1, last_accessed_at = ?
                           WHERE id = ? AND superseded = '0' AND text = ? AND topic = ? AND updated_at = ?""",
                        ((stamp, m['id'], m['text'], m['topic'], m['updated_at']) for m in mem_hits),
                    )

        return {
            'ok': True,
            'memory_enabled': True,
            'scope': clean_scope,
            'memories': mem_hits,
            'episodes': ep_hits,
            'history': hist_hits,
        }

    def mark_memory_turn(self, message_id, conversational=False):
        with self.transaction():
            self.db.execute('INSERT OR REPLACE INTO memory_turns VALUES (?,?)', (message_id, int(conversational)))

    def memory_history(self, channel, continuation=False, limit=12):
        # Return recent conversational turns in this channel since the last memory context reset.
        with self.read_connection() as conn:
            rows = conn.execute("""SELECT m.*,t.conversational FROM messages m JOIN memory_turns t ON t.message_id=m.id
                WHERE m.channel=? AND m.result IS NOT NULL AND t.conversational >= 1
                AND m.rowid>COALESCE((SELECT CAST(value AS INTEGER) FROM meta WHERE key='memory_context_floor'),0)
                ORDER BY m.rowid DESC LIMIT ?""", (channel, limit)).fetchall()
        output = []
        for row in reversed(rows):
            res = json.loads(row['result'])
            modality = res.get('modality')
            untrusted = bool(res.get('untrusted_object_used') or modality in ('image', 'file'))
            user_entry = {'role': 'user', 'text': row['text']}
            asst_entry = {'role': 'assistant', 'text': watch_commands.reply_for_model(res)}
            if modality in ('image', 'file'):
                user_entry['source_modality'] = modality
                asst_entry['source_modality'] = modality
            if untrusted:
                user_entry['untrusted_material'] = True
                asst_entry['untrusted_material'] = True
                if isinstance(res.get('objects'), list) and res['objects']:
                    user_entry['objects'] = res['objects']
            output.append(user_entry)
            output.append(asst_entry)
        return output

    def backfill_memories(self):
        return 0

    def _cancel_memory_deliveries(self, reason, when, action_id=None):
        cancelled = delivery_fsm.cancel_proactive_deliveries(
            self.db, lane='all', reason=reason, when=when,
            where_sql='action_id=?' if action_id is not None else '',
            params=(action_id,) if action_id is not None else (),
        )
        self.db.executemany(
            """UPDATE watch_events SET status='hold_l0', editorial_decision=?, updated_at=?
               WHERE action_id=? AND status='queued_l2'""",
            ((reason, when, d['action_id']) for d in cancelled),
        )

    def _invalidate_proactive_on_memory_change(self, reason, *, memory_id=None, forgotten_text=None):
        """Invalidate affected proactive drafts, briefs, nudges, and pending pushes on pause/forget/clear."""
        when = now_iso()
        if reason in ('memory_paused', 'memory_cleared'):
            self.db.execute(
                """UPDATE proactive_actions
                   SET status='invalidated', updated_at=?
                   WHERE status IN ('ready', 'pending_delivery')
                      OR (status='surfaced' AND kind IN ('remember_draft', 'memory_hygiene', 'local_advisory'))""",
                (when,),
            )
            self._cancel_memory_deliveries(reason, when)
            return
        # Targeted memory delete/forget: invalidate actions tied to that memory or matching forgotten terms.
        terms = set(personal.extract_forgotten_terms(forgotten_text or '', 'other')) if forgotten_text else set()
        rows = self.db.execute(
            """SELECT id, title, result_text, payload_json FROM proactive_actions
               WHERE status IN ('ready', 'pending_delivery')
                  OR (status='surfaced' AND kind IN ('remember_draft', 'memory_hygiene', 'local_advisory'))"""
        ).fetchall()
        for r in rows:
            blob = f"{r['title']} {r['result_text']} {r['payload_json']}".casefold()
            hit = bool(memory_id and memory_id in r['payload_json']) or any(t.casefold() in blob for t in terms if len(t) >= 2)
            if hit:
                self.db.execute("UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=?", (when, r['id']))
                self._cancel_memory_deliveries('memory_forgotten', when, r['id'])

    def message_provenance(self, message_id):
        with self.read_connection() as conn:
            row = conn.execute('SELECT * FROM message_provenance WHERE message_id=?', (message_id,)).fetchone()
            return dict(row) if row else {}

    def record_message_provenance(self, message_id, channel, *, verified_owner=False, modality='text',
                                  is_standalone=False, is_synthetic=False, memory_eligible=True, created_at=None):
        when = created_at or now_iso()
        with self.transaction():
            inserted = self.db.execute(
                """INSERT INTO message_provenance(
                     message_id, channel, verified_owner, modality, is_standalone, is_synthetic, memory_eligible, created_at
                   ) VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(message_id) DO NOTHING""",
                (
                    message_id, channel, 1 if verified_owner else 0,
                    modality if modality in ('text', 'voice') else 'text',
                    1 if is_standalone else 0, 1 if is_synthetic else 0,
                    1 if memory_eligible else 0, when,
                ),
            )
            if not inserted.rowcount and not memory_eligible:
                self.mark_message_memory_ineligible(message_id)

    def mark_message_memory_ineligible(self, message_id):
        with self.transaction():
            changed = self.db.execute(
                'UPDATE message_provenance SET memory_eligible=0 WHERE message_id=? AND memory_eligible=1', (message_id,),
            ).rowcount
            if not changed:
                return
            self._bump_memory_context_version()
            rows = self.db.execute(
                """SELECT id, evidence_json FROM proactive_actions WHERE status IN ('ready', 'pending_delivery')
                   OR (status='surfaced' AND kind IN ('remember_draft', 'memory_hygiene'))"""
            ).fetchall()
            when = now_iso()
            for r in rows:
                if message_id in json.loads(r['evidence_json']):
                    self.db.execute("UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=?", (when, r['id']))
                    self._cancel_memory_deliveries('turn_excluded', when, r['id'])

    def _is_memory_excluded_or_forgotten_conn(
        self, conn, text, topic, source_message_id, *,
        require_verified_provenance=False, require_completed_source=False,
    ):
        fact = personal.make_fact(text, topic or 'other')
        if not self._memory_enabled(conn):
            return True
        if personal.contains_secret(text):
            return True
        msg_row = conn.execute(
            """SELECT m.rowid, m.channel, m.text AS source_text, m.result AS source_result,
                      p.channel AS prov_channel, p.verified_owner, p.is_synthetic, p.is_standalone, p.memory_eligible
               FROM messages m
               LEFT JOIN message_provenance p ON p.message_id=m.id WHERE m.id=?""",
            (source_message_id,),
        ).fetchone()
        if msg_row is None or msg_row['memory_eligible'] == 0:
            return True
        if require_verified_provenance:
            if (msg_row['prov_channel'] != msg_row['channel'] or msg_row['verified_owner'] != 1
                    or msg_row['is_synthetic'] != 0 or msg_row['is_standalone'] != 1
                    or msg_row['memory_eligible'] != 1):
                return True
            if not personal.direct_channel(msg_row['channel']):
                return True
            if not personal.verify_memory_fact_grounded_in_owner_text(text, msg_row['source_text'], topic=fact.topic):
                return True
        if require_completed_source or (require_verified_provenance and msg_row['source_result'] is not None):
            raw_res = msg_row['source_result']
            if not raw_res:
                return True
            try:
                res_obj = json.loads(raw_res)
            except ValueError:
                return True
            if not isinstance(res_obj, dict) or not res_obj or res_obj.get('control_turn'):
                return True
        mrow = msg_row[0]
        cleared = conn.execute("SELECT value FROM meta WHERE key='memory_cleared_floor'").fetchone()
        if cleared and str(cleared[0]).isdigit() and mrow <= int(cleared[0]):
            return True
        if conn.execute(
            'SELECT 1 FROM memory_exclusions WHERE slot=? AND through_rowid >= ?',
            (fact.slot, mrow),
        ).fetchone():
            return True
        if conn.execute(
            'SELECT 1 FROM memory_forgotten_terms WHERE source_message_id=? AND through_rowid >= ?',
            (source_message_id, mrow),
        ).fetchone():
            return True
        terms = personal.extract_forgotten_terms(text, fact.topic)
        for term in terms:
            if conn.execute(
                'SELECT 1 FROM memory_forgotten_terms WHERE term=? AND through_rowid >= ?',
                (term, mrow),
            ).fetchone():
                return True
        return False

    def is_memory_excluded_or_forgotten(self, text, topic, source_message_id, *,
                                        require_verified_provenance=False, require_completed_source=False):
        with self.read_connection() as conn:
            return self._is_memory_excluded_or_forgotten_conn(
                conn, text, topic, source_message_id,
                require_verified_provenance=require_verified_provenance,
                require_completed_source=require_completed_source,
            )

    def classify_proactive_memory_candidate(self, text, topic, *, source_message_id=''):
        """Find a new, duplicate, conflicting, or ambiguous memory without changing any row."""
        fact = personal.make_fact(text, topic or 'other')
        with self.read_connection() as conn:
            return self._classify_memory_candidate(conn, fact, source_message_id=source_message_id)

    @staticmethod
    def _classify_memory_candidate(conn, fact, *, source_message_id=''):
        norm_new = personal.normalized(fact.text)
        exact = conn.execute(
            "SELECT id, text, source_message_id FROM memories WHERE superseded='0' AND (slot=? OR text=?) LIMIT 1",
            (fact.slot, fact.text),
        ).fetchone()
        if fact.topic == 'location':
            other_rows = conn.execute(
                "SELECT id, text FROM memories WHERE superseded='0' AND topic='other'"
            )
            for row in other_rows:
                text = row['text'].strip().rstrip('。.!！')
                if personal._LOCATION_UNSAFE_RE.search(text) or not _LEGACY_OWNER_RESIDENCE.fullmatch(text):
                    continue
                if exact is not None and exact['id'] != row['id']:
                    return {'outcome': 'ambiguous_conflict', 'existing_id': None}
                exact = row
        if exact is not None:
            if personal.normalized(exact['text']) == norm_new:
                return {'outcome': 'duplicate', 'existing_id': exact['id']}
            return {'outcome': 'conflict', 'existing_id': exact['id']}
        if fact.topic in ('diet', 'preference'):
            candidates = conn.execute(
                "SELECT id, text, topic, source_message_id FROM memories WHERE superseded='0' AND topic IN ('diet', 'preference')"
            ).fetchall()
        else:
            candidates = conn.execute(
                "SELECT id, text, topic, source_message_id FROM memories WHERE superseded='0' AND topic=?",
                (fact.topic,),
            ).fetchall()
        # 1) Opposite polarity about the same target object MUST be classified as conflict (never duplicate or new).
        for cand in candidates:
            if personal.is_polarity_conflict(cand['text'], fact.text, fact.topic):
                return {'outcome': 'conflict', 'existing_id': cand['id']}
        # 2) Same-polarity duplicate check (strictly guarding negation prefix before substring containment).
        new_neg = bool(personal._NEGATION_RE.search(norm_new))
        for cand in candidates:
            norm_old = personal.normalized(cand['text'])
            if norm_old == norm_new:
                return {'outcome': 'duplicate', 'existing_id': cand['id']}
            if new_neg == bool(personal._NEGATION_RE.search(norm_old)):
                idx = norm_old.find(norm_new)
                if idx != -1 and (idx == 0 or norm_old[idx - 1] not in personal._NEGATION_PREFIX_CHARS):
                    return {'outcome': 'duplicate', 'existing_id': cand['id']}
                if source_message_id and cand['source_message_id'] == source_message_id:
                    idx_rev = norm_new.find(norm_old)
                    if idx_rev != -1 and (idx_rev == 0 or norm_new[idx_rev - 1] not in personal._NEGATION_PREFIX_CHARS):
                        return {'outcome': 'duplicate', 'existing_id': cand['id']}
                    if personal.is_near_duplicate(cand['text'], fact.text, fact.topic):
                        return {'outcome': 'duplicate', 'existing_id': cand['id']}
        # 3) Same-topic near-duplicate elaboration -> conflict draft (never silently overwrite).
        for cand in candidates:
            if cand['topic'] == fact.topic and personal.is_near_duplicate(cand['text'], fact.text, fact.topic):
                return {'outcome': 'conflict', 'existing_id': cand['id']}
        return {'outcome': 'new', 'existing_id': None}

    @staticmethod
    def proactive_memory_dedupe_key(topic, text):
        joined = '|'.join((str(topic or 'other').strip().casefold(), personal.normalized(str(text or '')).casefold()))
        return 'mem:' + hashlib.sha256(joined.encode('utf-8')).hexdigest()[:20]

    def insert_proactive_memory(self, *, source_message_id, text, topic, require_completed_source=False):
        """Legacy insert-only entry point, sharing the current capture and undo transaction."""
        clean_text = string(text, 'memory', 2000)
        fact = personal.make_fact(clean_text, topic or 'other')
        with self.transaction():
            probe = self._classify_memory_candidate(self.db, fact, source_message_id=source_message_id)
            if probe['outcome'] != 'new' or self.proactive_config()['memory_mode'] != 'auto':
                return None
            rec = self.record_auto_memory_with_action(
                source_message_id=source_message_id, text=clean_text, topic=fact.topic,
                require_completed_source=require_completed_source,
            )
            return rec.get('memory')

    def record_auto_memory_with_action(
        self, *, source_message_id, text, topic, channel='', topic_key='',
        confidence=0.88, evidence_ids=None, memory_mode=None,
        require_completed_source=False, now_iso=None, action_expiry_hours=36,
        respect_muted_topic=True, initial_status='ready', memory_kind='proactive_inferred',
        verified_explicit_request=False,
    ):
        """Atomically classify, guard, and commit an undoable auto-memory OR confirmable draft in ONE transaction."""
        clean_text = string(text, 'memory', 2000)
        if personal.contains_secret(clean_text):
            return {'status': 'rejected_secret'}
        fact = personal.make_fact(clean_text, topic or 'other')
        when = now_iso or current_now_iso()
        now_dt = proactive_policy.to_shanghai(when)
        exp_iso = (now_dt + timedelta(hours=int(action_expiry_hours))).astimezone(timezone.utc).isoformat(timespec='seconds')
        tkey = topic_key or proactive_policy.canonical_topic_key(clean_text)
        ev_ids = list(dict.fromkeys([str(e) for e in (evidence_ids or [source_message_id]) if e]))
        dedupe_key = self.proactive_memory_dedupe_key(fact.topic, clean_text)

        with self.transaction():
            if not self._memory_enabled(self.db):
                return {'status': 'paused'}
            cfg = self.proactive_config()
            if self._is_memory_excluded_or_forgotten_conn(
                self.db, clean_text, fact.topic, source_message_id,
                require_verified_provenance=True,
                require_completed_source=require_completed_source,
            ):
                return {'status': 'excluded'}
            explicit = False
            if verified_explicit_request is True and not require_completed_source:
                source = self.db.execute('SELECT text, result FROM messages WHERE id=?', (source_message_id,)).fetchone()
                explicit = source['result'] is None and personal.has_explicit_remember_intent(
                    source['text'], fact_text=clean_text, topic=fact.topic,
                )
            if cfg['level'] == 'off' and not explicit:
                return {'status': 'level_off'}
            if respect_muted_topic:
                tstate = self.get_proactive_thread(tkey)
                if tstate and tstate.get('muted_until') and now_dt < proactive_policy.to_shanghai(tstate['muted_until']):
                    return {'status': 'muted'}
            existing_act = self.db.execute(
                'SELECT * FROM proactive_actions WHERE dedupe_key=?', (dedupe_key,)
            ).fetchone()
            probe = self._classify_memory_candidate(self.db, fact, source_message_id=source_message_id)
            if probe['outcome'] == 'ambiguous_conflict':
                return {'status': 'ambiguous_conflict'}
            if existing_act is not None:
                prior = self._proactive_action_row(existing_act)
                if not explicit or probe['outcome'] != 'new' or source_message_id in prior['evidence_ids']:
                    return {'status': 'deduped', 'action': prior}
                # A new owner command can reaffirm an undone fact or accept a previously suggested fact.
                # Keep the original action and its undo receipt. Retries of this turn share the new key.
                dedupe_key += ':explicit:' + source_message_id
                replay = self.db.execute('SELECT * FROM proactive_actions WHERE dedupe_key=?', (dedupe_key,)).fetchone()
                if replay is not None:
                    return {'status': 'deduped', 'action': self._proactive_action_row(replay)}
                if prior['kind'] == 'remember_draft' and prior['status'] in ('ready', 'surfaced', 'pending_delivery'):
                    self.db.execute("UPDATE proactive_actions SET status='invalidated', updated_at=? WHERE id=?",
                                    (when, prior['id']))
                    self._cancel_memory_deliveries('explicitly_remembered', when, prior['id'])
            if probe['outcome'] == 'duplicate':
                return {'status': 'duplicate', 'existing_id': probe['existing_id']}
            eff_mode = 'confirm' if memory_mode == 'confirm' else cfg['memory_mode']
            if (not explicit and eff_mode == 'auto' and not getattr(self, 'tenant_mode', False)
                    and hasattr(self, '_active_rsi_profile_conn')):
                if self._active_rsi_profile_conn(self.db).get('memory_capture_caution'):
                    eff_mode = 'confirm'
            mem_ver_now = self.memory_context_version()
            if probe['outcome'] == 'new' and (explicit or (eff_mode == 'auto' and float(confidence) >= 0.85)):
                self._source(source_message_id)
                memory_id, stamp = uid(), current_now_iso()
                imp = personal.compute_importance(clean_text, fact.topic, 'learned')
                tags_json = json.dumps(personal.extract_keywords(clean_text, fact.topic), ensure_ascii=False)
                clean_kind = memory_kind if memory_kind in ('proactive_inferred', 'learned', 'explicit') else 'proactive_inferred'
                self.db.execute(
                    """INSERT INTO memories(id,text,source_message_id,created_at,kind,topic,slot,updated_at,importance,tags)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (memory_id, clean_text, source_message_id, stamp, clean_kind, fact.topic, fact.slot, stamp, imp, tags_json),
                )
                self._bump_memory_context_version()
                inserted = self._memory_row(self.db.execute('SELECT * FROM memories WHERE id=?', (memory_id,)).fetchone())
                act = self.create_proactive_action(
                    topic_key=tkey,
                    kind='remember_auto',
                    tier='L1',
                    status=initial_status,
                    title=f'已顺手记住：{clean_text[:36]}',
                    result_text=f'顺手帮你记下了一条偏好：「{clean_text}」（发 /proactive undo {{id}} 可撤销）。',
                    dedupe_key=dedupe_key,
                    evidence_ids=ev_ids,
                    source_channel=channel,
                    payload={
                        'fact_text': clean_text,
                        'topic': fact.topic,
                        'memory_id': inserted['id'],
                        'source_message_id': source_message_id,
                    },
                    expires_at=exp_iso,
                    memory_context_version=self.memory_context_version(),
                    now_iso=when,
                )
                if initial_status == 'surfaced':
                    self.db.execute(
                        'UPDATE proactive_actions SET surfaced_at=? WHERE id=? AND surfaced_at IS NULL',
                        (when, act['id']),
                    )
                    act = self.get_proactive_action(act['id'])
                self.record_proactive_memory_effect(
                    action_id=act['id'],
                    memory_id=inserted['id'],
                    memory_text=inserted['text'],
                    memory_updated_at=inserted['updated_at'],
                    now_iso=when,
                )
                return {'status': 'auto_inserted', 'memory': inserted, 'action': act}
            conflict_hint = '（与已有记忆有差异，先向你确认）' if probe['outcome'] == 'conflict' else ''
            expected_revision = None
            if probe['outcome'] == 'conflict':
                expected_revision = self.db.execute(
                    'SELECT updated_at FROM memories WHERE id=?', (probe['existing_id'],),
                ).fetchone()[0]
            act = self.create_proactive_action(
                topic_key=tkey,
                kind='remember_draft',
                tier='L1',
                status=initial_status,
                title=f'建议记住：{clean_text[:36]}',
                result_text=(
                    f'留意到你提到「{clean_text}」{conflict_hint}，要我记入长期记忆吗？'
                    f'（发 /proactive confirm {{id}} 确认，或 /proactive dismiss {{id}} 忽略）'
                ),
                dedupe_key=dedupe_key,
                evidence_ids=ev_ids,
                source_channel=channel,
                payload={
                    'fact_text': clean_text,
                    'topic': fact.topic,
                    'conflict': probe['outcome'] == 'conflict',
                    'existing_memory_id': probe.get('existing_id'),
                    'existing_memory_updated_at': expected_revision,
                    'source_message_id': source_message_id,
                },
                expires_at=exp_iso,
                memory_context_version=mem_ver_now,
                now_iso=when,
            )
            if initial_status == 'surfaced':
                self.db.execute(
                    'UPDATE proactive_actions SET surfaced_at=? WHERE id=? AND surfaced_at IS NULL',
                    (when, act['id']),
                )
                act = self.get_proactive_action(act['id'])
            return {'status': 'draft_created', 'action': act, 'conflict': probe['outcome'] == 'conflict'}

    def record_proactive_memory_effect(self, *, action_id, memory_id, memory_text, memory_updated_at, now_iso):
        with self.transaction():
            self.db.execute(
                """INSERT OR IGNORE INTO proactive_memory_effects(
                     action_id, memory_id, memory_text, memory_updated_at, undone, created_at
                   ) VALUES (?,?,?,?,0,?)""",
                (action_id, memory_id, memory_text, memory_updated_at, now_iso),
            )

    def undo_proactive_memory(self, *, action_id=None, idempotency_key=None, now_iso=None):
        """Revision-checked, idempotent undo of a proactively inserted memory (preserves manual user edits)."""
        when = now_iso or current_now_iso()
        clean_idem = string(idempotency_key, 'idempotency_key', 120) if idempotency_key is not None else None
        target_aid = proactive_commands.normalize_action_id(string(action_id, 'action_id', 40)) if action_id is not None else ''
        if action_id is not None and not target_aid:
            raise KeyError(f'主动记录 {action_id} 不存在')
        with self.transaction():
            if clean_idem:
                state, receipt = self.claim_dispatch('proactive_undo', clean_idem, target_aid)
                if state == 'done':
                    return {
                        **json.loads(receipt['result_json']), 'ok': True, 'undone': False, 'replayed': True,
                        'message': '该次撤销请求已处理过，未重复删除其他记忆。',
                    }
                if state != 'claimed':
                    raise ValueError('该撤销请求尚无可确认的处理结果。')
            result = self._undo_proactive_memory_effect(target_aid, clean_idem, when)
            if clean_idem:
                # Keep a receipt even when the first request found no eligible memory.
                ids = {k: result[k] for k in ('action_id', 'memory_id') if k in result}
                self.finish_dispatch('proactive_undo', clean_idem, 'done', result=ids)
            return result

    def _undo_proactive_memory_effect(self, target_aid, clean_idem, when):
        if clean_idem:
            prev = self.db.execute(
                'SELECT * FROM proactive_memory_effects WHERE idempotency_key=?',
                (clean_idem,),
            ).fetchone()
            if prev is not None:
                if target_aid and target_aid != prev['action_id']:
                    raise ValueError('该撤销请求标识已用于另一条记忆')
                return {
                    'ok': True, 'undone': False, 'replayed': True,
                    'action_id': prev['action_id'], 'memory_id': prev['memory_id'],
                    'message': f'该次撤销请求已处理过（{prev["action_id"]}），未重复删除其他记忆。',
                }
        if target_aid:
            eff = self.db.execute(
                'SELECT * FROM proactive_memory_effects WHERE action_id=?',
                (target_aid,),
            ).fetchone()
            if eff is None:
                raise KeyError(f'主动记录 {target_aid} 没有可撤销的自动记忆')
        else:
            eff = self.db.execute(
                'SELECT * FROM proactive_memory_effects WHERE undone=0 ORDER BY created_at DESC, rowid DESC LIMIT 1'
            ).fetchone()
            if eff is None:
                return {'ok': True, 'undone': False, 'replayed': False, 'action_id': '', 'message': '当前没有可撤销的自动写入记忆。'}

        if eff['undone']:
            if clean_idem and not eff['idempotency_key']:
                self.db.execute('UPDATE proactive_memory_effects SET idempotency_key=? WHERE action_id=?', (clean_idem, eff['action_id']))
            return {
                'ok': True, 'undone': False, 'replayed': True,
                'action_id': eff['action_id'], 'memory_id': eff['memory_id'],
                'message': f'主动记忆 {eff["action_id"]} 之前已撤销，无需重复操作。',
            }

        mem_row = self.db.execute('SELECT * FROM memories WHERE id=?', (eff['memory_id'],)).fetchone()
        if mem_row is None:
            self.db.execute(
                'UPDATE proactive_memory_effects SET undone=1, undone_at=?, idempotency_key=COALESCE(idempotency_key, ?) WHERE action_id=?',
                (when, clean_idem, eff['action_id']),
            )
            self.db.execute("UPDATE proactive_actions SET status='undone', updated_at=? WHERE id=?", (when, eff['action_id']))
            return {
                'ok': True, 'undone': True, 'replayed': False,
                'action_id': eff['action_id'], 'memory_id': eff['memory_id'],
                'message': f'记忆条目已不存在，已将 {eff["action_id"]} 标记为已撤销。',
            }

        # Revision check: NEVER delete a memory that the user manually edited after proactive capture!
        inserted_by_action = self.get_proactive_action(eff['action_id'])['payload'].get('memory_id') == eff['memory_id']
        # delete_memory also erases slot history. Seconds-precision timestamps
        # alone cannot detect two edits that restored the original text.
        has_history = self.db.execute(
            """SELECT 1 FROM memory_versions WHERE memory_id=? OR slot=?
               UNION ALL SELECT 1 FROM memories WHERE superseded='1' AND slot=? LIMIT 1""",
            (eff['memory_id'], mem_row['slot'], mem_row['slot']),
        ).fetchone()
        if (not inserted_by_action or has_history or mem_row['text'] != eff['memory_text']
                or (mem_row['updated_at'] or '') != (eff['memory_updated_at'] or '')
                or mem_row['kind'] == 'edited'):
            self.db.execute(
                'UPDATE proactive_memory_effects SET undone=1, undone_at=?, idempotency_key=COALESCE(idempotency_key, ?) WHERE action_id=?',
                (when, clean_idem, eff['action_id']),
            )
            return {
                'ok': True, 'undone': False, 'preserved_manual_edit': True, 'replayed': False,
                'action_id': eff['action_id'], 'memory_id': eff['memory_id'],
                'message': (f'已保留既有记忆或其修订记录（{eff["action_id"]}）。' if inserted_by_action
                            else f'旧记录无法证明这条记忆由草稿 {eff["action_id"]} 新增，已保留原条目。'),
            }

        self.delete_memory(eff['memory_id'])
        self.db.execute(
            'UPDATE proactive_memory_effects SET undone=1, undone_at=?, idempotency_key=COALESCE(idempotency_key, ?) WHERE action_id=?',
            (when, clean_idem, eff['action_id']),
        )
        self.db.execute("UPDATE proactive_actions SET status='undone', updated_at=? WHERE id=?", (when, eff['action_id']))
        return {
            'ok': True, 'undone': True, 'replayed': False,
            'action_id': eff['action_id'], 'memory_id': eff['memory_id'],
            'message': f'已撤销主动写入的记忆（{eff["action_id"]}：「{eff["memory_text"][:40]}」）。',
        }
