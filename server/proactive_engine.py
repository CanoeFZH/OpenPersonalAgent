"""Proactive Behavior Engine: behavior synthesis, bounded execution, selective delivery, and scheduler.

Design guarantees:
- Strictly separates network calls (web search / background LLM) from SQLite transactions.
- Never sends raw uploads, filenames, feedback snapshots, MOA tokens, or private transcripts to
  external search providers or research summarizers.
- Insert-only automatic memory capture with revision-checked undo (never silently overwrites
  conflicting facts or user edits).
- Rollback-safe L2 delivery stored in `proactive_deliveries` (invisible to legacy `system_notifications`
  queries), re-checked at dispatch time immediately before WeChat transmission.
- Single-run durable DB lease preventing scheduler / manual `/proactive run` / multi-instance races.
- Background scheduler is opt-in ONLY (`start()` invoked by production `cloud_entry.py serve` when
  `PA_PROACTIVE_SCHEDULER=1`), with startup grace so first-cutover count checks never race.
"""
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import re
import threading
import time

from . import harnesses as harnesses_mod
from . import memory as personal
from . import proactive_commands as pcmd
from . import proactive_policy as policy
from . import rsi_policy
from . import web_access

DEFAULT_SCAN_WINDOW_HOURS = policy.DEFAULT_SCAN_WINDOW_HOURS
EXTENDED_SCAN_WINDOW_DAYS = 14
LEASE_TTL_SECONDS = 180
ACTION_EXPIRY_HOURS = policy.ACTION_EXPIRY_HOURS
BRIEF_EXPIRY_HOURS = 72
POLISH_TIMEOUT_SECONDS = 14.0

# High-confidence stable preference / workflow / project patterns for verified owner utterances.
_AUTO_MEM_PATTERNS = (
    ('diet', re.compile(r'我(?:平时|一般|基本|通常|一向)?(?:不喝|不吃|忌口|过敏|只喝|喜欢喝|偏爱|不能吃)([^\n。！？!?，,]{2,28})')),
    ('response_style', re.compile(r'(?:以后|平时|跟我说话|回复我)(?:尽量|直接|请)?(简洁|别太长|给结论|分点|用中文|用英文|少废话)')),
    ('workflow', re.compile(r'我(?:平时|习惯|通常|每天|每周|一般)(?:都是|都在|会)?([^\n。！？!?]{4,36}(?:开会|复盘|写周报|健身|跑步|早起|工作))')),
    ('project', re.compile(r'我最近(?:一直在|正在|重点在)(?:做|推进|写|筹备|重构|调研)([^\n。！？!?，,]{3,36})')),
)

_OPEN_LOOP_RE = policy.OPEN_LOOP_RE

# Transient / chatter / negation exclusions for proactive memory capture.
_MEM_EXCLUDE_RE = re.compile(
    r'不要记|不用记|别记|忘掉|忘记|删除记忆|清空记忆|测试|demo|今天暂时|刚才|刚刚|顺便问|帮我查|帮我写|如果|假设|\?|？',
    re.I,
)

# Unresolved owner question / decision cues.
_UNRESOLVED_QUESTION_RE = re.compile(
    r'纠结|还没决定|对比一下|对比|取舍|值不值得|怎么样|有没有新|最新|什么情况|天气|出差|去.{1,6}(?:玩|旅行|出差|开会)',
)


def _utc_iso(dt):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec='seconds')


def _parse_iso(raw):
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _dedupe_hash(*parts):
    joined = '|'.join(str(p or '').strip().casefold() for p in parts)
    return hashlib.sha256(joined.encode('utf-8')).hexdigest()[:20]


def _extract_memory_candidates(messages):
    """Deterministically extract high-confidence owner memory candidates via shared memory.py extractor."""
    candidates = []
    seen_norm = set()
    for msg in messages:
        if not msg.get('verified_owner') or msg.get('is_synthetic'):
            continue
        if not msg.get('memory_eligible', True):
            continue
        text = (msg.get('text') or '').strip()
        if not text:
            continue
        extracted = personal.extract_owner_memory_candidates(
            text,
            source_message_id=msg.get('id') or '',
            channel=msg.get('channel') or '',
            verified_owner=bool(msg.get('verified_owner')),
            memory_eligible=bool(msg.get('memory_eligible', True)),
            is_synthetic=bool(msg.get('is_synthetic')),
        )
        for item in extracted:
            fact_text = item['fact_text']
            norm = personal.normalized(fact_text)
            if not norm or norm in seen_norm:
                continue
            seen_norm.add(norm)
            candidates.append({
                'kind': 'memory',
                'topic': item['topic'],
                'topic_key': policy.canonical_topic_key(fact_text),
                'topic_label': fact_text[:28],
                'fact_text': fact_text,
                'span': item.get('span'),
                'confidence': item.get('confidence', 0.88),
                'evidence_ids': [msg['id']],
                'source_message_id': msg['id'],
                'channel': msg['channel'],
                'verified_owner': True,
            })
    return candidates


_ITEM_INTERVAL_RE = re.compile(
    r'(?<!\d)(\d{1,2})[:：](\d{2})\s*[-~～—至到]\s*(\d{1,2})[:：](\d{2})(?!\d)'
)
_DEADLINE_TITLE_RE = re.compile(r'\d{1,2}[:：点]\d{0,2}\s*(?:前|之前|截止|提交|交)')
_PASSPORT_EXPIRY_RE = re.compile(
    r'护照[^\n，,。！？!?]{0,10}(?:有效期|到期|截止|有效)[^\d]{0,6}(20\d{2})[-/.年](\d{1,2})[-/.月](\d{1,2})[日号]?'
)
_THIRD_PARTY_SUBJECT_RE = re.compile(
    r'(?:同事|朋友|老板|客户|家人|孩子|儿子|女儿|妻子|老婆|丈夫|老公|父母|爸妈|表[哥弟姐妹]|他|她)的?护照'
)
_INBOX_GENERIC_TERMS = frozenset({
    '参考', '论文', '文档', '资料', '文件', '材料', '综述', '报告', '模板', '示例', '草稿', '归档', '附件',
    'pdf', 'docx', 'doc', 'xlsx', 'xls', 'pptx', 'ppt', 'txt', 'md', 'csv', 'json',
    '年度', '提交', '完成', '工作', '总结', '计划', '技术', '演讲', '项目', '对比', '分析', '版本', '最新',
    '周一', '周二', '周三', '周四', '周五', '周六', '周日', '明天', '后天', '本周', '下周', '参考论文',
    '论文一', '论文二', '论文三', '一', '二', '三', '非签署', '签署', '条款', '基准',
})


def _chrono_verified_messages(messages):
    """Prefer causal ingest order; fixtures without rowids fall back to chronological order."""
    rows = [msg for msg in messages or () if isinstance(msg, dict)
            and msg.get('verified_owner') and not msg.get('is_synthetic')]
    if all(msg.get('source_order') is not None for msg in rows):
        return sorted(rows, key=lambda msg: int(msg['source_order']))
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    keyed = [(_parse_iso(msg.get('created_at')) or oldest,
              int(msg['source_order']) if msg.get('source_order') is not None else -idx, msg)
             for idx, msg in enumerate(rows)]
    return [msg for _, _, msg in sorted(keyed, key=lambda row: row[:2])]


def _extract_open_loop_candidates(messages, open_items):
    """Prepare a draft for each surviving owner commitment without a corresponding open item."""
    item_norms = [personal.normalized(i.get('title') or '') for i in open_items]
    active = policy.active_open_loop_sources(_chrono_verified_messages(messages))
    candidates = []
    for msg, snippet in reversed(active):
        norm = personal.normalized(snippet)
        if any(norm and (norm in it or it in norm) for it in item_norms if len(it) >= 4):
            continue
        candidates.append({
            'kind': 'followup_draft',
            'topic_key': policy.canonical_topic_key(snippet),
            'topic_label': snippet[:28],
            'title': f'是否需要跟进：{snippet[:36]}',
            'suggestion_text': f'你之前提到「{snippet[:48]}」，要我帮你建个待办或设个提醒吗？',
            'evidence_ids': [msg['id']],
            'source_message_id': msg['id'],
            'channel': msg['channel'],
            'verified_owner': True,
            'novelty': 0.55,
            'actionability': 0.72,
            'urgency': 0.45,
        })
    return candidates


def _extract_self_correction_advisories(messages, open_items):
    """Build tentative L0 local advisories for unambiguous intra-utterance self-corrections."""
    item_norms = [personal.normalized(i.get('title') or '') for i in open_items]
    advisories = []
    for msg in _chrono_verified_messages(messages):
        text = (msg.get('text') or '').strip()
        if not 8 <= len(text) <= 240 or personal.contains_secret(text):
            continue
        parsed = policy.parse_self_correction(text)
        if parsed is None:
            if advisories:
                pairs = [(a['topic_key'], f"{a['title']} {a['result_text']}") for a in advisories]
                rk, _ = policy.find_uniquely_resolved_candidates(text, pairs)
                if rk:
                    advisories = [a for a in advisories if a['topic_key'] not in rk]
            continue
        anchor, action = parsed
        norm_act = personal.normalized(action)
        if any(norm_act and norm_act in it for it in item_norms if len(it) >= 4):
            continue
        clean_title = f'{anchor}再考虑{action}'[:48]
        tkey = policy.canonical_topic_key(f'{anchor} {action}')
        advisories.append({
            'advisory_type': 'tentative_self_correction',
            'tier': 'L0',
            'topic_key': tkey,
            'title': clean_title,
            'result_text': f'你提到「{clean_title}」，已先静默备忘（发 /proactive confirm {{id}} 标记已知晓，或 /proactive dismiss {{id}} 忽略）。',
            'dedupe_key': f"advisory:selfcorr:{msg['id']}:{_dedupe_hash(anchor, action)}",
            'evidence_ids': [msg['id']],
            'source_channel': msg.get('channel') or '',
            'source_item_id': '',
            'payload': {
                'advisory_type': 'tentative_self_correction',
                'revised_anchor': anchor,
                'action': action,
                'source_message_id': msg['id'],
            },
        })
    return list(reversed(advisories))


def _advisory_plan_turns(messages):
    """Walk newest first so cancellations apply only to plans that precede them."""
    later_cancellations = []
    for msg in reversed(_chrono_verified_messages(messages)):
        text = (msg.get('text') or '').strip()
        if not text or text.startswith('/') or personal.contains_secret(text) or policy._THIRD_PARTY_TRAVEL_RE.search(text):
            continue
        resolution = policy.classify_open_loop_resolution(text)
        if resolution == 'cancelled':
            later_cancellations.append(msg)
        elif not resolution:
            yield msg, text, later_cancellations


def _extract_schedule_overlap_advisories(messages, open_items, now):
    """Detect definite [start, end) overlaps between a verified appointment message and an open scheduled item."""
    advisories = []
    seen = set()
    # Pre-index verified open/waiting items with explicit HH:MM-HH:MM range and dated due_at.
    scheduled = []
    for item in (open_items or ()):
        if item.get('status') not in ('open', 'waiting'):
            continue
        if not item.get('title_verified_owner', item.get('source_verified_owner')):
            continue
        title = str(item.get('title') or '').strip()
        if not title or personal.SECRET.search(title) or _DEADLINE_TITLE_RE.search(title):
            continue
        due_dt = _parse_iso(item.get('due_at'))
        if due_dt is None:
            continue
        m_iv = _ITEM_INTERVAL_RE.search(title)
        if not m_iv:
            continue
        sh, sm, eh, em = int(m_iv.group(1)), int(m_iv.group(2)), int(m_iv.group(3)), int(m_iv.group(4))
        if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
            continue
        start_m = sh * 60 + sm
        end_m = eh * 60 + em
        if end_m <= start_m:
            continue
        due_local = policy.to_shanghai(due_dt)
        scheduled.append((item, due_local.date(), start_m, end_m, f'{sh:02d}:{sm:02d}-{eh:02d}:{em:02d}'))
    if not scheduled:
        return advisories

    for msg, text, later_cancellations in _advisory_plan_turns(messages):
        if re.search(r'[？?]$|^(?:如果|要是)', text):
            continue
        if _DEADLINE_TITLE_RE.search(text):
            continue
        m = policy.APPOINTMENT_TIME_RE.search(text)
        if not m:
            continue
        appt_m = policy.appointment_minutes(m)
        if appt_m is None:
            continue
        hr, mn = divmod(appt_m, 60)
        msg_dt = _parse_iso(msg.get('created_at')) or now
        appt_date = policy.appointment_day(msg_dt, m.group('prefix'), m.group('wd'))
        appointment = {'appointment_text': text, 'appointment_date': appt_date.isoformat()}
        if any(policy.advisory_plan_cancelled(appointment, turn['text'], turn.get('created_at') or now)
               for turn in later_cancellations):
            continue
        for item, item_date, s_m, e_m, iv_str in scheduled:
            if msg.get('id') and msg['id'] == item.get('source_message_id'):
                continue
            if item_date != appt_date:
                continue
            # Strict half-open interval [start, end): 15:00 overlaps [14:00,16:00), 16:00 does NOT.
            if not (s_m <= appt_m < e_m):
                continue
            dk = f"advisory:overlap:{item['id']}:{msg['id']}:{appt_date.isoformat()}:{appt_m}"
            if dk in seen:
                continue
            seen.add(dk)
            appt_hm = f'{hr:02d}:{mn:02d}'
            advisories.append({
                'advisory_type': 'schedule_overlap',
                'tier': 'L1',
                'topic_key': policy.canonical_topic_key(f"{item['title']} {text[:24]}"),
                'title': f"时间冲突提醒：{appt_date.strftime('%m-%d')} {appt_hm}",
                'result_text': (
                    f"「{text[:36]}」（{appt_date.isoformat()} {appt_hm}）与已有安排「{item['title'][:40]}」"
                    f"（{iv_str}）时间重叠，建议核对是否需要改期（仅本地提示，未改动你的事项）。"
                ),
                'dedupe_key': dk,
                'evidence_ids': [e for e in (msg['id'], item.get('source_message_id') or item['id']) if e],
                'source_channel': msg.get('channel') or '',
                'source_item_id': item['id'],
                'payload': {
                    'advisory_type': 'schedule_overlap',
                    'appointment_text': text[:80],
                    'appointment_date': appt_date.isoformat(),
                    'appointment_time': appt_hm,
                    'expected_item_title': item['title'],
                    'expected_item_due_at': item.get('due_at') or '',
                    'interval': iv_str,
                },
            })
    return advisories


def _extract_passport_advisories(messages, memories, now):
    """Local-only <180-day passport validity advisory anchored to memory revision (zero outbound calls)."""
    passports = []
    for mem in (memories or ()):
        txt = str(mem.get('text') or '').strip()
        if not txt or _THIRD_PARTY_SUBJECT_RE.search(txt) or personal.SECRET.search(txt):
            continue
        m = _PASSPORT_EXPIRY_RE.search(txt)
        if not m:
            continue
        try:
            exp_d = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        passports.append((mem, exp_d))
    if not passports:
        return []

    advisories = []
    seen = set()
    now_d = policy.to_shanghai(now).date()
    for msg, text, later_cancellations in _advisory_plan_turns(messages):
        if not policy._TRAVEL_INTENT_RE.search(text):
            continue
        cities = policy._public_cities_in(text)
        if len(cities) != 1:
            continue
        city = cities[0]
        if city.casefold() not in policy.INTERNATIONAL_PASSPORT_CITIES:
            continue
        msg_dt = _parse_iso(msg.get('created_at')) or now
        rng = policy.infer_trip_date_range(text, msg_dt)
        if rng is None:
            continue
        earliest, latest = rng
        if latest < now_d:
            continue
        trip = {'destination': city, 'trip_earliest': earliest.isoformat(), 'trip_latest': latest.isoformat()}
        if any(policy.advisory_plan_cancelled(trip, turn['text'], turn['created_at']) for turn in later_cancellations):
            continue
        for mem, exp_d in passports:
            rem_min = (exp_d - latest).days
            rem_max = (exp_d - earliest).days
            if rem_min >= 180:
                continue
            mid = str(mem.get('id') or '')
            m_upd = str(mem.get('updated_at') or '')
            dk = f"advisory:passport:{mid}:{m_upd}:{city.casefold()}:{earliest.isoformat()}"
            if dk in seen:
                continue
            seen.add(dk)
            if exp_d < earliest:
                detail = f'已记录护照有效期至 {exp_d.isoformat()}，在计划前往{city}（{earliest.isoformat()}）前已到期，请提前核验续签。'
            elif rem_max < 180:
                detail = (
                    f'已记录护照有效期至 {exp_d.isoformat()}，距前往{city}（约 {earliest.isoformat()}）'
                    f'剩余不足 6 个月（约 {max(0, rem_min)}–{rem_max} 天），建议提前核对目的地入境有效期要求。'
                )
            else:
                detail = (
                    f'已记录护照有效期至 {exp_d.isoformat()}，前往{city}（{earliest.isoformat()}~{latest.isoformat()}）'
                    f'的日期区间跨过 180 天线，建议确认具体出发日并核对入境要求。'
                )
            advisories.append({
                'advisory_type': 'passport_validity',
                'tier': 'L1',
                'topic_key': policy.canonical_topic_key(f'{city} 护照有效期', [city, 'passport']),
                'title': f'出行前核验护照有效期（{city}）',
                'result_text': detail + '（仅本地核对，未外发任何个人信息）',
                'dedupe_key': dk,
                'evidence_ids': [e for e in (msg['id'], mem.get('source_message_id') or mid) if e],
                'source_channel': msg.get('channel') or '',
                'source_item_id': '',
                'payload': {
                    'advisory_type': 'passport_validity',
                    **trip,
                    'expiry_date': exp_d.isoformat(),
                    'memory_id': mid,
                    'expected_memory_updated_at': m_upd,
                },
            })
            break
    return advisories


def _distinctive_title_terms(text):
    raw = str(text or '').strip()
    terms = set()
    for kw in personal.extract_keywords(raw, 'other', limit=16):
        k = str(kw or '').strip().casefold()
        if len(k) >= 2 and k not in _INBOX_GENERIC_TERMS and not k.isdigit():
            terms.add(k)
    for tok in re.findall(r'[A-Za-z][A-Za-z0-9_-]{2,20}|[\u3400-\u9fff]{2,8}', raw):
        tl = tok.casefold()
        if tl in _INBOX_GENERIC_TERMS or len(tl) < 2:
            continue
        if tl.isascii():
            terms.add(tl)
        elif len(tl) <= 4:
            terms.add(tl)
        else:
            for i in range(len(tl) - 1):
                bg = tl[i:i + 2]
                if bg not in _INBOX_GENERIC_TERMS and not any(ch in bg for ch in '的是了和与及在：:（）()'):
                    terms.add(bg)
    return terms


def _extract_inbox_reference_advisories(open_items, inbox_entries, now):
    """Build local-only L0 reference outlines from bounded inbox titles (NEVER reads document bodies)."""
    if not open_items or not inbox_entries:
        return []
    # Deduplicate inbox entries by normalized title so duplicate uploads never satisfy >=2 threshold.
    uniq_docs = []
    seen_titles = set()
    for ent in inbox_entries:
        t = str(ent.get('title') or '').strip()
        if not t or personal.SECRET.search(t):
            continue
        nt = personal.normalized(t)
        if not nt or nt in seen_titles:
            continue
        seen_titles.add(nt)
        uniq_docs.append((ent['id'], t[:100], _distinctive_title_terms(t)))
    if len(uniq_docs) < 2:
        return []

    task_candidates = []
    for item in open_items:
        if item.get('status') not in ('open', 'waiting'):
            continue
        if not item.get('title_verified_owner', item.get('source_verified_owner')):
            continue
        title = str(item.get('title') or '').strip()
        if not title or personal.SECRET.search(title):
            continue
        t_terms = _distinctive_title_terms(title)
        if not t_terms:
            continue
        matched = []
        for did, dtitle, dterms in uniq_docs:
            shared = t_terms & dterms
            if shared:
                matched.append((did, dtitle, sorted(shared)))
        if len(matched) >= 2:
            task_candidates.append((item, matched))

    # Avoid ambiguous attachment when two competing tasks match the exact same document set.
    docset_counts = {}
    for _, matched in task_candidates:
        key = tuple(sorted(m[0] for m in matched))
        docset_counts[key] = docset_counts.get(key, 0) + 1

    advisories = []
    for item, matched in task_candidates:
        dkey = tuple(sorted(m[0] for m in matched))
        if docset_counts.get(dkey, 0) > 1:
            continue
        doc_ids = [m[0] for m in matched[:5]]
        doc_titles = [m[1] for m in matched[:5]]
        shared_terms = sorted({t for m in matched for t in m[2]})[:6]
        advisories.append({
            'advisory_type': 'inbox_reference_prep',
            'tier': 'L0',
            'topic_key': policy.canonical_topic_key(item['title']),
            'title': f"本地参考清单：{item['title'][:32]}",
            'result_text': (
                f"为「{item['title'][:36]}」整理了 {len(doc_titles)} 份相关本地收件箱标题（关联词：{', '.join(shared_terms)}）："
                + '；'.join(f'《{dt[:36]}》' for dt in doc_titles)
            ),
            'dedupe_key': f"advisory:inboxref:{item['id']}:{_dedupe_hash(*sorted(doc_ids))}",
            'evidence_ids': [item.get('source_message_id') or item['id'], *doc_ids],
            'source_channel': item.get('source_channel') or '',
            'source_item_id': item['id'],
            'payload': {
                'advisory_type': 'inbox_reference_prep',
                'inbox_ids': doc_ids,
                'inbox_titles': doc_titles,
                'shared_terms': shared_terms,
            },
        })
    return advisories


def _research_segments(rows, field):
    for row in rows:
        for segment in policy.research_topic_segments((row.get(field) or '').strip()):
            yield row, segment.strip()


def _collect_research_modifiers(messages, now):
    """Scan verified owner turns oldest -> newest for deferred topics, opt-out topics, and rescheduled trip cities."""
    deferred_topics = set()
    opted_out_topics = set()
    rescheduled_cities = set()
    for msg, text in _research_segments(_chrono_verified_messages(messages), 'text'):
        if not text or text.startswith('/') or personal.contains_secret(text):
            continue
        msg_dt = _parse_iso(msg.get('created_at')) or now
        # Check trip reschedule amendments (PR-03 weather restraint)
        is_amd, amd_cities, far_enough = policy.is_trip_reschedule_amendment(text, ref_dt=msg_dt, now_dt=now)
        if is_amd and far_enough and amd_cities:
            for c in amd_cities:
                rescheduled_cities.add(c.casefold())
        elif policy.is_explicit_immediate_weather_request(text):
            for c in policy._public_cities_in(text):
                rescheduled_cities.discard(c.casefold())

        spec = policy.build_public_research_spec(text)
        if spec:
            tkey = spec['topic_key']
            ent_tokens = spec['entity'].split()
            if policy.is_explicit_no_research(text):
                opted_out_topics.add(tkey)
                deferred_topics.add(tkey)
            elif policy.is_topic_deferred_low_urgency(text, ent_tokens):
                deferred_topics.add(tkey)
            else:
                # A later verified non-deferred return to the same topic clears prior deferral/opt-out.
                deferred_topics.discard(tkey)
                opted_out_topics.discard(tkey)
        else:
            # Allow a follow-up deferral like "Python 和 Rust 先不急了" without repeating release/compare keyword.
            low = text.casefold()
            matched_tech = [
                canon for tech_low, canon in policy._PUBLIC_TECH_LOOKUP.items()
                if re.search(r'(?<![A-Za-z0-9])' + re.escape(tech_low) + r'(?![A-Za-z0-9])', low)
            ]
            if 1 <= len(matched_tech) <= 2:
                ents = matched_tech[:2]
                tkey = policy.canonical_topic_key(' '.join(ents), ents)
                if policy.is_explicit_no_research(text):
                    opted_out_topics.add(tkey)
                    deferred_topics.add(tkey)
                elif policy.is_topic_deferred_low_urgency(text, ents):
                    deferred_topics.add(tkey)
    return deferred_topics, opted_out_topics, rescheduled_cities


def _extract_research_and_thread_candidates(snapshot, now, *, require_verified_sources=True):
    """Synthesize active threads and strictly vetted public research gaps across the 6 local sources."""
    threads_by_key = {}
    research_candidates = []
    seen_queries = set()
    deferred_topics, opted_out_topics, rescheduled_cities = _collect_research_modifiers(
        snapshot.get('messages', []), now,
    )
    owner_turns = _chrono_verified_messages(snapshot.get('messages', []))
    message_order = {m['id']: int(m['source_order']) if m.get('source_order') is not None else i
                     for i, m in enumerate(owner_turns)}
    cancellations = [m for m in owner_turns if policy.classify_open_loop_resolution(m.get('text')) == 'cancelled'
                     and not personal.contains_secret(m['text'])]

    def cancelled_weather_source(city, text, source_order, ref_dt, due=None):
        if policy._THIRD_PARTY_TRAVEL_RE.search(text):
            return True
        if policy.is_explicit_immediate_weather_request(text):
            return False
        if policy.classify_open_loop_resolution(text) == 'cancelled':
            return True
        trip = {'destination': city}
        if not policy._TRIP_PLAN_RE.search(text):
            return False
        dates = policy.infer_trip_date_range(text, ref_dt)
        if dates is None and due:
            dates = (policy.to_shanghai(due).date(),) * 2
        if dates:
            trip.update(trip_earliest=dates[0].isoformat(), trip_latest=dates[1].isoformat())
        for turn in cancellations:
            cancel_dt = _parse_iso(turn.get('created_at')) or now
            later = (message_order[turn['id']] > source_order if source_order is not None else cancel_dt >= ref_dt)
            if later and policy.advisory_plan_cancelled(trip, turn['text'], cancel_dt):
                return True
        return False

    def _touch_thread(tkey, label, heat_delta, evidence_id, verified=False, item_id=None, channel=''):
        entry = threads_by_key.get(tkey)
        if entry is None:
            entry = {
                'topic_key': tkey,
                'topic': label[:80],
                'heat_score': 0.0,
                'evidence_ids': [],
                'verified_owner': False,
                'item_id': item_id or '',
                'channel': channel or '',
            }
            threads_by_key[tkey] = entry
        if evidence_id and evidence_id not in entry['evidence_ids']:
            entry['evidence_ids'].append(evidence_id)
            entry['heat_score'] = round(entry['heat_score'] + heat_delta, 2)
        if verified:
            entry['verified_owner'] = True
        if item_id and not entry['item_id']:
            entry['item_id'] = item_id
        if channel and not entry['channel']:
            entry['channel'] = channel
        return entry

    # 1) Verified owner messages (enforce verified provenance BEFORE query dedup so unverified mentions cannot displace verified ones!)
    for msg, text in _research_segments(snapshot.get('messages', []), 'text'):
        if not text or text.startswith('/') or msg.get('is_synthetic'):
            continue
        verified = bool(msg.get('verified_owner'))
        if not verified:
            # Unverified messages (first contact, forwards, quoted, legacy without provenance)
            # NEVER trigger external public research queries.
            continue
        if policy.is_explicit_no_research(text):
            continue
        spec = policy.build_public_research_spec(text)
        if spec:
            msg_dt = _parse_iso(msg.get('created_at')) or now
            if spec['topic_key'] in opted_out_topics:
                continue
            if spec['intent'] == 'weather':
                city_cf = spec['entity'].casefold()
                if cancelled_weather_source(spec['entity'], text, message_order.get(msg['id']), msg_dt):
                    continue
                if city_cf in rescheduled_cities and not policy.is_explicit_immediate_weather_request(text):
                    continue
                if policy.is_trip_weather_too_distant(text, ref_dt=msg_dt, now_dt=now):
                    continue
            th = _touch_thread(
                spec['topic_key'], spec['topic_label'],
                heat_delta=2.0,
                evidence_id=msg['id'], verified=True, channel=msg.get('channel') or '',
            )
            if spec['query'] not in seen_queries:
                seen_queries.add(spec['query'])
                is_deferred = spec['topic_key'] in deferred_topics
                urgency = 0.25 if is_deferred else (0.80 if spec['intent'] == 'weather' else 0.60)
                research_candidates.append({
                    'kind': 'research',
                    'spec': spec,
                    'topic_key': spec['topic_key'],
                    'topic_label': spec['topic_label'],
                    'evidence_ids': [msg['id']],
                    'source_message_id': msg['id'],
                    'source_item_id': '',
                    'channel': msg.get('channel') or '',
                    'verified_owner': True,
                    'urgency': urgency,
                    'max_tier': 'L0' if is_deferred else 'L2',
                })
        elif _UNRESOLVED_QUESTION_RE.search(text) and not personal.SECRET.search(text):
            tkey = policy.canonical_topic_key(text)
            _touch_thread(tkey, text[:32], heat_delta=1.2, evidence_id=msg['id'], verified=True, channel=msg.get('channel') or '')

    # 2) Open / waiting items (deduplicated against source_message_id; rejects unverified post-creation title renames)
    open_items = snapshot.get('items', [])
    for item, title in _research_segments(open_items, 'title'):
        if not title or item.get('status') not in ('open', 'waiting'):
            continue
        ev_id = item.get('source_message_id') or item['id']
        verified_item = bool(item.get('title_verified_owner', item.get('source_verified_owner')))
        item_ch = item.get('source_channel') or ''
        # Do not read raw copied external document facts into external queries; use only title.
        eligible_source = item_ch not in ('inbox', 'dashboard')
        spec = None
        if eligible_source and (verified_item or not require_verified_sources) and not policy.is_explicit_no_research(title):
            spec = policy.build_public_research_spec(title)
        due_dt = _parse_iso(item.get('due_at'))
        urgent_due = bool(due_dt and timedelta(0) <= (due_dt - now) <= timedelta(hours=48))
        if spec:
            item_ref_dt = _parse_iso(item.get('updated_at')) or _parse_iso(item.get('created_at')) or now
            if spec['topic_key'] in opted_out_topics:
                spec = None
            elif spec['intent'] == 'weather':
                source_order = item.get('title_source_order', message_order.get(ev_id))
                if (spec['entity'].casefold() in rescheduled_cities
                        or cancelled_weather_source(spec['entity'], title, source_order, item_ref_dt, due_dt)):
                    spec = None
                elif policy.is_trip_weather_too_distant(title, ref_dt=item_ref_dt, now_dt=now, item_due_dt=due_dt):
                    spec = None
        if spec:
            th = _touch_thread(
                spec['topic_key'], spec['topic_label'],
                heat_delta=2.5 if urgent_due else 1.5,
                evidence_id=ev_id, verified=True, item_id=item['id'],
                channel=item_ch,
            )
            if spec['query'] not in seen_queries:
                seen_queries.add(spec['query'])
                is_deferred = (spec['topic_key'] in deferred_topics
                               or policy.is_topic_deferred_low_urgency(title, spec['entity'].split()))
                research_candidates.append({
                    'kind': 'research',
                    'spec': spec,
                    'topic_key': spec['topic_key'],
                    'topic_label': spec['topic_label'],
                    'evidence_ids': [ev_id],
                    'source_message_id': item.get('source_message_id') or '',
                    'source_item_id': item['id'],
                    'channel': item_ch,
                    'verified_owner': verified_item,
                    'urgency': 0.25 if is_deferred else (0.85 if urgent_due else 0.55),
                    'max_tier': 'L0' if is_deferred else 'L2',
                })
            else:
                for cand in research_candidates:
                    if cand['spec']['query'] == spec['query'] and cand['channel'] == item_ch:
                        if not cand.get('source_item_id'):
                            cand['source_item_id'] = item['id']
                        if ev_id not in cand['evidence_ids']:
                            cand['evidence_ids'].append(ev_id)
                        if urgent_due:
                            cand['urgency'] = max(cand['urgency'], 0.85)
        else:
            tkey = policy.canonical_topic_key(title)
            _touch_thread(
                tkey, title[:32], heat_delta=1.5 if urgent_due else 1.0,
                evidence_id=ev_id, verified=verified_item, item_id=item['id'],
                channel=item.get('source_channel') or '',
            )

    # 3) Recent MOA jobs (signals high-interest decision topics; NEVER read claim_token)
    for job in snapshot.get('moa_jobs', []):
        req = (job.get('request_text') or '').strip()
        if not req:
            continue
        ev_id = job.get('message_id') or job['id']
        spec = policy.build_public_research_spec(req)
        if spec:
            _touch_thread(
                spec['topic_key'], spec['topic_label'], heat_delta=1.8,
                evidence_id=ev_id, verified=bool(job.get('source_verified_owner')),
                channel=job.get('channel') or '',
            )
            for cand in research_candidates:
                if (job.get('source_verified_owner') and cand['channel'] == job.get('channel')
                        and cand['spec']['query'] == spec['query'] and ev_id not in cand['evidence_ids']):
                    cand['evidence_ids'].append(ev_id)

    # 4) Bounded Inbox entries (local activity / context cue ONLY; never send filenames or bodies to external search)
    for entry in snapshot.get('inbox_entries', []):
        summary_hint = (entry.get('title') or '').strip()
        if not summary_hint:
            continue
        tkey = policy.canonical_topic_key(summary_hint)
        _touch_thread(tkey, summary_hint[:32], heat_delta=0.6, evidence_id=entry['id'], verified=False)

    # Memories and feedback can corroborate an existing public thread locally.
    # They never originate research queries or authorize a delivery.
    public_threads = {policy.canonical_topic_key(c['topic_label']): c for c in research_candidates}
    for source, field in (('memories', 'text'), ('feedback', 'note')):
        for row in snapshot.get(source, []):
            hint = row.get(field) or ''
            if not hint or personal.SECRET.search(hint):
                continue
            candidate = public_threads.get(policy.canonical_topic_key(hint))
            if candidate:
                _touch_thread(
                    candidate['topic_key'], candidate['topic_label'], heat_delta=0.5,
                    evidence_id=row.get('source_message_id') or row['id'],
                )

    # 5) The store selects eligible stale tasks before applying the snapshot limit.
    stuck_candidates = []
    for item in snapshot['stuck_tasks']:
        title = (item.get('title') or '').strip()
        if not title or personal.SECRET.search(title):
            continue
        tkey = policy.canonical_topic_key(title)
        due_dt = _parse_iso(item.get('due_at'))
        if due_dt and due_dt < now:
            due_sh = policy.to_shanghai(due_dt)
            suggestion_text = f'「{title[:42]}」原定于 {due_sh.strftime("%Y-%m-%d %H:%M")}（北京时间），目前仍未完成，是否已处理或需要我帮你改期？'
        else:
            suggestion_text = f'「{title[:42]}」已经停了几天，要我先帮你拆出第一步清单或设个提醒吗？'
        stuck_candidates.append({
            'kind': 'followup_draft',
            'topic_key': tkey,
            'topic_label': title[:32],
            'title': f'推进卡住的事项：{title[:36]}',
            'suggestion_text': suggestion_text,
            'evidence_ids': [item.get('source_message_id') or item['id']],
            'source_message_id': item.get('source_message_id') or '',
            'source_item_id': item['id'],
            'channel': item.get('source_channel') or '',
            'verified_owner': bool(item.get('source_verified_owner')),
            'novelty': 0.50,
            'actionability': 0.70,
            'urgency': 0.55,
        })

    threads = sorted(threads_by_key.values(), key=lambda t: t['heat_score'], reverse=True)[:8]
    return threads, research_candidates[:3], stuck_candidates


class ProactiveEngine:
    """Orchestrates behavior synthesis, bounded research/capture, selective delivery, and opt-in scheduling."""

    def __init__(self, store, *, agent=None, web=None, harnesses=None, gemini_api=None, now=None,
                 metrics=None, summarizer=None, billing_access_checker=None):
        self.store = store
        self.agent = agent
        self.web = web
        self.harnesses = harnesses
        self.gemini_api = gemini_api
        self.now = now or (lambda: datetime.now(policy.SHANGHAI))
        self.metrics = metrics
        self._summarizer = summarizer
        self.billing_access_checker = billing_access_checker
        self.watch = None
        self.rsi = None
        self._local_lock = threading.Lock()
        self._sched_stop = threading.Event()
        self._sched_thread = None
        self._sched_lock = threading.Lock()

    def _current_time(self):
        return policy.to_shanghai(self.now())

    def _inc_metric(self, name, labels=None):
        if self.metrics is not None:
            try:
                self.metrics.inc(name, labels or {})
            except Exception:
                pass

    def _run_public_research(self, spec):
        """Execute strictly read-only public research OUTSIDE SQLite transactions."""
        query = policy.sanitize_outbound_query(spec.get('query'))
        if not query or self.web is None:
            return None
        retrieved_at = _utc_iso(self._current_time())
        sources = []
        raw_summary = ''
        if spec.get('intent') == 'weather' and hasattr(self.web, 'weather'):
            try:
                w = self.web.weather(spec['entity'])
            except Exception:
                return None
            if not isinstance(w, dict) or w.get('status') != 'ok' or not w.get('url'):
                return None
            if web_access.is_blocked_public_url(w['url']):
                return None
            raw_summary = str(w.get('text') or '').strip()[:600]
            sources.append({
                'title': str(w.get('title') or f"{spec['entity']} 公共天气预报")[:120],
                'url': w['url'],
                'retrieved_at': retrieved_at,
            })
        elif hasattr(self.web, 'search'):
            try:
                response = self.web.search(query)
            except Exception:
                return None
            if not isinstance(response, dict) or response.get('status') != 'ok':
                return None
            hits = response.get('results')
            if not isinstance(hits, list) or not hits:
                return None
            snippets = []
            for hit in hits[:3]:
                if not isinstance(hit, dict):
                    continue
                title = str(hit.get('title') or '').strip()[:140]
                url = str(hit.get('url') or hit.get('link') or '').strip()
                if url and web_access.is_blocked_public_url(url):
                    continue
                snippet = str(hit.get('snippet') or hit.get('text') or '').strip()[:260]
                if not title and not snippet:
                    continue
                if url:
                    sources.append({
                        'title': title or '公开来源',
                        'url': url,
                        'retrieved_at': retrieved_at,
                    })
                snippets.append(f'{title}：{snippet}' if title and snippet else (title or snippet))
            raw_summary = '；'.join(snippets)[:700]
        if not raw_summary or not sources:
            return None

        # Optional background-only constrained synthesis using ONLY public query + retrieved sources.
        polished = self._maybe_polish_public_research(query, sources, raw_summary)
        final_summary = (polished or raw_summary).strip()[:700]
        return {
            'query': query,
            'summary': final_summary,
            'sources': sources,
            'retrieved_at': retrieved_at,
            'content_hash': _dedupe_hash(spec['topic_key'], raw_summary),
        }

    def _is_tenant_mode(self):
        return bool(
            (self.agent is not None and getattr(self.agent, 'tenant_mode', False))
            or (self.store is not None and getattr(self.store, 'tenant_mode', False))
        )

    def _bg_gemini_api(self):
        if self._is_tenant_mode():
            return None
        if self.gemini_api is not None:
            return self.gemini_api
        return getattr(self.agent, 'gemini_api', None) if self.agent is not None else None

    def _maybe_polish_public_research(self, query, sources, raw_summary):
        """Optional background-priority polish that NEVER starves foreground chat and NEVER receives private data."""
        public_payload = {
            'query': query,
            'sources': [{'title': s['title'], 'url': s['url'], 'retrieved_at': s['retrieved_at']} for s in sources[:3]],
            'evidence': raw_summary[:600],
        }
        if self._summarizer is not None:
            try:
                out = self._summarizer(public_payload)
                if isinstance(out, str) and out.strip():
                    return out.strip()[:600]
            except Exception:
                return None
            return None

        # Only invoke a background-isolated target (or tenant's own pinned model) with strict 14s total deadline and NO failover.
        tenant_mode = self._is_tenant_mode()
        h_ref = None if tenant_mode else (
            self.harnesses or (getattr(self.agent, 'harnesses', None) if self.agent is not None else None)
        )
        gapi = None if tenant_mode else self._bg_gemini_api()
        call_deadline = time.monotonic() + POLISH_TIMEOUT_SECONDS
        route = harnesses_mod.resolve_background_target(
            entry='proactive',
            tenant_mode=tenant_mode,
            harnesses=h_ref,
            gemini_api=gapi,
            deadline=call_deadline,
            check_health=True,
        )
        post_rem = call_deadline - time.monotonic()
        if post_rem < 1.0:
            return None
        msgs = [
            {
                'role': 'system',
                'content': (
                    '你是后台只读公开资料整理助手。仅根据下面提供的公开检索证据，提炼 2～3 句简洁中文要点'
                    '（不超过 180 字），不得编造未出现的事实。只输出合法裸 JSON：{"reply":"简洁要点","actions":[]}。'
                ),
            },
            {'role': 'user', 'content': json.dumps(public_payload, ensure_ascii=False)},
        ]
        plan = None
        try:
            if route['kind'] == 'tenant_default':
                if getattr(self.agent, 'tenant_mode', False) and self.agent.model_configured():
                    plan = self.agent._default_model_request(msgs, timeout=post_rem)
            elif route['kind'] == 'gemini_api' and gapi is not None:
                plan = gapi.chat(msgs, timeout=post_rem, priority='background', no_fallback=True,
                                 expected_origin=route['origin'])
            elif route['kind'] == 'harness' and h_ref is not None:
                plan = h_ref.run(
                    route['target'], msgs, timeout=post_rem, priority='background', no_fallback=True,
                )
        except Exception:
            return None
        if (time.monotonic() < call_deadline and isinstance(plan, dict)
                and isinstance(plan.get('reply'), str) and plan['reply'].strip()):
            return plan['reply'].strip()[:500]
        return None

    def run_cycle(self, *, trigger='scheduler', force_ignore_interval=False):
        """Execute one lease-protected, transaction-safe proactive reflection cycle."""
        now_dt = self._current_time()
        now_iso = _utc_iso(now_dt)
        if self.billing_access_checker is not None:
            try:
                self.billing_access_checker()
            except Exception:
                self._inc_metric('pa_proactive_runs_total', {'result': 'billing_blocked'})
                return {'ok': True, 'ran': False, 'reason': 'billing_blocked', 'actions': []}
        cfg = self.store.proactive_config()
        if cfg['level'] == 'off':
            self.store.record_proactive_run_result(now_iso, 'level_off', trigger=trigger)
            self._inc_metric('pa_proactive_runs_total', {'result': 'blocked'})
            return {'ok': True, 'ran': False, 'reason': 'level_off', 'actions': []}

        if not force_ignore_interval:
            last_run = self.store.latest_proactive_run(exclude_prefix='watch:')
            last_done = _parse_iso((last_run or {}).get('completed_at'))
            if last_done is not None:
                min_gap = timedelta(minutes=int(cfg.get('interval_minutes', pcmd.DEFAULT_INTERVAL_MINUTES)))
                if (now_dt.astimezone(timezone.utc) - last_done) < min_gap:
                    return {'ok': True, 'ran': False, 'reason': 'interval_not_due', 'actions': []}

        if not self._local_lock.acquire(blocking=False):
            self._inc_metric('pa_proactive_runs_total', {'result': 'rejected'})
            return {'ok': True, 'ran': False, 'reason': 'lease_busy', 'actions': []}

        lease_id = None
        try:
            lease_id = self.store.claim_proactive_run_lease(now_iso, ttl_seconds=LEASE_TTL_SECONDS, trigger=trigger)
            if not lease_id:
                self._inc_metric('pa_proactive_runs_total', {'result': 'rejected'})
                return {'ok': True, 'ran': False, 'reason': 'lease_busy', 'actions': []}

            # Phase 1: Snapshot bounded read-only behavior inputs + memory revision guard.
            mem_ver_before = self.store.memory_context_version()
            mem_enabled_before = self.store.memory_enabled()
            snapshot = self.store.proactive_behavior_snapshot(
                now_iso=now_iso,
                window_hours=DEFAULT_SCAN_WINDOW_HOURS,
                extended_days=EXTENDED_SCAN_WINDOW_DAYS,
            )
            if not mem_enabled_before:
                snapshot['messages'] = []
                snapshot['memory_messages'] = []
            threads, research_cands, stuck_cands = _extract_research_and_thread_candidates(
                snapshot, now_dt, require_verified_sources=True,
            )
            deferred_topics, _, _ = _collect_research_modifiers(snapshot.get('messages', []), now_dt)
            mem_source_msgs = snapshot.get('memory_messages') if 'memory_messages' in snapshot else snapshot.get('messages', [])
            mem_cands = _extract_memory_candidates(mem_source_msgs) if mem_enabled_before else []
            hygiene_cands = (
                personal.detect_memory_hygiene_candidates(
                    snapshot.get('memories', []), snapshot.get('memory_source_texts', {}),
                )
                if mem_enabled_before else []
            )
            loop_cands = _extract_open_loop_candidates(snapshot.get('messages', []), snapshot.get('items', []))
            local_advisories = (
                _extract_schedule_overlap_advisories(snapshot.get('messages', []), snapshot.get('items', []), now_dt)
                + (_extract_passport_advisories(snapshot.get('messages', []), snapshot.get('memories', []), now_dt)
                   if mem_enabled_before else [])
                + _extract_self_correction_advisories(snapshot.get('messages', []), snapshot.get('items', []))
                + _extract_inbox_reference_advisories(snapshot.get('items', []), snapshot.get('inbox_entries', []), now_dt)
            )

            # Phase 2: Perform strictly read-only public web research OUTSIDE any SQLite transaction.
            researched = []
            for cand in research_cands:
                if self.store.memory_context_version() != mem_ver_before or self.store.proactive_config()['level'] == 'off':
                    break
                # Skip muted or cooled-down topics before making any external network call!
                tstate = self.store.get_proactive_thread(cand['topic_key'])
                if tstate and tstate.get('muted_until') and now_dt < policy.to_shanghai(tstate['muted_until']):
                    continue
                if tstate and tstate.get('last_surfaced_at'):
                    elapsed = (now_dt - policy.to_shanghai(tstate['last_surfaced_at'])).total_seconds()
                    if elapsed < policy.TOPIC_COOLDOWN_SECONDS:
                        continue
                # Skip if we already prepared a fresh brief for this topic recently.
                if self.store.has_fresh_proactive_brief(cand['topic_key'], now_iso):
                    continue
                res = self._run_public_research(cand['spec'])
                if res is not None:
                    researched.append((cand, res))

            # Phase 3: Atomic commit with strict re-validation of memory state, policy gates, and dedupe.
            created_actions = []
            decision_reason = 'no_candidates'
            with self.store.transaction():
                now_dt = self._current_time()
                now_iso = _utc_iso(now_dt)
                if not self.store.proactive_run_lease_active(lease_id, now_iso):
                    return {'ok': True, 'ran': False, 'reason': 'lease_expired', 'actions': []}
                cfg_now = self.store.proactive_config()
                if cfg_now['level'] == 'off':
                    self.store.finish_proactive_run_lease(lease_id, now_iso, 'level_off')
                    return {'ok': True, 'ran': False, 'reason': 'level_off', 'actions': []}

                mem_enabled_now = self.store.memory_enabled()
                mem_ver_now = self.store.memory_context_version()
                if mem_ver_now != mem_ver_before:
                    self.store.finish_proactive_run_lease(lease_id, now_iso, 'context_changed')
                    return {'ok': True, 'ran': False, 'reason': 'context_changed', 'actions': []}

                # The owner may report a new location while public research is in flight.
                travel_zones = self.store.active_travel_zones(now_dt) if researched else []
                tenant_mode = getattr(self.agent, 'tenant_mode', False) or getattr(self.store, 'tenant_mode', False)
                rsi_prof = None if tenant_mode else (
                    self.store.active_rsi_profile() if hasattr(self.store, 'active_rsi_profile') else None
                )
                rsi_cd_mult = rsi_policy.effective_cooldown_multiplier(rsi_prof) if rsi_prof is not None else 1.0
                # Reconcile cross-scan cancellations/completions & later topic deferrals atomically.
                for cm in _chrono_verified_messages(snapshot.get('messages', [])):
                    txt = (cm.get('text') or '').strip()
                    if txt and policy.classify_open_loop_resolution(txt):
                        self.store.invalidate_resolved_followup_drafts_for_text(
                            txt, resolver_message_id=cm['id'], now_iso=now_iso,
                        )
                for dt_key in sorted(deferred_topics):
                    self.store.downgrade_deferred_research_topic(dt_key, now_iso=now_iso)

                # Upsert active threads
                for th in threads:
                    self.store.upsert_proactive_thread(
                        topic_key=th['topic_key'],
                        topic=th['topic'],
                        summary=th['topic'],
                        evidence_ids=th['evidence_ids'],
                        heat_score=th['heat_score'],
                        now_iso=now_iso,
                    )

                # A) Process Smart Memory Candidates (skip duplicates/excluded/muted BEFORE enforcing max-2 cap)
                if mem_enabled_before and mem_enabled_now:
                    created_mem_actions = 0
                    for mc in mem_cands:
                        if created_mem_actions >= 2:
                            break
                        rec = self.store.record_auto_memory_with_action(
                            source_message_id=mc['source_message_id'],
                            text=mc['fact_text'],
                            topic=mc['topic'],
                            channel=mc.get('channel') or '',
                            topic_key=mc.get('topic_key') or '',
                            confidence=mc.get('confidence', 0.88),
                            evidence_ids=mc.get('evidence_ids') or [mc['source_message_id']],
                            require_completed_source=True,
                            now_iso=now_iso,
                            action_expiry_hours=ACTION_EXPIRY_HOURS,
                            respect_muted_topic=True,
                            initial_status='ready',
                        )
                        if rec.get('status') == 'auto_inserted':
                            created_actions.append(rec['action'])
                            created_mem_actions += 1
                            decision_reason = 'ok_memory_auto'
                        elif rec.get('status') == 'draft_created':
                            created_actions.append(rec['action'])
                            created_mem_actions += 1
                            decision_reason = 'ok_memory_draft'

                    # A2) Confirmable legacy memory hygiene drafts (at most 1 per cycle; NEVER auto-mutate)
                    for hc in hygiene_cands:
                        revision = _dedupe_hash(
                            hc['hygiene_type'], hc['expected_text'], hc['expected_updated_at'],
                            hc['proposed_text'], hc.get('overlap_memory_id'), hc.get('expected_overlap_updated_at'),
                        )
                        dedupe_key = f"hygiene:{hc['target_memory_id']}:{revision}"
                        if self.store.proactive_action_exists(dedupe_key):
                            continue
                        tkey = policy.canonical_topic_key(hc['proposed_text'])
                        tstate = self.store.get_proactive_thread(tkey)
                        if tstate and tstate.get('muted_until') and now_dt < policy.to_shanghai(tstate['muted_until']):
                            continue
                        if hc['hygiene_type'] == 'strip_question_noise':
                            title = f"建议清理记忆问句：{hc['proposed_text'][:30]}"
                            result_text = (
                                f"发现旧记忆「{hc['expected_text'][:48]}」混入了问句（原出处：「{hc['source_excerpt'][:48]}」），"
                                f"建议修订为仅保留陈述「{hc['proposed_text'][:48]}」"
                                f"（发 /proactive confirm {{id}} 确认修订，或 /proactive dismiss {{id}} 忽略）。"
                            )
                        else:
                            title = f"建议合并重叠记忆：{hc['expected_text'][:28]}"
                            result_text = (
                                f"发现两条重叠的职业/项目记忆：「{hc['expected_text'][:42]}」（原出处：「{hc['source_excerpt'][:42]}」）"
                                f"与较完整的「{hc['proposed_text'][:48]}」，是否归档旧短条并保留后者？"
                                f"（发 /proactive confirm {{id}} 确认，或 /proactive dismiss {{id}} 忽略）。"
                            )
                        ev_ids = [e for e in (hc.get('source_message_id'), hc.get('overlap_source_message_id')) if e]
                        act = self.store.create_proactive_action(
                            topic_key=tkey,
                            kind='memory_hygiene',
                            tier='L1',
                            status='ready',
                            title=title,
                            result_text=result_text,
                            dedupe_key=dedupe_key,
                            evidence_ids=ev_ids,
                            source_channel='proactive',
                            payload={
                                'hygiene_type': hc['hygiene_type'],
                                'target_memory_id': hc['target_memory_id'],
                                'overlap_memory_id': hc.get('overlap_memory_id') or '',
                                'expected_text': hc['expected_text'],
                                'expected_updated_at': hc['expected_updated_at'],
                                'expected_overlap_text': hc.get('expected_overlap_text') or '',
                                'expected_overlap_updated_at': hc.get('expected_overlap_updated_at') or '',
                                'proposed_text': hc['proposed_text'],
                                'proposed_topic': hc['proposed_topic'],
                                'source_message_id': hc.get('source_message_id') or '',
                                'source_excerpt': hc.get('source_excerpt') or '',
                            },
                            expires_at=_utc_iso(now_dt + timedelta(hours=BRIEF_EXPIRY_HOURS)),
                            memory_context_version=self.store.memory_context_version(),
                            now_iso=now_iso,
                        )
                        created_actions.append(act)
                        if decision_reason == 'no_candidates':
                            decision_reason = 'ok_memory_hygiene'
                        break

                # B) Process Public Research Results (L0 brief + policy-gated L1/L2)
                for cand, res in researched:
                    # Recheck linked item still open before committing!
                    source_fresh = True
                    if cand.get('source_item_id'):
                        try:
                            it = self.store.get_item(cand['source_item_id'])
                            if it['status'] not in ('open', 'waiting'):
                                source_fresh = False
                        except KeyError:
                            source_fresh = False
                    if not source_fresh:
                        decision_reason = 'suppressed_source_stale'
                        continue

                    # Check if an identical summary was already delivered for this topic (no novelty!)
                    if self.store.proactive_brief_hash_seen(cand['topic_key'], res['content_hash']):
                        decision_reason = 'suppressed_no_novelty'
                        continue

                    novelty = 0.85
                    actionability = 0.78 if cand['spec']['intent'] == 'weather' else 0.72
                    urgency = cand.get('urgency', 0.60)
                    val_score = policy.compute_value_score(
                        novelty=novelty, actionability=actionability, urgency=urgency,
                    )
                    quota = self.store.proactive_quota_state(now_dt)
                    tstate = self.store.get_proactive_thread(cand['topic_key'])
                    last_act = self.store.proactive_last_owner_activity()
                    if tenant_mode:
                        ws_row = self.store.db.execute("SELECT value FROM meta WHERE key='wechat_sender'").fetchone()
                        l2_ok = bool(getattr(self.agent, 'tenant_wechat_enabled', False) and ws_row and (ws_row['value'] or '').strip())
                    else:
                        l2_ok = True
                    gate = policy.evaluate_l2_gate(
                        now=now_dt,
                        config=cfg_now,
                        thread_state=tstate,
                        quota_state=quota,
                        last_owner_activity_at=last_act,
                        value_score=val_score,
                        novelty=novelty,
                        actionability=actionability,
                        verified_owner_evidence=bool(cand.get('verified_owner')),
                        l2_delivery_enabled=l2_ok,
                        source_fresh=source_fresh,
                        extra_quiet_zones=travel_zones,
                        rsi_profile=rsi_prof,
                        kind='research',
                        urgency=urgency,
                    )
                    dedupe_key = f"research:{cand['topic_key']}:{res['content_hash']}"
                    if self.store.proactive_action_exists(dedupe_key):
                        continue

                    src_footer = ''
                    if res['sources']:
                        s0 = res['sources'][0]
                        src_footer = f"\n参考来源：{s0['title']}（{s0['url']}）"
                    brief_text = f"顺手查了「{cand['topic_label']}」的最新公开信息：\n{res['summary']}{src_footer}"

                    if cand.get('max_tier') == 'L0':
                        if gate['reason'] not in ('topic_muted', 'level_off', 'source_stale'):
                            act = self.store.create_proactive_action(
                                topic_key=cand['topic_key'],
                                kind='research',
                                tier='L0',
                                status='ready',
                                title=cand['topic_label'],
                                result_text=brief_text,
                                dedupe_key=dedupe_key,
                                evidence_ids=cand['evidence_ids'],
                                source_channel=cand.get('channel') or '',
                                source_item_id=cand.get('source_item_id') or '',
                                payload={
                                    'query': res['query'],
                                    'summary': res['summary'],
                                    'sources': res['sources'],
                                    'content_hash': res['content_hash'],
                                    'value_score': val_score,
                                    'gate_reason': 'owner_deferred_l0',
                                },
                                expires_at=_utc_iso(now_dt + timedelta(hours=BRIEF_EXPIRY_HOURS)),
                                memory_context_version=mem_ver_now,
                                now_iso=now_iso,
                            )
                            created_actions.append(act)
                        decision_reason = 'ok_l0_deferred'
                    elif gate['decision'] == 'allow_l2':
                        act = self.store.create_proactive_action(
                            topic_key=cand['topic_key'],
                            kind='research',
                            tier='L2',
                            status='pending_delivery',
                            title=cand['topic_label'],
                            result_text=brief_text,
                            dedupe_key=dedupe_key,
                            evidence_ids=cand['evidence_ids'],
                            source_channel=cand.get('channel') or '',
                            source_item_id=cand.get('source_item_id') or '',
                            payload={
                                'query': res['query'],
                                'summary': res['summary'],
                                'sources': res['sources'],
                                'content_hash': res['content_hash'],
                                'value_score': val_score,
                                'urgency': float(urgency),
                                'gate_reason': gate['reason'],
                            },
                            expires_at=_utc_iso(now_dt + timedelta(hours=ACTION_EXPIRY_HOURS)),
                            memory_context_version=mem_ver_now,
                            now_iso=now_iso,
                        )
                        self.store.create_proactive_delivery(
                            action_id=act['id'],
                            topic_key=cand['topic_key'],
                            text=brief_text,
                            now_iso=now_iso,
                        )
                        created_actions.append(act)
                        decision_reason = 'ok_l2_queued'
                    elif gate['decision'] in ('defer_l1', 'defer_later'):
                        in_quiet_now = policy.is_in_quiet_hours(now_dt, cfg_now.get('quiet_hours'), extra_zones=travel_zones)
                        tier = 'L0' if (gate['decision'] == 'defer_later' or in_quiet_now) else 'L1'
                        act = self.store.create_proactive_action(
                            topic_key=cand['topic_key'],
                            kind='research',
                            tier=tier,
                            status='ready',
                            title=cand['topic_label'],
                            result_text=brief_text,
                            dedupe_key=dedupe_key,
                            evidence_ids=cand['evidence_ids'],
                            source_channel=cand.get('channel') or '',
                            source_item_id=cand.get('source_item_id') or '',
                            payload={
                                'query': res['query'],
                                'summary': res['summary'],
                                'sources': res['sources'],
                                'content_hash': res['content_hash'],
                                'value_score': val_score,
                                'urgency': float(urgency),
                                'gate_reason': gate['reason'],
                            },
                            expires_at=_utc_iso(now_dt + timedelta(hours=BRIEF_EXPIRY_HOURS)),
                            memory_context_version=mem_ver_now,
                            now_iso=now_iso,
                        )
                        created_actions.append(act)
                        decision_reason = f"deferred_{gate['reason']}"
                    else:
                        # Store silent L0 brief for zero-disturbance context lookup unless muted/off/stale.
                        if gate['reason'] not in ('topic_muted', 'level_off', 'source_stale'):
                            act = self.store.create_proactive_action(
                                topic_key=cand['topic_key'],
                                kind='research',
                                tier='L0',
                                status='ready',
                                title=cand['topic_label'],
                                result_text=brief_text,
                                dedupe_key=dedupe_key,
                                evidence_ids=cand['evidence_ids'],
                                source_channel=cand.get('channel') or '',
                                source_item_id=cand.get('source_item_id') or '',
                                payload={
                                    'query': res['query'],
                                    'summary': res['summary'],
                                    'sources': res['sources'],
                                    'content_hash': res['content_hash'],
                                    'value_score': val_score,
                                    'gate_reason': gate['reason'],
                                },
                                expires_at=_utc_iso(now_dt + timedelta(hours=BRIEF_EXPIRY_HOURS)),
                                memory_context_version=mem_ver_now,
                                now_iso=now_iso,
                            )
                            created_actions.append(act)
                        decision_reason = f"suppressed_{gate['reason']}"

                # C) Open-loop / stuck-item follow-up drafts (L1 piggyback only, never spam L2)
                created_followups = 0
                for fc in loop_cands + stuck_cands:
                    if created_followups >= 2:
                        break
                    src_item_id = fc.get('source_item_id') or ''
                    if src_item_id and not self.store.is_stuck_task_eligible(src_item_id, now=now_dt):
                        continue
                    tstate = self.store.get_proactive_thread(fc['topic_key'])
                    if tstate and tstate.get('muted_until') and now_dt < policy.to_shanghai(tstate['muted_until']):
                        continue
                    if tstate and tstate.get('last_surfaced_at'):
                        elapsed = (now_dt - policy.to_shanghai(tstate['last_surfaced_at'])).total_seconds()
                        if elapsed < policy.topic_cooldown_seconds(tstate, multiplier=rsi_cd_mult):
                            continue
                    if self.store.has_active_or_recent_followup(fc['topic_key'], src_item_id, now=now_dt):
                        continue
                    # Each lease is unique even when maintenance and a rescan share a second.
                    dedupe_key = f"followup:{lease_id}:{src_item_id or fc['topic_key']}"
                    fu_tier = 'L0' if (rsi_prof is not None and rsi_policy.effective_kind_cap(rsi_prof, 'followup_draft') == 'L0') else 'L1'
                    act = self.store.create_proactive_action(
                        topic_key=fc['topic_key'],
                        kind='followup_draft',
                        tier=fu_tier,
                        status='ready',
                        title=fc['title'],
                        result_text=fc['suggestion_text'],
                        dedupe_key=dedupe_key,
                        evidence_ids=fc['evidence_ids'],
                        source_channel=fc.get('channel') or '',
                        source_item_id=src_item_id,
                        payload={'title': fc['title']},
                        expires_at=_utc_iso(now_dt + timedelta(hours=ACTION_EXPIRY_HOURS)),
                        memory_context_version=mem_ver_now,
                        now_iso=now_iso,
                    )
                    created_followups += 1
                    created_actions.append(act)
                    if decision_reason == 'no_candidates':
                        decision_reason = 'ok_l1_followup'

                # C2) Local-only informational advisories (schedule overlap, passport <180d, self-correction L0, inbox ref L0)
                self.store.invalidate_cancelled_advisories(now_iso)
                created_advisories = 0
                for adv in local_advisories:
                    if created_advisories >= 3:
                        break
                    if self.store.proactive_action_exists(adv['dedupe_key']) or self.store.advisory_plan_cancelled(adv):
                        continue
                    tstate = self.store.get_proactive_thread(adv['topic_key'])
                    if tstate and tstate.get('muted_until') and now_dt < policy.to_shanghai(tstate['muted_until']):
                        continue
                    adv_tier = adv['tier']
                    if adv_tier == 'L1' and rsi_prof is not None and rsi_policy.effective_kind_cap(rsi_prof, 'local_advisory') == 'L0':
                        adv_tier = 'L0'
                    act = self.store.create_proactive_action(
                        topic_key=adv['topic_key'],
                        kind='local_advisory',
                        tier=adv_tier,
                        status='ready',
                        title=adv['title'],
                        result_text=adv['result_text'],
                        dedupe_key=adv['dedupe_key'],
                        evidence_ids=adv['evidence_ids'],
                        source_channel=adv.get('source_channel') or '',
                        source_item_id=adv.get('source_item_id') or '',
                        payload=adv['payload'],
                        expires_at=_utc_iso(now_dt + timedelta(hours=BRIEF_EXPIRY_HOURS)),
                        memory_context_version=mem_ver_now,
                        now_iso=now_iso,
                    )
                    created_advisories += 1
                    created_actions.append(act)
                    if decision_reason == 'no_candidates':
                        decision_reason = f"ok_{adv['tier'].lower()}_local_advisory"

                # D) Implicit L1 Watch topic suggestion (asks once before adding; never silently subscribes)
                if self.watch is not None:
                    for ws in self.watch.discover_implicit_watch_suggestions(snapshot, now_dt):
                        dedupe_key = f"watch_suggest:{ws['topic_key']}"
                        ws_tier = 'L0' if (rsi_prof is not None and rsi_policy.effective_kind_cap(rsi_prof, 'watch_suggest') == 'L0') else 'L1'
                        act = self.store.create_proactive_action(
                            topic_key=ws['topic_key'],
                            kind='watch_suggest',
                            tier=ws_tier,
                            status='ready',
                            title=f"建议开启盯盘：{ws['display_name']}",
                            result_text=(
                                f"留意到你最近多次关注「{ws['display_name']}」，要我帮你长期盯着它的重要公开动态吗？"
                                f"（发 /proactive confirm {{id}} 确认开启，或 /proactive dismiss {{id}} 忽略）"
                            ),
                            dedupe_key=dedupe_key,
                            evidence_ids=ws['evidence_ids'],
                            source_channel='proactive',
                            payload={
                                'topic_key': ws['topic_key'],
                                'display_name': ws['display_name'],
                                'raw_spec': ws.get('raw_spec') or ws['display_name'],
                            },
                            expires_at=_utc_iso(now_dt + timedelta(hours=72)),
                            memory_context_version=mem_ver_now,
                            now_iso=now_iso,
                        )
                        created_actions.append(act)
                        if decision_reason == 'no_candidates':
                            decision_reason = 'ok_l1_watch_suggest'

                self.store.finish_proactive_run_lease(lease_id, now_iso, decision_reason)

            self._inc_metric('pa_proactive_runs_total', {'result': 'ok'})
            for act in created_actions:
                self._inc_metric('pa_proactive_actions_total', {'kind': act['kind'], 'state': act['tier'].lower()})
            return {'ok': True, 'ran': True, 'reason': decision_reason, 'actions': created_actions}
        except Exception:
            if lease_id:
                try:
                    self.store.finish_proactive_run_lease(lease_id, _utc_iso(self._current_time()), 'error')
                except Exception:
                    pass
            self._inc_metric('pa_proactive_runs_total', {'result': 'error'})
            raise
        finally:
            self._local_lock.release()

    def start_scheduler(self, *, initial_delay_seconds=60.0, tick_seconds=900.0):
        """Start the single opt-in background scheduler thread (production serve ONLY)."""
        with self._sched_lock:
            if self._sched_thread is not None and self._sched_thread.is_alive():
                return False
            self._sched_stop.clear()
            init_delay = max(0.0, float(initial_delay_seconds))
            tick = max(1.0, float(tick_seconds))

            def _loop():
                if init_delay > 0 and self._sched_stop.wait(init_delay):
                    return
                while not self._sched_stop.is_set():
                    try:
                        self.run_cycle(trigger='scheduler', force_ignore_interval=False)
                    except Exception:
                        pass
                    if self.watch is not None and not self._sched_stop.is_set():
                        try:
                            self.watch.run_cycle(mode='run', trigger='scheduler', force_ignore_interval=False)
                        except Exception:
                            pass
                    if self.rsi is not None and not getattr(self.store, 'tenant_mode', False) and not self._sched_stop.is_set():
                        try:
                            self.rsi.run_cycle(trigger='scheduler', force=False)
                        except Exception:
                            pass
                    if self._sched_stop.wait(tick):
                        break

            self._sched_thread = threading.Thread(target=_loop, name='pa-proactive-scheduler', daemon=True)
            self._sched_thread.start()
            return True

    def stop_scheduler(self, timeout=None):
        with self._sched_lock:
            thread = self._sched_thread
            self._sched_stop.set()
        if self.watch is not None:
            self.watch.stop_worker(timeout=timeout)
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    def scheduler_running(self):
        with self._sched_lock:
            return bool(self._sched_thread is not None and self._sched_thread.is_alive())
