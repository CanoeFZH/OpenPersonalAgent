"""Deterministic host-only /rsi command parser and zero-PII formatters (PA-151).

Never exposes raw owner messages, filenames, URLs, or personal memories, and never grants deploy authority.
"""
from __future__ import annotations

import re

from . import rsi_policy

_PREFIX_RE = re.compile(r'^/rsi(?:\s+|[:：]\s*|(?=[^\x00-\x7f])|$)(.*)$', re.IGNORECASE | re.DOTALL)
_REV_ID_RE = re.compile(r'^#?(?:v-?)?(\d{1,6})$', re.ASCII | re.IGNORECASE)

MODE_LABELS = {
    'auto': '自动调优（红线内生效，支持一键回滚）',
    'confirm': '草稿确认（生成提案，需 /rsi apply 生效）',
    'shadow': '影子演练（仅记录提案，不改变线上行为）',
    'off': '已关闭（完全保持基线）',
}

STATUS_LABELS = {
    'applied': '已生效',
    'pending': '待确认',
    'shadow': '影子记录',
    'rolled_back': '已回滚',
    'superseded': '已被新版本替代',
    'invalidated_privacy': '已随遗忘/清空失效',
}


def normalize_revision_id(raw: str) -> str:
    text = (raw or '').strip()
    m = _REV_ID_RE.fullmatch(text)
    if not m:
        return ''
    num = int(m.group(1))
    if num <= 0:
        return ''
    return f'V-{num:03d}'


def parse_rsi_command(text: str):
    """Return (action, arg) if text is a /rsi control command, else None."""
    cleaned = (text or '').strip()
    m = _PREFIX_RE.match(cleaned)
    if not m:
        return None
    if '\n' in cleaned or '\r' in cleaned:
        return ('invalid', '命令须为单行')
    rest = (m.group(1) or '').strip()
    if not rest:
        return ('status', '')
    parts = rest.split(None, 1)
    head = parts[0].lower()
    tail = parts[1].strip() if len(parts) > 1 else ''

    if head in ('status', '状态'):
        return ('status', '') if not tail else ('invalid', tail[:40])
    if head in ('help', '帮助', '?'):
        return ('help', '')
    if head in ('report', 'diff', '报告', '详情'):
        return ('report', '') if not tail else ('invalid', tail[:40])
    if head in ('run', 'now', '触发', '立即进化'):
        return ('run', '') if not tail else ('invalid', tail[:40])
    if head in ('cases', 'case', '用例', '合成用例'):
        return ('cases', '') if not tail else ('invalid', tail[:40])
    if head in ('apply', '应用', '确认'):
        if not tail:
            return ('apply', '')
        rid = normalize_revision_id(tail)
        return ('apply', rid) if rid else ('invalid_id', tail[:40])
    if head in ('rollback', 'undo', '回滚', '回退'):
        if not tail:
            return ('rollback', '')
        if tail.lower() in ('baseline', 'base', 'reset', '基线', '默认'):
            return ('rollback', 'baseline')
        rid = normalize_revision_id(tail)
        return ('rollback', rid) if rid else ('invalid_id', tail[:40])
    if head in ('off', '关闭', '暂停'):
        return ('mode_set', 'off') if not tail else ('invalid', tail[:40])
    if head in ('mode', '模式'):
        if not tail:
            return ('status', '')
        low = tail.lower()
        mode_map = {
            'auto': 'auto', '自动': 'auto',
            'confirm': 'confirm', '确认': 'confirm',
            'shadow': 'shadow', '影子': 'shadow',
            'off': 'off', '关闭': 'off',
        }
        target = mode_map.get(low)
        return ('mode_set', target) if target else ('invalid_mode', tail[:40])
    return ('invalid', rest[:40])


def format_help() -> str:
    return (
        '基于用户数据的自进化（/rsi，仅宿主机本人独立纯文字可用）：\n'
        '· /rsi — 查看当前自进化模式、生效策略版本与合成用例数\n'
        '· /rsi report — 查看当前策略参数、脱敏聚合指标与 Playbook 规则\n'
        '· /rsi run — 立即基于近期脱敏行为信号运行一轮 L1/L2 自进化评估\n'
        '· /rsi apply [V-001] — 应用待确认（或指定）策略版本\n'
        '· /rsi rollback [V-001|baseline] — 一键回滚至上一版本、指定版本或干净基线\n'
        '· /rsi mode auto|confirm|shadow|off — 切换自动调优 / 确认生效 / 影子演练 / 关闭\n'
        '· /rsi cases — 查看零 PII 合成回归候选 Case 列表（RS-NNN）\n'
        '说明：L1 策略严格受安全红线约束（不放宽隐私与每日推送上限）；开源版 L3 采用离线 Base-vs-Head 指标门禁（不自动发起线上 PR/部署）。'
    )


def format_status(st: dict) -> str:
    cfg = st.get('config') or {}
    prof = rsi_policy.clamp_policy_profile(st.get('active_profile'))
    mode = cfg.get('mode', 'off')
    active_rev = st.get('active_revision')
    rev_label = active_rev['id'] if active_rev else '基线（未叠加载荷）'
    thresh = rsi_policy.effective_l2_threshold(prof)
    return (
        '自进化（RSI）运行状态（仅宿主机生效）：\n'
        f"· 模式：{mode}（{MODE_LABELS.get(mode, mode)}）\n"
        f"· 当前生效版本：{rev_label}（历史共 {st.get('total_revisions', 0)} 版，待确认 {st.get('pending_revisions', 0)} 版）\n"
        f"· 有效 L2 阈值：{thresh:.2f}（红线 0.55–0.75） · 话题冷却倍率：{prof['topic_cooldown_multiplier']:.1f}x\n"
        f"· 记忆写入保护：{'草稿确认' if prof['memory_capture_caution'] else '沿用默认'} · Playbook 提示：{len(prof['playbook_hints'])} 条\n"
        f"· 零 PII 合成回归用例：{st.get('active_synthetic_cases', 0)} 条\n"
        f"· L3 自动 PR 升级：{'开启' if cfg.get('l3_auto_pr_available') and cfg.get('auto_escalate_l3') else '不可用（开源版使用离线 Base-vs-Head 指标门禁）'}\n"
        '发送 /rsi report 查看详情，/rsi rollback 一键回滚，/rsi help 查看全部命令。'
    )


def format_report(st: dict, revisions: list[dict]) -> str:
    cfg = st.get('config') or {}
    prof = rsi_policy.clamp_policy_profile(st.get('active_profile'))
    lines = [
        f"RSI 自进化详情报告（模式：{cfg.get('mode', 'off')}，隐私代际：{cfg.get('privacy_epoch', 0)}）：",
        f"· L2 价值阈值：{rsi_policy.effective_l2_threshold(prof):.2f}（基线 0.55，增量 +{prof['value_threshold_delta']:.2f}）",
        f"· 话题冷却倍率：{prof['topic_cooldown_multiplier']:.1f}x（基线 1.0x，上限 3.0x）",
        f"· 分类档位收紧：{prof['kind_tier_caps'] or '无（沿用默认）'}",
        f"· 活跃推送小时（上海）：{prof['preferred_active_hours'] or '未限制（样本不足或全天均匀）'}",
        f"· 自动记忆保守确认：{'开启' if prof['memory_capture_caution'] else '关闭'}",
    ]
    hints = rsi_policy.render_playbook_hint_texts(prof)
    if hints:
        lines.append('· 当前生效 Playbook 行为提示：')
        for h in hints:
            lines.append(f"  - [{h['id']}] {h['text']}")
    else:
        lines.append('· 当前生效 Playbook 行为提示：无')
    if revisions:
        lines.append('\n最近策略版本：')
        for r in revisions[:5]:
            st_label = STATUS_LABELS.get(r['status'], r['status'])
            lines.append(f"· {r['id']} [{st_label}/{r['mode']}] {r.get('reason_summary', '')[:90]}")
    return '\n'.join(lines)


def format_cases(cases: list[dict]) -> str:
    if not cases:
        return '暂无零 PII 合成回归候选 Case。当近期行为信号出现重复忽略/撤销聚类时会自动生成。'
    lines = ['零 PII 合成回归候选 Case（严格脱敏模板，不含任何私人原文）：']
    for item in cases[:10]:
        line = (
            f"· {item['id']} [{item['issue_code']}] 频次 {item['evidence_count']}（{item['distinct_days']} 天）"
            f" · 模板 {item['template_id']}"
        )
        if item.get('review_id'):
            line += f" → 评审 {item['review_id']}"
        lines.append(line)
    return '\n'.join(lines)
