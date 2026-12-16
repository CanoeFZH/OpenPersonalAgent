"""Unified managed-billing route guard, in-WeChat /余额 command, and actionable 402 formatting.

Security & boundary invariants:
- Pure Python 3.10+ stdlib (ZERO third-party deps).
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- `/余额` (`/balance`, `/account`, `/额度`) is strictly single-line, standalone text with zero arguments
  and read-only semantics (works even when the account is frozen/expired/exhausted, never mutates DB).
- Actionable 402 formatting preserves existing Chinese denial semantics (`余额不足`, `套餐已到期`, etc.)
  while differentiating frozen accounts (never misleadingly tells a frozen user that paying auto-unfreezes)
  and expired accounts (warns that pure balance topup cannot renew an expired subscription).
"""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any
from urllib.parse import quote
from zoneinfo import ZoneInfo

SHANGHAI_TZ = ZoneInfo('Asia/Shanghai')

_ACCOUNT_CMD_RE = re.compile(r'^/(?:余额|balance|account|额度)$', re.IGNORECASE)
_ACCOUNT_CMD_HEAD_RE = re.compile(r'^/(?:余额|balance|account|额度)', re.IGNORECASE)

UNAUTHORIZED_ACCOUNT_REPLY = '请在绑定后单独发送文字 /余额 查看账户状态。'
INVALID_ACCOUNT_SYNTAX_REPLY = '用法：单独发 /余额（或 /balance、/account、/额度）查看当前账号编号、余额、到期时间与续费链接。'

# Exact non-read tenant business routes gated by managed billing (matches server/tenant_boundary.py).
_TENANT_BILLING_EXACT_ROUTES: dict[str, frozenset[str]] = {
    'POST': frozenset({
        '/api/chat',
        '/api/items',
        '/api/memories',
        '/api/routines',
        '/api/inbox',
        '/api/settings/model/test',
        '/api/settings/proactive',
        '/api/settings/memory',
        '/api/proactive/undo',
        '/api/proactive/run',
        '/api/watch/topics',
        '/api/watch/bootstrap',
        '/api/watch/run',
        '/api/v1/grokbot/chat/completions',
    }),
}

_SEGMENT_RE = r'[A-Za-z0-9._:@-]{1,128}'
_WATCH_TARGET_RE = r'[A-Za-z0-9._:@%+-]{1,256}'

_TENANT_BILLING_PATTERN_ROUTES: dict[str, tuple[re.Pattern[str], ...]] = {
    'POST': (
        re.compile(rf'^/api/items/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/memories/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/routines/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/inbox/{_SEGMENT_RE}/(?:analyze|convert)$'),
        re.compile(rf'^/api/proactive/actions/{_SEGMENT_RE}/(?:confirm|dismiss|undo)$'),
        re.compile(rf'^/api/watch/topics/{_WATCH_TARGET_RE}/(?:mute|unmute)$'),
    ),
    'DELETE': (
        re.compile(rf'^/api/memories/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/routines/{_SEGMENT_RE}$'),
        re.compile(rf'^/api/watch/topics/{_WATCH_TARGET_RE}$'),
    ),
}


def parse_account_command(text: object) -> str | None:
    """Return 'status' for standalone /余额|/balance|/account|/额度, 'invalid_syntax' if malformed, else None."""
    if not isinstance(text, str):
        return None
    stripped = text.strip(' \t')
    candidate = stripped.lstrip()
    prefix = _ACCOUNT_CMD_HEAD_RE.match(candidate)
    if prefix is None:
        return None
    rest = candidate[prefix.end():]
    if rest and rest[0].isprintable() and not rest[0].isspace():
        return None
    if candidate != stripped or len(stripped) > 32:
        return 'invalid_syntax'
    if not rest and _ACCOUNT_CMD_RE.fullmatch(stripped) is not None:
        return 'status'
    return 'invalid_syntax'


def is_tenant_billing_guarded_route(method: str, path: str) -> bool:
    """Return True if a tenant HTTP route performs business writes/model calls gated by managed billing."""
    exact = _TENANT_BILLING_EXACT_ROUTES.get(method)
    if exact and path in exact:
        return True
    for pat in _TENANT_BILLING_PATTERN_ROUTES.get(method, ()):
        if pat.fullmatch(path):
            return True
    return False


def format_beijing_time(iso_str: str | None) -> str:
    if not iso_str:
        return '长期有效'
    try:
        dt = datetime.fromisoformat(str(iso_str).strip().replace('Z', '+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        cn = dt.astimezone(SHANGHAI_TZ)
        return f'{cn.year} 年 {cn.month} 月 {cn.day} 日 {cn.strftime("%H:%M")}（北京时间）'
    except ValueError:
        return str(iso_str)


def build_renewal_url(public_pay_url: str | None, tenant_id: str | None) -> str:
    if not public_pay_url:
        return ''
    base = str(public_pay_url).strip().rstrip('/')
    if not tenant_id:
        return base
    return f'{base}?tab=topup&tenant={quote(str(tenant_id), safe="-_")}'


def _fmt_money(amount: Any, currency: str = 'CNY') -> str:
    try:
        val = float(amount)
    except (TypeError, ValueError):
        val = 0.0
    prefix = '¥' if str(currency or 'CNY').upper() == 'CNY' else f'{currency} '
    return f'{prefix}{val:.2f}'


def _fmt_int(value: Any) -> str:
    try:
        return f'{int(value):,}'
    except (TypeError, ValueError):
        return '0'


def format_account_status_reply(
    info: dict[str, Any],
    *,
    tenant_id: str,
    public_pay_url: str | None = None,
) -> str:
    """Render concise mobile-friendly WeChat plaintext account summary for `/余额`."""
    currency = str(info.get('currency') or 'CNY')
    status_raw = str(info.get('status') or 'active')
    deny_code = str(info.get('deny_code') or '')
    if status_raw != 'active':
        status_label = '已暂停（需联系管理员恢复）'
    elif deny_code == 'subscription_expired':
        status_label = '套餐已到期（请续购含天数套餐）'
    elif deny_code == 'daily_limit_reached':
        status_label = '今日额度已用完（每天北京时间 08:00 重置）'
    elif deny_code == 'insufficient_quota':
        status_label = '余额或额度不足（可续费恢复）'
    else:
        status_label = '正常使用中'

    bal = info.get('balance', 0.0)
    avail = info.get('available_balance', bal)
    deficit = float(info.get('unsettled_deficit') or 0.0)
    lines = [
        '【我的账户】',
        f'· 助手编号：{tenant_id}',
        f'· 当前状态：{status_label}',
        f'· 对话余额：{_fmt_money(bal, currency)}',
    ]
    try:
        if float(avail) < float(bal):
            lines.append(f'· 当前可用：{_fmt_money(avail, currency)}（含在途预占）')
    except (TypeError, ValueError):
        pass
    if deficit > 0:
        lines.append(f'· 待结算欠费：{_fmt_money(deficit, currency)}（充值后自动抵扣）')
    lines.append(f'· 套餐到期：{format_beijing_time(info.get("expires_at"))}')

    today_tok = int(info.get('today_tokens') or 0)
    reserved_tok = int(info.get('reserved_tokens') or 0)
    daily_lim = info.get('daily_token_limit')
    if daily_lim is not None:
        used_str = f'{_fmt_int(today_tok)} / {_fmt_int(daily_lim)} Token'
        if reserved_tok > 0:
            used_str += f'（另有 {_fmt_int(reserved_tok)} 在途预占）'
        lines.append(f'· 今日已用：{used_str}')
        lines.append('· 日额度每天北京时间 08:00（UTC 00:00）自动重置')
    else:
        lines.append(f'· 今日已用：{_fmt_int(today_tok)} Token（不限日额度）')

    tok_rem = info.get('token_quota_remaining')
    if tok_rem is not None:
        lines.append(f'· 剩余 Token 包：{_fmt_int(tok_rem)} Token')

    renew_url = build_renewal_url(public_pay_url, tenant_id)
    lines.append('')
    if status_raw != 'active':
        lines.append('账号当前处于管理员暂停状态，付款不会自动解冻，请联系管理员恢复。')
    elif renew_url:
        if deny_code == 'subscription_expired':
            lines.append('续费提示：请选择含有效期的套餐（如 30 天套餐），纯余额加油包不能延长已到期账号的有效期。')
        lines.append('续费或加额度：')
        lines.append(renew_url)
    else:
        lines.append('如需续费或调整限额，请将上方助手编号提供给管理员处理。')
    return '\n'.join(lines)


def format_actionable_402_reply(
    *,
    code: str = '',
    detail: str = '',
    tenant_id: str | None = None,
    public_pay_url: str | None = None,
) -> str:
    """Format actionable WeChat 402 reply while preserving existing Chinese denial keywords."""
    clean_code = str(code or '').strip()
    clean_detail = str(detail or '').strip()
    tid = str(tenant_id or '').strip()
    renew_url = build_renewal_url(public_pay_url, tid)

    if clean_code == 'account_frozen' or ('暂停' in clean_detail and not clean_code):
        lines = ['当前账号暂停计费服务，请联系管理员恢复。']
        if tid:
            lines.append(f'助手编号：{tid}')
        lines.append('提示：账号被管理员暂停时，自助付款不会自动解冻；发送 /余额 可查看当前状态，发送 /帮助 查看指南。')
        return '\n'.join(lines)

    if clean_code == 'invalid_api_key':
        lines = ['计费虚拟密钥无效或已被吊销，请联系管理员处理。']
        if tid:
            lines.append(f'助手编号：{tid}')
        return '\n'.join(lines)

    if clean_code == 'subscription_expired' or ('到期' in clean_detail and not clean_code):
        lines = ['当前套餐已到期，暂时无法继续处理请求。']
        if tid:
            lines.append(f'助手编号：{tid}')
        if renew_url:
            lines.append('请打开下方链接续购含有效期的套餐（如 30 天标准/畅聊版；纯余额加油包不能恢复已到期账号）：')
            lines.append(renew_url)
        else:
            lines.append('请联系管理员续费恢复。')
        lines.append('发送 /余额 可随时查看账户详情，发送 /帮助 查看使用指南。')
        return '\n'.join(lines)

    if clean_code == 'daily_limit_reached' or ('今日可用额度' in clean_detail and not clean_code):
        lines = ['今日可用额度已达上限，每天北京时间 08:00（UTC 00:00）自动重置。']
        if tid:
            lines.append(f'助手编号：{tid}')
        if renew_url:
            lines.append('如需立即提升日额度，可打开下方链接升级更高档位套餐：')
            lines.append(renew_url)
        else:
            lines.append('如需调整日限额，请联系管理员处理。')
        lines.append('发送 /余额 可随时查看当前用量，发送 /帮助 查看使用指南。')
        return '\n'.join(lines)

    # Default: insufficient balance or token pack exhausted
    base_msg = '当前模型余额不足或额度已用完，暂时无法继续对话。'
    lines = [base_msg]
    if tid:
        lines.append(f'助手编号：{tid}')
    if renew_url:
        lines.append('可打开下方链接自助充值续费（到账后立即恢复，无需重启）：')
        lines.append(renew_url)
    else:
        lines.append('请联系管理员充值续费。')
    lines.append('发送 /余额 可查看余额与到期时间，发送 /帮助 查看使用指南。')
    return '\n'.join(lines)
