#!/usr/bin/env python3
"""Public self-service Alipay payment portal & callback HTTP server (port 8791 only).

Security invariants:
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Serves ONLY `/health`, `/pay`, `/pay/review`, `/pay/api/catalog`, `/pay/api/orders`,
  `/pay/api/orders/<id>`, `/pay/api/orders/<id>/claim`, `/pay/api/orders/<id>/notify-paid`,
  `/pay/api/review/{inspect,approve,cancel}`, `/pay/api/wechat-bind/sessions[/*]`,
  and `/pay/alipay/notify`.
- Rejects `/v1/*` and all unknown routes/methods BEFORE reading any request body.
- Rejects `Transfer-Encoding`, duplicate `Content-Length`, oversized bodies, and short reads.
- Trusts `X-PA-Client-IP` ONLY when the TCP peer is inside configured `trusted_proxy_cidrs`
  (ignores spoofed `X-Forwarded-For` / `X-Real-IP`, rejects duplicate `X-PA-Client-IP`).
- Coalesces and rate-limits upstream `alipay.trade.query` calls per order so browser refreshes
  cannot amplify upstream Alipay API calls.
- Renders payment QR PNGs locally via `ops.qr_render.render_png_bytes` with bounded caching
  (ZERO external image fetches or pip dependencies).
- Saves only the active order ID and secret in same-tab sessionStorage for payment recovery.
  One-time credentials remain in page memory. Responses use no-store, no-referrer and CSP nonces.
"""
from __future__ import annotations

import base64
from contextlib import closing
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler
import ipaddress
import json
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ops.qr_render import render_png_bytes
from server.alipay_client import (
    ALIPAY_GATEWAY_ENDPOINTS,
    AlipayClient,
    AlipayError,
    AlipayProtocolError,
    AlipaySignatureError,
    MAX_NOTIFY_BODY_BYTES,
    ORDER_ID_RE,
    load_alipay_config,
    parse_and_verify_notify,
)
from server.billing_gateway import BillingError, utc_now
from server.bounded_http import BoundedThreadingHTTPServer
from server.payment_store import PaymentError, PaymentStore, load_claim_seal_key, load_plans

MAX_API_BODY_BYTES = 16 * 1024
MAX_QR_CACHE_ENTRIES = 64
DEFAULT_QUERY_MIN_INTERVAL_S = 5.0
DEFAULT_PAY_MAX_CONNECTIONS = 20
DEFAULT_ALIPAY_UPSTREAM_CONCURRENCY = 4
MAX_RATE_TRACKED_IPS = 4096

ORDER_STATUS_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})$')
ORDER_CLAIM_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})/claim$')
ORDER_CLAIM_WX_TOKEN_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})/claim-wechat-token$')
ORDER_WAP_LAUNCH_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})/wap-launch$')
ORDER_NOTIFY_PAID_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})/notify-paid$')
REVIEW_PAGE_PATH_RE = re.compile(r'^/pay/review/(rv[0-9a-f]{48})$')
WECHAT_BIND_SESSION_PATH_RE = re.compile(r'^/pay/api/wechat-bind/sessions/(wb[0-9a-f]{24})$')
WECHAT_BIND_PIN_PATH_RE = re.compile(r'^/pay/api/wechat-bind/sessions/(wb[0-9a-f]{24})/pin$')
WECHAT_BIND_CANCEL_PATH_RE = re.compile(r'^/pay/api/wechat-bind/sessions/(wb[0-9a-f]{24})/cancel$')


def _header_values(headers: Any, name: str) -> list[str]:
    get_all = getattr(headers, 'get_all', None)
    if callable(get_all):
        return [str(v).strip() for v in (get_all(name) or ()) if v is not None]
    val = headers.get(name)
    return [str(val).strip()] if val is not None else []


def _single_header(headers: Any, name: str, default: str | None = None) -> str | None:
    vals = _header_values(headers, name)
    if len(vals) > 1:
        raise ValueError(f'不允许重复的 {name} 请求头')
    return vals[0] if vals else default


def _read_bounded_body(headers: Any, stream: Any, limit: int) -> bytes:
    if _header_values(headers, 'Transfer-Encoding'):
        raise ValueError('不支持分块传输请求')
    size = _single_header(headers, 'Content-Length', '0')
    if size is None or not size.isascii() or not size.isdecimal():
        raise ValueError('Content-Length 无效')
    length = int(size)
    if length > limit:
        raise OverflowError(f'请求体超出 {limit} 字节限制')
    if length == 0:
        return b''
    raw = stream.read(length)
    if len(raw) != length:
        raise ValueError('请求体读取不完整')
    return raw


def _parse_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = str(raw or '').strip()
    if cleaned.startswith('[') and cleaned.endswith(']'):
        cleaned = cleaned[1:-1]
    if '%' in cleaned:
        cleaned = cleaned.split('%', 1)[0]
    try:
        ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


class _SlidingRateLimiter:
    """Thread-safe bounded sliding-window rate limiter keyed by client IP."""

    def __init__(self, *, clock_mono=time.monotonic):
        self._lock = threading.Lock()
        self._clock = clock_mono
        self._buckets: dict[str, OrderedDict[str, deque[float]]] = {}

    def allow(self, bucket: str, key: str, *, limit: int, window_s: float) -> bool:
        now = self._clock()
        cutoff = now - window_s
        with self._lock:
            table = self._buckets.setdefault(bucket, OrderedDict())
            dq = table.get(key)
            if dq is None:
                if len(table) >= MAX_RATE_TRACKED_IPS:
                    table.popitem(last=False)
                dq = deque()
                table[key] = dq
            else:
                table.move_to_end(key)
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(now)
            return True


def _render_pay_html(nonce: str) -> bytes:
    html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>开通你的微信个人助手 · 个人助手</title>
<style nonce="{nonce}">
:root {{
  color-scheme:light;
  --bg-top:#FBF8F3;
  --bg-mid:#F8F4EC;
  --bg-bot:#F3EEE5;
  --surface:#FFFFFF;
  --surface-soft:#F5F0E7;
  --surface-tint:#FCF9F4;
  --track-bg:#EDE6DA;
  --border:#E4DCD0;
  --border-strong:#D5C9B8;
  --control-border:#847B70;
  --text:#231F1B;
  --text-2:#4E4740;
  --muted:#635B52;
  --brand:#A64627;
  --brand-hover:#8E3A1F;
  --brand-soft:#FBECE6;
  --brand-border:#EAC6B8;
  --ink-btn:#231F1B;
  --ink-btn-hover:#36302A;
  --cyan-deep:#345C4B;
  --sky-bg:#F6EFE6;
  --sky-border:#E5D5C3;
  --sky-text:#4A392C;
  --mint-bg:#ECF4EF;
  --mint-border:#B9D4C5;
  --mint-text:#244A3B;
  --mint-btn:#2F5E4B;
  --mint-btn-hover:#264E3E;
  --warn-bg:#FDF5E6;
  --warn-border:#ECD3A5;
  --warn-text:#7A4B12;
  --err-bg:#FDF0ED;
  --err-border:#EFC2B6;
  --err-text:#9E311E;
  --code-bg:#F1EAE0;
  --code-border:#DDD3C5;
  --muse-glow:#EBD7C8;
  --muse-plum:#5E4B56;
  --shadow:0 18px 42px -26px rgba(35,31,27,.14),0 1px 3px rgba(35,31,27,.04);
  --shadow-card:0 12px 26px -18px rgba(35,31,27,.18),0 1px 2px rgba(35,31,27,.04);
  --serif:"Songti SC","STSong","Noto Serif CJK SC","Source Han Serif SC",Georgia,"Times New Roman",serif;
  --sans:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","SF Pro Text",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}}
* {{ box-sizing:border-box; }}
html {{ -webkit-text-size-adjust:100%; }}
body {{
  margin:0;
  min-height:100vh;
  padding:24px 18px 48px;
  color:var(--text);
  overflow-wrap:anywhere;
  font-family:var(--sans);
  background:
    radial-gradient(660px 300px at 18% -60px,rgba(235,215,200,.48),transparent 72%),
    radial-gradient(580px 280px at 84% -40px,rgba(185,212,197,.30),transparent 70%),
    linear-gradient(180deg,var(--bg-top) 0%,var(--bg-mid) 46%,var(--bg-bot) 100%);
  -webkit-font-smoothing:antialiased;
}}
.wrap {{ max-width:920px; margin:0 auto; }}
.hero {{ text-align:center; margin-bottom:18px; }}
.kicker {{
  display:inline-flex; align-items:center; gap:7px;
  margin-bottom:9px;
  font-size:12.5px; font-weight:600; letter-spacing:.06em;
  color:var(--muted);
}}
.brand-mark {{ color:var(--brand); flex-shrink:0; }}
.hero h1 {{
  margin:0 auto 8px; max-width:680px;
  font-family:var(--serif);
  font-size:clamp(24px,3.3vw,32px); font-weight:700;
  letter-spacing:-.01em; line-height:1.24;
  color:var(--text); text-wrap:balance;
}}
.hero p {{
  margin:0 auto; max-width:650px;
  color:var(--text-2); font-size:14px; line-height:1.62;
  text-wrap:balance;
}}
.badge {{
  display:inline-flex; align-items:center; gap:7px;
  margin-top:11px; padding:4px 12px; border-radius:999px;
  font-size:12px; font-weight:600;
  background:rgba(255,255,255,.78); color:var(--cyan-deep);
  border:1px solid var(--border);
}}
.badge::before {{
  content:''; width:7px; height:7px; border-radius:50%; flex-shrink:0;
  background:var(--cyan-deep);
}}
.badge.sandbox {{
  background:var(--warn-bg); color:var(--warn-text); border-color:var(--warn-border);
}}
.badge.sandbox::before {{ background:var(--warn-text); }}
.stories {{
  display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:12px;
  margin-bottom:16px;
}}
.story {{
  background:rgba(255,255,255,.74);
  border:1px solid var(--border);
  border-radius:15px;
  padding:13px 15px 12px;
  display:flex; flex-direction:column; gap:6px;
}}
.story-head {{
  display:flex; align-items:center; gap:7px;
  font-size:13px; font-weight:700; color:var(--text); line-height:1.3;
}}
.story-ico {{
  width:22px; height:22px; border-radius:7px; flex-shrink:0;
  display:inline-flex; align-items:center; justify-content:center;
  background:var(--sky-bg); color:var(--brand); border:1px solid var(--sky-border);
}}
.story-ico.sage {{
  background:var(--mint-bg); color:var(--cyan-deep); border-color:var(--mint-border);
}}
.story-ico.ink {{
  background:var(--surface-soft); color:var(--text-2); border-color:var(--border);
}}
.story-quote {{
  display:inline-block; align-self:flex-start;
  padding:2px 8px; border-radius:8px;
  background:var(--sky-bg); border:1px solid var(--sky-border);
  color:var(--sky-text); font-size:11.5px; font-weight:600; line-height:1.45;
}}
.story-body {{
  margin:0; font-size:12px; color:var(--muted); line-height:1.52;
}}
.tabs {{
  display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:5px;
  padding:4px; margin-bottom:14px;
  background:var(--track-bg); border:1px solid var(--border); border-radius:15px;
}}
.tab {{
  display:inline-flex; align-items:center; justify-content:center; gap:6px;
  padding:10px 12px; border-radius:11px; border:1px solid transparent;
  background:transparent; color:var(--text-2);
  font-family:inherit; font-size:13.5px; font-weight:600;
  cursor:pointer; white-space:nowrap;
  transition:background .18s ease,color .18s ease,box-shadow .18s ease,border-color .18s ease;
}}
.tab:hover {{ color:var(--text); }}
.tab:focus-visible, .plan:focus-visible, .btn:focus-visible, .copy-btn:focus-visible, .mcp-details summary:focus-visible {{
  outline:2px solid var(--cyan-deep); outline-offset:2px;
}}
.tab[aria-pressed="true"] {{
  background:var(--surface); color:var(--text);
  border-color:var(--border);
  box-shadow:0 3px 10px -3px rgba(35,31,27,.10);
}}
.tab[aria-pressed="true"]::before {{
  content:''; width:6px; height:6px; border-radius:50%; flex-shrink:0;
  background:var(--brand);
}}
.panel {{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:22px;
  padding:22px 24px 20px;
  box-shadow:var(--shadow);
}}
.notice {{
  background:var(--warn-bg); border:1px solid var(--warn-border);
  color:var(--warn-text); border-radius:12px;
  padding:10px 14px; font-size:12.5px; line-height:1.6; margin-bottom:14px;
}}
.notice.info {{
  background:var(--sky-bg); border-color:var(--sky-border); color:var(--sky-text);
}}
.notice.err {{
  background:var(--err-bg); border-color:var(--err-border); color:var(--err-text);
}}
.notice.ok {{
  background:var(--mint-bg); border-color:var(--mint-border); color:var(--mint-text);
}}
.notice.caveat {{
  font-size:12px; padding:9px 13px; margin-bottom:14px;
}}
.notice.calm {{
  margin:12px 0 0; padding:9px 13px;
  font-size:12px; line-height:1.58;
  background:var(--sky-bg); border-color:var(--sky-border); color:var(--sky-text);
  text-align:center; text-wrap:balance;
}}
.notice.calm-warn {{
  margin:0 0 12px; padding:9px 13px;
  font-size:12px; line-height:1.56;
  background:var(--warn-bg); border-color:var(--warn-border); color:var(--warn-text);
}}
.field {{ margin-bottom:16px; }}
.field label {{
  display:block; font-size:13px; font-weight:600; color:var(--text-2); margin-bottom:6px;
}}
.field input {{
  width:100%; padding:11px 14px; border-radius:12px;
  border:1.5px solid var(--control-border);
  background:var(--surface-soft); color:var(--text);
  font-family:inherit; font-size:14.5px;
  transition:border-color .16s ease,box-shadow .16s ease,background .16s ease;
}}
.field input::placeholder {{ color:var(--muted); opacity:1; }}
.field input:focus {{
  outline:none; background:var(--surface);
  border-color:var(--cyan-deep);
  box-shadow:0 0 0 3px rgba(52,92,75,.14);
}}
.plans {{
  display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
  gap:14px; margin-bottom:10px;
}}
.plans.plans-cols-1 {{
  grid-template-columns:minmax(0,420px); justify-content:center;
}}
.plans.plans-cols-2 {{ grid-template-columns:repeat(2,minmax(0,1fr)); }}
.plans.plans-cols-3 {{ grid-template-columns:repeat(3,minmax(0,1fr)); }}
.plan {{
  appearance:none; -webkit-appearance:none; text-align:left; width:100%;
  font-family:inherit; color:var(--text);
  border:1.5px solid var(--border); border-radius:17px;
  padding:17px 16px 16px; background:var(--surface);
  cursor:pointer;
  display:flex; flex-direction:column; gap:10px;
  transition:border-color .16s ease,box-shadow .16s ease,transform .16s ease,background .16s ease;
}}
.plan.plan-rec {{
  border-color:var(--sky-border);
  background:linear-gradient(180deg,var(--surface-tint) 0%,var(--surface) 100%);
}}
.plan:hover {{
  border-color:var(--border-strong);
  box-shadow:var(--shadow-card);
  transform:translateY(-1px);
}}
.plan[aria-pressed="true"] {{
  border-color:var(--brand);
  background:linear-gradient(180deg,var(--sky-bg) 0%,var(--surface) 64%);
  box-shadow:0 0 0 2px rgba(166,70,39,.14),0 12px 26px -18px rgba(166,70,39,.34);
}}
.plan-top {{
  display:flex; align-items:center; justify-content:space-between; gap:8px; width:100%;
}}
.plan-title-wrap {{
  display:inline-flex; align-items:center; flex-wrap:wrap; gap:6px; min-width:0;
}}
.plan-name {{ font-size:15px; font-weight:700; color:var(--text); line-height:1.3; }}
.plan-badge {{
  display:inline-flex; align-items:center;
  padding:1px 7px; border-radius:999px;
  font-size:10.5px; font-weight:700; letter-spacing:.02em;
  background:var(--brand-soft); color:var(--brand-hover);
  border:1px solid var(--brand-border);
}}
.plan-check {{
  width:18px; height:18px; border-radius:50%; flex-shrink:0;
  border:1.5px solid var(--control-border); background:var(--surface);
  display:inline-flex; align-items:center; justify-content:center;
  font-size:11px; font-weight:700; color:transparent;
  transition:background .15s ease,border-color .15s ease,color .15s ease;
}}
.plan[aria-pressed="true"] .plan-check {{
  border-color:var(--brand); background:var(--brand); color:var(--surface);
}}
.plan[aria-pressed="true"] .plan-check::before {{ content:'✓'; }}
.plan-price {{
  display:flex; align-items:baseline; flex-wrap:wrap; gap:6px;
  font-variant-numeric:tabular-nums; font-feature-settings:"tnum" 1;
}}
.plan-price-amount {{
  font-size:28px; font-weight:800; letter-spacing:-.025em; line-height:1.08;
  color:var(--text);
}}
.plan[aria-pressed="true"] .plan-price-amount {{ color:var(--brand); }}
.plan-price-unit {{
  font-size:12px; font-weight:600; color:var(--muted);
}}
.plan-tags {{ display:flex; flex-wrap:wrap; gap:5px; }}
.plan-tag {{
  display:inline-flex; align-items:center;
  padding:2.5px 8px; border-radius:999px;
  font-size:11px; font-weight:600; line-height:1.4;
  background:var(--surface-soft); color:var(--text-2);
  border:1px solid var(--border);
}}
.plan-tag.plan-tag-credit {{
  background:var(--mint-bg); color:var(--mint-text);
  border-color:var(--mint-border);
}}
.plan-desc {{
  font-size:12px; color:var(--muted); line-height:1.56;
}}
.plan-footnote {{
  margin:0 0 15px;
  font-size:11.5px; color:var(--muted); line-height:1.5;
  text-align:center;
}}
.btn {{
  width:100%; padding:13.5px 20px; border:1px solid transparent; border-radius:14px;
  background:var(--ink-btn);
  color:var(--surface); font-family:inherit; font-size:15px; font-weight:700; letter-spacing:.01em;
  cursor:pointer; font-variant-numeric:tabular-nums;
  box-shadow:0 10px 22px -14px rgba(35,31,27,.45);
  transition:background .16s ease,transform .14s ease,box-shadow .16s ease,opacity .16s ease;
}}
.btn:hover:not(:disabled) {{
  background:var(--ink-btn-hover);
  transform:translateY(-1px);
  box-shadow:0 14px 26px -14px rgba(35,31,27,.5);
}}
.btn:active:not(:disabled) {{ transform:translateY(0); }}
.btn:disabled {{
  opacity:.46; cursor:not-allowed; box-shadow:none; transform:none;
}}
.btn.secondary {{
  background:var(--surface-soft); color:var(--text-2);
  border-color:var(--border); box-shadow:none; margin-top:12px;
}}
.btn.secondary:hover:not(:disabled) {{
  background:var(--track-bg); color:var(--text); box-shadow:none;
}}
.btn.success {{
  background:var(--mint-btn);
  box-shadow:0 10px 22px -14px rgba(47,94,75,.48);
}}
.btn.success:hover:not(:disabled) {{
  background:var(--mint-btn-hover);
  box-shadow:0 14px 26px -14px rgba(47,94,75,.52);
}}
.trust-strip {{
  display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:10px;
  margin-top:14px; padding-top:13px;
  border-top:1px solid var(--border);
  text-align:center;
}}
.trust-item {{ font-size:11.5px; color:var(--muted); line-height:1.45; }}
.trust-item strong {{
  display:block; font-size:12px; font-weight:700; color:var(--text-2); margin-bottom:1px;
}}
.order-heading {{
  display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;
  gap:8px; padding-bottom:14px; margin-bottom:14px;
  border-bottom:1px solid var(--border);
}}
#orderTitle, #wxSessionTitle {{
  font-family:var(--serif); font-size:20px; font-weight:700; color:var(--text);
}}
.status-pill {{
  display:inline-flex; align-items:center; padding:4px 11px; border-radius:999px;
  font-size:12px; font-weight:600;
  background:var(--sky-bg); color:var(--cyan-deep); border:1px solid var(--sky-border);
}}
.status-pill.ok {{ background:var(--mint-bg); color:var(--mint-text); border-color:var(--mint-border); }}
.status-pill.warn {{ background:var(--warn-bg); color:var(--warn-text); border-color:var(--warn-border); }}
.status-pill.err {{ background:var(--err-bg); color:var(--err-text); border-color:var(--err-border); }}
.order-steps {{
  display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:8px;
  margin:0 0 14px; padding:10px 12px;
  background:var(--surface-soft); border:1px solid var(--border); border-radius:13px;
}}
.order-step {{
  display:flex; align-items:center; justify-content:center; gap:6px;
  font-size:12px; font-weight:600; color:var(--muted);
}}
.step-num {{
  width:20px; height:20px; border-radius:50%; flex-shrink:0;
  display:inline-flex; align-items:center; justify-content:center;
  font-size:11px; font-weight:700;
  background:var(--surface); color:var(--muted); border:1px solid var(--border-strong);
  font-variant-numeric:tabular-nums;
}}
.order-step.active {{ color:var(--text); }}
.order-step.active .step-num {{
  background:var(--brand); color:var(--surface); border-color:var(--brand);
}}
.order-step.done {{ color:var(--mint-text); }}
.order-step.done .step-num {{
  background:var(--mint-btn); color:var(--surface); border-color:var(--mint-btn);
}}
.order-step.warn {{ color:var(--warn-text); }}
.order-step.warn .step-num {{
  background:var(--warn-bg); color:var(--warn-text); border-color:var(--warn-border);
}}
.order-step.err {{ color:var(--err-text); }}
.order-step.err .step-num {{
  background:var(--err-bg); color:var(--err-text); border-color:var(--err-border);
}}
.qr-box {{
  text-align:center; padding:20px 14px 16px; margin:14px 0;
  background:linear-gradient(180deg,var(--sky-bg) 0%,var(--surface) 100%);
  border:1px solid var(--sky-border); border-radius:16px;
}}
.qr-box img {{
  display:block; margin:0 auto; width:auto; height:auto;
  max-width:min(100%, 324px); max-height:400px;
  object-fit:contain; background:#FFFFFF;
  border-radius:10px; padding:6px; border:1px solid var(--border);
}}
.qr-box img.generated-qr {{ image-rendering:pixelated; }}
#qrHint, #wxQrHint {{ margin-top:12px; color:var(--text-2); font-size:13px; line-height:1.5; }}
#orderView, #wxSessionView {{
  max-width:640px; margin-left:auto; margin-right:auto;
}}
.manual-paid-card, .wechat-ready-card {{
  margin:14px 0; padding:16px;
  background:var(--surface-soft); border:1px solid var(--border); border-radius:16px;
}}
.wechat-ready-card {{
  margin:0;
  background:linear-gradient(180deg,var(--mint-bg) 0%,var(--surface) 100%);
  border-color:var(--mint-border);
}}
.wechat-ready-copy {{
  margin:0 0 12px; font-size:13px; line-height:1.6; font-weight:500;
  color:var(--mint-text);
}}
.manual-paid-card .field {{ margin-bottom:12px; }}
.manual-paid-card .notice {{ margin-top:12px; margin-bottom:0; }}
.wechat-ready-card .notice {{ margin-bottom:12px; }}
.order-outcomes {{
  display:flex; flex-direction:column; gap:12px;
}}
#orderWechatCard {{ order:1; }}
#claimBtn {{ order:2; }}
#claimedBox {{ order:3; }}
.kv {{
  background:var(--surface-soft); border:1px solid var(--border); border-radius:13px;
  padding:12px 15px; margin:12px 0; font-size:13px; line-height:1.7;
  color:var(--text-2); overflow-wrap:anywhere; word-break:break-word;
}}
.kv-row {{
  display:flex; align-items:baseline; justify-content:space-between; gap:12px;
  padding:3px 0;
}}
.kv-row + .kv-row {{ border-top:1px dashed var(--border); margin-top:3px; padding-top:6px; }}
.kv-key {{ color:var(--muted); font-size:12.5px; font-weight:600; flex-shrink:0; }}
.kv strong {{ color:var(--text); }}
.kv code {{
  color:var(--cyan-deep);
  background:var(--code-bg); border:1px solid var(--code-border);
  padding:1px 7px; border-radius:6px;
  font-family:var(--mono);
  font-size:12px; word-break:break-all;
}}
.copy-row {{
  display:flex; gap:10px; align-items:center; justify-content:space-between;
  margin-top:9px; padding-top:9px; border-top:1px dashed var(--border);
}}
.copy-row.cred-first {{ margin-top:0; padding-top:0; border-top:none; }}
.copy-val {{ min-width:0; flex:1; }}
.cred-key {{
  display:block; font-size:11.5px; font-weight:600; color:var(--muted);
  margin-bottom:3px; line-height:1.3;
}}
.copy-btn {{
  padding:6px 12px; border-radius:8px;
  border:1px solid var(--control-border);
  background:var(--surface); color:var(--text);
  font-family:inherit; font-size:12px; font-weight:600;
  cursor:pointer; flex-shrink:0;
  transition:background .15s ease,border-color .15s ease,color .15s ease;
}}
.copy-btn:hover {{ background:var(--sky-bg); border-color:var(--brand); color:var(--brand); }}
.copy-btn.copied {{
  background:var(--mint-bg); border-color:var(--mint-border); color:var(--mint-text);
}}
.mcp-details {{
  background:var(--surface-soft); border:1px solid var(--border); border-radius:13px;
  padding:10px 14px; font-size:12.5px; color:var(--text-2); line-height:1.7;
}}
.mcp-details summary {{
  cursor:pointer; font-weight:600; color:var(--text-2); list-style:none;
  display:flex; align-items:center; justify-content:space-between; gap:8px;
}}
.mcp-details summary::-webkit-details-marker {{ display:none; }}
.mcp-details summary::after {{ content:'展开'; font-size:11.5px; color:var(--muted); }}
.mcp-details[open] summary::after {{ content:'收起'; }}
.mcp-steps {{
  margin-top:9px; padding-top:9px; border-top:1px dashed var(--border);
}}
.mcp-steps code {{
  color:var(--cyan-deep);
  background:var(--code-bg); border:1px solid var(--code-border);
  padding:1px 6px; border-radius:6px; font-family:var(--mono); font-size:12px;
}}
.wx-guide {{
  background:var(--sky-bg); border:1px solid var(--sky-border); border-radius:12px;
  padding:8px 13px; margin:0 0 12px; font-size:12px; color:var(--sky-text); line-height:1.58;
}}
.wx-guide-sub {{ margin:12px 0 0; }}
.wx-guide summary {{
  cursor:pointer; list-style:none;
  display:flex; align-items:center; justify-content:space-between; gap:10px;
  font-weight:500; color:var(--sky-text);
}}
.wx-guide summary::-webkit-details-marker {{ display:none; }}
.wx-guide-lead {{ display:flex; align-items:center; gap:7px; flex-wrap:wrap; min-width:0; }}
.wx-guide-tag {{
  display:inline-flex; align-items:center; padding:1px 7px; border-radius:999px;
  background:var(--surface); border:1px solid var(--sky-border);
  color:var(--cyan-deep); font-size:11px; font-weight:700; flex-shrink:0;
}}
.wx-guide summary::after {{
  content:'3 步说明 ▾'; font-size:11px; font-weight:600; color:var(--brand);
  white-space:nowrap; flex-shrink:0;
}}
.wx-guide[open] summary::after {{ content:'收起 ▴'; }}
.wx-guide-grid {{
  display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px;
  margin-top:9px; padding-top:9px; border-top:1px dashed var(--sky-border);
}}
.wx-guide-col {{
  background:var(--surface); border:1px solid var(--border); border-radius:10px;
  padding:9px 11px;
}}
.wx-guide-title {{
  display:block; font-size:12px; font-weight:700; color:var(--text); margin-bottom:5px;
}}
.wx-guide-list {{
  margin:0; padding-left:16px; color:var(--text-2); font-size:11.5px; line-height:1.62;
}}
.wx-guide-list li + li {{ margin-top:3px; }}
.wx-guide-steps {{
  margin:0; padding:0; list-style:none; color:var(--text-2); font-size:11.5px; line-height:1.62;
}}
.wx-guide-steps li {{
  display:flex; align-items:flex-start; gap:7px;
}}
.wx-guide-steps li + li {{ margin-top:5px; }}
.wx-step-dot {{
  width:17px; height:17px; border-radius:50%; flex-shrink:0; margin-top:1px;
  display:inline-flex; align-items:center; justify-content:center;
  font-size:10.5px; font-weight:700; font-variant-numeric:tabular-nums;
  background:var(--mint-bg); color:var(--mint-text); border:1px solid var(--mint-border);
}}
.wx-guide-note {{
  margin:8px 0 0; font-size:11px; color:var(--muted); line-height:1.52;
}}
.wechat-ready-hint {{
  margin:-6px 0 11px; font-size:11.5px; color:var(--text-2); line-height:1.55;
}}
.hidden {{ display:none !important; }}
@media (max-width:740px) {{
  .stories {{ grid-template-columns:1fr; gap:8px; }}
  .story {{ padding:10px 13px; gap:4px; }}
  .story-head {{ flex-wrap:wrap; }}
  .wx-guide-grid {{ grid-template-columns:1fr; gap:8px; }}
  .plans, .plans.plans-cols-1, .plans.plans-cols-2, .plans.plans-cols-3 {{
    grid-template-columns:minmax(0,1fr); gap:11px;
  }}
}}
@media (max-width:520px) {{
  body {{ padding:14px 12px 34px; }}
  .hero {{ margin-bottom:11px; }}
  .kicker {{ font-size:11.5px; margin-bottom:5px; }}
  .hero h1 {{ font-size:22px; }}
  .hero p {{ font-size:12.5px; line-height:1.52; }}
  .badge {{ margin-top:8px; font-size:11.5px; padding:3px 10px; }}
  .stories {{ gap:6px; margin-bottom:10px; }}
  .story {{ padding:7px 11px; border-radius:11px; gap:3px; }}
  .story-quote {{ font-size:11px; padding:1px 7px; }}
  .story-body {{ font-size:11.5px; line-height:1.42; }}
  .tabs {{ grid-template-columns:repeat(3,minmax(0,1fr)); gap:4px; padding:3.5px; border-radius:13px; margin-bottom:10px; }}
  .notice.calm {{ text-wrap:balance; }}
  .tab {{ padding:9px 4px; font-size:12.5px; border-radius:9px; gap:4px; }}
  .tab[aria-pressed="true"]::before {{ width:5px; height:5px; }}
  .panel {{ padding:16px 14px 15px; border-radius:18px; }}
  .plans {{ grid-template-columns:minmax(0,1fr); gap:10px; }}
  .plan {{ padding:14px 14px 13px; border-radius:14px; gap:8px; }}
  .plan-price-amount {{ font-size:25px; }}
  .plan-footnote {{ text-align:left; font-size:11px; }}
  .trust-strip {{ gap:6px; padding-top:11px; }}
  .trust-item {{ font-size:10.5px; }}
  .trust-item strong {{ font-size:11.5px; }}
  .order-steps {{ gap:4px; padding:9px 8px; }}
  .order-step {{ font-size:11px; gap:4px; }}
  .kv-row {{ flex-direction:column; gap:2px; }}
  .copy-row {{ flex-direction:column; align-items:stretch; }}
  .copy-btn {{ width:100%; padding:8px 12px; }}
}}
@media (max-width:340px) {{
  .tabs {{ grid-template-columns:1fr; }}
}}
@media (prefers-reduced-motion: reduce) {{
  .tab, .field input, .plan, .plan-check, .btn, .copy-btn {{ transition:none; }}
  .plan:hover, .btn:hover:not(:disabled) {{ transform:none; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div class="kicker">
      <svg class="brand-mark" viewBox="0 0 24 24" width="17" height="17" fill="none" aria-hidden="true">
        <circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="1.5"></circle>
        <path d="M12 6.6v10.8M6.6 12h10.8M8.2 8.2l7.6 7.6M15.8 8.2l-7.6 7.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"></path>
      </svg>
      <span>个人助手 · 专属微信空间</span>
    </div>
    <h1>在微信里，拥有一位只属于你的私人助手</h1>
    <p>像给朋友发消息一样交代事项、整理资料与定时提醒。独立私密空间，老用户续费即时生效。</p>
    <div id="modeBadge" class="badge">正在加载服务配置…</div>
  </div>

  <div id="selectView">
    <div class="stories" aria-label="日常使用场景">
      <div class="story">
        <div class="story-head">
          <span class="story-ico" aria-hidden="true">
            <svg viewBox="0 0 20 20" width="13" height="13" fill="none">
              <circle cx="10" cy="10" r="7.2" stroke="currentColor" stroke-width="1.6"></circle>
              <path d="M10 6.2v4l2.7 1.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"></path>
            </svg>
          </span>
          <span>随手记事与提醒</span>
        </div>
        <span class="story-quote">“明早九点提醒我续护照”</span>
        <p class="story-body">文字或语音转文字即可记下，支持准点提醒与每日待办简报（简报不扣额度）。</p>
      </div>
      <div class="story">
        <div class="story-head">
          <span class="story-ico sage" aria-hidden="true">
            <svg viewBox="0 0 20 20" width="13" height="13" fill="none">
              <rect x="4" y="2.8" width="12" height="14.4" rx="2.2" stroke="currentColor" stroke-width="1.6"></rect>
              <path d="M7 7.2h6M7 10.3h6M7 13.4h3.8" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"></path>
            </svg>
          </span>
          <span>读链接与长文档</span>
        </div>
        <span class="story-quote">“帮我提炼这份 PDF 的要点”</span>
        <p class="story-body">发送网页链接、文档或 PDF，结合公开检索整理重点。</p>
      </div>
      <div class="story">
        <div class="story-head">
          <span class="story-ico ink" aria-hidden="true">
            <svg viewBox="0 0 20 20" width="13" height="13" fill="none">
              <rect x="4.5" y="9" width="11" height="8" rx="2.2" stroke="currentColor" stroke-width="1.6"></rect>
              <path d="M7 9V6.8a3 3 0 0 1 6 0V9" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"></path>
            </svg>
          </span>
          <span>独立私密记忆</span>
        </div>
        <span class="story-quote">“记住我对海鲜过敏”</span>
        <p class="story-body">专属隔离空间记住偏好与进展，对话不串号，重要操作绝不越权。</p>
      </div>
    </div>

    <div class="tabs" role="group" aria-label="服务类型">
      <button id="tabNew" class="tab" type="button" aria-pressed="true">开通新助手</button>
      <button id="tabTopup" class="tab" type="button" aria-pressed="false">续费 / 加额度</button>
      <button id="tabWechat" class="tab" type="button" aria-pressed="false">连接微信</button>
    </div>
    <div id="orderSelectPanel" class="panel">
      <div id="capBanner" class="notice hidden"></div>
      <div id="wxBindNotice" class="notice hidden" role="status"></div>
      <details id="wxPrecheck" class="wx-guide">
        <summary>
          <span class="wx-guide-lead">
            <span class="wx-guide-tag">3 秒自检</span>
            <span>无需装插件或命令行 · 需中国大陆微信 8.0.70+「微信ClawBot」（海外 WeChat 暂不支持）</span>
          </span>
        </summary>
        <div class="wx-guide-grid">
          <div class="wx-guide-col">
            <strong class="wx-guide-title">开通前 3 秒微信资格自检</strong>
            <ul class="wx-guide-list">
              <li><strong>大陆微信 8.0.70+</strong>（部分安卓 8.0.68+）；海外手机号注册的 WeChat 暂不支持。</li>
              <li>打开微信「我 → 设置 → 插件」查看是否有「微信ClawBot」（部分大陆号未显示入口时，直接扫一扫也能拉起确认）。</li>
              <li><strong>单号互斥 · 私聊为主</strong>：同一微信号同时仅连 1 个活跃 ClawBot（新扫码会替换旧连接）；支持 1 对 1 私聊，暂不支持托管外部群聊。</li>
            </ul>
          </div>
          <div class="wx-guide-col">
            <strong class="wx-guide-title">无需命令行，3 步直接开聊</strong>
            <ol class="wx-guide-steps">
              <li><span class="wx-step-dot">1</span><span><strong>选套餐并扫码付款</strong>：云端自动准备独立私密空间，不用装 OpenClaw、Node.js 或敲命令。</span></li>
              <li><span class="wx-step-dot">2</span><span><strong>微信扫一扫点确认</strong>：开通后在本页生成专属二维码，用手机微信扫码点击确认连接。</span></li>
              <li><span class="wx-step-dot">3</span><span><strong>打开「微信ClawBot」对话</strong>：聊天列表自动出现对话窗，发一句“你好”即可使用。</span></li>
            </ol>
          </div>
        </div>
        <p class="wx-guide-note">提示：微信 ClawBot 由微信官方分批灰度放量，无单独申请表。如扫码提示“当前账号暂不支持”，可联系管理员协助处理，或先通过远程 MCP 客户端接入。</p>
      </details>
      <div id="tenantField" class="field hidden">
        <label for="tenantInput">开通时分配的助手编号（租户 ID，如 u-xxxxxxxx 或 friend）</label>
        <input id="tenantInput" type="text" autocomplete="off" spellcheck="false" placeholder="请输入开通时分配的助手编号（租户 ID）">
      </div>
      <div id="renewalCaveat" class="notice caveat hidden">
        续费说明：已到期账号请选含有效期的续期套餐（纯余额加油包仅补余额，无法恢复已到期账号）。续购更高档位含天数套餐可提高日限额与每分钟请求上限，不降级、不改变已有 MCP 授权范围。
      </div>
      <div id="plansGrid" class="plans" role="group" aria-label="选择套餐"></div>
      <p class="plan-footnote">对话轮次按常见混合场景（约 6,000 Tokens/轮）估算，实际随上下文与文档长度浮动；每日额度于北京时间 08:00（UTC 00:00）重置；例行每日待办简报不消耗对话额度。</p>
      <div id="formErr" class="notice err hidden" role="alert"></div>
      <button id="submitBtn" class="btn" type="button" disabled>前往支付宝扫码付款</button>
      <button id="submitWapBtn" class="btn secondary hidden" type="button" disabled>手机支付宝直接付款（免截屏扫码）</button>
      <div id="claimNotice" class="notice calm">
        贴心提示：本页会在当前标签页会话内自动保存订单恢复信息，切去支付宝付款或刷新本页通常可自动续接；但完全关闭标签页、清理浏览器数据或更换浏览器后将无法重新领取，请及时保存凭证。
      </div>
      <div class="trust-strip" aria-label="服务保障">
        <div class="trust-item"><strong>独立私密</strong>对话不串号</div>
        <div class="trust-item"><strong>透明计费</strong>不自动扣费</div>
        <div class="trust-item"><strong>余额不清零</strong>续期即恢复</div>
      </div>
    </div>
    <div id="wechatTabPanel" class="panel hidden">
      <div class="notice info">
        首次连接微信或掉线重连：输入你的助手编号与微信重连凭据（老用户也兼容原专属密钥）即可生成扫码二维码。请妥善保管凭据；重连时请用原绑定微信扫码。
      </div>
      <div id="wxTabNotice" class="notice hidden"></div>
      <div class="field">
        <label for="wxTenantInput">开通时分配的助手编号（租户 ID，如 u-xxxxxxxx 或 friend）</label>
        <input id="wxTenantInput" type="text" autocomplete="off" spellcheck="false" placeholder="请输入开通时分配的助手编号（租户 ID）">
      </div>
      <div class="field">
        <label for="wxTokenInput">微信重连凭据（或旧版专属密钥，粘贴整段 Bearer … 或纯凭据均可）</label>
        <input id="wxTokenInput" type="password" autocomplete="off" spellcheck="false" placeholder="请输入微信重连凭据或专属密钥">
      </div>
      <div id="wxTabErr" class="notice err hidden" role="alert"></div>
      <button id="wxStartBtn" class="btn success" type="button">生成微信登录二维码</button>
      <details class="wx-guide wx-guide-sub">
        <summary>
          <span class="wx-guide-lead">
            <span class="wx-guide-tag">扫码帮助</span>
            <span>无需命令行 · 大陆微信 8.0.70+ 扫码直连与常见问题</span>
          </span>
        </summary>
        <div class="wx-guide-grid">
          <div class="wx-guide-col">
            <strong class="wx-guide-title">3 步扫码连接</strong>
            <ol class="wx-guide-steps">
              <li><span class="wx-step-dot">1</span><span>输入开通时保存的助手编号与专属密钥，点击上方按钮生成二维码。</span></li>
              <li><span class="wx-step-dot">2</span><span>用手机微信「扫一扫」扫码并点击确认（掉线重连请使用原绑定微信号）。</span></li>
              <li><span class="wx-step-dot">3</span><span>在微信聊天列表找到「微信ClawBot」发送“你好”验证收发。</span></li>
            </ol>
          </div>
          <div class="wx-guide-col">
            <strong class="wx-guide-title">扫不了怎么办？</strong>
            <ul class="wx-guide-list">
              <li>确认微信已更新至 8.0.70+ 且为中国大陆手机号账号（海外 WeChat 暂不支持）。</li>
              <li>若「我 → 设置 → 插件」无「微信ClawBot」且扫码提示暂不支持，说明账号尚未覆盖官方灰度。</li>
              <li>每个微信号同时仅支持绑定 1 个活跃 ClawBot 实例，重复绑定会挤掉旧连接。</li>
            </ul>
          </div>
        </div>
      </details>
    </div>
  </div>

  <div id="orderView" class="panel hidden">
    <div class="order-heading">
      <strong id="orderTitle">开通专属助手</strong>
      <span id="orderStatusPill" class="status-pill" role="status">待支付</span>
    </div>
    <div id="orderSteps" class="order-steps" aria-label="开通进度">
      <div id="stepPay" class="order-step active"><span class="step-num">1</span><span>扫码付款</span></div>
      <div id="stepPrep" class="order-step"><span class="step-num">2</span><span id="stepPrepLabel">准备空间</span></div>
      <div id="stepReady" class="order-step"><span class="step-num">3</span><span id="stepReadyLabel">连接微信</span></div>
    </div>
    <div id="orderClaimWarn" class="notice calm-warn hidden" role="status">
      重要提示：当前标签页会话会自动尝试恢复本订单进度；但完全关闭标签页或更换浏览器将无法重新领取，请尽快完成微信连接并保存凭证。
    </div>
    <div id="orderMeta" class="kv"></div>
    <div id="manualNote" class="notice hidden"></div>
    <div id="qrWrap" class="qr-box hidden">
      <a id="openAlipayBtn" class="btn success hidden" href="#" rel="noopener noreferrer">手机一键打开支付宝付款</a>
      <div id="qrHint">请使用手机支付宝扫码完成支付，系统每 3 秒自动同步状态</div>
    </div>
    <div id="manualPaidBox" class="manual-paid-card hidden">
      <div class="field">
        <label for="payerNoteInput">选填：付款说明或支付宝单号后 4 位（最多 80 字）</label>
        <input id="payerNoteInput" type="text" maxlength="80" autocomplete="off" spellcheck="false" placeholder="例如：已转账，单号后 4 位 8291">
      </div>
      <button id="notifyPaidBtn" class="btn success" type="button">我已完成付款，通知管理员核款</button>
      <div id="notifyPaidStatus" class="notice info hidden" role="status"></div>
    </div>
    <div id="orderMsg" class="notice hidden"></div>
    <button id="recheckOrderBtn" class="btn secondary hidden" type="button">重新查询处理结果</button>
    <div class="order-outcomes">
      <div id="orderWechatCard" class="wechat-ready-card hidden">
        <p class="wechat-ready-copy">你的专属助手已准备就绪！纯微信用户直接点击下方按钮扫码即可开聊，无需折腾 MCP 或命令行。</p>
        <p class="wechat-ready-hint">用大陆微信 8.0.70+ 扫码确认后，在聊天列表打开「微信ClawBot」发一句“你好”即可（对话中随时发 /余额 可查余额与续费链接）。</p>
        <div id="orderWechatErr" class="notice err hidden" role="alert"></div>
        <button id="orderWechatStartBtn" class="btn success" type="button">微信扫码，立即开始对话</button>
        <button id="claimWxTokBtn" class="btn secondary hidden" type="button">查看并保存微信重连专用凭据（推荐保存，仅显示一次）</button>
        <div id="claimedWxTokBox" class="hidden">
          <div class="notice ok">请复制保存你的微信重连专用凭据（仅用于将来微信掉线重连，不开放 MCP/管理接口，仅展示这一次）。</div>
          <div class="kv">
            <div class="copy-row cred-first">
              <div class="copy-val"><span class="cred-key">助手编号</span><code id="resWxTenant"></code></div>
              <button id="copyWxTenantBtn" class="copy-btn" type="button">复制编号</button>
            </div>
            <div class="copy-row">
              <div class="copy-val"><span class="cred-key">微信重连凭据</span><code id="resWxTok"></code></div>
              <button id="copyWxTokBtn" class="copy-btn" type="button">复制凭据</button>
            </div>
          </div>
        </div>
      </div>
      <details id="advancedMcpBox" class="mcp-details hidden">
        <summary>接入外部 AI 工具 / 远程 MCP / GrokBot（可选高级，纯微信用户可跳过）</summary>
        <div class="mcp-steps">
          <button id="claimBtn" class="btn hidden" type="button">查看并保存远程 MCP 专属密钥（仅显示一次）</button>
          <div id="claimedBox" class="hidden">
            <div class="notice ok">远程 MCP 凭据仅展示这一次，请妥善保存在可信客户端中。</div>
            <div class="kv">
              <div class="copy-row cred-first">
                <div class="copy-val"><span class="cred-key">助手编号（租户 ID）</span><code id="resTenant"></code></div>
                <button id="copyTenantBtn" class="copy-btn" type="button">复制编号</button>
              </div>
              <div class="copy-row">
                <div class="copy-val"><span class="cred-key">远程接入 URL</span><code id="resUrl"></code></div>
                <button id="copyUrlBtn" class="copy-btn" type="button">复制 URL</button>
              </div>
              <div class="copy-row">
                <div class="copy-val"><span class="cred-key">Authorization 请求头值</span><code id="resAuth"></code></div>
                <button id="copyAuthBtn" class="copy-btn" type="button">复制 Bearer</button>
              </div>
            </div>
            <div class="mcp-steps">
              1. 类型选择「远程 HTTPS」<br>
              2. 服务器 URL 填写上面的远程接入 URL<br>
              3. HTTP 标头：键填 <code>Authorization</code>，值填上面的 <code>Bearer …</code>
            </div>
          </div>
        </div>
      </details>
    </div>
    <button id="backBtn" class="btn secondary" type="button">返回套餐页</button>
  </div>

  <div id="wxSessionView" class="panel hidden">
    <div class="order-heading">
      <strong id="wxSessionTitle" tabindex="-1">微信扫码直连</strong>
      <span id="wxSessionPill" class="status-pill" role="status">正在准备…</span>
    </div>
    <div id="wxSessionMeta" class="kv"></div>
    <div id="wxQrWrap" class="qr-box hidden">
      <div id="wxQrHint">请使用你本人的手机微信扫一扫并点击确认登录</div>
    </div>
    <div id="wxPinBox" class="manual-paid-card hidden">
      <div class="field">
        <label for="wxPinInput">微信安全验证码（提交期间加密暂存，用后即焚）</label>
        <input id="wxPinInput" type="password" inputmode="numeric" maxlength="16" autocomplete="off" spellcheck="false" placeholder="请输入手机上显示的数字验证码">
      </div>
      <button id="wxPinSubmitBtn" class="btn success" type="button">提交安全验证码</button>
    </div>
    <div id="wxSessionMsg" class="notice info" role="status">正在申请微信登录二维码（约 3–6 秒）…</div>
    <button id="wxCancelBtn" class="btn secondary" type="button">取消本次扫码</button>
    <button id="wxBackBtn" class="btn secondary hidden" type="button">返回上一页</button>
  </div>
</div>

<script nonce="{nonce}">
(function() {{
  'use strict';
  const ORDER_STORAGE_KEY = 'pa_pay_active_order_v1';
  const TENANT_ID_PATTERN = /^[a-z0-9](?!.*--)[a-z0-9-]{{1,30}}[a-z0-9]$/;
  const ORDER_ID_PATTERN = /^[A-Za-z0-9_-]{{8,64}}$/;
  const OFFICIAL_ALIPAY_QR_RE = /^https:\\/\\/qr\\.alipay\\.com\\/[^\\s]+$/;

  let catalog = null;
  let orderType = 'new_tenant';
  let selectedPlanId = '';
  // Minimal active-order handle (order_id + order_secret ONLY) persisted in same-tab sessionStorage
  // so mobile app-switching to Alipay survives refresh; cleared immediately on claim/complete/cancel/expiry.
  // NEVER persists MCP token, WeChat bind token, bind secret, PIN, or QR to any storage.
  let activeOrder = null;
  let activeSecret = '';
  let orderClaimed = false;
  let wxTokenClaimed = false;
  let creatingOrder = false;
  let pollTimer = null;
  let countdownTimer = null;
  let orderReqGen = 0;
  let notifySubmitting = false;
  let activeBindSession = null;
  let activeBindSecret = '';
  let bindPollTimer = null;
  let bindReturnView = 'select';
  let bindReqGen = 0;
  let bindPollPendingGen = -1;
  let bindMutating = false;

  const $ = (id) => document.getElementById(id);

  function saveOrderSession(orderId, orderSecret) {{
    if (!orderId || !orderSecret) return false;
    try {{
      const raw = JSON.stringify({{
        order_id: String(orderId),
        order_secret: String(orderSecret),
      }});
      window.sessionStorage.setItem(ORDER_STORAGE_KEY, raw);
      if (window.sessionStorage.getItem(ORDER_STORAGE_KEY) === raw) return true;
    }} catch (_e) {{}}
    clearOrderSession();
    return false;
  }}

  function clearOrderSession() {{
    try {{
      window.sessionStorage.removeItem(ORDER_STORAGE_KEY);
    }} catch (_e) {{}}
  }}

  function loadOrderSession() {{
    try {{
      const raw = window.sessionStorage.getItem(ORDER_STORAGE_KEY);
      if (raw === null) return null;
      if (!raw || raw.length > 512) {{
        clearOrderSession();
        return null;
      }}
      const doc = JSON.parse(raw);
      if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {{
        clearOrderSession();
        return null;
      }}
      const keys = Object.keys(doc);
      if (keys.length !== 2 || typeof doc.order_id !== 'string' || typeof doc.order_secret !== 'string') {{
        clearOrderSession();
        return null;
      }}
      if (!ORDER_ID_PATTERN.test(doc.order_id) || !/^[A-Za-z0-9_-]{{16,256}}$/.test(doc.order_secret)) {{
        clearOrderSession();
        return null;
      }}
      return {{ order_id: doc.order_id, order_secret: doc.order_secret }};
    }} catch (_e) {{
      clearOrderSession();
      return null;
    }}
  }}

  function formatBeijingIso(isoStr) {{
    if (!isoStr) return '';
    const d = new Date(isoStr);
    if (!Number.isFinite(d.getTime())) return String(isoStr);
    const bj = new Date(d.getTime() + 8 * 3600 * 1000);
    const y = bj.getUTCFullYear();
    const m = String(bj.getUTCMonth() + 1).padStart(2, '0');
    const day = String(bj.getUTCDate()).padStart(2, '0');
    const hh = String(bj.getUTCHours()).padStart(2, '0');
    const mm = String(bj.getUTCMinutes()).padStart(2, '0');
    return y + '-' + m + '-' + day + ' ' + hh + ':' + mm + '（北京时间）';
  }}

  function formatCountdown(isoStr) {{
    if (!isoStr) return '';
    const targetMs = Date.parse(isoStr);
    if (!Number.isFinite(targetMs)) return '';
    const sec = Math.floor((targetMs - Date.now()) / 1000);
    if (sec <= 0) return '已到期';
    const hrs = Math.floor(sec / 3600);
    const mins = Math.floor((sec % 3600) / 60);
    const remS = sec % 60;
    if (hrs > 0) return '剩余 ' + hrs + ' 小时 ' + mins + ' 分';
    return '剩余 ' + String(mins).padStart(2, '0') + ':' + String(remS).padStart(2, '0');
  }}

  const copyTimers = new WeakMap();

  async function copyTextWithFallback(text, btn, defaultLabel) {{
    if (!text) return;
    let ok = false;
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        await navigator.clipboard.writeText(text);
        ok = true;
      }}
    }} catch (_e) {{}}
    if (!ok) {{
      try {{
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', 'readonly');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand('copy');
        ta.remove();
      }} catch (_e) {{}}
    }}
    if (ok && btn) {{
      const prevTimer = copyTimers.get(btn);
      if (prevTimer !== undefined) {{
        clearTimeout(prevTimer);
      }}
      btn.textContent = '已复制';
      btn.classList.add('copied');
      const tid = setTimeout(() => {{
        copyTimers.delete(btn);
        btn.textContent = defaultLabel;
        btn.classList.remove('copied');
      }}, 1500);
      copyTimers.set(btn, tid);
    }}
  }}
  const statusLabels = {{
    pending_payment: '等待扫码支付',
    paid_pending_provision: '已付款 · 正在准备私密空间…',
    provisioning: '正在为你准备独立私密空间…',
    completed: '已完成',
    expired: '订单已超时',
    cancelled: '订单已取消',
    needs_review: '已收款 · 待管理员核查',
    paid_late_review: '超时后到账 · 已登记待管理员处理',
    failed: '开通未成功',
  }};

  function setErr(msg) {{
    const el = $('formErr');
    if (!msg) {{ el.classList.add('hidden'); el.textContent = ''; return; }}
    el.textContent = msg;
    el.classList.remove('hidden');
  }}

  function parsePriceCents(p) {{
    if (typeof p.price_cents === 'number' && Number.isFinite(p.price_cents)) {{
      return Math.round(p.price_cents);
    }}
    const m = String(p.price_cny || '').trim().match(/^(\\d+)(?:\\.(\\d{{1,2}}))?$/);
    if (!m) return 0;
    return parseInt(m[1], 10) * 100 + parseInt((m[2] || '').padEnd(2, '0'), 10);
  }}

  function parseCreditMicros(raw) {{
    if (raw === null || raw === undefined || raw === '') return 0;
    const str = typeof raw === 'string' ? raw.trim() : String(raw);
    const exact = str.match(/^(\\d+)(?:\\.(\\d{{1,6}}))?$/);
    if (exact) {{
      return parseInt(exact[1], 10) * 1000000 + parseInt((exact[2] || '').padEnd(6, '0'), 10);
    }}
    const num = Number(raw);
    if (!Number.isFinite(num) || num <= 0) return 0;
    const parts = num.toFixed(6).split('.');
    return parseInt(parts[0], 10) * 1000000 + parseInt(parts[1] || '0', 10);
  }}

  function formatYuanMicros(micros) {{
    const whole = Math.floor(micros / 1000000);
    const rem = micros % 1000000;
    if (rem === 0) return String(whole);
    const frac = String(rem).padStart(6, '0').replace(/0+$/, '');
    return whole + '.' + frac;
  }}

  function formatTokenCount(tokens) {{
    const count = Math.round(Number(tokens));
    if (!Number.isFinite(count) || count <= 0) return '';
    if (count >= 10000) {{
      return (count % 10000 === 0 ? String(count / 10000) : String(Math.round(count / 1000) / 10)) + '万';
    }}
    return String(count).replace(/\\B(?=(\\d{{3}})+(?!\\d))/g, ',');
  }}

  function formatDailyTag(tokens) {{
    const count = Math.round(Number(tokens));
    if (!Number.isFinite(count) || count <= 0) return '';
    const turns = Math.max(1, Math.round(count / 6000));
    return '日限 ' + formatTokenCount(count) + ' · 约 ' + turns + ' 轮/天';
  }}

  function buildPlanTags(p, mode) {{
    const tags = [];
    const priceMicros = parsePriceCents(p) * 10000;
    const creditMicros = parseCreditMicros(p.credit_amount);
    const extendDays = Number(p.extend_days || 0);
    const dailyLimit = Number(p.daily_token_limit || 0);
    const grantTokens = Number(p.grant_tokens || 0);
    const hasGrantTokens = Number.isFinite(grantTokens) && grantTokens > 0;

    if (creditMicros > 0) {{
      const creditLabel = formatYuanMicros(creditMicros);
      if (priceMicros > 0 && priceMicros === creditMicros) {{
        tags.push({{ text: '1:1 全额到账', credit: true }});
        if (extendDays === 0 && !hasGrantTokens) tags.push({{ text: '仅补余额', credit: false }});
      }} else if (priceMicros > creditMicros) {{
        tags.push({{ text: '含 ¥' + creditLabel + ' 额度', credit: true }});
        if (!hasGrantTokens) {{
          tags.push({{ text: '¥' + formatYuanMicros(priceMicros - creditMicros) + ' 云端托管', credit: false }});
        }}
      }} else {{
        tags.push({{ text: '含 ¥' + creditLabel + ' 额度', credit: true }});
      }}
    }}

    if (hasGrantTokens) {{
      tags.push({{ text: '含 ' + formatTokenCount(grantTokens) + ' Tokens', credit: false }});
    }}

    if (mode === 'topup') {{
      if (extendDays > 0) {{
        tags.push({{ text: '续期 ' + extendDays + ' 天', credit: false }});
        if (dailyLimit > 0) tags.push({{ text: '高档自动升限额', credit: false }});
      }}
    }} else {{
      if (extendDays > 0 && !(creditMicros > 0 && dailyLimit > 0)) {{
        tags.push({{ text: extendDays + ' 天有效', credit: false }});
      }}
      if (dailyLimit > 0) {{
        const dailyText = formatDailyTag(dailyLimit);
        if (dailyText) tags.push({{ text: dailyText, credit: false }});
      }}
    }}
    return tags;
  }}

  function buildPlanDesc(p, mode) {{
    const extendDays = Number(p.extend_days || 0);
    const creditMicros = parseCreditMicros(p.credit_amount);
    const grantTokens = Number(p.grant_tokens || 0);
    const hasGrantTokens = Number.isFinite(grantTokens) && grantTokens > 0;
    if (mode === 'topup' && extendDays > 0) {{
      const parts = [];
      if (creditMicros > 0) parts.push('¥' + formatYuanMicros(creditMicros) + ' 对话余额');
      if (hasGrantTokens) parts.push(formatTokenCount(grantTokens) + ' Tokens');
      if (parts.length) {{
        return '续期 ' + extendDays + ' 天并增加 ' + parts.join(' + ') + '（高档套餐自动上调日限额/RPM，不降级）';
      }}
      return '续期 ' + extendDays + ' 天（高档套餐自动上调日限额/RPM，不降级）';
    }}
    return (p.description && p.description.trim()) ? p.description : '';
  }}

  function updateSubmitLabel(filtered) {{
    const btn = $('submitBtn');
    const wapBtn = $('submitWapBtn');
    const chosen = filtered.find((p) => p.id === selectedPlanId);
    btn.textContent = chosen && chosen.price_cny
      ? ('前往支付宝扫码付款 · ¥' + chosen.price_cny)
      : '前往支付宝扫码付款';
    const wapOn = Boolean(catalog && catalog.wap_enabled);
    wapBtn.classList.toggle('hidden', !wapOn);
    if (wapOn) {{
      wapBtn.textContent = chosen && chosen.price_cny
        ? ('手机支付宝直付（免截屏扫码） · ¥' + chosen.price_cny)
        : '手机支付宝直付（免截屏扫码）';
    }}
  }}

  function updateOrderSteps(order) {{
    const isTopup = order.order_type === 'topup';
    const prepLabel = $('stepPrepLabel');
    const readyLabel = $('stepReadyLabel');
    prepLabel.textContent = isTopup ? '核验入账' : '准备空间';
    readyLabel.textContent = isTopup ? '即时生效' : '连接微信';
    const steps = [$('stepPay'), $('stepPrep'), $('stepReady')];
    for (const s of steps) {{
      s.classList.remove('active');
      s.classList.remove('done');
      s.classList.remove('warn');
      s.classList.remove('err');
    }}
    if (order.status === 'completed') {{
      steps[0].classList.add('done');
      steps[1].classList.add('done');
      steps[2].classList.add(isTopup ? 'done' : 'active');
    }} else if (order.status === 'needs_review' || order.status === 'paid_late_review') {{
      prepLabel.textContent = '待人工核实';
      steps[0].classList.add('done');
      steps[1].classList.add('warn');
    }} else if (order.status === 'failed') {{
      prepLabel.textContent = '开通失败';
      steps[0].classList.add('done');
      steps[1].classList.add('err');
    }} else if (order.status === 'paid_pending_provision' || order.status === 'provisioning') {{
      steps[0].classList.add('done');
      steps[1].classList.add('active');
    }} else if (order.status === 'expired' || order.status === 'cancelled') {{
      steps[0].classList.add('err');
    }} else {{
      steps[0].classList.add('active');
    }}
  }}

  function renderPlans() {{
    const grid = $('plansGrid');
    grid.replaceChildren();
    if (!catalog) return;
    const filtered = catalog.plans.filter((p) => p.order_types.includes(orderType));
    const cols = filtered.length <= 1 ? 1 : ((filtered.length === 2 || filtered.length === 4) ? 2 : 3);
    grid.classList.remove('plans-cols-1');
    grid.classList.remove('plans-cols-2');
    grid.classList.remove('plans-cols-3');
    grid.classList.add('plans-cols-' + cols);

    if (!filtered.some((p) => p.id === selectedPlanId)) {{
      const rec = (orderType === 'new_tenant' && filtered.length >= 2)
        ? filtered.find((p) => p.id === 'starter-30d')
        : null;
      selectedPlanId = rec ? rec.id : (filtered.length ? filtered[0].id : '');
    }}
    filtered.forEach((p) => {{
      const isRec = p.id === 'starter-30d' && filtered.length >= 2;
      const card = document.createElement('button');
      card.type = 'button';
      card.className = isRec ? 'plan plan-rec' : 'plan';
      card.setAttribute('aria-pressed', String(p.id === selectedPlanId));

      const topEl = document.createElement('span');
      topEl.className = 'plan-top';
      const titleWrap = document.createElement('span');
      titleWrap.className = 'plan-title-wrap';
      const nameEl = document.createElement('span');
      nameEl.className = 'plan-name';
      nameEl.textContent = p.name;
      titleWrap.appendChild(nameEl);
      if (isRec) {{
        const badgeEl = document.createElement('span');
        badgeEl.className = 'plan-badge';
        badgeEl.textContent = '推荐';
        titleWrap.appendChild(badgeEl);
      }}
      const checkEl = document.createElement('span');
      checkEl.className = 'plan-check';
      checkEl.setAttribute('aria-hidden', 'true');
      topEl.append(titleWrap, checkEl);

      const priceEl = document.createElement('span');
      priceEl.className = 'plan-price';
      const amountEl = document.createElement('span');
      amountEl.className = 'plan-price-amount';
      amountEl.textContent = '¥' + p.price_cny;
      priceEl.appendChild(amountEl);
      const extendDays = Number(p.extend_days || 0);
      const hasCredit = parseCreditMicros(p.credit_amount) > 0;
      const hasGrantTokens = Number.isFinite(Number(p.grant_tokens || 0)) && Number(p.grant_tokens || 0) > 0;
      if (extendDays > 0) {{
        const unitEl = document.createElement('span');
        unitEl.className = 'plan-price-unit';
        unitEl.textContent = '/ ' + extendDays + ' 天';
        priceEl.appendChild(unitEl);
      }} else if (hasCredit && hasGrantTokens) {{
        const unitEl = document.createElement('span');
        unitEl.className = 'plan-price-unit';
        unitEl.textContent = '余额与 Token 包';
        priceEl.appendChild(unitEl);
      }} else if (hasCredit) {{
        const unitEl = document.createElement('span');
        unitEl.className = 'plan-price-unit';
        unitEl.textContent = '余额不清零';
        priceEl.appendChild(unitEl);
      }} else if (hasGrantTokens) {{
        const unitEl = document.createElement('span');
        unitEl.className = 'plan-price-unit';
        unitEl.textContent = 'Token 包';
        priceEl.appendChild(unitEl);
      }}

      card.append(topEl, priceEl);
      const tagItems = buildPlanTags(p, orderType);
      if (tagItems.length) {{
        const tagsEl = document.createElement('span');
        tagsEl.className = 'plan-tags';
        for (const item of tagItems) {{
          const tag = document.createElement('span');
          tag.className = item.credit ? 'plan-tag plan-tag-credit' : 'plan-tag';
          tag.textContent = item.text;
          tagsEl.appendChild(tag);
        }}
        card.appendChild(tagsEl);
      }}
      const descText = buildPlanDesc(p, orderType);
      if (descText) {{
        const descEl = document.createElement('span');
        descEl.className = 'plan-desc';
        descEl.textContent = descText;
        card.appendChild(descEl);
      }}
      card.addEventListener('click', () => {{
        selectedPlanId = p.id;
        for (const option of grid.children) {{
          option.setAttribute('aria-pressed', String(option === card));
        }}
        updateSubmitLabel(filtered);
      }});
      grid.appendChild(card);
    }});

    updateSubmitLabel(filtered);
    const cap = $('capBanner');
    const wxNotice = $('wxBindNotice');
    if (orderType === 'new_tenant') {{
      $('tenantField').classList.add('hidden');
      $('renewalCaveat').classList.add('hidden');
      $('claimNotice').classList.remove('hidden');
      const wxPre = $('wxPrecheck');
      if (wxPre) wxPre.classList.remove('hidden');
      if (!catalog.new_tenant_available) {{
        cap.textContent = catalog.capacity_reason || '当前新开通名额已满（老用户可切换至「续费 / 加额度」或「连接微信」）';
        cap.classList.remove('hidden');
        wxNotice.textContent = '';
        wxNotice.classList.add('hidden');
        $('submitBtn').disabled = true;
        $('submitWapBtn').disabled = true;
      }} else {{
        cap.classList.add('hidden');
        if (catalog.wechat_bind_available === false) {{
          wxNotice.textContent = catalog.wechat_bind_reason || '当前微信扫码连接暂不可用，开通后可先通过远程 MCP 使用。';
          wxNotice.classList.remove('hidden');
        }} else {{
          wxNotice.textContent = '';
          wxNotice.classList.add('hidden');
        }}
        $('submitBtn').disabled = !selectedPlanId;
        $('submitWapBtn').disabled = !selectedPlanId;
      }}
    }} else {{
      $('tenantField').classList.remove('hidden');
      $('renewalCaveat').classList.remove('hidden');
      $('claimNotice').classList.add('hidden');
      const wxPre = $('wxPrecheck');
      if (wxPre) wxPre.classList.add('hidden');
      cap.classList.add('hidden');
      wxNotice.textContent = '';
      wxNotice.classList.add('hidden');
      $('submitBtn').disabled = !selectedPlanId;
      $('submitWapBtn').disabled = !selectedPlanId;
    }}
  }}

  async function loadCatalog() {{
    try {{
      const res = await fetch('/pay/api/catalog', {{ cache: 'no-store' }});
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error((data.error && data.error.message) || '加载套餐失败');
      catalog = data;
      const badge = $('modeBadge');
      badge.classList.remove('sandbox');
      if (data.payment_mode === 'alipay_prod') {{
        badge.textContent = '支付宝扫码 · 付款后自动开通';
      }} else if (data.payment_mode === 'alipay_sandbox') {{
        badge.textContent = '支付宝沙箱测试环境';
        badge.classList.add('sandbox');
      }} else {{
        badge.textContent = '支付宝扫码 · 核款后自动开通';
      }}
      if (orderType === 'wechat') renderWechatAvailability();
      else renderPlans();
    }} catch (e) {{
      setErr(e.message || '无法加载支付配置');
    }}
  }}

  function showQr(png, mode) {{
    const wrap = $('qrWrap');
    let img = wrap.querySelector('img');
    if (png) {{
      if (!img) {{
        img = document.createElement('img');
        img.alt = '支付宝付款二维码';
        wrap.prepend(img);
      }}
      img.classList.toggle('generated-qr', mode !== 'manual_qr');
      const src = 'data:image/png;base64,' + png;
      if (img.src !== src) img.src = src;
    }} else if (img) {{
      img.remove();
    }}
    wrap.classList.toggle('hidden', !png);
  }}

  function updateOrderCountdowns() {{
    const cdEl = document.getElementById('orderCountdownCode');
    if (cdEl && activeOrder && activeOrder.status === 'pending_payment') {{
      const target = activeOrder.awaiting_review
        ? (activeOrder.review_expires_at || activeOrder.expires_at)
        : (activeOrder.payment_expires_at || activeOrder.expires_at);
      cdEl.textContent = formatBeijingIso(target) + '（' + formatCountdown(target) + '）';
    }}
    const wxCdEl = document.getElementById('wxCountdownCode');
    if (wxCdEl && activeBindSession && !['completed', 'expired', 'failed', 'cancelled', 'unavailable'].includes(activeBindSession.status)) {{
      wxCdEl.textContent = formatBeijingIso(activeBindSession.expires_at) + '（' + formatCountdown(activeBindSession.expires_at) + '）';
    }}
  }}

  function showOrder(order, qrPngB64) {{
    activeOrder = order;
    // Clear sessionStorage as soon as order no longer needs tab recovery.
    const shouldClearSession = (
      ['expired', 'cancelled', 'failed'].includes(order.status)
      || (order.status === 'completed' && order.order_type === 'topup')
      || (order.status === 'completed' && !order.claimable && !order.wechat_bind_token_claimable && !order.wechat_bind_eligible)
    );
    if (shouldClearSession) {{
      clearOrderSession();
    }} else if (activeSecret) {{
      saveOrderSession(order.order_id, activeSecret);
    }}

    $('selectView').classList.add('hidden');
    $('orderView').classList.remove('hidden');
    $('orderTitle').textContent = order.order_type === 'new_tenant' ? '开通专属助手' : '续费与充值';
    updateOrderSteps(order);
    const showClaimWarn = order.order_type === 'new_tenant'
      && !orderClaimed
      && !['expired', 'cancelled', 'failed'].includes(order.status)
      && !(order.status === 'completed' && order.claimable === false && order.wechat_bind_token_claimable === false);
    $('orderClaimWarn').classList.toggle('hidden', !showClaimWarn);

    const pill = $('orderStatusPill');
    const label = order.awaiting_review ? '待管理员核款（24h 审核期）' : (statusLabels[order.status] || order.status);
    if (pill.textContent !== label) pill.textContent = label;
    pill.className = 'status-pill';
    if (order.status === 'completed') pill.classList.add('ok');
    else if (['expired', 'cancelled', 'failed'].includes(order.status)) pill.classList.add('err');
    else if (['needs_review', 'paid_late_review'].includes(order.status) || order.awaiting_review) pill.classList.add('warn');

    const meta = $('orderMeta');
    meta.textContent = '';
    const addLine = (lbl, val, copyLabel, codeId) => {{
      const d = document.createElement('div');
      d.className = copyLabel ? 'copy-row' : 'kv-row';
      const wrap = copyLabel ? document.createElement('div') : d;
      if (copyLabel) wrap.className = 'copy-val';
      const k = document.createElement('span');
      k.className = copyLabel ? 'cred-key' : 'kv-key';
      k.textContent = lbl;
      const c = document.createElement('code');
      if (codeId) c.id = codeId;
      c.textContent = val;
      wrap.appendChild(k);
      wrap.appendChild(c);
      if (copyLabel) {{
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'copy-btn';
        btn.textContent = copyLabel;
        btn.addEventListener('click', () => copyTextWithFallback(val, btn, copyLabel));
        d.appendChild(wrap);
        d.appendChild(btn);
      }}
      meta.appendChild(d);
    }};
    addLine('订单号', order.order_id, '复制订单号');
    addLine('所选方案', order.plan_name + '（应付 ¥' + order.price_cny + '）');
    if (order.target_tenant_id) addLine('助手编号', order.target_tenant_id, '复制编号');
    const expIso = order.awaiting_review
      ? (order.review_expires_at || order.expires_at)
      : (order.payment_expires_at || order.expires_at);
    const expTitle = order.awaiting_review ? '人工核款有效至' : '订单有效期至';
    const expText = order.status === 'pending_payment'
      ? (formatBeijingIso(expIso) + (expIso ? ('（' + formatCountdown(expIso) + '）') : ''))
      : formatBeijingIso(expIso);
    addLine(expTitle, expText, '', 'orderCountdownCode');
    if (order.status === 'pending_payment' && expIso) {{
      if (!countdownTimer) countdownTimer = setInterval(updateOrderCountdowns, 1000);
    }} else if (countdownTimer && !activeBindSession) {{
      clearInterval(countdownTimer);
      countdownTimer = null;
    }}

    const manualNote = $('manualNote');
    if (order.provider_mode === 'manual_qr' && order.status === 'pending_payment') {{
      const payee = catalog && catalog.manual_payee_name ? ('收款人：' + catalog.manual_payee_name + ' · ') : '';
      manualNote.textContent = order.awaiting_review
        ? (payee + '已提交核款申请并进入 24 小时审核期，请勿重复转账；管理员确认后本页自动开通。')
        : (payee + '转账备注请务必填写订单号：' + order.order_id + '（可点上方「复制订单号」）。' + ((catalog && catalog.manual_notice) || ''));
      manualNote.classList.remove('hidden');
    }} else {{
      manualNote.classList.add('hidden');
    }}

    // Official Alipay mobile deep-link ONLY for verified qr.alipay.com URLs (NEVER manual_qr).
    const alipayLink = $('openAlipayBtn');
    if (order.status === 'pending_payment' && order.official_alipay_qr && OFFICIAL_ALIPAY_QR_RE.test(order.qr_payload || '')) {{
      alipayLink.href = 'alipays://platformapi/startapp?saId=10000007&qrcode=' + encodeURIComponent(order.qr_payload);
      alipayLink.classList.remove('hidden');
    }} else {{
      alipayLink.href = '#';
      alipayLink.classList.add('hidden');
    }}

    // Hide payment QR once manual_qr entered 24h review window so user does not pay twice.
    if (order.awaiting_review) {{
      showQr('', order.provider_mode);
    }} else if (order.status !== 'pending_payment' || qrPngB64 !== undefined) {{
      showQr(order.status === 'pending_payment' && qrPngB64, order.provider_mode);
    }}

    const paidBox = $('manualPaidBox');
    const paidInput = $('payerNoteInput');
    const paidBtn = $('notifyPaidBtn');
    const paidStatus = $('notifyPaidStatus');
    if (order.provider_mode === 'manual_qr' && order.status === 'pending_payment') {{
      paidBox.classList.remove('hidden');
      if (order.manual_review_requested) {{
        paidInput.disabled = true;
        paidBtn.disabled = true;
        paidBtn.textContent = '已提交核款提醒';
        paidStatus.classList.remove('hidden');
        if (order.manual_review_status === 'queued') {{
          paidStatus.className = 'notice ok';
          paidStatus.textContent = '已将核款提醒加入管理员微信推送队列，确认收款后本页会自动开通，请保持页面打开。';
        }} else if (order.manual_review_status === 'failed') {{
          paidStatus.className = 'notice';
          paidStatus.textContent = '微信核款提醒推送暂时失败，请联系管理员提供订单号人工核实。';
        }} else {{
          paidStatus.className = 'notice info';
          paidStatus.textContent = '已提交核款申请，正在将提醒加入管理员微信推送队列…';
        }}
      }} else if (!notifySubmitting) {{
        paidInput.disabled = false;
        paidBtn.disabled = false;
        paidBtn.textContent = '我已完成付款，通知管理员核款';
        paidStatus.className = 'notice info hidden';
        paidStatus.textContent = '';
      }}
    }} else {{
      paidBox.classList.add('hidden');
    }}

    const msg = $('orderMsg');
    msg.className = 'notice hidden';
    const recheckBtn = $('recheckOrderBtn');
    recheckBtn.classList.add('hidden');
    if (order.status === 'completed' && order.order_type === 'topup') {{
      msg.className = 'notice ok';
      const hasApplied = order.applied_extend_days !== undefined && order.applied_extend_days !== null;
      const appliedDays = hasApplied ? Number(order.applied_extend_days) : NaN;
      const hasExt = order.extend_days !== undefined && order.extend_days !== null && order.extend_days !== '';
      const extDays = hasExt ? Number(order.extend_days) : NaN;
      if (Number.isFinite(appliedDays) && appliedDays > 0) {{
        msg.textContent = '续费已即时到账（已延长 ' + Math.trunc(appliedDays) + ' 天有效期）！原有微信连接与密钥无需重新配置，下一条消息即可继续使用。';
      }} else if (Number.isFinite(appliedDays) && appliedDays === 0 && Number.isFinite(extDays) && extDays > 0) {{
        msg.textContent = '余额已即时到账！你的账号本身为长期有效，已保持长期有效不变；原有连接无需重新配置。';
      }} else if (Number.isFinite(extDays) && extDays > 0) {{
        msg.textContent = '续费已即时到账（已延长 ' + Math.trunc(extDays) + ' 天有效期）！原有微信连接与密钥无需重新配置，下一条消息即可继续使用。';
      }} else if (Number.isFinite(extDays) && extDays === 0) {{
        msg.textContent = '余额已即时到账！本次仅补充额度、不延长有效期；原有连接无需重新配置，如账号已到期请另购含有效期的续期套餐。';
      }} else {{
        msg.textContent = '入账已完成！原有微信连接与密钥无需重新配置；如账号已到期且本次订单不含续期天数，请另购含有效期的续期套餐。';
      }}
    }} else if (order.status === 'paid_pending_provision' || order.status === 'provisioning') {{
      msg.className = 'notice info';
      msg.textContent = '已收到付款！正在为你准备独立私密空间并开通访问，通常需 5–15 秒，请保持本页打开…';
    }} else if (order.status === 'expired' || order.status === 'cancelled' || order.status === 'failed') {{
      msg.className = 'notice err';
      msg.textContent = '订单未在有效期内完成支付。若你已转账，请保留订单号联系管理员补开通或核查。';
      if (order.status === 'expired' && order.provider_mode === 'manual_qr') recheckBtn.classList.remove('hidden');
    }} else if (order.status === 'needs_review' || order.status === 'paid_late_review') {{
      msg.className = 'notice';
      msg.textContent = '系统已记录你的收款凭证，当前转入管理员核实或补开通处理。管理员处理完成后可点击下方「重新查询处理结果」继续。';
      recheckBtn.classList.remove('hidden');
    }}

    const advMcp = $('advancedMcpBox');
    const showMcpArea = Boolean(order.claimable || orderClaimed);
    advMcp.classList.toggle('hidden', !showMcpArea);
    if (order.claimable) {{
      $('claimBtn').classList.remove('hidden');
    }} else {{
      $('claimBtn').classList.add('hidden');
    }}
    $('claimWxTokBtn').classList.toggle('hidden', !order.wechat_bind_token_claimable || wxTokenClaimed);
    if (order.wechat_bind_eligible || order.wechat_bind_token_claimable || wxTokenClaimed) {{
      $('orderWechatCard').classList.remove('hidden');
      $('orderWechatStartBtn').classList.toggle('hidden', !order.wechat_bind_eligible);
    }} else {{
      $('orderWechatCard').classList.add('hidden');
    }}
  }}

  async function pollOnce(forceRefresh) {{
    if (!activeOrder || !activeSecret || notifySubmitting) return;
    if (!forceRefresh && ['completed', 'expired', 'cancelled', 'failed', 'needs_review', 'paid_late_review'].includes(activeOrder.status)) {{
      if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
      return;
    }}
    const polledOrder = activeOrder;
    const reqGen = orderReqGen;
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(polledOrder.order_id), {{
        headers: {{ 'X-Order-Secret': activeSecret }},
        cache: 'no-store',
      }});
      const data = await res.json();
      if (reqGen !== orderReqGen) return;
      if ([403, 404].includes(res.status)) {{
        clearOrderSession();
        return;
      }}
      if (res.ok && data.ok && data.order && activeOrder === polledOrder && !notifySubmitting) {{
        showOrder(data.order, data.qr_png_base64 || '');
        if (!['completed', 'expired', 'cancelled', 'failed', 'needs_review', 'paid_late_review'].includes(data.order.status) && !pollTimer) {{
          pollTimer = setInterval(() => pollOnce(false), 3000);
        }}
      }}
    }} catch (_e) {{}}
  }}

  $('recheckOrderBtn').addEventListener('click', () => pollOnce(true));

  function renderWechatAvailability() {{
    const notice = $('wxTabNotice');
    const reason = catalog && catalog.wechat_bind_available === false && catalog.wechat_bind_reason;
    notice.textContent = reason || '';
    notice.classList.toggle('hidden', !reason);
  }}

  function setOrderType(type) {{
    if (creatingOrder) return;
    if (orderType === 'wechat' && type !== orderType) {{
      clearBindSessionUi();
      $('wxTenantInput').value = '';
    }}
    orderType = type;
    $('tabNew').setAttribute('aria-pressed', String(type === 'new_tenant'));
    $('tabTopup').setAttribute('aria-pressed', String(type === 'topup'));
    $('tabWechat').setAttribute('aria-pressed', String(type === 'wechat'));
    setErr('');
    $('wxTabErr').classList.add('hidden');
    $('wxTabErr').textContent = '';
    if (type === 'wechat') {{
      $('orderSelectPanel').classList.add('hidden');
      $('wechatTabPanel').classList.remove('hidden');
      renderWechatAvailability();
    }} else {{
      $('wechatTabPanel').classList.add('hidden');
      $('wxTokenInput').value = '';
      $('orderSelectPanel').classList.remove('hidden');
      renderPlans();
    }}
  }}
  $('tabNew').addEventListener('click', () => setOrderType('new_tenant'));
  $('tabTopup').addEventListener('click', () => setOrderType('topup'));
  $('tabWechat').addEventListener('click', () => setOrderType('wechat'));

  async function createOrderFlow(paymentChannel) {{
    if (creatingOrder || orderType === 'wechat') return;
    setErr('');
    const body = {{ order_type: orderType, plan_id: selectedPlanId }};
    if (paymentChannel === 'wap') body.payment_channel = 'wap';
    if (orderType === 'topup') {{
      body.target_tenant_id = ($('tenantInput').value || '').trim();
      if (!body.target_tenant_id) {{ setErr('请先填写需要续费或充值的助手编号'); return; }}
    }}
    creatingOrder = true;
    const tabs = [$('tabNew'), $('tabTopup'), $('tabWechat')];
    for (const tab of tabs) tab.disabled = true;
    $('submitBtn').disabled = true;
    $('submitWapBtn').disabled = true;
    try {{
      const res = await fetch('/pay/api/orders', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify(body),
        cache: 'no-store',
      }});
      const data = await res.json();
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '创建订单失败');
      }}
      orderReqGen += 1;
      activeSecret = data.order_secret;
      orderClaimed = false;
      wxTokenClaimed = false;
      notifySubmitting = false;
      $('payerNoteInput').value = '';
      $('claimedBox').classList.add('hidden');
      $('claimedWxTokBox').classList.add('hidden');
      if (paymentChannel === 'wap') {{
        if (!saveOrderSession(data.order.order_id, activeSecret)) {{
          setErr('浏览器未能存储当前订单，已停止跳转。请启用会话存储或改用扫码付款。');
          return;
        }}
        window.location.assign('/pay/wap');
        return;
      }}
      showOrder(data.order, data.qr_png_base64 || '');
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = setInterval(() => pollOnce(false), 3000);
    }} catch (e) {{
      setErr(e.message || '下单失败');
    }} finally {{
      creatingOrder = false;
      for (const tab of tabs) tab.disabled = false;
      $('submitBtn').disabled = false;
      $('submitWapBtn').disabled = false;
    }}
  }}
  $('submitBtn').addEventListener('click', () => createOrderFlow('qr'));
  $('submitWapBtn').addEventListener('click', () => createOrderFlow('wap'));

  $('notifyPaidBtn').addEventListener('click', async () => {{
    if (!activeOrder || !activeSecret || notifySubmitting) return;
    const submittedSecret = activeSecret;
    const paidInput = $('payerNoteInput');
    const paidBtn = $('notifyPaidBtn');
    const paidStatus = $('notifyPaidStatus');
    notifySubmitting = true;
    paidInput.disabled = true;
    paidBtn.disabled = true;
    paidBtn.textContent = '正在提交核款提醒…';
    paidStatus.className = 'notice info hidden';
    paidStatus.textContent = '';
    try {{
      const note = (paidInput.value || '').trim();
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(activeOrder.order_id) + '/notify-paid', {{
        method: 'POST',
        headers: {{ 'X-Order-Secret': submittedSecret, 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ buyer_note: note }}),
        cache: 'no-store',
      }});
      const data = await res.json();
      if (activeSecret !== submittedSecret) return;
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '提交核款提醒失败');
      }}
      if (data.order) {{
        showOrder(data.order);
      }}
    }} catch (e) {{
      if (activeSecret !== submittedSecret) return;
      paidStatus.className = 'notice err';
      paidStatus.textContent = e.message || '提交核款提醒失败，请稍后重试';
      paidInput.disabled = false;
      paidBtn.disabled = false;
      paidBtn.textContent = '我已完成付款，通知管理员核款';
    }} finally {{
      if (activeSecret === submittedSecret) notifySubmitting = false;
    }}
  }});

  function setClaimPending(pending) {{
    for (const id of ['backBtn', 'claimBtn', 'claimWxTokBtn', 'orderWechatStartBtn']) {{
      $(id).disabled = pending;
    }}
  }}

  $('claimBtn').addEventListener('click', async () => {{
    if (!activeOrder || !activeSecret) return;
    const generation = orderReqGen;
    setClaimPending(true);
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(activeOrder.order_id) + '/claim', {{
        method: 'POST',
        headers: {{ 'X-Order-Secret': activeSecret, 'Content-Type': 'application/json' }},
        body: '{{}}',
        cache: 'no-store',
      }});
      const data = await res.json();
      if (generation !== orderReqGen) return;
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '领取失败');
      }}
      orderClaimed = true;
      $('orderClaimWarn').classList.add('hidden');
      $('claimBtn').classList.add('hidden');
      $('resTenant').textContent = data.tenant_id;
      $('resUrl').textContent = data.mcp_url;
      $('resAuth').textContent = 'Bearer ' + data.mcp_token;
      $('claimedBox').classList.remove('hidden');
    }} catch (e) {{
      if (generation !== orderReqGen) return;
      const msg = $('orderMsg');
      msg.className = 'notice err';
      msg.textContent = e.message || '领取失败';
    }} finally {{
      setClaimPending(false);
    }}
  }});

  $('claimWxTokBtn').addEventListener('click', async () => {{
    if (!activeOrder || !activeSecret) return;
    const generation = orderReqGen;
    setClaimPending(true);
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(activeOrder.order_id) + '/claim-wechat-token', {{
        method: 'POST',
        headers: {{ 'X-Order-Secret': activeSecret, 'Content-Type': 'application/json' }},
        body: '{{}}',
        cache: 'no-store',
      }});
      const data = await res.json();
      if (generation !== orderReqGen) return;
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '领取微信重连凭据失败');
      }}
      wxTokenClaimed = true;
      $('claimWxTokBtn').classList.add('hidden');
      $('resWxTenant').textContent = data.tenant_id;
      $('resWxTok').textContent = data.wechat_bind_token;
      $('claimedWxTokBox').classList.remove('hidden');
    }} catch (e) {{
      if (generation !== orderReqGen) return;
      const errEl = $('orderWechatErr');
      errEl.textContent = e.message || '领取失败';
      errEl.classList.remove('hidden');
    }} finally {{
      setClaimPending(false);
    }}
  }});

  function wireCopy(btnId, textElId) {{
    const btn = $(btnId);
    if (!btn) return;
    const label = btn.textContent;
    btn.addEventListener('click', () => copyTextWithFallback($(textElId).textContent || '', btn, label));
  }}
  wireCopy('copyTenantBtn', 'resTenant');
  wireCopy('copyUrlBtn', 'resUrl');
  wireCopy('copyAuthBtn', 'resAuth');
  wireCopy('copyWxTenantBtn', 'resWxTenant');
  wireCopy('copyWxTokBtn', 'resWxTok');

  const wxStatusLabels = {{
    requested: '正在申请二维码…',
    qr_ready: '等待微信扫码',
    scanned: '已扫码 · 待手机确认',
    need_pin: '需输入安全验证码',
    pin_submitted: '已提交验证码 · 校验中…',
    committing: '已确认 · 正在连接微信…',
    completed: '微信边车已就绪',
    expired: '二维码已过期',
    failed: '连接未完成',
    cancelled: '已取消',
    unavailable: '无法查询会话',
  }};

  function showWxQr(b64) {{
    const wrap = $('wxQrWrap');
    const existing = wrap.querySelector('img');
    if (b64) {{
      const img = existing || document.createElement('img');
      img.alt = '微信登录二维码';
      img.className = 'generated-qr';
      const src = 'data:image/png;base64,' + b64;
      if (img.src !== src) img.src = src;
      if (!existing) wrap.insertBefore(img, $('wxQrHint'));
      wrap.classList.remove('hidden');
    }} else {{
      if (existing) existing.remove();
      wrap.classList.add('hidden');
    }}
  }}

  function clearBindSessionUi() {{
    bindReqGen += 1;
    bindMutating = false;
    if (bindPollTimer) {{ clearInterval(bindPollTimer); bindPollTimer = null; }}
    activeBindSession = null;
    activeBindSecret = '';
    $('wxStartBtn').disabled = false;
    $('orderWechatStartBtn').disabled = false;
    showWxQr('');
    $('wxPinInput').value = '';
    $('wxPinBox').classList.add('hidden');
  }}

  function renderBindSession(sess) {{
    const previousStatus = activeBindSession && activeBindSession.status;
    activeBindSession = sess;
    $('selectView').classList.add('hidden');
    $('orderView').classList.add('hidden');
    $('wxSessionView').classList.remove('hidden');
    if (!previousStatus) $('wxSessionTitle').focus();

    const pill = $('wxSessionPill');
    pill.textContent = wxStatusLabels[sess.status] || sess.status;
    pill.className = 'status-pill';
    if (sess.status === 'completed') pill.classList.add('ok');
    else if (['expired', 'failed', 'cancelled', 'unavailable'].includes(sess.status)) pill.classList.add('err');
    else if (sess.status === 'need_pin') pill.classList.add('warn');

    const meta = $('wxSessionMeta');
    meta.textContent = '';
    const addM = (k, v) => {{
      const d = document.createElement('div');
      d.className = 'kv-row';
      const kEl = document.createElement('span');
      kEl.className = 'kv-key';
      kEl.textContent = k;
      const c = document.createElement('code');
      c.textContent = v;
      d.appendChild(kEl);
      d.appendChild(c);
      meta.appendChild(d);
    }};
    addM('助手编号', sess.tenant_id);
    const expRow = document.createElement('div');
    expRow.className = 'kv-row';
    const expK = document.createElement('span');
    expK.className = 'kv-key';
    expK.textContent = '会话有效至';
    const expC = document.createElement('code');
    expC.id = 'wxCountdownCode';
    expC.textContent = formatBeijingIso(sess.expires_at) + (sess.expires_at ? ('（' + formatCountdown(sess.expires_at) + '）') : '');
    expRow.appendChild(expK);
    expRow.appendChild(expC);
    meta.appendChild(expRow);
    if (sess.expires_at && !countdownTimer) countdownTimer = setInterval(updateOrderCountdowns, 1000);

    showWxQr((sess.status === 'qr_ready' || sess.status === 'scanned') ? (sess.qr_png_base64 || '') : '');

    if (sess.status === 'need_pin') {{
      $('wxPinBox').classList.remove('hidden');
      $('wxPinSubmitBtn').disabled = false;
      if (previousStatus !== 'need_pin') $('wxPinInput').focus();
    }} else {{
      $('wxPinInput').value = '';
      $('wxPinBox').classList.add('hidden');
    }}

    const msg = $('wxSessionMsg');
    if (sess.status === 'requested') {{
      msg.className = 'notice info';
      msg.textContent = '正在为你的专属空间申请微信登录二维码（通常需 3–6 秒）…';
    }} else if (sess.status === 'qr_ready') {{
      msg.className = 'notice info';
      msg.textContent = '请使用你本人的手机微信扫一扫上方二维码并点击确认登录（切勿扫描他人微信号）。';
    }} else if (sess.status === 'scanned') {{
      msg.className = 'notice info';
      msg.textContent = '已识别扫码，请在手机微信上点击「确认登录」…';
    }} else if (sess.status === 'need_pin') {{
      msg.className = 'notice';
      msg.textContent = '微信要求输入手机上显示的安全验证码，请填写后点击提交。';
    }} else if (sess.status === 'pin_submitted') {{
      msg.className = 'notice info';
      msg.textContent = '已提交安全验证码，正在向微信官方确认登录…';
    }} else if (sess.status === 'committing') {{
      msg.className = 'notice info';
      msg.textContent = '扫码已确认！正在为你安全连接微信专属通道，请稍候…';
    }} else if (sess.status === 'completed') {{
      msg.className = 'notice ok';
      msg.textContent = '微信已连接成功（微信边车已就绪）！现在打开微信发一句「你好」试试吧。';
    }} else if (sess.status === 'cancelled') {{
      msg.className = 'notice';
      msg.textContent = sess.error_message || '已取消本次扫码连接。';
    }} else {{
      msg.className = 'notice err';
      msg.textContent = sess.error_message || '扫码连接未完成，请返回后重新生成二维码。';
    }}

    const isTerminal = ['completed', 'expired', 'failed', 'cancelled', 'unavailable'].includes(sess.status);
    if (isTerminal) {{
      clearBindSessionUi();
      $('wxCancelBtn').classList.add('hidden');
      $('wxBackBtn').classList.remove('hidden');
      $('wxBackBtn').focus();
    }} else if (sess.status === 'committing') {{
      $('wxCancelBtn').classList.add('hidden');
      $('wxBackBtn').classList.add('hidden');
    }} else {{
      $('wxCancelBtn').disabled = false;
      $('wxCancelBtn').classList.remove('hidden');
      $('wxBackBtn').classList.add('hidden');
    }}
  }}

  async function pollBindOnce() {{
    if (!activeBindSession || !activeBindSecret || bindMutating || bindPollPendingGen === bindReqGen) return;
    const reqGen = bindReqGen;
    bindPollPendingGen = reqGen;
    const sid = activeBindSession.session_id;
    const sec = activeBindSecret;
    try {{
      const res = await fetch('/pay/api/wechat-bind/sessions/' + encodeURIComponent(sid), {{
        headers: {{ 'X-Bind-Secret': sec }},
        cache: 'no-store',
      }});
      const data = await res.json();
      if (reqGen !== bindReqGen) return;
      if (res.ok && data.ok && data.session) {{
        renderBindSession(data.session);
      }} else if ([403, 404, 410].includes(res.status)) {{
        renderBindSession({{ ...activeBindSession, status: 'unavailable', error_message: '无法查询此会话，请返回后重新验证。' }});
      }} else {{
        throw new Error('status unavailable');
      }}
    }} catch (_e) {{
      if (reqGen !== bindReqGen) return;
      showWxQr('');
      $('wxPinInput').value = '';
      $('wxPinBox').classList.add('hidden');
      $('wxSessionMsg').className = 'notice err';
      $('wxSessionMsg').textContent = '暂时无法查询扫码进度，正在重试…';
    }} finally {{
      if (bindPollPendingGen === reqGen) bindPollPendingGen = -1;
    }}
  }}

  function cancelBind(sessionId, secret) {{
    return fetch('/pay/api/wechat-bind/sessions/' + encodeURIComponent(sessionId) + '/cancel', {{
      method: 'POST',
      headers: {{ 'X-Bind-Secret': secret, 'Content-Type': 'application/json' }},
      body: '{{}}',
      cache: 'no-store',
    }});
  }}

  async function startWechatBind(mode) {{
    const errEl = mode === 'order' ? $('orderWechatErr') : $('wxTabErr');
    const btnEl = mode === 'order' ? $('orderWechatStartBtn') : $('wxStartBtn');
    errEl.classList.add('hidden');
    errEl.textContent = '';

    const headers = {{ 'Content-Type': 'application/json' }};
    let body;
    if (mode === 'order') {{
      if (!activeOrder || !activeSecret) return;
      headers['X-Order-Secret'] = activeSecret;
      body = {{ auth_mode: 'order', order_id: activeOrder.order_id, restart: true }};
    }} else {{
      const tid = ($('wxTenantInput').value || '').trim();
      let tok = ($('wxTokenInput').value || '').trim();
      if (/^Bearer\\s+/i.test(tok)) tok = tok.replace(/^Bearer\\s+/i, '').trim();
      if (!tid || !tok) {{
        errEl.textContent = '请填写你的助手编号和微信重连凭据';
        errEl.classList.remove('hidden');
        return;
      }}
      headers['X-Tenant-Token'] = tok;
      $('wxTokenInput').value = '';
      body = {{ auth_mode: 'tenant', tenant_id: tid, restart: true }};
    }}
    btnEl.disabled = true;
    const reqGen = ++bindReqGen;
    try {{
      const res = await fetch('/pay/api/wechat-bind/sessions', {{
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        cache: 'no-store',
      }});
      const data = await res.json();
      if (reqGen !== bindReqGen) {{
        if (res.ok && data.ok && data.session && data.session_secret) {{
          await cancelBind(data.session.session_id, data.session_secret);
        }}
        return;
      }}
      if (!res.ok || !data.ok || !data.session) {{
        throw new Error((data.error && data.error.message) || '生成微信登录二维码失败');
      }}
      bindReturnView = mode === 'order' ? 'order' : 'select';
      activeBindSecret = data.session_secret;
      renderBindSession(data.session);
      if (bindPollTimer) clearInterval(bindPollTimer);
      bindPollTimer = setInterval(pollBindOnce, 2000);
    }} catch (e) {{
      if (reqGen !== bindReqGen) return;
      errEl.textContent = e.message || '发起微信扫码连接失败';
      errEl.classList.remove('hidden');
    }} finally {{
      if (reqGen === bindReqGen) btnEl.disabled = false;
    }}
  }}

  $('orderWechatStartBtn').addEventListener('click', () => startWechatBind('order'));
  $('wxStartBtn').addEventListener('click', () => startWechatBind('tenant'));

  $('wxPinSubmitBtn').addEventListener('click', async () => {{
    if (!activeBindSession || !activeBindSecret || bindMutating) return;
    const pin = ($('wxPinInput').value || '').trim();
    if (!/^[0-9]{{1,16}}$/.test(pin)) {{
      $('wxSessionMsg').className = 'notice err';
      $('wxSessionMsg').textContent = '请输入 1 到 16 位纯数字安全验证码';
      return;
    }}
    const reqGen = ++bindReqGen;
    bindMutating = true;
    $('wxPinInput').value = '';
    $('wxCancelBtn').disabled = true;
    $('wxPinSubmitBtn').disabled = true;
    try {{
      const res = await fetch('/pay/api/wechat-bind/sessions/' + encodeURIComponent(activeBindSession.session_id) + '/pin', {{
        method: 'POST',
        headers: {{ 'X-Bind-Secret': activeBindSecret, 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ pin }}),
        cache: 'no-store',
      }});
      const data = await res.json();
      if (reqGen !== bindReqGen) return;
      if (!res.ok || !data.ok || !data.session) {{
        throw new Error((data.error && data.error.message) || '提交验证码失败');
      }}
      renderBindSession(data.session);
    }} catch (e) {{
      if (reqGen !== bindReqGen) return;
      $('wxSessionMsg').className = 'notice err';
      $('wxSessionMsg').textContent = e.message || '提交验证码失败';
    }} finally {{
      if (reqGen === bindReqGen) {{
        bindMutating = false;
        $('wxCancelBtn').disabled = false;
        $('wxPinSubmitBtn').disabled = false;
      }}
    }}
  }});

  $('wxCancelBtn').addEventListener('click', async () => {{
    if (!activeBindSession || !activeBindSecret || bindMutating) return;
    const reqGen = ++bindReqGen;
    bindMutating = true;
    $('wxPinSubmitBtn').disabled = true;
    $('wxCancelBtn').disabled = true;
    try {{
      const res = await cancelBind(activeBindSession.session_id, activeBindSecret);
      const data = await res.json();
      if (reqGen !== bindReqGen) return;
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '取消失败');
      }}
      renderBindSession(data.session);
    }} catch (e) {{
      if (reqGen !== bindReqGen) return;
      $('wxSessionMsg').className = 'notice err';
      $('wxSessionMsg').textContent = e.message || '当前暂不可取消';
    }} finally {{
      if (reqGen === bindReqGen) {{
        bindMutating = false;
        $('wxCancelBtn').disabled = false;
        $('wxPinSubmitBtn').disabled = false;
      }}
    }}
  }});

  $('wxBackBtn').addEventListener('click', () => {{
    clearBindSessionUi();
    $('wxSessionView').classList.add('hidden');
    if (bindReturnView === 'order' && activeOrder) {{
      $('orderView').classList.remove('hidden');
      $('orderWechatStartBtn').focus();
    }} else {{
      $('selectView').classList.remove('hidden');
      $('wxStartBtn').focus();
      loadCatalog();
    }}
  }});

  $('backBtn').addEventListener('click', () => {{
    clearBindSessionUi();
    clearOrderSession();
    orderReqGen += 1;
    if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
    if (countdownTimer) {{ clearInterval(countdownTimer); countdownTimer = null; }}
    activeOrder = null;
    activeSecret = '';
    orderClaimed = false;
    wxTokenClaimed = false;
    notifySubmitting = false;
    $('orderClaimWarn').classList.add('hidden');
    $('payerNoteInput').value = '';
    $('payerNoteInput').disabled = false;
    $('manualPaidBox').classList.add('hidden');
    $('orderWechatCard').classList.add('hidden');
    $('advancedMcpBox').classList.add('hidden');
    $('claimedWxTokBox').classList.add('hidden');
    $('recheckOrderBtn').classList.add('hidden');
    $('wxTokenInput').value = '';
    $('resTenant').textContent = '';
    $('resUrl').textContent = '';
    $('resAuth').textContent = '';
    $('resWxTenant').textContent = '';
    $('resWxTok').textContent = '';
    showQr('');
    $('claimedBox').classList.add('hidden');
    $('wxSessionView').classList.add('hidden');
    $('orderView').classList.add('hidden');
    $('selectView').classList.remove('hidden');
    loadCatalog();
  }});

  function applyUrlPrefill() {{
    try {{
      const params = new URLSearchParams(window.location.search || '');
      const tabVals = params.getAll('tab');
      const tenantVals = params.getAll('tenant');
      if (tabVals.length === 1) {{
        const t = tabVals[0].trim().toLowerCase();
        if (t === 'topup') setOrderType('topup');
        else if (t === 'wechat') setOrderType('wechat');
        else if (t === 'new' || t === 'new_tenant') setOrderType('new_tenant');
      }}
      if (tenantVals.length === 1) {{
        const tid = tenantVals[0].trim();
        if (TENANT_ID_PATTERN.test(tid)) {{
          $('tenantInput').value = tid;
          $('wxTenantInput').value = tid;
        }}
      }}
    }} catch (_e) {{}}
  }}

  async function maybeRestoreOrderSession() {{
    const saved = loadOrderSession();
    if (!saved) return;
    const reqGen = ++orderReqGen;
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(saved.order_id), {{
        headers: {{ 'X-Order-Secret': saved.order_secret }},
        cache: 'no-store',
      }});
      const data = await res.json();
      if (reqGen !== orderReqGen) return;
      if (!res.ok || !data.ok || !data.order) {{
        if ([403, 404, 410].includes(res.status)) clearOrderSession();
        else setErr('暂时无法恢复订单，请稍后刷新本页，避免重复付款。');
        return;
      }}
      activeSecret = saved.order_secret;
      showOrder(data.order, data.qr_png_base64 || '');
      if (!['completed', 'expired', 'cancelled', 'failed', 'needs_review', 'paid_late_review'].includes(data.order.status)) {{
        if (pollTimer) clearInterval(pollTimer);
        pollTimer = setInterval(() => pollOnce(false), 3000);
      }}
    }} catch (_e) {{
      if (reqGen === orderReqGen) setErr('暂时无法恢复订单，请稍后刷新本页，避免重复付款。');
    }}
  }}

  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {{
    document.addEventListener('visibilitychange', () => {{
      if (!document.hidden) {{
        updateOrderCountdowns();
        if (activeOrder && activeSecret) pollOnce(false);
      }}
    }});
  }}
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {{
    window.addEventListener('focus', () => {{
      updateOrderCountdowns();
    }});
  }}

  applyUrlPrefill();
  loadCatalog().then(() => maybeRestoreOrderSession());
}})();
</script>
</body>
</html>
'''
    return html.encode('utf-8')


def _render_review_html(nonce: str) -> bytes:
    """Static CSP-protected mobile review page (zero order data or token in GET HTML)."""
    html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex,nofollow">
<title>收款核对与一键开通 · 个人助手</title>
<style nonce="{nonce}">
:root {{
  color-scheme:light;
  --bg-top:#FBF8F3;
  --bg-mid:#F8F4EC;
  --bg-bot:#F3EEE5;
  --surface:#FFFFFF;
  --surface-soft:#F5F0E7;
  --border:#E4DCD0;
  --control-border:#847B70;
  --text:#231F1B;
  --text-2:#4E4740;
  --muted:#635B52;
  --brand:#A64627;
  --cyan-deep:#345C4B;
  --sky-bg:#F6EFE6;
  --sky-border:#E5D5C3;
  --sky-text:#4A392C;
  --mint-bg:#ECF4EF;
  --mint-border:#B9D4C5;
  --mint-text:#244A3B;
  --mint-btn:#2F5E4B;
  --mint-btn-hover:#264E3E;
  --warn-bg:#FDF5E6;
  --warn-border:#ECD3A5;
  --warn-text:#7A4B12;
  --err-bg:#FDF0ED;
  --err-border:#EFC2B6;
  --err-text:#9E311E;
  --err-hover:#F9E2DC;
  --code-bg:#F1EAE0;
  --code-border:#DDD3C5;
  --shadow:0 18px 42px -26px rgba(35,31,27,.14),0 1px 3px rgba(35,31,27,.04);
  --serif:"Songti SC","STSong","Noto Serif CJK SC","Source Han Serif SC",Georgia,"Times New Roman",serif;
  --sans:-apple-system,BlinkMacSystemFont,"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC","SF Pro Text",sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}}
* {{ box-sizing:border-box; }}
html {{ -webkit-text-size-adjust:100%; }}
body {{
  margin:0;
  min-height:100vh;
  padding:28px 16px 56px;
  color:var(--text);
  overflow-wrap:anywhere;
  font-family:var(--sans);
  background:
    radial-gradient(620px 260px at 20% -50px,rgba(235,215,200,.46),transparent 72%),
    radial-gradient(520px 240px at 85% -40px,rgba(185,212,197,.28),transparent 70%),
    linear-gradient(180deg,var(--bg-top) 0%,var(--bg-mid) 46%,var(--bg-bot) 100%);
  -webkit-font-smoothing:antialiased;
}}
.wrap {{ max-width:560px; margin:0 auto; }}
.hero {{ text-align:center; margin-bottom:20px; }}
.kicker {{
  display:inline-flex; align-items:center; gap:6px;
  margin-bottom:8px; font-size:12px; font-weight:600; letter-spacing:.06em; color:var(--muted);
}}
.brand-mark {{ color:var(--brand); flex-shrink:0; }}
.hero h1 {{
  margin:0 0 8px;
  font-family:var(--serif);
  font-size:26px; font-weight:700; letter-spacing:-.01em; color:var(--text);
  text-wrap:balance;
}}
.hero p {{
  margin:0 auto; max-width:440px;
  color:var(--text-2); font-size:13.5px; line-height:1.6;
  text-wrap:balance;
}}
.panel {{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:22px;
  padding:22px;
  box-shadow:var(--shadow);
}}
.amount-banner {{
  text-align:center;
  padding:18px 14px;
  margin-bottom:16px;
  border-radius:16px;
  background:linear-gradient(180deg,var(--sky-bg) 0%,var(--surface) 100%);
  border:1px solid var(--sky-border);
}}
.amount-label {{ display:block; font-size:12.5px; font-weight:600; color:var(--muted); margin-bottom:5px; }}
.amount-val {{
  display:block;
  font-size:36px; font-weight:800; letter-spacing:-.025em; line-height:1.08;
  color:var(--brand); font-variant-numeric:tabular-nums; font-feature-settings:"tnum" 1;
}}
.order-heading {{
  display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;
  gap:8px; padding-bottom:12px; margin-bottom:14px;
  border-bottom:1px solid var(--border);
}}
#revTitle {{ font-family:var(--serif); font-size:18px; font-weight:700; color:var(--text); }}
.status-pill {{
  display:inline-flex; align-items:center; padding:4px 11px; border-radius:999px;
  font-size:12px; font-weight:600;
  background:var(--sky-bg); color:var(--cyan-deep); border:1px solid var(--sky-border);
}}
.status-pill.ok {{ background:var(--mint-bg); color:var(--mint-text); border-color:var(--mint-border); }}
.status-pill.warn {{ background:var(--warn-bg); color:var(--warn-text); border-color:var(--warn-border); }}
.status-pill.err {{ background:var(--err-bg); color:var(--err-text); border-color:var(--err-border); }}
.kv {{
  background:var(--surface-soft); border:1px solid var(--border); border-radius:13px;
  padding:12px 15px; margin:12px 0; font-size:13px; line-height:1.7;
  color:var(--text-2); overflow-wrap:anywhere; word-break:break-word;
}}
.kv-row {{
  display:flex; align-items:baseline; justify-content:space-between; gap:12px;
  padding:3px 0;
}}
.kv-row + .kv-row {{ border-top:1px dashed var(--border); margin-top:3px; padding-top:6px; }}
.kv-key {{ color:var(--muted); font-size:12.5px; font-weight:600; flex-shrink:0; }}
.kv strong {{ color:var(--text); }}
.kv code {{
  color:var(--cyan-deep);
  background:var(--code-bg); border:1px solid var(--code-border);
  padding:1px 7px; border-radius:6px;
  font-family:var(--mono);
  font-size:12px; word-break:break-all;
}}
#revBuyerNote {{ margin-top:4px; color:var(--text); font-size:13.5px; line-height:1.6; }}
.notice {{
  background:var(--warn-bg); border:1px solid var(--warn-border);
  color:var(--warn-text); border-radius:12px;
  padding:11px 14px; font-size:12.5px; line-height:1.6; margin:14px 0;
}}
.notice.info {{ background:var(--sky-bg); border-color:var(--sky-border); color:var(--sky-text); }}
.notice.ok {{ background:var(--mint-bg); border-color:var(--mint-border); color:var(--mint-text); }}
.notice.err {{ background:var(--err-bg); border-color:var(--err-border); color:var(--err-text); }}
.field {{ margin-bottom:14px; }}
.field label {{ display:block; font-size:13px; font-weight:600; color:var(--text-2); margin-bottom:6px; }}
.field input {{
  width:100%; padding:11px 13px; border-radius:12px;
  border:1.5px solid var(--control-border);
  background:var(--surface-soft); color:var(--text);
  font-family:inherit; font-size:14.5px;
  transition:border-color .16s ease,box-shadow .16s ease,background .16s ease;
}}
.field input::placeholder {{ color:var(--muted); opacity:1; }}
.field input:focus {{
  outline:none; background:var(--surface);
  border-color:var(--cyan-deep);
  box-shadow:0 0 0 3px rgba(52,92,75,.14);
}}
.btn {{
  width:100%; padding:13.5px 18px; border:1px solid transparent; border-radius:14px;
  background:var(--mint-btn);
  color:var(--surface); font-family:inherit; font-size:15px; font-weight:700;
  cursor:pointer; font-variant-numeric:tabular-nums;
  box-shadow:0 10px 22px -14px rgba(47,94,75,.48);
  transition:background .16s ease,transform .14s ease,opacity .16s ease;
}}
.btn:hover:not(:disabled) {{ background:var(--mint-btn-hover); transform:translateY(-1px); }}
.btn:focus-visible {{ outline:2px solid var(--cyan-deep); outline-offset:2px; }}
.btn:disabled {{ opacity:.5; cursor:not-allowed; box-shadow:none; transform:none; }}
.btn.danger-soft {{
  margin-top:10px;
  background:var(--err-bg); color:var(--err-text);
  border-color:var(--err-border); box-shadow:none;
}}
.btn.danger-soft:hover:not(:disabled) {{ background:var(--err-hover); }}
.hidden {{ display:none !important; }}
@media (max-width:520px) {{
  body {{ padding:18px 12px 44px; }}
  .hero h1 {{ font-size:22px; }}
  .panel {{ padding:16px; border-radius:18px; }}
  .amount-val {{ font-size:31px; }}
  .kv-row {{ flex-direction:column; gap:2px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  *, *::before, *::after {{ transition:none !important; }}
  .btn:hover:not(:disabled) {{ transform:none; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div class="kicker">
      <svg class="brand-mark" viewBox="0 0 24 24" width="16" height="16" fill="none" aria-hidden="true">
        <circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="1.5"></circle>
        <path d="M12 6.6v10.8M6.6 12h10.8M8.2 8.2l7.6 7.6M15.8 8.2l-7.6 7.6" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"></path>
      </svg>
      <span>个人助手 · 管理员核款</span>
    </div>
    <h1>收款核对与一键开通</h1>
    <p>请先在支付宝核对实收金额与转账备注订单号，确认无误后再点击开通。</p>
  </div>
  <div class="panel">
    <div id="stateBox" class="notice info" role="status">正在加载待核实订单…</div>
    <div id="reviewBody" class="hidden">
      <div class="order-heading">
        <strong id="revTitle">待核实订单</strong>
        <span id="revPill" class="status-pill">待核实</span>
      </div>
      <div class="amount-banner">
        <span class="amount-label">请核对支付宝实收金额</span>
        <span id="revAmount" class="amount-val">¥0.00</span>
      </div>
      <div id="revMeta" class="kv"></div>
      <div id="revBuyerNoteBox" class="kv hidden">
        <strong>买家付款说明（纯文本）：</strong>
        <div id="revBuyerNote"></div>
      </div>
      <div id="actionSection" class="hidden">
        <div class="notice">
          核对提示：确认收款后将自动开通空间或即时入账。若短时间内存在多笔相同金额订单，建议填写下方支付宝交易单号以防重复核销。
        </div>
        <div class="field">
          <label for="receiptRefInput">支付宝交易单号（选填，留空则按单号快捷核销）</label>
          <input id="receiptRefInput" type="text" maxlength="80" autocomplete="off" spellcheck="false" placeholder="选填：粘贴支付宝交易单号">
        </div>
        <div class="field">
          <label for="operatorNoteInput">核款备注（选填）</label>
          <input id="operatorNoteInput" type="text" maxlength="120" autocomplete="off" spellcheck="false" placeholder="选填：记录核对说明">
        </div>
        <button id="approveBtn" class="btn" type="button">确认已收款并立即开通</button>
        <button id="cancelBtn" class="btn danger-soft" type="button">未收到款 / 取消订单</button>
      </div>
    </div>
  </div>
</div>

<script nonce="{nonce}">
(function() {{
  'use strict';
  // Kept STRICTLY in JS memory — NEVER persisted to browser storage or left in address bar.
  let reviewToken = '';
  let currentReview = null;
  let busy = false;

  const $ = (id) => document.getElementById(id);
  const statusLabels = {{
    pending_payment: '待审核收款',
    paid_pending_provision: '已确认 · 正在自动开通',
    provisioning: '正在准备专属空间',
    completed: '已完成开通 / 到账',
    expired: '订单已超时关闭',
    cancelled: '订单已取消',
    needs_review: '已记录收款 · 需终端核查',
    paid_late_review: '超时到账 · 需终端核查',
    failed: '开通失败',
  }};

  function setState(cls, text) {{
    const box = $('stateBox');
    if (!text) {{ box.className = 'notice hidden'; box.textContent = ''; return; }}
    box.className = 'notice ' + cls;
    box.textContent = text;
  }}

  function renderSummary(rev) {{
    currentReview = rev;
    $('reviewBody').classList.remove('hidden');
    $('revTitle').textContent = rev.order_type === 'new_tenant' ? '开通专属助手' : '续费与充值';
    $('revAmount').textContent = '¥' + rev.price_cny;

    const pill = $('revPill');
    pill.textContent = statusLabels[rev.status] || rev.status;
    pill.className = 'status-pill';
    if (rev.status === 'completed' || rev.status === 'paid_pending_provision') pill.classList.add('ok');
    else if (['expired', 'cancelled', 'failed'].includes(rev.status)) pill.classList.add('err');
    else if (['needs_review', 'paid_late_review'].includes(rev.status)) pill.classList.add('warn');

    const meta = $('revMeta');
    meta.textContent = '';
    const addRow = (k, v) => {{
      const row = document.createElement('div');
      row.className = 'kv-row';
      const kEl = document.createElement('span');
      kEl.className = 'kv-key';
      kEl.textContent = k;
      const code = document.createElement('code');
      code.textContent = v;
      row.appendChild(kEl);
      row.appendChild(code);
      meta.appendChild(row);
    }};
    addRow('订单号', rev.order_id);
    addRow('套餐', rev.plan_name);
    if (rev.target_tenant_id) addRow('续费助手编号', rev.target_tenant_id);
    if (rev.created_at) addRow('下单时间', rev.created_at);
    if (rev.expires_at) addRow('截止时间', rev.expires_at);

    if (rev.buyer_note) {{
      $('revBuyerNote').textContent = rev.buyer_note;
      $('revBuyerNoteBox').classList.remove('hidden');
    }} else {{
      $('revBuyerNote').textContent = '';
      $('revBuyerNoteBox').classList.add('hidden');
    }}

    if (rev.actionable) {{
      $('approveBtn').textContent = '确认已收到 ¥' + rev.price_cny + '，立即开通';
      $('actionSection').classList.remove('hidden');
    }} else {{
      $('actionSection').classList.add('hidden');
    }}
  }}

  async function init() {{
    const m = window.location.pathname.match(/^\\/pay\\/review\\/(rv[0-9a-f]{{48}})$/);
    if (!m) {{
      setState('info', '未检测到审核凭证。请返回微信聊天记录，重新点击原收款核实链接打开本页。');
      return;
    }}
    try {{
      window.history.replaceState(null, '', '/pay/review');
    }} catch (_e) {{
      // Browsers without usable history APIs must discard the credential before inspection.
      window.location.replace('/pay/review');
      return;
    }}
    reviewToken = m[1];

    try {{
      const res = await fetch('/pay/api/review/inspect', {{
        method: 'POST',
        headers: {{ 'X-Review-Token': reviewToken, 'Content-Type': 'application/json' }},
        body: '{{}}',
        cache: 'no-store',
      }});
      const data = await res.json();
      if (!res.ok || !data.ok || !data.review) {{
        reviewToken = '';
        throw new Error((data.error && data.error.message) || '审核链接无效或已关闭');
      }}
      renderSummary(data.review);
      if (data.review.actionable) {{
        setState('', '');
      }} else {{
        reviewToken = '';
        setState('info', '该订单已处理完成（当前状态：' + (statusLabels[data.review.status] || data.review.status) + '），无需重复操作。');
      }}
    }} catch (e) {{
      setState('err', e.message || '加载待核实订单失败');
    }}
  }}

  async function submitAction(kind) {{
    if (!reviewToken || !currentReview || busy) return;
    busy = true;
    $('approveBtn').disabled = true;
    $('cancelBtn').disabled = true;
    try {{
      const url = kind === 'approve' ? '/pay/api/review/approve' : '/pay/api/review/cancel';
      const payload = kind === 'approve'
        ? {{
            order_id: currentReview.order_id,
            amount_cents: currentReview.price_cents,
            receipt_ref: ($('receiptRefInput').value || '').trim(),
            operator_note: ($('operatorNoteInput').value || '').trim(),
          }}
        : {{
            order_id: currentReview.order_id,
            reason: ($('operatorNoteInput').value || '').trim() || 'operator_cancelled_web',
          }};
      const res = await fetch(url, {{
        method: 'POST',
        headers: {{ 'X-Review-Token': reviewToken, 'Content-Type': 'application/json' }},
        body: JSON.stringify(payload),
        cache: 'no-store',
      }});
      const data = await res.json();
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '操作失败');
      }}
      reviewToken = '';
      if (data.review) renderSummary(data.review);
      $('actionSection').classList.add('hidden');
      if (data.outcome === 'completed') {{
        setState('ok', '已确认收款！续费额度已即时到账生效。');
      }} else if (data.outcome === 'paid_pending_provision') {{
        setState('ok', '已确认收款！系统正在自动准备专属空间（约 10–30 秒），买家页面将自动开放领取与扫码连接。');
      }} else if (data.outcome === 'cancelled') {{
        setState('info', '已取消该订单并释放预留名额。');
      }} else {{
        setState('warn', '已记录收款凭证，但订单进入人工核查状态（' + (statusLabels[data.outcome] || data.outcome) + '），请在终端核实后处理。');
      }}
    }} catch (e) {{
      setState('err', e.message || '提交审核结果失败');
      $('approveBtn').disabled = false;
      $('cancelBtn').disabled = false;
    }} finally {{
      busy = false;
    }}
  }}

  $('approveBtn').addEventListener('click', () => submitAction('approve'));
  $('cancelBtn').addEventListener('click', () => submitAction('cancel'));
  init();
}})();
</script>
</body>
</html>
'''
    return html.encode('utf-8')


def _render_wap_redirect_html(nonce: str, *, expected_gateway_url: str) -> bytes:
    """Isolated CSP-hardened Alipay WAP submitter page (strict form-action pinned to official Alipay origin)."""
    gw_json = json.dumps(expected_gateway_url)
    html = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex,nofollow">
<title>正在前往支付宝 · 个人助手</title>
<style nonce="{nonce}">
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#F8F4EC;color:#231F1B;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;padding:20px}}
.card{{max-width:420px;width:100%;background:#fff;border:1px solid #E4DCD0;border-radius:16px;padding:24px;text-align:center}}
.err{{color:#A83226;margin-top:12px;font-size:14px}}
a{{display:inline-block;margin-top:16px;color:#B85D3B;text-decoration:none;font-weight:600}}
</style>
</head>
<body>
<div class="card">
  <h2 id="title">正在安全前往支付宝…</h2>
  <p id="msg">付款完成后会自动返回订单页核验到账，请勿关闭当前标签页。</p>
  <div id="err" class="err"></div>
  <a href="/pay">返回订单页</a>
</div>
<script nonce="{nonce}">
(async function() {{
  'use strict';
  const EXPECTED_GW = {gw_json};
  const showErr = (text) => {{
    document.getElementById('title').textContent = '无法发起支付宝跳转';
    document.getElementById('err').textContent = text;
  }};
  let saved = null;
  try {{
    const raw = window.sessionStorage.getItem('pa_pay_active_order_v1');
    saved = raw && raw.length <= 512 ? JSON.parse(raw) : null;
  }} catch (_e) {{}}
  if (!saved || Object.keys(saved).length !== 2 || typeof saved.order_id !== 'string' || typeof saved.order_secret !== 'string'
      || !/^[A-Za-z0-9_-]{{8,64}}$/.test(saved.order_id) || !/^[A-Za-z0-9_-]{{16,256}}$/.test(saved.order_secret)) {{
    showErr('未找到有效的待支付订单会话，请返回订单页重新下单。');
    return;
  }}
  try {{
    const res = await fetch('/pay/api/orders/' + encodeURIComponent(saved.order_id) + '/wap-launch', {{
      method: 'POST',
      headers: {{ 'X-Order-Secret': saved.order_secret, 'Content-Type': 'application/json' }},
      body: '{{}}',
      cache: 'no-store',
    }});
    const data = await res.json();
    if (!res.ok || !data.ok || !data.gateway_url || !data.params || data.gateway_url !== EXPECTED_GW) {{
      throw new Error((data.error && data.error.message) || '支付宝跳转参数校验失败');
    }}
    const form = document.createElement('form');
    form.method = 'POST';
    form.action = data.gateway_url;
    for (const [k, v] of Object.entries(data.params)) {{
      const inp = document.createElement('input');
      inp.type = 'hidden';
      inp.name = k;
      inp.value = String(v);
      form.appendChild(inp);
    }}
    document.body.appendChild(form);
    form.submit();
  }} catch (e) {{
    showErr(e.message || '网络异常，请返回订单页重试。');
  }}
}})();
</script>
</body>
</html>
'''
    return html.encode('utf-8')


class PayPortalApp:
    """Public payment portal & Alipay callback application (strictly isolated to port 8791)."""

    def __init__(
        self,
        store: PaymentStore,
        *,
        trusted_proxy_cidrs: tuple[str, ...] = (),
        enforce_trusted_peer: bool = False,
        expected_payment_mode: str = '',
        query_min_interval_s: float = DEFAULT_QUERY_MIN_INTERVAL_S,
        alipay_transport=None,
        clock_mono=time.monotonic,
    ):
        self.store = store
        self.dir = store.dir
        self.enforce_trusted_peer = bool(enforce_trusted_peer)
        self.expected_payment_mode = str(expected_payment_mode or '').strip().lower()
        self.query_min_interval_s = max(0.5, float(query_min_interval_s))
        self.alipay_transport = alipay_transport
        self._clock_mono = clock_mono
        self._limiter = _SlidingRateLimiter(clock_mono=clock_mono)
        self._alipay_sem = threading.BoundedSemaphore(DEFAULT_ALIPAY_UPSTREAM_CONCURRENCY)
        self._qr_cache_lock = threading.Lock()
        self._qr_cache: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._query_lock = threading.Lock()
        self._query_inflight: set[str] = set()
        self._query_last_mono: OrderedDict[str, float] = OrderedDict()

        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
            ipaddress.ip_network('127.0.0.0/8'),
            ipaddress.ip_network('::1/128'),
        ]
        for raw in trusted_proxy_cidrs:
            cleaned = str(raw or '').strip()
            if cleaned:
                nets.append(ipaddress.ip_network(cleaned, strict=False))
        self._trusted_nets = tuple(nets)

    def readiness_check(self) -> tuple[bool, dict[str, Any]]:
        """Verify alipay.json, plans.json, claim_seal.key, and billing.sqlite3 readability without side effects."""
        try:
            cfg = load_alipay_config(self.dir)
            if self.expected_payment_mode and cfg['mode'] != self.expected_payment_mode:
                raise AlipayError(f'支付模式不匹配（期望 {self.expected_payment_mode}，实际 {cfg["mode"]}）')
            plans = load_plans(self.dir)
            if not plans:
                raise PaymentError('套餐列表为空')
            load_claim_seal_key(self.dir)
            with self.store.billing._lock, closing(self.store.billing._connect()) as conn:
                conn.execute('SELECT 1 FROM payment_orders LIMIT 1').fetchone()
            return True, {
                'ok': True,
                'service': 'billing-pay-portal',
                'payment_mode': cfg['mode'],
                'wap_enabled': bool(cfg.get('wap_enabled', False)),
            }
        except (AlipayError, PaymentError, BillingError, OSError, Exception) as exc:
            return False, {
                'ok': False,
                'service': 'billing-pay-portal',
                'payment_mode': 'unconfigured',
                'error': str(exc)[:120],
            }

    def is_trusted_peer(self, peer_ip: str) -> bool:
        ip = _parse_ip(peer_ip)
        if ip is None:
            return False
        return any(ip in net for net in self._trusted_nets)

    def resolve_client_ip(self, peer_ip: str, headers: Any) -> str:
        """Trust `X-PA-Client-IP` ONLY from trusted ingress proxy peers; NEVER trust X-Forwarded-For."""
        if self.is_trusted_peer(peer_ip):
            vals = _header_values(headers, 'X-PA-Client-IP')
            if len(vals) > 1:
                raise PaymentError('不允许重复的客户端来源头', status=400, code='duplicate_header')
            if vals:
                parsed = _parse_ip(vals[0])
                if parsed is None:
                    raise PaymentError('客户端来源 IP 无效', status=400, code='invalid_client_ip')
                return str(parsed)
        parsed_peer = _parse_ip(peer_ip)
        return str(parsed_peer) if parsed_peer is not None else '0.0.0.0'

    def _build_alipay_client(self, cfg: dict[str, Any]) -> AlipayClient:
        return AlipayClient(cfg, transport=self.alipay_transport, clock=self.store.clock)

    def render_order_qr_b64(self, order: dict[str, Any]) -> str:
        if order.get('status') != 'pending_payment':
            return ''
        mode = order.get('provider_mode', '')
        cfg = load_alipay_config(self.dir)
        if mode == 'manual_qr' and cfg.get('manual_qr_png_b64'):
            return cfg['manual_qr_png_b64']
        payload = str(order.get('qr_payload') or '').strip()
        if not payload:
            return ''
        cache_key = (mode, payload)
        with self._qr_cache_lock:
            hit = self._qr_cache.get(cache_key)
            if hit is not None:
                self._qr_cache.move_to_end(cache_key)
                return hit
        png_bytes = render_png_bytes(payload, scale=6, quiet_zone=4)
        b64 = base64.b64encode(png_bytes).decode('ascii')
        with self._qr_cache_lock:
            if len(self._qr_cache) >= MAX_QR_CACHE_ENTRIES:
                self._qr_cache.popitem(last=False)
            self._qr_cache[cache_key] = b64
        return b64

    def _maybe_coalesced_alipay_query(self, order: dict[str, Any]) -> None:
        """At most one in-flight query per order with minimum backoff interval."""
        if order.get('status') != 'pending_payment':
            return
        mode = order.get('provider_mode', '')
        if mode not in ('alipay_prod', 'alipay_sandbox'):
            return
        oid = order['order_id']
        with self._query_lock:
            now_m = self._clock_mono()
            cutoff = now_m - self.query_min_interval_s
            while self._query_last_mono and next(iter(self._query_last_mono.values())) <= cutoff:
                self._query_last_mono.popitem(last=False)
            if oid in self._query_inflight:
                return
            if oid in self._query_last_mono or len(self._query_last_mono) >= self.store.max_global_pending:
                return
            if not self._alipay_sem.acquire(blocking=False):
                return
            self._query_inflight.add(oid)
            self._query_last_mono[oid] = now_m
        try:
            cfg = load_alipay_config(self.dir)
            if cfg['mode'] != mode:
                return
            client = self._build_alipay_client(cfg)
            res = client.query(oid)
            self.store.mark_order_queried(oid)
            if res.get('is_paid'):
                self.store.confirm_payment(
                    oid,
                    provider_mode=res['mode'],
                    provider_env=res['provider_env'],
                    provider_trade_no=res['trade_no'],
                    amount_cents=res['amount_cents'],
                    source='alipay_query',
                )
        except (AlipayError, PaymentError, OSError):
            # Best-effort fallback poll; never break client status view on transient Alipay outage.
            return
        finally:
            self._alipay_sem.release()
            with self._query_lock:
                self._query_inflight.discard(oid)

    def handle_catalog(self, client_ip: str) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('catalog', client_ip, limit=60, window_s=60.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        return 200, self.store.get_public_catalog()

    def handle_create_order(self, client_ip: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('create_order', client_ip, limit=10, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '下单过于频繁，请稍后再试'}}
        if not isinstance(payload, dict):
            return 400, {'error': {'code': 'invalid_request', 'message': '请求体必须为 JSON 对象'}}
        extra = set(payload) - {'order_type', 'plan_id', 'target_tenant_id', 'payment_channel'}
        if extra:
            return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
        cfg = load_alipay_config(self.dir)
        channel = str(payload.get('payment_channel') or 'qr').strip().lower()
        need_upstream = cfg['mode'] in ('alipay_prod', 'alipay_sandbox') and channel == 'qr'
        client = self._build_alipay_client(cfg) if cfg['mode'] in ('alipay_prod', 'alipay_sandbox') else None
        if need_upstream and not self._alipay_sem.acquire(blocking=False):
            return 503, {'error': {'code': 'alipay_busy', 'message': '当前支付通道繁忙，请稍候片刻再试'}}
        try:
            order, secret = self.store.create_order(
                order_type=str(payload.get('order_type') or ''),
                plan_id=str(payload.get('plan_id') or ''),
                target_tenant_id=str(payload.get('target_tenant_id') or ''),
                payment_channel=channel,
                client_ip=client_ip,
                alipay_client=client,
            )
        finally:
            if need_upstream:
                self._alipay_sem.release()
        qr_b64 = self.render_order_qr_b64(order)
        return 201, {
            'ok': True,
            'order': order,
            'order_secret': secret,
            'qr_png_base64': qr_b64,
        }

    def handle_wap_launch(self, client_ip: str, order_id: str, order_secret: str) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('wap_launch', client_ip, limit=20, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        order = self.store.get_order_for_client(order_id, order_secret=order_secret)
        if order.get('status') != 'pending_payment':
            return 409, {'error': {'code': 'order_not_pending', 'message': '当前订单已不在待支付状态'}}
        if order.get('payment_channel') != 'wap':
            return 409, {'error': {'code': 'channel_mismatch', 'message': '该订单不是手机网站支付（WAP）渠道'}}
        cfg = load_alipay_config(self.dir)
        if cfg['mode'] != order.get('provider_mode') or not cfg.get('wap_enabled'):
            return 409, {'error': {'code': 'wap_not_enabled', 'message': '当前未启用官方支付宝手机网站支付'}}
        client = self._build_alipay_client(cfg)
        from server.billing_gateway import parse_utc_iso
        exp_dt = parse_utc_iso(order.get('payment_expires_at') or order.get('expires_at'))
        signed = client.build_wap_pay_params(
            out_trade_no=order['order_id'],
            amount_cents=int(order['price_cents']),
            subject=f'个人助手-{order["plan_name"]}',
            expires_at=exp_dt,
            timeout_express=f'{max(1, self.store.order_ttl_seconds // 60)}m',
        )
        return 200, {'ok': True, **signed}

    def handle_claim_wechat_token(self, client_ip: str, order_id: str, order_secret: str) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('claim', client_ip, limit=12, window_s=60.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        res = self.store.claim_wechat_bind_token(order_id, order_secret=order_secret)
        return 200, res

    def handle_get_order(self, client_ip: str, order_id: str, order_secret: str) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('poll', client_ip, limit=60, window_s=60.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '轮询过于频繁，请稍后再试'}}
        order = self.store.get_order_for_client(order_id, order_secret=order_secret)
        if order['status'] == 'pending_payment' and order['provider_mode'] in ('alipay_prod', 'alipay_sandbox'):
            self._maybe_coalesced_alipay_query(order)
            order = self.store.get_order_for_client(order_id, order_secret=order_secret)
        qr_b64 = self.render_order_qr_b64(order)
        return 200, {'ok': True, 'order': order, 'qr_png_base64': qr_b64}

    def handle_claim_order(self, client_ip: str, order_id: str, order_secret: str) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('claim', client_ip, limit=12, window_s=60.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        res = self.store.claim_activation(order_id, order_secret=order_secret)
        return 200, res

    def handle_notify_paid(
        self,
        client_ip: str,
        order_id: str,
        order_secret: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('notify_paid', client_ip, limit=12, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '提交过于频繁，请稍后再试'}}
        if not isinstance(payload, dict):
            return 400, {'error': {'code': 'invalid_request', 'message': '请求体必须为 JSON 对象'}}
        extra = set(payload) - {'buyer_note'}
        if extra:
            return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
        res = self.store.request_manual_review(
            order_id,
            order_secret=order_secret,
            buyer_note=payload.get('buyer_note', ''),
        )
        return 200, res

    def handle_review_inspect(self, client_ip: str, review_token: str) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('review_inspect', client_ip, limit=30, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        res = self.store.inspect_review_by_token(review_token)
        return 200, res

    def handle_review_approve(
        self,
        client_ip: str,
        review_token: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('review_action', client_ip, limit=20, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        if not isinstance(payload, dict):
            return 400, {'error': {'code': 'invalid_request', 'message': '请求体必须为 JSON 对象'}}
        extra = set(payload) - {'order_id', 'amount_cents', 'receipt_ref', 'operator_note'}
        if extra:
            return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
        res = self.store.approve_review_by_token(
            review_token,
            order_id=str(payload.get('order_id') or ''),
            amount_cents=payload.get('amount_cents'),
            receipt_ref=payload.get('receipt_ref', ''),
            operator_note=payload.get('operator_note', ''),
        )
        return 200, res

    def handle_review_cancel(
        self,
        client_ip: str,
        review_token: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('review_action', client_ip, limit=20, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        if not isinstance(payload, dict):
            return 400, {'error': {'code': 'invalid_request', 'message': '请求体必须为 JSON 对象'}}
        extra = set(payload) - {'order_id', 'reason'}
        if extra:
            return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
        res = self.store.cancel_review_by_token(
            review_token,
            order_id=str(payload.get('order_id') or ''),
            reason=payload.get('reason', 'operator_cancelled_web'),
        )
        return 200, res

    def handle_wechat_bind_create(
        self,
        client_ip: str,
        payload: dict[str, Any],
        *,
        order_secret: str = '',
        tenant_token: str = '',
        wechat_bind_token: str = '',
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('wechat_bind_create', client_ip, limit=18, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '请求过于频繁，请稍后再试'}}
        if not isinstance(payload, dict):
            return 400, {'error': {'code': 'invalid_request', 'message': '请求体必须为 JSON 对象'}}
        raw_restart = payload.get('restart', False)
        if type(raw_restart) is not bool:
            return 400, {'error': {'code': 'invalid_request', 'message': 'restart 必须为布尔值'}}
        mode = str(payload.get('auth_mode') or '').strip()
        if mode == 'order':
            extra = set(payload) - {'auth_mode', 'order_id', 'restart'}
            if extra:
                return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
            if tenant_token or wechat_bind_token or not order_secret:
                return 400, {'error': {'code': 'invalid_auth_headers', 'message': '订单认证仅允许携带 X-Order-Secret 请求头'}}
            session, secret = self.store.create_wechat_bind_session(
                auth_mode='order',
                order_id=str(payload.get('order_id') or ''),
                order_secret=order_secret,
                restart=raw_restart,
                client_ip=client_ip,
            )
        elif mode == 'tenant':
            extra = set(payload) - {'auth_mode', 'tenant_id', 'restart'}
            if extra:
                return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
            if order_secret or wechat_bind_token or not tenant_token:
                return 400, {'error': {'code': 'invalid_auth_headers', 'message': '租户认证仅允许携带 X-Tenant-Token 请求头'}}
            session, secret = self.store.create_wechat_bind_session(
                auth_mode='tenant',
                tenant_id=str(payload.get('tenant_id') or ''),
                tenant_token=tenant_token,
                restart=raw_restart,
                client_ip=client_ip,
            )
        elif mode == 'wechat_bind':
            extra = set(payload) - {'auth_mode', 'tenant_id', 'restart'}
            if extra:
                return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
            if order_secret or tenant_token or not wechat_bind_token:
                return 400, {'error': {'code': 'invalid_auth_headers', 'message': '独立重连认证仅允许携带 X-WeChat-Bind-Token 请求头'}}
            session, secret = self.store.create_wechat_bind_session(
                auth_mode='wechat_bind',
                tenant_id=str(payload.get('tenant_id') or ''),
                wechat_bind_token=wechat_bind_token,
                restart=raw_restart,
                client_ip=client_ip,
            )
        else:
            return 400, {'error': {'code': 'invalid_auth_mode', 'message': '认证方式无效（仅支持 order / tenant / wechat_bind）'}}
        return 201, {
            'ok': True,
            'session': session,
            'session_secret': secret,
        }

    def handle_wechat_bind_get(
        self,
        client_ip: str,
        session_id: str,
        bind_secret: str,
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('wechat_bind_poll', client_ip, limit=120, window_s=60.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '轮询过于频繁，请稍后再试'}}
        session = self.store.get_wechat_bind_session(session_id, bind_secret=bind_secret)
        return 200, {'ok': True, 'session': session}

    def handle_wechat_bind_pin(
        self,
        client_ip: str,
        session_id: str,
        bind_secret: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('wechat_bind_pin', client_ip, limit=12, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '提交验证码过于频繁，请稍后再试'}}
        if not isinstance(payload, dict):
            return 400, {'error': {'code': 'invalid_request', 'message': '请求体必须为 JSON 对象'}}
        extra = set(payload) - {'pin'}
        if extra or 'pin' not in payload:
            return 400, {'error': {'code': 'invalid_request', 'message': '验证码请求仅支持 pin 字段'}}
        session = self.store.submit_wechat_bind_pin(
            session_id,
            bind_secret=bind_secret,
            pin=payload.get('pin'),
        )
        return 200, {'ok': True, 'session': session}

    def handle_wechat_bind_cancel(
        self,
        client_ip: str,
        session_id: str,
        bind_secret: str,
        payload: dict[str, Any],
    ) -> tuple[int, dict[str, Any]]:
        if not self._limiter.allow('wechat_bind_cancel', client_ip, limit=20, window_s=600.0):
            return 429, {'error': {'code': 'rate_limit_exceeded', 'message': '操作过于频繁，请稍后再试'}}
        if not isinstance(payload, dict) or payload:
            return 400, {'error': {'code': 'invalid_request', 'message': '取消请求不需要额外字段'}}
        session = self.store.cancel_wechat_bind_session(session_id, bind_secret=bind_secret)
        return 200, {'ok': True, 'session': session}

    def handle_alipay_notify(self, client_ip: str, raw_body: bytes) -> tuple[int, bytes]:
        """Verify RSA2 notify, commit confirmation atomically, and return plain-text `success` ONLY after commit."""
        if not self._limiter.allow('notify', client_ip, limit=180, window_s=60.0):
            return 429, b'failure'
        try:
            cfg = load_alipay_config(self.dir)
            verified = parse_and_verify_notify(raw_body, cfg)
        except (AlipaySignatureError, AlipayProtocolError, AlipayError):
            return 400, b'failure'

        if not verified['is_paid']:
            # Valid signed WAIT_BUYER_PAY / TRADE_CLOSED notification: acknowledge without crediting.
            return 200, b'success'

        try:
            res = self.store.confirm_payment(
                verified['out_trade_no'],
                provider_mode=verified['mode'],
                provider_env=verified['provider_env'],
                provider_trade_no=verified['trade_no'],
                amount_cents=verified['amount_cents'],
                source='alipay_notify',
            )
        except PaymentError:
            return 400, b'failure'
        except Exception:
            # Return non-200 so Alipay retries on transient DB/IO failure.
            return 500, b'failure'

        # Return plain text `success` ONLY AFTER confirmation transaction has committed.
        if res.get('ok') or res.get('needs_review') or res.get('late_payment'):
            return 200, b'success'
        return 500, b'failure'


class _PayPortalHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    timeout = 15

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_security_headers(
        self,
        *,
        csp: str = "default-src 'none'; frame-ancestors 'none'",
    ) -> None:
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', csp)
        # Apply to early HTTP errors as well as successful review and WeChat bind responses.
        path = getattr(self, 'path', '').partition('?')[0]
        if (
            path in ('/pay/review', '/pay/api/review', '/pay/api/wechat-bind')
            or path.startswith(('/pay/review/', '/pay/api/review/', '/pay/api/wechat-bind/'))
        ):
            self.send_header('X-Robots-Tag', 'noindex, nofollow')

    def _send_json(self, status: int, body: dict[str, Any], *, ignore_disconnect: bool = False) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
        try:
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self._send_security_headers()
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Connection', 'close')
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            if not ignore_disconnect:
                raise

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        data: bytes,
        *,
        csp: str = "default-src 'none'; frame-ancestors 'none'",
    ) -> None:
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self._send_security_headers(csp=csp)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler can echo request-line fragments in its error page.
        self._send_json(code, {'error': {'code': 'invalid_request', 'message': 'HTTP 请求无效'}})

    def _peer_ip(self) -> str:
        addr = getattr(self, 'client_address', None)
        return str(addr[0]) if isinstance(addr, tuple) and addr else ''

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        app: PayPortalApp = self.server.app  # type: ignore[attr-defined]
        if len(self.path) > 2048:
            self.send_error(414)
            return False
        raw_path = self.requestline.split()[1].partition('?')[0]
        peer_ip = self._peer_ip()

        # Pre-body enforcement: strict peer subnet check when bound to ingress bridge.
        if app.enforce_trusted_peer and not app.is_trusted_peer(peer_ip):
            # Allow container self-healthcheck on loopback/ingress IP only for GET /health.
            if not (self.command == 'GET' and raw_path == '/health'):
                self._send_json(403, {'error': {'code': 'forbidden', 'message': '仅允许经受信任网关访问支付入口'}})
                return False

        # Pre-body strict route + method allowlist (NEVER expose /v1/* on 8791!).
        if self.command == 'GET':
            allowed = (
                raw_path in ('/health', '/pay', '/pay/', '/pay/wap', '/pay/api/catalog', '/pay/review', '/pay/review/')
                or ORDER_STATUS_PATH_RE.fullmatch(raw_path) is not None
                or REVIEW_PAGE_PATH_RE.fullmatch(raw_path) is not None
                or WECHAT_BIND_SESSION_PATH_RE.fullmatch(raw_path) is not None
            )
            if not allowed:
                self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return False
        elif self.command == 'POST':
            allowed = (
                raw_path in (
                    '/pay/api/orders',
                    '/pay/alipay/notify',
                    '/pay/api/review/inspect',
                    '/pay/api/review/approve',
                    '/pay/api/review/cancel',
                    '/pay/api/wechat-bind/sessions',
                )
                or ORDER_CLAIM_PATH_RE.fullmatch(raw_path) is not None
                or ORDER_CLAIM_WX_TOKEN_PATH_RE.fullmatch(raw_path) is not None
                or ORDER_WAP_LAUNCH_PATH_RE.fullmatch(raw_path) is not None
                or ORDER_NOTIFY_PAID_PATH_RE.fullmatch(raw_path) is not None
                or WECHAT_BIND_PIN_PATH_RE.fullmatch(raw_path) is not None
                or WECHAT_BIND_CANCEL_PATH_RE.fullmatch(raw_path) is not None
            )
            if not allowed:
                self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return False
        else:
            self._send_json(405, {'error': {'code': 'method_not_allowed', 'message': '不支持的请求方法'}})
            return False
        if raw_path.startswith('/pay/api/wechat-bind/'):
            if urlsplit(self.path).query:
                self._send_json(400, {'error': {'code': 'query_not_allowed', 'message': '微信绑定接口不允许在 URL 查询参数中传递数据'}})
                return False
            allowed_auth = (
                ('X-Order-Secret', 'X-Tenant-Token', 'X-WeChat-Bind-Token')
                if raw_path == '/pay/api/wechat-bind/sessions'
                else ('X-Bind-Secret',)
            )
            auth_headers = ('X-Order-Secret', 'X-Tenant-Token', 'X-WeChat-Bind-Token', 'X-Bind-Secret', 'X-Review-Token', 'Authorization')
            supplied = [name for name in auth_headers for _ in _header_values(self.headers, name)]
            if len(supplied) > 1 or any(name not in allowed_auth for name in supplied):
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': '微信绑定接口只接受对应的单一认证请求头'}})
                return False
        return True

    def do_GET(self) -> None:
        app: PayPortalApp = self.server.app  # type: ignore[attr-defined]
        path = urlsplit(self.path).path
        if path == '/health':
            ok, health_doc = app.readiness_check()
            self._send_json(200 if ok else 503, health_doc, ignore_disconnect=True)
            return
        try:
            client_ip = app.resolve_client_ip(self._peer_ip(), self.headers)
        except PaymentError as exc:
            self._send_json(exc.status, {'error': {'code': exc.code, 'message': str(exc)}})
            return

        if path in ('/pay', '/pay/'):
            nonce = secrets.token_urlsafe(18)
            csp = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                f"img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            )
            self._send_bytes(200, 'text/html; charset=utf-8', _render_pay_html(nonce), csp=csp)
            return

        if path == '/pay/wap':
            try:
                cfg = load_alipay_config(app.dir)
            except AlipayError:
                self._send_json(503, {'error': {'code': 'pay_unavailable', 'message': '支付配置未就绪'}})
                return
            if cfg['mode'] not in ALIPAY_GATEWAY_ENDPOINTS or not cfg.get('wap_enabled'):
                self._send_json(404, {'error': {'code': 'wap_not_enabled', 'message': '当前未启用手机网站支付'}})
                return
            gw_url = ALIPAY_GATEWAY_ENDPOINTS[cfg['mode']]
            gw_origin = urlsplit(gw_url).scheme + '://' + urlsplit(gw_url).netloc
            nonce = secrets.token_urlsafe(18)
            csp = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                f"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action {gw_origin}"
            )
            self._send_bytes(200, 'text/html; charset=utf-8', _render_wap_redirect_html(nonce, expected_gateway_url=gw_url), csp=csp)
            return

        if path in ('/pay/review', '/pay/review/') or REVIEW_PAGE_PATH_RE.fullmatch(path) is not None:
            nonce = secrets.token_urlsafe(18)
            csp = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                f"img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            )
            self._send_bytes(200, 'text/html; charset=utf-8', _render_review_html(nonce), csp=csp)
            return

        if path == '/pay/api/catalog':
            try:
                status, body = app.handle_catalog(client_ip)
            except (PaymentError, AlipayError, BillingError) as exc:
                st = getattr(exc, 'status', 503)
                code = getattr(exc, 'code', 'pay_unavailable')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m = ORDER_STATUS_PATH_RE.fullmatch(path)
        if m:
            try:
                secret = _single_header(self.headers, 'X-Order-Secret', '') or ''
            except ValueError as exc:
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': str(exc)}})
                return
            try:
                status, body = app.handle_get_order(client_ip, m.group(1), secret)
            except PaymentError as exc:
                self._send_json(exc.status, {'error': {'code': exc.code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m_wx = WECHAT_BIND_SESSION_PATH_RE.fullmatch(path)
        if m_wx:
            bind_secret = self.headers.get('X-Bind-Secret', '').strip()
            try:
                status, body = app.handle_wechat_bind_get(client_ip, m_wx.group(1), bind_secret)
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'wechat_bind_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})

    def do_POST(self) -> None:
        app: PayPortalApp = self.server.app  # type: ignore[attr-defined]
        path = urlsplit(self.path).path
        try:
            client_ip = app.resolve_client_ip(self._peer_ip(), self.headers)
        except PaymentError as exc:
            self._send_json(exc.status, {'error': {'code': exc.code, 'message': str(exc)}})
            return

        if path == '/pay/alipay/notify':
            try:
                content_type = _single_header(self.headers, 'Content-Type', '') or ''
                if content_type.partition(';')[0].strip().lower() != 'application/x-www-form-urlencoded':
                    self._send_bytes(415, 'text/plain; charset=utf-8', b'failure')
                    return
                raw = _read_bounded_body(self.headers, self.rfile, MAX_NOTIFY_BODY_BYTES)
                if not raw:
                    raise ValueError('空通知')
            except OverflowError:
                self._send_bytes(413, 'text/plain; charset=utf-8', b'failure')
                return
            except ValueError:
                self._send_bytes(400, 'text/plain; charset=utf-8', b'failure')
                return
            status, body_bytes = app.handle_alipay_notify(client_ip, raw)
            self._send_bytes(status, 'text/plain; charset=utf-8', body_bytes)
            return

        try:
            raw = _read_bounded_body(self.headers, self.rfile, MAX_API_BODY_BYTES)
        except OverflowError as exc:
            self._send_json(413, {'error': {'code': 'payload_too_large', 'message': str(exc)}})
            return
        except ValueError as exc:
            self._send_json(400, {'error': {'code': 'invalid_request', 'message': str(exc)}})
            return

        if path == '/pay/api/orders':
            try:
                payload = json.loads(raw.decode('utf-8')) if raw else {}
            except (ValueError, RecursionError):
                self._send_json(400, {'error': {'code': 'invalid_json', 'message': 'JSON 格式无效'}})
                return
            try:
                status, body = app.handle_create_order(client_ip, payload)
            except (PaymentError, AlipayError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'payment_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m = ORDER_CLAIM_PATH_RE.fullmatch(path)
        if m:
            try:
                secret = _single_header(self.headers, 'X-Order-Secret', '') or ''
            except ValueError as exc:
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': str(exc)}})
                return
            try:
                status, body = app.handle_claim_order(client_ip, m.group(1), secret)
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'claim_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m_wx_tok = ORDER_CLAIM_WX_TOKEN_PATH_RE.fullmatch(path)
        if m_wx_tok:
            try:
                secret = _single_header(self.headers, 'X-Order-Secret', '') or ''
            except ValueError as exc:
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': str(exc)}})
                return
            try:
                status, body = app.handle_claim_wechat_token(client_ip, m_wx_tok.group(1), secret)
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'claim_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m_wap = ORDER_WAP_LAUNCH_PATH_RE.fullmatch(path)
        if m_wap:
            try:
                secret = _single_header(self.headers, 'X-Order-Secret', '') or ''
            except ValueError as exc:
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': str(exc)}})
                return
            try:
                status, body = app.handle_wap_launch(client_ip, m_wap.group(1), secret)
            except (PaymentError, AlipayError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'wap_launch_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m_paid = ORDER_NOTIFY_PAID_PATH_RE.fullmatch(path)
        if m_paid:
            try:
                secret = _single_header(self.headers, 'X-Order-Secret', '') or ''
            except ValueError as exc:
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': str(exc)}})
                return
            try:
                payload = json.loads(raw.decode('utf-8')) if raw else {}
            except (ValueError, RecursionError):
                self._send_json(400, {'error': {'code': 'invalid_json', 'message': 'JSON 格式无效'}})
                return
            try:
                status, body = app.handle_notify_paid(client_ip, m_paid.group(1), secret, payload)
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'notify_paid_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        if path in ('/pay/api/review/inspect', '/pay/api/review/approve', '/pay/api/review/cancel'):
            try:
                rtok = _single_header(self.headers, 'X-Review-Token', '') or ''
            except ValueError as exc:
                self._send_json(400, {'error': {'code': 'invalid_header', 'message': str(exc)}})
                return
            try:
                payload = json.loads(raw.decode('utf-8')) if raw else {}
            except (ValueError, RecursionError):
                self._send_json(400, {'error': {'code': 'invalid_json', 'message': 'JSON 格式无效'}})
                return
            try:
                if path == '/pay/api/review/inspect':
                    if not isinstance(payload, dict) or payload:
                        self._send_json(400, {'error': {'code': 'invalid_request', 'message': '查询请求不需要额外字段'}})
                        return
                    status, body = app.handle_review_inspect(client_ip, rtok)
                elif path == '/pay/api/review/approve':
                    status, body = app.handle_review_approve(client_ip, rtok, payload)
                else:
                    status, body = app.handle_review_cancel(client_ip, rtok, payload)
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'review_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        if path == '/pay/api/wechat-bind/sessions':
            order_secret = self.headers.get('X-Order-Secret', '').strip()
            tenant_token = self.headers.get('X-Tenant-Token', '').strip()
            wechat_bind_token = self.headers.get('X-WeChat-Bind-Token', '').strip()
            try:
                payload = json.loads(raw.decode('utf-8')) if raw else {}
            except (ValueError, RecursionError):
                self._send_json(400, {'error': {'code': 'invalid_json', 'message': 'JSON 格式无效'}})
                return
            try:
                status, body = app.handle_wechat_bind_create(
                    client_ip,
                    payload,
                    order_secret=order_secret or '',
                    tenant_token=tenant_token or '',
                    wechat_bind_token=wechat_bind_token or '',
                )
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'wechat_bind_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        m_wx_pin = WECHAT_BIND_PIN_PATH_RE.fullmatch(path)
        m_wx_cancel = WECHAT_BIND_CANCEL_PATH_RE.fullmatch(path) if m_wx_pin is None else None
        if m_wx_pin or m_wx_cancel:
            bind_secret = self.headers.get('X-Bind-Secret', '').strip()
            try:
                payload = json.loads(raw.decode('utf-8')) if raw else {}
            except (ValueError, RecursionError):
                self._send_json(400, {'error': {'code': 'invalid_json', 'message': 'JSON 格式无效'}})
                return
            try:
                if m_wx_pin is not None:
                    status, body = app.handle_wechat_bind_pin(client_ip, m_wx_pin.group(1), bind_secret, payload)
                else:
                    assert m_wx_cancel is not None
                    status, body = app.handle_wechat_bind_cancel(client_ip, m_wx_cancel.group(1), bind_secret, payload)
            except (PaymentError, BillingError) as exc:
                st = getattr(exc, 'status', 400)
                code = getattr(exc, 'code', 'wechat_bind_error')
                self._send_json(st, {'error': {'code': code, 'message': str(exc)}})
                return
            self._send_json(status, body)
            return

        self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})


class PayPortalServer(BoundedThreadingHTTPServer):
    def __init__(
        self,
        address: tuple[str, int],
        app: PayPortalApp,
        *,
        max_connections: int = DEFAULT_PAY_MAX_CONNECTIONS,
    ):
        self.app = app
        super().__init__(address, _PayPortalHandler, max_connections=max_connections)
