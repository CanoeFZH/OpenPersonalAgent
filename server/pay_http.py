#!/usr/bin/env python3
"""Public self-service Alipay payment portal & callback HTTP server (port 8791 only).

Security invariants:
- Protected by `ops/feature_guard.py` (`FORBIDDEN_EXACT_FILES`).
- Serves ONLY `/health`, `/pay`, `/pay/api/catalog`, `/pay/api/orders`,
  `/pay/api/orders/<id>`, `/pay/api/orders/<id>/claim`, and `/pay/alipay/notify`.
- Rejects `/v1/*` and all unknown routes/methods BEFORE reading any request body.
- Rejects `Transfer-Encoding`, duplicate `Content-Length`, oversized bodies, and short reads.
- Trusts `X-PA-Client-IP` ONLY when the TCP peer is inside configured `trusted_proxy_cidrs`
  (ignores spoofed `X-Forwarded-For` / `X-Real-IP`, rejects duplicate `X-PA-Client-IP`).
- Coalesces and rate-limits upstream `alipay.trade.query` calls per order so browser refreshes
  cannot amplify upstream Alipay API calls.
- Renders payment QR PNGs locally via `ops.qr_render.render_png_bytes` with bounded caching
  (ZERO external image fetches or pip dependencies).
- Keeps `order_secret` and one-time `mcp_token` strictly in page JS memory (never URL, localStorage,
  logs, or telemetry), with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and per-response
  CSP nonces.
"""
from __future__ import annotations

import base64
from collections import OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from server.payment_store import PaymentError, PaymentStore

MAX_API_BODY_BYTES = 16 * 1024
MAX_QR_CACHE_ENTRIES = 64
DEFAULT_QUERY_MIN_INTERVAL_S = 5.0
MAX_RATE_TRACKED_IPS = 4096

ORDER_STATUS_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})$')
ORDER_CLAIM_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})/claim$')
ORDER_NOTIFY_PAID_PATH_RE = re.compile(r'^/pay/api/orders/([A-Za-z0-9_-]{8,64})/notify-paid$')
REVIEW_PAGE_PATH_RE = re.compile(r'^/pay/review/(rv[0-9a-f]{48})$')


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
<title>自助开通与续费 · 个人助手</title>
<style nonce="{nonce}">
:root {{
  color-scheme:light;
  --bg-top:#edf7ff;
  --bg-mid:#f7fbff;
  --bg-bot:#f1f6fb;
  --surface:#ffffff;
  --surface-soft:#f6fafd;
  --border:#dbe7f3;
  --control-border:#77889a;
  --text:#0f172a;
  --text-2:#475569;
  --muted:#53657b;
  --brand:#0969da;
  --brand-hover:#0958d9;
  --cyan-deep:#0369a1;
  --mint-bg:#ecfdf5;
  --mint-border:#a7f3d0;
  --mint-text:#065f46;
  --mint-btn:#047857;
  --sky-bg:#f0f9ff;
  --sky-border:#bae6fd;
  --sky-text:#0c4a6e;
  --warn-bg:#fffbeb;
  --warn-border:#fde68a;
  --warn-text:#92400e;
  --err-bg:#fef2f2;
  --err-border:#fecaca;
  --err-text:#b91c1c;
  --shadow:0 20px 44px -22px rgba(14,74,128,.16),0 2px 8px rgba(15,23,42,.04);
}}
* {{ box-sizing:border-box; }}
html {{ -webkit-text-size-adjust:100%; }}
body {{
  margin:0;
  min-height:100vh;
  padding:32px 16px 64px;
  color:var(--text);
  overflow-wrap:anywhere;
  font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","SF Pro Text","Helvetica Neue",sans-serif;
  background:
    radial-gradient(680px 280px at 50% -40px,rgba(14,165,233,.15),transparent 72%),
    linear-gradient(180deg,var(--bg-top) 0%,var(--bg-mid) 44%,var(--bg-bot) 100%);
  -webkit-font-smoothing:antialiased;
}}
.wrap {{ max-width:780px; margin:0 auto; }}
.hero {{ text-align:center; margin-bottom:26px; }}
.hero h1 {{
  margin:0 0 10px;
  font-size:28px; font-weight:750; letter-spacing:-.015em; line-height:1.25;
  color:var(--text);
}}
.hero p {{
  margin:0 auto; max-width:540px;
  color:var(--text-2); font-size:14px; line-height:1.65;
}}
.badge {{
  display:inline-flex; align-items:center; gap:6px;
  margin-top:14px; padding:5px 13px; border-radius:999px;
  font-size:12px; font-weight:600;
  background:var(--sky-bg); color:var(--cyan-deep);
  border:1px solid var(--sky-border);
}}
.badge.sandbox {{
  background:var(--warn-bg); color:var(--warn-text); border-color:var(--warn-border);
}}
.tabs {{
  display:grid; grid-template-columns:1fr 1fr; gap:6px;
  padding:5px; margin-bottom:18px;
  background:#e6f1fc; border:1px solid var(--border); border-radius:15px;
}}
.tab {{
  padding:11px 14px; border-radius:11px; border:1px solid transparent;
  background:transparent; color:var(--text-2);
  font-family:inherit; font-size:14px; font-weight:600;
  cursor:pointer; transition:background .18s ease,color .18s ease,box-shadow .18s ease;
}}
.tab:hover {{ color:var(--text); }}
.tab:focus-visible, .plan:focus-visible, .btn:focus-visible, .copy-btn:focus-visible {{
  outline:2px solid var(--cyan-deep); outline-offset:2px;
}}
.tab[aria-pressed="true"] {{
  background:var(--surface); color:var(--brand);
  border-color:rgba(191,219,254,.85);
  box-shadow:0 3px 10px -2px rgba(15,23,42,.08);
}}
.panel {{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:20px;
  padding:24px;
  box-shadow:var(--shadow);
}}
.notice {{
  background:var(--warn-bg); border:1px solid var(--warn-border);
  color:var(--warn-text); border-radius:12px;
  padding:11px 14px; font-size:13px; line-height:1.6; margin-bottom:16px;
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
.field {{ margin-bottom:18px; }}
.field label {{
  display:block; font-size:13px; font-weight:600; color:var(--text-2); margin-bottom:7px;
}}
.field input {{
  width:100%; padding:12px 14px; border-radius:12px;
  border:1.5px solid var(--control-border);
  background:var(--surface-soft); color:var(--text);
  font-family:inherit; font-size:15px;
  transition:border-color .16s ease,box-shadow .16s ease,background .16s ease;
}}
.field input::placeholder {{ color:var(--muted); opacity:1; }}
.field input:focus {{
  outline:none; background:var(--surface);
  border-color:var(--cyan-deep);
  box-shadow:0 0 0 4px rgba(14,165,233,.14);
}}
.plans {{
  display:grid; grid-template-columns:repeat(auto-fit,minmax(215px,1fr));
  gap:14px; margin-bottom:20px;
}}
.plan {{
  appearance:none; -webkit-appearance:none; text-align:left; width:100%;
  font-family:inherit; color:var(--text);
  border:1.5px solid var(--border); border-radius:16px;
  padding:16px 16px 15px; background:var(--surface);
  cursor:pointer;
  display:flex; flex-direction:column; gap:10px;
  transition:border-color .16s ease,box-shadow .16s ease,transform .16s ease,background .16s ease;
}}
.plan:hover {{
  border-color:#7dd3fc;
  box-shadow:0 8px 20px -10px rgba(14,165,233,.28);
  transform:translateY(-1px);
}}
.plan[aria-pressed="true"] {{
  border-color:var(--cyan-deep);
  background:linear-gradient(180deg,#f0f9ff 0%,#ffffff 100%);
  box-shadow:0 0 0 3px rgba(14,165,233,.14),0 10px 24px -14px rgba(2,132,199,.32);
}}
.plan-top {{ display:flex; align-items:center; justify-content:space-between; gap:8px; }}
.plan-name {{ font-size:15px; font-weight:700; color:var(--text); }}
.plan-check {{
  width:18px; height:18px; border-radius:50%; flex-shrink:0;
  border:1.5px solid var(--control-border); background:#fff;
  display:inline-flex; align-items:center; justify-content:center;
  font-size:11px; font-weight:700; color:transparent;
}}
.plan[aria-pressed="true"] .plan-check {{
  border-color:var(--brand); background:var(--brand); color:#fff;
}}
.plan[aria-pressed="true"] .plan-check::before {{ content:'✓'; }}
.plan-price {{
  font-size:27px; font-weight:800; letter-spacing:-.02em; line-height:1.1;
  color:var(--brand); font-variant-numeric:tabular-nums;
}}
.plan-tags {{ display:flex; flex-wrap:wrap; gap:6px; }}
.plan-tag {{
  display:inline-block; padding:2px 8px; border-radius:999px;
  font-size:11px; font-weight:600;
  background:#eff6ff; color:var(--cyan-deep); border:1px solid #dbeafe;
}}
.plan-desc {{ font-size:12px; color:var(--muted); line-height:1.55; }}
.btn {{
  width:100%; padding:13px 18px; border:1px solid transparent; border-radius:12px;
  background:linear-gradient(135deg,var(--brand),var(--cyan-deep));
  color:#fff; font-family:inherit; font-size:15px; font-weight:700; letter-spacing:.01em;
  cursor:pointer;
  box-shadow:0 10px 22px -10px rgba(22,119,255,.55);
  transition:filter .16s ease,transform .14s ease,box-shadow .16s ease,opacity .16s ease;
}}
.btn:hover:not(:disabled) {{
  filter:brightness(1.03);
  transform:translateY(-1px);
  box-shadow:0 14px 26px -10px rgba(22,119,255,.6);
}}
.btn:active:not(:disabled) {{ transform:translateY(0); }}
.btn:disabled {{
  opacity:.48; cursor:not-allowed; box-shadow:none; transform:none;
}}
.btn.secondary {{
  background:var(--surface-soft); color:var(--text-2);
  border-color:var(--border); box-shadow:none; margin-top:12px;
}}
.btn.secondary:hover:not(:disabled) {{
  background:#edf4fb; color:var(--text); filter:none; box-shadow:none;
}}
.btn.success {{
  background:linear-gradient(135deg,var(--mint-btn),var(--mint-text));
  box-shadow:0 10px 22px -10px rgba(5,150,105,.5);
}}
.order-heading {{
  display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;
  gap:8px; padding-bottom:14px; margin-bottom:14px;
  border-bottom:1px solid var(--border);
}}
#orderTitle {{ font-size:17px; font-weight:750; color:var(--text); }}
.status-pill {{
  display:inline-flex; align-items:center; padding:4px 11px; border-radius:999px;
  font-size:12px; font-weight:600;
  background:var(--sky-bg); color:var(--cyan-deep); border:1px solid var(--sky-border);
}}
.status-pill.ok {{ background:var(--mint-bg); color:var(--mint-text); border-color:var(--mint-border); }}
.status-pill.warn {{ background:var(--warn-bg); color:var(--warn-text); border-color:var(--warn-border); }}
.status-pill.err {{ background:var(--err-bg); color:var(--err-text); border-color:var(--err-border); }}
.qr-box {{
  text-align:center; padding:18px 14px; margin:14px 0;
  background:linear-gradient(180deg,#f5fbff 0%,#ffffff 100%);
  border:1px solid var(--sky-border); border-radius:16px;
}}
.qr-box img {{
  display:block; margin:0 auto; width:auto; height:auto;
  max-width:min(100%, 324px); max-height:400px;
  object-fit:contain; background:#fff;
}}
.qr-box img.generated-qr {{ image-rendering:pixelated; }}
#qrHint {{ margin-top:12px; color:var(--text-2); font-size:13px; line-height:1.5; }}
.manual-paid-card {{
  margin:14px 0; padding:16px;
  background:var(--surface-soft); border:1px solid var(--sky-border); border-radius:15px;
}}
.manual-paid-card .field {{ margin-bottom:12px; }}
.manual-paid-card .notice {{ margin-top:12px; margin-bottom:0; }}
.kv {{
  background:var(--surface-soft); border:1px solid var(--border); border-radius:13px;
  padding:13px 15px; margin:12px 0; font-size:13px; line-height:1.75;
  color:var(--text-2); overflow-wrap:anywhere; word-break:break-word;
}}
.kv strong {{ color:var(--text); }}
.kv code {{
  color:var(--cyan-deep);
  background:#eaf4fd; border:1px solid #d5e8fa;
  padding:1px 6px; border-radius:6px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  font-size:12.5px; word-break:break-all;
}}
.copy-row {{
  display:flex; gap:10px; align-items:flex-start; justify-content:space-between;
  margin-top:10px; padding-top:10px; border-top:1px dashed var(--border);
}}
.copy-val {{ min-width:0; flex:1; }}
.copy-btn {{
  padding:6px 12px; border-radius:8px;
  border:1px solid var(--control-border);
  background:var(--surface); color:var(--brand);
  font-family:inherit; font-size:12px; font-weight:600;
  cursor:pointer; flex-shrink:0;
  transition:background .15s ease,border-color .15s ease,color .15s ease;
}}
.copy-btn:hover {{ background:var(--sky-bg); border-color:var(--cyan-deep); color:var(--brand-hover); }}
.copy-btn.copied {{
  background:var(--mint-bg); border-color:var(--mint-border); color:var(--mint-text);
}}
.hidden {{ display:none !important; }}
@media (max-width:520px) {{
  body {{ padding:20px 12px 48px; }}
  .hero {{ margin-bottom:20px; }}
  .hero h1 {{ font-size:22px; }}
  .panel {{ padding:16px; border-radius:16px; }}
  .plans {{ grid-template-columns:minmax(0,1fr); gap:10px; }}
  .plan-price {{ font-size:24px; }}
  .copy-row {{ flex-direction:column; align-items:stretch; }}
  .copy-btn {{ width:100%; padding:8px 12px; }}
}}
@media (prefers-reduced-motion: reduce) {{
  .tab, .field input, .plan, .btn, .copy-btn {{ transition:none; }}
  .plan:hover, .btn:hover:not(:disabled) {{ transform:none; }}
}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>个人助手 · 支付宝自助开通与续费</h1>
    <p>付款后自动分配独立隔离容器与 Grok Bot 远程 MCP 入口，已有租户续费即时到账、无需重启。</p>
    <div id="modeBadge" class="badge">正在加载服务配置…</div>
  </div>

  <div id="selectView">
    <div class="tabs" role="group" aria-label="订单类型">
      <button id="tabNew" class="tab" type="button" aria-pressed="true">新购开通独立助手</button>
      <button id="tabTopup" class="tab" type="button" aria-pressed="false">已有租户充值 / 续费</button>
    </div>
    <div class="panel">
      <div id="capBanner" class="notice hidden"></div>
      <div class="notice info" id="claimNotice">
        安全提示：新购开通凭据（MCP Token）仅在当前下单浏览器中一次性领取并显示，请勿关闭或刷新页面；将付款码转发给他人不会转移领取权。
      </div>
      <div id="tenantField" class="field hidden">
        <label for="tenantInput">请输入您的租户 ID（例如 friend 或 u-xxxxxxxx）</label>
        <input id="tenantInput" type="text" autocomplete="off" spellcheck="false" placeholder="请输入租户 ID">
      </div>
      <div id="plansGrid" class="plans" role="group" aria-label="选择套餐"></div>
      <div id="formErr" class="notice err hidden" role="alert"></div>
      <button id="submitBtn" class="btn" type="button" disabled>生成支付宝付款二维码</button>
    </div>
  </div>

  <div id="orderView" class="panel hidden">
    <div class="order-heading">
      <strong id="orderTitle">订单支付</strong>
      <span id="orderStatusPill" class="status-pill" role="status">待支付</span>
    </div>
    <div id="orderMeta" class="kv"></div>
    <div id="manualNote" class="notice hidden"></div>
    <div id="qrWrap" class="qr-box hidden">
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
    <button id="claimBtn" class="btn success hidden" type="button">立即领取我的接入凭据（仅显示一次）</button>
    <div id="claimedBox" class="hidden">
      <div class="notice ok">开通完成！以下凭据仅展示这一次，请立即复制保存到您的 Grok Bot 客户端。</div>
      <div class="kv">
        <div>租户 ID：<code id="resTenant"></code></div>
        <div class="copy-row">
          <div class="copy-val">MCP 服务器 URL：<code id="resUrl"></code></div>
          <button id="copyUrlBtn" class="copy-btn" type="button">复制 URL</button>
        </div>
        <div class="copy-row">
          <div class="copy-val">Authorization 请求头值：<code id="resAuth"></code></div>
          <button id="copyAuthBtn" class="copy-btn" type="button">复制 Bearer</button>
        </div>
      </div>
      <div class="kv">
        <strong>Grok Bot 接入步骤：</strong><br>
        1. 类型选择「远程 HTTPS」<br>
        2. 服务器 URL 填写上面的 MCP URL<br>
        3. HTTP 标头：键填 <code>Authorization</code>，值填上面的 <code>Bearer …</code>
      </div>
    </div>
    <button id="backBtn" class="btn secondary" type="button">返回套餐页</button>
  </div>
</div>

<script nonce="{nonce}">
(function() {{
  'use strict';
  let catalog = null;
  let orderType = 'new_tenant';
  let selectedPlanId = '';
  // Kept STRICTLY in JS memory — NEVER persisted to URL, localStorage, or sessionStorage.
  let activeOrder = null;
  let activeSecret = '';
  let pollTimer = null;
  let notifySubmitting = false;

  const $ = (id) => document.getElementById(id);
  const statusLabels = {{
    pending_payment: '等待扫码支付',
    paid_pending_provision: '已付款 · 正在自动开通独立实例…',
    provisioning: '正在启动隔离容器与配置路由…',
    completed: '已完成',
    expired: '订单已超时',
    cancelled: '订单已取消',
    needs_review: '已收款 · 待管理员核查',
    paid_late_review: '超时后到账 · 已登记待管理员处理',
    failed: '创建失败',
  }};

  function setErr(msg) {{
    const el = $('formErr');
    if (!msg) {{ el.classList.add('hidden'); el.textContent = ''; return; }}
    el.textContent = msg;
    el.classList.remove('hidden');
  }}

  function renderPlans() {{
    const grid = $('plansGrid');
    grid.replaceChildren();
    if (!catalog) return;
    const filtered = catalog.plans.filter((p) => p.order_types.includes(orderType));
    if (!filtered.some((p) => p.id === selectedPlanId)) {{
      selectedPlanId = filtered.length ? filtered[0].id : '';
    }}
    filtered.forEach((p) => {{
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'plan';
      card.setAttribute('aria-pressed', String(p.id === selectedPlanId));

      const topEl = document.createElement('span');
      topEl.className = 'plan-top';
      const nameEl = document.createElement('span');
      nameEl.className = 'plan-name';
      nameEl.textContent = p.name;
      const checkEl = document.createElement('span');
      checkEl.className = 'plan-check';
      checkEl.setAttribute('aria-hidden', 'true');
      topEl.append(nameEl, checkEl);

      const priceEl = document.createElement('span');
      priceEl.className = 'plan-price';
      priceEl.textContent = '¥' + p.price_cny;

      card.append(topEl, priceEl);
      const tagTexts = [];
      if (p.credit_amount > 0) tagTexts.push('含 ¥' + p.credit_amount + ' 额度');
      if (p.extend_days > 0) tagTexts.push(p.extend_days + ' 天有效');
      if (p.daily_token_limit) tagTexts.push('日限 ' + p.daily_token_limit + ' Tokens');
      if (tagTexts.length) {{
        const tagsEl = document.createElement('span');
        tagsEl.className = 'plan-tags';
        for (const txt of tagTexts) {{
          const tag = document.createElement('span');
          tag.className = 'plan-tag';
          tag.textContent = txt;
          tagsEl.appendChild(tag);
        }}
        card.appendChild(tagsEl);
      }}
      if (p.description && p.description.trim()) {{
        const descEl = document.createElement('span');
        descEl.className = 'plan-desc';
        descEl.textContent = p.description;
        card.appendChild(descEl);
      }}
      card.addEventListener('click', () => {{
        selectedPlanId = p.id;
        for (const option of grid.children) {{
          option.setAttribute('aria-pressed', String(option === card));
        }}
      }});
      grid.appendChild(card);
    }});

    const cap = $('capBanner');
    if (orderType === 'new_tenant') {{
      $('tenantField').classList.add('hidden');
      $('claimNotice').classList.remove('hidden');
      if (!catalog.new_tenant_available) {{
        cap.textContent = catalog.capacity_reason || '当前新购名额已满（已有租户可切换至充值/续费）';
        cap.classList.remove('hidden');
        $('submitBtn').disabled = true;
      }} else {{
        cap.classList.add('hidden');
        $('submitBtn').disabled = !selectedPlanId;
      }}
    }} else {{
      $('tenantField').classList.remove('hidden');
      $('claimNotice').classList.add('hidden');
      cap.classList.add('hidden');
      $('submitBtn').disabled = !selectedPlanId;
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
        badge.textContent = '支付宝官方当面付 · 实时自动开通';
      }} else if (data.payment_mode === 'alipay_sandbox') {{
        badge.textContent = '支付宝沙箱测试环境';
        badge.classList.add('sandbox');
      }} else {{
        badge.textContent = '支付宝个人收款码 · 管理员核实后自动开通';
      }}
      renderPlans();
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

  function showOrder(order, qrPngB64) {{
    activeOrder = order;
    $('selectView').classList.add('hidden');
    $('orderView').classList.remove('hidden');
    $('orderTitle').textContent = order.order_type === 'new_tenant' ? '新购独立助手订单' : '租户充值 / 续费订单';

    const pill = $('orderStatusPill');
    const label = statusLabels[order.status] || order.status;
    if (pill.textContent !== label) pill.textContent = label;
    pill.className = 'status-pill';
    if (order.status === 'completed') pill.classList.add('ok');
    else if (['expired', 'cancelled', 'failed'].includes(order.status)) pill.classList.add('err');
    else if (['needs_review', 'paid_late_review'].includes(order.status)) pill.classList.add('warn');

    const meta = $('orderMeta');
    meta.textContent = '';
    const addLine = (label, val) => {{
      const d = document.createElement('div');
      d.textContent = label + '：';
      const c = document.createElement('code');
      c.textContent = val;
      d.appendChild(c);
      meta.appendChild(d);
    }};
    addLine('订单号', order.order_id);
    addLine('套餐', order.plan_name + '（应付 ¥' + order.price_cny + '）');
    if (order.target_tenant_id) addLine('租户 ID', order.target_tenant_id);
    addLine('订单有效期至', order.expires_at);

    const manualNote = $('manualNote');
    if (order.provider_mode === 'manual_qr' && order.status === 'pending_payment') {{
      const payee = catalog && catalog.manual_payee_name ? ('收款人：' + catalog.manual_payee_name + ' · ') : '';
      manualNote.textContent = payee + '转账备注请务必填写订单号：' + order.order_id + '。' + ((catalog && catalog.manual_notice) || '');
      manualNote.classList.remove('hidden');
    }} else {{
      manualNote.classList.add('hidden');
    }}

    // A notify-paid acknowledgement updates the existing order without a new QR image.
    if (order.status !== 'pending_payment' || qrPngB64 !== undefined) {{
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
    if (order.status === 'completed' && order.order_type === 'topup') {{
      msg.className = 'notice ok';
      msg.textContent = '充值已即时到账！原密钥无需重启或重新配置，下一次请求立即生效。';
    }} else if (order.status === 'paid_pending_provision' || order.status === 'provisioning') {{
      msg.className = 'notice info';
      msg.textContent = '已收到付款！宿主机正在创建您的独立隔离容器并热重载 HTTPS 路由，通常需 10–30 秒，请保持本页打开…';
    }} else if (order.status === 'expired' || order.status === 'cancelled' || order.status === 'failed') {{
      msg.className = 'notice err';
      msg.textContent = '订单未在有效期内完成支付。若您已转账，请联系管理员提供订单号核查。';
    }} else if (order.status === 'needs_review' || order.status === 'paid_late_review') {{
      msg.className = 'notice';
      msg.textContent = '系统已记录您的收款凭证，当前转入管理员核实处理，请保留订单号联系管理员。';
    }}

    if (order.claimable) {{
      $('claimBtn').classList.remove('hidden');
    }} else {{
      $('claimBtn').classList.add('hidden');
    }}
  }}

  async function pollOnce() {{
    if (!activeOrder || !activeSecret || notifySubmitting) return;
    if (['completed', 'expired', 'cancelled', 'failed', 'needs_review', 'paid_late_review'].includes(activeOrder.status)) {{
      if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
      return;
    }}
    const polledOrder = activeOrder;
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(polledOrder.order_id), {{
        headers: {{ 'X-Order-Secret': activeSecret }},
        cache: 'no-store',
      }});
      const data = await res.json();
      if (res.ok && data.ok && data.order && activeOrder === polledOrder && !notifySubmitting) {{
        showOrder(data.order, data.qr_png_base64 || '');
      }}
    }} catch (_e) {{}}
  }}

  function setOrderType(type) {{
    orderType = type;
    $('tabNew').setAttribute('aria-pressed', String(type === 'new_tenant'));
    $('tabTopup').setAttribute('aria-pressed', String(type === 'topup'));
    setErr('');
    renderPlans();
  }}
  $('tabNew').addEventListener('click', () => setOrderType('new_tenant'));
  $('tabTopup').addEventListener('click', () => setOrderType('topup'));

  $('submitBtn').addEventListener('click', async () => {{
    setErr('');
    const body = {{ order_type: orderType, plan_id: selectedPlanId }};
    if (orderType === 'topup') {{
      body.target_tenant_id = ($('tenantInput').value || '').trim();
      if (!body.target_tenant_id) {{ setErr('请先填写需要充值的租户 ID'); return; }}
    }}
    $('submitBtn').disabled = true;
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
      activeSecret = data.order_secret;
      notifySubmitting = false;
      $('payerNoteInput').value = '';
      $('claimedBox').classList.add('hidden');
      showOrder(data.order, data.qr_png_base64 || '');
      if (pollTimer) clearInterval(pollTimer);
      pollTimer = setInterval(pollOnce, 3000);
    }} catch (e) {{
      setErr(e.message || '下单失败');
    }} finally {{
      $('submitBtn').disabled = false;
    }}
  }});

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

  $('claimBtn').addEventListener('click', async () => {{
    if (!activeOrder || !activeSecret) return;
    $('claimBtn').disabled = true;
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(activeOrder.order_id) + '/claim', {{
        method: 'POST',
        headers: {{ 'X-Order-Secret': activeSecret, 'Content-Type': 'application/json' }},
        body: '{{}}',
        cache: 'no-store',
      }});
      const data = await res.json();
      if (!res.ok || !data.ok) {{
        throw new Error((data.error && data.error.message) || '领取失败');
      }}
      $('claimBtn').classList.add('hidden');
      $('resTenant').textContent = data.tenant_id;
      $('resUrl').textContent = data.mcp_url;
      $('resAuth').textContent = 'Bearer ' + data.mcp_token;
      $('claimedBox').classList.remove('hidden');
    }} catch (e) {{
      const msg = $('orderMsg');
      msg.className = 'notice err';
      msg.textContent = e.message || '领取失败';
    }} finally {{
      $('claimBtn').disabled = false;
    }}
  }});

  function wireCopy(btnId, textElId) {{
    const btn = $(btnId);
    const label = btn.textContent;
    let resetTimer;
    btn.addEventListener('click', async () => {{
      const text = $(textElId).textContent || '';
      if (!text) return;
      try {{
        await navigator.clipboard.writeText(text);
        clearTimeout(resetTimer);
        btn.textContent = '已复制';
        btn.classList.add('copied');
        resetTimer = setTimeout(() => {{
          btn.textContent = label;
          btn.classList.remove('copied');
        }}, 1500);
      }} catch (_e) {{}}
    }});
  }}
  wireCopy('copyUrlBtn', 'resUrl');
  wireCopy('copyAuthBtn', 'resAuth');

  $('backBtn').addEventListener('click', () => {{
    if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
    activeOrder = null;
    activeSecret = '';
    notifySubmitting = false;
    $('payerNoteInput').value = '';
    $('payerNoteInput').disabled = false;
    $('manualPaidBox').classList.add('hidden');
    $('resTenant').textContent = '';
    $('resUrl').textContent = '';
    $('resAuth').textContent = '';
    showQr('');
    $('claimedBox').classList.add('hidden');
    $('orderView').classList.add('hidden');
    $('selectView').classList.remove('hidden');
    loadCatalog();
  }});

  loadCatalog();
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
<title>个人收款审核确认 · 个人助手</title>
<style nonce="{nonce}">
:root {{
  color-scheme:light;
  --bg-top:#edf7ff;
  --bg-mid:#f7fbff;
  --bg-bot:#f1f6fb;
  --surface:#ffffff;
  --surface-soft:#f6fafd;
  --border:#dbe7f3;
  --control-border:#77889a;
  --text:#0f172a;
  --text-2:#475569;
  --muted:#53657b;
  --brand:#0969da;
  --cyan-deep:#0369a1;
  --mint-bg:#ecfdf5;
  --mint-border:#a7f3d0;
  --mint-text:#065f46;
  --mint-btn:#047857;
  --sky-bg:#f0f9ff;
  --sky-border:#bae6fd;
  --sky-text:#0c4a6e;
  --warn-bg:#fffbeb;
  --warn-border:#fde68a;
  --warn-text:#92400e;
  --err-bg:#fef2f2;
  --err-border:#fecaca;
  --err-text:#b91c1c;
  --shadow:0 20px 44px -22px rgba(14,74,128,.16),0 2px 8px rgba(15,23,42,.04);
}}
* {{ box-sizing:border-box; }}
html {{ -webkit-text-size-adjust:100%; }}
body {{
  margin:0;
  min-height:100vh;
  padding:28px 16px 56px;
  color:var(--text);
  overflow-wrap:anywhere;
  font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","SF Pro Text","Helvetica Neue",sans-serif;
  background:
    radial-gradient(640px 260px at 50% -40px,rgba(14,165,233,.15),transparent 72%),
    linear-gradient(180deg,var(--bg-top) 0%,var(--bg-mid) 44%,var(--bg-bot) 100%);
  -webkit-font-smoothing:antialiased;
}}
.wrap {{ max-width:560px; margin:0 auto; }}
.hero {{ text-align:center; margin-bottom:20px; }}
.hero h1 {{ margin:0 0 8px; font-size:24px; font-weight:750; letter-spacing:-.015em; color:var(--text); }}
.hero p {{ margin:0; color:var(--text-2); font-size:13.5px; line-height:1.6; }}
.panel {{
  background:var(--surface);
  border:1px solid var(--border);
  border-radius:20px;
  padding:22px;
  box-shadow:var(--shadow);
}}
.amount-banner {{
  text-align:center;
  padding:16px 14px;
  margin-bottom:16px;
  border-radius:16px;
  background:linear-gradient(180deg,#f0f9ff 0%,#ffffff 100%);
  border:1px solid var(--sky-border);
}}
.amount-label {{ display:block; font-size:12.5px; font-weight:600; color:var(--muted); margin-bottom:4px; }}
.amount-val {{
  display:block;
  font-size:34px; font-weight:800; letter-spacing:-.02em; line-height:1.1;
  color:var(--brand); font-variant-numeric:tabular-nums;
}}
.order-heading {{
  display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap;
  gap:8px; padding-bottom:12px; margin-bottom:14px;
  border-bottom:1px solid var(--border);
}}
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
  padding:13px 15px; margin:12px 0; font-size:13.5px; line-height:1.75;
  color:var(--text-2); overflow-wrap:anywhere; word-break:break-word;
}}
.kv code {{
  color:var(--cyan-deep);
  background:#eaf4fd; border:1px solid #d5e8fa;
  padding:1px 6px; border-radius:6px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  font-size:12.5px; word-break:break-all;
}}
.notice {{
  background:var(--warn-bg); border:1px solid var(--warn-border);
  color:var(--warn-text); border-radius:12px;
  padding:11px 14px; font-size:13px; line-height:1.6; margin:14px 0;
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
}}
.field input::placeholder {{ color:var(--muted); opacity:1; }}
.field input:focus {{
  outline:none; background:var(--surface);
  border-color:var(--cyan-deep);
  box-shadow:0 0 0 3px rgba(3,105,161,.15);
}}
.btn {{
  width:100%; padding:13px 18px; border:1px solid transparent; border-radius:12px;
  background:linear-gradient(135deg,var(--mint-btn) 0%,var(--mint-text) 100%);
  color:#fff; font-family:inherit; font-size:15px; font-weight:700;
  cursor:pointer;
  box-shadow:0 10px 22px -10px rgba(4,120,87,.48);
  transition:filter .16s ease,transform .14s ease,opacity .16s ease;
}}
.btn:hover:not(:disabled) {{ filter:brightness(1.04); transform:translateY(-1px); }}
.btn:focus-visible {{ outline:2px solid var(--cyan-deep); outline-offset:2px; }}
.btn:disabled {{ opacity:.5; cursor:not-allowed; box-shadow:none; transform:none; }}
.btn.danger-soft {{
  margin-top:10px;
  background:var(--err-bg); color:var(--err-text);
  border-color:var(--err-border); box-shadow:none;
}}
.btn.danger-soft:hover:not(:disabled) {{ background:#fee2e2; filter:none; }}
.hidden {{ display:none !important; }}
@media (max-width:520px) {{
  body {{ padding:18px 12px 44px; }}
  .hero h1 {{ font-size:21px; }}
  .panel {{ padding:16px; border-radius:16px; }}
  .amount-val {{ font-size:29px; }}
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
    <h1>个人支付宝收款审核</h1>
    <p>请先在支付宝核对到账金额与转账备注订单号，确认无误后再点击开通。</p>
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
          核对提示：确认收款后将自动建户或即时入账。若短时间内存在多笔相同金额订单，建议填写下方支付宝交易单号以防重复核销。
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
  // Kept STRICTLY in JS memory — NEVER persisted to storage or left in address bar.
  let reviewToken = '';
  let currentReview = null;
  let busy = false;

  const $ = (id) => document.getElementById(id);
  const statusLabels = {{
    pending_payment: '待审核收款',
    paid_pending_provision: '已确认 · 正在自动开通',
    provisioning: '正在创建独立容器',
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
    $('revTitle').textContent = rev.order_type === 'new_tenant' ? '新购独立助手' : '租户充值 / 续费';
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
      row.textContent = k + '：';
      const code = document.createElement('code');
      code.textContent = v;
      row.appendChild(code);
      meta.appendChild(row);
    }};
    addRow('订单号', rev.order_id);
    addRow('套餐', rev.plan_name);
    if (rev.target_tenant_id) addRow('续费租户 ID', rev.target_tenant_id);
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
        setState('ok', '已确认收款！宿主机正在自动创建独立隔离容器（约 10–30 秒），买家页面将自动开放领取。');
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


class PayPortalApp:
    """Public payment portal & Alipay callback application (strictly isolated to port 8791)."""

    def __init__(
        self,
        store: PaymentStore,
        *,
        trusted_proxy_cidrs: tuple[str, ...] = (),
        enforce_trusted_peer: bool = False,
        query_min_interval_s: float = DEFAULT_QUERY_MIN_INTERVAL_S,
        alipay_transport=None,
        clock_mono=time.monotonic,
    ):
        self.store = store
        self.dir = store.dir
        self.enforce_trusted_peer = bool(enforce_trusted_peer)
        self.query_min_interval_s = max(0.5, float(query_min_interval_s))
        self.alipay_transport = alipay_transport
        self._clock_mono = clock_mono
        self._limiter = _SlidingRateLimiter(clock_mono=clock_mono)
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
        extra = set(payload) - {'order_type', 'plan_id', 'target_tenant_id'}
        if extra:
            return 400, {'error': {'code': 'invalid_request', 'message': '请求包含不支持的字段'}}
        cfg = load_alipay_config(self.dir)
        client = self._build_alipay_client(cfg) if cfg['mode'] in ('alipay_prod', 'alipay_sandbox') else None
        order, secret = self.store.create_order(
            order_type=str(payload.get('order_type') or ''),
            plan_id=str(payload.get('plan_id') or ''),
            target_tenant_id=str(payload.get('target_tenant_id') or ''),
            client_ip=client_ip,
            alipay_client=client,
        )
        qr_b64 = self.render_order_qr_b64(order)
        return 201, {
            'ok': True,
            'order': order,
            'order_secret': secret,
            'qr_png_base64': qr_b64,
        }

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
        # Apply to early HTTP errors as well as successful review responses.
        path = getattr(self, 'path', '').partition('?')[0]
        if path in ('/pay/review', '/pay/api/review') or path.startswith(('/pay/review/', '/pay/api/review/')):
            self.send_header('X-Robots-Tag', 'noindex, nofollow')

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self._send_security_headers()
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Connection', 'close')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)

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
                raw_path in ('/health', '/pay', '/pay/', '/pay/api/catalog', '/pay/review', '/pay/review/')
                or ORDER_STATUS_PATH_RE.fullmatch(raw_path) is not None
                or REVIEW_PAGE_PATH_RE.fullmatch(raw_path) is not None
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
                )
                or ORDER_CLAIM_PATH_RE.fullmatch(raw_path) is not None
                or ORDER_NOTIFY_PAID_PATH_RE.fullmatch(raw_path) is not None
            )
            if not allowed:
                self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return False
        else:
            self._send_json(405, {'error': {'code': 'method_not_allowed', 'message': '不支持的请求方法'}})
            return False
        return True

    def do_GET(self) -> None:
        app: PayPortalApp = self.server.app  # type: ignore[attr-defined]
        path = urlsplit(self.path).path
        if path == '/health':
            mode = ''
            try:
                mode = load_alipay_config(app.dir)['mode']
            except AlipayError:
                mode = 'unconfigured'
            self._send_json(200, {
                'ok': True,
                'service': 'billing-pay-portal',
                'payment_mode': mode,
            })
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

        self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})


class PayPortalServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: PayPortalApp):
        self.app = app
        super().__init__(address, _PayPortalHandler)
