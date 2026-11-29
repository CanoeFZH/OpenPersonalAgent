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
  --bg:#0f172a; --card:#1e293b; --card2:#162033; --border:#334155;
  --text:#f8fafc; --muted:#94a3b8; --accent:#1677ff; --accent2:#38bdf8;
  --ok:#22c55e; --warn:#f59e0b; --err:#ef4444;
}}
* {{ box-sizing:border-box; }}
body {{
  margin:0; font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Helvetica Neue",sans-serif;
  background:radial-gradient(circle at top,#1e293b 0%,#0f172a 65%);
  color:var(--text); min-height:100vh; padding:24px 16px 64px;
}}
.wrap {{ max-width:780px; margin:0 auto; }}
.hero {{ text-align:center; margin-bottom:24px; }}
.hero h1 {{ margin:0 0 8px; font-size:26px; font-weight:700; letter-spacing:.3px; }}
.hero p {{ margin:0; color:var(--muted); font-size:14px; line-height:1.6; }}
.badge {{
  display:inline-block; margin-top:10px; padding:4px 12px; border-radius:999px;
  font-size:12px; font-weight:600; background:rgba(22,119,255,.16); color:#60a5fa;
  border:1px solid rgba(96,165,250,.3);
}}
.badge.sandbox {{ background:rgba(245,158,11,.15); color:#fbbf24; border-color:rgba(251,191,36,.35); }}
.tabs {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:18px; }}
.tab {{
  padding:12px 14px; border-radius:12px; border:1px solid var(--border);
  background:var(--card2); color:var(--muted); font-size:15px; font-weight:600;
  cursor:pointer; transition:.15s;
}}
.tab.active {{ background:var(--accent); color:#fff; border-color:var(--accent); }}
.panel {{
  background:var(--card); border:1px solid var(--border); border-radius:16px;
  padding:20px; box-shadow:0 16px 40px rgba(0,0,0,.35);
}}
.notice {{
  background:rgba(245,158,11,.12); border:1px solid rgba(245,158,11,.35);
  color:#fde68a; border-radius:10px; padding:10px 14px; font-size:13px;
  line-height:1.6; margin-bottom:16px;
}}
.notice.err {{ background:rgba(239,68,68,.12); border-color:rgba(239,68,68,.4); color:#fecaca; }}
.notice.ok {{ background:rgba(34,197,94,.12); border-color:rgba(34,197,94,.4); color:#bbf7d0; }}
.field {{ margin-bottom:16px; }}
.field label {{ display:block; font-size:13px; color:var(--muted); margin-bottom:6px; }}
.field input {{
  width:100%; padding:11px 13px; border-radius:10px; border:1px solid var(--border);
  background:#0f172a; color:var(--text); font-size:15px;
}}
.plans {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:12px; margin-bottom:18px; }}
.plan {{
  border:2px solid var(--border); border-radius:14px; padding:15px; background:var(--card2);
  cursor:pointer; transition:.15s; display:flex; flex-direction:column; gap:6px;
}}
.plan.selected {{ border-color:var(--accent2); background:rgba(56,189,248,.09); }}
.plan-name {{ font-size:16px; font-weight:700; }}
.plan-price {{ font-size:24px; font-weight:800; color:#38bdf8; }}
.plan-meta {{ font-size:12px; color:var(--muted); line-height:1.5; }}
.btn {{
  width:100%; padding:13px 16px; border:none; border-radius:12px;
  background:var(--accent); color:#fff; font-size:15px; font-weight:700;
  cursor:pointer; transition:.15s;
}}
.btn:disabled {{ opacity:.45; cursor:not-allowed; }}
.btn.secondary {{ background:#334155; margin-top:10px; }}
.btn.success {{ background:#16a34a; }}
.order-heading {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }}
#qrHint {{ margin-top:8px; color:var(--muted); font-size:13px; }}
.qr-box {{ text-align:center; padding:10px 0; }}
.qr-box img {{
  width:240px; height:240px; image-rendering:pixelated; background:#fff;
  padding:8px; border-radius:12px; border:1px solid var(--border);
}}
.kv {{
  background:#0f172a; border:1px solid var(--border); border-radius:10px;
  padding:12px 14px; margin:10px 0; font-size:13px; line-height:1.7;
  word-break:break-all;
}}
.kv code {{ color:#38bdf8; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
.copy-row {{ display:flex; gap:8px; align-items:center; justify-content:space-between; margin-top:8px; }}
.copy-btn {{
  padding:6px 12px; border-radius:8px; border:1px solid var(--border);
  background:#1e293b; color:#e2e8f0; font-size:12px; cursor:pointer; flex-shrink:0;
}}
.hidden {{ display:none !important; }}
.status-pill {{
  display:inline-block; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600;
  background:rgba(56,189,248,.16); color:#38bdf8;
}}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <h1>个人助手 · 支付宝自助开通与续费</h1>
    <p>付款后自动分配独立隔离容器与 Grok Bot 远程 MCP 入口，已有租户续费即时到账无需重启。</p>
    <div id="modeBadge" class="badge">正在加载服务配置…</div>
  </div>

  <div id="selectView">
    <div class="tabs">
      <button id="tabNew" class="tab active" type="button">新购开通独立助手</button>
      <button id="tabTopup" class="tab" type="button">已有租户充值 / 续费</button>
    </div>
    <div class="panel">
      <div id="capBanner" class="notice hidden"></div>
      <div class="notice" id="claimNotice">
        重要提示：新购开通凭据（MCP Token）仅在当前下单浏览器中一次性领取并显示，请勿关闭或刷新页面；将付款码转发给他人不会转移领取权。
      </div>
      <div id="tenantField" class="field hidden">
        <label for="tenantInput">请输入您的租户 ID（例如 friend 或 u-xxxxxxxx）</label>
        <input id="tenantInput" type="text" autocomplete="off" spellcheck="false" placeholder="请输入租户 ID">
      </div>
      <div id="plansGrid" class="plans"></div>
      <div id="formErr" class="notice err hidden"></div>
      <button id="submitBtn" class="btn" type="button" disabled>生成支付宝付款二维码</button>
    </div>
  </div>

  <div id="orderView" class="panel hidden">
    <div class="order-heading">
      <strong id="orderTitle">订单支付</strong>
      <span id="orderStatusPill" class="status-pill">待支付</span>
    </div>
    <div id="orderMeta" class="kv"></div>
    <div id="manualNote" class="notice hidden"></div>
    <div id="qrWrap" class="qr-box hidden">
      <img id="qrImg" alt="支付宝付款二维码">
      <div id="qrHint">请使用手机支付宝扫码完成支付，系统每 3 秒自动同步状态</div>
    </div>
    <div id="orderMsg" class="notice hidden"></div>
    <button id="claimBtn" class="btn success hidden" type="button">立即领取我的接入凭据（仅显示一次）</button>
    <div id="claimedBox" class="hidden">
      <div class="notice ok">开通完成！以下凭据仅展示这一次，请立即复制保存到您的 Grok Bot 客户端。</div>
      <div class="kv">
        <div>租户 ID：<code id="resTenant"></code></div>
        <div class="copy-row">
          <div>MCP 服务器 URL：<code id="resUrl"></code></div>
          <button id="copyUrlBtn" class="copy-btn" type="button">复制 URL</button>
        </div>
        <div class="copy-row">
          <div>Authorization 请求头值：<code id="resAuth"></code></div>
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
    grid.innerHTML = '';
    if (!catalog) return;
    const filtered = catalog.plans.filter((p) => p.order_types.includes(orderType));
    if (!filtered.some((p) => p.id === selectedPlanId)) {{
      selectedPlanId = filtered.length ? filtered[0].id : '';
    }}
    filtered.forEach((p) => {{
      const card = document.createElement('div');
      card.className = 'plan' + (p.id === selectedPlanId ? ' selected' : '');
      const nameEl = document.createElement('div');
      nameEl.className = 'plan-name';
      nameEl.textContent = p.name;
      const priceEl = document.createElement('div');
      priceEl.className = 'plan-price';
      priceEl.textContent = '¥' + p.price_cny;
      const metaEl = document.createElement('div');
      metaEl.className = 'plan-meta';
      const bits = [];
      if (p.credit_amount > 0) bits.push('含 ¥' + p.credit_amount + ' 模型余额');
      if (p.extend_days > 0) bits.push(p.extend_days + ' 天有效期');
      if (p.daily_token_limit) bits.push('日限 ' + p.daily_token_limit + ' Tokens');
      bits.push(p.description || '');
      metaEl.textContent = bits.filter(Boolean).join(' · ');
      card.append(nameEl, priceEl, metaEl);
      card.addEventListener('click', () => {{
        selectedPlanId = p.id;
        renderPlans();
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

  function showOrder(order, qrPngB64) {{
    activeOrder = order;
    $('selectView').classList.add('hidden');
    $('orderView').classList.remove('hidden');
    $('orderTitle').textContent = order.order_type === 'new_tenant' ? '新购独立助手订单' : '租户充值 / 续费订单';
    $('orderStatusPill').textContent = statusLabels[order.status] || order.status;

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

    if (order.status === 'pending_payment' && qrPngB64) {{
      $('qrImg').src = 'data:image/png;base64,' + qrPngB64;
      $('qrWrap').classList.remove('hidden');
    }} else {{
      $('qrWrap').classList.add('hidden');
    }}

    const msg = $('orderMsg');
    msg.className = 'notice hidden';
    if (order.status === 'completed' && order.order_type === 'topup') {{
      msg.className = 'notice ok';
      msg.textContent = '充值已即时到账！原密钥无需重启或重新配置，下一次请求立即生效。';
    }} else if (order.status === 'paid_pending_provision' || order.status === 'provisioning') {{
      msg.className = 'notice';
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
    if (!activeOrder || !activeSecret) return;
    if (['completed', 'expired', 'cancelled', 'failed', 'needs_review', 'paid_late_review'].includes(activeOrder.status)) {{
      if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
      return;
    }}
    try {{
      const res = await fetch('/pay/api/orders/' + encodeURIComponent(activeOrder.order_id), {{
        headers: {{ 'X-Order-Secret': activeSecret }},
        cache: 'no-store',
      }});
      const data = await res.json();
      if (res.ok && data.ok && data.order) {{
        showOrder(data.order, data.qr_png_base64 || '');
      }}
    }} catch (_e) {{}}
  }}

  $('tabNew').addEventListener('click', () => {{
    orderType = 'new_tenant';
    $('tabNew').classList.add('active');
    $('tabTopup').classList.remove('active');
    setErr('');
    renderPlans();
  }});
  $('tabTopup').addEventListener('click', () => {{
    orderType = 'topup';
    $('tabTopup').classList.add('active');
    $('tabNew').classList.remove('active');
    setErr('');
    renderPlans();
  }});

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
    $(btnId).addEventListener('click', async () => {{
      const text = $(textElId).textContent || '';
      if (!text) return;
      try {{
        await navigator.clipboard.writeText(text);
        const old = $(btnId).textContent;
        $(btnId).textContent = '已复制';
        setTimeout(() => {{ $(btnId).textContent = old; }}, 1500);
      }} catch (_e) {{}}
    }});
  }}
  wireCopy('copyUrlBtn', 'resUrl');
  wireCopy('copyAuthBtn', 'resAuth');

  $('backBtn').addEventListener('click', () => {{
    if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
    activeOrder = null;
    activeSecret = '';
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

    def _send_security_headers(self, *, csp: str = "default-src 'none'; frame-ancestors 'none'") -> None:
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', csp)

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self._send_security_headers()
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, status: int, content_type: str, data: bytes, *, csp: str = "default-src 'none'; frame-ancestors 'none'") -> None:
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
                raw_path in ('/health', '/pay', '/pay/', '/pay/api/catalog')
                or ORDER_STATUS_PATH_RE.fullmatch(raw_path) is not None
            )
            if not allowed:
                self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})
                return False
        elif self.command == 'POST':
            allowed = (
                raw_path in ('/pay/api/orders', '/pay/alipay/notify')
                or ORDER_CLAIM_PATH_RE.fullmatch(raw_path) is not None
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
            except (UnicodeDecodeError, ValueError):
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

        self._send_json(404, {'error': {'code': 'not_found', 'message': '接口不存在'}})


class PayPortalServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: PayPortalApp):
        self.app = app
        super().__init__(address, _PayPortalHandler)
