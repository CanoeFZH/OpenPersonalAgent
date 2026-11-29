# GrokBot & Custom Backend Integration Guide

OpenPersonalAgent provides **bidirectional, least-privilege integration** for the GrokBot / Grok Build / custom-backend ecosystem using **pure Python standard library** (zero additional pip dependencies).

## Supported Integration Matrix & Verified Contracts

| Direction | Client / Target | Protocol & Endpoint | Credential | Response Meaning |
| --- | --- | --- | --- | --- |
| **OPA → Custom Inference Backend** | xAI Grok API, Grok Build custom backends, OpenRouter, LiteLLM, vLLM, Ollama (`grokbot-local` / `grokbot-cloud` harness) | `ops/grokbot_adapter.py`: `chat_completions` (`/chat/completions`), `responses` (`/responses`), `messages` (`/messages`); optional Grok `config.toml` | Worker-isolated `GROKBOT_API_KEY` + harness `grokbot-{local,cloud}.token` | Structured Personal Agent JSON plan (or image/transcript media analysis) |
| **Hosted Grok Bot → OPA** | Hosted Grok Bot Custom MCP Connector, MCP 2025-03-26 clients | Streamable HTTP MCP (`POST /api/v1/mcp`, protocol `2025-03-26`) | Scoped `runtime/mcp.token` + explicit capability grants (`runtime/mcp_policy.json`) | JSON-RPC 2.0 response (`200`) or empty `202` for notification-only requests |
| **Grok Build / BYOK Clients → OPA** | Grok Build (`~/.grok/config.toml`), OpenAI-compatible BYOK clients | `GET /api/v1/grokbot/models`, `POST /api/v1/grokbot/chat/completions` (JSON or buffered single-shot SSE) | Scoped `runtime/mcp.token` (requires `chat` grant) | Isolated stateless completion (no owner context leak, no implicit writes; omits invented token usage) |
| **OPA → Grok Triggers** | Grok Bot Routines (`grok_routine` profile) / Grok Automations (`grok_automation` profile) | `connectors/grokbot/trigger.py` (`Bearer` expecting `200`, or Standard Webhooks HMAC `v1,...` expecting `202`) | Separate egress `bearer_token` or `whsec_...` signing secret + durable `TriggerJournal` | `200`/`202` acknowledges trigger submission (not remote job completion) |
| **Signed Publisher → OPA** | Explicitly configured Standard Webhooks publishers | `connectors/grokbot` (`POST /webhook`, port `8787`, `webhook-id` / `webhook-timestamp` / `webhook-signature`) | Separate ingress `GROKBOT_WEBHOOK_INBOUND_SECRET` + scoped `runtime/mcp.token` | Verified isolated reply with durable `(publisher, webhook_id, payload_sha256)` dedupe |

---

## 1. Using GrokBot / Custom Inference Backends as an OPA Harness (`grokbot-local` / `grokbot-cloud`)

Configure the `grokbot` worker via `ops/harness_services.py` (supports `chat_completions`, `responses`, and `messages` wire protocols, plus optional `PA_GROKBOT_CONFIG=/path/to/config.toml` on Python 3.11+):

```bash
# 1. Initialize harness registry & credentials (creates grokbot-local.token / grokbot-cloud.token)
python3 ops/harness_services.py init --location cloud

# 2. Set API key (preserves existing custom backend settings in grokbot.env)
python3 ops/harness_services.py key grokbot --location cloud

# 3. Point GrokBot harness at xAI official API or ANY custom backend
python3 ops/harness_services.py grokbot-backend --location cloud \
  --base-url https://api.x.ai/v1 \
  --api-backend chat_completions \
  --model grok-4 \
  --auth-header bearer
```

For optional TOML settings, set `PA_GROKBOT_CONFIG` in the worker's `grokbot.env`. A local worker can read an absolute host path. For a Compose worker, bind-mount the single TOML file read-only into the `grokbot` harness service and use its absolute container path. Python 3.11 or later is required to read TOML.

The GrokBot adapter reports authentication failures with exit code `42`, quota limits with `43`, upstream overload with `44`, timeouts with `45`, and invalid output with `46`. Code `47` indicates an endpoint, request or configuration problem. For rejected requests, worker error metadata includes the upstream HTTP status when available.

Then switch in WeChat / Telegram / CLI / Web UI:
- `/harness grokbot-cloud` (or `切换到云端 grokbot`)
- `/harness grokbot-local` (or `切换到本地 grokbot`)

**Security boundaries**:
- Outbound URLs enforce public HTTPS with connect-time DNS validation and IP+SNI pinning (`server/net_security.py`), no redirects, and no ambient proxy inheritance.
- Local loopback HTTP (`127.0.0.1` / `localhost` / `::1`) requires explicit opt-in (`--allow-loopback-http 1`).
- API keys come strictly from `GROKBOT_API_KEY`; TOML files cannot redirect secret lookup to arbitrary environment variables.
- Supports `image` (`analyze` / `extract`) and `voice_transcript` media; rejects unsupported raw `voice_audio` / `video` before transmission.

---

## 2. Connecting Hosted Grok Bot or Grok Build to OPA as a Custom Backend

### Step 1: Provision a Dedicated Scoped `mcp.token`
External MCP and `/api/v1/grokbot/*` routes remain **disabled by default** until you explicitly provision `runtime/mcp.token` (or enable `allow_admin_access` in `runtime/mcp_policy.json`):

```bash
python3 -m ops.cloud_entry mcp-token --state-dir /path/to/runtime
```

> Note: Existing installations must not reuse `mcp.token` as an outbound worker token in `harnesses.json` or `gemini_api.json`. Provisioning, startup, and backup/restore all enforce pairwise distinctness across `admin.token`, `metrics.token`, `runner.token`, `mcp.token`, paired `devices`, and service tokens. Role tokens are loaded at backend startup (restart backend after provisioning or rotation).

### Step 2: Configure Explicit Operator Grants (`runtime/mcp_policy.json`, optional)
Without `mcp_policy.json`, `mcp.token` receives **minimal fail-closed access (`["chat"]` only)**. To expose additional MCP tools/resources to Hosted Grok Bot, create `runtime/mcp_policy.json` (`0600`):

```json
{
  "grants": ["chat", "memory:read", "items:read", "items:write", "watch:read", "notify:send"],
  "allowed_origins": [],
  "allow_admin_access": false,
  "external_model_target": "default",
  "max_concurrency": 4
}
```

Available grants:
- `chat` — Isolated stateless conversation via `Agent.external_chat()` (zero owner data leak, zero implicit writes, loop-guarded via `X-OPA-Hop` and non-`grokbot` route enforcement).
- `memory:read` / `memory:write` — Bounded active memories (honoring pause/forget rules; `memory:write` is insert-only and never silently overwrites existing owner facts).
- `items:read` / `items:write` / `items:write_all` / `reminders:schedule` — Bounded task/note projections (`items:write` alone cannot schedule owner reminders or modify owner-created items).
- `inbox:read` — Bounded Material Inbox metadata and preview.
- `proactive:read` / `watch:read` — Proactive status and Watch Radar state/digest.
- `notify:send` — Namespaced, payload-fingerprinted, rate-limited (`<=5` pending, `<=10`/24h) notifications routed strictly to the owner's bound **human** IM destination.

### Step 3A: Hosted Grok Bot Custom MCP Connector
In Grok Bot → **Connect Apps → Custom MCP Connector**:
- **URL**: `https://<your-domain>/api/v1/mcp`
- **Header**: `Authorization: Bearer <contents of runtime/mcp.token>`

### Step 3B: Grok Build (`~/.grok/config.toml`) / Compatible BYOK Client
```toml
[models]
default = "open-personal-agent"

[model."open-personal-agent"]
model = "open-personal-agent"
base_url = "https://<your-domain>/api/v1/grokbot"
api_backend = "chat_completions"
env_key = "OPA_MCP_TOKEN"
```
Supports both `stream = false` (JSON) and `stream = true` (buffered single-shot SSE with `[DONE]`). Unsupported parameters such as `tools` or non-text image/audio parts return OpenAI-shaped `400` errors.

To retry a completion, send the same `Idempotency-Key` with the same credential and request. A retry while the first call is in progress receives HTTP `409`. After success, retries can replay the cached completion. Reusing that key for different content also returns `409`. The cache is bounded and clears when the backend restarts.

---

## 3. Signed Standard Webhooks Bridge & Outbound Grok Triggers (`OpenPersonalAgent`)

Run the optional read-only container profile using **only** `runtime/mcp.token` (never `admin.token` or `/data/runtime`):

```bash
export GROKBOT_WEBHOOK_INBOUND_SECRET="whsec_$(openssl rand -base64 32)"
docker compose --profile grokbot up -d
```

The ingress journal binds each publisher and webhook ID to the original payload bytes. Reusing an ID with different bytes returns HTTP 409. After a successful reply, an identical retry returns the saved result. If the bridge stops while the backend call is in progress, the journal holds that delivery for reconciliation. Check the backend outcome before submitting a replacement event.

For outbound Grok triggers from automation scripts, use `connectors.grokbot.GrokTriggerClient` with explicit profile separation:
- `profile='grok_routine'`: `Authorization: Bearer <token>`, expects HTTP `200`.
- `profile='grok_automation'`: Standard Webhooks HMAC (`webhook-id`, `webhook-timestamp`, `webhook-signature`), expects HTTP `202`.

Use a stable `delivery_id` for retries. The trigger journal binds it to the profile, target URL and JSON payload, and returns the existing receipt after restart. Reusing an ID for another request raises `ValueError`. For older receipts that lack a request fingerprint, the client returns `uncertain` with `legacy_receipt_unverified`. Check the original submission before issuing a new delivery ID.
