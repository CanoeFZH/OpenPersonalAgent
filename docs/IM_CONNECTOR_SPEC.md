# OpenPersonalAgent IM Gateway Specification (`/api/v1/im/*`)

Version: `1.1`

OpenPersonalAgent separates the **single-owner Personal Agent Core** (long-term bi-temporal memory, tasks, reminders, recurring routines, Material Inbox, web research, multimodal vision/ASR, multi-model Harnesses, and MOA async delegation) from **IM platform transports** via a stable, channel-agnostic HTTP+JSON Gateway API.

Any IM platform — **WeChat** (shipped as our full production showcase), **Telegram**, **Slack**, **Discord**, **Feishu / Lark**, **DingTalk**, **WhatsApp**, **Matrix**, **CLI**, or custom apps — integrates by calling `/api/v1/im/*`.

---

## 1. Authentication & Trust Boundaries

| Role | Token Source | Permitted `/api/v1/im/*` Routes |
|---|---|---|
| **`admin`** | `Authorization: Bearer <runtime/admin.token>` (file mode `0600`) | All connector registration, inbound messaging, multimodal media, file upload, routing, and outbox routes. |
| **`device`** | Paired browser / client token from `POST /api/pair` | Read-only discovery & status only: `GET /api/v1/im/schema`, `GET /api/v1/im/connectors`, `GET /api/v1/im/routing`, `GET /api/v1/im/moa/settings`, `GET /api/v1/im/moa/jobs`, `GET /api/v1/im/moa/jobs/:id`, `GET /api/v1/im/proactive/settings`, `GET /api/v1/im/proactive/state`, `GET /api/v1/im/watch/state`, `GET /api/v1/im/watch/digest`. Returns `403 forbidden` on connector write/inbound/outbox, `/proactive/run`, and `/watch` write routes. |
| **`runner`** | `Authorization: Bearer <runtime/runner.token>` (`0600`) | Least-privilege worker role restricted to `GET /health`, `GET /api/settings/feature-dev`, `/api/feature-runner/*`, and `/api/moa-runner/*` (with `X-Runner-Lease` fencing). Denied (`403`) on all `/api/v1/im/*`, dashboard, outbox, and metrics routes. |
| **`metrics`** | `Authorization: Bearer <runtime/metrics.token>` (`0600`) | Read-only observability on the private metrics listener (`GET /metrics`, `GET /api/metrics`). |

Remote backends **must** be accessed over HTTPS; plain HTTP is permitted only on loopback (`127.0.0.1`, `localhost`, `::1`).

---

## 2. Single-Owner Binding & Shared Core Model

- **Shared Brain**: All connectors read and write the owner's unified SQLite state (`items`, `memories`, `routines`, `inbox_entries`, `moa_jobs`). A task or memory created in Telegram is immediately available in WeChat and the Web Dashboard.
- **Per-Connector Single-Owner Lock**: The first direct text message received on a connector (`connector_id`) binds that connector permanently to `sender_id`. Any subsequent message from a different `sender_id` on that connector is rejected with `401 unauthorized`.
- **Voice Binding Safety**: Voice turns cannot perform initial binding; if an unbound connector receives `modality: "voice"`, the server returns a safe `bind_required` instruction without binding.
- **Canonical Channel Names**:
  - `connector_id == "wechat"` → `wechat:<sha256(sender_id)>` (100% compatible with legacy WeChat databases).
  - Any other `connector_id` → `im:<connector_id>:<sha256(sender_id)>`.

---

## 3. Endpoints

### 3.1 Discovery Schema

`GET /api/v1/im/schema` *(admin or device)*

Returns machine-readable API metadata, supported capabilities (`text`, `voice`, `image`, `video`, `file`, `push_outbox`, `webhook`), and the full list of endpoints.

---

### 3.2 Connector Registration & Management

#### Register or Update Connector

`POST /api/v1/im/connectors/register` *(admin)*

```json
{
  "connector_id": "telegram",
  "platform": "telegram",
  "display_name": "Telegram",
  "capabilities": ["text", "voice", "image", "file", "push_outbox"],
  "webhook_url": "https://connector.example.com/outbox",
  "webhook_secret": "optional-shared-hmac-secret",
  "metadata": {"version": "1.0"}
}
```

- `connector_id`: `^[a-z0-9][a-z0-9._-]{0,47}$`
- `webhook_url` (optional): Must be HTTPS (loopback HTTP allowed for local development). Private, link-local, reserved, and multicast IP literals are rejected to prevent SSRF.
- Updating a connector preserves any existing `bound_sender_id`.

#### List Connectors

`GET /api/v1/im/connectors` *(admin or device)*

Returns `{ "primary_connector": "wechat", "connectors": [...] }`. Each connector exposes sanitized metadata (`linked`, 16-char `sender_hash`, `capabilities`, `primary`, `has_webhook`, `last_seen_at`, `last_message_at`), never raw `webhook_secret` or raw `sender_id`.

#### Delete Connector

`DELETE /api/v1/im/connectors/:connector_id` *(admin)*

Removes the registration and clears `primary_connector` if it pointed to the deleted connector.

---

### 3.3 Proactive Outbox Routing

#### Inspect Routing

`GET /api/v1/im/routing` *(admin or device)*

#### Set Primary Connector

`POST /api/v1/im/routing` *(admin)*

```json
{ "primary_connector": "telegram" }
```

Pass `""` to restore automatic priority (`wechat` if bound → most recently active bound connector with `push_outbox`).

**Outbox Affinity Rule**:
1. **Standard reminders & routines**: If originated from connector `X`, delivery routes back to `X` (if bound and advertising `push_outbox`); otherwise falls back to `effective_primary`.
2. **MOA job notifications (`moa_job`) — Strict Source-Channel Affinity**:
   - If the job originated from an IM channel (`im:<connector_id>:<sha256(sender_id)>` or `wechat:<sha256(sender_id)>`), it routes **only** when that exact `connector_id` is still bound to the exact same `sender_id` hash and advertises `push_outbox`.
   - It **never** falls back to another IM connector if the originating connector was deleted or rebound to a different sender, and legacy `/api/outbox` never steals non-WeChat MOA jobs.
   - Only non-IM MOA jobs (e.g., created from the Web Dashboard) route to `effective_primary`.

---

### 3.4 Inbound Text / Voice Messages

`POST /api/v1/im/messages` *(admin)*

```json
{
  "connector_id": "telegram",
  "platform": "telegram",
  "sender_id": "123456789",
  "message_id": "tg-42",
  "text": "Remind me tomorrow at 9am to send the Q3 report",
  "modality": "text",
  "direct_message": true
}
```

Response (`200 OK`):

```json
{
  "reply": "已为你记下提醒：明天 09:00 发送 Q3 报告。",
  "mode": "model",
  "items": [...],
  "replayed": false,
  "connector_id": "telegram",
  "moa_job_id": "optional-moa-job-id",
  "moa_engine": "optional-engine-name"
}
```

- **Idempotency**: Retrying with the same `(connector_id, sender_id, message_id)` returns the cached response with `"replayed": true` without re-executing model calls or duplicating tasks/memories.
- `modality`: `"text"` (default) or `"voice"`.
- `direct_message`: Strict JSON boolean (`true` for 1-to-1 private messages directly from the owner; `false` for replies/forwards/groups). Non-boolean strings are rejected.
- `moa_job_id` & `moa_engine`: Present when the turn enqueued an asynchronous MOA task (e.g. `/moa @codex ...`).

---

### 3.5 Multimodal Media (Voice ASR / Image / Video)

`POST /api/v1/im/media` *(admin, max 16 MiB body)*

```json
{
  "connector_id": "telegram",
  "request_id": "photo-42",
  "kind": "image",
  "mode": "extract",
  "data_base64": "<base64>"
}
```

Supported combinations:
- Voice ASR: `kind: "voice_audio"`, `mode: "transcribe"` → returns `{ "transcript": "...", "request_id": "...", "connector_id": "..." }`
- Stage-1 Image Extraction: `kind: "image"`, `mode: "extract"` → returns `{ "analysis": "...", "extract": {...}, "request_id": "...", "connector_id": "..." }`
- Direct Image/Video/Transcript Analysis: `kind: "image" | "video" | "voice_transcript"` → returns `{ "analysis": "...", "request_id": "...", "connector_id": "..." }`

---

### 3.6 Stage-2 Image + Caption Turn

`POST /api/v1/im/image-turn` *(admin)*

Completes a conversational turn combining 1–8 Stage-1 extracted images (`POST /api/v1/im/media` with `mode="extract"`) with an optional user caption:

```json
{
  "connector_id": "telegram",
  "platform": "telegram",
  "sender_id": "123456789",
  "message_id": "tg-43",
  "image_attachments": [{ "request_id": "photo-42", "seq": 0 }],
  "caption": "Add the deadline from this screenshot to my tasks",
  "caption_trusted": true
}
```

---

### 3.7 File / Document Upload (Material Inbox)

`POST /api/v1/im/files` *(admin, max 12 MiB body)*

```json
{
  "connector_id": "telegram",
  "request_id": "doc-44",
  "file": {
    "name": "proposal.pdf",
    "content_type": "application/pdf",
    "data_base64": "<base64>"
  }
}
```

Uploads and parses PDF (in a resource-bounded child process), DOCX, TXT, MD, CSV, or JSON into the shared Material Inbox (`source: "im_file"`, or `"wechat_file"` when `connector_id == "wechat"`). Idempotent by `request_id`.

---

### 3.8 Proactive Outbox (Pull & Webhook Push)

#### Poll Pending Deliveries

`GET /api/v1/im/outbox?connector_id=<id>` *(admin)*

```json
{
  "connector_id": "telegram",
  "items": [
    {
      "id": "delivery-uuid",
      "kind": "reminder",
      "connector_id": "telegram",
      "platform": "telegram",
      "recipient_id": "123456789",
      "text": "⏰ 提醒：发送 Q3 报告",
      "authorized": true,
      "scheduled_for": "2026-11-28T01:00:00+00:00",
      "item_id": "item-uuid"
    }
  ]
}
```

#### Revalidate Single Delivery Before Send

`GET /api/v1/im/outbox/:delivery_id?connector_id=<id>` *(admin)*

Call immediately before transmitting on the target IM platform to ensure the reminder or MOA notification was not cancelled, completed, rerouted, or already sent while queued. When `active` is `false`, `text` and `recipient_id` are masked to `""`.

#### Acknowledge Delivery

`POST /api/v1/im/outbox/:delivery_id/ack` *(admin)*

```json
{ "state": "sent", "connector_id": "telegram" }
```

Allowed `state` values: `"sent"`, `"failed"`, `"blocked"`, `"uncertain"` (non-`sent` states require a non-empty `error` string). Repeating the same terminal state is idempotent. Passing `connector_id` enforces ownership verification so a connector cannot acknowledge a delivery belonging to another IM.

For a `proact-*` delivery, include the `attempt_id` returned by the final revalidation. The SDK saves outstanding receipts in a private directory under `$XDG_STATE_HOME/open-personal-agent/outbox-receipts` (default state home `~/.local/state`). Set `OPA_OUTBOX_RECEIPT_DIR` to a persistent connector-owned directory to choose another location. After a restart the SDK reports interrupted sends as uncertain and retries outstanding acknowledgments.

#### Active Webhook Push (Optional)

`POST /api/v1/im/connectors/:connector_id/push` *(admin)*

Pushes pending outbox items for `:connector_id` directly to its registered `webhook_url` via HTTP `POST` (no redirects). When `webhook_secret` is configured, each request includes:

```
X-OPA-Signature: sha256=<hmac_sha256_hex(webhook_secret, raw_json_body)>
```

Use `connectors.sdk.verify_webhook_signature(secret, raw_body, header)` to verify in constant time. The starter webhook connector requires an outbox signing secret when listening on an external address and receiving outbox pushes.

---

### 3.9 Multi-Engine MOA Management (`/api/v1/im/moa/*`)

Connectors and paired dashboards can inspect and control MOA tasks through the IM Gateway (see [MOA_ARCHITECTURE.md](MOA_ARCHITECTURE.md)):

- `GET /api/v1/im/moa/settings` *(admin or device)* — Read `moa_enabled`, `moa_auto_route`, `moa_mode`, `moa_engine`.
- `POST /api/v1/im/moa/settings` *(admin)* — Atomically update `enabled`, `auto_route`, `mode`, and/or `engine` (`auto` | `antigravity` | `codex` | `deepseekharness`).
- `GET /api/v1/im/moa/jobs` *(admin or device)* — List recent MOA jobs (public projection; internal `claim_token` is never exposed).
- `GET /api/v1/im/moa/jobs/:job_id` *(admin or device)* — Fetch full job status, delegated agents, and full `final_reply` synthesis.
- `POST /api/v1/im/moa/jobs/:job_id/cancel` *(admin)* — Request live cancellation of a queued or running MOA job.

3. **Proactive & Watch L2 Deliveries (`proact-*`) — Strict IM Affinity & Persisted Attempt ACK**:
   - IM-originated private actions (`im:<connector_id>:<sha256(sender_id)>` or `wechat:<sha256(sender_id)>`) route **only** to that exact `(connector_id, bound_sender_id)` pair with `push_outbox`. Deleting or rebinding the connector holds the delivery untouched with zero leak and zero quota burn.
   - System origins (`""`, `"watch"`, `"proactive"`, `"dashboard"`, `"debug"`, `"web"`) route to `effective_primary`.
   - Polling with `?connector_id=<id>` uses bounded non-starving pagination across foreign rows; omitting `connector_id` returns a read-only preview (`preview: true`, `authorized: false`) without mutating state.
   - Revalidating `GET /api/v1/im/outbox/proact-...?connector_id=<id>` atomically authorizes delivery and persists `(dispatch_connector_id, dispatch_recipient_id, dispatch_attempt_id)`. Subsequent `POST /api/v1/im/outbox/:id/ack` verifies the persisted attempt (`connector_id` and the matching `attempt_id` from revalidation) so primary switches mid-flight settle cleanly while pre-dispatch, competing, or blank-ID ACKs are rejected.

---

### 3.10 Proactive Assistant & Watch Radar (`/api/v1/im/proactive/*`, `/api/v1/im/watch/*`)

See [PROACTIVE_AND_WATCH.md](PROACTIVE_AND_WATCH.md) for the complete policy and editorial pipeline:

- `GET /api/v1/im/proactive/settings` *(admin or device)* · `POST /api/v1/im/proactive/settings` *(admin)* — Read/update `level` (`off|quiet|balanced`), `memory_mode` (`confirm|auto`), `max_l2_per_day` (`0..2`), `quiet_hours`, `interval_minutes`.
- `GET /api/v1/im/proactive/state` *(admin or device)* — Inspect quota usage, muted topics, and recent actions.
- `POST /api/v1/im/proactive/actions/:id/confirm` *(admin; `watch_suggest` strictly admin)* · `.../dismiss` *(admin)* · `.../undo` or `POST /api/v1/im/proactive/undo` *(admin, idempotent via `idempotency_key`)* · `POST /api/v1/im/proactive/run` *(admin)*.
- `GET /api/v1/im/watch/state` *(admin or device)* · `GET /api/v1/im/watch/digest?topic=&limit=` *(admin or device)*.
- `POST /api/v1/im/watch/topics` *(admin)* · `DELETE /api/v1/im/watch/topics/:topic_key` *(admin, URL-encoded)* · `POST /api/v1/im/watch/topics/:topic_key/mute` or `.../unmute` *(admin)* · `POST /api/v1/im/watch/bootstrap` & `/run` *(admin, `202 Accepted` async or `sync: true`)*.

---

## 4. Error Format

All errors return a structured JSON envelope:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Human-readable explanation"
  }
}
```

Standard HTTP status codes: `400` (`invalid_request`), `401` (`unauthorized`), `403` (`forbidden`), `404` (`not_found`), `413` (`too_large`), `502` (`model_error`), `500` (`internal_error`).
