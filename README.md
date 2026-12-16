# OpenPersonalAgent

**An open-source, self-hosted, single-owner Personal Agent with a universal IM Gateway API (`/api/v1/im/*`), a full WeChat production showcase, restraint-first Proactive Assistant & Watch Radar, host-only User-Data Recursive Self-Improvement (RSI), and end-to-end SSE long-turn streaming.**

Connect **WeChat**, **Telegram**, **Slack**, **Discord**, **Feishu/Lark**, **DingTalk**, **WhatsApp**, **CLI**, or any custom IM to **one shared personal brain** — unified bi-temporal memory, tasks, reminders, recurring routines, Material Inbox (16 MiB PDF page index), 20-minute resumable async downloads, multimodal vision & voice ASR, web research, multi-model harnesses, MOA delegation, and bounded self-evolution.

> **Cost & Hosting.** Self-hosting OpenPersonalAgent is free and requires no payment or subscription to the project; the local rules demo runs without any model account, and connecting your own model provider follows that provider's billing terms. The repository also includes optional multi-tenant and prepaid-billing infrastructure (`ops/tenants.py`) for independent operators who wish to host isolated instances for others on their own servers. OpenPersonalAgent itself does not operate a centralized paid service and makes no guarantees about third-party operator pricing, availability, refunds, or data retention.

---

## Use with WeChat (Step-by-Step)

The WeChat connector pairs with your account through Weixin iLink and downloads attachments from the Weixin CDN. It uses the backend’s `/api/v1/im/*` routes for chat, files, media analysis, and outbox delivery.

### 1. Check WeChat Eligibility Before Setup

Based on the project’s current compatibility guidance (the Python connector itself cannot inspect your phone’s client build):

- **Mainland-China Weixin account (`8.0.70+`, some Android `8.0.68+`)**: Open **Me → Settings → Plugins** (`我 → 设置 → 插件`) and look for **WeChat ClawBot** (`微信ClawBot`). Access is rolled out by Weixin in batches; on some mainland accounts, scanning the pairing QR still opens confirmation even when the menu entry is not yet shown. Overseas-number WeChat accounts are currently described as unsupported.
- **Single active ClawBot per account**: Scanning a new ClawBot instance can displace an existing ClawBot connection on the same account.
- **Private chat with one owner.** Pairing locks the connector state directory to the scanning account’s `owner_id` and `bot_id`. The bridge drops group messages and messages from other accounts. Once the IM Gateway binds a sender to the connector, it also rejects inbound chat from a different sender.

Both setup options use the repository root as the working directory. If you need a fresh checkout, clone the repository first.

```bash
git clone https://github.com/CanoeFZH/OpenPersonalAgent.git
cd OpenPersonalAgent
```

### 2. Option A — Native Local Setup (Python 3.10+)

> **Important**: The WeChat connector refuses any `--state-dir` located inside the repository checkout. Always place `WECHAT_STATE` outside the git tree (for example, `$HOME/.local/state/open-personal-agent/wechat`).

**Terminal 1 — Install dependencies and start the core server**

```bash
# Python dependencies for encrypted attachments, PDF indexing, and SILK voice decoding
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt

# A fresh runtime starts at http://127.0.0.1:8765 in demo mode and prints a 10-minute browser pairing code.
# A reused runtime loads its saved model settings.
python3 -m server.http_server --state-dir ./runtime --demo
```

**Terminal 2 — Pair your phone and run the WeChat connector**

```bash
. .venv/bin/activate
WECHAT_STATE="$HOME/.local/state/open-personal-agent/wechat"

# 1. Open the printed pairing URL in Weixin on your phone and confirm
python3 -m connectors.wechat --state-dir "$WECHAT_STATE" login --wait

# 2. Verify saved pairing ("bound": true)
python3 -m connectors.wechat --state-dir "$WECHAT_STATE" status

# 3. Start the live connector loop using the backend’s private token file
python3 -m connectors.wechat \
  --state-dir "$WECHAT_STATE" \
  --api-url http://127.0.0.1:8765 \
  --api-token-file ./runtime/admin.token \
  run
```

- If your phone displays a numeric verification PIN (`need_verifycode`), enter it at the hidden terminal prompt.
- Run `login --wait` again if Weixin reports expiry or the connector reaches its 480-second wait limit.

### 3. Option B — Docker Compose Setup

Compose bind-mounts the host’s `runtime/` and `wechat/` directories under `OPA_DATA_DIR` (default `./runtime-data`) at `/data/runtime` and `/data/wechat`. Both processes set their directory to mode `0700`, so the container user must own it. On a fresh Linux host using standard Docker, the command below prepares both directories with the defaults. If you set `OPA_DATA_DIR`, `OPA_UID`, or `OPA_GID`, substitute those values.

```bash
sudo install -d -m 0700 -o 10001 -g 10001 ./runtime-data/runtime ./runtime-data/wechat
```

The regular backend requires an existing `state.sqlite3` and `admin.token`. The one-off `pair` command below creates both on a fresh runtime. Once the backend is healthy, the WeChat service can mount that token read-only and share the backend’s network.

```bash
# 1. Build the local image
docker compose build backend

# 2. One-off initialization of a fresh runtime (skip if reusing an already initialized runtime)
docker compose run --rm --no-deps backend \
  python -m server.http_server pair --state-dir /data/runtime

# 3. Start the backend and wait until healthy
docker compose up -d --wait backend

# 4. Open the printed pairing URL on your phone. Pairing is saved in /data/wechat.
docker compose --profile wechat run --rm --no-deps wechat \
  python -m connectors.wechat --state-dir /data/wechat login --wait

# 5. Start the continuous WeChat showcase service
docker compose --profile wechat up -d wechat
```

- To generate a fresh 10-minute **Web Dashboard** pairing code, run this command against the running backend.

  ```bash
  docker compose exec backend python -m ops.cloud_entry pair
  ```
- Docker Compose enables the periodic Proactive scheduler by default (`OPA_PROACTIVE_SCHEDULER=1`); the native `python3 -m server.http_server` quick start does not launch that background scheduler automatically.

### 4. Verify End-to-End on Your Phone (First Chat)

Leave `run` (or Compose `wechat`) running, then open the **微信ClawBot** 1-on-1 private chat on your phone:

1. **Send `你好` first** as a new standalone text message and wait for a reply. This binds your sender identity at the gateway and lets the connector save Weixin’s reply context. In rules/demo mode the reply carries a visible demo label.
2. **Send `/帮助`** (or `/help`) in a second standalone message to see the available topics. A first-message `/help` returns a binding hint.
3. **Verify a real demo action**: send `记一下：准备周报`, then open the Web Dashboard at `http://127.0.0.1:8765` (using the terminal’s one-time browser code) and confirm the new task appears under **正在跟进**.

### 5. Connect a Real LLM

The rules demo can record a task with `记一下：准备周报`. Connect a model to set reminders and recurring briefings in natural language, summarize links, or extract preferences during a chat. For either setup, save and test your provider in the Web Dashboard under **连接模型**. On a native installation with no saved model settings, you can also stop the demo server and restart it with environment variables.

```bash
export PA_MODEL_BASE_URL="<provider-base-url>"
export PA_MODEL_NAME="<model-name>"
export PA_MODEL_API_KEY="<your-api-key>"
python3 -m server.http_server --state-dir ./runtime
```

Host foreground text turns default to **3,600 seconds**. Override with `OPA_HOST_TURN_BUDGET_SECONDS` (or `PA_HOST_TURN_BUDGET_SECONDS` when unset/blank); positive finite values clamp to `110–3600` seconds, while host image turns use `300` seconds.

### 6. WeChat CLI Reference & Troubleshooting

- **Global flags** go before the subcommand. Supply `--state-dir` on every call. The API URL defaults to `OPA_BACKEND_URL` or `http://127.0.0.1:8765` and can be set with `--api-url`. Keep the default `--connector-id wechat` for WeChat file imports. Set `--metrics-url` for optional telemetry. The default `--context-max-age-seconds 0` disables the local age cutoff for reply context.
- **Subcommands** include `login [--wait]`, `poll --login [--pin]` (check login once), `poll` (save one inbound batch), `drain` (process saved messages and the outbox), `tick` (poll and drain once), `run` (continuous loop), and `status` (pairing state and counts). Supply `--api-token-file` for `drain`, `tick`, and `run`. These commands can send real WeChat replies.
- **Common troubleshooting**:
  - *State dir rejected*: Move `--state-dir` outside the repository checkout.
  - *State lock busy*: All subcommands acquire the same exclusive lock — stop the running `run` process or `docker compose stop wechat` before running `status` or re-running `login --wait`.
  - *Token error.* Check `./runtime/admin.token` for native setup or `${OPA_DATA_DIR:-./runtime-data}/runtime/admin.token` on the Compose host. Compose mounts it at `/run/open-personal-agent/admin.token` in the WeChat container. The connector needs a readable, regular, non-symlink file. On POSIX it rejects group or other permission bits. The backend creates the file with mode `0600`.
  - *QR expired / account ineligible*: Re-run `login --wait` on expiry; if Weixin reports the account is not yet supported, check mainland Weixin `8.0.70+` eligibility or use the Web Dashboard / CLI / Telegram connector in the meantime.
  - *Outbound reminder blocked or uncertain*: Your inbound messages refresh WeChat’s reply context. If a proactive push is marked `blocked` for missing/stale context, send a fresh private message in **微信ClawBot** and inspect the reminder before rescheduling; `uncertain` deliveries are never auto-resent to prevent duplicates.

---

## Daily Usage Guide (WeChat & Any Connected IM)

Once a model is connected, you can use natural language for most daily interactions. For the slash commands below, send each command as a new text message in the already-bound private IM chat. A voice note, forward, quoted reply, or attachment caption does not qualify.

### Everyday Prompts & Slash Commands

| What you want to do | Example message | Behavior & rules |
| --- | --- | --- |
| **Tasks & timed reminders** | `明天上午十点提醒我开会`<br>`记一下：准备周报`<br>`买菜搞定了` | Saves tasks and Beijing-time reminders. For replies such as `推迟 1 小时` or `完成了`, the model can refer to the latest reminder sent in the past 30 minutes for a still-open or waiting item, across channels. Name the item if several reminders arrived. |
| **Daily briefings & routines** | `每天早上八点给我待办简报` | A connected model interprets the schedule. The backend generates the briefing from your saved tasks when it comes due. |
| **Long-term memory** | `记住我以后回复尽量精简`<br>`查看我的记忆`<br>`忘掉关于某某的记忆` | Auto-captures durable preferences (undo with `/proactive undo`), supports `暂停记忆` / `恢复记忆` / `清空记忆`, and blocks stale-history revival. |
| **Web research & links** | `帮我总结这个链接 https://www.iana.org/help/example-domains` | Summarizes public pages. Host long-read turns expand public-page, X Article, multi-file source code, and same-channel follow-up reading budgets while keeping per-request wire payloads bounded before dispatch. Eligible downloads can continue in the background after a retryable fetch failure or when a PDF exceeds the foreground size limit. The default job window is 20 minutes. |
| **Watch topics** | `帮我盯着点 DeepSeek 最新动态`<br>`/watch add openai/codex`<br>`/watch bootstrap`<br>`/watch digest DeepSeek`<br>`/watch run` | `bootstrap` records a silent baseline. `digest` reads stored results without using model quota. Adding, removing, muting, or unmuting topics and triggering `bootstrap` or `run` require the bound owner or an administrator. |
| **Proactive restraint** | `/proactive`<br>`/proactive config level quiet`<br>`/proactive config max_l2 2`<br>`/proactive undo` | Controls `off` / `quiet` / `balanced` levels, `<= 2/day` L2 cap, quiet hours, confirm/dismiss drafts, and undo of recent automatic memory writes. |
| **Async download jobs** | `/downloads` (or `/下载`)<br>`/downloads status D-001`<br>`/downloads cancel D-001`<br>`/downloads retry D-001`<br>`/downloads help` | Manage jobs in their originating channel. Ask about a URL in ordinary chat to start a fetch. The command list is under `/downloads help`. Neither `/help downloads` nor `/downloads <URL>` is supported. |
| **Host-only self-improvement (RSI)** | `/rsi status`<br>`/rsi report`<br>`/rsi mode confirm`<br>`/rsi rollback baseline` | Host-only and strictly requires an already-bound owner sending **standalone text** through a host IM connector (Web Dashboard chat, tenants, voice, forwards, and quoted replies do not qualify). |
| **Help discovery** | `/help` · `/帮助`<br>`/help daily` · `/help memory` | Works after owner binding; hides host-only topics (`moa`, `feature`, `rsi`, `harness`, `feedback`) in tenant mode. On managed-billing tenants, `/help` remains readable (with zero DB writes) even when balance is exhausted or paused, and lists `/余额`. |
| **Managed account status** *(optional)* | `/余额` · `/balance`<br>`/account` · `/额度` | On managed accounts this command returns the assistant ID, current status, balance, expiry in Beijing time, daily token usage (resets daily at `00:00 UTC` / `08:00` Beijing time), and renewal link when applicable. Send it as a standalone text for a read-only check with zero model cost. Self-hosted and BYOK instances treat it as ordinary chat. |

### WeChat Media, Files & Attachment Limits

The WeChat connector processes **up to 8 attachments per message** and sends text replies. A model saved under **连接模型** handles text chat. For the connector to interpret raw images or audio, configure a harness that supports that media type or the native Gemini API route.

| Send in WeChat | Limit & what happens |
| --- | --- |
| **Documents & PDFs** | Ordinary files up to **8 MiB**. A `.pdf` can reach **16 MiB** if its contents start with `%PDF-`. The Material Inbox keeps the original and returns an extraction receipt. It reads UTF-8 TXT, Markdown, CSV, JSON, DOCX, and text PDFs. PDF indexing stops at **200 pages** or **240,000 extracted characters**, whichever comes first. Image-only scans need external OCR for searchable text. |
| **Photos & screenshots** | Original JPEG, PNG, GIF, or WebP up to **8 MiB**. After binding, send the image and your question in one message (e.g. `这张图里的截止日期是哪天？`). Send document attachments separately. In Stage 1 the vision route extracts what is visible. In Stage 2 the chat model uses that extract to answer. Only your trusted caption can authorize changes to tasks or memory. |
| **Voice messages** | After binding, send a voice note on its own. The connector uses WeChat’s transcript when present. Otherwise it decodes the audio and requests transcription. The audio limit is **8 MiB**, with a **1 MiB** input limit for the raw SILK (`#!SILK_V3`) and framed Opus (`#!OPUS_RAW_V1`) decoders. A standalone transcript must fit both **12,000 characters** and **32 KiB of UTF-8**. If recognition fails, use WeChat’s convert-to-text action or send a shorter clip. |
| **Video** | MP4, MOV, WebM, AVI, or FLV up to **14 MiB**. Direct video analysis uses the native Gemini API route. The `ffmpeg` fallback samples up to the first **180 seconds** for keyframe analysis through a vision route or audio transcription through Gemini. Compose includes `ffmpeg`. Install it separately on a native host to use that fallback or the additional audio conversions. |

For a file sent by the bound owner, a configured model can automatically receive the filename, title, and up to 12,000 characters of extracted text to generate a quick summary for the receipt. Task creation is a separate action.

### Companion Web Dashboard

Open `http://127.0.0.1:8765` in your browser and enter the backend’s **one-time browser pairing code** (valid 10 minutes, max 5 attempts; distinct from your phone’s optional WeChat PIN and `runtime/admin.token`). Regenerate natively with `python3 -m server.http_server pair --state-dir ./runtime`.

Two practical loops connecting WeChat and the Web Dashboard:

1. **Chat → Task management**: Send `记一下：准备周报` in WeChat → open **正在跟进** in the dashboard to review, edit, or mark it done.
2. **WeChat PDF → Material Inbox.** Send a text PDF in WeChat, then open **资料收件箱** to inspect the extracted text, request further analysis, or convert the file into a task.

Use **记住的背景** to inspect or clean up long-term memory, and **连接模型** to save and test your own OpenAI-compatible provider.

---

## Quick Start with the Terminal CLI Connector (No WeChat Needed)

To try the core locally with only the Python 3.10+ standard library (zero pip installs required for the text demo):

```bash
# Terminal 1: start demo server on http://127.0.0.1:8765
python3 -m server.http_server --state-dir ./runtime --demo

# Terminal 2: start interactive CLI connector
python3 -m connectors.cli --backend http://127.0.0.1:8765 --state-dir ./runtime
```

Try these demo-compatible commands first:

```text
You> 你好
You> /帮助
You> 记一下：准备周报
You> /rsi status
```

Then open `http://127.0.0.1:8765` to see the created task under **正在跟进**, or connect a real LLM above to try natural-language reminders (`明天上午十点提醒我开会`) and daily briefings (`每天早上八点给我待办简报`).

---

## Architecture

```text
  WeChat (Showcase)     Telegram Bot      Slack / Discord / Feishu     Terminal CLI
  connectors.wechat   connectors.telegram    connectors.webhook       connectors.cli
         │                    │                       │                     │
         └────────────────────┴───────────┬───────────┴─────────────────────┘
                                          ▼
                   Universal IM Gateway API (/api/v1/im/*)
            Register · Single-Owner Lock · Idempotent Messages + SSE
            Media (ASR/Vision) · Files · Per-Connector Non-Starving Outbox
                                          │
                                          ▼
                 ┌──────────────────────────────────────────────────┐
                 │           OpenPersonalAgent Core                 │
                 │  • 7-Domain WAL SQLite Store + 11-State FSM      │
                 │  • Bi-temporal Memory & Conflict Draft Guards    │
                 │  • Restraint-First Proactive Engine & Watch      │
                 │  • Host-Only User-Data RSI (L1 Policy / L2 Cases)│
                 │  • 16 MiB PDF Page Index & 20m Async Downloads   │
                 │  • 3600s Host Turn TTL + End-to-End SSE          │
                 │  • Multi-Model Harnesses, MOA & GrokBot MCP      │
                 │  • Physically Isolated Multi-Tenant Infra (Opt.) │
                 └──────────────────────────────────────────────────┘
```

---

## Highlights

- **Universal IM Gateway (`/api/v1/im/*`) & Zero-Dependency Python SDK (`connectors/sdk/`)**: Connect any IM platform without touching backend internals. Supports single-owner binding, idempotent delivery, multimodal media/file upload, strict per-connector outbox affinity, and SSE streaming (`Accept: text/event-stream`). Full spec in [docs/IM_CONNECTOR_SPEC.md](docs/IM_CONNECTOR_SPEC.md).
- **Restraint-First Proactive Assistant, Watch Radar & Offline Benchmark (`/proactive` · `/watch`)**:
  - Three-tier restraint (`L0` silent prep / `L1` contextual nudge / `L2` active push capped at `<= 2/day` with quiet hours & implicit-ignore backoff), verified owner provenance at origin, causal open-loop cancellation & completion, ZoneInfo cross-timezone travel quiet hours, side-effect-free `local_advisory` cards (schedule overlap, passport validity, inbox prep), and grounded relocation/diet conflict drafts.
  - Generalized Watch Radar with 9 curated presets (15 official sources and 7 news RSS feeds), silent baseline first, and model editorial gating.
  - Built-in **Offline Proactive Benchmark Suite** (`tests/eval_proactive.py`): 44 synthetic Chinese golden cases (`PR-01..PR-44`, strict offline guard, asymmetric 5×5 cost matrix) + pinned adapters for 8 external benchmark datasets with per-dataset license terms. Guide in [docs/PROACTIVE_AND_WATCH.md](docs/PROACTIVE_AND_WATCH.md).
- **Host-Only User-Data Recursive Self-Improvement (RSI, `/rsi`)**:
  - **L1 (Bounded Policy & Playbook)**: Aggregates strictly privacy-filtered behavioral counts & Shanghai active-hour buckets (never raw chat text) to tune L2 thresholds, cooldown multipliers, active windows, kind tier caps, conservative memory capture, and fixed-catalog Playbook hints strictly inside immutable hard safety redlines. Supports `auto | confirm | shadow | off` modes, 6-hour auto-apply throttle, one-command `/rsi rollback [V-NNN|baseline]`, atomic same-second privacy-epoch revocation on forget/clear, and baseline fallback while memory is paused.
  - **L2 (Zero-PII Synthetic Regression Cases)**: Synthesizes template-only, recursively zero-PII validated candidate cases (`RS-001..RS-9999`), exportable by a host administrator over loopback via `GET /api/admin/rsi/cases?format=jsonl`.
  - **L3 (Offline Metric Gate)**: Compare aggregate scorecards on the same frozen corpus using `python3 -m tests.eval_proactive --strict-safety --no-write --compare-base base.json`. To include exported `RS-NNN` cases, pass the same `--extra-cases rs.jsonl` file to both runs.
  - Permanently disabled in `tenant_mode=True` (zero RSI tables, markers, commands, routes, or prompt hints).
- **Resilient Long-Turn Execution, End-to-End SSE & Resumable Async Downloads**:
  - **End-to-End SSE & 3,600s Host Turn Budget**: Host foreground text turns stream progress stages and keepalive heartbeats across `/api/chat`, `/api/messages`, `/api/v1/im/messages`, `OpenPersonalAgentClient`, `connectors/wechat`, Web UI, and Caddy (`flush_interval -1`). Tenant foreground turns use a `110s` ceiling and return JSON.
  - **20-Minute Resumable Async Downloads (`/downloads`)**: Automatic background queuing for slow/large PDFs & web docs with RFC 9110 HTTP Range (`206` / `If-Range`) resume, timeout origin attribution, strict originating-IM notification affinity (never falls back to primary on rebind), and same-channel archived URL cache.
  - **16 MiB PDF Page Index & Local Fallback**: Isolated PDF worker (`server/pdf_worker.py`, up to 200 pages / 240k chars), 4 MiB UTF-8 adapter stdin, slimmed context with on-demand `get_item`, and read-only local excerpt fallback when upstream inference fails.
- **7-Domain WAL Store, 11-State Delivery FSM & Global `/help`**:
  - `Store` composes 7 domain repositories (`items`, `memory`, `proactive`, `watch`, `jobs`, `im`, `rsi`) backed by a bounded WAL read-only pool, atomic `PRAGMA user_version=4` migrations, host-only additive `rsi_schema_version='1'`, and a centralized 11-state delivery FSM (including `release` transitions so RSI active-hour deferrals immediately return daily quota slots).
- **Multi-Engine MOA, GrokBot Bidirectional Integration & Optional Multi-Tenant Operator Infrastructure**:
  - Stock `/moa` engines (`antigravity`, `codex`, `deepseekharness`) with custom engine hooks in [docs/MOA_ARCHITECTURE.md](docs/MOA_ARCHITECTURE.md).
  - Bidirectional GrokBot / Streamable HTTP MCP (`POST /api/v1/mcp`) + OpenAI-compatible endpoint + Standard Webhooks in [docs/GROKBOT_INTEGRATION.md](docs/GROKBOT_INTEGRATION.md).
  - Optional operator-deployed multi-tenant isolation with split read-only `config/` + writable `runtime/` mounts, physically separated `pa-pay-portal` (public `/pay/*`, zero upstream API keys or tenant bridges) and `pa-billing-gateway` (internal `/v1/*` accounting + `:ro` upstream secrets), unconditional Linux egress firewall + IPv6-disabled bridges, PA-202 non-destructive bridge upgrades, and `PABAK01` AES-256-GCM encrypted backups with offline restore drills in [docs/MULTI_TENANT.md](docs/MULTI_TENANT.md) and [docs/OPERATIONS_AND_SECURITY.md](docs/OPERATIONS_AND_SECURITY.md).

### Using an Operator-Managed Instance (Optional)

If you use an instance hosted by an independent operator running OpenPersonalAgent's optional managed-billing stack:

1. **Checkout & activation**: Open the operator's `/pay` page, choose a plan, and complete payment. Refreshing the same browser tab restores active checkout progress via strictly scoped same-tab `sessionStorage` (`order_id` and `order_secret` only). The page keeps MCP and WeChat reconnect tokens out of browser storage.
2. **Connect WeChat**: Once provisioning completes, scan the pairing QR code directly from the completion card (WeChat `8.0.70+` with **微信ClawBot**). After scanning, send `你好` as a standalone text message to lock your owner identity.
3. **Save your credentials**: Record your **assistant ID** (`tenant_id`). Use the separate buttons on the completion card to claim your **WeChat reconnect credential** (`wechat_bind.token`) and, if needed, your MCP/GrokBot token (`mcp.token`). Each appears once. The default claim window is 30 minutes.
4. **Check status & renew**: Send `/余额` (or `/balance`, `/account`, `/额度`) in private chat at any time to check balance, daily token usage (`00:00 UTC` / `08:00` Beijing reset), and expiry, or open the prefilled renewal link (`/pay?tab=topup&tenant=<tenant_id>`). Upgrading to a higher tier raises daily token and RPM limits monotonically; expired subscriptions require a plan with validity days rather than a balance-only top-up.
5. **Troubleshooting**: If chat stops with an exhausted/expired notice, follow the link in the reply or run `/余额`. Accounts frozen by an operator cannot be unfrozen by self-service payment—contact your operator directly. For WeChat disconnects, use the `/pay` **微信绑定 / 重连** tab with your assistant ID and `wechat_bind.token` (locked to your original WeChat identity).

---

## Other Connectors & Custom SDK

### Telegram Bot Connector (`connectors/telegram`)

Stdlib-only private chat, voice (ASR), photo (Stage-1/Stage-2 vision), document upload, and proactive reminders:

```bash
export TELEGRAM_BOT_TOKEN="<your-telegram-bot-token>"
export TELEGRAM_ALLOWED_CHAT_ID="<your-private-chat-id>"  # optional owner lock

python3 -m connectors.telegram \
  --backend http://127.0.0.1:8765 \
  --state-dir ./runtime
```

Or via Docker Compose: `docker compose --profile telegram up -d`.

### Universal Webhook Connector (`connectors/webhook`)

Translate your platform’s events into JSON with `sender_id`, `message_id`, and `text`, then POST them to `/webhook`. The response includes the agent’s reply.

```bash
export WEBHOOK_INBOUND_SECRET="<your-inbound-secret>"
export WEBHOOK_OUTBOX_SECRET="<your-outbox-hmac-secret>"

python3 -m connectors.webhook \
  --backend http://127.0.0.1:8765 \
  --state-dir ./runtime \
  --connector-id feishu \
  --platform feishu \
  --port 8780
```

### Build a New IM Connector in 30 Lines

Subclass `connectors.sdk.IMConnector` — registration, single-owner binding, idempotency, SSE streaming, and proactive outbox delivery are handled automatically:

```python
from connectors.sdk import IMConnector, InboundMessage, OpenPersonalAgentClient


class MyIMConnector(IMConnector):
    connector_id = "my-im"
    platform = "my-im"
    display_name = "My IM"
    capabilities = ("text", "push_outbox")

    def send_text(self, recipient_id: str, text: str, *, reply_to: str | None = None) -> None:
        my_im_sdk.post_message(user=recipient_id, body=text, reply_to=reply_to)

    def poll_inbound(self, timeout: float = 15.0):
        for event in my_im_sdk.poll(timeout=timeout):
            yield InboundMessage(
                connector_id=self.connector_id,
                platform=self.platform,
                sender_id=event.user_id,
                message_id=event.id,
                text=event.text,
            )


client = OpenPersonalAgentClient("http://127.0.0.1:8765", state_dir="./runtime")
MyIMConnector(client).run_forever()
```

---

## Multi-Engine MOA & GrokBot Integration

- **Standalone MOA Runner (`ops/moa_runner.py`)**: Processes `/moa`, `/moa @codex`, `/moa @deepseek`, and `/moa @agy` jobs with strict source-channel delivery:
  ```bash
  python3 -m ops.moa_runner --backend http://127.0.0.1:8765 --state-dir ./runtime
  ```
  To use the scoped runner credential, provision `runner.token` in the backend runtime before starting the backend. Configure an engine before submitting a job. [MOA runner setup](docs/MOA_ARCHITECTURE.md)
- **GrokBot / MCP (`connectors/grokbot`)**: Scoped `runtime/mcp.token` + capability policy (`runtime/mcp_policy.json`) powering Streamable HTTP MCP (`POST /api/v1/mcp`), OpenAI-compatible `POST /api/v1/grokbot/chat/completions`, and signed Standard Webhooks. Provision the MCP token and bridge signing credentials before starting the `grokbot` Compose profile. See [the GrokBot setup guide](docs/GROKBOT_INTEGRATION.md).

---

## Offline Proactive Benchmark & L3 Metric Gate

Run the deterministic, strictly offline Proactive benchmark (44 synthetic golden cases, zero network calls):

```bash
python3 -m tests.eval_proactive --strict-safety --no-write
```

Run the first command on the baseline revision and the second on the candidate revision. To include exported L2 synthetic cases, append `--extra-cases rs.jsonl` to both commands using the same file. The gate compares the corpus hash, case IDs, safety checks, and aggregate metrics.

```bash
# 1. Capture base scorecard
python3 -m tests.eval_proactive --strict-safety --no-write --json-out /tmp/base_proactive.json

# 2. Verify head against the exact same corpus (exits non-zero on regression, safety finding, or corruption)
python3 -m tests.eval_proactive --strict-safety --no-write --compare-base /tmp/base_proactive.json

# 3. Optional: explicitly download pinned external benchmark data into gitignored tests/proactive_eval/external/
python3 -m tests.proactive_eval.fetch_external
python3 -m tests.eval_proactive --strict-safety --include-external --no-write
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -t . -p "test_*.py" -v
python3 -m unittest discover -s server -t . -p "test_*.py"
python3 -m unittest discover -s bridge/tests -t . -p "test_*.py"
python3 -m tests.eval_proactive --strict-safety --no-write
```

---

## Repository Structure

```text
OpenPersonalAgent/
├── server/                 # Core HTTP server, 7-domain WAL SQLite store, IM Gateway, Proactive/Watch, RSI, SSE, Async Downloads,
│                           # bounded HTTP/billing gateway, payment portal, managed-billing policy & privacy policy
├── connectors/
│   ├── sdk/                # Zero-dependency Python Client (JSON + SSE) + IMConnector ABC + HMAC helpers
│   ├── wechat/             # Full production WeChat Showcase running on /api/v1/im/*
│   ├── telegram/           # Stdlib-only Telegram Bot API connector
│   ├── webhook/            # Universal HTTP Webhook connector (Slack/Discord/Feishu/DingTalk/custom)
│   ├── grokbot/            # Signed Standard Webhooks ingress bridge & Grok Routine/Automation triggers
│   └── cli/                # Interactive terminal IM connector
├── bridge/                 # WeChat iLink transport & audio/file codecs (#!OPUS_RAW_V1, #!SILK_V3, Range resume)
├── web/                    # Local-first Web Management Dashboard (Tasks, Memory, Inbox, Settings, SSE chat)
├── ops/                    # Container entrypoint, harnesses, MOA runner, multi-tenant Caddy/split billing & health probe, AES-256-GCM backups
├── docs/
│   ├── IM_CONNECTOR_SPEC.md
│   ├── MOA_ARCHITECTURE.md
│   ├── PROACTIVE_AND_WATCH.md
│   ├── GROKBOT_INTEGRATION.md
│   ├── MULTI_TENANT.md
│   └── OPERATIONS_AND_SECURITY.md
├── tests/
│   ├── eval_proactive.py   # Offline Proactive benchmark runner & Base-vs-Head L3 metric gate
│   ├── proactive_eval/     # 44 golden cases, 8 external dataset adapters, SHA-256 pins & strict offline guard
│   └── test_*.py           # Store, IM Gateway, Proactive/Watch, RSI, Downloads/SSE, MOA, GrokBot, Multi-Tenant,
│                           # Billing Hardening, Pay-Portal Split, Managed IM Billing & Backup tests
├── compose.yaml            # Docker Compose with --profile wechat|telegram|webhook|grokbot|moa
└── Dockerfile
```

## License

[MIT](LICENSE)
