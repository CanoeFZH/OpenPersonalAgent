# OpenPersonalAgent

**An open-source, self-hosted, single-owner Personal Agent with a universal IM Gateway API (`/api/v1/im/*`), zero-dependency Python Connector SDK, and a full-featured WeChat production showcase.**

Connect **WeChat**, **Telegram**, **Slack**, **Discord**, **Feishu/Lark**, **DingTalk**, **WhatsApp**, **CLI**, or any custom IM to **one shared personal brain** — unified bi-temporal memory, tasks, reminders, recurring routines, Material Inbox, multimodal vision & voice ASR, web research, multi-model harnesses, and asynchronous MOA (Mixture of Agents) delegation.

---

## Architecture

```
  WeChat (Showcase)     Telegram Bot      Slack / Discord / Feishu     Terminal CLI
  connectors.wechat   connectors.telegram    connectors.webhook       connectors.cli
         │                    │                       │                     │
         └────────────────────┴───────────┬───────────┴─────────────────────┘
                                          ▼
                   Universal IM Gateway API (/api/v1/im/*)
              Register · Single-Owner Lock · Idempotent Messages
              Media (ASR/Vision) · Files · Per-Connector Outbox
                                          │
                                          ▼
                 ┌─────────────────────────────────────────────────┐
                 │           OpenPersonalAgent Core                │
                 │  • Bi-temporal Memory & Hybrid Retrieval        │
                 │  • Tasks, Reminders & Recurring Routines        │
                 │  • Material Inbox (PDF / DOCX / Text + Summary) │
                 │  • Multimodal Voice (#!OPUS_RAW_V1 & SILK)      │
                 │  • Multi-Model Harnesses & MOA Async Delegation │
                 │  • Local-First SQLite + Web Management UI       │
                 └─────────────────────────────────────────────────┘
```

---

## Highlights

- **Universal IM Gateway (`/api/v1/im/*`)**: Add any IM platform without touching backend internals. Full spec in [docs/IM_CONNECTOR_SPEC.md](docs/IM_CONNECTOR_SPEC.md).
- **6-Domain WAL Store, Versioned Migrations & Delivery FSM (`server/store_*.py`)**: Decomposed into 6 domain repositories (`items`, `memory`, `proactive`, `watch`, `jobs`, `im`), backed by a bounded SQLite WAL read-only connection pool (zero foreground chat lock contention), atomic `PRAGMA user_version=4` migrations (39 tables), and a centralized 11-state delivery state machine.
- **IM-Agnostic Proactive Assistant & Generalized Watch Radar (`/proactive` · `/watch`)**: Restraint-first L0/L1/L2 proactive engine and generalized topic/feed Watch Radar (9 curated presets, 22 official sources, model editorial gating, global `<= 2/day` cap, strict IM affinity, and persisted delivery attempt ACKs). Full guide in [docs/PROACTIVE_AND_WATCH.md](docs/PROACTIVE_AND_WATCH.md).
- **4-Layer Multi-Engine MOA Architecture (`antigravity` · `codex` · `deepseekharness` · custom plugins)**: Trigger parallel multi-expert delegation (`/moa @codex`, `/moa @deepseek`, `/moa @agy`) from any IM with an immediate `<= 4s` fast reply, strict source-channel outbox routing, least-privilege standalone runner daemon (`python3 -m ops.moa_runner`), and Gemini/DeepSeek/Bedrock protocol proxy isolation. Full guide in [docs/MOA_ARCHITECTURE.md](docs/MOA_ARCHITECTURE.md).
- **Hardened Least-Privilege Runner Boundary & Encrypted Off-Site Backup (`ops/cloud_backup.py`)**: 5-role RBAC (`anonymous`, `device`, `admin`, `runner`, `metrics`), Compose credential isolation (`runner.token` only), `X-Runner-Lease` fencing, crash-safe deploy coordinator protocol, and zero-downtime `PABAK01` AES-256-GCM encrypted backups with offline restore drills and SigV4 S3 sync. Full guide in [docs/OPERATIONS_AND_SECURITY.md](docs/OPERATIONS_AND_SECURITY.md).
- **Zero-Dependency Python Connector SDK (`connectors/sdk/`)**: Built purely on Python's standard library (`OpenPersonalAgentClient`, `IMConnector`, typed dataclasses, HMAC-SHA256 webhook verification).
- **WeChat Full Production Showcase (`connectors/wechat/`)**: Proves the universal API on one of the hardest real-world IM protocols — QR pairing, encrypted CDN downloads, `#!OPUS_RAW_V1` & `#!SILK_V3` DTX voice decoding, 2-stage image extraction, file quick summaries, and crash-safe outbox revalidation.
- **Ready-to-Run Starters**:
  - `connectors/cli` — 10-second interactive terminal chat + live proactive outbox notifications
  - `connectors/telegram` — Stdlib-only Telegram Bot API long-polling connector (text, voice, photo, document, outbox)
  - `connectors/webhook` — Universal HTTP webhook bridge (`POST /webhook` inbound + HMAC-signed `POST /outbox` proactive push)
- **Strict Single-Owner Security**: Every connector locks to its owner on first direct text message; strangers are rejected (`401`). All connectors share one memory/task graph while proactive reminders automatically route back to the originating IM (or your configured primary IM).
- **Zero-Key Offline Start**: Boots immediately in visibly labelled rules/demo mode; attach any OpenAI-compatible API or multi-model harness when ready.

---

## 60-Second Quick Start (Local + CLI Connector)

Requirements: **Python 3.10+** (no external packages needed for core + SDK + CLI/Telegram/Webhook connectors).

### 1. Start the Personal Agent Core

```bash
git clone https://github.com/CanoeFZH/OpenPersonalAgent.git
cd OpenPersonalAgent

# Starts local server on http://127.0.0.1:8765 (demo/rules mode by default)
python3 -m server.http_server --state-dir ./runtime --demo
```

Open `http://127.0.0.1:8765` in your browser and enter the one-time pairing code printed in the terminal to access the Web Dashboard.

### 2. Connect the Interactive CLI IM Connector

In a second terminal:

```bash
python3 -m connectors.cli --backend http://127.0.0.1:8765 --state-dir ./runtime
```

Try chatting:
```text
You> 记住我每周五下午三点要发项目周报
You> 明天上午九点提醒我联系设计团队
```

Every memory and reminder created via CLI immediately appears in the Web Dashboard — and in any other IM connector you attach later.

---

## Production Showcase: WeChat (`connectors/wechat`)

The WeChat showcase runs **100% on top of `/api/v1/im/*`** via `connectors.wechat.IMGatewayWechatBackend`, demonstrating multimodal text, voice (`#!OPUS_RAW_V1` / `#!SILK_V3` / AMR / PCM), images, video, document uploads, and crash-safe outbox delivery.

```bash
# Install optional multimodal & crypto dependencies (cryptography, pypdf, pysilk)
pip install -r requirements.txt

# 1. Pair your own WeChat account via QR code
python3 -m connectors.wechat --state-dir ./wechat-state login --wait

# 2. Run the WeChat showcase connector against OpenPersonalAgent
python3 -m connectors.wechat \
  --state-dir ./wechat-state \
  --api-url http://127.0.0.1:8765 \
  --api-token-file ./runtime/admin.token \
  run
```

Or with Docker Compose:

```bash
docker compose --profile wechat up -d --build
```

---

## Other Built-in Connectors

### Telegram Bot Connector (`connectors/telegram`)

Supports private text chats, voice notes (ASR), photos (Stage-1/Stage-2 vision), documents (Material Inbox), and proactive reminders — zero third-party dependencies:

```bash
export TELEGRAM_BOT_TOKEN="123456:your-bot-token"
# Optional: restrict to your own numeric chat_id
export TELEGRAM_ALLOWED_CHAT_ID="123456789"

python3 -m connectors.telegram \
  --backend http://127.0.0.1:8765 \
  --state-dir ./runtime
```

Or via Docker Compose: `docker compose --profile telegram up -d`.

### Universal Webhook Connector (`connectors/webhook`)

Bridge **Slack**, **Discord**, **Feishu/Lark**, **DingTalk**, **WhatsApp**, or any custom app over HTTP:

```bash
export WEBHOOK_INBOUND_SECRET="my-inbound-secret"
export WEBHOOK_OUTBOX_SECRET="my-outbox-hmac-secret"

python3 -m connectors.webhook \
  --backend http://127.0.0.1:8765 \
  --state-dir ./runtime \
  --connector-id feishu \
  --platform feishu \
  --port 8780
```

Send an inbound message:

```bash
curl -X POST http://127.0.0.1:8780/webhook \
  -H "Content-Type: application/json" \
  -H "X-Webhook-Secret: my-inbound-secret" \
  -d '{"sender_id":"owner-1","message_id":"msg-1","text":"帮我记住下周一要交年度预算"}'
```

---

## Build a New IM Connector in 30 Lines

Subclass `connectors.sdk.IMConnector` — registration, single-owner binding, idempotency, and proactive outbox delivery are handled automatically:

```python
from connectors.sdk import IMConnector, InboundMessage, OpenPersonalAgentClient


class MyIMConnector(IMConnector):
    connector_id = "my-im"
    platform = "my-im"
    display_name = "My IM"
    capabilities = ("text", "push_outbox")

    def send_text(self, recipient_id: str, text: str, *, reply_to: str | None = None) -> None:
        # Call your IM platform's send API here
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

Or call `/api/v1/im/*` directly from Go, TypeScript, Rust, or curl — see [docs/IM_CONNECTOR_SPEC.md](docs/IM_CONNECTOR_SPEC.md) for the complete HTTP contract.

---

## Connecting a Real LLM

Configure any OpenAI-compatible provider either through the Web Dashboard (`Settings -> Model`) or via `.env` (copied from `.env.example`):

```bash
cp .env.example .env
# Fill PA_MODEL_BASE_URL, PA_MODEL_NAME, PA_MODEL_API_KEY
```

---

## Multi-Engine MOA Runner (`python3 -m ops.moa_runner`)

Run the standalone, IM-agnostic MOA runner alongside any connector to process `/moa`, `/moa @codex`, `/moa @deepseek`, and `/moa @agy` jobs with strict source-channel delivery back to the originating IM:

```bash
python3 -m ops.moa_runner \
  --backend http://127.0.0.1:8765 \
  --state-dir ./runtime
```

Or via Docker Compose:

```bash
docker compose --profile moa up -d --build
```

See [docs/MOA_ARCHITECTURE.md](docs/MOA_ARCHITECTURE.md) for the 4-layer architecture, Gemini/DeepSeek/Bedrock protocol translation, isolation invariants, and how to plug in custom engines via `register_moa_engine()`.

---

## GrokBot & Custom Backend Integration

OpenPersonalAgent supports GrokBot / Grok Build in **both directions** with zero extra pip dependencies:
- **OPA → Custom Inference Backend (`grokbot-local` / `grokbot-cloud`)**: `ops/grokbot_adapter.py` supports `chat_completions`, `responses`, and `messages` wire formats plus optional Grok `config.toml` and multimodal image/transcript analysis.
- **Hosted Grok Bot / Grok Build → OPA**: Scoped `runtime/mcp.token` + explicit capability grants (`runtime/mcp_policy.json`) powering Streamable HTTP MCP (`POST /api/v1/mcp`, protocol `2025-03-26`) and OpenAI-compatible `POST /api/v1/grokbot/chat/completions` (JSON & SSE).
- **Signed Standard Webhooks & Grok Triggers (`connectors/grokbot`)**: Run `docker compose --profile grokbot up -d` using scoped `mcp.token` only, or invoke `GrokTriggerClient` (`grok_routine` / `grok_automation` profiles).

See [docs/GROKBOT_INTEGRATION.md](docs/GROKBOT_INTEGRATION.md) for full configuration and security details.

---

## Running Tests

```bash
python3 -m unittest discover -s tests -t . -p "test_*.py" -v
python3 -m unittest discover -s server -t . -p "test_*.py"
python3 -m unittest discover -s bridge/tests -t . -p "test_*.py"
```

---

## Repository Structure

```text
OpenPersonalAgent/
├── server/                 # Core Personal Agent HTTP server, SQLite store, IM Gateway (/api/v1/im/*)
├── connectors/
│   ├── sdk/                # Zero-dependency Python Client + IMConnector ABC + HMAC helpers
│   ├── wechat/             # Full production WeChat Showcase running on /api/v1/im/*
│   ├── telegram/           # Stdlib-only Telegram Bot API connector
│   ├── webhook/            # Universal HTTP Webhook connector (Slack/Discord/Feishu/DingTalk/custom)
│   ├── grokbot/            # Signed Standard Webhooks ingress bridge & Grok Routine/Automation triggers
│   └── cli/                # Interactive terminal IM connector
├── bridge/                 # WeChat iLink transport & audio/file codecs (#!OPUS_RAW_V1, #!SILK_V3)
├── web/                    # Local-first Web Management Dashboard (Tasks, Memory, Inbox, Settings)
├── ops/                    # Container entrypoint, multi-model harnesses & standalone MOA runner daemon
├── docs/
│   ├── IM_CONNECTOR_SPEC.md
│   ├── MOA_ARCHITECTURE.md
│   ├── PROACTIVE_AND_WATCH.md
│   ├── GROKBOT_INTEGRATION.md
│   └── OPERATIONS_AND_SECURITY.md
├── tests/                  # Store, Proactive/Watch, IM Gateway, MOA, GrokBot, Security & Backup tests
├── compose.yaml            # Docker Compose with --profile wechat|telegram|webhook|grokbot|moa
└── Dockerfile
```

## License

[MIT](LICENSE)
