# OpenPersonalAgent

**An open-source, self-hosted, single-owner Personal Agent with a universal IM Gateway API (`/api/v1/im/*`), restraint-first Proactive Assistant & Watch Radar, host-only User-Data Recursive Self-Improvement (RSI), end-to-end SSE long-turn streaming, and a full-featured WeChat production showcase.**

Connect **WeChat**, **Telegram**, **Slack**, **Discord**, **Feishu/Lark**, **DingTalk**, **WhatsApp**, **CLI**, or any custom IM to **one shared personal brain** — unified bi-temporal memory, tasks, reminders, recurring routines, Material Inbox (16 MiB PDF page index), resumable async downloads, multimodal vision & voice ASR, web research, multi-model harnesses, MOA delegation, and bounded self-evolution.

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
                 │  • Physically Isolated Multi-Tenant & Billing    │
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
  - **End-to-End SSE & 3,600s Host Turn Budget**: Configurable host foreground text TTL (`110–3600s` via `OPA_HOST_TURN_BUDGET_SECONDS` / `PA_HOST_TURN_BUDGET_SECONDS`; host image turns use `300s`). Tenant foreground turns use a `110s` ceiling and return JSON. Host streams carry progress stages and keepalive heartbeats across `/api/chat`, `/api/messages`, `/api/v1/im/messages`, `OpenPersonalAgentClient`, `connectors/wechat`, Web UI, and Caddy (`flush_interval -1`).
  - **20-Minute Resumable Async Downloads (`/downloads`)**: Automatic background queuing for slow/large PDFs & web docs with RFC 9110 HTTP Range (`206` / `If-Range`) resume, timeout origin attribution, strict originating-IM notification affinity (never falls back to primary on rebind), and same-channel archived URL cache.
  - **16 MiB PDF Page Index & Local Fallback**: Isolated PDF worker (`server/pdf_worker.py`, up to 200 pages / 240k chars), 4 MiB UTF-8 adapter stdin, slimmed context with on-demand `get_item`, and read-only local excerpt fallback when upstream inference fails.
- **7-Domain WAL Store, 11-State Delivery FSM & Global `/help`**:
  - `Store` composes 7 domain repositories (`items`, `memory`, `proactive`, `watch`, `jobs`, `im`, `rsi`) backed by a bounded WAL read-only pool, atomic `PRAGMA user_version=4` migrations, host-only additive `rsi_schema_version='1'`, and a centralized 11-state delivery FSM (including `release` transitions so RSI active-hour deferrals immediately return daily quota slots).
  - Global `/help` (`/帮助`) command with tenant-aware topic visibility and recovery lane routing.
- **Multi-Engine MOA, GrokBot Bidirectional Integration, Multi-Tenant Billing & Encrypted Backups**:
  - The stock `/moa` engines are `antigravity`, `codex`, and `deepseekharness`. The standalone runner supports custom implementations registered in its process. Guide in [docs/MOA_ARCHITECTURE.md](docs/MOA_ARCHITECTURE.md).
  - Bidirectional GrokBot / Streamable HTTP MCP (`POST /api/v1/mcp`) + OpenAI-compatible endpoint + Standard Webhooks. Guide in [docs/GROKBOT_INTEGRATION.md](docs/GROKBOT_INTEGRATION.md).
  - Physically isolated multi-tenant runtime, Caddy routing, self-service Alipay/manual-QR checkout and WeChat QR binding through `/pay`, role-based access control, and `PABAK01` AES-256-GCM encrypted backups with offline restore drills. Guides in [docs/MULTI_TENANT.md](docs/MULTI_TENANT.md) and [docs/OPERATIONS_AND_SECURITY.md](docs/OPERATIONS_AND_SECURITY.md).
- **WeChat Production Showcase & Ready-to-Run Starters**:
  - `connectors/wechat` — Full WeChat showcase on `/api/v1/im/*` (QR pairing, encrypted CDN downloads, `#!OPUS_RAW_V1` & `#!SILK_V3` voice, Stage-1/Stage-2 vision, SSE streaming, crash-safe outbox)
  - `connectors/cli` — Interactive terminal chat + live outbox notifications
  - `connectors/telegram` — Stdlib-only Telegram Bot API long-polling connector
  - `connectors/webhook` — HTTP bridge for apps that translate platform events into the gateway webhook format

---

## Local Quick Start with the CLI Connector

The local text demo and CLI use the Python 3.10+ standard library. Install `requirements.txt` for PDF extraction, WeChat media codecs, encryption, and the full test suite.

### 1. Start the Personal Agent Core

```bash
git clone https://github.com/CanoeFZH/OpenPersonalAgent.git
cd OpenPersonalAgent

# Starts local server on http://127.0.0.1:8765 (labelled rules/demo mode by default)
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
You> /help
You> /rsi status
```

The CLI and dashboard share the owner’s saved items and settings. IM-originated private nudges and download notifications are scoped to the originating connector and bound sender.

---

## Connecting a Real LLM

On the host, save your OpenAI-compatible provider in the Web Dashboard’s model settings. To use environment configuration for the local server, stop the demo server, set these variables in its shell, and restart it:

```bash
export PA_MODEL_BASE_URL="<provider-base-url>"
export PA_MODEL_NAME="<model-name>"
export PA_MODEL_API_KEY="<your-api-key>"
python3 -m server.http_server --state-dir ./runtime
```

Host foreground text turns default to **3,600 seconds**. Set `OPA_HOST_TURN_BUDGET_SECONDS` to override the default. When it is unset or blank, the host reads `PA_HOST_TURN_BUDGET_SECONDS`. Positive finite values are clamped to 110–3,600 seconds. Invalid or nonpositive values use the default.

---

## Connectors

### WeChat Production Showcase (`connectors/wechat`)

Runs **100% on top of `/api/v1/im/*`** via `connectors.wechat.IMGatewayWechatBackend` with SSE streaming and resumable media/file downloads:

```bash
# Install optional multimodal & crypto dependencies (cryptography, pypdf, pysilk)
pip install -r requirements.txt

# 1. Pair your own WeChat account via QR code
python3 -m connectors.wechat --state-dir ./wechat-state login --wait

# 2. Run the WeChat showcase connector
python3 -m connectors.wechat \
  --state-dir ./wechat-state \
  --api-url http://127.0.0.1:8765 \
  --api-token-file ./runtime/admin.token \
  run
```

For Compose, start the backend and pair WeChat in the state directory mounted by the `wechat` service before running `docker compose --profile wechat up -d --build`.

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
├── server/                 # Core HTTP server, 7-domain WAL SQLite store, IM Gateway, Proactive/Watch, RSI, SSE, Async Downloads
├── connectors/
│   ├── sdk/                # Zero-dependency Python Client (JSON + SSE) + IMConnector ABC + HMAC helpers
│   ├── wechat/             # Full production WeChat Showcase running on /api/v1/im/*
│   ├── telegram/           # Stdlib-only Telegram Bot API connector
│   ├── webhook/            # Universal HTTP Webhook connector (Slack/Discord/Feishu/DingTalk/custom)
│   ├── grokbot/            # Signed Standard Webhooks ingress bridge & Grok Routine/Automation triggers
│   └── cli/                # Interactive terminal IM connector
├── bridge/                 # WeChat iLink transport & audio/file codecs (#!OPUS_RAW_V1, #!SILK_V3, Range resume)
├── web/                    # Local-first Web Management Dashboard (Tasks, Memory, Inbox, Settings, SSE chat)
├── ops/                    # Container entrypoint, harnesses, MOA runner, multi-tenant Caddy/billing, AES-256-GCM backups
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
│   └── test_*.py           # Store, IM Gateway, Proactive/Watch, RSI, Downloads/SSE, MOA, GrokBot, Multi-Tenant & Backup tests
├── compose.yaml            # Docker Compose with --profile wechat|telegram|webhook|grokbot|moa
└── Dockerfile
```

## License

[MIT](LICENSE)
