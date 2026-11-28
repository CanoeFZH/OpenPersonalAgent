# OpenPersonalAgent Multi-Engine MOA Architecture

OpenPersonalAgent implements an **IM-agnostic, 4-layer Mixture-of-Agents (MOA) architecture** that lets the user trigger parallel multi-expert research and synthesis from **any connected IM** (WeChat, Telegram, Webhook/Slack/Discord/Feishu, CLI, or Web) while keeping foreground chat responsive and strictly isolated.

---

## 1. 4-Layer Architecture

```text
Layer 0 — IM Connectors (WeChat Showcase · Telegram · Webhook · CLI · Custom SDK)
    │  POST /api/v1/im/messages          (fast ack reply + moa_job_id, <= 4s budget)
    │  GET  /api/v1/im/outbox?connector_id=<id>  (strict source-channel affinity)
    │  GET/POST /api/v1/im/moa/*         (settings, job status, full report, cancel)
    ▼
Layer 1 — IM-Agnostic Control Plane (`server/`)
    │  • `moa_commands.py`: `/moa [@codex|@deepseek|@agy]`, `/moa status <id>`, `/moa cancel <id>`, `/moa config`
    │  • `agent.py`: generates immediate fast reply BEFORE inserting claimable `queued` row
    │  • `store.py`: `moa_jobs` state machine with `claim_token` fencing, single-terminal-state,
    │                and unified `moa_terminal:{job_id}` outbox deduplication
    │  • `im_gateway.py`: exact `(connector_id, sender_hash)` affinity — never leaks across IMs
    ▼
Layer 2 — Standalone Pluggable MOA Runner Daemon (`python3 -m ops.moa_runner`)
    │  • Single-instance exclusive `flock` (prevents overlapping cron recovery races)
    │  • Polls `/api/moa-runner/claim`, forwards `claim_token`, propagates live cancellation
    │  • Built-in engines (`antigravity`, `codex`, `deepseekharness`) + `register_moa_engine()`
    ▼
Layer 3 — Isolated Engine Workers & Multi-Upstream Protocol Proxy
    ├─ Antigravity CLI (`agy -p --output-format stream-json`, read-only sandbox + isolated HOME)
    ├─ Codex Harness Worker (`POST /v1/moa` + `/v1/moa/cancel`, per-mode `subagents`/`swarm` probes)
    │     └─ Multi-Upstream Proxy (`POST /v1/moa/responses`, 6 active MOA calls and up to 4 waiters)
    │          ├─ Gemini (`thoughtSignature` cache + cross-model sentinel + quota/breaker fallback)
    │          ├─ DeepSeek (`deepseek-flash` thinking-mode `reasoning_content` cache across parallel tools)
    │          └─ AWS Bedrock Converse
    └─ DeepSeekHarness Worker (`POST /v1/moa` + `/v1/moa/cancel`, isolated `sdk` profile)
```

---

## 2. Execution Engines & Modes

| Engine | Chat Override | Built-in Modes | Transport & Isolation |
|---|---|---|---|
| **Antigravity (`antigravity`)** | `/moa @agy <task>` | `subagents`, `workflow`, `swarm` | Host-side `agy -p --output-format stream-json` in empty throwaway workspace, `PR_SET_NO_NEW_PRIVS`, `deny` all file/shell/MCP tools, OAuth-only sync to isolated `moa_home` |
| **Codex (`codex`)** | `/moa @codex <task>` | `subagents` and `workflow` (`multi_agent_v1`), `swarm` (`multi_agent_v2` / `collaboration`) | Isolated worker container (`POST /v1/moa`) + dedicated proxy route (`POST /v1/moa/responses`) with strict multi-agent tool allowlist & `request_user_input` stripped |
| **DeepSeekHarness (`deepseekharness`)** | `/moa @deepseek <task>` | `subagents`, `workflow`, `swarm` | Isolated worker container (`POST /v1/moa`) running `ops/dsh_adapter.py --moa` under private `HOME` / `XDG_CACHE_HOME` and strict dangerous-plugin blocklist |

> **Default safety**: On fresh databases, `moa_auto_route` defaults to `false` so plain chat turns are never queued behind an optional MOA daemon unless explicitly enabled via `/moa config auto on` or `POST /api/v1/im/moa/settings`. Explicit `/moa <task>` commands always work when `moa_enabled=true`.

---

## 3. Multi-Upstream Protocol Translation (`server/moa_protocol.py` & `server/gemini_proxy.py`)

When running Codex native multi-agent delegation through the model proxy (`POST /v1/moa/responses`):

1. **Strict Tool Allowlist**: Only multi-agent coordination tools (`spawn_agent`, `send_input`, `wait_agent`, `close_agent`, `send_message`, `spawn_agents_on_csv`, etc.) are accepted; `request_user_input` and shell/file execution tools are stripped or rejected.
2. **Foreground chat capacity.** The proxy reserves separate execution slots for MOA (6 active calls and up to 4 waiters) and foreground requests (2 active calls). All routes share the 24-connection limit. MOA also has dedicated Gemini signature and DeepSeek reasoning caches.
3. **Gemini Thinking Signatures & Fallback**: Preserves `thoughtSignature` per `call_id` across tool-call turns; injects `skip_thought_signature_validator` only on confirmed cross-model fallback replay; triggers MOA-only fallback on upstream quota or circuit-breaker exhaustion (`fallback_on_quota=True`).
4. **DeepSeek Thinking Mode (`deepseek-flash`)**: Caches `reasoning_content` across **every** parallel `call_id` in an assistant tool-call turn and merges adjacent assistant text/`tool_calls` blocks so multi-agent fan-out replays cleanly without HTTP 400 validation errors.
5. **Multi-Item SSE Rendering**: Properly emits sequential `output_index` events when an upstream model produces multiple parallel `function_call` items in a single turn.

---

## 4. Reliability & Security Invariants

- **Fast reply before enqueue.** `Agent.chat()` generates the initial reply with a model-call budget of at most four seconds before inserting the claimable `queued` row.
- **Claim fencing and terminal notifications.** `claim_next_moa_job()` issues a per-claim token. Public job views (`GET /api/moa-jobs`, `GET /api/v1/im/moa/jobs`) omit it. Updates to claimed jobs and worker cancellations require the matching token. Completion, failure and cancellation notifications use the same deduplication key, `moa_terminal:{job_id}`. Restart recovery honours pending cancellations and marks other interrupted jobs as failed.
- **Single-Instance Runner Lock**: `MoaRunnerDaemon` acquires a non-blocking exclusive `flock` before invoking `recover_stale_moa_jobs()`. Overlapping `--once` cron jobs exit cleanly without ever cancelling an active run.
- **Process-Group Reaping**: Both `ops/moa_runner.py` and `server/harness_worker.py` spawn subprocesses in a new session (`os.setsid()`) and always issue `SIGTERM` -> `SIGKILL` to the entire process group on cancellation, timeout, or abnormal exit.
- **Strict Cross-IM Source-Channel Affinity**:
  - A MOA job initiated from `im:<connector_id>:<sha256(sender_id)>` (or `wechat:<sha256(sender_id)>`) only delivers its final synthesis back to that exact `(connector_id, bound_sender_id)` pair.
  - It **never** falls back to another IM connector if the originating connector is deleted or rebound to a different owner, and legacy `/api/outbox` will never steal or block non-WeChat MOA notifications.
- **Isolated AGY Home Guard**: `prepare_isolated_moa_home()` rejects symlinks, identical paths, or overlapping parent/child directories before touching any files.

---

## 5. Quick Start

### Run Standalone Runner Locally (Any IM)

```bash
# Terminal 1: Core server
python3 -m server.http_server --state-dir ./runtime

# Terminal 2: Standalone MOA runner daemon
python3 -m ops.moa_runner \
  --backend http://127.0.0.1:8765 \
  --state-dir ./runtime \
  --codex-origin http://127.0.0.1:8781 \
  --deepseek-origin http://127.0.0.1:8782
```

For Antigravity jobs, also pass `--agy-bin` (the executable), `--agy-home` (the authenticated source home) and `--moa-home` (a separate directory for MOA). Runners serving the same queue should share the same runtime directory so their locks coordinate.

For cron / one-shot usage:

```bash
python3 -m ops.moa_runner --backend http://127.0.0.1:8765 --state-dir ./runtime --once
```

### Run via Docker Compose

The `moa` profile starts the least-privilege `moa-runner` container. It mounts **only** `runner.token` (read-only), a dedicated shared lock directory (`moa-runner-lock`), and optional worker tokens (`moa-tokens:ro`) — it never mounts `/data/runtime` (`admin.token`, `state.sqlite3`, `model.json`), and passes job leases via `X-Runner-Lease`.

```bash
# Provision runner.token once before starting the isolated runner
python3 -m ops.cloud_entry runner-token --state-dir ./runtime-data/runtime

docker compose --profile moa up -d --build
```

### Chat Commands (Works Across WeChat, Telegram, Webhook, CLI)

```text
/moa 对比 SQLite WAL 与 DuckDB 在单机个人知识库场景的取舍
/moa @codex 分析这三个架构方案的长期维护成本
/moa @deepseek 调研 2026 年主流开源本地语音识别模型
/moa @agy 规划一周京都小众旅行路线并核查交通衔接
/moa list
/moa status <job-id>
/moa cancel <job-id>
/moa config engine codex
/moa config mode subagents
/moa config auto on
```

---

## 6. Plugging In a Custom MOA Engine

Call `register_moa_engine(name, runner)` in the runner process before it claims jobs. Registering a built-in name such as `codex` makes the runner use that implementation for existing `/moa @codex` jobs. The stock chat commands and engine setting accept the three built-in engines listed above, and the setting also accepts `auto`.

The example below uses a new name. It requires a custom control plane that supplies claimed jobs with `engine="my-engine"`.

```python
from ops.moa_runner import MoaEngineRunner, register_moa_engine


class MyCustomMoaEngine(MoaEngineRunner):
    engine = "my-engine"

    def execute(self, job, *, check_cancelled=None, on_progress=None, timeout_seconds=300, context=None):
        if on_progress:
            on_progress("delegating", [{"role": "Analyst", "type_name": "custom", "status": "running"}])
        if check_cancelled:
            check_cancelled()
        answer = f"Custom synthesis for: {job['request_text']}"
        return {
            "final_reply": answer,
            "delegated_agents": [{"role": "Analyst", "type_name": "custom", "status": "done"}],
            "duration_seconds": 1.2,
        }


register_moa_engine("my-engine", MyCustomMoaEngine())
```
