# Proactive Assistant & Generalized Watch Radar

OpenPersonalAgent includes a **restraint-first, IM-agnostic Proactive Assistant** and a **Generalized Watch Radar** that share the owner’s settings across WeChat, Telegram, webhook connectors, CLI, and the Web Dashboard. Command permissions depend on the sender and channel.

---

## 1. Three-Tier Restraint Model (`L0` · `L1` · `L2`)

| Tier | Surface | Quota / Behavior |
|---|---|---|
| **L0 (Silent Preparation)** | Background cache & `/watch digest` | Zero interruption. Prepares verified briefs and backend-rendered Watch excerpts attached after foreground replies only when the user asks a relevant question. Untrusted external Watch content never enters the tool-capable foreground prompt. |
| **L1 (Contextual Nudge)** | Appended once to a relevant verified owner turn | At most one nudge per turn, scoped strictly to the originating IM channel for private actions. Never surfaces on unrelated topics, first contact, forwards, replies, or unverified turns. |
| **L2 (Active Push)** | Outbox delivery (`kind: "proactive"` / `"watch_alert"`) | Owner-wide cap: **max 2/day** (Shanghai calendar day) and 10 per rolling 7 days, quiet hours (`22:30–08:30` default), per-topic cooldown, implicit-ignore backoff, and mandatory pre-send atomic authorization. |

---

## 2. Generalized Watch Radar (`/watch`)

Watch Radar tracks official announcements, releases, pricing/API changes, earnings, and security advisories for nine topics enabled on first initialization and for topics you add:

- **Built-in Curated Presets (9 topics, 15 official sources and 7 news RSS feeds)**: DeepSeek, Qwen, MiniMax, Zhipu GLM, NVIDIA, AMD, OpenAI, Anthropic, and Google AI — plus custom RSS/Atom, GitHub Releases, HuggingFace Org, and HTML update feeds.
- **Silent Baseline First**: New topics baseline silently without spamming historical items.
- **Editorial review** groups candidates and decides which to push, hold, or drop. If the reviewer produces no usable decision, only Tier 1 events with a materiality score of at least 85 qualify for a push, subject to the remaining budget. Other candidates stay at L0.
- **Slash commands** are available to verified standalone owner text turns and admin chat. Paired dashboard devices can read `/watch` and `/watch digest`.
  - `/watch` — Show tracked topics, baseline progress, and push budget
  - `/watch add <preset-or-url>` — Start watching a preset or custom public feed
  - `/watch remove <topic>` — Stop watching and cancel pending alerts
  - `/watch mute <topic>` / `/watch unmute <topic>` — Mute for 7 days or resume
  - `/watch digest [topic]` — Read recent updates on demand
  - `/watch bootstrap` / `/watch run` — Trigger non-blocking background baseline or incremental scan

---

## 3. Proactive Controls (`/proactive`)

- `/proactive` — Inspect active level, daily/weekly L2 quota, recent threads, and recent actions
- `/proactive config level off | quiet | balanced`
- `/proactive config memory confirm | auto` *(default: `auto` — verified owner turns auto-write high-confidence memories with atomic rollback via `/proactive undo [id]`, while `memory_hygiene` cleanups always wait for explicit `/proactive confirm <id>`)*
- `/proactive config max_l2 0 | 1 | 2`
- `/proactive config quiet_hours 22:30-08:30`
- `/proactive confirm <id>` / `/proactive dismiss <id>` / `/proactive undo [id]`
- `/proactive mute <topic>` / `/proactive unmute <topic>`
- `/proactive run` — Trigger a manual review cycle (verified owner / admin only)

---

## 4. Scheduler Configuration

The local `python3 -m server.http_server` entry point does not start the proactive scheduler. The Compose backend runs `ops.cloud_entry serve` and enables the scheduler by default. When starting the cloud entry point directly, set `OPA_PROACTIVE_SCHEDULER=1` to enable it.

| Env Var (`OPA_*` takes precedence over `PA_*`) | Default | Purpose |
|---|---|---|
| `OPA_PROACTIVE_SCHEDULER` | `1` in Compose, `0` in standalone cloud entry | Set `1` to enable periodic proactive & Watch ticks |
| `OPA_PROACTIVE_INITIAL_DELAY` | `60` | Initial startup delay in seconds |
| `OPA_PROACTIVE_TICK_SECONDS` | `900` | Interval between scheduler ticks in seconds |

---

## 5. Turn Authority & Cross-IM Isolation

- **Turn Provenance (`message_provenance`)**: Only verified standalone owner turns (`verified_owner=1`) can generate research candidates, consume private L1 nudges, or reset ignored streaks. First-contact bindings, Telegram replies/forwards, quoted turns, pending file imports, synthetic MOA records, and lower-privilege paired device chats are isolated.
- **Strict Delivery Affinity & Non-Starving Outbox**: IM-originated L2 actions deliver exclusively to the exact `(connector_id, sha256(bound_sender_id))` that originated them. Polling by `?connector_id=<id>` scans past foreign rows without mutating them, and every authorized send persists `(dispatch_connector_id, dispatch_recipient_id, dispatch_attempt_id)` so ACKs survive primary connector switches cleanly.

---

## 6. Offline Proactive Benchmark & Host-Only User-Data RSI (`/rsi`)

- **Offline Benchmark (`tests/eval_proactive.py`)**: Evaluates 44 synthetic Chinese golden cases (`PR-01..PR-44`) under a strict zero-network socket guard with an asymmetric 5×5 cost matrix (`python3 -m tests.eval_proactive --strict-safety --no-write`), plus optional pinned adapters for 8 external datasets with per-dataset license terms (`tests/proactive_eval/upstream_pins.json`).
- **Host-Only User-Data RSI (`/rsi`)**: Permanently disabled in `tenant_mode=True`. On host instances, aggregates strictly privacy-filtered behavioral counts and Shanghai active-hour histograms (never raw chat text) to evolve bounded L1 policy parameters (`value_threshold_delta`, `topic_cooldown_multiplier`, `preferred_active_hours`, `kind_tier_caps`, `memory_capture_caution`) and fixed-catalog Playbook hints strictly inside immutable hard safety redlines.
  - Commands (verified direct `wechat:` or `im:` owner text): `/rsi`, `/rsi report`, `/rsi run`, `/rsi mode auto|confirm|shadow|off`, `/rsi apply [V-001]`, `/rsi rollback [V-001|baseline]`, `/rsi cases`, `/rsi help`.
  - Privacy revocation: `delete_memory` and `clear_memories` atomically advance `rsi_privacy_epoch` plus per-table `rowid` watermarks (zero same-second leakage), invalidating all prior-epoch revisions and L2 synthetic cases; pausing memory immediately reverts to baseline and blocks in-flight commits.
  - Open-source L3 boundary: A loopback host administrator can export validated synthetic `RS-NNN` cases with `GET /api/admin/rsi/cases?format=jsonl`. On the baseline revision, run `python3 -m tests.eval_proactive --strict-safety --no-write --extra-cases rs.jsonl --json-out base.json`. On the candidate revision, use the identical case file and replace `--json-out base.json` with `--compare-base base.json`.
