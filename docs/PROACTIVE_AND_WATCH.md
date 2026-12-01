# Proactive Assistant & Generalized Watch Radar

OpenPersonalAgent includes a **restraint-first, IM-agnostic Proactive Assistant** and a **Generalized Watch Radar** that work identically across WeChat, Telegram, Webhook (Slack/Discord/Feishu/DingTalk), CLI, and the Web Dashboard.

---

## 1. Three-Tier Restraint Model (`L0` · `L1` · `L2`)

| Tier | Surface | Quota / Behavior |
|---|---|---|
| **L0 (Silent Preparation)** | Background cache & `/watch digest` | Zero interruption. Prepares verified briefs and backend-rendered Watch excerpts attached after foreground replies only when the user asks a relevant question. Untrusted external Watch content never enters the tool-capable foreground prompt. |
| **L1 (Contextual Nudge)** | Appended once to a relevant verified owner turn | At most one nudge per turn, scoped strictly to the originating IM channel for private actions. Never surfaces on unrelated topics, first contact, forwards, replies, or unverified turns. |
| **L2 (Active Push)** | Outbox delivery (`kind: "proactive"` / `"watch_alert"`) | Owner-wide cap: **max 2/day** (Shanghai calendar day), quiet hours (`22:30–08:30` default), per-topic cooldown, implicit-ignore backoff, and mandatory pre-send atomic authorization. |

---

## 2. Generalized Watch Radar (`/watch`)

Watch Radar tracks official announcements, releases, pricing/API changes, earnings, and security advisories for topics you explicitly enable:

- **Built-in Curated Presets (9 topics, 22 official sources)**: DeepSeek, Qwen, MiniMax, Zhipu GLM, NVIDIA, AMD, OpenAI, Anthropic, and Google AI — plus custom RSS/Atom, GitHub Releases, HuggingFace Org, and HTML update feeds.
- **Silent Baseline First**: New topics baseline silently without spamming historical items.
- **Model Editorial Gate (`no_fallback=True`)**: Only genuinely material updates pass the editorial reviewer; rumors, clickbait, and minor patches are dropped or held at L0.
- **Slash Commands (any verified IM or Admin chat)**:
  - `/watch` — Show tracked topics, source health, and daily budget
  - `/watch add <preset-or-url>` — Start watching a preset or custom public feed
  - `/watch remove <topic>` — Stop watching and cancel pending alerts
  - `/watch mute <topic>` / `/watch unmute <topic>` — Mute for 7 days or resume
  - `/watch digest [topic]` — Read recent updates on demand
  - `/watch bootstrap` / `/watch run` — Trigger non-blocking background baseline or incremental scan

---

## 3. Proactive Controls (`/proactive`)

- `/proactive` — Inspect active level, daily/weekly L2 quota, muted topics, and recent actions
- `/proactive config level off | quiet | balanced`
- `/proactive config memory confirm | auto` *(default: `auto` — verified owner turns auto-write high-confidence memories with atomic rollback via `/proactive undo [id]`, while `memory_hygiene` cleanups always wait for explicit `/proactive confirm <id>`)*
- `/proactive config max_l2 0 | 1 | 2`
- `/proactive config quiet_hours 22:30-08:30`
- `/proactive confirm <id>` / `/proactive dismiss <id>` / `/proactive undo [id]`
- `/proactive mute <topic>` / `/proactive unmute <topic>`
- `/proactive run` — Trigger a manual review cycle (verified owner / admin only)

---

## 4. Scheduler Configuration

Background scheduling is disabled by default in local `--demo` mode and enabled in cloud serving via `ops/cloud_entry.py`:

| Env Var (`OPA_*` takes precedence over `PA_*`) | Default | Purpose |
|---|---|---|
| `OPA_PROACTIVE_SCHEDULER` | `1` in `compose.yaml` (`0` locally) | Set `1` to enable periodic proactive & Watch ticks |
| `OPA_PROACTIVE_INITIAL_DELAY` | `60` | Initial startup delay in seconds |
| `OPA_PROACTIVE_TICK_SECONDS` | `900` | Interval between scheduler ticks in seconds |

---

## 5. Turn Authority & Cross-IM Isolation

- **Turn Provenance (`message_provenance`)**: Only verified standalone owner turns (`verified_owner=1`) can generate research candidates, consume private L1 nudges, or reset ignored streaks. First-contact bindings, Telegram replies/forwards, quoted turns, pending file imports, synthetic MOA records, and lower-privilege paired device chats are isolated.
- **Strict Delivery Affinity & Non-Starving Outbox**: IM-originated L2 actions deliver exclusively to the exact `(connector_id, sha256(bound_sender_id))` that originated them. Polling by `?connector_id=<id>` scans past foreign rows without mutating them, and every authorized send persists `(dispatch_connector_id, dispatch_recipient_id, dispatch_attempt_id)` so ACKs survive primary connector switches cleanly.
