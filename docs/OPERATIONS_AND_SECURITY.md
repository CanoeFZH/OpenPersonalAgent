# Operations, Security Boundary & Encrypted Backup Guide

This guide covers OpenPersonalAgent's **6-domain WAL Store**, **5-role RBAC & least-privilege runner boundary**, and **zero-downtime encrypted off-site backup & restore drill** (`ops/cloud_backup.py`).

---

## 1. 6-Domain WAL Store & Versioned Migrations

The persistence layer is modularized into 6 domain repositories behind the unified `Store` facade:

- `server/store_base.py` — Connection lifecycle, write lock, bounded SQLite WAL read-only pool (`read_connection()`), transaction guard
- `server/store_items.py` — Items, events, reminders, routines, system notifications (keyset-paginated), feedback, channel objects
- `server/store_memory.py` — Bi-temporal memories, exclusions, forgotten terms, recall
- `server/store_proactive.py` — Proactive config, provenance, threads, actions, deliveries, quotas, engagement
- `server/store_watch.py` — Watch topics, sources, items, events, L0 excerpts
- `server/store_jobs.py` — Feature jobs, diag requests, MOA jobs, lease fencing, crash-safe deploy grants
- `server/store_im.py` — Universal IM connector registry (`im_connectors`), primary routing, legacy WeChat reconciliation
- `server/store_migrations.py` — Atomic `PRAGMA user_version=4` migrations (33 Store-owned + 6 App = **39 tables**)
- `server/store_delivery_fsm.py` — Authoritative 11-state delivery state machine

### Upgrade & Rollback Guidance
1. Stop active writers before upgrading from a v0 database and take a snapshot first.
2. Opening a v0 database runs numbered steps atomically (`v1 → v2 → v3 → v4`), preserving `im_connectors`, `devices`, `inbox_entries`, `wechat_media_*`, `moa_jobs`, `items`, `memories`, and explicit settings (`moa_auto_route` stays `false` when unset).
3. Populated databases with missing or foreign `meta.owner` fail closed before enabling WAL or mutating any byte.

---

## 2. 6-Role RBAC and Scoped Service Credentials

| Role | Credential | Scope |
|---|---|---|
| `anonymous` | None | `GET /health`, static web UI, `POST /api/pair` |
| `device` | Paired token (`devices` table) | Dashboard UI, read-only `/api/v1/im/*` discovery & proactive/watch status; blocked (`403`) from outbox, inbound IM, `/proactive/run`, `/watch` writes, `watch_suggest` confirm, runner & coordinator routes |
| `admin` | `runtime/admin.token` (`0600`) | Full control plane, IM connectors, deploy coordinator (`/api/feature-coordinator/*`), metrics |
| `runner` | `runtime/runner.token` (`0600`) | Strictly `GET /health`, `GET /api/settings/feature-dev`, `/api/feature-runner/*`, `/api/moa-runner/*` with `X-Runner-Lease` fencing & server-side stale-age recovery protection; blocked (`403`) on all user data, IM, outbox, coordinator, and metrics endpoints |
| `metrics` | `runtime/metrics.token` (`0600`) | Read-only `/metrics` and `/api/metrics` on the private metrics port (`8766`) |
| `mcp` | `runtime/mcp.token` (`0600`) | `POST /api/v1/mcp`, `GET /api/v1/grokbot/models`, and `POST /api/v1/grokbot/chat/completions`. The policy in `runtime/mcp_policy.json` controls tool and resource access. The default grant is `chat`. |

### Provisioning the MCP credential

Run `python3 -m ops.cloud_entry mcp-token --state-dir ./runtime-data/runtime` to provision or validate the scoped credential. The GrokBot bridge mounts this file read-only and has a separate writable journal volume. Set capability grants and any browser origins in `runtime/mcp_policy.json`. Admin access to these endpoints requires `allow_admin_access` to be enabled explicitly. Restart the backend after provisioning, policy changes, or token rotation. Recreate the bridge after replacing the token file so its bind mount and in-memory credential both use the new file.

The sample `ops/Caddyfile` forwards `/api/*` to the backend, including both external integrations. For private-only use, add `/api/v1/mcp`, `/api/v1/grokbot`, and `/api/v1/grokbot/*` to its blocked path matcher before enabling the credential. For hosted access, expose the required endpoints over HTTPS and configure the caller with its scoped bearer token.

### Provisioning `runner.token` for `compose.yaml` (`--profile moa`)

The WeChat, Telegram, and webhook profiles each mount `runtime/admin.token` as a read-only file. Telegram keeps unacknowledged send receipts in its dedicated `telegram-receipts` volume. The MOA profile mounts `runtime/runner.token`, optional worker tokens, and a shared lock directory read-only. Every runner on that host locks the directory inode, including when Docker creates the directory as root.

```bash
# 1. Provision isolated runner.token (0600, unique from admin/metrics/devices)
python3 -m ops.cloud_entry runner-token --state-dir ./runtime-data/runtime

# 2. Start backend + least-privilege moa-runner
docker compose --profile moa up -d --build
```

`ops/Caddyfile` explicitly returns `404` for `/api/feature-runner*`, `/api/moa-runner*`, and `/api/feature-coordinator*` on public interfaces.

The feature deployment coordinator is a backend API for an operator-supplied host process. Compose ships the MOA runner. To execute feature deployments, the host coordinator must durably journal the grant from `prepare-deploy` and pass it as `pending_grant_id` to `redeem-deploy` with the approved PR and head. After a lost response it can retry the same pending grant or present it as `resume_grant_id`. Reconcile external deployment state before retrying the rollout, then call `finalize-deploy` with the result.

The MOA daemon uses age-gated recovery on startup and while polling, including with an administrator credential. An operator who needs immediate recovery can POST an empty JSON object to `/api/moa-runner/recover` with the admin token.

---

## 3. Zero-Downtime Encrypted Off-Site Backup (`ops/cloud_backup.py`)

`ops/cloud_backup.py` is self-contained (stdlib + `cryptography`), runs with **zero container downtime** via WAL `mode=ro` snapshots, encrypts streams with **`PABAK01` (chunked AES-256-GCM + HKDF-SHA256 + single gzip + strict USTAR)**, and runs a full offline restore drill on the synced ciphertext **before** publishing, updating ledgers, or pruning.

### IM-Agnostic Scope & Verification
- **Runtime-only (Telegram / Webhook / CLI)**: Captures `runtime/state.sqlite3`, `runtime/admin.token`, optional role/config files, validated explicitly referenced service tokens (never stray tokens or role-token references), and all DB-referenced `runtime/inbox-files/<32hex>.bin` blobs with full SHA-256 application fingerprint checks.
- **With WeChat Showcase**: Captures one bridge state directory, including a bridge with a custom connector ID. The drill checks the bridge owner and imported file receipts against the matching connector in SQLite. If multiple WeChat connectors are bound, one local bridge directory cannot cover them all. For deployments with all bridges on separate hosts, back up the remote bridge state on those hosts and pass `--allow-remote-wechat` for the runtime-only archive.
- **Service credentials**: Archive v1 accepts a referenced token file directly under `runtime/`, with a single filesystem link. A configuration that uses a nested token path must move the credential to a dedicated file under `runtime/` and update the configuration before backup.
- **Restore Drill Checks**: Verifies AEAD + EOF, single gzip member, strict USTAR framing, `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, `user_version=4`, `meta.owner`, all **39 tables**, role-vs-device token non-collision, `model.json` validity, inbox blob SHA-256 fingerprints, WeChat receipt linkage (`wechat-file-*` & `im-wechat-*`), and reports any external env secrets (such as `TELEGRAM_BOT_TOKEN`) to reprovision on a fresh host.

When present, the encrypted runtime backup includes `runtime/mcp.token` and `runtime/mcp_policy.json`. The drill validates the policy fields and checks credential collisions. If `harnesses.json` registers a GrokBot target, the manifest and drill report list `GROKBOT_API_KEY` for the operator to reprovision on the worker after restore. The separate GrokBot bridge journal volume and publisher signing secret require their own recovery arrangements.

### Quick Commands

```bash
# 1. Generate 256-bit backup master key (0600, outside state dir & repo)
python3 -m ops.cloud_backup keygen \
  --key-file ~/.open-personal-agent/backup-meta/backup.key \
  --state-dir ./runtime-data

# 2. Run hot backup + offline restore drill + local GFS rotation (+ optional S3)
python3 -m ops.cloud_backup backup \
  --state-dir ./runtime-data \
  --backup-dir ~/.open-personal-agent/backups-encrypted \
  --meta-dir ~/.open-personal-agent/backup-meta \
  --key-file ~/.open-personal-agent/backup-meta/backup.key

# 3. Offline restore drill on any .pabak archive
python3 -m ops.cloud_backup restore-drill \
  --archive ~/.open-personal-agent/backups-encrypted/pa-backup-*.pabak \
  --key-file ~/.open-personal-agent/backup-meta/backup.key

# 4. Atomic restore into a brand-new private directory (never overwrites live state)
python3 -m ops.cloud_backup restore \
  --archive ~/.open-personal-agent/backups-encrypted/pa-backup-*.pabak \
  --destination ~/restored-open-personal-agent \
  --key-file ~/.open-personal-agent/backup-meta/backup.key
```
