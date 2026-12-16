# Operations, Security Boundary & Encrypted Backup Guide

This guide covers OpenPersonalAgent's **7-domain WAL Store**, **6-role RBAC & least-privilege runner boundary**, **zero-downtime encrypted off-site backup & restore drill** (`ops/cloud_backup.py`), and **optional managed multi-tenant security operations**.

---

## 1. 7-Domain WAL Store & Versioned Migrations

The persistence layer is modularized into 7 domain repositories behind the unified `Store` facade:

- `server/store_base.py` — Connection lifecycle, write lock, bounded SQLite WAL read-only pool (`read_connection()`), transaction guard
- `server/store_items.py` — Items, events, reminders, routines, system notifications (keyset-paginated), feedback, channel objects
- `server/store_memory.py` — Bi-temporal memories, exclusions, forgotten terms, recall
- `server/store_proactive.py` — Proactive config, provenance, threads, actions, deliveries, quotas, engagement
- `server/store_watch.py` — Watch topics, sources, items, events, L0 excerpts
- `server/store_jobs.py` — Feature jobs, diag requests, MOA jobs, lease fencing, crash-safe deploy grants
- `server/store_im.py` — Universal IM connector registry (`im_connectors`), primary routing, legacy WeChat reconciliation
- `server/store_rsi.py` — Host-only RSI additive schema (`rsi_revisions`, `rsi_synthetic_cases`, `rsi_schema_version = '1'`; strictly rejected in `tenant_mode=True`)
- `server/store_migrations.py` — Atomic `PRAGMA user_version=4` migrations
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

---

## 4. Optional Managed-Service & Multi-Tenant Security Operations

When running the optional multi-tenant and managed-billing stack documented in [docs/MULTI_TENANT.md](MULTI_TENANT.md), enforce these additional operational boundaries:

### Trust Boundaries & Shared Ledger Access
- **`pa-pay-portal` vs `pa-billing-gateway`**: Only `pa-billing-gateway` mounts `<tenants_root>/billing-private/upstream.json` (`:ro`, `0600`) and attaches to managed tenant bridges (`pa-tenant-net-<id>`). Public-facing `pa-pay-portal` mounts only `<tenants_root>/billing` (`billing.sqlite3`, `alipay.json`, `plans.json`, `claim_seal.key`, `capacity.json`), has zero access to upstream LLM API keys, and never attaches to any tenant bridge.
- **Shared `billing.sqlite3` concurrency**: Both containers and the host provisioner serialize writes using SQLite WAL (`PRAGMA user_version = 2`) and `BEGIN IMMEDIATE` transactions with atomic lease fencing and `billing_request_receipts`.

### Role Credentials, File Permissions & Rotation
- All tenant control-plane files (`admin.token`, `mcp.token`, `mcp_policy.json`, `wechat_bind.token`, `bridge.token`, `billing.key`) live in `<tenants_root>/tenants/<id>/config/` (`0700` dir, `0600` regular non-symlink files) and mount read-only at `/run/personal-agent`.
- `billing.key` and `wechat_bind.token` are checked against all active role tokens, owner tokens, commercial search keys, and paired device tokens on startup and rotation.
- Rotating `wechat_bind.token` (`rotate-wechat-bind-token`) or `billing.key` (`billing rotate-key`) takes effect cleanly; `mcp.token` and `bridge.token` rotations record SHA-256 revocations in `registry.json` checked during restores and live reloads.

### Trusted Proxy Headers & Minimal External `/health`
- Configure `OPA_TRUSTED_PROXY_CIDRS` (or `PA_TRUSTED_PROXY_CIDRS`) to the reverse proxy's actual subnet/IP so `POST /api/pair` rate-limiting trusts `X-PA-Client-IP` **only** from Caddy (and strips spoofed `X-Forwarded-For`/`X-Real-IP`).
- Non-loopback external requests to tenant `GET /t/<id>/health` receive minimal `{"ok": true}` without leaking tenant metadata, model mode, or linkage state.

### Payment Callbacks, Manual Review & Browser Storage Policy
- Official Alipay callbacks (`POST /pay/alipay/notify`) verify the RSA2 signature and `app_id` before confirming a payment. They also check `seller_id` when configured. The confirmation transaction matches `out_trade_no` and the exact integer amount in fen. Browser `return_url` redirects (`/pay`) **never** settle an order.
- Manual-QR one-tap review links (`/pay/review/<token>`) return a static CSP-protected shell with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, zero `localStorage`/`sessionStorage`/`indexedDB`/`document.cookie` access, and immediate `history.replaceState` URL scrubbing.
- On `/pay`, `sessionStorage` is strictly limited to same-tab checkout recovery for `ORDER_STORAGE_KEY` (`{order_id, order_secret}` only); `mcp_token`, `wechat_bind_token`, `bind_secret`, PINs, and QR PNGs are never written to browser storage and failed storage writes abort WAP redirect cleanly.

### Scoped Provisioner, Firewall & Managed Bridges
- Run `ops/pa-tenant-provisioner.service` as the non-root operator account owning `<tenants_root>` with `docker` group membership. The unit uses `CAP_NET_ADMIN` for host firewall verification. Keep `docker.sock` out of the containers.
- Enforce the Linux `PA_TENANT_EGRESS` iptables chain unconditionally on hosts running tenants, and verify IPv6 remains disabled on every managed bridge.
- Managed bridge preservation (PA-202) inspects ownership labels, IPAM subnets, `EnableIPv6 == false`, and attached endpoints fail-closed before external reuse or safe `docker network rm <network_id>` retirement.

### Ledger Backups, Recovery Drills & Incident Response
- **Central ledger backups**: Run `tenants.py billing backup <dest>` before every upgrade and on a regular schedule. Encrypt the output off-host (it contains unencrypted upstream & Alipay keys); never mix it into per-tenant `PABAK01` archives.
- **Compromised `billing.key`**: Run `tenants.py billing rotate-key <tid> && tenants.py apply --https-env ...` (old virtual key hash is revoked immediately in `billing.sqlite3`). If abuse occurred, `billing freeze <tid>` first.
- **Compromised `wechat_bind.token`**: Run `tenants.py rotate-wechat-bind-token <tid>` (revokes active bind grants immediately without restarting the tenant container). If `legacy_mcp_bind_allowed` was enabled on a migrated v1 tenant, also run `set-legacy-mcp-bind <tid> --allow false` and `rotate-mcp-token <tid>`.
- **Compromised `mcp.token` or `bridge.token`**: Run `rotate-mcp-token <tid>` or `rotate-bridge-token <tid>` followed by `apply`, and keep `registry.json` current so backup restore drills reject pre-rotation archives.
