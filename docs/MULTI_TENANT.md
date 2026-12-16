# Multi-Tenant Deployment Guide (Physical Isolation & Optional Managed Billing)

OpenPersonalAgent includes optional **physical per-tenant isolation** so an operator can host independent personal assistants for trusted users on one HTTPS domain without sharing databases, credentials, model API keys, or host-only capabilities.

> **Important scope note:** Self-hosting OpenPersonalAgent is free. Multi-tenant hosting, managed billing, and `/pay` self-service checkout are optional operator tools deployed on your own infrastructure.

---

## 1. Prerequisites, Paths, and Public Defaults

| Setting | Default in OpenPersonalAgent | Notes |
|---|---|---|
| Owner Compose project | `open-personal-agent` | Legacy `personal-agent` owner stacks remain supported during upgrades; ambiguous dual-running stacks fail closed. |
| Owner Docker network | `open-personal-agent_default` | Override explicitly via `OPA_DOCKER_NETWORK` (must not conflict with `PA_DOCKER_NETWORK`). |
| Local backend image | `open-personal-agent:local` | Existing pinned `sha256:...` digests and explicit legacy tags remain accepted. |
| Tenant Compose project | `personal-agent-tenants` | Kept stable across upgrades so managed container/network labels remain continuous. |
| Tenant data root | Explicit `--tenants-dir` (e.g. `~/.open-personal-agent/tenants`) | Never migrate roots automatically; pass the exact same absolute `--tenants-dir` consistently across CLI, backup, and systemd units. |

Before starting:
- Linux host with Docker Engine + Docker Compose v2, `iptables`, and a configured HTTPS gateway (`python3 ops/https_setup.py configure agent.example.org`).
- Build the local image once (`docker compose build backend`, tagged `open-personal-agent:local`). Ensure `Dockerfile` includes `server/*.py`, `ops/cloud_entry.py`, `ops/qr_render.py`, and executable `ops/billing_health.sh`.

---

## 2. Split Configuration and Runtime Layout (`config_layout_version = 2`)

Every newly created (or migrated) tenant uses a **split control-plane / data-plane directory layout**:

- **`<tenants_root>/tenants/<tenant_id>/config/` (`0700`, mounted `:ro` at `/run/personal-agent`)**:
  - `admin.token`, `mcp.token`, `mcp_policy.json`, `wechat_bind.token` (all `0600`), plus optional `bridge.token` (when WeChat is enabled) and `billing.key` (when managed billing is enabled).
  - Read-only inside the tenant container so a compromised runtime process cannot tamper with its own MCP grants, role tokens, or billing key.
- **`<tenants_root>/tenants/<tenant_id>/runtime/` (`0700`, mounted `:rw` at `/data/runtime`)**:
  - `state.sqlite3` (`PRAGMA user_version = 4`, stamped with `meta.tenant_id = <tenant_id>`), `inbox-files/`, `async-downloads/`, and optional BYOK `model.json`.
  - **Contamination guard**: Both `Application` startup preflight and `ops/cloud_backup.py` fail closed if any shadow control-plane file (`admin.token`, `mcp.token`, `mcp_policy.json`, `bridge.token`, `billing.key`, `wechat_bind.token`), host-only file (`harnesses.json`, `runner.token`, `metrics.token`, `search_provider.json`), symlink, or host-only RSI table/marker (`rsi_revisions`, `rsi_synthetic_cases`, `rsi_schema_version`) appears inside the tenant directory.
- **Shared 64 MiB tenant storage quota**: Inbox blobs (`inbox-files/`) and in-progress async download temps (`async-downloads/`, 32 MiB cap) draw from a single serialized 64 MiB per-tenant budget.

---

## 3. Tenant Authentication and Default IM Boundary

- **Five distinct tenant-scoped credentials** (checked pairwise against each other, owner credentials, service tokens, paired device tokens, and revoked hashes):
  - `admin.token`: Tenant dashboard/admin API.
  - `mcp.token`: Scoped `POST /t/<id>/api/v1/mcp` and `/t/<id>/api/v1/grokbot/*` access governed by `mcp_policy.json`.
  - `bridge.token`: Loopback-only credential for the tenant's isolated `pa-wechat-tenant-<id>` sidecar (`/api/messages`, `/api/outbox*`).
  - `wechat_bind.token` (`pa-wb-...`): Dedicated credential for self-service WeChat binding/reconnecting on `/pay` (never grants MCP, chat, or admin access; rotating it requires **no** tenant container restart).
  - `billing.key` (`pa-vk-...`): Virtual API key authenticated solely against internal `pa-billing-gateway:8790` (stored only as a SHA-256 hash in `billing.sqlite3`).
- **Strict Tenant Route & IM Gateway Boundary**:
  - Host-only capabilities (`/feature`, `/moa`, `/rsi`, `/harness`, `/feedback`, `/api/downloads*`, `/api/admin/*`, `/metrics`) are blocked at Caddy (`404`) and pre-body in the tenant backend (`403`).
  - **Default multi-IM restriction**: In `tenant_mode=True`, `Application.im_gateway` is `None` and all `/api/v1/im/*` routes return `403 forbidden` before body parsing. The public tenant route serves health and API requests only. Chat is available through the authenticated API, scoped MCP/GrokBot endpoints, and the optional isolated WeChat sidecar (`pa-wechat-tenant-<id>`).
  - External non-loopback `GET /t/<id>/health` returns minimal `{"ok": true}` only; internal loopback probes keep full readiness fields.
  - `POST /t/<id>/api/pair` enforces per-client-IP rate limiting using `X-PA-Client-IP` only when the peer IP belongs to `OPA_TRUSTED_PROXY_CIDRS` / `PA_TRUSTED_PROXY_CIDRS`.

---

## 4. Firewall Gate and Capacity Admission

- **Unconditional Linux Egress Firewall**:
  - `ops/tenants.py apply` unconditionally verifies the Linux `FORWARD -> DOCKER-USER -> PA_TENANT_EGRESS` iptables chain for **all** tenant deployments (BYOK, managed billing, and zero-tenant pay-portal setups). Pass `--skip-firewall-check` only for non-Linux local development drills.
  - Apply host firewall rules once and persist across reboots:
    ```bash
    python3 ops/tenants.py firewall-rules | sudo bash
    ```
  - All newly created managed Docker bridges (`pa-tenant-net-<id>`, `pa-billing-egress`, `pa-billing-ingress`) explicitly set `enable_ipv6: false` so tenants cannot bypass IPv4 `iptables` rules via IPv6.
- **Consistent RAM Capacity Admission** (shared between `ops/tenants.py` and `/pay/api/catalog`):
  - Per active tenant backend: **384 MiB** (`DEFAULT_MEM_MB`).
  - Per active WeChat sidecar: **192 MiB**.
  - `pa-pay-portal`: **128 MiB** (`PAY_PORTAL_MEM_MB`).
  - Reserved for owner stack & OS headroom: **512 MiB** (`OWNER_RESERVE_RAM_MIB`).
  - New tenant checkouts and `apply` admissions refuse creation when available host RAM falls below the required sum (e.g., `< 896 MiB` available cannot admit a new 384 MiB tenant on top of the 512 MiB owner reserve).

---

## 5. Two-Service Billing and Payment Architecture

When managed billing and self-service `/pay` are enabled, public payment handling and internal LLM credential proxying are **physically split into two read-only containers**:

```text
Internet ──▶ Caddy (https-gateway)
                 ├── /t/<id>/*  ──▶ pa-tenant-net-<id> ──▶ pa-tenant-<id>:8765
                 │                                              │ (bridge :8790)
                 │                                              ▼
                 │                                    pa-billing-gateway (:8790)
                 │                                    • RO /run/billing-upstream/upstream.json
                 │                                    • RW /data/billing (billing.sqlite3)
                 │                                    • Networks: pa-billing-egress + managed tenant nets
                 │                                    • NEVER attached to pa-billing-ingress
                 │
                 └── /pay*      ──▶ pa-billing-ingress
                                          └──▶ pa-pay-portal (:8791)
                                               • RW /data/billing (billing.sqlite3, alipay.json, plans.json)
                                               • Networks: pa-billing-ingress + pa-billing-egress
                                               • ZERO /run/billing-upstream mount (no LLM API key!)
                                               • ZERO tenant networks
```

Key hardening guarantees:
- **Zero master-key exposure to `/pay`**: The upstream model API key lives exclusively in `<tenants_root>/billing-private/upstream.json` (`0600`), mounted read-only only into `pa-billing-gateway`.
- **Bounded concurrency & accounting**: Both servers use `BoundedThreadingHTTPServer` (fail-fast `503` with `Retry-After: 1` when saturated). `pa-billing-gateway` enforces a per-tenant in-flight request cap (`429 tenant_concurrency_limit`), a response deadline shorter than the 120s reservation TTL (checked on each socket read, including headers, chunk framing and trailers), in-flight token inclusion on `/v1/account/check` and `/v1/account/status`, and `billing_request_receipts` (`billing.sqlite3` `user_version = 2`) so late upstream completions settle once against the correct `instance_id` and record any shortfall in `unsettled_deficit_microcredits` (automatically offset on next top-up).
- **Unified managed paywall**: Frozen, expired, or exhausted accounts are blocked across HTTP write/model routes (including `POST /api/settings/model/test`), WeChat, MCP tools/resources (except read-only `get_billing_status`), GrokBot compat, outbox dispatch, Proactive Engine, and Watch Radar — while verified bound owners retain read-only `/余额` and static `/help` with zero database writes.

---

## 6. Quick Start: BYOK & Managed Billing Setup

```bash
TENANTS_DIR="$HOME/.open-personal-agent/tenants"
# Use the actual owner data root containing runtime/. Standard Compose uses ./runtime-data.
OWNER_DIR="$HOME/.open-personal-agent/state"
HTTPS_ENV="$HOME/.open-personal-agent/https/https.env"

# 1. Create a tenant (default grant: chat; use --preset assistant for memory/items/inbox)
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
  create alice --preset assistant --image open-personal-agent:local

# 2A. BYOK mode: tenant sets its own HTTPS model endpoint (never pass API keys in argv)
printf '%s' "$TENANT_API_KEY" | python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" \
  set-model alice --base-url https://api.deepseek.com/v1 --model deepseek-chat --api-key-stdin

# 2B. Or enable central managed billing (master key stored in billing-private/upstream.json, 0600)
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
  billing init --from-owner-model --currency CNY --input-price 2.0 --output-price 3.0 \
  --image open-personal-agent:local

python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
  billing enable alice --amount 10.0 --rpm 20 --daily-tokens 300000 --days 30 --note "starter"

# 3. Apply containers & Caddy live reload
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
  apply --https-env "$HTTPS_ENV"
```

Real-time billing controls (take effect immediately in `billing.sqlite3`, no tenant restart needed):

```bash
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing usage alice
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing topup alice --amount 20.0 --days 30 --note "renewal"
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing freeze alice
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing unfreeze alice
```

---

## 7. Self-Service `/pay` Plans, Manual Review, Late Payments & Mobile Alipay

Enable public checkout at `https://agent.example.org/pay` in either **official Alipay** (`alipay_prod` / `alipay_sandbox`, optional `--wap-enabled` mobile web jump with CSP `form-action` pinned to the official Alipay gateway) or **personal receive QR** (`manual_qr`) mode:

```bash
# Option A: Official Alipay Face-to-Face QR (+ optional --wap-enabled for mobile browsers)
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" pay init \
  --mode alipay_prod --public-domain agent.example.org \
  --app-id "<ALIPAY_APP_ID>" \
  --app-private-key-file "$HOME/.open-personal-agent/secrets/app_private_key.pem" \
  --alipay-public-key-file "$HOME/.open-personal-agent/secrets/alipay_public_key.pem" \
  --max-active-tenants 8

# Option B: Personal Alipay QR (operator approves via CLI or mobile WeChat review link)
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" pay init \
  --mode manual_qr --public-domain agent.example.org \
  --manual-qr-payload "https://qr.alipay.com/<your-collect-code>" \
  --manual-payee-name "Personal Assistant" --max-active-tenants 8

# Apply split pa-pay-portal + pa-billing-gateway + Caddy
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
  apply --https-env "$HTTPS_ENV"
```

Keep `pay provision-loop` running for provisioning and capacity heartbeats. Section 13 describes the systemd unit.

Use `pay set-plan` to customize the default plans.
- `trial-7d`: ¥4.90 (¥3 credit, 7 days, 150k tokens/day, 20 RPM, new tenant only)
- `starter-30d`: ¥14.90 (¥10 credit, 30 days, 300k tokens/day, 20 RPM)
- `pro-30d`: ¥29.90 (¥26 credit, 30 days, 800k tokens/day, 30 RPM)
- `topup-20`: ¥20.00 (¥20 credit, 0 days — balance-only top-up; blocked for already-expired accounts so buyers must choose a plan with validity days)

Operational guarantees:
- **Monotonic tier upgrades**: Renewing onto a higher tier (`trial-7d` → `starter-30d` → `pro-30d`) automatically raises `daily_token_limit` and `rpm_limit` without ever downgrading existing higher limits or overwriting unlimited accounts.
- **Independent manual-review window**: Checkout orders expire after 15 minutes (`order_ttl_seconds = 900`), while clicking *"I have paid"* in `manual_qr` mode opens an independent **24-hour** review window (`review_grace_seconds = 86400`).
- **Late-payment recovery**: If a manual transfer arrives after the 15-minute payment window expired, fulfill it atomically (with capacity and amount checks) via:
  ```bash
  python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" pay fulfill-late <ORDER_ID> \
    --receipt-ref <BANK_OR_ALIPAY_SERIAL> --amount-cny 14.90 --note "verified late transfer"
  ```
- **In-chat `/余额`**: Verified bound owners can send `/余额`, `/balance`, `/account`, or `/额度` anytime for a zero-cost summary showing assistant ID, balance, deficit (if any), Beijing-time expiry, daily usage (`00:00 UTC` / `08:00` Beijing reset), and a prefilled renewal link (`?tab=topup&tenant=<id>`). Frozen accounts never suggest paying to unfreeze.

---

## 8. Dedicated WeChat Reconnect Credentials & Compatibility Controls

- Every v2 tenant gets a dedicated `config/wechat_bind.token` (`pa-wb-...`) strictly separate from `mcp.token`:
  - New tenants (`legacy_mcp_bind_allowed = false`) **reject** `mcp.token` on `/pay`'s **微信绑定 / 重连** tab and accept only `wechat_bind.token` (or the new-order `order_secret` grant).
  - Migrated legacy v1 tenants default to `legacy_mcp_bind_allowed = true` for backward compatibility. Rotating a credential leaves the compatibility setting unchanged.
    ```bash
    # Rotate wechat_bind.token immediately (NO container restart required!)
    python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
      rotate-wechat-bind-token alice

    # Disable legacy mcp.token acceptance on /pay reconnect once user saves wechat_bind.token
    python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" set-legacy-mcp-bind alice --allow false
    ```
- **Pre-commit session restart**: Authenticated users can restart a stuck/expired QR session before commit (`restart=True` in the UI); once the host enters `committing`, restart/cancel returns HTTP `409 bind_committing`.
- **Identity lock**: Once a tenant's `(owner_id, bot_id)` is bound, reconnects are permanently locked to that original WeChat identity.

---

## 9. Encrypted Tenant Backup & Central Ledger Online Backup

Two distinct backup paths serve different scopes:

1. **Per-tenant encrypted backup (`ops/cloud_backup.py`, `PABAK01` AES-256-GCM)**:
   - Auto-detects v1 (`runtime/`) and v2 (split `config/` + `runtime/`), retries automatically if a credential rotates across the WAL pin, preserves `PABAK01` archive compatibility, excludes `wechat/`, `bridge.token`, `billing.key`, `wechat_bind.token`, `billing/`, and `billing-private/`, refuses overlapping live `config/` or `billing-private/` paths, restores into split `config/` + `runtime/` layout, checks active revocations, and quarantines unfinished `download_jobs` (`cancelled`) and queued deliveries (`uncertain`).
   ```bash
   python3 ops/cloud_backup.py keygen --key-file ~/tenant-backups/alice/meta/backup.key
   python3 ops/cloud_backup.py backup \
     --tenant-id alice \
     --runtime-dir "$TENANTS_DIR/tenants/alice/runtime" \
     --backup-dir ~/tenant-backups/alice/archives \
     --meta-dir ~/tenant-backups/alice/meta \
     --key-file ~/tenant-backups/alice/meta/backup.key
   ```

2. **Central billing & payment ledger online backup (`tenants.py billing backup`)**:
   - Uses SQLite's online backup API (`PRAGMA integrity_check == ok`) and snapshots `billing.sqlite3`, `alipay.json`, `plans.json`, `claim_seal.key`, `billing-private/upstream.json`, `registry.json`, and `applied.json` into a `0700`/`0600` destination directory.
   - **Sensitive material warning**: This snapshot contains unencrypted upstream and payment keys. Keep it on a private `0700` host filesystem and encrypt it (e.g., `age`/`gpg`/KMS) before copying off-host.
   ```bash
   mkdir -p -m 700 ~/billing-backups
   python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" \
     billing backup ~/billing-backups/pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ)
   ```

---

## 10. Migrating Legacy v1 Layouts & Safe Rollback

When upgrading an older v1 deployment (where control files lived inside `runtime/` and `upstream.json` lived inside `billing/`):

- `apply` validates preflight checks (firewall, admission, role-aware health probe, Compose model, Caddyfile) **before** mutating any legacy file on disk.
- You can also migrate or roll back an individual tenant's layout explicitly:
  ```bash
  python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" migrate-config alice
  python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" migrate-config alice --rollback
  ```
- If an apply is interrupted mid-unlink, re-running `apply` resumes cleanly from `in_progress_generation` without losing tokens or SQLite state.
- If layout rollback stops during cleanup, rerun `migrate-config alice --rollback` before rotating credentials. Cleanup removes only verified duplicates. Run `apply` to activate the selected layout.

---

## 11. Independent Image Upgrades & Rollback

Gateway, payment portal, and individual tenants pin immutable `sha256:` image digests independently:

```bash
# Take a central ledger snapshot first
mkdir -p -m 700 ~/billing-backups
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing backup ~/billing-backups/pre-rollout

# A gateway upgrade pins a legacy portal to its current image before changing the gateway.
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing upgrade --image open-personal-agent:local
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" pay upgrade --image open-personal-agent:local
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" upgrade alice --image open-personal-agent:local

# Apply cleanly (unchanged containers keep their container IDs!)
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" \
  apply --https-env "$HTTPS_ENV"

# Run the rollback command for each component you want to revert, then apply once.
# For a tenant image that predates split config, first roll back its layout as in section 10.
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" upgrade alice --rollback
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" pay upgrade --rollback
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" billing upgrade --rollback
python3 ops/tenants.py --tenants-dir "$TENANTS_DIR" --owner-state-dir "$OWNER_DIR" apply --https-env "$HTTPS_ENV"
```

---

## 12. PA-202 Non-Destructive Bridge Verification & Preservation

Docker Compose v2 hashes network configuration into `com.docker.compose.config-hash`. On live hosts with pre-existing bridges (`pa-billing-egress`, `pa-billing-ingress`, `pa-tenant-net-<id>`), adding `enable_ipv6: false` to a managed Compose network block can trigger destructive `docker network rm` while active containers are attached.

To preserve live bridges with zero downtime while failing closed on unsafe drift:
- Before rendering `compose.tenants.yaml`, `ops/tenants.py` inspects each target bridge via `docker network inspect`.
- Existing bridges that pass strict verification (`Driver == bridge`, `EnableIPv4 == true`, `EnableIPv6 == false`, `Internal == false`, exact expected IPv4 subnet/labels/project/logical-key, and no foreign endpoints) are attached as `external: true`, preserving their exact Docker network IDs and keeping `config_digest` / `generation` stable across unchanged applies.
- Brand-new bridges are created as managed Compose networks with explicit `enable_ipv6: false` and verified **before** Caddy or WeChat sidecars attach.
- Any ownership mismatch, IPv6-enabled drift, unexpected endpoint, or Docker inspect failure aborts fail-closed before touching live containers or legacy files.

---

## 13. Targeted WeChat Sidecar Apply & Fast Provisioning Cadence

- **Targeted sidecar apply**: Self-service WeChat reconnects call `apply_single_tenant_wechat`, which validates only the target tenant's bridge and sidecar, preserves its verified Docker bridge as `external: true`, verifies loopback bridge authentication, and leaves peer tenants, Caddy, `pa-pay-portal`, and `pa-billing-gateway` completely untouched.
- **Fast/slow provisioner daemon (`ops/pa-tenant-provisioner.service`)**:
  - Runs `python3 -I ops/tenants.py ... pay provision-loop --interval 2` under a dedicated non-root user with `docker` group access and `CAP_NET_ADMIN` for firewall verification. Set the unit’s owner and HTTPS paths to match your installation.
  - Fast ticks (every 2 seconds) claim pending orders, WeChat bind sessions, and manual-review notifications; slow ticks sync RAM capacity and tenant auth hashes on a relaxed cadence.
  - When the verified `pa-billing-gateway` container is running with matching pinned image, mounts, networks, and command, `_run_billing_cli` reuses `docker exec -i <CID>` instead of spawning ephemeral `docker run` containers (~50ms latency), while refusing blind write replays on uncertain exec timeouts.

---

## 14. Operational Troubleshooting

| Symptom | Root cause & resolution |
|---|---|
| `apply` fails with role-probe incompatibility (`分角色模式`) | The pinned `billing` or `portal` image predates `/app/ops/billing_health.sh --supports-role`. Rebuild `open-personal-agent:local`, run `billing upgrade` and `pay upgrade`, then re-run `apply`. |
| `apply` fails with bridge isolation / `隔离配置` or `Docker inspect` error | An existing managed bridge drifted (`EnableIPv6=true`, `Internal=true`, foreign container attached, or wrong Compose project label). Inspect with `docker network inspect <net>`, detach unauthorized containers, or recreate the affected stopped bridge cleanly—never bypass verification. |
| `apply` fails with firewall error (`防火墙`) | `PA_TENANT_EGRESS` chain is missing or incomplete on Linux. Re-apply `python3 ops/tenants.py firewall-rules \| sudo bash` and verify `iptables -S PA_TENANT_EGRESS` permits bridged ports `8765` and `8790` (never `8791`). |
| Tenant replies show `计费网关暂不可用` (`503`) | Check `docker ps` and `docker logs pa-billing-gateway`, verify `billing-private/upstream.json` permissions (`0600`) and valid upstream credentials, and test `docker exec pa-billing-gateway /app/ops/billing_health.sh --role billing`. |
| Expired user cannot buy `topup-20` (`renewal_required`) | Expected guard: balance-only top-ups do not extend validity. User must choose a plan with `extend_days > 0` (e.g., `starter-30d` or `pro-30d`). |
| Frozen user paid but stays blocked | Expected guard: administrator `billing freeze` is never overridden by self-service payments. Inspect reason and run `tenants.py billing unfreeze <tid>` if appropriate. |
| Provisioner permission denied on tenant files | Ensure `pa-tenant-provisioner.service` runs under the same Unix owner as `<tenants_root>` (`User=<operator>`). Never run ad-hoc root writes without preserving `SUDO_UID`/`SUDO_GID` ownership. |
