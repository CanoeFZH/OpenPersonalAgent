# Multi-Tenant Deployment Guide (Physical Isolation)

OpenPersonalAgent supports **physical per-tenant isolation** so an operator can host independent personal assistants for trusted friends or family on one HTTPS domain without sharing databases, credentials, model API keys, or host capabilities.

## Isolation Architecture

- **One container + one SQLite database + one runtime directory + one Docker bridge network per tenant**:
  - Data directory: `<tenants_root>/tenants/<tenant_id>/runtime` (default `~/.open-personal-agent/tenants`, strictly outside the repo and disjoint from the owner's state directory).
  - Database binding: every tenant database is stamped with `meta.tenant_id = <tenant_id>` (schema `user_version = 4`). Strict read-only preflight checks run **before** `chmod`, token creation, WAL writes, or HTTP listeners — preventing owner/tenant or cross-tenant mount swaps.
  - Hardened container: `pa-tenant-<tenant_id>` runs as a non-root UID/GID with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, bounded RAM/CPU/PIDs/tmpfs/logs, zero published ports, `--metrics-port 0`, and dedicated bridge `pa-tenant-net-<tenant_id>` (`172.30.<n>.0/24`).
- **Path-prefix routing on a single domain (`https://<domain>/t/<tenant_id>/...`)**:
  - The owner's single-tenant routes (`https://<domain>/health`, `https://<domain>/api/*`) and existing `ops/Caddyfile` remain untouched.
  - `render` writes previews under `<tenants_root>/rendered`. `apply` validates the candidate and publishes `<tenants_root>/generated/Caddyfile` to the gateway's read-only directory mount at `/etc/caddy/generated`. After the initial gateway handover, routine tenant changes use the gateway's Unix admin socket for live reloads.
  - Pre-normalization raw-URI guards reject `//`, `\`, `%2f`, `%5c`, `%2e`, `%00`, `;`, and dot segments before tenant or owner dispatch, and a terminal `/t(?:/|\?|$)` catch-all prevents bare, unknown, or suspended tenant paths from ever reaching the owner backend.
- **Strict Tenant Boundary**:
  - Host-only capabilities (`/feature`, `/moa`, `/harness`, `/feedback`, WeChat/IM gateway, remote metrics) are disabled in tenant mode both at Caddy (404) and pre-body in the tenant backend (403).
  - Tenants bring their own model provider URL and API key (HTTPS public egress only, with pinned DNS/TLS validation and zero redirects; changing `base_url` requires re-supplying the API key).
  - `ops/tenants.py`, `ops/https_setup.py`, `ops/compose.https.yaml`, `server/tenant_boundary.py`, and `tests/test_multi_tenant.py` are protected from automated `/feature` edits in `ops/feature_guard.py`.

## Quick Start

1. **Ensure the base HTTPS gateway is configured** (if not already done):

   ```bash
   python3 ops/https_setup.py configure agent.example.com
   ```

2. **Create an isolated tenant** (default MCP grant is `chat`; use `--preset assistant` or explicit `--grants` as needed):

   ```bash
   python3 ops/tenants.py \
     --owner-state-dir ~/personal-agent-state \
     create alice \
     --preset assistant \
     --image open-personal-agent:local
   ```

   On Linux, `sudo` can supply the invoking account's positive `SUDO_UID` and `SUDO_GID` as the container identity. For a direct root login, pass `--uid` and `--gid` after the tenant ID. Both values must be positive. The control root and registry belong to the operator, while the bind-mounted `runtime` directory belongs to the configured container identity and has mode `0700`. When switching between shell accounts, pass the same absolute `--tenants-dir` before the subcommand.

3. **Apply tenant containers and reload Caddy**:

   ```bash
   python3 ops/tenants.py apply --https-env ~/.open-personal-agent/https/https.env
   ```

4. **Configure the tenant's own model API key** (never pass API keys in CLI arguments; use `--api-key-stdin` or a `0600` file, or let the tenant pair a device and call `POST /t/alice/api/settings/model`):

   ```bash
   # Option A: Operator sets model via stdin
   printf '%s' "$TENANT_API_KEY" | python3 ops/tenants.py set-model alice \
     --base-url https://api.deepseek.com/v1 \
     --model deepseek-chat \
     --api-key-stdin

   # Option B: Self-service pairing code (10 min TTL, max 5 attempts)
   python3 ops/tenants.py pair alice
   ```

   For a stopped container, `pair alice --offline` runs the local backend with the tenant's registered UID and GID. This requires that account to be able to traverse the host runtime path and read the backend code. For a root-private control tree, start the container with `apply` and use `pair alice`.

5. **Tenant endpoints**:
   - Health: `GET https://<domain>/t/alice/health`
   - MCP (Streamable HTTP 2025-03-26): `POST https://<domain>/t/alice/api/v1/mcp` (`Authorization: Bearer <mcp.token>`)
   - GrokBot / OpenAI-compatible:
     - `GET https://<domain>/t/alice/api/v1/grokbot/models`
     - `POST https://<domain>/t/alice/api/v1/grokbot/chat/completions`

## Day-2 Operations

- **Inspect tenants**: `python3 ops/tenants.py list`
- **Adjust MCP grants**: `python3 ops/tenants.py set-policy alice --grants chat,memory:read,items:read`
- **Rotate MCP token** (revokes old token hash and live-verifies old rejected / new accepted):
  `python3 ops/tenants.py --owner-state-dir ~/personal-agent-state rotate-mcp-token alice`
- **Suspend / resume** (retains all data):
  `python3 ops/tenants.py suspend alice && python3 ops/tenants.py apply --https-env ...`
- **Delete & explicit purge**:
  `python3 ops/tenants.py delete alice && python3 ops/tenants.py apply --https-env ...`
  `python3 ops/tenants.py purge alice --confirm-purge alice`
- **Host-side egress firewall (Linux Docker host)**:
  `python3 ops/tenants.py firewall-rules | sudo bash`
- **Per-tenant encrypted backup & restore**:

  ```bash
  python3 ops/cloud_backup.py keygen --key-file ~/tenant-backups/alice/meta/backup.key
  python3 ops/cloud_backup.py backup \
    --tenant-id alice \
    --runtime-dir ~/.open-personal-agent/tenants/tenants/alice/runtime \
    --backup-dir ~/tenant-backups/alice/archives \
    --meta-dir ~/tenant-backups/alice/meta \
    --key-file ~/tenant-backups/alice/meta/backup.key

  python3 ops/cloud_backup.py restore-drill \
    --archive "$ARCHIVE" --key-file ~/tenant-backups/alice/meta/backup.key \
    --tenant-id alice --tenant-registry ~/.open-personal-agent/tenants/registry.json
  ```

  Each archive directory and metadata directory belongs to one tenant. Start a new tenant backup history in fresh directories when the old directories predate this binding. Existing archives can still be restored. For an off-host drill or restore, supply the tenant ID and a current trusted copy of the registry with `--tenant-registry` so the restore checks token revocations. The same options apply to `restore`, which also requires a fresh `--destination`. Tenant backups exclude `<tenant>/wechat/` and `bridge.token`, refuse writing into sibling `wechat/` or central `billing/` directories, and quarantine pre-restore queued/in-flight deliveries to `uncertain`.

## Per-Tenant WeChat Sidecar (Optional Scan-to-Chat)

Each isolated tenant can optionally run its own physically isolated WeChat sidecar (`pa-wechat-tenant-<id>`) sharing ONLY its own backend container's loopback network namespace and authenticating via a dedicated narrow-scope `bridge.token`:

```bash
# Generate a 0600 QR PNG (plus terminal QR), wait for scan confirmation, and apply:
python3 ops/tenants.py wechat-login alice --qr-png /tmp/alice_qr.png --wait --apply --https-env ~/.open-personal-agent/https/https.env

# Rotate bridge token or disable WeChat cleanly:
python3 ops/tenants.py rotate-bridge-token alice && python3 ops/tenants.py apply --https-env ...
python3 ops/tenants.py disable-wechat alice && python3 ops/tenants.py apply --https-env ...
```

## Managed Billing & Quota Gateway (Optional)

By default, each tenant brings its own model API key (`byok` mode). If you want tenants to share your upstream LLM account with prepaid balance/quota enforcement across GrokBot, MCP, and WeChat, enable the internal `pa-billing-gateway` container:

- The operator's master API key lives ONLY in `<tenants_root>/billing/upstream.json` (`0600`) and is NEVER mounted into any tenant container.
- Each managed tenant receives a revocable per-tenant virtual key (`/run/personal-agent/billing.key`, stored only as a SHA-256 hash in `billing.sqlite3`).
- `pa-billing-gateway` attaches to its own `pa-billing-egress` network plus each managed tenant's isolated bridge (`pa-tenant-net-<id>`), preserving full L2/L3 isolation between tenants and the owner stack.
- Apply updated host firewall rules (`ops/tenants.py firewall-rules`) so bridged tenant -> `pa-billing-gateway:8790` traffic is permitted on each tenant bridge.

```bash
# 1. Initialize central billing upstream (reuse owner's model.json or supply --base-url/--model/--api-key-stdin)
python3 ops/tenants.py --owner-state-dir ~/.open-personal-agent/state \
  billing init --from-owner-model --currency CNY --input-price 2.0 --output-price 3.0 --image open-personal-agent:local

# 2. Switch a tenant to managed billing with starter balance & rate/daily limits, then apply
python3 ops/tenants.py --owner-state-dir ~/.open-personal-agent/state \
  billing enable alice --amount 5.0 --rpm 20 --daily-tokens 200000 --note "starter credits"
python3 ops/tenants.py apply --https-env ~/.open-personal-agent/https/https.env

# 3. Real-time billing operations (NO container restart required!)
python3 ops/tenants.py billing usage alice
python3 ops/tenants.py billing topup alice --amount 20.0 --days 30 --note "topup"
python3 ops/tenants.py billing freeze alice
python3 ops/tenants.py billing unfreeze alice
```

## Self-Service Alipay Checkout & Auto-Provisioning (Optional)

On top of the managed billing gateway, you can expose a hardened public checkout & recharge page at `https://<PA_PUBLIC_DOMAIN>/pay` supporting **both**:
1. **Official Alipay Open Platform Face-to-Face QR** (`alipay_prod` / `alipay_sandbox`) with RSA2 signing, raw-node sync response verification, `POST /pay/alipay/notify` async callback, and coalesced active `alipay.trade.query` fallback.
2. **Personal Alipay Receive QR** (`manual_qr`) displaying your configured receive QR + order memo, approved by the operator via `tenants.py pay approve <order_id> --receipt-ref <ref> --amount-cny <yuan>`.

Security & isolation invariants:
- `pa-billing-gateway` binds port `8790` (tenant `/v1/*` billing API ONLY) and port `8791` (public `/pay/*` portal ONLY, bound exclusively to the dedicated `pa-billing-ingress` static IP `172.29.250.10`, zero published host ports).
- Caddy connects to `pa-billing-ingress` (`pa-billing-pay:8791`), strips spoofed `X-Forwarded-For` / `X-Real-IP`, sets single `X-PA-Client-IP {remote_host}`, and NEVER attaches to `pa-billing-egress`.
- `pa-billing-gateway` NEVER receives `docker.sock` or root privileges. Paid new-tenant orders are provisioned asynchronously by the host-side `ops/pa-tenant-provisioner.service` daemon with monotonic leases, `provisioning` staging, and one-time AES-256-GCM sealed `mcp.token` delivery (atomically wiped on first claim, expiry, rotation, suspension, or deletion).
- Existing-tenant recharges credit `billing.sqlite3` atomically in a single transaction with zero worker/restart latency; `alipay.json`, `plans.json`, `claim_seal.key`, `capacity.json`, and `billing.sqlite3*` are strictly excluded from owner and tenant backups.

```bash
# Option A: Enable official Alipay Face-to-Face QR (production or sandbox)
python3 ops/tenants.py pay init --mode alipay_prod --public-domain assistant.openagent.org \
  --app-id <ALIPAY_APP_ID> \
  --app-private-key-file ~/.open-personal-agent/secrets/app_private_key.pem \
  --alipay-public-key-file ~/.open-personal-agent/secrets/alipay_public_key.pem \
  --max-active-tenants 8

# Option B: Enable Personal Alipay QR fallback mode (operator approves verified transfers)
python3 ops/tenants.py pay init --mode manual_qr --public-domain assistant.openagent.org \
  --manual-qr-payload "https://qr.alipay.com/<your-collect-code>" \
  --manual-payee-name "Personal Assistant" --max-active-tenants 8

# Customize multi-tier plans (display price decoupled from granted model credit)
# Defaults: trial-7d (¥4.90 / ¥3 credit / 7d, new_tenant only),
# starter-30d (¥14.90 / ¥10 credit / 30d), pro-30d (¥29.90 / ¥26 credit / 30d),
# topup-20 (¥20.00 / ¥20 credit / 0d, topup only).
python3 ops/tenants.py pay set-plan starter-30d --name "Standard (30 days)" --price-cny 14.90 \
  --credit-amount 10.00 --extend-days 30 --daily-tokens 300000 --rpm 20 --grants-preset assistant

# Apply Caddy + billing-gateway dual-port ingress (works even from 0 tenants!)
python3 ops/tenants.py apply --https-env ~/.open-personal-agent/https/https.env

# Operator order inspection, manual_qr approval & reconciliation
python3 ops/tenants.py pay orders
python3 ops/tenants.py pay approve <ORDER_ID> --receipt-ref <TRANSFER_REF> --amount-cny 14.90 --note "verified"
python3 ops/tenants.py pay reconcile
```

### Personal QR (`manual_qr`) WeChat One-Tap Review Workflow

When `manual_qr` mode is active and the owner's personal WeChat is linked on the host backend:

1. **Buyer trigger**: After scanning and paying, the buyer taps **「我已完成付款，通知管理员核款」** on `/pay` (`POST /pay/api/orders/<order_id>/notify-paid` with `X-Order-Secret` and optional 80-char single-line note). Opening the QR, polling, and official Alipay modes never trigger owner alerts.
2. **Host dispatch (zero cross-container trust break)**: `pa-tenant-provisioner.service` (`provision-loop`) claims due review requests with expiring leases, validates the canonical HTTPS domain, and sends a fixed-template WeChat notification (containing **zero untrusted buyer text/URLs** and **exactly one** `https://<domain>/pay/review/rv...` link) through the verified owner backend container's genuine loopback `POST /api/admin/system-notifications` endpoint. `/api/admin/*` is blocked at both static and generated Caddy ingress and rejected for non-loopback, tenant, or non-admin callers.
3. **One-tap mobile confirmation (`/pay/review/<token>`)**: `GET /pay/review/<token>` returns a static CSP-protected HTML shell (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, zero order data in HTML). JS immediately scrubs the URL path via `history.replaceState` before read-only `POST /pay/api/review/inspect`.
   - **Receipt policy**: Entering the real Alipay serial preserves cross-order duplicate-serial protection; leaving it blank for one-tap approval records a synthetic `wx-one-tap-<order_id>` reference tagged `[wx-one-tap]` in `operator_note` (recommended to enter the real serial whenever multiple equal-price orders are pending).
   - **Single-use & atomic**: Approving or cancelling runs in a single `BEGIN IMMEDIATE` transaction (post-lock clock, exact `order_id` and integer fen check before any receipt write). CLI approval/cancellation or order expiry immediately closes the review link.
4. **Coordinated rollout**: Upgrade the owner backend (`ops/cloud_update.py publish`), rebuild/pin `pa-billing-gateway` via `tenants.py billing init --image personal-agent:local` + `tenants.py apply`, and restart `pa-tenant-provisioner.service` so the host daemon runs the updated dispatcher.

## Self-Service Web WeChat QR Binding

Managed-billing tenants on all plans (`starter`, `pro`, and existing managed tenants without prior orders) can generate a WeChat login QR code directly on `https://<domain>/pay` and connect their isolated `pa-wechat-tenant-<id>` sidecar without operator SSH commands:

1. **Two `/pay` entry points**:
   - **New-order completion screen (`#orderView`)**: Completed `new_tenant` orders show a **「扫码绑定微信（可选）」** card both **before** and **after** claiming the one-time `mcp.token` (neither action consumes the other; order bind grant expires at the fixed `activation_expires_at` deadline and is immediately revoked on token rotation, suspension, admin WeChat disable, freeze, or deletion). Top-up orders cannot bind WeChat via `order_secret`.
   - **Existing-tenant tab (`「微信绑定 / 重连」`)**: Any active managed-billing tenant can authenticate with `tenant_id` + `X-Tenant-Token` (`mcp.token`) independently of new-tenant slot availability (works even when `available_slots == 0`).
   - **Authorization disclosure**: Because `mcp.token` is shared with external MCP/GrokBot clients, anyone holding a tenant's `mcp.token` can initiate first-time WeChat binding or same-identity reconnect for that tenant. Once a tenant's `(owner_id, bot_id)` is registered, reconnects are strictly locked to the original WeChat identity (even before the first message sets `wechat_sender`) and cannot replace it with a different account. Rotate `mcp.token` (`rotate-mcp-token`) or disable self-serve binding (`disable-wechat <tid>`) to revoke access immediately.
2. **Protocol, PIN secrecy & safe reconnect**:
   - Host `provision_loop` dispatches up to 2 concurrent background bind workers so 35s long-polls and 240s scan waits never starve capacity heartbeats, order provisioning, or manual-QR review alerts.
   - Verification PINs (when requested via `need_verifycode`) are sealed with AES-256-GCM + domain-separated AAD (`purpose=wechat_bind_pin`), wiped on single delivery, and passed to the ephemeral helper container **only via private stdin (`--pin-stdin`)** — never on Docker argv, container env, logs, or public errors. Uncertain PIN delivery polls never auto-resend the same PIN.
   - Before writing `wechat/state.json` on reconnect, the host stops only the verified target tenant's old sidecar, acquires `wechat/bridge.lock`, re-reads the latest `cursor`/`contexts`/`inbox`/`outbox` (including `uncertain` deliveries), and merges only the validated `account` fields.
3. **Uncancellable `committing` boundary & crash recovery**:
   - After verifying the scanned identity under `tenants_lock`, the worker writes `.wechat-commit-intent.json` and asks the ledger to enter `committing`. Cancellation returns HTTP 409 once the ledger accepts the transition. If a reply is lost, the host retains the intent and reconciles the installed credential fingerprint, applied revision and ledger receipt. The browser reports completion after the isolated sidecar and its loopback authentication have been verified. Send a first message to check delivery through WeChat.
4. **Admin disable & pinned-image upgrade compatibility**:
   - `tenants.py disable-wechat <tid>` sets `wechat_disabled_by_admin=true` and revokes active bind sessions/grants (pass `--allow-self-serve` to turn off the sidecar while still allowing the tenant to rebind via `/pay`).
   - Before displaying any QR code, the host probes the tenant's running container for the `--pin-stdin` & `VALID_LOGIN_STATUSES` bridge contract. Tenants pinned to older images receive a clear compatibility error until the operator runs `tenants.py upgrade <tid> --image personal-agent:local && tenants.py apply`.
   - After an MCP rotation with `--no-restart`, self-service authentication resumes when the host verifies the new token against the running backend. The provisioner needs access to the tenant's private runtime and staging directories. On installations using separate Unix UIDs, verify that access under the provisioner's service identity. A token read failure excludes that tenant from the authentication snapshot while the heartbeat continues.
