# Contributing to OpenPersonalAgent

Thank you for contributing to **OpenPersonalAgent**! We welcome new IM connectors, multimodal codec improvements, documentation, and bug fixes.

## Adding a New IM Connector

All IM platforms connect to the shared Personal Agent core through the universal **`/api/v1/im/*`** Gateway API (documented in [docs/IM_CONNECTOR_SPEC.md](docs/IM_CONNECTOR_SPEC.md)).

### Recommended Layout

```
connectors/
  <platform>/
    __init__.py
    connector.py   # Subclass connectors.sdk.IMConnector (or wrap OpenPersonalAgentClient)
    __main__.py    # Runnable via `python3 -m connectors.<platform>`
```

### Design & Security Rules

1. **Zero core coupling**: Connectors must only call `/api/v1/im/*` (via `connectors.sdk.OpenPersonalAgentClient`) — never import `server.store` directly or mutate `state.sqlite3`.
2. **Single-owner isolation**: Pass each platform's stable direct-message user/chat ID as `sender_id`. Never forward group chats as `direct_message=True`, and never bypass server-side single-owner binding.
3. **Idempotent delivery**: Use a stable platform message ID as `message_id`. Revalidate outbox items (`GET /api/v1/im/outbox/:id`) right before delivering proactive reminders, and call `POST /api/v1/im/outbox/:id/ack` once sent or failed.
4. **No secrets or personal data in commits**: Read tokens from environment variables or `0600` files outside the repository. Never commit `.env`, `runtime/`, `*.sqlite3`, or `*.token`.
5. **Prefer stdlib-first dependencies**: Keep connectors lightweight so they run cleanly in constrained self-hosted environments.

## Running Tests Locally

```bash
python3 -m unittest discover -s tests -t . -p "test_*.py" -v
python3 -m unittest discover -s server -t . -p "test_*.py"
python3 -m unittest discover -s bridge/tests -t . -p "test_*.py"
```

All tests must run 100% offline with zero external network calls or real API keys.
