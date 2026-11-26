"""Channel-agnostic IM Connectors and Python SDK for OpenPersonalAgent.

Every connector talks to the core Personal Agent backend exclusively through
the universal `/api/v1/im/*` IM Gateway API:

- `connectors.sdk`      — Zero-dependency Python client, types, and `IMConnector` base class
- `connectors.wechat`   — Full production WeChat showcase (voice/image/video/file/outbox)
- `connectors.telegram` — Stdlib-only Telegram Bot API long-polling connector
- `connectors.webhook`  — Universal HTTP Webhook connector (Slack/Discord/Feishu/DingTalk/custom)
- `connectors.cli`      — Interactive terminal IM connector for instant local testing
"""
