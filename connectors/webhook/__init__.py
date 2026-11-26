"""Universal HTTP Webhook connector for OpenPersonalAgent (Slack, Discord, Feishu, DingTalk, custom)."""
from .server import WebhookBridgeServer, build_webhook_server

__all__ = ['WebhookBridgeServer', 'build_webhook_server']
