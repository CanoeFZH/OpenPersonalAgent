"""Zero-dependency Python SDK for building OpenPersonalAgent IM connectors."""
from .base import IMConnector
from .client import IMGatewayError, OpenPersonalAgentClient, resolve_admin_token
from .types import (
    AgentReply,
    ConnectorInfo,
    InboundAttachment,
    InboundMessage,
    OutboxMessage,
    verify_webhook_signature,
)

__all__ = [
    'AgentReply',
    'ConnectorInfo',
    'IMConnector',
    'IMGatewayError',
    'InboundAttachment',
    'InboundMessage',
    'OpenPersonalAgentClient',
    'OutboxMessage',
    'resolve_admin_token',
    'verify_webhook_signature',
]
