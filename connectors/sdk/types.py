"""Typed data models and webhook signature helpers for OpenPersonalAgent connectors."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
from typing import Any


@dataclass(frozen=True)
class InboundAttachment:
    """Reference to an uploaded or pre-extracted media/file attachment."""
    request_id: str
    seq: int = 0
    kind: str = 'image'
    filename: str = ''


@dataclass(frozen=True)
class InboundMessage:
    """Normalized inbound IM message sent to POST /api/v1/im/messages."""
    connector_id: str
    sender_id: str
    message_id: str
    text: str
    platform: str = ''
    modality: str = 'text'
    direct_message: bool = True
    quoted_assistant: bool = False
    pending_file_import: bool = False
    received_at: str = ''
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            'connector_id': self.connector_id,
            'platform': self.platform or self.connector_id,
            'sender_id': self.sender_id,
            'message_id': self.message_id,
            'text': self.text,
            'modality': self.modality,
            'direct_message': self.direct_message,
        }
        if self.quoted_assistant:
            payload['quoted_assistant'] = True
        if self.pending_file_import:
            payload['pending_file_import'] = True
        if self.received_at:
            payload['received_at'] = self.received_at
        if self.metadata:
            payload['metadata'] = dict(self.metadata)
        return payload


@dataclass(frozen=True)
class AgentReply:
    """Normalized response returned by /api/v1/im/messages or /api/v1/im/image-turn."""
    reply: str
    mode: str
    connector_id: str
    replayed: bool = False
    items: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    moa_job_id: str = ''
    moa_engine: str = ''

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, default_connector: str = '') -> 'AgentReply':
        return cls(
            reply=str(data.get('reply') or ''),
            mode=str(data.get('mode') or 'demo'),
            connector_id=str(data.get('connector_id') or default_connector),
            replayed=bool(data.get('replayed')),
            items=list(data.get('items') or []),
            raw=dict(data),
            moa_job_id=str(data.get('moa_job_id') or ''),
            moa_engine=str(data.get('moa_engine') or ''),
        )


@dataclass(frozen=True)
class OutboxMessage:
    """Pending proactive message (reminder, routine, MOA/feature notification, proactive, or Watch alert)."""
    id: str
    kind: str
    connector_id: str
    platform: str
    recipient_id: str
    text: str
    scheduled_for: str
    authorized: bool = True
    attempt_id: str = ''
    proactive_kind: str = ''
    action_id: str = ''
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> 'OutboxMessage':
        return cls(
            id=str(data.get('id') or ''),
            kind=str(data.get('kind') or 'notification'),
            connector_id=str(data.get('connector_id') or ''),
            platform=str(data.get('platform') or ''),
            recipient_id=str(data.get('recipient_id') or ''),
            text=str(data.get('text') or ''),
            scheduled_for=str(data.get('scheduled_for') or ''),
            authorized=bool(data.get('authorized', True)),
            attempt_id=str(data.get('attempt_id') or ''),
            proactive_kind=str(data.get('proactive_kind') or ''),
            action_id=str(data.get('action_id') or ''),
            raw=dict(data),
        )


@dataclass(frozen=True)
class ConnectorInfo:
    """Public registration and binding state of a connector."""
    connector_id: str
    platform: str
    display_name: str
    capabilities: list[str]
    linked: bool
    primary: bool
    has_webhook: bool = False
    sender_hash: str = ''
    last_seen_at: str = ''
    last_message_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> 'ConnectorInfo':
        return cls(
            connector_id=str(data.get('connector_id') or ''),
            platform=str(data.get('platform') or ''),
            display_name=str(data.get('display_name') or ''),
            capabilities=list(data.get('capabilities') or []),
            linked=bool(data.get('linked')),
            primary=bool(data.get('primary')),
            has_webhook=bool(data.get('has_webhook')),
            sender_hash=str(data.get('sender_hash') or ''),
            last_seen_at=str(data.get('last_seen_at') or ''),
            last_message_at=data.get('last_message_at'),
            metadata=dict(data.get('metadata') or {}),
        )


def verify_webhook_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    """Verify `X-OPA-Signature: sha256=<hex>` header in constant time."""
    if not secret or not isinstance(signature_header, str):
        return False
    prefix = 'sha256='
    if not signature_header.startswith(prefix):
        return False
    expected = prefix + hmac.new(secret.encode('utf-8'), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())
