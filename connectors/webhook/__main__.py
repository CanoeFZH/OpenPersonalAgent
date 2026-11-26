"""CLI entry point: python3 -m connectors.webhook --backend http://127.0.0.1:8765 --state-dir ./runtime"""
from __future__ import annotations

import argparse
import os

from connectors.sdk import OpenPersonalAgentClient
from .server import build_webhook_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='OpenPersonalAgent Universal HTTP Webhook Connector')
    parser.add_argument('--backend', default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'))
    parser.add_argument('--state-dir', default=os.environ.get('OPA_STATE_DIR', './runtime'))
    parser.add_argument('--connector-id', default=os.environ.get('OPA_CONNECTOR_ID', 'webhook'))
    parser.add_argument('--platform', default=os.environ.get('OPA_CONNECTOR_PLATFORM', 'webhook'))
    parser.add_argument('--display-name', default=os.environ.get('OPA_CONNECTOR_NAME', 'Universal Webhook'))
    parser.add_argument('--host', default=os.environ.get('WEBHOOK_HOST', '127.0.0.1'))
    parser.add_argument('--port', type=int, default=int(os.environ.get('WEBHOOK_PORT', '8780')))
    parser.add_argument('--inbound-secret', default=os.environ.get('WEBHOOK_INBOUND_SECRET', ''))
    parser.add_argument('--outbox-secret', default=os.environ.get('WEBHOOK_OUTBOX_SECRET', ''))
    parser.add_argument('--advertise-outbox-url', default=os.environ.get('WEBHOOK_OUTBOX_URL', ''))
    parser.add_argument('--reply-url', default=os.environ.get('WEBHOOK_REPLY_URL', ''))
    args = parser.parse_args(argv)

    client = OpenPersonalAgentClient(args.backend, state_dir=args.state_dir)
    srv = build_webhook_server(
        args.host,
        args.port,
        client,
        connector_id=args.connector_id,
        platform=args.platform,
        display_name=args.display_name,
        inbound_secret=args.inbound_secret,
        outbox_secret=args.outbox_secret,
        reply_url=args.reply_url,
    )
    srv.register_self(advertise_outbox_url=args.advertise_outbox_url)
    print(
        f'[{args.connector_id}] webhook connector listening on http://{args.host}:{args.port}/webhook -> {args.backend}',
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
