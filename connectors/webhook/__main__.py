"""CLI entry point: python3 -m connectors.webhook --backend http://127.0.0.1:8765 --state-dir ./runtime"""
from __future__ import annotations

import argparse
import os
import threading

from connectors.sdk import IMGatewayError, OpenPersonalAgentClient
from .server import build_webhook_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='OpenPersonalAgent Universal HTTP Webhook Connector')
    parser.add_argument('--backend', default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'))
    parser.add_argument('--state-dir', default=os.environ.get('OPA_STATE_DIR', './runtime'))
    parser.add_argument('--token-file', help='Path to the backend admin token (env: OPA_ADMIN_TOKEN_FILE)')
    parser.add_argument('--connector-id', default=os.environ.get('OPA_CONNECTOR_ID', 'webhook'))
    parser.add_argument('--platform', default=os.environ.get('OPA_CONNECTOR_PLATFORM', 'webhook'))
    parser.add_argument('--display-name', default=os.environ.get('OPA_CONNECTOR_NAME', 'Universal Webhook'))
    parser.add_argument('--host', default=os.environ.get('WEBHOOK_HOST', '127.0.0.1'))
    parser.add_argument('--port', type=int, default=int(os.environ.get('WEBHOOK_PORT', '8780')))
    parser.add_argument('--inbound-secret', default=os.environ.get('WEBHOOK_INBOUND_SECRET', ''))
    parser.add_argument('--outbox-secret', default=os.environ.get('WEBHOOK_OUTBOX_SECRET', ''))
    parser.add_argument('--advertise-outbox-url', default=os.environ.get('WEBHOOK_OUTBOX_URL', ''))
    parser.add_argument('--reply-url', default=os.environ.get('WEBHOOK_REPLY_URL', ''))
    parser.add_argument(
        '--outbox-poll-interval',
        type=float,
        default=float(os.environ.get('WEBHOOK_OUTBOX_POLL_INTERVAL', '5.0')),
        help='Seconds between automatic outbox push checks when --advertise-outbox-url is set (0 to disable)',
    )
    args = parser.parse_args(argv)

    client = OpenPersonalAgentClient(args.backend, token_file=args.token_file, state_dir=args.state_dir)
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
    stop_ev = threading.Event()
    pusher = None
    if args.advertise_outbox_url and args.outbox_poll_interval > 0:
        def _push_loop() -> None:
            while not stop_ev.wait(max(0.5, args.outbox_poll_interval)):
                try:
                    client.push_webhook_outbox(args.connector_id)
                except (IMGatewayError, OSError):
                    pass
        pusher = threading.Thread(target=_push_loop, name='opa-webhook-outbox', daemon=True)
        pusher.start()
    print(
        f'[{args.connector_id}] webhook connector listening on http://{args.host}:{args.port}/webhook -> {args.backend}',
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_ev.set()
        srv.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
