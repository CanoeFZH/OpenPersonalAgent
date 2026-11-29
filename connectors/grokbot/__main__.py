"""CLI entry point: python3 -m connectors.grokbot --backend http://127.0.0.1:8765 --mcp-token-file /run/open-personal-agent/mcp.token"""
from __future__ import annotations

import argparse
import os
import sys

from connectors.sdk.client import IMGatewayError
from .connector import build_grokbot_bridge_server, read_scoped_mcp_token


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='OpenPersonalAgent GrokBot Standard Webhooks Bridge')
    parser.add_argument('--backend', default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'))
    parser.add_argument('--mcp-token-file', default=os.environ.get('OPA_MCP_TOKEN_FILE', ''))
    parser.add_argument('--host', default=os.environ.get('GROKBOT_BRIDGE_HOST', '127.0.0.1'))
    parser.add_argument('--port', type=int, default=int(os.environ.get('GROKBOT_BRIDGE_PORT', '8787')))
    parser.add_argument('--inbound-secret', default=os.environ.get('GROKBOT_WEBHOOK_INBOUND_SECRET', ''))
    parser.add_argument('--publisher-id', default=os.environ.get('GROKBOT_PUBLISHER_ID', 'grokbot-publisher'))
    parser.add_argument('--journal-dir', default=os.environ.get('GROKBOT_JOURNAL_DIR', './grokbot-journal'))
    args = parser.parse_args(argv)

    if not args.inbound_secret:
        print('Error: GROKBOT_WEBHOOK_INBOUND_SECRET (whsec_...) is required.', file=sys.stderr)
        return 2
    try:
        mcp_token = read_scoped_mcp_token(token_file=args.mcp_token_file or None)
        srv = build_grokbot_bridge_server(
            args.host,
            args.port,
            backend_url=args.backend,
            mcp_token=mcp_token,
            inbound_secret=args.inbound_secret,
            journal_dir=args.journal_dir,
            publisher_id=args.publisher_id,
        )
    except (ValueError, OSError, IMGatewayError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 2

    print(
        f'[grokbot-bridge] listening on http://{args.host}:{args.port}/webhook -> {args.backend}',
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        srv.dedupe_store.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
