"""CLI entry point: python3 -m connectors.cli --backend http://127.0.0.1:8765 --state-dir ./runtime"""
from __future__ import annotations

import argparse
import os

from connectors.sdk import OpenPersonalAgentClient
from .repl import CLIConnector


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='OpenPersonalAgent Interactive CLI Connector')
    parser.add_argument('--backend', default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'))
    parser.add_argument('--state-dir', default=os.environ.get('OPA_STATE_DIR', './runtime'))
    parser.add_argument('--connector-id', default=os.environ.get('OPA_CONNECTOR_ID', 'cli'))
    parser.add_argument('--sender-id', default=os.environ.get('OPA_CLI_SENDER', 'cli-owner'))
    parser.add_argument('--outbox-interval', type=float, default=3.0)
    args = parser.parse_args(argv)

    client = OpenPersonalAgentClient(args.backend, state_dir=args.state_dir)
    connector = CLIConnector(client, connector_id=args.connector_id, sender_id=args.sender_id)
    connector.run_repl(outbox_interval=args.outbox_interval)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
