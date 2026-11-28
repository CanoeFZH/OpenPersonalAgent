"""CLI entry point: python3 -m connectors.telegram --backend http://127.0.0.1:8765 --state-dir ./runtime"""
from __future__ import annotations

import argparse
import os
import sys

from connectors.sdk import OpenPersonalAgentClient
from .connector import TelegramBotAPI, TelegramConnector


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='OpenPersonalAgent Telegram Bot Connector')
    parser.add_argument('--backend', default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'))
    parser.add_argument('--state-dir', default=os.environ.get('OPA_STATE_DIR', './runtime'))
    parser.add_argument('--token-file', help='Path to the backend admin token (env: OPA_ADMIN_TOKEN_FILE)')
    parser.add_argument('--connector-id', default=os.environ.get('OPA_CONNECTOR_ID', 'telegram'))
    parser.add_argument('--api-base', default=os.environ.get('TELEGRAM_API_BASE', 'https://api.telegram.org'))
    parser.add_argument('--allowed-chat-id', default=os.environ.get('TELEGRAM_ALLOWED_CHAT_ID', ''))
    parser.add_argument('--poll-timeout', type=float, default=15.0)
    parser.add_argument('--outbox-interval', type=float, default=5.0)
    args = parser.parse_args(argv)

    bot_token = os.environ.get('TELEGRAM_BOT_TOKEN', '').strip()
    if not bot_token:
        print('Error: set TELEGRAM_BOT_TOKEN in the environment first.', file=sys.stderr)
        return 2

    client = OpenPersonalAgentClient(args.backend, token_file=args.token_file, state_dir=args.state_dir)
    bot = TelegramBotAPI(bot_token, api_base=args.api_base)
    connector = TelegramConnector(
        client,
        bot,
        connector_id=args.connector_id,
        allowed_chat_id=args.allowed_chat_id,
    )
    print(f'[telegram] registered connector={args.connector_id} -> {args.backend}', flush=True)
    connector.run_forever(poll_timeout=args.poll_timeout, outbox_interval=args.outbox_interval)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
