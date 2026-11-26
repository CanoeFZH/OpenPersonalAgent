"""WeChat Showcase CLI entry point running over the universal `/api/v1/im/*` IM Gateway API.

Usage:
  python3 -m connectors.wechat --state-dir ./wechat-state login --wait
  python3 -m connectors.wechat --state-dir ./wechat-state --api-url http://127.0.0.1:8765 \\
      --api-token-file ./runtime/admin.token run
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
from pathlib import Path
import sys
import time

from bridge.wechat_bridge import Bridge, BridgeError, BridgeScheduler, RequestError, StateStore
from .adapter import IMGatewayWechatBackend


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='OpenPersonalAgent WeChat Showcase Connector (powered by /api/v1/im/*)'
    )
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--api-url', default=os.environ.get('OPA_BACKEND_URL', 'http://127.0.0.1:8765'))
    parser.add_argument('--metrics-url', default=None)
    parser.add_argument('--api-token-file', help='Path to backend runtime/admin.token (0600)')
    parser.add_argument('--connector-id', default='wechat')
    parser.add_argument('--context-max-age-seconds', type=int, default=0)
    subs = parser.add_subparsers(dest='command', required=True)
    login = subs.add_parser('login', help='Start WeChat QR login flow')
    login.add_argument('--wait', action='store_true')
    poll = subs.add_parser('poll', help='Poll login state or one inbound batch')
    poll.add_argument('--login', action='store_true')
    poll.add_argument('--pin', action='store_true')
    subs.add_parser('drain', help='Process persisted inbound & outbox queues')
    subs.add_parser('tick', help='Poll once and drain inbound + outbox')
    subs.add_parser('run', help='Run continuous WeChat showcase connector loop')
    subs.add_parser('status', help='Print sanitized queue status counts')
    args = parser.parse_args(argv)

    if args.context_max_age_seconds < 0:
        parser.error('context-max-age-seconds must be >= 0')

    try:
        store = StateStore(args.state_dir)
        with store.locked():
            backend = None
            if args.command in ('drain', 'run', 'tick'):
                if not args.api_token_file:
                    raise BridgeError('Please pass --api-token-file pointing to runtime/admin.token')
                token_path = Path(args.api_token_file).expanduser()
                if token_path.is_symlink() or not token_path.is_file():
                    raise BridgeError('Token file does not exist or is a symlink')
                if os.name != 'nt' and token_path.stat().st_mode & 0o077:
                    raise BridgeError('Token file permissions must be 0600')
                token = token_path.read_text('utf-8').strip()
                if not token or len(token) > 4096:
                    raise BridgeError('Token file content is invalid')
                backend = IMGatewayWechatBackend(
                    args.api_url, token, metrics_url=args.metrics_url, connector_id=args.connector_id
                )
                backend.register()

            bridge = Bridge(store, backend=backend, context_max_age=args.context_max_age_seconds)
            if args.command == 'login':
                print('Open or scan this official WeChat pairing URL with your own phone:')
                print(bridge.start_login(), flush=True)
                if args.wait:
                    deadline = time.time() + 480
                    pin = None
                    while time.time() < deadline:
                        try:
                            status = bridge.poll_login(pin)
                        except RequestError:
                            print('Pairing poll temporarily failed; retrying...', flush=True)
                            time.sleep(2)
                            continue
                        pin = None
                        print('Pairing status: ' + status, flush=True)
                        if 'need_verifycode' in status:
                            pin = getpass.getpass('Enter pairing PIN shown on phone: ').strip()
                            if not pin.isdigit():
                                raise BridgeError('Pairing PIN must be digits')
                        elif status in ('confirmed', 'binded_redirect'):
                            break
                        elif status in ('expired', 'verify_code_blocked'):
                            raise BridgeError('Pairing expired; please run login again')
                        time.sleep(1)
                    else:
                        raise BridgeError('Timed out waiting for QR confirmation')
            elif args.command == 'poll':
                if args.login:
                    pin = getpass.getpass('Enter pairing PIN: ').strip() if args.pin else None
                    print('Pairing status: ' + bridge.poll_login(pin))
                else:
                    print(json.dumps({'new_messages': bridge.poll_messages()}, ensure_ascii=False))
            elif args.command in ('drain', 'tick'):
                errors = []
                ops = [bridge.poll_messages] if args.command == 'tick' else []
                ops.extend([lambda: bridge.drain_inbox(respect_backoff=True), bridge.drain_outbox])
                for op in ops:
                    try:
                        op()
                    except BridgeError as exc:
                        errors.append(str(exc))
                bridge.maybe_push_metrics(force=True)
                print(json.dumps(bridge.summary(), ensure_ascii=False))
                if errors:
                    raise BridgeError('；'.join(errors))
            elif args.command == 'run':
                bridge.account()
                scheduler = BridgeScheduler(bridge, respect_backoff=True)
                backoff = 1
                try:
                    while True:
                        errors = scheduler.step()
                        if errors:
                            print('WeChat showcase paused: ' + '；'.join(errors), file=sys.stderr, flush=True)
                            time.sleep(0.5 if scheduler.has_inflight else min(backoff, 5))
                            backoff = min(backoff * 2, 15)
                        else:
                            backoff = 1
                            scheduler.wait_for_work()
                finally:
                    scheduler.close()
            else:
                print(json.dumps(bridge.summary(), ensure_ascii=False))
    except KeyboardInterrupt:
        print('Stopped cleanly; unconfirmed sends will not be auto-replayed.', file=sys.stderr)
        return 130
    except (BridgeError, OSError) as exc:
        message = str(exc) if isinstance(exc, BridgeError) else 'Local state I/O error; stopped'
        print('Error: ' + message, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
