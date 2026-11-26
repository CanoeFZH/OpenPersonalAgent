"""Serve a restored cloud installation, or issue a pairing code on demand."""
import argparse
import os
from pathlib import Path
import threading

from server.http_server import Application, MetricsServer, Server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('serve', 'pair', 'metrics-token'))
    parser.add_argument('--state-dir', type=Path, default=Path('/data/runtime'))
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--metrics-host', default='0.0.0.0')
    parser.add_argument('--metrics-port', type=int, default=8766)
    args = parser.parse_args()
    os.umask(0o077)
    for name in ('state.sqlite3', 'admin.token'):
        path = args.state_dir / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            parser.exit(1, '请先恢复原后端的数据和令牌，再启动云端服务。\n')
    app = Application(args.state_dir, media_target='deepseekharness-cloud')
    metrics_server = None
    try:
        if args.command == 'pair':
            print('设备配对码（10 分钟内有效）：' + app.issue_pair(), flush=True)
            return
        if args.command == 'metrics-token':
            app.ensure_metrics_token()
            print('私有监控只读令牌已保存在：' + str(args.state_dir / 'metrics.token'), flush=True)
            return
        if args.metrics_port:
            metrics_server = MetricsServer((args.metrics_host, args.metrics_port), app)
            threading.Thread(target=metrics_server.serve_forever, daemon=True).start()
        with Server((args.host, args.port), app) as server:
            print('个人助手后端已启动。', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if metrics_server is not None:
            metrics_server.shutdown()
            metrics_server.server_close()
        app.close()


if __name__ == '__main__':
    main()
