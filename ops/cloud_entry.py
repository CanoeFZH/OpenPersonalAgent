"""Serve a restored cloud installation, or issue a pairing code on demand."""
import argparse
import os
from pathlib import Path
import sys
import threading

if __name__ == '__main__' and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.http_server import Application, MetricsServer, Server, provision_mcp_token, provision_runner_token


def _env_with_fallback(primary, fallback, default):
    if primary in os.environ and os.environ[primary] != '':
        return os.environ[primary]
    if fallback in os.environ and os.environ[fallback] != '':
        return os.environ[fallback]
    return default


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('serve', 'pair', 'metrics-token', 'runner-token', 'mcp-token'))
    parser.add_argument('--state-dir', type=Path, default=Path('/data/runtime'))
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--metrics-host', default='0.0.0.0')
    parser.add_argument('--metrics-port', type=int, default=8766)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == 'runner-token':
        rpath, tok, created = provision_runner_token(args.state_dir)
        action = '已新建' if created else '已校验现有'
        print(f'隔离 runner 令牌{action}并保存在：{rpath}（0600，长度 {len(tok)}）', flush=True)
        return
    if args.command == 'mcp-token':
        mpath, tok, created = provision_mcp_token(args.state_dir)
        action = '已新建' if created else '已校验现有'
        print(f'隔离 MCP / GrokBot 令牌{action}并保存在：{mpath}（0600，长度 {len(tok)}）', flush=True)
        return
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
            sched_flag = _env_with_fallback('OPA_PROACTIVE_SCHEDULER', 'PA_PROACTIVE_SCHEDULER', '0')
            if sched_flag == '1':
                init_delay = float(_env_with_fallback('OPA_PROACTIVE_INITIAL_DELAY', 'PA_PROACTIVE_INITIAL_DELAY', '60'))
                tick_s = float(_env_with_fallback('OPA_PROACTIVE_TICK_SECONDS', 'PA_PROACTIVE_TICK_SECONDS', '900'))
                app.proactive.start_scheduler(initial_delay_seconds=init_delay, tick_seconds=tick_s)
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
