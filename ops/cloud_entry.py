"""Serve a restored cloud installation, or issue a pairing code on demand."""
import argparse
import json
import os
from pathlib import Path
import sys
import threading

if __name__ == '__main__' and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from server.http_server import (
    Application,
    MetricsServer,
    Server,
    provision_mcp_token,
    provision_runner_token,
)
from server.mcp_server import ALL_GRANTS
from server.tenant_boundary import (
    preflight_state_dir_tenant,
    resolve_tenant_billing_env,
    resolve_tenant_config_dir_env,
    resolve_tenant_public_pay_url_env,
    resolve_tenant_runtime_env,
    resolve_tenant_wechat_env,
    validate_tenant_id,
)


def _env_with_fallback(primary, fallback, default):
    if primary in os.environ and os.environ[primary] != '':
        return os.environ[primary]
    if fallback in os.environ and os.environ[fallback] != '':
        return os.environ[fallback]
    return default


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('serve', 'pair', 'metrics-token', 'runner-token', 'mcp-token', 'init-tenant'))
    parser.add_argument('--state-dir', type=Path, default=Path('/data/runtime'))
    parser.add_argument('--config-dir', type=Path, default=None, help='租户只读控制面配置目录（默认读取 OPA_TENANT_CONFIG_DIR / PA_TENANT_CONFIG_DIR 或与 state-dir 相同）')
    parser.add_argument('--tenant-id', default=None, help='仅 init-tenant 使用：要初始化的租户 ID')
    parser.add_argument('--grants', help='仅 init-tenant 使用：逗号分隔的 MCP 授权范围（默认 chat）')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--metrics-host', default='0.0.0.0')
    parser.add_argument('--metrics-port', type=int, default=8766)
    args = parser.parse_args(argv)
    if args.command != 'init-tenant' and (args.tenant_id is not None or args.grants is not None):
        parser.error('--tenant-id 与 --grants 仅用于 init-tenant；其他命令从容器环境读取租户身份')
    os.umask(0o077)
    tenant_mode, expected_tenant_id = resolve_tenant_runtime_env()
    tenant_wechat_enabled = resolve_tenant_wechat_env(tenant_mode=tenant_mode)
    tenant_billing = resolve_tenant_billing_env(tenant_mode=tenant_mode)
    env_config_dir = resolve_tenant_config_dir_env(tenant_mode=tenant_mode)
    if not tenant_mode and args.config_dir is not None and args.config_dir.resolve() != args.state_dir.resolve():
        parser.error('非租户模式下 --config-dir 必须与 --state-dir 指向同一目录')
    public_pay_url = resolve_tenant_public_pay_url_env(tenant_mode=tenant_mode)
    eff_config_dir = args.config_dir if args.config_dir is not None else (env_config_dir if env_config_dir is not None else args.state_dir)
    if args.command == 'init-tenant':
        if tenant_wechat_enabled:
            parser.exit(1, 'init-tenant 阶段不支持同时启用 PA_TENANT_WECHAT。\n')
        if tenant_billing is not None:
            parser.exit(1, 'init-tenant 阶段不支持同时启用 PA_TENANT_BILLING_*。\n')
        tid = validate_tenant_id(args.tenant_id or '')
        if tenant_mode and expected_tenant_id != tid:
            parser.exit(1, '待初始化的租户与容器租户身份不匹配。\n')
        raw_grants = 'chat' if args.grants is None else args.grants
        grants = sorted({g.strip() for g in raw_grants.split(',') if g.strip()})
        if not grants or (set(grants) - ALL_GRANTS):
            parser.exit(2, f'未知的 MCP 授权范围：{sorted(set(grants) - ALL_GRANTS)}\n')
        sdir = args.state_dir
        cdir = eff_config_dir
        if sdir.is_symlink() or cdir.is_symlink():
            parser.exit(1, 'state-dir 或 config-dir 不能是符号链接。\n')
        sdir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if any(sdir.iterdir()):
            parser.exit(1, 'init-tenant 仅用于初始化全新空租户目录。\n')
        os.chmod(sdir, 0o700)
        if cdir.resolve() != sdir.resolve():
            cdir.mkdir(parents=True, mode=0o700, exist_ok=True)
            if any(cdir.iterdir()):
                parser.exit(1, 'init-tenant 仅用于初始化全新空配置目录。\n')
            os.chmod(cdir, 0o700)
        policy_path = cdir / 'mcp_policy.json'
        policy_doc = {
            'grants': grants,
            'allowed_origins': [],
            'allow_admin_access': False,
            'external_model_target': 'default',
            'max_concurrency': 4,
        }
        fd = os.open(str(policy_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(policy_doc, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        app = Application(
            sdir, demo=True, tenant_id=tid, tenant_mode=True,
            config_dir=cdir, allow_tenant_bootstrap=True,
        )
        try:
            app.ensure_mcp_token()
        finally:
            app.close()
        print(f'租户 {tid} 运行目录初始化完成：{sdir}', flush=True)
        return
    if tenant_mode and args.command in ('runner-token', 'metrics-token'):
        parser.exit(1, '租户模式禁止签发 runner 或 metrics 令牌。\n')
    if args.command in ('runner-token', 'mcp-token'):
        preflight_state_dir_tenant(args.state_dir, expected_tenant_id)
    if args.command == 'runner-token':
        rpath, tok, created = provision_runner_token(args.state_dir)
        action = '已新建' if created else '已校验现有'
        print(f'隔离 runner 令牌{action}并保存在：{rpath}（0600，长度 {len(tok)}）', flush=True)
        return
    if args.command == 'mcp-token':
        mpath, tok, created = provision_mcp_token(
            eff_config_dir, tenant_mode=tenant_mode, state_dir_for_db=args.state_dir,
        )
        action = '已新建' if created else '已校验现有'
        print(f'隔离 MCP / GrokBot 令牌{action}并保存在：{mpath}（0600，长度 {len(tok)}）', flush=True)
        return
    db_path = args.state_dir / 'state.sqlite3'
    admin_path = eff_config_dir / 'admin.token'
    for path in (db_path, admin_path):
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            parser.exit(1, '请先恢复原后端的数据和令牌，再启动云端服务。\n')
    app = Application(
        args.state_dir,
        media_target='deepseekharness-cloud',
        tenant_id=expected_tenant_id,
        tenant_mode=tenant_mode,
        tenant_wechat_enabled=tenant_wechat_enabled,
        tenant_billing=tenant_billing,
        config_dir=(eff_config_dir if tenant_mode else None),
        public_pay_url=public_pay_url,
    )
    metrics_server = None
    try:
        if args.command == 'pair':
            print('设备配对码（10 分钟内有效）：' + app.issue_pair(), flush=True)
            return
        if args.command == 'metrics-token':
            app.ensure_metrics_token()
            print('私有监控只读令牌已保存在：' + str(args.state_dir / 'metrics.token'), flush=True)
            return
        effective_metrics_port = 0 if tenant_mode else args.metrics_port
        if effective_metrics_port:
            metrics_server = MetricsServer((args.metrics_host, effective_metrics_port), app)
            threading.Thread(target=metrics_server.serve_forever, daemon=True).start()
        with Server((args.host, args.port), app) as server:
            sched_flag = _env_with_fallback('OPA_PROACTIVE_SCHEDULER', 'PA_PROACTIVE_SCHEDULER', '0')
            if sched_flag == '1':
                init_delay = float(_env_with_fallback('OPA_PROACTIVE_INITIAL_DELAY', 'PA_PROACTIVE_INITIAL_DELAY', '60'))
                tick_s = float(_env_with_fallback('OPA_PROACTIVE_TICK_SECONDS', 'PA_PROACTIVE_TICK_SECONDS', '900'))
                app.proactive.start_scheduler(initial_delay_seconds=init_delay, tick_seconds=tick_s)
            if getattr(app, 'downloads', None) is not None and app.downloads.enabled:
                app.downloads.start()
            print('个人助手后端已启动。', flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.proactive.stop_scheduler()
        if metrics_server is not None:
            metrics_server.shutdown()
            metrics_server.server_close()
        app.close()


if __name__ == '__main__':
    main()
