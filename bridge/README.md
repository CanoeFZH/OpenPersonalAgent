# 微信对话与文件收件适配器

这个适配器连接微信 ClawBot 和本项目后端。文字收发使用 Python 标准库，普通文件解密按需加载 `cryptography`；不是微信小程序客服入口，不读取微信聊天数据库。依据腾讯官方 `Tencent/openclaw-weixin` 的协议、`api.ts` 和 `login-qr.ts` 编写；参考下载的插件版本为 `3.0.0-beta-1`，请求声明使用 `3.0.0/personal-agent-0.1`。文件接收兼容性仍需本人真机验证。

本人发来的文字及文字链接沿用现有聊天流程。在已有助手会话中发送的普通文件（协议 type 4、普通文件不超过 8 MiB、PDF 文件不超过 16 MiB、每条消息最多 8 个）保存到后端收件箱，回执说明文字提取结果。附件正文不会进入 Agent.chat，不会自动调用模型、创建事项、保存记忆或安排提醒；用户可在收件箱主动分析或转换。文字和文件混发时，用户附带的文字单独走原聊天流程。图片、语音和视频仍不解析。

这项能力不改变微信转发列表，也不连接文件传输助手、网页版微信或其他聊天。

## 准备与运行

桥接代码兼容 Python 3.9 及以上；运行完整项目请使用根目录推荐的虚拟环境和 `requirements.txt`。接收文件需要 `cryptography`，未安装时会明确提示，文字服务仍可用。以下命令从 `personal-agent` 源码目录执行，建议将 `python3` 换成 `.venv/bin/python`。状态目录必须位于源码包外，示例使用工作区 `work/`。不要把运行目录打包、上传或分享。

```sh
python3 -m bridge.wechat_bridge --help

# 仅开始本人扫码：输出微信接口返回的配对链接/二维码内容，不自动代为授权。
python3 -m bridge.wechat_bridge --state-dir ../../work/personal-agent-wechat login

# 扫码后轮询一次登录结果；若微信要求输入配对码，加 --pin，在本地隐藏输入。
python3 -m bridge.wechat_bridge --state-dir ../../work/personal-agent-wechat poll --login

# 或持续等待本人扫码，最多480秒；二维码失效后需重新执行login。
python3 -m bridge.wechat_bridge --state-dir ../../work/personal-agent-wechat login --wait

# 读取去敏连接状态，不显示token或消息内容。
python3 -m bridge.wechat_bridge --state-dir ../../work/personal-agent-wechat status

# 已登录且后端运行后：单次收取和处理（会真实回复微信）。
python3 -m bridge.wechat_bridge --state-dir ../../work/personal-agent-wechat \
  --api-url http://127.0.0.1:8765 \
  --api-token-file ../../work/personal-agent-server/admin.token tick

# 持续接收、记录、回复及发送获授权的跟进；Ctrl+C停止。
python3 -m bridge.wechat_bridge --state-dir ../../work/personal-agent-wechat \
  --api-url http://127.0.0.1:8765 \
  --api-token-file ../../work/personal-agent-server/admin.token run
```

`poll`（不加 `--login`）只把一批微信消息收进本地持久化队列；`drain` 处理已收取队列和后端跟进队列。后端 admin.token 必须私有（POSIX权限0600）。设备配对获得的前端token无权调用桥接接口。

`login`只支持绑定自己的ClawBot。成功响应必须同时包含 bot token、bot ID、官方 base URL、扫码人的 `ilink_user_id`；缺少任意一项不会启用收发。不能在同一运行目录换成另一个 owner/bot。单实例状态目录不可供多人共用；物理隔离多租户如需为每位朋友启用独立微信，应通过 `ops/tenants.py wechat-login <tenant_id>` 在独立容器、独立状态目录与专用回环 `bridge.token`（`--tenant-mode`）下分别绑定，详见 [MULTI_TENANT.md](../docs/MULTI_TENANT.md)。

## 消息与跟进的可靠性

- 微信配对与消息请求只使用 HTTPS 官方 `*.weixin.qq.com` 源站，拒绝自动HTTP重定向；后端使用HTTPS或本机回环HTTP。
- 以扫码返回的 owner ID 白名单限制私聊；陌生人和群消息不进入后端，也不会回复。
- 入站消息与轮询游标原子落盘。后端按 channel+sender+message_id 幂等；网络失败可重新提交同一ID，但不重复创建事项。后端明确返回400/413/422输入拒绝时，原文保留、标记 failed_input，回复未能记录并继续后续消息；网络或服务端失败仍保留待重试，不吞掉错误。
- 发送前先持久化 `sending`。按官方客户端协议，HTTP 成功、无业务错误且响应格式合法才标记 `sent`；接受 `ret:0`、有效消息编号和可选字段全部省略的空对象。异常字段、未知响应、明确错误和超时不记成功。这表示微信接口接受，不代表用户已读。
- 发送超时、非JSON回应或服务端5xx标记 `uncertain`，不会自动重发。进程中断时留下的 `sending` 在下次启动变为 `uncertain`，需要人工核对。明确拒绝标为 `failed`。
- 后端跟进必须 `authorized:true` 且收件人是 owner；发送前再调用单条查询验证仍有效，已完成、已取消、被修改或授权撤销的任务不会发送。
- 必须具有已绑定本人最近提供的非空会话上下文。默认 `--context-max-age-seconds 0`，表示不猜测本地有效期；正数仍可配置本地使用时限。官方实现持久化上下文并用于定时发送，没有固定6小时本地截止。到期时携带上下文提交，最终由微信决定是否接收；缺少、已失效或超过显式本地时限时标 `blocked`，绝不通过省略 context_token 绕过。发送被拒绝时保留失败原因，不宣称成功。
- `blocked`、`failed`、`uncertain` 不自动重试。用户发送新消息会带来新的上下文；旧失败跟进仍需明确重新安排，避免重复打扰。
- 发送成功后后端确认若超时，只重试确认结果，不重发微信消息。完成一个提醒不等于完成事项。
- 单状态目录加进程锁，避免两个worker争抢同一消息流。`state.json` 包含账号凭据、消息正文和会话上下文，文件0600、目录0700；损坏时停止，不覆盖旧数据。
- 文件只允许 HTTPS `*.cdn.weixin.qq.com` 下载地址，不跟随重定向、不携带 bot 认证头或 Cookie。按官方规则解码两种 AES key 格式，使用 AES-128-ECB 和 PKCS#7；对声明长度、下载字节、解密后长度、可选 MD5 分别校验。单次下载有超时和大小限制。
- 文件上传以消息 ID 和附件序号生成稳定 request_id；重试字节暂存于状态目录 `attachments/`，文件0600、目录0700，导入回执持久化后删除缓存。后端未确认时以同 ID 和相同字节重试；明确失败会回复未导入，临时失败保留待重试，不阻塞后续入站。文件收件成功不等于微信回执发送成功，两者状态分别保存。

## 验证范围

```sh
python3 -m unittest discover -s bridge/tests -v
```

自动化测试覆盖官方请求格式、owner限制、持久化、入站幂等、发送不确定性、可选成功字段、异常回执、重启恢复、上下文门控、跟进发送前复核、回执失败恢复、真实 AES 解密、8 MiB 边界、CDN地址限制、附件不触发模型，以及文件失败后的队列继续处理。5项测试启动本项目临时本机HTTP后端，验证文字创建/更新/跟进回执、超长文字继续处理、文件解密到收件箱、最大文件保留原件，以及文字与附件内容隔离。自动化测试中的微信和CDN网络使用虚拟响应，不向真实微信发送消息。

另于2026-11-21完成本人真实扫码、收信和回复验收，用户在手机上确认看到演示模式回复。随后完成真实模型连接与隔离意图区分验证；更多自然表达、完整真实跟进流程与跨天主动提醒仍待验收，详见根目录 `VALIDATION.md`。

官方依据：

- https://github.com/Tencent/openclaw-weixin/blob/main/docs/protocol.md
- https://github.com/Tencent/openclaw-weixin/blob/main/src/api/api.ts
- https://github.com/Tencent/openclaw-weixin/blob/main/src/auth/login-qr.ts
- https://github.com/Tencent/openclaw-weixin/blob/main/src/cdn/pic-decrypt.ts
- https://github.com/Tencent/openclaw-weixin/blob/main/src/cdn/aes-ecb.ts

本客户端依据公开协议独立实现；服务端完整权限、频率、会话时效规则不能仅由客户端类型推断。
