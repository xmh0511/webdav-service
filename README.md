# WebDAV Service

基于 Rust 的 WebDAV 文件服务，支持匿名访问、HTTP Basic 认证和 Windows WebClient 配置。

## 构建和启动

需要支持 Rust 2024 edition 的工具链（Rust 1.85 或更高版本）。在项目目录中运行：

```sh
cargo build --release --locked
cargo run --release --locked -- start --directory /path/to/directory
```

Windows 上请将目录替换为有效路径，例如 `--directory "C:\WebDAV"`。省略 `--directory` 时共享启动程序时的当前目录。

默认监听 `127.0.0.1:4918`，且不要求用户名或密码。默认共享目录**允许写入**：本机能够连接服务的用户可以读取、修改和删除进程权限允许访问的文件。

`start` 的主要参数：

| 参数 | 说明 |
| --- | --- |
| `-a, --listen` | IPv4 或 IPv6 监听地址和端口，默认 `127.0.0.1:4918`。旧名称 `--addr` 仍可使用。 |
| `-d, --directory` | 要共享的现有目录，默认为当前工作目录；兼容 `--dir`。 |
| `-u, --username` | Basic 认证用户名；兼容 `--user`。 |
| `-p, --password` | Basic 认证密码；省略时会在终端提示输入。兼容 `--pass`。 |
| `-r, --path-prefix` | WebDAV URL 路径前缀，默认空前缀；兼容 `--route`。 |
| `--read-only` | 只允许 WebDAV 读取操作。 |

不传 `--username` 和 `--password` 即为匿名模式；指定用户名后可在终端交互输入密码。例如：

```sh
cargo run --release --locked -- start --directory /path/to/directory --username alice
```

自动化场景也可使用 `--password`，但命令行参数可能被本机其他用户通过进程列表或 shell 历史记录看到。用户名和密码不能为空，用户名不能包含冒号。

如需监听所有 IPv4 网卡，可显式指定 `--listen 0.0.0.0:4918`。**服务本身只提供未加密的 HTTP**；Basic 认证并不加密密码。跨网络访问时应通过 HTTPS 反向代理保护连接，并限制对后端端口的直接访问。匿名模式不提供访问控制，不要在不可信网络中暴露。

**目录隔离限制：**当前文件系统后端会跟随符号链接，目录中的链接可能指向并暴露共享目录之外的文件。仅共享可信目录，并确保不可信用户不能在其中创建或更换链接；`--read-only` 也不能阻止读取链接目标。

## WebDAV 锁

服务使用进程内存中的 `MemLs` 锁系统。客户端获得文件的排他锁后，其他客户端不带有效锁令牌的冲突写入通常会立即返回 `423 Locked`；服务端不会将请求排队等待解锁，是否重试由客户端决定。

锁仅在当前服务进程内有效，服务重启后丢失，多个独立服务进程也不共享锁；直接在文件系统上修改文件不受 WebDAV 锁保护。服务会在后续锁操作时清理过期锁；未设置超时的锁需由客户端释放或通过重启服务清除。

## Windows WebClient

以下子命令仅在 Windows 上可用：

```powershell
# 重启 WebClient 服务；会请求管理员权限
cargo run --release --locked -- restart-windows-webdav-client

# 允许 WebClient 在 HTTP 和 HTTPS 上使用 Basic 认证
cargo run --release --locked -- configure-windows-webdav-auth --allow-http

# 将 Basic 认证设置为仅允许 HTTPS
cargo run --release --locked -- configure-windows-webdav-auth
```

`configure-windows-webdav-auth` 修改本机 `HKEY_LOCAL_MACHINE` 中 WebClient 的 `BasicAuthLevel`，需要以管理员身份运行；这是系统范围的客户端设置，不会启用服务端 TLS。修改后可重启 WebClient 使设置生效。在 HTTP 上启用 Basic 认证会让凭据在网络上传输时暴露，应优先使用 HTTPS。

更多参数可通过 `cargo run -- --help` 和 `cargo run -- start --help` 查看。
