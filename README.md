# ling-greetd-ipc

greetd IPC 认证辅助程序，封装 PAM 认证与会话启动流程，
供 [ling-linux](https://github.com/ling-linux) 的 shell greeter 调用。

## 编译

```sh
make
```

输出：`ling-greetd-ipc`（静态链接二进制）

## 用法

```
echo "密码" | ling-greetd-ipc login <socket> <username> <cmd> [args...]
```

- `<socket>`: greetd Unix socket 路径（通常来自 `$GREETD_SOCK`）
- `<username>`: 用户名
- `<cmd> [args...]`: 认证成功后启动的会话命令及参数
- 密码从 **stdin** 读取（不通过命令行参数，避免 `/proc/*/cmdline` 暴露）

**返回值**：

- `0`：认证成功，会话已启动
- `1`：认证或通信失败（错误信息输出至 stderr）

## 协议

实现 greetd IPC 协议（4 字节长度前缀 + JSON，Unix Domain Socket）：

1. `create_session(username)` → greetd
2. 处理 PAM `auth_message` 循环（自动回复密码）→ `success`
3. `start_session(cmd, args)` → greetd
4. 返回结果

## 许可

GPL-2.0-only
