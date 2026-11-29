# fnos-qb-bridge

## What is it?

fnOS 中自带了一个下载器（基于 qBittorrent 和 Aria2），但默认关闭了 WebUI，且采用动态密码。这使得我们无法在外部连接 fnOS 中的 qBittorrent（e.g. 接入 MoviePilot 或 NasTools 等）

这是 [xxxuuu/fnos-qb-proxy](https://github.com/xxxuuu/fnos-qb-proxy) 的分支，保留原项目思路，做了几处更贴近“只给自己用”的改动：

- **不再有密码参数**：新版 fnOS 已把 `--webui-password` 脱敏，密码只从 `dlcenter` 内存里取，客户端登录框随便填都能进；
- **默认只监听回环**：`--bind` 默认 `127.0.0.1`，需要给容器/局域网用时显式指定；
- **内置登录页 + 会话**：未登录访问 `/` 只有一个自带登录页（不加载 qB 的前端资源）；`POST /api/v2/auth/login` 校验 `BRIDGE_USERNAME`/`BRIDGE_PASSWORD`，成功回 `Ok.` 并下发 `SID` cookie（24 小时滑动过期），之后所有请求靠这个 cookie；没带 cookie 直接 403，匿名接口一个不留；
- **容器开箱即用**：compose 里带齐 `pid: host`、`SYS_PTRACE`、`apparmor=unconfined`；
- 内存里同时存在多代密码时逐个试登录，并缓存 60 秒，下载中心重启后自动恢复。

## 新版 fnOS 的密码脱敏

较新的 fnOS 会把下载器启动参数里的 `--webui-password` 替换成 `********`，从命令行已经拿不到真实密码。本项目改为从 `dlcenter` 进程内存里的登录请求体中提取当前密码；内存里同时存在历史密码时，会逐个尝试并缓存 60 秒，下载中心重启换了密码后能自动恢复。

带来的要求：

- 需要 **root**（容器里则是 `--pid host` + `SYS_PTRACE` + `apparmor=unconfined`，见 [Docker 部署说明](./Docker-Install.md)）；
- 因此不再提供密码配置项：代理始终从内存取当前密码，客户端登录时填任意用户名/密码都能通过（登录请求会被替换成真实凭据）。

## Get Started

### Manual Install

在任意一台有 Go 的机器上交叉编译，然后拷到 fnOS 上：

```bash
$ CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o fnos-qb-bridge .
$ scp fnos-qb-bridge nas:/tmp/
```

```bash
$ fnos-qb-bridge -h
NAME:
   fnos-qb-bridge - fnos-qb-bridge is a proxy for qBittorrent in fnOS

USAGE:
   fnos-qb-bridge [global options] command [command options]

COMMANDS:
   help, h  Shows a list of commands or help for one command

GLOBAL OPTIONS:
   --bind value                address to listen on, defaults to loopback (default: "127.0.0.1")
   --username value            WebUI login user, defaults to $BRIDGE_USERNAME (default: "admin")
   --password value            WebUI login password, defaults to $BRIDGE_PASSWORD (default: "admin")
   --debug, -d                 (default: false)
   --port value                proxy running port (default: 8080)
   --help, -h                  show help
```

运行后访问 `http://127.0.0.1:8080` 即可进入 qBittorrent WebUI，无需输入正确密码（登录请求会被替换成从 dlcenter 内存里取到的真实凭据）。默认只监听回环，需要局域网访问时加 `--bind 0.0.0.0`（注意此时没有额外认证）。

```bash
$ ./fnos-qb-bridge
proxy running on 127.0.0.1:8080
```

### Authentication

代理按 qBittorrent WebUI 的方式做登录：

```bash
$ BRIDGE_USERNAME=<user> BRIDGE_PASSWORD=<password> ./fnos-qb-bridge --bind 0.0.0.0
```

- `POST /api/v2/auth/login` 校验用户名/密码，成功回 `Ok.` 并设置 `SID` cookie，失败回 `Fails.`；
- 之后所有请求带 `Cookie: SID=...` 才放行，否则 `403`；也接受 `Authorization: Bearer <BRIDGE_PASSWORD>`；
- `SID` 是代理自己签的随机会话 id（不是 qB 的 SID），24 小时滑动过期：每次带它请求就续期，闲置 24 小时才失效，存活会话存在内存里，重启代理即全部作废；
- 没有任何匿名接口，`/api/v2/app/version` 这类探活也要先登录；
- 默认账号密码都是 `admin`，用 `BRIDGE_USERNAME` / `BRIDGE_PASSWORD`（或 `--username` / `--password`）覆盖；**登录校验始终开启**，留空会回落到 `admin`，不存在“不验证”的模式。

## Configure Systemd Service

上面的命令会一直在前台运行，可以使用 Systemd 配置成 daemon 在后台自动运行

移动 binary 到 `/usr/bin`

```bash
$ sudo mv fnos-qb-bridge /usr/bin/
```

将以下配置写入到 `/etc/systemd/system/fnos-qb-bridge.service`，可自行修改命令参数

```
[Unit]
Description=fnOS qBittorrent Proxy Service
Before=dlcenter.service

[Service]
ExecStart=/usr/bin/fnos-qb-bridge
Restart=always

[Install]
WantedBy=multi-user.target
```

启用服务

```bash
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now fnos-qb-bridge
```

查看服务状态，成功运行

```bash
$ sudo systemctl status fnos-qb-bridge
● fnos-qb-bridge.service - fnOS qBittorrent Proxy Service
     Loaded: loaded (/etc/systemd/system/fnos-qb-bridge.service; enabled; preset: enabled)
     Active: active (running) since Mon 2024-10-21 23:09:34 CST; 4s ago
   Main PID: 1801543 (fnos-qb-bridge)
      Tasks: 6 (limit: 9495)
     Memory: 6.0M
        CPU: 122ms
     CGroup: /system.slice/fnos-qb-bridge.service
             └─1801543 /usr/bin/fnos-qb-bridge

Oct 21 23:09:34 fnOS systemd[1]: Started fnos-qb-bridge.service - fnOS qBittorrent Proxy Service.
Oct 21 23:09:34 fnOS fnos-qb-bridge[1801543]: proxy running on 127.0.0.1:8080
```

### Docker 部署

见 [Docker-Install.md](/Docker-Install.md).
