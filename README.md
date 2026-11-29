# fnos-qb-proxy

## What is it?

fnOS 中自带了一个下载器（基于 qBittorrent 和 Aria2），但默认关闭了 WebUI，且采用动态密码。这使得我们无法在外部连接 fnOS 中的 qBittorrent（e.g. 接入 MoviePilot 或 NasTools 等）

该项目是一个简单的代理，能绕过这些限制，提供在外部访问 fnOS 的 qBittorrent 的能力同时不影响 fnOS 自身的下载器运行

## 新版 fnOS 的密码脱敏

较新的 fnOS 会把下载器启动参数里的 `--webui-password` 替换成 `********`，从命令行已经拿不到真实密码。本项目改为从 `dlcenter` 进程内存里的登录请求体中提取当前密码；内存里同时存在历史密码时，会逐个尝试并缓存 60 秒，下载中心重启换了密码后能自动恢复。

带来的要求：

- 需要 **root**（容器里则是 `--pid host` + `SYS_PTRACE` + `apparmor=unconfined`，见 [Docker 部署说明](./Docker-Install.md)）；
- 因此不再提供密码配置项：代理始终从内存取当前密码，客户端登录时填任意用户名/密码都能通过（登录请求会被替换成真实凭据）。

## Get Started

### Manual Install

下载 binary 到 fnOS 节点上

```bash
$ wget https://github.com/xxxuuu/fnos-qb-proxy/releases/download/v0.1.0/fnos-qb-proxy_linux-amd64 -O fnos-qb-proxy
$ chmod +x fnos-qb-proxy
```

```bash
$ fnos-qb-proxy -h
NAME:
   fnos-qb-proxy - fnos-qb-proxy is a proxy for qBittorrent in fnOS

USAGE:
   fnos-qb-proxy [global options] command [command options]

COMMANDS:
   help, h  Shows a list of commands or help for one command

GLOBAL OPTIONS:
   --debug, -d                 (default: false)
   --port value                proxy running port (default: 8080)
   --help, -h                  show help
```

运行后，访问 `http://{host}:8080` 即可进入 qBittorrent WebUI，无需输入正确密码（登录请求会被替换成从 dlcenter 内存里取到的真实凭据）；`--port` 修改运行端口

```bash
$ ./fnos-qb-proxy
proxy running on port 8080
```

### Configure Systemd Service

上面的命令会一直在前台运行，可以使用 Systemd 配置成 daemon 在后台自动运行

移动 binary 到 `/usr/bin`

```bash
$ sudo mv fnos-qb-proxy /usr/bin/
```

将以下配置写入到 `/etc/systemd/system/fnos-qb-proxy.service`，可自行修改命令参数

```
[Unit]
Description=fnOS qBittorrent Proxy Service
Before=dlcenter.service

[Service]
ExecStart=/usr/bin/fnos-qb-proxy
Restart=always

[Install]
WantedBy=multi-user.target
```

启用服务

```bash
$ sudo systemctl daemon-reload
$ sudo systemctl enable --now fnos-qb-proxy
```

查看服务状态，成功运行

```bash
$ sudo systemctl status fnos-qb-proxy
● fnos-qb-proxy.service - fnOS qBittorrent Proxy Service
     Loaded: loaded (/etc/systemd/system/fnos-qb-proxy.service; enabled; preset: enabled)
     Active: active (running) since Mon 2024-10-21 23:09:34 CST; 4s ago
   Main PID: 1801543 (fnos-qb-proxy)
      Tasks: 6 (limit: 9495)
     Memory: 6.0M
        CPU: 122ms
     CGroup: /system.slice/fnos-qb-proxy.service
             └─1801543 /usr/bin/fnos-qb-proxy

Oct 21 23:09:34 fnOS systemd[1]: Started fnos-qb-proxy.service - fnOS qBittorrent Proxy Service.
Oct 21 23:09:34 fnOS fnos-qb-proxy[1801543]: proxy running on port 8080
```

### Docker 部署

见 [Docker-Install.md](/Docker-Install.md).
