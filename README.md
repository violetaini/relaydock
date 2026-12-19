<div align="center">
  <img src="docs/assets/avatar.webp" alt="RelayDock" width="120" />

# **RelayDock**

[![Release](https://img.shields.io/github/v/release/violetaini/relaydock?style=for-the-badge&logo=github)](https://github.com/violetaini/relaydock/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/violetaini/relaydock/build.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/violetaini/relaydock/actions/workflows/build.yml)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?style=for-the-badge&logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-MIT-2ea44f?style=for-the-badge)](LICENSE)

多服务器 Xray 节点、用户授权与订阅管理面板

[功能](#核心功能) · [快速安装](#快速安装) · [更新](#更新已安装的-relaydock) · [Docker](#docker) · [源码构建](#源码构建) · [项目状态与进展](docs/project-status.md) · [前端项目](https://github.com/violetaini/relaydock-frontend)
</div>

RelayDock（旧名 Arcway）面向合租节点和小型代理服务运营场景。二进制、systemd 服务、数据目录 `/etc/arcway/` 与 `ARCWAY_*` 环境变量仍保留旧名以兼容存量部署，正在分期迁移到 RelayDock 命名；新部署看到这些旧名属正常现象。管理员集中接入服务器、授权用户可使用的服务器与有效期；用户在授权范围内自助创建节点，面板统一处理订阅、流量、限速和生命周期。

> [!WARNING]
> ### ⚠️ 免责声明 (Disclaimer)
> 本项目（RelayDock）及相关资源仅供**学术研究、网络架构验证、合规自动化运维与个人技术探索**之用。
> 
> 1. **合规使用义务**：使用者在下载、安装、部署或使用本软件时，必须严格遵守自身所在国家/地区以及服务器物理/网络托管所在地的所有法律法规、行业规范及网络安全合规要求。
> 2. **禁止非法用途**：严禁将本软件用于任何危害国家安全、侵犯他人隐私或权益、非法侵入计算机信息系统、未经许可从事非法跨境联网、未授权代理运营或其他违反法律法规与公序良俗的行为。若使用者的行为或所在司法辖区法律禁止此类工具的使用，**必须立即停止下载、安装、运行或传播本软件**。
> 3. **无保证与责任免除**：本软件基于开源协议按「现状」（AS IS）提供，开发者、维护者及贡献者明确声明不提供任何明示或暗示的担保。在任何情况下，因使用、误用、滥用或无法使用本软件所导致的任何直接、间接、偶然、特殊、惩罚性或附带的损失（包括但不限于商业损失、数据损坏、硬件故障、行政处罚或法律诉讼），开发者均不承担任何连带或赔偿责任，所有风险完全由使用者个人独自承担。

> [!IMPORTANT]
> RelayDock 会管理远端 Xray、Nginx、证书和防火墙配置。请先备份现有服务，仅在自己拥有或获准管理的服务器上使用。

## 核心功能

- 多服务器集中管理，以及入站、出站、路由、Xray 配置和服务控制
- 按用户授权可用服务器、有效期和具体协议组合；用户在授权范围内自助创建节点
- VLESS、VMess、Trojan、Shadowsocks 2022、Hysteria2、SOCKS5、HTTP、WireGuard 等常见协议
- TCP、WebSocket、gRPC、TLS、REALITY 等常用组合，并兼容 AnyTLS 等订阅节点
- 直接创建 WireGuard 入站；客户端密钥加密保存为普通节点，可用于节点管理、套餐、订阅、分享和二维码
- 1 至 8 跳 TCP/UDP 隧道和 Tunnel（任意门），各跳可使用相同端口
- 主控和受管服务器均可安装、控制并运行 Ookla Speedtest CLI
- 用户、套餐、订阅、模板、规则、可编辑 DNS 凭据、证书和 DDNS 管理
- 上传、下载或双向流量计费，以及流量、速率和设备限制
- 节点 Agent、到期守卫、端口防火墙同步、日志与通知
- 公开探针实时监控、秒级控制台刷新，以及可配置的项目名称、Logo 和浏览器图标
- 带清单、校验和、健康门槛和自动回滚的完整产品一键更新
- 内嵌 RelayDock Console，单个后端即可提供完整管理界面

## 运行环境

一键安装脚本当前适用于以下环境：

| 项目 | 支持范围 |
| --- | --- |
| 操作系统 | Debian / Ubuntu，使用 `apt` 与 `systemd` |
| CPU 架构 | AMD64 (`x86_64`) / ARM64 (`aarch64`) |
| 权限 | `root`，或可使用 `sudo` 的用户 |
| 网络 | 可访问 GitHub API、Release 与 Raw 内容 |

其他 Linux 发行版可以从源码运行，但不在当前安装脚本的支持范围内。

## 快速安装与一键管理

安装器支持主流 Linux 发行版（Debian / Ubuntu / CentOS / Rocky / AlmaLinux / Alpine / Arch），自动适配 AMD64 (`x86_64`) 与 ARM64 (`aarch64`) 架构。

在终端执行以下一键命令即可启动安装与管理：

```bash
curl -fsSL https://github.com/violetaini/relaydock/releases/latest/download/quick-install.sh | sudo bash
```

或者使用主安装脚本：

```bash
curl -fsSL https://github.com/violetaini/relaydock/releases/latest/download/install.sh | sudo bash
```

### ⚡ 终端快捷运维命令

安装完成后，脚本会自动注册系统快捷命令，您可以在 SSH 终端**随时随地**输入：

```bash
relaydock
```

即可调出完整的交互式管理控制台，支持实时监控系统状态、运行端口、公网访问地址，并执行以下操作：

- **1 ~ 4**：安装 / 平滑更新 / 覆盖修复 / 卸载面板
- **5 ~ 9**：启动 / 停止 / 重启 / 运行状态 / 实时日志
- **10 ~ 12**：修改面板监听端口 / 本地重置管理员密码 / 修复终端快捷命令

你也可以直接带参数执行快捷命令，适合自动化脚本与快速运维：

```bash
relaydock status                 # 查看当前服务状态与系统信息
relaydock restart                # 重启控制端服务
relaydock log                    # 实时追踪运行日志 (Ctrl+C 退出)
relaydock port 18080             # 修改面板监听端口为 18080 并自动放行防火墙
relaydock reset-password         # 本地救急重置管理员密码
relaydock update                 # 平滑升级到最新版本
relaydock reinstall              # 覆盖修复当前版本（保留数据）
relaydock uninstall              # 卸载面板（默认保留数据）
```

安装完成后请通过浏览器访问：

```text
http://<你的服务器公网IP>:12889
```

> [!NOTE]
> 首次访问会进入初始化向导，由您创建第一个管理员账号。
> 本机系统防火墙（UFW / Firewalld / iptables）已自动放行对应端口；若您使用的是阿里云、腾讯云、华为云、甲骨文、AWS 等云服务器，请务必前往【云控制台 - 安全组 / 网络规则】放行 TCP 对应端口！

## 更新已安装的 RelayDock

更新前请在面板下载加密备份并阅读 Release Notes。一次发布只选择一种更新路径，切勿同时运行面板更新和命令行更新。

| 实例 | 使用的更新方式 |
| --- | --- |
| Linux 裸机 / systemd，面板可正常访问 | **面板完整更新**（推荐） |
| 旧版、未完成产品发布迁移，或面板不可访问 | **命令行兼容更新** |
| Docker Compose | 在宿主机更新镜像 |

### 面板完整更新（推荐）

管理员进入 **系统设置 → 系统更新**，依次点击 **检查更新** 和 **立即更新**。仅当页面显示可更新时执行；它适用于 Linux 裸机 / systemd 和带 `relaydock-release-manifest.json` 的正式产品发布。

面板会校验产品清单、资产、架构和 API 协议，再以单一事务更新受管组件；健康检查失败会自动回滚。内嵌前端随控制端二进制一起更新；外置前端只有使用受管的 `current -> releases/<release-id>` 目录时，才会在同一事务中更新。普通静态目录会被拒绝，不会被覆盖。

更新时页面会短暂断开，服务恢复后重新加载即可。旧版或未完成产品发布迁移的实例建议先执行下方命令；外置前端仍需先迁移到受管目录。

### 命令行兼容更新

用于旧版迁移、面板暂时不可用或按安装脚本维护的裸机 / systemd 实例：

```bash
curl -fsSL https://github.com/violetaini/relaydock/releases/latest/download/install.sh | sudo bash -s -- update
```

脚本先校验 `checksums.txt`，再更新控制端、守卫和测速资产，并保留现有端口与数据。Agent 仅由节点接入脚本从同版本 GitHub Release 直接下载。它**不会**替换外置前端，也不会执行产品清单、API 协议和网页健康检查事务；成功迁移后，后续稳定版本优先在面板更新。

### Docker Compose 更新

在保存 `docker-compose.yml` 的宿主机目录执行：

```bash
docker compose pull
docker compose up -d
docker compose ps
```

面板不会在容器内原地更新。完整的迁移、外置前端、回滚、故障处理和发布维护说明见 [更新与发布运维手册](docs/operations/update-runbook.md)。

## Docker

需要 Docker Engine 和 Docker Compose v2。仓库中的 Compose 使用主机网络，以便面板管理动态节点端口、Nginx、ACME 和 Agent 回连。

```bash
git clone https://github.com/violetaini/relaydock.git
cd relaydock
docker compose pull
docker compose up -d
```

查看状态与日志：

```bash
docker compose ps
docker compose logs -f arcway
```

默认镜像为 `ghcr.io/violetaini/relaydock:latest`，支持 AMD64 和 ARM64。Compose 将数据库目录映射到当前目录的 `data/`；升级或删除容器前，仍建议先从面板下载加密备份。

## 端口与数据

| 用途 | 默认值 | 说明 |
| --- | --- | --- |
| 面板 HTTP/API | TCP `12889` | 可在安装时修改，生产环境建议经 HTTPS 反向代理访问 |
| HTTPS / ACME | TCP `80`、`443` | 仅在启用证书、HTTP-01 或内置 Nginx 时需要 |
| 节点与 Agent | 按配置分配 | 在面板创建服务器和节点时确定，按实际协议开放 TCP/UDP |
| 用户转发端口 | 模板指定的 TCP/UDP 范围 | 范围只限制可选端口，不会预占；各跳可以使用同一个端口 |

裸机安装的数据库、订阅和运行数据都位于 `/etc/arcway/`。推荐使用面板的加密备份功能；进行系统迁移或人工备份时，应先停止服务再复制整个目录：

```bash
sudo systemctl stop arcway
sudo cp -a /etc/arcway /path/to/backup/arcway
sudo systemctl start arcway
```

备份中含管理员资料、节点凭据和密钥，请加密保存并限制访问权限。

## 部署建议

- 为面板配置 HTTPS，并使用独立的高强度管理员密码和两步验证。
- `master_url` 应填写节点能够直连的 HTTPS 源站地址。使用 CDN 时，建议为节点控制单独准备 DNS-only 域名。
- 面板位于 NAT 后或公共域名经过 CDN 时，可通过 `ARCWAY_PANEL_IPS` 指定远端服务器实际看到的面板出口地址。
- 远端节点安装命令依赖 `curl` 和可用的 `nftables`；接管外置 Xray 或 Nginx 前，请先确认原服务和配置有效。
- 转发管理依赖节点到期守卫和 `nftables`。控制面离线时，未续租的转发会在五分钟内自动撤下。
- 仅开放实际需要的面板、Agent 和节点端口，并定期检查日志、更新版本和下载备份。

## 源码构建

后端需要 Go 1.26。仓库已提交审核过的前端构建快照到 `internal/web/dist/`，因此单独检出后端即可测试和构建。

```bash
git clone https://github.com/violetaini/relaydock.git
cd relaydock
go mod verify
go test ./...
go build -trimpath -o arcway ./cmd/server
PORT=12889 DATABASE_PATH=./data/arcway.db ./arcway
```

也可以执行 `./build.sh` 构建发布用二进制。

## 前后端关系

- [relaydock](https://github.com/violetaini/relaydock) 是主仓库，提供 API、远端管理能力、安装与发布，并内嵌 Web 控制台。
- [relaydock-frontend](https://github.com/violetaini/relaydock-frontend) 是独立的 React / TypeScript 前端源码。
- [relaydock-agent](https://github.com/violetaini/relaydock-agent) 是受管服务器 Agent 源码；节点安装器从 [`relaydock`](https://github.com/violetaini/relaydock/releases) 同版本 GitHub Release 直接取得已校验二进制。

发布新前端时，先在前端仓库执行 `npm ci --include=dev && npm run build`，再用生成的 `dist/` 整体替换本仓库的 `internal/web/dist/`。不要手工编辑已构建的哈希资源。

### 前端快速发布

生产主控可通过 `ARCWAY_WEB_ROOT` 从磁盘加载完整前端版本；目录不可用或校验失败时会自动回退二进制内嵌页面。推荐使用不可变版本目录和一个稳定软链：

```text
/opt/arcway/web/
├── releases/<release-id>/
├── previous -> releases/<previous-release-id>
└── current  -> releases/<release-id>
```

在 systemd 的环境文件中配置一次并重启主控：

```bash
ARCWAY_WEB_ROOT=/opt/arcway/web/current
# 可选：面板产品更新会额外验证 Nginx 实际提供的前端元数据
ARCWAY_UPDATE_WEB_HEALTH_URL=https://panel.example.com/relaydock-release.json
systemctl restart arcway
```

此后，兼容的外置前端发布可在面板的“系统更新”中原子切换；手工发布时也不需要重新编译 Go 后端或重启服务。在后端仓库运行：

```bash
./scripts/deploy-frontend.sh --host CONTROL_PLANE --port 22
```

脚本会执行前端生产构建、上传并校验完整版本，然后原子切换 `current`。旧版本会保留；回滚同样不重启服务：

```bash
./scripts/deploy-frontend.sh rollback --host CONTROL_PLANE --port 22
```

可通过 `ARCWAY_DEPLOY_HOST`、`ARCWAY_DEPLOY_PORT`、`ARCWAY_DEPLOY_USER`、`ARCWAY_FRONTEND_DIR` 和 `ARCWAY_WEB_DEPLOY_ROOT` 设置发布脚本的默认参数。主控进程的 `ARCWAY_WEB_ROOT` 则指向版本根目录下的 `current` 软链。

### 当前版本与验收记录

当前正式产品版本为 [`v0.6.18`](https://github.com/violetaini/relaydock/releases/tag/v0.6.18)。该版本将控制端、前端、到期守卫和 Speedtester 绑定到同一个产品发布清单，要求清单、Git 标签、后端版本和 API 协议一致。受管 Agent 保留为该 Release 的下载资产，但只由节点安装脚本从 GitHub 直接下载并校验同版本 `checksums.txt`。每个 GitHub Release 还会附带对应版本的中文更新说明，说明具体变更和更新方式。

完整的架构、组件边界、发布事务、生产验收、已知限制和后续维护检查项见
[项目状态与发布进展](docs/project-status.md)。

## 免责声明与使用条款 (Disclaimer & Terms of Use)

凡以任何方式获取、下载、安装、运行或使用本软件（RelayDock 及其配套 Agent、前端组件与衍生脚本）的个人或组织（以下简称“使用者”），均被视为已仔细阅读并完全接受本条款的全部内容：

1. **学术研究与技术验证目的限定**：
   本项目系作为分布式网络并发传输、容器化编排、多租户自动化授权与服务器集群健康监控的技术验证案例进行开发与研究。**本项目不提供任何网络节点，不提供任何翻墙或网络代理服务，不提供任何商业化服务器资源，亦严禁用于任何违法活动**。
2. **用户守法自律与行为合规**：
   使用者应确保其使用行为完全处于合法、授权且合规的业务范围内。严禁将本软件用于任何危害网络安全、未授权访问或渗透他人计算机网络、非法分发受保护内容或从事无证电信运营等违法犯罪行为。
3. **第三方依赖与开源组件**：
   本软件引用的第三方开源组件（如 Xray-core、Nginx、Mihomo 等）各自遵循其原始开源协议。使用者在引入或调用相关组件时，需严格遵守各上游项目的许可条款与适用政策。
4. **无保证与责任限制**：
   本软件按「现状」（AS IS）提供，不包含任何明示或暗示的担保（包括但不限于适销性、特定用途适用性或无侵权担保）。因使用者个人配置失误、凭据泄露、服务被攻击、云厂商封禁或违反监管法规所产生的一切直接或间接后果，均由使用者自行独立承担，与本项目的开发者和维护团队无任何关联。

## 许可

RelayDock 采用 MIT 许可，完整许可与版权声明保留在 [LICENSE](LICENSE) 中。

## 第三方致谢

RelayDock 的真实协议链路测试使用官方 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) `v1.19.28` 独立可执行组件。Mihomo 依 [GNU GPLv3](https://github.com/MetaCubeX/mihomo/blob/Meta/LICENSE) 发布，对应版本源码与发行文件见 [v1.19.28 Release](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.28)。

RelayDock 后端最初基于 [iluobei/miaomiaowuX](https://github.com/iluobei/miaomiaowuX) 的公开代码继续开发。项目基线记录于 2026-07-18，对应公开版本 `v0.3.4` 和提交 `25fdc3ee457cc555940881566813e9597ab05bdd`；感谢原作者的开源工作，其版权声明和 MIT 许可保留在仓库根目录的 [LICENSE](LICENSE) 中。

`internal/proxyparser` 包含从 `github.com/MMWOrg/mmwX-plugins/proxyparser` `v0.1.3` 本地化并继续维护的代码。依照其 MIT 许可，保留原版权声明与许可全文如下：

```text
MIT License

Copyright (c) 2026 MMWOrg

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
