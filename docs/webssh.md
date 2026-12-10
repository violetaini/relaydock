# Agent WebSSH

在主导航打开「插件市场」，点击 Agent WebSSH 卡片右下角的「安装」。市场目录和终端代码来自 [RelayDock 官方插件仓库](https://github.com/violetaini/relaydock-plugins)。WebSSH 默认处于未安装状态。标准 Linux Agent 默认允许连接。Windows 和 OpenWrt 需在设备本机启用终端。

连接终端后，拖选文字并右键即可复制，复制成功后会清除选区。未选中文字时右键会粘贴剪贴板内容，首次使用时浏览器可能会询问权限。主控会在打开终端时校验并更新已安装的 WebSSH 插件。

文件浏览器默认收起。点击「文件管理」后，桌面端会在终端右侧显示路径栏、文件工具和列表，窄屏会切换到文件视图。收起文件浏览器即可回到当前终端。

创始管理员可以在「服务管理 → Agent 管理 → 终端」为单台服务器开关 WebSSH，也可以在市场卡片全局关闭或卸载。卸载会移除安装包、隐藏终端入口并结束会话。终端与远程文件管理可同时连接，身份验证由主控处理。

创始管理员为安装时创建的第一位管理员。旧数据库首次升级时按账号创建时间和插入顺序固定当前记录中最早的管理员。改名会保留创始身份。账号被停用、降权或删除后，终端权限不会传给其他管理员。只有有效的创始管理员浏览器登录会话可以配置和连接 WebSSH。完整备份包含身份和两步验证数据，下载和恢复也仅向创始管理员会话开放。

## 节点本机开关

标准 Linux 可用 root 创建 `/etc/relaydock-agent/webssh.yaml`，权限设为 `0600`。设置 `false` 会关闭终端，设置 `true` 或移除文件会恢复本机许可。Windows 和 OpenWrt 使用以下配置显式启用 WebSSH。

```yaml
webssh_enabled: true
```

- OpenWrt 使用 `/etc/relaydock-portable/webssh.yaml`，文件须归 root 所有且权限为 `0600`。
- Windows 在 `%ProgramFiles%\RelayDock-Agent` 中创建 `webssh.yaml`。文件所有者须为 Administrators 或 SYSTEM。使用安装目录继承的权限，仅允许这两个身份访问。管理员可在文件属性的「安全 → 高级」中检查所有者。

建议用同一目录中的临时文件完成编辑，然后原子替换。文件内容或权限不符合要求时，节点会关闭 WebSSH。Agent 会定期读取本机配置，无需重启。面板和本机的开关分别生效，任意一处关闭都会终止对应终端。

## 运行环境

- 面板和 Agent 使用受信任的 HTTPS。反向代理应保留面板 Host 并支持 WebSocket Upgrade。
- Agent 须配置主控公钥并使用加密控制连接。标准 Linux 的 Agent YAML 凭据文件须归 root 所有且权限为 `0600`。
- 标准 Linux 自 Agent v0.4.22 起通过 systemd 启动 root 终端。OpenWrt 通过 procd 和支持清理进程的 cgroup v2 运行 root 终端。
- Windows 10 1809、Windows Server 2019 及更新版本使用 ConPTY 启动 Windows PowerShell。终端继承 Agent 的运行身份，标准安装为 SYSTEM。Windows 和 OpenWrt 提供终端会话。文件管理需由 Agent 单独提供相应能力。
- 每个节点同时允许一个终端，主控最多允许 16 个节点的终端同时连接。同一创始管理员再次打开同一节点时，新终端接管该节点的会话。空闲 10 分钟或连接达到 1 小时后结束会话。主控保留会话生命周期和开关变更的审计元数据。终端输入、输出和连接票据不写入应用审计。

首次部署时可验证终端打开、初始工作目录、运行身份，以及断开后子进程的清理。
