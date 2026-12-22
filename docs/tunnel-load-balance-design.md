# 隧道负载均衡与故障转移设计

状态：设计稿（2026-12-22），基于 v0.6.170 代码。

## 背景与目标

现有隧道是跳链模型：`TunnelTemplate.Hops[]` 每跳一台服务器，转发规则实例化为
`UserForwardHop[]`，每跳由 Guard 在节点 Xray 上部署一个 dokodemo-door 入站，
单目标转发到下一跳（`internal/expiryguard/tunnels.go: tunnelInbound`）。

目标：任意一跳可扩展为并行成员组（如 A 变为 A+D），支持：

- **故障转移**：主成员故障时新连接自动切到备成员，恢复后回切；
- **负载均衡**：新连接按轮询/权重分发到组内健康成员；
- **端口不变**：入口端口、每跳监听端口、下一跳目标端口在切换前后完全一致，
  切换不重新部署、不影响存量连接。

参考：flux-panel（GOST）的多目标 + strategy（fifo/round-robin）模型；
Xray 原生 routing balancer + observatory 健康观测。

## 核心决策：选路在数据面，用 Xray balancer

不在面板做切换（面板感知故障太慢、且切换要重新部署）。每跳的 dokodemo 入站
保持不变，新增一层 Xray 路由：

```
dokodemo inbound (tag=hop, port=固定)
  -> routing rule (inboundTag=hop) -> balancer (tag=hop-lb)
       strategy: leastPing / random / roundRobin（按策略映射）
       selector: [hop-out-0, hop-out-1, ...]
  -> outbound[i]: freedom, redirect = member[i].host:member[i].port
```

- 故障转移 = balancer `leastPing` + observatory 探活（或 `fallbackTag` 指向主成员，
  全部不健康时兜底）；成员按优先级排序，探活失败自动摘除。
- 负载均衡 = `roundRobin`（权重通过重复 outbound 或 weights 表达，视 Xray 版本支持）。
- 健康检查：Xray observatory 对每个 outbound 周期探活（probeURL 用下一跳端口的
  TCP/HTTP 探测，interval 10s），结果驱动 balancer 摘除/恢复，带防抖
  （连续失败摘除、恢复后冷却再回切）。
- 存量连接不受切换影响（Xray 按连接选路）；UDP 按会话选路，同一会话不跳变。

备选方案（不采用）：Guard 用 nftables DNAT 做权重/故障切换——需要 Guard 维护
健康状态机和规则重写，与现有 ACL/限速 nft 规则叠加复杂，且 UDP 会话粘性难保证。

## 端口不变性

- 入口端口：转发规则创建时分配，终身不变。入口跳成组时，组内每台都监听同一
  入口端口，订阅生成同端口的多个地址节点。
- 跳监听端口：跳组创建时为每个成员预分配并全部部署监听（备成员平时无流量但
  已就绪），切换只是上一跳 balancer 改选 outbound，不动任何监听。
- 目标端口统一：组内成员监听同一逻辑端口（面板分配池保证同机不冲突；
  不同机器同端口无冲突），上一跳所有 outbound 的 redirect 端口一致。
- 成员增删只部署/回收该成员自己的入站，不影响入口端口和其他成员。

## 数据模型变更

```go
// TunnelTemplateHop 增加组语义（兼容旧数据：单成员组 = 现状）
type TunnelTemplateHop struct {
    Position int
    Strategy string // "single" | "failover" | "round_robin" | "weighted"
    Members  []TunnelHopMember
}
type TunnelHopMember struct {
    ServerID   int64
    Priority   int // failover 顺序，越小越优先
    Weight     int // 负载权重，默认 1
    ConnectHost string
}
```

- 存储：新表 `tunnel_template_hop_members`；旧 `server_id` 列保留作首成员镜像，
  迁移时把现有每跳转为单成员组，行为不变。
- `UserForwardHop` 同步扩展为成员行：每成员一行（各自 ResourceID/Tag/ListenPort/
  ObservedState），新增 `group_position` + `member_index`；计费仍按规则总量，
  成员流量从各成员入站统计汇总。
- SourceCIDRs：下一跳成员的来源白名单 = 上一跳组全部成员 IP（任一成员都可能
  发起连接），部署时取并集。

## 部署链路变更

1. Guard `TunnelApplyRequest` 增加 `targets[]`（host/port/priority/weight）与
   `strategy`；旧字段 `target_ip/target_port` 保留兼容（单目标时等价）。
2. Guard 生成 Xray 配置：dokodemo 入站 + routing rule + balancer + freedom
   outbounds + observatory；通过现有 Agent inbound mutation 通道下发，
   路由/出站部分需要 Agent 支持原子替换整组（新增 action 或复用现有
   outbound 管理接口，实施时核对）。
3. 面板 `tunnelSpec` 按跳组生成 spec：上一跳 spec 的 targets = 下一跳组全部
   成员（host=成员 ConnectHost/IP，port=统一逻辑端口）。
4. 状态回传：Guard status 增加每 target 健康与当前选中，面板展示成员健康、
   切换事件进审计日志并可 TG 通知。

## 策略语义

| 策略 | Xray 映射 | 语义 |
| --- | --- | --- |
| failover | leastPing + fallbackTag=主成员 | 优先主成员，探活失败摘除切备，恢复冷却后回切 |
| round_robin | roundRobin | 健康成员间轮询新连接 |
| weighted | roundRobin + weights | 按权重比例分发 |
| least_conn（二期） | leastLoad | 按负载分发 |

全成员不健康时：failover 走 fallbackTag（宁可尝试主成员也不直接拒绝）；
负载策略在健康集为空时退化为全集轮询，避免全断。

## 分期

1. **一期**：中间跳 + 出口跳成组；failover + round_robin；Guard 多目标 +
   observatory；面板隧道编辑器跳组成员管理（加/删/排序/权重）与健康展示；
   旧隧道自动迁移为单成员组，零行为变化。
2. **二期**：入口跳成组（订阅多地址同端口节点）、weighted/least_conn、
   延迟优先（复用探针延迟数据）、切换 TG 通知。

## 风险与验证

- Xray 版本对 balancer strategy/observatory 的支持需在节点实测（leastPing、
  roundRobin、fallbackTag 均为 Xray 长期功能，仍要真机验证）。
- Agent 配置下发通道需支持 routing/outbound 原子更新且不重启 Xray 断流；
  若只能重启，切换部署窗口要避开存量连接或接受短暂中断（仅部署时，非故障时）。
- UDP 探活：observatory 为 TCP/HTTP 探测，UDP-only 隧道以 TCP 探活近似。
- 验证：双成员跳组真机演练——杀主成员进程看新连接切换、恢复看回切、
  入口端口全程不变、存量长连接不断。
