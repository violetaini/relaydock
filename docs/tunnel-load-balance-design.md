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

## 设计复查修正（2026-12-22）

逐项核对现有实现后修正以下问题，原稿对应段落以本节为准：

1. **健康探活不能穿透到最终目标**：observatory 的 probeURL 经 outbound 发出，
   若 redirect 到下一跳 dokodemo 端口，探活流量会被继续转发到链路末端，
   既污染目标、判定也不准（测的是全链路而非该成员）。
   修正：每个成员 Guard 暴露专用健康端点（复用 Guard 现有 HTTP 服务，
   `GET /v1/health`，仅允许上一跳组 IP 来源），observatory probeURL 指向
   成员 Guard 健康端点；或由 Guard 本地 TCP 探活下一跳监听端口后经 Xray API
   调整 balancer。实施时二选一真机验证，优先前者（纯 Xray 原生）。
2. **双向隧道**：现有隧道有双向模式（reverse hops）。跳组成员在正反两个方向
   必须一致：同一组在反向链路中位置镜像，策略独立配置但成员集合相同；
   部署时正反 spec 分别生成，端口分配互不冲突（反向入口端口独立）。
3. **同机多组端口冲突**：同一服务器可同时是多个跳组的成员。逻辑端口统一
   只在组内成立；面板端口分配池按「服务器+端口」全局查重，组内统一端口
   若在某成员机上被占，整组换一个统一端口，不允许成员间端口不一致。
4. **来源白名单并集的时序**：成员增删时，下一跳 SourceCIDRs 必须先更新
   （加新成员 IP）再部署新成员转发，删除时先停成员再收白名单，
   避免新成员流量被 ACL 误杀或已删成员仍可达。
5. **UDP 会话粘性**：Xray balancer 按连接选路，UDP 以伪会话为单位；
   需验证同一 UDP 会话不跳成员（游戏/QUIC 敏感），真机用长会话 UDP 流验证。
6. **计费防重复**：成员流量汇总只作看板，计费仍只在入口统计一次
   （与现有「仅入口统计一次」一致），负载分发不改变计费口径。
7. **全成员故障**：failover fallbackTag 指向主成员；round_robin 健康集为空
   时退化全集。面板状态显示「组内全部异常」而非误报正常。
8. **旧 Agent/Guard 兼容**：targets[] 为新增字段，旧 Guard 忽略未知字段会
   只用单目标——面板下发前校验 Guard 版本，不支持的节点禁止加入跳组并明确报错，
   不能静默降级为单成员。

## UI 设计（简单、美观、适配现有动态图）

现有转发页已有动态链路图（`fm-flow-visualizer`：节点圆标 + 光束动画
`fm-flow-beam` + 状态徽章）和路线编辑器（`fm-route-editor-list`）。
跳组 UI 在这两者上扩展，不新造视觉语言：

- **路线编辑器**：每一跳渲染为一个跳组卡片。单成员时与现在完全一致
  （一行服务器 + 上移/下移/移除）；卡片右下角一个低调的「+ 添加并行成员」
  文字按钮，点开才出现成员行与策略选择（故障转移/负载均衡分段开关），
  默认不增加任何视觉负担。成员行：服务器名、优先级序号（可拖或上下箭头）、
  权重（仅负载模式显示）、移除。策略说明一句话小字，不堆表单。
- **动态链路图**：跳组在图上渲染为纵向堆叠的成员节点（同一列），
  光束动画分叉到每个健康成员：主成员光束正常亮度，备成员（故障转移模式）
  光束暗淡/虚线表示待命，故障成员节点变红且光束停止，切换后光束自动
  改道到新主成员。负载模式下各成员光束按权重比例调整粗细/速度。
  成员节点复用 `fm-flow-node` 样式，健康状态点与现有徽章同色系。
- **列表 RouteLine**：跳组显示为 `A+D` 合并胶囊，悬停展开成员与策略；
  单成员保持原样。
- **状态反馈**：成员健康变化时动态图节点颜色与徽章实时更新（复用现有
  状态轮询），故障切换在图上以光束改道直观呈现，不弹打扰式通知；
  TG 通知二期可选。
- 移动端：跳组卡片成员行纵向堆叠，动态图横向滚动（现有 track 已支持），
  分段开关全宽。

## 故障转移灵敏度（2026-12-22 真机验证后修正）

要求：成员一断，新连接尽快切到备成员（目标 ≤2 秒）。

真机验证结论（Xray 26.11.9）：
- `leastPing` 按延迟选路，不保证主备优先级（备成员延迟低时会先走备）；
- `leastLoad` + costs 能保优先级，但成员死亡后不摘除（持续报错）；
- `roundRobin` + observatory 能摘除死亡成员，但语义是负载不是主备。

修正方案：**Guard 本地高频健康检查 + balancer 目标覆盖**：
- Guard 对每成员每 500ms 做 TCP 探活（拨号超时 800ms），连续 2 次失败
  （约 1 秒）判定故障，连续 2 次成功判定恢复（回切带 5 秒冷却防抖）；
- 判定变化时经 Xray RoutingService `OverrideBalancerTarget` 把 balancer
  目标切到当前最高优先级健康成员，立即生效、不重启、不动端口；
- burstObservatory（interval 1s）作为第二信号源与负载策略的健康集来源；
- 负载模式（roundRobin）同样吃 Guard 健康集：故障成员从 selector 摘除，
  恢复后加回；
- 存量连接不断（只影响新连接选路）；客户端重连即走新成员。

## 二期入口跳组实施记录（2026-12-23，后端）

入口跳可多成员（双入口同端口）：每入口成员同入口端口部署入站，targets 为
下一跳组成员（单跳时为目标本身）；下一跳 SourceCIDRs 为全部入口成员 IP 并集；
端口分配按全部入口成员机全局查重（同端口须在每台入口机都空闲），改指定入口
端口时全部入口成员一起迁移、任一冲突整单回滚。单跳多成员仍为单体，只能单向；
双向镜像时正向入口组成为反向出口组（成员/策略一致）。

计费只在入口统计一次：入口组各成员计数求和入账，下游跳不计费、不重复。
限速快照覆盖全部入口成员 tag（每入口一份同额共享桶）；暂停/恢复/系统暂停/
删除的限速清理覆盖全部入口成员。Guard 能力：发送多目标 spec 的节点（下一跳
为组时含入口成员）必须具备 tunnel_lb_v1，模板创建/更新/预检/开双向时校验并
明确报错，不静默降级；双入口+单出口只发单目标 spec，普通部署能力即可。

API：forward 详情/列表新增 `entries[]`（server_id/server_name/member_index/
entry_host/entry_port，全部同端口），旧 `entry_host`/`entry_port` 为首入口；
client-config 新增 `entries` 与 `configs[]`（每入口一份，名称带入口服务器名
后缀），旧 `config` 为首入口；探针逐入口检测并返回 `entries`。订阅生成不含
转发规则，入口地址只经上述接口给出。
