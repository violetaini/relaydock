package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/agentlog"
	"github.com/violetaini/relaydock/internal/capabilities"
	"github.com/violetaini/relaydock/internal/ddns"
	"github.com/violetaini/relaydock/internal/securechan"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/traffic"
	"github.com/violetaini/relaydock/internal/version"

	"github.com/gorilla/websocket"
)

// WebSocket 消息类型
const (
	WSMsgTypeAuth                = "auth"
	WSMsgTypeAuthResult          = "auth_result"
	WSMsgTypeHeartbeat           = "heartbeat"
	WSMsgTypeTraffic             = "traffic"
	WSMsgTypeConfig              = "config"
	WSMsgTypePing                = "ping"
	WSMsgTypePong                = "pong"
	WSMsgTypeSpeed               = "speed"                 // 实时速度数据
	WSMsgTypeCertRequest         = "cert_request"          // DEAD CODE — agent 没实现接收方,详见 SendCertRequest 注释
	WSMsgTypeCertUpdate          = "cert_update"           // Agent -> Master：证书结果
	WSMsgTypeCertDeploy          = "cert_deploy"           // Master -> Agent：部署证书
	WSMsgTypeTokenUpdate         = "token_update"          // Master -> Agent：推送新的服务器令牌
	WSMsgTypeScanResult          = "scan_result"           // Agent -> Master：启动扫描结果
	WSMsgTypeDomainLatencyProbe  = "domain_latency_probe"  // Master -> Agent：探测域延迟
	WSMsgTypeDomainLatencyResult = "domain_latency_result" // Agent -> Master：探测结果
	WSMsgTypeHeartbeatAck        = "heartbeat_ack"         // Master -> Agent：心跳确认（含服务器时间）
	WSMsgTypeLimiterConfig       = "limiter_config"        // Master -> Agent：限速配置下发
	WSMsgTypeCapabilities        = "license_status"        // 兼容已发布 Agent 的旧消息名
	WSMsgTypeKeyExchange         = "key_exchange"          // Agent -> Master：密钥交换请求
	WSMsgTypeKeyExchangeResp     = "key_exchange_resp"     // Master -> Agent：密钥交换响应
	WSMsgTypeConfigUpdate        = "config_update"         // Master -> Agent：更新 agent 配置
)

// WSMessage 表示 WebSocket 消息
type WSMessage struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// WSAuthPayload 表示身份验证消息负载
type WSAuthPayload struct {
	Token string `json:"token"`
	// PublicIPv4 由 agent 在 detect 后随 auth 一起上报。master 优先用它写 db.IPAddress,
	// 避免 master 重启 → preferV4DialContext 偶尔 fallback v6 → auth 用 WS 源 IP (v6) 写 db
	// → 立刻反向请求 agent (HTTP) 用 v6 → 失败。心跳里也会上报,但 auth 早于第一次 heartbeat
	// ~10s,窗口期足以触发"IP 已变 v6 → 反向不通"的可观察故障。老 agent 不发该字段 = 空串 = fallback 旧行为。
	PublicIPv4 string `json:"public_ipv4,omitempty"`
	// PublicIPv6 由 dual-stack agent 单独探测后上报(独立于 PublicIPv4 的 v4-first fallback v6 行为)。
	// 用途:master HTTP 反向请求 v4 失败时,fallback 试这个 v6 地址。
	// 老 agent 不发该字段 = 空 → master 端 IPAddressV6 保留旧值(通常也是空)→ 只走 v4 候选,行为同现状。
	PublicIPv6 string `json:"public_ipv6,omitempty"`
	// Capabilities agent 上报支持的扩展能力。老 agent 不发 = 全 false → master 走 HTTP 旧路径。
	// 新 agent 上报 RPC=true → master 反向调用优先走 WS RPC,失败/超时再 fallback HTTP。
	Capabilities AgentCapabilities `json:"capabilities,omitempty"`
	// WarpInstalled agent 本机是否已注册 Cloudflare WARP(成功跑过 EnsureRegistered 且 warp.json 存在)。
	// 老 agent 不发 = false → server 卡片 W badge 不显示,完全向后兼容。
	WarpInstalled bool `json:"warp_installed,omitempty"`
	// AgentVersion agent 自身版本号(随 auth 上报)。master 据此显示版本/判断可升级,
	// 不再反向 HTTP 拉 /api/child/system/info —— 端口隐身(HidePortOnWS)关闭入站后仍可拿到。
	// 老 agent 不发该字段 = 空串 → fallback 反向 HTTP(向后兼容)。
	AgentVersion string `json:"agent_version,omitempty"`
	// XrayMode agent 当前实际运行模式(embedded/external),随 auth 上报。master 仅据此
	// 记录模式漂移，不会自动切换 Agent 的运行拓扑。老 agent 不发 = 空串 → 跳过检测。
	XrayMode          string `json:"xray_mode,omitempty"`
	XrayReady         bool   `json:"xray_ready,omitempty"`
	ProbeSwitchDetail string `json:"probe_switch_detail,omitempty"`
	OSName            string `json:"os_name,omitempty"`
	OSVersion         string `json:"os_version,omitempty"`
	HostArch          string `json:"host_arch,omitempty"`
	CPUModel          string `json:"cpu_model,omitempty"`
	CPUCores          int    `json:"cpu_cores,omitempty"`
	UptimeSec         int64  `json:"uptime_sec,omitempty"`
}

// AgentCapabilities 描述 agent 端支持的扩展能力位。
// 新增字段时 master 老二进制反序列化忽略未知字段,agent 老二进制不发字段 = false,
// 因此该结构可以前向兼容地扩展。
type AgentCapabilities struct {
	WebSSH      bool `json:"webssh_v1,omitempty"`
	WebSSHFiles bool `json:"webssh_files_v1,omitempty"`
	ProbeSwitch bool `json:"probe_switch_v1,omitempty"`
	// RPC 表示 agent 实现了 WSMsgTypeRPCCall handler — master 可以用 WS 通道
	// 替代反向 HTTP 调用 /api/child/* 系列 endpoint。
	RPC bool `json:"rpc,omitempty"`
	// Stream 表示 agent 实现了 rpc_call (Stream=true) → rpc_stream_data ... → rpc_reply 流式协议。
	// master 可以用 WS 通道替代 /api/child/xxx-stream 这类 SSE endpoint(install / remove / upgrade)。
	Stream bool `json:"stream,omitempty"`
	// ManagedClientsV1 表示 agent 支持幂等、原子的单 client 增删协议。
	ManagedClientsV1 bool `json:"managed_clients_v1,omitempty"`
	// ClientExpiry 表示 agent 会持久化 not_after，并在主控离线时仍严格回收 client。
	ClientExpiry bool `json:"client_expiry,omitempty"`
	// LimiterReplace 表示每个 inbound 的 limiter payload 是全量替换，空 users 会清除旧规则。
	LimiterReplace bool `json:"limiter_replace,omitempty"`
	// LimiterReplaceAck 表示 limiter replace 只有在应用完成后才返回 RPC/HTTP 成功响应。
	LimiterReplaceAck bool `json:"limiter_replace_ack,omitempty"`
	// WireGuardPeerUsersV1 表示 Agent 支持按 WireGuard Peer 的隧道源地址识别用户，
	// 并支持以 publicKey 为身份原子增删 Peer。没有该能力时不能安全提供多用户 WireGuard。
	WireGuardPeerUsersV1 bool `json:"wireguard_peer_users_v1,omitempty"`
	// LimiterDeniedV1 means limiter user entries with denied=true are enforced
	// as an explicit connection rejection, including existing unlimited users.
	// A legacy Agent can ACK the same JSON while silently ignoring this field.
	LimiterDeniedV1 bool `json:"limiter_denied_v1,omitempty"`
	// ForwardingSpeedLimitV1 supports an aggregate, tag-scoped limiter bucket
	// for a managed forwarding entry inbound.
	ForwardingSpeedLimitV1 bool `json:"forwarding_speed_limit_v1,omitempty"`
	// AgentUninstallV2 表示 Agent 支持两阶段安全自卸载。主控在接单回执后
	// 继续等待一次性 callback 确认清理完成，随后才删除服务器记录。
	AgentUninstallV2 bool `json:"agent_uninstall_v2,omitempty"`
	AgentSelfUpgrade bool `json:"agent_self_upgrade,omitempty"`
	// XrayVersionSelectV1 表示外置 Xray 安装接口接受经过主控白名单校验的目标版本。
	XrayVersionSelectV1 bool `json:"xray_version_select_v1,omitempty"`
	// XrayAuthorizationV2 means xray_authorized only reconciles RelayDock-owned
	// inbounds through the runtime API. Older Agents used this key to start or
	// stop the whole core, so the control plane must never send it without this
	// explicit contract.
	XrayAuthorizationV2 bool `json:"xray_authorization_v2,omitempty"`
	// ExpiryGuardProxyV1 indicates the Agent can forward guardwire-sealed requests
	// over encrypted WS-RPC to the loopback arcway-expiry-guard listener when
	// direct panel->node inbound ports are blocked by NAT or cloud firewalls.
	ExpiryGuardProxyV1 bool `json:"expiry_guard_proxy_v1,omitempty"`
}

// MissingManagedNodeCapabilities returns the safety contracts an Agent must
// explicitly advertise before managed access can be published or provisioned.
// Absence is unsupported: old Agents deserialize to all false and fail closed.
func (c AgentCapabilities) MissingManagedNodeCapabilities() []string {
	missing := make([]string, 0, 4)
	if !c.ManagedClientsV1 {
		missing = append(missing, "managed_clients_v1")
	}
	if !c.ClientExpiry {
		missing = append(missing, "client_expiry")
	}
	if !c.LimiterReplace {
		missing = append(missing, "limiter_replace")
	}
	if !c.LimiterReplaceAck {
		missing = append(missing, "limiter_replace_ack")
	}
	return missing
}

// WSAuthResultPayload 表示身份验证结果消息负载
type WSAuthResultPayload struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

// WSTrafficPayload 表示流量数据消息负载
type WSTrafficPayload struct {
	Stats       *traffic.XrayStats  `json:"stats,omitempty"`
	OnlineUsers map[string][]string `json:"online_users,omitempty"`
	UserSpeeds  map[string]int64    `json:"user_speeds,omitempty"`
	// ConnCounts 每 group("<user>|<物理节点ID>")当前并发连接数;主控存内存、按用户聚合供用户视图展示。
	ConnCounts map[string]int64 `json:"conn_counts,omitempty"`
	// System 系统级网卡累计 RX/TX,跟 HTTP path 的 RemoteTrafficRequest.System 同构。
	// 用于 server.traffic_source='system' 时累加 system_*_cycle;nil = 老 agent 不上报,跳过。
	System *RemoteSystemTraffic `json:"system,omitempty"`
	// Sysmetrics is an optional, non-accounting payload for the public probe.
	// Older Agents omit it; it is validated and retained in memory only.
	Sysmetrics *ProbeSysWire       `json:"sysmetrics,omitempty"`
	Latency    []monitoringLatency `json:"latency,omitempty"`
}

// connCountsByServer 存各 server 最近一次上报的 group→当前并发连接数(内存、非持久)。用户视图"当前连接数"用。
func AggregateUserConnCounts() map[string]int64 {
	return AggregateUserConnCountsWithRepo(context.Background(), nil)
}

// WSLimiterConfigPayload 表示限速配置下发消息 (Master -> Agent)
type WSLimiterConfigPayload struct {
	InboundTag         string                       `json:"inbound_tag"`
	NodeLimit          uint64                       `json:"node_limit"`
	InboundSharedLimit bool                         `json:"inbound_shared_limit,omitempty"`
	Users              []WSUserLimitInfo            `json:"users"`
	WireGuardPeers     []WSWireGuardPeerIdentity    `json:"wireguard_peers"`
	AutoSpeedRules     []storage.AutoSpeedLimitRule `json:"auto_speed_rules,omitempty"`
}

// WSWireGuardPeerIdentity maps the source address observed inside a WireGuard
// tunnel to the synthetic per-user email used by the existing limiter and
// traffic accounting pipeline.
type WSWireGuardPeerIdentity struct {
	Address string `json:"address"`
	Email   string `json:"email"`
}

// WSUserLimitInfo 表示单个用户的限速配置
//
// DeviceLimit 现语义 = **并发连接上限**(0=不限)。历史列名/JSON 保留 device_limit(免迁移),
// 但 agent 侧按「连接数」而非「去重 IP 数」执行,且按 ConnGroup 计数以在同一物理节点上共享配额。
type WSUserLimitInfo struct {
	Email       string `json:"email"`
	SpeedLimit  uint64 `json:"speed_limit"`
	DeviceLimit int    `json:"device_limit"`
	// Denied is an explicit fail-closed revocation state. It is separate from
	// the small residual throttle kept for old agents: new agents reject the
	// connection and stop existing limiter buckets when this flag is set.
	Denied bool `json:"denied,omitempty"`
	// ConnGroup 连接数计数分组键 = "<username>|<物理父节点ID>"。一个用户在同一物理节点(含其路由
	// 出站子账户)的多个 email 共享同一 group → 共享一份连接配额(问题1:20 而非 20×N)。空=老 agent 兼容,退化按 email。
	ConnGroup string `json:"conn_group,omitempty"`
}

// WSHeartbeatPayload 表示心跳消息负载
type WSHeartbeatPayload struct {
	BootTime       *time.Time `json:"boot_time,omitempty"`
	XrayBootTime   *time.Time `json:"xray_boot_time,omitempty"`
	ListenPort     int        `json:"listen_port,omitempty"`
	LocalTimestamp int64      `json:"local_time,omitempty"`
	PublicIPv4     string     `json:"public_ipv4,omitempty"`
	// PublicIPv6 dual-stack v6 地址(同 WSAuthPayload.PublicIPv6 字段)。
	// 每次心跳重发可让 master 跟随服务器 v6 地址变化(动态 prefix / 重新 detect)。
	PublicIPv6 string `json:"public_ipv6,omitempty"`
	// WarpInstalled 心跳里也带一份(同 WSAuthPayload),让 master 跟踪 agent 主动 install/remove 后的状态变化。
	WarpInstalled bool `json:"warp_installed,omitempty"`
}

// WSSpeedPayload 表示实时速度数据负载
type WSSpeedPayload struct {
	UploadSpeed   int64 `json:"upload_speed"`   // 字节/秒
	DownloadSpeed int64 `json:"download_speed"` // 字节/秒
}

// WSCertRequestPayload 表示证书请求负载（Master -> Agent）
type WSCertRequestPayload struct {
	CertID         int64  `json:"cert_id"`
	Domain         string `json:"domain"`
	Email          string `json:"email"`
	Provider       string `json:"provider"`
	ChallengeMode  string `json:"challenge_mode"`
	WebrootPath    string `json:"webroot_path,omitempty"`
	DNSProvider    string `json:"dns_provider,omitempty"`
	DNSCredentials string `json:"dns_credentials,omitempty"` // JSON 字符串
}

// WSCertDeployPayload 表示证书部署负载（Master -> Agent）
type WSCertDeployPayload struct {
	Domain    string `json:"domain"`
	CertPEM   string `json:"cert_pem"`
	KeyPEM    string `json:"key_pem"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	Reload    string `json:"reload"`              // nginx、xray、两者、无
	Automatic bool   `json:"automatic,omitempty"` // 续签/同步：不得重启 Xray
}

// WSCertUpdatePayload 表示证书结果负载（Agent -> Master）
type WSCertUpdatePayload struct {
	CertID     int64     `json:"cert_id"`
	Domain     string    `json:"domain"`
	Success    bool      `json:"success"`
	CertPath   string    `json:"cert_path,omitempty"`
	KeyPath    string    `json:"key_path,omitempty"`
	CertPEM    string    `json:"cert_pem,omitempty"`
	KeyPEM     string    `json:"key_pem,omitempty"`
	IssueDate  time.Time `json:"issue_date,omitempty"`
	ExpiryDate time.Time `json:"expiry_date,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// WSDomainLatencyProbePayload 从主服务器发送到代理
type WSDomainLatencyProbePayload struct {
	RequestID string   `json:"request_id"`
	Domains   []string `json:"domains"`
	TimeoutMs int      `json:"timeout_ms"`
}

// WSDomainLatencyResultPayload 从代理发送到主服务器
type WSDomainLatencyResultPayload struct {
	RequestID string                      `json:"request_id"`
	Success   bool                        `json:"success"`
	Results   []WSDomainLatencyResultItem `json:"results,omitempty"`
	Error     string                      `json:"error,omitempty"`
}

// WSDomainLatencyResultItem 表示单个域探测结果
type WSDomainLatencyResultItem struct {
	Domain       string `json:"domain"`
	Target       string `json:"target"`
	Success      bool   `json:"success"`
	LatencyMs    int64  `json:"latency_ms,omitempty"`
	Error        string `json:"error,omitempty"`
	NginxSSLPort int    `json:"nginx_ssl_port,omitempty"`
}

// WSKeyExchangePayload Agent -> Master
type WSKeyExchangePayload struct {
	AgentEphemeralPub string `json:"agent_ephemeral_pub"` // base64
}

// WSKeyExchangeRespPayload Master -> Agent
type WSKeyExchangeRespPayload struct {
	MasterEphemeralPub string `json:"master_ephemeral_pub"` // base64
	Signature          string `json:"signature"`            // base64 Ed25519 签名
}

// RemoteWSConnection 表示来自子服务器的活动 WebSocket 连接
type RemoteWSConnection struct {
	probe      bool
	xrayMode   string
	xrayReady  bool
	ServerID   int64
	ServerName string
	Token      string
	Conn       *websocket.Conn
	LastPing   time.Time
	session    *securechan.Session
	Encrypted  bool
	mu         sync.Mutex
	// sendMu serializes the complete encrypted write path. gorilla/websocket only
	// permits one concurrent writer, and Encrypt also assigns the frame sequence.
	sendMu sync.Mutex
	// Stream replies belong to the authenticated connection that received the call.
	pendingStream sync.Map // map[requestID]chan wsStreamFrame
	// Capabilities 从 auth payload 读到的 agent 能力位。RPC=true 时 forwardToRemoteServer 走 WS RPC,
	// 否则走 HTTP(老 agent 兼容)。
	Capabilities      AgentCapabilities
	webSSHLocal       string // protected by mu, updated only over the encrypted control channel
	webSSHDetail      string // protected by mu, optional diagnostic reason from encrypted control channel
	probeSwitchDetail string
	// IPAddress 本连接 auth 时刻确定的 agent IP(PublicIPv4 优先,fallback RemoteAddr)。
	// 留作 cleanup 时离线通知用 — agent 换 IP 重连时,DB.ip_address 已被新 conn 改成新 IP,
	// 但旧 conn 自己记得旧 IP,用 wsConn.IPAddress 才能让"离线通知=旧 IP, 上线通知=新 IP"。
	IPAddress string
	// AgentVersion auth 上报的 agent 版本号;版本展示/升级前后对比走这里,不依赖反向 HTTP 端口。
	AgentVersion string
}

func (c *RemoteWSConnection) webSSHState() string {
	state, _ := c.webSSHStatusDetail()
	return state
}

func (c *RemoteWSConnection) webSSHStatusDetail() (string, string) {
	if !c.Encrypted || c.session == nil {
		return "unsupported", "channel_not_encrypted"
	}
	if !c.Capabilities.WebSSH {
		return "unsupported", "agent_upgrade_required"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.webSSHLocal == "" {
		return "checking", ""
	}
	return c.webSSHLocal, c.webSSHDetail
}

// upgradeWindows 记录每台 server 的"升级抑制窗口"截止时间。
// 期间该 server 的 WS 离线 / 重连不发上下线通知 — 升级本来就是 agent 必然要退出 + 重连,
// 不抑制的话批量升级会给每台 server 各产生一对上下线通知,Telegram 风控立刻爆。
//
// 由 RemoteManageHandler.forwardUpgradeStream 进入升级流程前调用 MarkServerUpgrading 设置;
// remote_ws.go 在 cleanup + handleAuth 两处 SendServer* 之前用 IsServerUpgrading 检查。
// 窗口典型 ~90s(含 GitHub 下载 + agent 重启 + WS 重连):上限留 2min 兜底。
var upgradeWindows sync.Map // map[int64]time.Time(serverID → upgrade window until)

// MarkServerUpgrading 把一台 server 标记为"未来 d 时间内的离线/上线视为升级噪音,别通知"。
// 同一台多次调用会用最晚的 deadline。
func MarkServerUpgrading(serverID int64, d time.Duration) {
	until := time.Now().Add(d)
	if prev, ok := upgradeWindows.Load(serverID); ok {
		if t, _ := prev.(time.Time); t.After(until) {
			return
		}
	}
	upgradeWindows.Store(serverID, until)
}

// IsServerUpgrading 返回该 server 是否仍在升级抑制窗口内。
// 过期窗口会被 LoadAndDelete 清掉,避免 sync.Map 长尾累积。
func IsServerUpgrading(serverID int64) bool {
	v, ok := upgradeWindows.Load(serverID)
	if !ok {
		return false
	}
	until, _ := v.(time.Time)
	if time.Now().Before(until) {
		return true
	}
	upgradeWindows.CompareAndDelete(serverID, v)
	return false
}

// RemoteWSHandler 处理来自远程（子）服务器的 WebSocket 连接
type RemoteWSHandler struct {
	repo              *storage.TrafficRepository
	collector         *traffic.Collector
	upgrader          websocket.Upgrader
	conns             sync.Map // 令牌 -> *RemoteWSConnection
	stealSelfDeployer func(ctx context.Context, serverID int64) error
	pendingProbes     sync.Map // 详见上下文
	pendingRPC        sync.Map // map[requestID]chan WSRPCReplyPayload — WS RPC 反向调用响应路由,详见 ws_rpc.go
	limiterPusher     *LimiterConfigPusher
	capabilityManager *capabilities.Manager
	crypto            *CryptoConfig
	probeStore        *ProbeMetricsStore
	userSpeedCache    sync.Map // key: "serverID:email" -> int64 (Bytes/s)
	// xrayConfigSyncCallback 在 auth 成功后异步触发(args: serverID + 上次 server.status),
	// 实现见 RemoteManageHandler.SyncXrayConfigOnReconnect — 跨 handler 用 callback 注入避免循环依赖。
	xrayConfigSyncCallback func(ctx context.Context, serverID int64, prevStatus string)
	// xrayModeCorrectCallback 在 auth 成功后异步触发，记录 xray_mode 漂移(agent 上报的实际 mode)。
	// 实现见 RemoteManageHandler.CorrectXrayModeDrift。它不会自动切换运行模式。
	xrayModeCorrectCallback func(ctx context.Context, serverID int64, agentMode string)
	// authFailIPs 记录最近 auth 失败的 IP,用于"狂连"场景的 backoff:
	//   - 同 IP 在 cooldown 内的连接直接拒绝 upgrade(节省 CPU 与日志)
	//   - 同 IP 的失败日志按窗口聚合,防止刷屏
	authFailIPs sync.Map // map[string]*ipFailRecord
	// tokenConflicts 记录 agent_token 复用冲突:两台机器配同一份 token 时,
	// 第一次抢占检测到旧 conn IP ≠ 新 conn IP 且旧 conn 仍活跃 → 锁定 winnerIP,
	// cooldown 期内其它 IP 直接拒绝 — 防止互踩 reconnect 风暴打满 SQLite 单写连接,
	// 拖垮其它无关 server 的心跳更新导致它们被误标 offline / fallback_to_pull。
	tokenConflicts sync.Map // map[string]*tokenConflictRecord
	// ddnsManager 心跳检测到 IP 漂移时触发 DNS provider API 更新域名 A/AAAA 记录。
	// 用 setter 注入避免循环依赖(ddns 包不能依赖 handler 包)。
	ddnsManager     *ddns.Manager
	ipDriftCallback func(ctx context.Context, serverID int64, newIP string) error
}

// SetDDNSManager 注入 DDNS 管理器,main.go 启动时调一次。
func (h *RemoteWSHandler) SetDDNSManager(m *ddns.Manager) {
	h.ddnsManager = m
}

func (h *RemoteWSHandler) SetIPDriftCallback(cb func(ctx context.Context, serverID int64, newIP string) error) {
	h.ipDriftCallback = cb
}

// tokenConflictRecord 单 token 复用冲突状态:winnerIP 是当前被允许连接的 agent IP,
// rejectUntil 之前其它 IP 的同 token auth 直接拒绝 + 日志聚合。
type tokenConflictRecord struct {
	mu             sync.Mutex
	winnerIP       string
	rejectUntil    time.Time
	suppressedLogs int
	windowStart    time.Time
}

// ipFailRecord 单 IP 的失败状态。
type ipFailRecord struct {
	mu             sync.Mutex
	lastFailAt     time.Time
	failsInWindow  int // 当前聚合窗口内累计失败次数
	windowStart    time.Time
	rejectUntil    time.Time // 在此时间前直接拒绝 upgrade
	suppressedLogs int       // 静默期内被压制的日志数量
}

// 创建一个新的 WebSocket 处理程序
func NewRemoteWSHandler(repo *storage.TrafficRepository, collector *traffic.Collector) *RemoteWSHandler {
	return &RemoteWSHandler{
		repo:      repo,
		collector: collector,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			CheckOrigin: func(r *http.Request) bool {
				return true // 允许远程服务器连接的所有来源
			},
		},
	}
}

func (h *RemoteWSHandler) SetCapabilityManager(manager *capabilities.Manager) {
	h.capabilityManager = manager
}

func (h *RemoteWSHandler) SetLimiterPusher(p *LimiterConfigPusher) {
	h.limiterPusher = p
}

func (h *RemoteWSHandler) SetCrypto(cc *CryptoConfig) {
	h.crypto = cc
}

// SetProbeMetricsStore injects the volatile store used by the public probe.
// nil is valid and keeps reports compatible with older control planes.
func (h *RemoteWSHandler) SetProbeMetricsStore(store *ProbeMetricsStore) {
	h.probeStore = store
}

// SetXrayConfigSyncCallback 注册 agent WS auth 成功后的 xray 配置同步回调。
// 由 RemoteManageHandler 在 main wire 时注入,避免 ws ↔ manage 互引导致的循环依赖。
func (h *RemoteWSHandler) SetXrayConfigSyncCallback(cb func(ctx context.Context, serverID int64, prevStatus string)) {
	h.xrayConfigSyncCallback = cb
}

// SetXrayModeCorrectCallback 注册 agent WS auth 成功后的 xray_mode 漂移检测回调。
func (h *RemoteWSHandler) SetXrayModeCorrectCallback(cb func(ctx context.Context, serverID int64, agentMode string)) {
	h.xrayModeCorrectCallback = cb
}

// 处理 WebSocket 升级和连接
// 失败 backoff 参数 — 保守取值,正常 agent 重连(5-10 秒)完全不受影响,
// 只针对每秒数十次的死循环 agent(被删 server 后还在跑的孤儿 agent)生效。
const (
	wsFailCooldown     = 60 * time.Second // 失败后 60 秒内同 IP 直接拒绝 upgrade
	wsFailLogWindow    = 60 * time.Second // 同 IP 失败日志聚合窗口
	wsFailLogThreshold = 3                // 窗口内失败 >=3 次才进入"聚合模式"

	// token 复用判定:旧 conn 最近 LastPing 比这个新就视为"还活着" — 异 IP 抢占算冲突。
	// 比 collector 默认 90s offline 阈值小,确保只锁定真在线的 server。
	tokenConflictFreshness = 60 * time.Second
	// token 冲突 cooldown:winnerIP 一旦确定,期内其它 IP 一律拒绝;到期自动失效,允许真换机。
	tokenConflictCooldown = 60 * time.Second
	// Every authenticated Agent write is bounded. Besides protecting protocol
	// handlers, this prevents a half-open connection from holding sendMu and
	// delaying a later public-probe configuration fanout indefinitely.
	remoteWSWriteTimeout     = 10 * time.Second
	probeConfigFanoutWorkers = 8
)

// ipFromRequest 提取客户端真实 IP,优先级:CF-Connecting-IP > X-Real-IP > X-Forwarded-For > RemoteAddr。
func ipFromRequest(r *http.Request) string {
	if cfIP := r.Header.Get("CF-Connecting-IP"); cfIP != "" {
		return cfIP
	}
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		if parts := strings.SplitN(forwarded, ",", 2); len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	// RemoteAddr 形如 "1.2.3.4:54321",剥 port 但容忍 IPv6
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// shouldRejectIP 在 upgrade 前调用,看该 IP 是否在 cooldown 期内。
// 返回 (reject, suppressedLogs)。reject=true 时直接关连接;suppressedLogs > 0 时本次拒绝伴随一行汇总日志。
func (h *RemoteWSHandler) shouldRejectIP(ip string) (bool, int) {
	v, ok := h.authFailIPs.Load(ip)
	if !ok {
		return false, 0
	}
	rec := v.(*ipFailRecord)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	now := time.Now()
	if now.Before(rec.rejectUntil) {
		rec.suppressedLogs++
		// 每 60 秒打一次汇总
		if now.Sub(rec.windowStart) >= wsFailLogWindow {
			n := rec.suppressedLogs
			rec.suppressedLogs = 0
			rec.windowStart = now
			return true, n
		}
		return true, 0
	}
	return false, 0
}

// markAuthFail 在 auth 失败(token 错 / payload 错)时调用,更新 IP 失败记录并按需进入 cooldown。
func (h *RemoteWSHandler) markAuthFail(ip string) {
	v, _ := h.authFailIPs.LoadOrStore(ip, &ipFailRecord{windowStart: time.Now()})
	rec := v.(*ipFailRecord)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	now := time.Now()
	// 窗口滑动
	if now.Sub(rec.windowStart) >= wsFailLogWindow {
		rec.windowStart = now
		rec.failsInWindow = 0
	}
	rec.lastFailAt = now
	rec.failsInWindow++
	// 频繁失败 → 进入 cooldown,期间直接拒绝 upgrade
	if rec.failsInWindow >= wsFailLogThreshold {
		rec.rejectUntil = now.Add(wsFailCooldown)
	}
}

// markAuthSuccess 在 auth 成功时调用,清掉该 IP 的失败记录(让合法 agent 不被错误 cooldown)。
func (h *RemoteWSHandler) markAuthSuccess(ip string) {
	h.authFailIPs.Delete(ip)
}

// isTokenConflictRejected 在 conn 进 conns map 前判断:本 token 是否已被另一 IP 锁定。
// 返回 (reject, winnerIP, suppressed)。reject=true 时调用方应立刻 sendAuthResult+return;
// suppressed > 0 表示伴随一行汇总日志(60s 窗口内被压制的拒绝数)。
// 同 winnerIP 重连(fast reconnect)始终放行,不算冲突。
func (h *RemoteWSHandler) isTokenConflictRejected(token, ip string) (bool, string, int) {
	v, ok := h.tokenConflicts.Load(token)
	if !ok {
		return false, "", 0
	}
	rec := v.(*tokenConflictRecord)
	rec.mu.Lock()
	defer rec.mu.Unlock()
	now := time.Now()
	if now.After(rec.rejectUntil) {
		// cooldown 过期 — 不删除,留待 markTokenConflict 覆盖或下次 GC;不影响判定。
		return false, "", 0
	}
	if ip == rec.winnerIP {
		return false, rec.winnerIP, 0
	}
	rec.suppressedLogs++
	// 每 wsFailLogWindow 打一次汇总,避免刷屏
	if now.Sub(rec.windowStart) >= wsFailLogWindow {
		n := rec.suppressedLogs
		rec.suppressedLogs = 0
		rec.windowStart = now
		return true, rec.winnerIP, n
	}
	return true, rec.winnerIP, 0
}

// markTokenConflict 锁定 token 给指定 winnerIP,cooldown 期内拒绝其它 IP 的同 token auth。
// 调用方应在第一次检测到异 IP 抢占时调用,winnerIP 通常选已在线的旧 conn IP(不踢老的)。
func (h *RemoteWSHandler) markTokenConflict(token, winnerIP string) {
	now := time.Now()
	rec := &tokenConflictRecord{
		winnerIP:    winnerIP,
		rejectUntil: now.Add(tokenConflictCooldown),
		windowStart: now,
	}
	h.tokenConflicts.Store(token, rec)
}

func (h *RemoteWSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !version.IsAgentUserAgent(r.Header.Get("User-Agent")) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		log.Printf("[Remote WS] Rejected connection from %s: invalid User-Agent", r.RemoteAddr)
		return
	}

	clientIP := ipFromRequest(r)

	// 在 upgrade 之前做 IP 级 backoff:
	//   - 孤儿 agent(被删 server 后仍在跑)每秒数十次重连 → 不再消耗 WS 握手 + 密钥协商 CPU
	//   - 合法 agent 不受影响(永远不会失败),网络抖动也不受影响(失败需累计 ≥3 次)
	if rejected, suppressed := h.shouldRejectIP(clientIP); rejected {
		http.Error(w, "Too many failed auth", http.StatusTooManyRequests)
		if suppressed > 0 {
			log.Printf("[Remote WS] Suppressed %d connection attempts from %s in last 60s (auth keeps failing — orphan agent / wrong token)", suppressed, clientIP)
		}
		return
	}

	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("[Remote WS] Failed to upgrade connection: %v", err)
		return
	}

	log.Printf("[Remote WS] New connection from %s", clientIP)

	// 在 goroutine 中处理连接
	go h.handleConnection(conn, clientIP)
}

// 处理单个 WebSocket 连接
func (h *RemoteWSHandler) handleConnection(conn *websocket.Conn, remoteAddr string) {
	defer conn.Close()

	// 设置连接参数
	conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(string) error {
		conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	// 双向保活:agent 端每 3s 发 traffic frame 维持上行,但中间代理(Cloudflare 等)看的是
	// "agent → master 和 master → agent 都要有 frame"才不算 idle;空闲时段 master 这侧若长时间
	// 没下行,Cloudflare 默认 ~100s 会撕掉 TCP,agent 端就报 `close 1006 unexpected EOF`,
	// 主控随即触发上下线通知。
	//
	// 修复:每 30s 主动从 master 发一个 PingMessage(gorilla/websocket 文档明确 WriteControl 与
	// 主循环的 WriteMessage 并发安全 — 不需要额外加锁)。conn 关闭后 WriteControl 会返回 error,
	// goroutine 自然退出;defer close(pingStop) 兜底,避免 readLoop 在 break 前就阻塞了 goroutine。
	pingStop := make(chan struct{})
	defer close(pingStop)
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-pingStop:
				return
			case <-ticker.C:
				if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
					return
				}
			}
		}
	}()

	var wsConn *RemoteWSConnection
	authenticated := false

	for {
		_, message, err := conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Printf("[Remote WS] Connection error from %s: %v", remoteAddr, err)
			}
			break
		}

		// 加密/明文检测：首字节 0x01 = 加密信封，'{' = 明文 JSON
		encrypted := false
		if len(message) > 0 && message[0] == securechan.EnvelopeVersion && wsConn != nil && wsConn.session != nil {
			plaintext, err := wsConn.session.Decrypt(message)
			if err != nil {
				log.Printf("[Remote WS] Decrypt error from %s: %v", remoteAddr, err)
				continue
			}
			message = plaintext
			encrypted = true
		}

		var msg WSMessage
		if err := json.Unmarshal(message, &msg); err != nil {
			log.Printf("[Remote WS] Invalid message from %s: %v", remoteAddr, err)
			continue
		}

		if authenticated && wsConn.probe {
			if !encrypted {
				continue
			}
			switch msg.Type {
			case WSMsgTypeTraffic, WSMsgTypeHeartbeat, WSMsgTypeSpeed, WSMsgTypePing, "webssh_status_v1", "webssh_detail_v1":
			case WSMsgTypeRPCStreamData, WSMsgTypeRPCReply:
				if !wsConn.Capabilities.Stream || !wsConn.Capabilities.AgentSelfUpgrade {
					continue
				}
			default:
				continue
			}
		}

		switch msg.Type {
		case WSMsgTypeKeyExchange:
			h.handleKeyExchange(conn, remoteAddr, msg.Payload, &wsConn)
			conn.SetReadDeadline(time.Now().Add(60 * time.Second))

		case WSMsgTypeAuth:
			wsConn, authenticated = h.handleAuth(conn, wsConn, remoteAddr, msg.Payload, encrypted)
			if authenticated {
				conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
			}

		case WSMsgTypeTraffic:
			if !authenticated {
				h.sendAuthRequired(conn)
				continue
			}
			h.handleTraffic(wsConn, msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeHeartbeat:
			if !authenticated {
				h.sendAuthRequired(conn)
				continue
			}
			h.handleHeartbeat(wsConn, msg.Payload, remoteAddr)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case "webssh_status_v1":
			if authenticated && encrypted && wsConn.Capabilities.WebSSH {
				var state string
				if json.Unmarshal(msg.Payload, &state) == nil && (state == "ready" || state == "disabled" || state == "unsupported") {
					wsConn.mu.Lock()
					wsConn.webSSHLocal = state
					if state == "ready" {
						wsConn.webSSHDetail = ""
					}
					wsConn.mu.Unlock()
				}
			}

		case "webssh_detail_v1":
			if authenticated && encrypted && wsConn.Capabilities.WebSSH {
				var detail struct {
					State  string `json:"state"`
					Reason string `json:"reason"`
				}
				if json.Unmarshal(msg.Payload, &detail) == nil && (detail.State == "ready" || detail.State == "disabled" || detail.State == "unsupported") {
					wsConn.mu.Lock()
					wsConn.webSSHLocal = detail.State
					wsConn.webSSHDetail = detail.Reason
					wsConn.mu.Unlock()
				}
			}

		case WSMsgTypePing:
			if wsConn != nil {
				_ = h.sendEncryptedMessage(wsConn, WSMessage{Type: WSMsgTypePong})
			} else {
				_ = h.sendMessage(conn, WSMessage{Type: WSMsgTypePong})
			}
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeSpeed:
			if !authenticated {
				h.sendAuthRequired(conn)
				continue
			}
			h.handleSpeed(wsConn, msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeCertUpdate:
			if !authenticated {
				h.sendAuthRequired(conn)
				continue
			}
			h.handleCertUpdate(wsConn, msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeRPCReply:
			if !authenticated {
				continue
			}
			h.routeRPCReply(wsConn, msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeRPCStreamData:
			// 流式中间数据帧 — push 到 pendingStream 对应 channel。
			if !authenticated {
				continue
			}
			wsConn.routeRPCStreamData(msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeScanResult:
			if !authenticated {
				h.sendAuthRequired(conn)
				continue
			}
			h.handleScanResult(wsConn, msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		case WSMsgTypeDomainLatencyResult:
			if !authenticated {
				h.sendAuthRequired(conn)
				continue
			}
			h.handleDomainLatencyResult(msg.Payload)
			conn.SetReadDeadline(time.Now().Add(5 * time.Minute))

		default:
			log.Printf("[Remote WS] Unknown message type from %s: %s", remoteAddr, msg.Type)
		}
	}

	// 断开连接时清理。注意 agent 快速重启时可能"新连接已经 auth 成功"在前,旧连接 read 报错才唤醒 cleanup。
	// 需要先确认 conns map 里挂的还是 THIS 实例 — 是的话才真的清理 + 标离线;否则新连接已经接管,什么都别动。
	if wsConn != nil {
		h.clearUserSpeedCache(wsConn.ServerID)
		log.Printf("[Remote WS] Connection closed for server %s (%d)", wsConn.ServerName, wsConn.ServerID)
		if cur, ok := h.conns.Load(wsConn.Token); ok && cur == wsConn {
			h.conns.Delete(wsConn.Token)
			clearServerConnCounts(wsConn.ServerID)
			// 没有新连接接管 → 真的下线了,立即标 offline + 发通知(否则要等 traffic collector 下一轮 60s+ 检测)
			// MarkOffline 用带超时的 ctx;通知发送用 context.Background() —— SendServer* 内部异步 go routine 发 telegram,
			// 函数返回后 ctx 取消会把 telegram HTTP 请求一起 abort,通知发不出去。
			dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer dbCancel()
			// 只标记离线 + 记 offline_since;**不在这里发下线通知**。下线通知统一由 traffic collector 按"容忍
			// 阈值"防抖发送(离线持续满阈值秒才发)。这样抖动 / agent 升级 / 主控重启后 agent 快速重连时,
			// offline_since 被重连清空,collector 永远走不到发通知那一步 → 一条不发,天然覆盖原升级窗口抑制。
			if prev, name, _, err := h.repo.MarkRemoteServerOfflineByID(dbCtx, wsConn.ServerID); err != nil {
				log.Printf("[Remote WS] mark offline on disconnect failed for %s: %v", wsConn.ServerName, err)
			} else if prev == storage.RemoteServerStatusConnected {
				log.Printf("[Remote WS] %s disconnected: marked offline (下线通知交由容忍阈值防抖的 collector)", name)
			}
		} else {
			log.Printf("[Remote WS] Connection for %s already replaced by newer conn; skip offline marking", wsConn.ServerName)
		}
	}
}

// 处理密钥交换请求
func (h *RemoteWSHandler) handleKeyExchange(conn *websocket.Conn, remoteAddr string, payload json.RawMessage, wsConnPtr **RemoteWSConnection) {
	if h.crypto == nil || h.crypto.Identity == nil {
		log.Printf("[Remote WS] Key exchange from %s but no master identity configured", remoteAddr)
		return
	}

	var kxPayload WSKeyExchangePayload
	if err := json.Unmarshal(payload, &kxPayload); err != nil {
		log.Printf("[Remote WS] Invalid key exchange payload from %s: %v", remoteAddr, err)
		return
	}

	agentEphPub, err := base64.StdEncoding.DecodeString(kxPayload.AgentEphemeralPub)
	if err != nil || len(agentEphPub) != 32 {
		log.Printf("[Remote WS] Invalid agent ephemeral key from %s", remoteAddr)
		return
	}

	masterEphPriv, masterEphPub, err := securechan.GenerateEphemeral()
	if err != nil {
		log.Printf("[Remote WS] Failed to generate ephemeral key: %v", err)
		return
	}

	sharedSecret, err := securechan.ComputeSharedSecret(masterEphPriv, agentEphPub)
	if err != nil {
		log.Printf("[Remote WS] ECDH failed: %v", err)
		return
	}

	session, err := securechan.DeriveSession(sharedSecret, agentEphPub, masterEphPub, true)
	if err != nil {
		log.Printf("[Remote WS] Session derivation failed: %v", err)
		return
	}

	sig := securechan.Sign(h.crypto.Identity.PrivateKey, masterEphPub)

	respPayload, _ := json.Marshal(WSKeyExchangeRespPayload{
		MasterEphemeralPub: base64.StdEncoding.EncodeToString(masterEphPub),
		Signature:          base64.StdEncoding.EncodeToString(sig),
	})
	h.sendMessage(conn, WSMessage{Type: WSMsgTypeKeyExchangeResp, Payload: respPayload})

	// 创建临时 wsConn 持有 session，auth 后会绑定到正式连接
	tempConn := &RemoteWSConnection{
		Conn:      conn,
		session:   session,
		Encrypted: true,
	}
	*wsConnPtr = tempConn

	log.Printf("[Remote WS] Key exchange completed with %s", remoteAddr)
}

// 发送加密消息（如有 session 则加密，否则明文）
func (h *RemoteWSHandler) sendEncryptedMessage(wsConn *RemoteWSConnection, msg WSMessage) error {
	return h.sendEncryptedMessageWithTimeout(wsConn, msg, remoteWSWriteTimeout)
}

// sendEncryptedMessageWithTimeout serializes a complete encrypted write and
// bounds it when the caller supplies a deadline. Protocol writes use the
// standard bounded path above; the zero case remains available for narrow
// compatibility callers that intentionally manage their own deadline.
func (h *RemoteWSHandler) sendEncryptedMessageWithTimeout(wsConn *RemoteWSConnection, msg WSMessage, timeout time.Duration) error {
	wsConn.sendMu.Lock()
	defer wsConn.sendMu.Unlock()
	if timeout > 0 {
		if err := wsConn.Conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return err
		}
		defer wsConn.Conn.SetWriteDeadline(time.Time{})
	}

	if wsConn.session != nil {
		data, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		envelope, err := wsConn.session.Encrypt(data)
		if err != nil {
			return err
		}
		return wsConn.Conn.WriteMessage(websocket.BinaryMessage, envelope)
	}
	return h.sendMessage(wsConn.Conn, msg)
}

func (h *RemoteWSHandler) scheduleFirstConnectAutoDeploy(server *storage.RemoteServer, delay time.Duration) {
	lockCtx, lockCancel := context.WithTimeout(context.Background(), 2*time.Second)
	mayDeploy := remoteInstallationAllowsAutoDeploy(lockCtx, h.repo, server.ID, "Remote WS")
	lockCancel()
	if !mayDeploy {
		return
	}

	go func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		<-timer.C
		deployCtx, deployCancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer deployCancel()
		// Hold the shared lease across the entire deployer call. Begin must wait
		// for this mutation to finish before it can establish the durable lock.
		if err := withRemoteInstallationSafeMutation(deployCtx, h.repo, server.ID, "Remote WS", func(actionCtx context.Context) error {
			return h.stealSelfDeployer(actionCtx, server.ID)
		}); err != nil {
			log.Printf("[Remote WS] Failed to auto-deploy steal-self config for server %s (%d): %v", server.Name, server.ID, err)
		} else {
			log.Printf("[Remote WS] Auto-deployed steal-self config for server %s (%d)", server.Name, server.ID)
		}
	}()
}

func (h *RemoteWSHandler) scheduleInstallationSafeAutoAction(serverID int64, source string, action func(context.Context)) {
	lockCtx, lockCancel := context.WithTimeout(context.Background(), 2*time.Second)
	mayRun := remoteInstallationAllowsAutoDeploy(lockCtx, h.repo, serverID, source)
	lockCancel()
	if !mayRun {
		return
	}

	go func() {
		lockCtx, lockCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer lockCancel()
		if !remoteInstallationAllowsAutoDeploy(lockCtx, h.repo, serverID, source) {
			return
		}
		action(context.Background())
	}()
}

// 处理认证消息
func (h *RemoteWSHandler) handleAuth(conn *websocket.Conn, preAuthConn *RemoteWSConnection, remoteAddr string, payload json.RawMessage, encrypted bool) (*RemoteWSConnection, bool) {
	var authPayload WSAuthPayload
	if err := json.Unmarshal(payload, &authPayload); err != nil {
		log.Printf("[Remote WS] Invalid auth payload from %s: %v", remoteAddr, err)
		h.sendAuthResult(conn, false, "Invalid auth payload")
		return nil, false
	}

	if authPayload.Token == "" {
		h.markAuthFail(remoteAddr)
		h.sendAuthResult(conn, false, "Token required")
		return nil, false
	}

	// 验证令牌
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	server, err := h.repo.GetRemoteServerByToken(ctx, authPayload.Token)
	if err != nil {
		h.markAuthFail(remoteAddr)
		// 同 IP 失败累计 >=3 次后,这行也按 60s 窗口聚合(see shouldRejectIP suppressed log)
		v, _ := h.authFailIPs.Load(remoteAddr)
		if rec, ok := v.(*ipFailRecord); ok {
			rec.mu.Lock()
			fails := rec.failsInWindow
			rec.mu.Unlock()
			if fails < wsFailLogThreshold {
				log.Printf("[Remote WS] Invalid token from %s", remoteAddr)
			}
		} else {
			log.Printf("[Remote WS] Invalid token from %s", remoteAddr)
		}
		h.sendAuthResult(conn, false, "Invalid token")
		return nil, false
	}
	probe := authPayload.XrayMode == storage.XrayModeProbe
	if probe != (server.XrayMode == storage.XrayModeProbe) {
		job, err := h.repo.GetRemoteProbeSwitch(ctx, server.ID)
		if err != nil || !encrypted || !job.Active() || !job.Downloaded || job.Target != authPayload.XrayMode || job.From != server.XrayMode || !authPayload.Capabilities.ProbeSwitch {
			h.sendAuthResult(conn, false, "Agent deployment mode mismatch")
			return nil, false
		}
	}
	if (probe || server.UsesPortableAgent()) && !encrypted {
		h.sendAuthResult(conn, false, "An encrypted connection is required")
		return nil, false
	}

	// auth 通过 → 清掉该 IP 的失败记录,合法 agent 永远不进 cooldown
	h.markAuthSuccess(remoteAddr)

	// 提前解析 IP — wsConn 要带它,cleanup 时离线通知用 conn 自己的 IP 而不是 DB 里(可能已被新 conn 覆盖)。
	// 也用于 token 复用检测:同 token 异 IP 抢占 → 拒绝并锁定 winnerIP。
	// 从远程地址提取 IP(剥 port,正确处理 [::1]:port 形式 IPv6)
	srcIP := stripPort(remoteAddr)
	srcParsed := net.ParseIP(srcIP)
	srcIsV4 := srcParsed != nil && srcParsed.To4() != nil

	// 严格选 v4 字段:agent 上报的 PublicIPv4 优先;失败 fallback 到源 IP **仅当**源是 v4。
	// 老 bug:agent 端 detectPublicIPv4 在 v4 探测失败时会 fallback 到 v6 → 装进 PublicIPv4 字段
	// → master 用 v6 覆盖 db.ip_address → IPv4-only master 反向 HTTP 全部 502。
	// 修复后:agent 端只返 v4(已修);master 端再加一层校验 — 字段不是合法 v4 字符串就丢弃,
	// 让"上次正确的 v4"留在 db 里(UpdateRemoteServerHeartbeat 用 COALESCE/NULLIF 模式跳过空值)。
	v4 := ""
	if reported := strings.TrimSpace(authPayload.PublicIPv4); reported != "" {
		if p := net.ParseIP(reported); p != nil && p.To4() != nil {
			v4 = reported
		}
	}
	if v4 == "" && srcIsV4 {
		v4 = srcIP
	}
	// wsConn.IPAddress 仍带一份(可能空) — cleanup 通知会用它,但若空就回退用 DB 里的旧值
	ip := v4

	// L1:token 已被另一 IP 锁定 → 直接拒绝(冷却期内每 60s 出一行汇总日志,避免刷屏)。
	// 配 unique token 的合法 agent 命中不到这里;只有 token 复用场景才会被挡。
	if rejected, winnerIP, suppressed := h.isTokenConflictRejected(authPayload.Token, ip); rejected {
		if suppressed > 0 {
			log.Printf("[Remote WS] WARN: agent_token reuse — server %s locked to %s, rejected %d auth attempt(s) from other IP(s) in last %v; latest from %s",
				server.Name, winnerIP, suppressed, wsFailLogWindow, ip)
		}
		h.markAuthFail(remoteAddr)
		h.sendAuthResult(conn, false, "token conflict: another agent is using this token; each server must have a unique agent_token")
		return nil, false
	}

	// 检查是否已有连接 — 有的话表示老 cleanup 还没跑就新 auth 来了(快速重启),记下这个状态供后面发对应通知。
	// L2:异 IP 抢占 + 旧 conn 仍活跃 → token 复用,锁定旧 winner + 拒绝新 conn(不 Close 旧 conn,不动 conns map)。
	// 同 IP fast-reconnect / 旧 conn 已僵(LastPing 超 tokenConflictFreshness)→ 走正常抢占流程。
	existingAny, hadPrev := h.conns.Load(authPayload.Token)
	if hadPrev {
		existing := existingAny.(*RemoteWSConnection)
		existing.mu.Lock()
		existingIP := existing.IPAddress
		existingLastPing := existing.LastPing
		existing.mu.Unlock()

		if existingIP != "" && existingIP != ip && time.Since(existingLastPing) < tokenConflictFreshness {
			log.Printf("[Remote WS] WARN: agent_token reuse detected for server %s — existing conn from %s (last ping %v ago), rejected new conn from %s; locking token to %s for %v. Each server must use a unique agent_token.",
				server.Name, existingIP, time.Since(existingLastPing).Round(time.Second), ip, existingIP, tokenConflictCooldown)
			h.markTokenConflict(authPayload.Token, existingIP)
			h.markAuthFail(remoteAddr)
			h.sendAuthResult(conn, false, "token conflict: another agent is using this token; each server must have a unique agent_token")
			return nil, false
		}

		// 同 IP fast-reconnect 或旧 conn 已僵 → 正常抢占
		if _, ok := h.conns.LoadAndDelete(authPayload.Token); ok {
			existing.mu.Lock()
			existing.Conn.Close()
			existing.mu.Unlock()
			log.Printf("[Remote WS] Closed existing connection for server %s", server.Name)
		}
	}

	// 强制加密检查
	if h.crypto != nil && h.crypto.RequireEncryption() && (preAuthConn == nil || preAuthConn.session == nil) {
		log.Printf("[Remote WS] Encryption required but agent %s has no encrypted session", remoteAddr)
		h.sendAuthResult(conn, false, "Encryption required")
		return nil, false
	}

	// 创建新连接，继承密钥交换阶段的 session
	if probe {
		authPayload.Capabilities = AgentCapabilities{
			WebSSH:           authPayload.Capabilities.WebSSH,
			ProbeSwitch:      authPayload.Capabilities.ProbeSwitch,
			AgentSelfUpgrade: authPayload.Capabilities.AgentSelfUpgrade,
			Stream:           authPayload.Capabilities.Stream && authPayload.Capabilities.AgentSelfUpgrade,
		}
	}
	wsConn := &RemoteWSConnection{
		probe:        probe,
		xrayMode:     authPayload.XrayMode,
		xrayReady:    authPayload.XrayReady,
		ServerID:     server.ID,
		ServerName:   server.Name,
		Token:        authPayload.Token,
		Conn:         conn,
		LastPing:     time.Now(),
		Capabilities:      authPayload.Capabilities,
		probeSwitchDetail: strings.TrimSpace(authPayload.ProbeSwitchDetail),
		AgentVersion:      authPayload.AgentVersion,
		IPAddress:         ip,
	}
	if preAuthConn != nil && preAuthConn.session != nil {
		wsConn.session = preAuthConn.session
		wsConn.Encrypted = true
	}

	h.conns.Store(authPayload.Token, wsConn)

	updateCtx, updateCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer updateCancel()
	// auth 时拿到 PublicIPv6 立刻写,**不等首次 heartbeat**(避免 ~10s 窗口期 master 仍不知 v6,
	// 此时若 v4 已经不通,反向请求会失败但有 v6 可用的事实却没被利用)。
	v6 := strings.TrimSpace(authPayload.PublicIPv6)
	ipChanged, latest, err := h.repo.UpdateRemoteServerHeartbeat(updateCtx, authPayload.Token, ip, v6)
	if err != nil {
		log.Printf("[Remote WS] Failed to update server status for %s: %v", server.Name, err)
	} else if ipChanged && latest != nil {
		// agent 换 IP 后,把已存在节点的 clash_config.server 也跟着刷成新的 effective host
		if newHost := chooseClashServerHost(latest); newHost != "" {
			if n, e := h.repo.RefreshNodesServerAddress(updateCtx, latest.Name, newHost); e != nil {
				log.Printf("[Remote WS] auth: refresh nodes server address for %s failed: %v", latest.Name, e)
			} else if n > 0 {
				log.Printf("[Remote WS] auth: refreshed %d node(s) clash.server → %s for %s", n, newHost, latest.Name)
			}
		}
		// v6 节点单独刷新(只动 clash server 含 ':' 的节点)
		if v6 := strings.TrimSpace(latest.IPAddressV6); v6 != "" {
			if n, e := h.repo.RefreshNodesServerAddressV6(updateCtx, latest.Name, v6); e != nil {
				log.Printf("[Remote WS] auth: refresh v6 nodes for %s failed: %v", latest.Name, e)
			} else if n > 0 {
				log.Printf("[Remote WS] auth: refreshed %d v6 node(s) clash.server → %s for %s", n, v6, latest.Name)
			}
		}
		// DDNS:agent 换 IP 后把新 IP 同步到 pull_address 域名的 A/AAAA 记录
		if !probe && h.ddnsManager != nil && latest.DDNSEnabled {
			go h.ddnsManager.Trigger(context.Background(), latest)
		}
		// 隧道转发: 同步更新以此服务器为跳点或目标的转发生效 IP
		if h.ipDriftCallback != nil {
			effectiveIP := strings.TrimSpace(latest.IPAddress)
			if effectiveIP == "" {
				effectiveIP = strings.TrimSpace(latest.IPAddressV6)
			}
			if effectiveIP != "" {
				go func(sid int64, ip string) {
					if err := h.ipDriftCallback(context.Background(), sid, ip); err != nil {
						log.Printf("[Remote WS] auth: forward IP drift sync failed for server %d: %v", sid, err)
					}
				}(latest.ID, effectiveIP)
			}
		}
	}
	// 同步 WARP 安装状态 — 跟 IP 字段分开 update 是为了不破坏 UpdateRemoteServerHeartbeat 签名
	if err := h.repo.UpdateRemoteServerWarpInstalled(updateCtx, authPayload.Token, authPayload.WarpInstalled); err != nil {
		log.Printf("[Remote WS] Failed to update warp_installed for %s: %v", server.Name, err)
	}
	hostWire := ProbeSysWire{
		OSName:    authPayload.OSName,
		OSVersion: authPayload.OSVersion,
		HostArch:  authPayload.HostArch,
		CPUModel:  authPayload.CPUModel,
		CPUCores:  authPayload.CPUCores,
		UptimeSec: authPayload.UptimeSec,
	}
	if info, changed := h.probeStore.IngestHostInfo(server.ID, hostWire); changed {
		if err := h.repo.UpsertRemoteServerHostInfo(updateCtx, server.ID, info); err != nil {
			log.Printf("[Remote WS] Failed to upsert host info for %s: %v", server.Name, err)
		}
	}

	// 通知策略:
	//   - 抢占式重连(hadPrev=true):**不通知**。这是 supervise-daemon 双开 race / agent 升级 /
	//     用户 rc-service restart / 网络抖动 之类的瞬态事件 — 服务器实际不算"下线",用户看到
	//     上下线通知对刷屏是噪音(历史 BUG:LXC supervise-daemon stop/start race 触发数十次
	//     fast reconnect → 几十对通知 → 风控)。OLD conn 的 cleanup goroutine 会检查 conns map,
	//     看到自己已经被替换会跳过 offline 标记;新 conn 的 auth 路径(else 分支)在状态变化时
	//     才发上线通知 — 这俩配合保证只有"真正离线 → 恢复"才有通知。
	//   - 普通重连(prev offline,新 conn 上来):发上线通知。这是真离线 → 恢复。
	if hadPrev {
		log.Printf("[Remote WS] Detected fast reconnect (old conn replaced) for %s — suppressing notification pair", server.Name)
	} else if server.Status != "connected" {
		if IsServerUpgrading(server.ID) {
			log.Printf("[Remote WS] %s came back online during upgrade window — suppressing online notification", server.Name)
		} else if server.Status == storage.RemoteServerStatusOffline && !server.OfflineNotified {
			// 容忍阈值内恢复:下线通知从未发出(offline_notified=0)→ 上线也不发。抖动 / 主控重启后 agent 快速重连走这里。
			log.Printf("[Remote WS] %s recovered within tolerance (offline never notified) — suppressing online notification", server.Name)
		} else {
			log.Printf("[Remote WS] %s status was %s (offline_notified=%v), sending online notification", server.Name, server.Status, server.OfflineNotified)
			go SendServerOnlineNotification(context.Background(), server.Name, ip)
		}
	}

	// 重置回退状态，以便当 WS 处于活动状态时拉收集器停止
	if err := h.repo.ResetRemoteServerPushFailCount(updateCtx, server.ID); err != nil {
		log.Printf("[Remote WS] Failed to reset fallback for %s: %v", server.Name, err)
	}

	log.Printf("[Remote WS] Server %s (%d) authenticated via WebSocket from %s", server.Name, server.ID, remoteAddr)
	authResultPayload, _ := json.Marshal(WSAuthResultPayload{Success: true, Message: "Authenticated"})
	h.sendEncryptedMessage(wsConn, WSMessage{Type: WSMsgTypeAuthResult, Payload: authResultPayload})

	// 通过兼容消息向 Agent 推送本地能力状态。
	if h.capabilityManager != nil {
		// Agent 会按能力状态决定是否接收随后下发的 limiter_config，必须保证消息顺序。
		h.SendCapabilities(wsConn)
	}

	// Connections and reconnects receive one complete runtime policy update:
	// report interval, host-health collection, and the Xray authorization bit.
	// A safe Agent also receives xray_authorized to clear a persisted false
	// value without waiting for a traffic report; legacy Agents receive only
	// non-lifecycle configuration.
	go h.PushAgentRuntimeConfigToAgent(context.Background(), server.ID)

	// embedded 模式：认证成功后推送限速配置。
	if server.XrayMode == "embedded" && h.limiterPusher != nil {
		if h.capabilityManager == nil || (h.capabilityManager.HasFeature(capabilities.FeatureEmbeddedXray) && h.capabilityManager.HasFeature(capabilities.FeatureLimiter)) {
			go h.limiterPusher.PushToServer(context.Background(), server.ID)
		}
	}

	// xray 配置 snapshot 同步: server.Status 在 UpdateRemoteServerHeartbeat 之前抓取的就是上次状态
	// (上面 644 行 update 实际是异步,但 server 这个对象是 GetRemoteServerByToken 拿到的快照,字段不会被改写)。
	// prevStatus == "offline" → 写 pending_recovery(VPS 跑路换机场景);其它 → upsert current(SSH 修复 / 首连)
	if !probe && h.xrayConfigSyncCallback != nil {
		h.scheduleInstallationSafeAutoAction(server.ID, "Xray snapshot sync", func(ctx context.Context) {
			h.xrayConfigSyncCallback(ctx, server.ID, server.Status)
		})
	}

	// Agent 随 auth 上报当前实际 xray_mode。漂移只记录供管理员排查，绝不自动改变
	// embedded/external 拓扑，避免一次重连意外中断代理。
	if !probe && h.xrayModeCorrectCallback != nil && authPayload.XrayMode != "" {
		go h.xrayModeCorrectCallback(context.Background(), server.ID, authPayload.XrayMode)
	}

	// 在第一次连接时自动部署窃取配置（服务器处于挂起状态）
	if server.Use443 && server.Domain != "" && server.Status == "pending" && h.stealSelfDeployer != nil {
		h.scheduleFirstConnectAutoDeploy(server, 5*time.Second)
	}

	return wsConn, true
}

// 处理流量数据消息
func (h *RemoteWSHandler) handleTraffic(wsConn *RemoteWSConnection, payload json.RawMessage) {
	var trafficPayload WSTrafficPayload
	if err := json.Unmarshal(payload, &trafficPayload); err != nil {
		log.Printf("[Remote WS] Invalid traffic payload from server %s: %v", wsConn.ServerName, err)
		return
	}
	// System metrics are independent of Xray counters.  Accepting them before
	// the stats nil check lets an Agent expose host health even while Xray is
	// intentionally absent or stopped; the authenticated WS connection is still
	// the authority for server identity.
	if h.probeStore != nil && trafficPayload.Sysmetrics != nil {
		h.probeStore.IngestSys(wsConn.ServerID, *trafficPayload.Sysmetrics)
		if info, changed := h.probeStore.IngestHostInfo(wsConn.ServerID, *trafficPayload.Sysmetrics); changed {
			ctxHost, cancelHost := context.WithTimeout(context.Background(), 5*time.Second)
			if err := h.repo.UpsertRemoteServerHostInfo(ctxHost, wsConn.ServerID, info); err != nil {
				log.Printf("[Remote WS] Failed to upsert host info for %s: %v", wsConn.ServerName, err)
			}
			cancelHost()
		}
	}
	h.probeStore.ingestMonitoringLatency(wsConn.ServerID, trafficPayload.Latency)

	if wsConn.probe {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		h.recordSystemTraffic(ctx, wsConn, trafficPayload.System)
		return
	}

	if trafficPayload.Stats == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, _, _, _, err := h.repo.UpdateRemoteServerLastActivity(ctx, wsConn.ServerID); err != nil {
		log.Printf("[Remote WS] Failed to update last activity for server %s: %v", wsConn.ServerName, err)
	}
	// 上线通知由 auth handler 那一头负责发(WS 重连必然走 auth),这里不重复

	// 从 db 读 xray_boot_time 用于真重启判定(避免 collector 启发式误判把 client 增删当 xray 重启)
	var xrayBootTime *time.Time
	if server, gerr := h.repo.GetRemoteServer(ctx, wsConn.ServerID); gerr == nil && server != nil {
		xrayBootTime = server.XrayBootTime
	}
	if err := h.collector.ProcessRemoteMetrics(ctx, wsConn.ServerID, trafficPayload.Stats, xrayBootTime); err != nil {
		log.Printf("[Remote WS] Failed to process traffic from server %s: %v", wsConn.ServerName, err)
		return
	}

	// 存最近一次 group 并发连接数(nil = 该 server 当前无连接,覆盖清零)。
	recordServerConnCounts(wsConn.ServerID, trafficPayload.ConnCounts, time.Now())

	// 系统级网卡累计 — 同 HTTP path 的 RemoteTrafficHandler 处理。WS path 之前漏了这段,
	// 导致 source=system 的 server 在 WS 连接模式下 system_*_cycle 永远不动 → traffic_used 静止。
	// 失败只 log 不阻塞(跟 HTTP path 一致);老 agent payload.System==nil → 自动跳过。
	h.recordSystemTraffic(ctx, wsConn, trafficPayload.System)

	if len(trafficPayload.UserSpeeds) > 0 {
		serverID := wsConn.ServerID
		for email, speed := range trafficPayload.UserSpeeds {
			h.userSpeedCache.Store(fmt.Sprintf("%d:%s", serverID, email), speed)
		}
	}

	agentlog.Printf("[Remote WS] Processed traffic from server %s: %d inbounds, %d outbounds, %d users",
		wsConn.ServerName,
		len(trafficPayload.Stats.Inbound),
		len(trafficPayload.Stats.Outbound),
		len(trafficPayload.Stats.User))
}

func (h *RemoteWSHandler) recordSystemTraffic(ctx context.Context, wsConn *RemoteWSConnection, system *RemoteSystemTraffic) {
	if system == nil {
		return
	}
	if err := h.repo.UpsertRemoteServerSystemTraffic(ctx, wsConn.ServerID, system.RxTotal, system.TxTotal, system.BootTimeUnix); err != nil {
		log.Printf("[Remote WS] Failed to upsert system traffic for server %s: %v", wsConn.ServerName, err)
	}
}

func (h *RemoteWSHandler) handleHeartbeat(wsConn *RemoteWSConnection, payload json.RawMessage, remoteAddr string) {
	var hbPayload WSHeartbeatPayload
	if err := json.Unmarshal(payload, &hbPayload); err != nil {
		log.Printf("[Remote WS] Invalid heartbeat payload from server %s: %v", wsConn.ServerName, err)
	}
	if wsConn.probe {
		hbPayload.ListenPort = 0
		hbPayload.XrayBootTime = nil
		hbPayload.WarpInstalled = false
	}

	wsConn.mu.Lock()
	wsConn.LastPing = time.Now()
	wsConn.mu.Unlock()

	// 更新数据库中的心跳
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 严格选 v4 字段(同 handleAuth):agent 上报的 PublicIPv4 必须是合法 v4 才用;
	// 否则 fallback 到 WS 源 IP 也只在源 IP 是 v4 时启用;都不是 v4 → 空,
	// 走 DB UPDATE 时 COALESCE 保留旧值。
	srcIP := stripPort(remoteAddr)
	srcParsed := net.ParseIP(srcIP)
	srcIsV4 := srcParsed != nil && srcParsed.To4() != nil

	v4 := ""
	if reported := strings.TrimSpace(hbPayload.PublicIPv4); reported != "" {
		if p := net.ParseIP(reported); p != nil && p.To4() != nil {
			v4 = reported
		}
	}
	if v4 == "" && srcIsV4 {
		v4 = srcIP
	}

	update := storage.HeartbeatUpdate{
		Token:      wsConn.Token,
		IPAddress:  v4, // 空则 storage 层 COALESCE 保留 db 旧值
		ListenPort: hbPayload.ListenPort,
	}
	if v := strings.TrimSpace(hbPayload.PublicIPv6); v != "" {
		if p := net.ParseIP(v); p != nil && p.To4() == nil {
			update.IPAddressV6 = v // 合法 v6 才存
		}
	}
	if hbPayload.BootTime != nil {
		update.BootTime = hbPayload.BootTime
	}
	if hbPayload.XrayBootTime != nil {
		update.XrayBootTime = hbPayload.XrayBootTime
	}
	if hbPayload.LocalTimestamp > 0 {
		offset := hbPayload.LocalTimestamp - time.Now().Unix()
		update.TimeOffsetSeconds = &offset
	}

	if hbResult, err := h.repo.UpdateRemoteServerHeartbeatWithRestart(ctx, update); err != nil {
		log.Printf("[Remote WS] Failed to update heartbeat for server %s: %v", wsConn.ServerName, err)
		ackPayload, _ := json.Marshal(map[string]any{
			"server_time": time.Now().Unix(),
			"success":     false,
			"error":       "heartbeat_rejected",
		})
		_ = h.sendEncryptedMessage(wsConn, WSMessage{Type: WSMsgTypeHeartbeatAck, Payload: json.RawMessage(ackPayload)})
		if errors.Is(err, storage.ErrRemoteListenPortMismatch) {
			_ = wsConn.Conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "Agent listen port does not match the provisioned port"),
				time.Now().Add(time.Second),
			)
			_ = wsConn.Conn.Close()
		}
		return
	} else if hbResult != nil && hbResult.IPChanged && hbResult.Server != nil {
		// agent 换 IP 后,把已存在节点的 clash_config.server 跟着刷成新的 effective host
		if newHost := chooseClashServerHost(hbResult.Server); newHost != "" {
			if n, e := h.repo.RefreshNodesServerAddress(ctx, hbResult.Server.Name, newHost); e != nil {
				log.Printf("[Remote WS] heartbeat: refresh nodes server address for %s failed: %v", hbResult.Server.Name, e)
			} else if n > 0 {
				log.Printf("[Remote WS] heartbeat: refreshed %d node(s) clash.server → %s for %s", n, newHost, hbResult.Server.Name)
			}
		}
		// v6 节点单独刷新(只动 clash server 含 ':' 的节点)
		if v6 := strings.TrimSpace(hbResult.Server.IPAddressV6); v6 != "" {
			if n, e := h.repo.RefreshNodesServerAddressV6(ctx, hbResult.Server.Name, v6); e != nil {
				log.Printf("[Remote WS] heartbeat: refresh v6 nodes for %s failed: %v", hbResult.Server.Name, e)
			} else if n > 0 {
				log.Printf("[Remote WS] heartbeat: refreshed %d v6 node(s) clash.server → %s for %s", n, v6, hbResult.Server.Name)
			}
		}
		// DDNS:同步新 IP 到域名 A/AAAA 记录
		if !wsConn.probe && h.ddnsManager != nil && hbResult.Server.DDNSEnabled {
			go h.ddnsManager.Trigger(context.Background(), hbResult.Server)
		}
		// 隧道转发: 同步更新以此服务器为跳点或目标的转发生效 IP
		if h.ipDriftCallback != nil {
			effectiveIP := strings.TrimSpace(hbResult.Server.IPAddress)
			if effectiveIP == "" {
				effectiveIP = strings.TrimSpace(hbResult.Server.IPAddressV6)
			}
			if effectiveIP != "" {
				go func(sid int64, ip string) {
					if err := h.ipDriftCallback(context.Background(), sid, ip); err != nil {
						log.Printf("[Remote WS] heartbeat: forward IP drift sync failed for server %d: %v", sid, err)
					}
				}(hbResult.Server.ID, effectiveIP)
			}
		}
	}
	// 心跳里也带 warp_installed,跟踪 agent 主动 install/remove 后的状态变化
	if err := h.repo.UpdateRemoteServerWarpInstalled(ctx, wsConn.Token, hbPayload.WarpInstalled); err != nil {
		log.Printf("[Remote WS] Failed to update warp_installed for server %s: %v", wsConn.ServerName, err)
	}

	ackPayload, _ := json.Marshal(map[string]any{"server_time": time.Now().Unix(), "success": true})
	h.sendEncryptedMessage(wsConn, WSMessage{Type: WSMsgTypeHeartbeatAck, Payload: json.RawMessage(ackPayload)})
}

// 处理实时速度数据消息
func (h *RemoteWSHandler) handleSpeed(wsConn *RemoteWSConnection, payload json.RawMessage) {
	var speedPayload WSSpeedPayload
	if err := json.Unmarshal(payload, &speedPayload); err != nil {
		log.Printf("[Remote WS] Invalid speed payload from server %s: %v", wsConn.ServerName, err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 更新速度报告上的last_heartbeat - 这使服务器标记为在线
	if _, _, _, _, err := h.repo.UpdateRemoteServerLastActivity(ctx, wsConn.ServerID); err != nil {
		log.Printf("[Remote WS] Failed to update last activity for server %s: %v", wsConn.ServerName, err)
	}

	if err := h.repo.UpdateRemoteServerSpeed(ctx, wsConn.ServerID, speedPayload.UploadSpeed, speedPayload.DownloadSpeed); err != nil {
		log.Printf("[Remote WS] Failed to update speed for server %s: %v", wsConn.ServerName, err)
		return
	}

	agentlog.Printf("[Remote WS] Updated speed from server %s: ↑%d B/s ↓%d B/s",
		wsConn.ServerName, speedPayload.UploadSpeed, speedPayload.DownloadSpeed)
}

// 发送认证结果消息
func (h *RemoteWSHandler) sendAuthResult(conn *websocket.Conn, success bool, message string) {
	payload, _ := json.Marshal(WSAuthResultPayload{
		Success: success,
		Message: message,
	})
	h.sendMessage(conn, WSMessage{
		Type:    WSMsgTypeAuthResult,
		Payload: payload,
	})
}

// 发送需要身份验证的消息
func (h *RemoteWSHandler) sendAuthRequired(conn *websocket.Conn) {
	h.sendAuthResult(conn, false, "Authentication required")
}

// 发送 WebSocket 消息
func (h *RemoteWSHandler) sendMessage(conn *websocket.Conn, msg WSMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return conn.WriteMessage(websocket.TextMessage, data)
}

// 检查服务器是否通过 WebSocket 连接
func (h *RemoteWSHandler) IsConnected(token string) bool {
	_, ok := h.conns.Load(token)
	return ok
}

// 返回已连接服务器令牌的列表
func (h *RemoteWSHandler) GetConnectedServers() []string {
	var tokens []string
	h.conns.Range(func(key, value interface{}) bool {
		tokens = append(tokens, key.(string))
		return true
	})
	return tokens
}

func (h *RemoteWSHandler) IsConnectionEncrypted(token string) bool {
	connInterface, ok := h.conns.Load(token)
	if !ok {
		return false
	}
	wsConn := connInterface.(*RemoteWSConnection)
	return wsConn.Encrypted
}

// 将配置更新发送到特定服务器
func (h *RemoteWSHandler) BroadcastConfig(token string, config interface{}) error {
	connInterface, ok := h.conns.Load(token)
	if !ok {
		return nil
	}

	wsConn := connInterface.(*RemoteWSConnection)
	payload, err := json.Marshal(config)
	if err != nil {
		return err
	}

	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()

	return h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeConfig,
		Payload: payload,
	})
}

// SendLimiterConfig 向指定服务器推送限速配置
func (h *RemoteWSHandler) SendLimiterConfig(serverID int64, configs []WSLimiterConfigPayload) error {
	wsConn, ok := h.GetConnectionByServerID(serverID)
	if !ok {
		return nil
	}

	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()
	if limiterSnapshotsContainDenied(configs) && !wsConn.Capabilities.LimiterDeniedV1 {
		return errors.New("Agent lacks limiter_denied_v1 capability; upgrade and reconnect relaydock-agent")
	}
	if limiterSnapshotsContainForwardingSpeed(configs) && !wsConn.Capabilities.ForwardingSpeedLimitV1 {
		return errors.New("Agent lacks forwarding_speed_limit_v1 capability; upgrade and reconnect relaydock-agent")
	}

	for _, cfg := range configs {
		payload, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if err := h.sendEncryptedMessage(wsConn, WSMessage{
			Type:    WSMsgTypeLimiterConfig,
			Payload: payload,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (h *RemoteWSHandler) SendConfigUpdate(serverID int64, updates map[string]string) error {
	wsConn, ok := h.GetConnectionByServerID(serverID)
	if !ok {
		return nil
	}

	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()

	payload, err := json.Marshal(updates)
	if err != nil {
		return err
	}
	return h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeConfigUpdate,
		Payload: payload,
	})
}

// PushAgentRuntimeConfigToAgent sends the complete Agent runtime policy to one
// authenticated Agent. It is a no-op for offline servers.
func (h *RemoteWSHandler) PushAgentRuntimeConfigToAgent(ctx context.Context, serverID int64) {
	if h == nil || h.repo == nil {
		return
	}
	var capabilities AgentCapabilities
	if conn, ok := h.GetConnectionByServerID(serverID); ok {
		capabilities = conn.Capabilities
	}
	if err := h.SendConfigUpdate(serverID, agentRuntimeConfigUpdates(ctx, h.repo, serverID, capabilities)); err != nil {
		log.Printf("[Remote WS] push runtime configuration to server %d: %v", serverID, err)
	}
}

// PushProbeConfigToAgent is retained for callers that refresh probe settings.
// The message intentionally carries the full runtime policy so a probe refresh
// cannot leave an old authorization value behind.
func (h *RemoteWSHandler) PushProbeConfigToAgent(ctx context.Context, serverID int64) {
	h.PushAgentRuntimeConfigToAgent(ctx, serverID)
}

// PushProbeConfigToAll refreshes host-health collection for every connected
// server. Public-probe selection only controls serialization, while the same
// readings remain available to authenticated service management.
func (h *RemoteWSHandler) PushProbeConfigToAll(ctx context.Context) {
	if h == nil || h.repo == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	serverIDs := make([]int64, 0)
	h.conns.Range(func(_, value any) bool {
		if conn, ok := value.(*RemoteWSConnection); ok {
			serverIDs = append(serverIDs, conn.ServerID)
		}
		return true
	})
	if len(serverIDs) == 0 {
		return
	}
	workers := probeConfigFanoutWorkers
	if len(serverIDs) < workers {
		workers = len(serverIDs)
	}
	jobs := make(chan int64)
	var wait sync.WaitGroup
	wait.Add(workers)
	for range workers {
		go func() {
			defer wait.Done()
			for serverID := range jobs {
				h.PushProbeConfigToAgent(ctx, serverID)
			}
		}()
	}
	for _, serverID := range serverIDs {
		select {
		case jobs <- serverID:
		case <-ctx.Done():
			close(jobs)
			wait.Wait()
			return
		}
	}
	close(jobs)
	wait.Wait()
}

// BroadcastConfigUpdate 把 config_update 推给所有当前 WS-mode 在线 agent。
// 用于 admin 在主控修改全局配置(如 traffic_report_interval_ms)后立即生效。
// 非 WS mode (HTTP/Pull) 通过其他通道 (HTTP traffic response 携带) 同步,见 RemoteTrafficHandler。
func (h *RemoteWSHandler) BroadcastConfigUpdate(updates map[string]string) {
	payload, err := json.Marshal(updates)
	if err != nil {
		log.Printf("[Remote WS] BroadcastConfigUpdate marshal failed: %v", err)
		return
	}
	h.conns.Range(func(_, v any) bool {
		wsConn, ok := v.(*RemoteWSConnection)
		if !ok {
			return true
		}
		wsConn.mu.Lock()
		_ = h.sendEncryptedMessage(wsConn, WSMessage{
			Type:    WSMsgTypeConfigUpdate,
			Payload: payload,
		})
		wsConn.mu.Unlock()
		return true
	})
}

// SendCapabilities 向指定连接推送本地能力状态。消息类型保留旧值以兼容现有 Agent。
func (h *RemoteWSHandler) SendCapabilities(wsConn *RemoteWSConnection) {
	if h.capabilityManager == nil {
		return
	}
	status := h.capabilityManager.StatusForAgent()
	payload, err := json.Marshal(status)
	if err != nil {
		return
	}
	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()
	_ = h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeCapabilities,
		Payload: payload,
	})
}

// 删除最近未执行 ping 操作的陈旧连接
func (h *RemoteWSHandler) CleanupStaleConnections(timeout time.Duration) {
	cutoff := time.Now().Add(-timeout)

	h.conns.Range(func(key, value interface{}) bool {
		wsConn := value.(*RemoteWSConnection)
		wsConn.mu.Lock()
		lastPing := wsConn.LastPing
		wsConn.mu.Unlock()

		if lastPing.Before(cutoff) {
			log.Printf("[Remote WS] Cleaning up stale connection for server %s", wsConn.ServerName)
			wsConn.Conn.Close()
			h.conns.Delete(key)
		}
		return true
	})

	// 顺带清理过期的 auth 失败 / token 冲突记录(平时只在成功时删,持续失败/冲突的源会累积)
	now := time.Now()
	h.authFailIPs.Range(func(key, value interface{}) bool {
		rec := value.(*ipFailRecord)
		rec.mu.Lock()
		stale := now.After(rec.rejectUntil) && now.Sub(rec.lastFailAt) > wsFailLogWindow
		rec.mu.Unlock()
		if stale {
			h.authFailIPs.Delete(key)
		}
		return true
	})
	h.tokenConflicts.Range(func(key, value interface{}) bool {
		rec := value.(*tokenConflictRecord)
		rec.mu.Lock()
		stale := now.After(rec.rejectUntil)
		rec.mu.Unlock()
		if stale {
			h.tokenConflicts.Delete(key)
		}
		return true
	})
}

// 启动一个 goroutine，定期清理过时的连接
func (h *RemoteWSHandler) StartCleanupLoop(ctx context.Context, interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				h.CleanupStaleConnections(5 * time.Minute)
			}
		}
	}()
}

// DEAD CODE — 向特定远程服务器发送证书请求。
// agent 端 client.go 没有 case WSMsgTypeCertRequest,消息发到 agent 走 default case 忽略。
// 唯一调用方:certificates_manage.go requestRemoteCertificate(remote_server_id > 0 路径)。
// 详见 requestRemoteCertificate 的注释,要修复请改成 master 本地申请 + deploy 推送。
func (h *RemoteWSHandler) SendCertRequest(token string, payload WSCertRequestPayload) error {
	connInterface, ok := h.conns.Load(token)
	if !ok {
		return errors.New("server not connected")
	}

	wsConn := connInterface.(*RemoteWSConnection)
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()

	return h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeCertRequest,
		Payload: payloadBytes,
	})
}

// 向特定远程服务器发送证书部署命令
func (h *RemoteWSHandler) SendCertDeploy(token string, payload WSCertDeployPayload) error {
	connInterface, ok := h.conns.Load(token)
	if !ok {
		return errors.New("server not connected")
	}

	wsConn := connInterface.(*RemoteWSConnection)
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()

	return h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeCertDeploy,
		Payload: payloadBytes,
	})
}

// CertUpdateHandler 是处理证书更新的回调函数类型
type CertUpdateHandler func(serverID int64, payload WSCertUpdatePayload)

// certUpdateHandler 存储证书更新的回调
var certUpdateHandler CertUpdateHandler

// 设置处理证书更新消息的回调
func (h *RemoteWSHandler) SetCertUpdateHandler(handler CertUpdateHandler) {
	certUpdateHandler = handler
}

// 处理来自远程服务器的证书更新消息
func (h *RemoteWSHandler) handleCertUpdate(wsConn *RemoteWSConnection, payload json.RawMessage) {
	var certPayload WSCertUpdatePayload
	if err := json.Unmarshal(payload, &certPayload); err != nil {
		log.Printf("[Remote WS] Invalid cert_update payload from %s: %v", wsConn.ServerName, err)
		return
	}

	log.Printf("[Remote WS] Received cert_update from %s: domain=%s, success=%v",
		wsConn.ServerName, certPayload.Domain, certPayload.Success)

	// 调用已注册的处理程序（如果可用）
	if certUpdateHandler != nil {
		certUpdateHandler(wsConn.ServerID, certPayload)
	}
}

// WSScanResultPayload 表示扫描结果负载（Agent -> Master）
type WSScanResultPayload struct {
	XrayRunning bool                     `json:"xray_running"`
	XrayVersion string                   `json:"xray_version,omitempty"`
	Inbounds    []map[string]interface{} `json:"inbounds,omitempty"`
	// Phase 3B 新增:每个 email 累计「设备数超限被踢」次数(自 agent 启动起单调递增)。
	// 主控按 delta = current - prev_seen 算单周期增量,delta>0 触发 tg 通知。
	// 向后兼容:老 agent 无此字段 → 主控当 0;新 agent + 老主控也无害。
	DeviceKicks map[string]int64 `json:"device_kicks,omitempty"`
}

// ScanResultHandler 是处理扫描结果的回调函数类型
type ScanResultHandler func(serverID int64, payload WSScanResultPayload)

// scanResultHandler 存储扫描结果的回调
var scanResultHandler ScanResultHandler

// 设置处理扫描结果消息的回调
func (h *RemoteWSHandler) SetScanResultHandler(handler ScanResultHandler) {
	scanResultHandler = handler
}

// 设置首次连接时自动部署steal-self 配置的回调
func (h *RemoteWSHandler) SetStealSelfDeployer(deployer func(ctx context.Context, serverID int64) error) {
	h.stealSelfDeployer = deployer
}

// 处理来自远程服务器的扫描结果消息
func (h *RemoteWSHandler) handleScanResult(wsConn *RemoteWSConnection, payload json.RawMessage) {
	var scanPayload WSScanResultPayload
	if err := json.Unmarshal(payload, &scanPayload); err != nil {
		log.Printf("[Remote WS] Invalid scan_result payload from %s: %v", wsConn.ServerName, err)
		return
	}

	log.Printf("[Remote WS] Received scan_result from %s: xray_running=%v, inbounds=%d",
		wsConn.ServerName, scanPayload.XrayRunning, len(scanPayload.Inbounds))

	if handler := scanResultHandler; handler != nil {
		// The handler may reconcile Xray through WS RPC. Running it on this read
		// loop would prevent the loop from receiving the corresponding RPC reply
		// and deadlock the reconciliation until its context expires.
		go handler(wsConn.ServerID, scanPayload)
	}
}

// WSTokenUpdatePayload 表示令牌更新负载（Master -> Agent）
type WSTokenUpdatePayload struct {
	ServerToken string    `json:"server_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// 向连接的代理发送新的服务器令牌
func (h *RemoteWSHandler) SendTokenUpdate(oldToken string, newToken string, expiresAt time.Time) error {
	connInterface, ok := h.conns.Load(oldToken)
	if !ok {
		return errors.New("server not connected")
	}

	wsConn := connInterface.(*RemoteWSConnection)

	payload := WSTokenUpdatePayload{
		ServerToken: newToken,
		ExpiresAt:   expiresAt,
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	wsConn.mu.Lock()
	defer wsConn.mu.Unlock()

	err = h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeTokenUpdate,
		Payload: payloadBytes,
	})

	if err != nil {
		return err
	}

	// 更新连接的令牌引用
	h.conns.Delete(oldToken)
	wsConn.Token = newToken
	h.conns.Store(newToken, wsConn)

	log.Printf("[Remote WS] Sent token_update to server %s, new token will expire at %s",
		wsConn.ServerName, expiresAt.Format(time.RFC3339))

	return nil
}

// 处理来自代理的域延迟探测结果
func (h *RemoteWSHandler) handleDomainLatencyResult(payload json.RawMessage) {
	var result WSDomainLatencyResultPayload
	if err := json.Unmarshal(payload, &result); err != nil {
		log.Printf("[Remote WS] Invalid domain_latency_result payload: %v", err)
		return
	}

	if ch, ok := h.pendingProbes.Load(result.RequestID); ok {
		ch.(chan WSDomainLatencyResultPayload) <- result
	}
}

// 通过 WebSocket 向代理发送域延迟探测请求并等待结果。
func (h *RemoteWSHandler) SendDomainLatencyProbe(serverID int64, domains []string, timeoutMs int) (*WSDomainLatencyResultPayload, error) {
	wsConn, ok := h.GetConnectionByServerID(serverID)
	if !ok {
		return nil, errors.New("server not connected via WebSocket")
	}

	requestID := time.Now().UnixNano()
	reqID := fmt.Sprintf("%d-%d", serverID, requestID)

	resultCh := make(chan WSDomainLatencyResultPayload, 1)
	h.pendingProbes.Store(reqID, resultCh)
	defer func() {
		h.pendingProbes.Delete(reqID)
		close(resultCh)
	}()

	probePayload := WSDomainLatencyProbePayload{
		RequestID: reqID,
		Domains:   domains,
		TimeoutMs: timeoutMs,
	}
	payloadBytes, err := json.Marshal(probePayload)
	if err != nil {
		return nil, fmt.Errorf("marshal probe payload: %w", err)
	}

	wsConn.mu.Lock()
	err = h.sendEncryptedMessage(wsConn, WSMessage{
		Type:    WSMsgTypeDomainLatencyProbe,
		Payload: payloadBytes,
	})
	wsConn.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("send probe message: %w", err)
	}

	// 等待超时结果（探测超时 + 5 秒缓冲区）
	waitTimeout := time.Duration(timeoutMs)*time.Millisecond + 5*time.Second
	select {
	case result := <-resultCh:
		return &result, nil
	case <-time.After(waitTimeout):
		return nil, fmt.Errorf("domain latency probe timed out after %v", waitTimeout)
	}
}

// CloseByServerID 断开并移除指定服务器的所有活跃 WebSocket 连接(删除/移入回收站或被接管时调用)。
func (h *RemoteWSHandler) CloseByServerID(serverID int64) {
	if h == nil || serverID <= 0 {
		return
	}
	var toClose []*RemoteWSConnection
	var keys []any
	h.conns.Range(func(key, value any) bool {
		if wsConn, ok := value.(*RemoteWSConnection); ok && wsConn != nil && wsConn.ServerID == serverID {
			keys = append(keys, key)
			toClose = append(toClose, wsConn)
		}
		return true
	})
	for i, key := range keys {
		h.conns.Delete(key)
		wsConn := toClose[i]
		if wsConn != nil && wsConn.Conn != nil {
			wsConn.mu.Lock()
			_ = wsConn.Conn.Close()
			wsConn.mu.Unlock()
		}
	}
	h.clearUserSpeedCache(serverID)
	clearServerConnCounts(serverID)
}

// 按服务器 ID 返回服务器的 WebSocket 连接
func (h *RemoteWSHandler) GetConnectionByServerID(serverID int64) (*RemoteWSConnection, bool) {
	var found *RemoteWSConnection
	h.conns.Range(func(key, value any) bool {
		wsConn := value.(*RemoteWSConnection)
		if wsConn.ServerID == serverID {
			found = wsConn
			return false // 停止迭代
		}
		return true
	})
	return found, found != nil
}

func (h *RemoteWSHandler) clearUserSpeedCache(serverID int64) {
	prefix := fmt.Sprintf("%d:", serverID)
	h.userSpeedCache.Range(func(key, _ any) bool {
		if k, ok := key.(string); ok && strings.HasPrefix(k, prefix) {
			h.userSpeedCache.Delete(key)
		}
		return true
	})
}

func (h *RemoteWSHandler) GetUserSpeeds(serverID int64) map[string]int64 {
	prefix := fmt.Sprintf("%d:", serverID)
	result := make(map[string]int64)
	h.userSpeedCache.Range(func(key, value any) bool {
		if k, ok := key.(string); ok && strings.HasPrefix(k, prefix) {
			email := k[len(prefix):]
			if speed, ok := value.(int64); ok {
				result[email] = speed
			}
		}
		return true
	})
	return result
}
