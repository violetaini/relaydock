package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/secretbox"

	_ "modernc.org/sqlite"
)

// parseNullTimeString 将 sql.NullString 解析为 *time.Time。
// Modernc.org/sqlite 将 time.Time 存储为 RFC3339 字符串，sql.NullTime 无法直接扫描。
func parseNullTimeString(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
	} {
		if t, err := time.Parse(layout, ns.String); err == nil {
			return &t
		}
	}
	return nil
}

const (
	pragmaJournalMode = "PRAGMA journal_mode=WAL;"

	// DSN 中嵌入的 per-connection pragma — modernc.org/sqlite 在 sql.Open 解析 file: URI 时
	// 把每条 _pragma 装进新连接的 init 钩子,新 conn 拿来时自动跑。原来 SetMaxOpenConns(1) +
	// 单次 db.Exec(pragmaJournalMode) 够用,改成多连接(L3:防 token 复用引爆的 DB 写脉冲
	// 饿死无关 server)后必须每 conn 都设 busy_timeout,否则锁竞争立刻报 SQLITE_BUSY。
	//   - busy_timeout=5000  写锁忙时自动等 5s(刚好匹配业务层 5s context),避免立刻失败
	//   - journal_mode=WAL   多 reader 并发 + 1 writer,跟现有 pragmaJournalMode 一致
	//   - synchronous=NORMAL WAL 推荐组合(FULL 仅在断电时多一层保护,代价是显著变慢)
	//   - journal_size_limit=64MB  checkpoint 后把 -wal 文件截回 ≤64MB(默认 -1=无限,-wal 只涨不缩)。
	//     配合 main.go 里周期性 wal_checkpoint(TRUNCATE),避免长跑容器里 arcway.db-wal 无界膨胀。
	sqliteDSNPragma = "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(normal)&_pragma=journal_size_limit(67108864)&_pragma=secure_delete(ON)"

	// 多连接数:实测 1 个 SQLite 数据库文件并发写仍串行(文件锁),但多 conn 让"读 / 短写"
	// 不会被"长写 / 等锁"完全堵死。8 ≈ 典型 server 数 + 后台采集/订阅生成的并发,留充裕度。
	sqliteMaxOpenConns = 8
	sqliteMaxIdleConns = 4
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

const (
	SubscriptionButtonQR     = "qr"
	SubscriptionButtonCopy   = "copy"
	SubscriptionButtonImport = "import"
)

// TrafficRecord 表示特定日期的聚合流量快照。
type TrafficRecord struct {
	Date           time.Time
	TotalLimit     int64
	TotalUsed      int64
	TotalRemaining int64
}

// TrafficRepository 管理流量使用快照的持久性。
type TrafficRepository struct {
	db                         *sql.DB
	authMutationMu             sync.RWMutex
	userAuthorizationLeases    sync.Map // username -> *sync.Mutex
	packageAuthorizationLeases sync.Map // package ID -> *sync.Mutex
	sessionRevokerMu           sync.RWMutex
	sessionRevoker             func(string)
	managedNodeMu              sync.Mutex
	remoteInstallationLeases   sync.Map // serverID (int64) -> *sync.RWMutex
	nodeSecretMu               sync.RWMutex
	nodeSecretBox              *secretbox.Box
	billingCacheMu             sync.Mutex
	billingCache               map[int64]trafficBillingCacheEntry
}

// AuthMutationMutex is shared with auth.Manager so account lifecycle changes
// cannot race the final session-issuance callback after authentication.
func (r *TrafficRepository) AuthMutationMutex() *sync.RWMutex {
	if r == nil {
		return nil
	}
	return &r.authMutationMu
}

// SetSessionRevoker connects persistent account lifecycle changes to the
// process-local token store without making storage depend on auth.
func (r *TrafficRepository) SetSessionRevoker(revoke func(string)) {
	if r == nil {
		return
	}
	r.sessionRevokerMu.Lock()
	r.sessionRevoker = revoke
	r.sessionRevokerMu.Unlock()
}

func (r *TrafficRepository) revokeMemorySessions(username string) {
	r.sessionRevokerMu.RLock()
	revoke := r.sessionRevoker
	r.sessionRevokerMu.RUnlock()
	if revoke != nil {
		revoke(username)
	}
}

// SubscriptionLink 表示向客户端公开的可配置订阅条目。
type SubscriptionLink struct {
	ID           int64
	Name         string
	Type         string
	Description  string
	RuleFilename string
	Buttons      []string
	ShortURL     string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func normalizeSubscriptionButtons(input []string) []string {
	if len(input) == 0 {
		return append([]string(nil), defaultSubscriptionButtons...)
	}

	seen := make(map[string]struct{}, len(input))
	for _, button := range input {
		key := strings.ToLower(strings.TrimSpace(button))
		if _, ok := allowedSubscriptionButtons[key]; ok {
			seen[key] = struct{}{}
		}
	}

	if len(seen) == 0 {
		return append([]string(nil), defaultSubscriptionButtons...)
	}

	order := []string{SubscriptionButtonQR, SubscriptionButtonCopy, SubscriptionButtonImport}
	normalized := make([]string, 0, len(seen))
	for _, button := range order {
		if _, ok := seen[button]; ok {
			normalized = append(normalized, button)
		}
	}

	return normalized
}

func encodeSubscriptionButtons(input []string) (string, error) {
	normalized := normalizeSubscriptionButtons(input)
	data, err := json.Marshal(normalized)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func decodeSubscriptionButtons(encoded string) []string {
	if strings.TrimSpace(encoded) == "" {
		return append([]string(nil), defaultSubscriptionButtons...)
	}

	var raw []string
	if err := json.Unmarshal([]byte(encoded), &raw); err != nil {
		return append([]string(nil), defaultSubscriptionButtons...)
	}

	return normalizeSubscriptionButtons(raw)
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanSubscriptionLink(scanner rowScanner) (SubscriptionLink, error) {
	var (
		link    SubscriptionLink
		buttons string
	)

	if err := scanner.Scan(&link.ID, &link.Name, &link.Type, &link.Description, &link.RuleFilename, &buttons, &link.ShortURL, &link.CreatedAt, &link.UpdatedAt); err != nil {
		return SubscriptionLink{}, err
	}
	if err := ValidateSubscribeFilename(link.RuleFilename); err != nil {
		return SubscriptionLink{}, fmt.Errorf("invalid stored subscription rule filename for id %d: %w", link.ID, err)
	}

	link.Buttons = decodeSubscriptionButtons(buttons)

	return link, nil
}

var (
	ErrTokenNotFound                             = errors.New("token not found")
	ErrUserNotFound                              = errors.New("user not found")
	ErrUserExists                                = errors.New("user already exists")
	ErrUserInactive                              = errors.New("user is inactive")
	ErrUserInboundConfigConflict                 = errors.New("user inbound credential conflicts with an existing protocol or credential")
	ErrReservedUsername                          = errors.New("username is reserved")
	ErrUsernameRenameRequiresCredentialMigration = errors.New("username cannot be changed while remote access is configured")
	ErrRuleVersionNotFound                       = errors.New("rule version not found")
	ErrSubscriptionNotFound                      = errors.New("subscription link not found")
	ErrSubscriptionExists                        = errors.New("subscription link already exists")
	ErrNodeNotFound                              = errors.New("node not found")
	ErrNodeMutationChanged                       = errors.New("node inbound mutation changed during operation")
	ErrSubscribeFileNotFound                     = errors.New("subscribe file not found")
	ErrSubscribeFileExists                       = errors.New("subscribe file already exists")
	ErrSubscribeFileChanged                      = errors.New("subscribe file changed during operation")
	ErrSubscribeFilenameHistory                  = errors.New("subscribe filename has archived history")
	ErrCustomShortCodeExists                     = errors.New("该短码已被占用，请更换一个")
	ErrSharedServerNotFound                      = errors.New("shared server not found")
	ErrFederatedServerNotFound                   = errors.New("federated server not found")
	ErrUserSettingsNotFound                      = errors.New("user settings not found")
	ErrExternalSubscriptionNotFound              = errors.New("external subscription not found")
	ErrExternalSubscriptionExists                = errors.New("external subscription already exists")
	ErrProxyProviderConfigExists                 = errors.New("proxy provider config already exists")
	ErrPackageNotFound                           = errors.New("package not found")
	ErrPackageExists                             = errors.New("package already exists")
	ErrRemoteServerNotFound                      = errors.New("remote server not found")
	ErrRemoteServerExists                        = errors.New("remote server already exists")
	ErrRemoteServerRecycledExists                = errors.New("remote server name already exists in recycle bin")
	ErrRemoteServerNotRecycled                   = errors.New("remote server is not in recycle bin")
	ErrRemoteListenPortMismatch                  = errors.New("remote Agent listen port mismatch")
	ErrRemoteInstallationActive                  = errors.New("remote server installation is already active")
	ErrRemoteInstallationInvalid                 = errors.New("remote server installation is invalid or expired")
	ErrRemoteInstallationAborted                 = errors.New("remote server installation was aborted")
	ErrRemoteInstallationRollingBack             = errors.New("remote server installation is rolling back")
	ErrRemoteInstallationPolicy                  = errors.New("remote server installation policy changed")
	ErrRemoteInstallationNotReady                = errors.New("remote server installation is not ready")
	ErrRemoteInstallationNotPrepared             = errors.New("remote server installation is not prepared")
	ErrRemoteInstallTicketInvalid                = errors.New("remote server install ticket is invalid, expired, or already used")
	ErrCertificateNotFound                       = errors.New("certificate not found")
	ErrCertificateExists                         = errors.New("certificate already exists")
)

const ReservedGlobalAPITokenUsername = "api-token-admin"

func IsReservedUsername(username string) bool {
	return strings.EqualFold(strings.TrimSpace(username), ReservedGlobalAPITokenUsername)
}

// IsValidRemoteManagementListenPort reserves port+1 for the expiry guard.
// Zero means the Agent default and is resolved during first heartbeat.
func IsValidRemoteManagementListenPort(port int) bool {
	return port == 0 || (port >= 1024 && port <= 65534)
}

var (
	allowedSubscriptionButtons = map[string]struct{}{
		SubscriptionButtonQR:     {},
		SubscriptionButtonCopy:   {},
		SubscriptionButtonImport: {},
	}
	defaultSubscriptionButtons = []string{
		SubscriptionButtonQR,
		SubscriptionButtonCopy,
		SubscriptionButtonImport,
	}
)

const (
	TrafficMethodUp   = "up"
	TrafficMethodDown = "down"
	TrafficMethodBoth = "both"

	NodeTrafficResetMonthly   = "monthly"
	NodeTrafficResetQuarterly = "quarterly"
	NodeTrafficResetYearly    = "yearly"
)

// NormalizeNodeTrafficResetPeriod keeps old API clients compatible: an omitted
// period continues to mean monthly whenever is_reset is enabled.
func NormalizeNodeTrafficResetPeriod(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return NodeTrafficResetMonthly, nil
	}
	switch value {
	case NodeTrafficResetMonthly, NodeTrafficResetQuarterly, NodeTrafficResetYearly:
		return value, nil
	default:
		return "", fmt.Errorf("invalid node traffic reset period %q", value)
	}
}

// Package is an optional entitlement bundle template. Nodes are granted
// directly, while server and forwarding entries materialize as source-tracked
// grants when the package is assigned to a user.
type Package struct {
	ID                                int64             `json:"id"`
	Name                              string            `json:"name"`
	Description                       string            `json:"description"`
	TrafficLimitGB                    float64           `json:"traffic_limit_gb"`                   // 套餐总流量限制 (GB)，0=不限
	TrafficLimitBytes                 int64             `json:"-"`                                  // 套餐总流量限制（字节）
	NodeModuleTrafficLimitGB          float64           `json:"node_module_traffic_limit_gb"`       // 固定节点模块总流量限制 (GB)，0=不限
	NodeModuleTrafficLimitBytes       int64             `json:"-"`                                  // 固定节点模块总流量限制（字节）
	ServerModuleTrafficLimitGB        float64           `json:"server_module_traffic_limit_gb"`     // 服务器授权模块总流量限制 (GB)，0=不限
	ServerModuleTrafficLimitBytes     int64             `json:"-"`                                  // 服务器授权模块总流量限制（字节）
	ForwardingModuleTrafficLimitGB    float64           `json:"forwarding_module_traffic_limit_gb"` // 转发线路模块总流量限制 (GB)，0=不限
	ForwardingModuleTrafficLimitBytes int64             `json:"-"`                                  // 转发线路模块总流量限制（字节）
	SubscribeModuleTrafficLimitGB     float64           `json:"subscribe_module_traffic_limit_gb"`  // 关联订阅模块总流量限制 (GB)，0=不限
	SubscribeModuleTrafficLimitBytes  int64             `json:"-"`                                  // 关联订阅模块总流量限制（字节）
	CycleDays                         int               `json:"cycle_days"`                         // 包裹持续时间（天）
	IsReset                           bool              `json:"is_reset"`                           // 是否启用固定节点流量定期重置
	ResetDay                          int               `json:"reset_day"`                          // 重置的月份日期 (1-31)
	NodeTrafficResetPeriod            string            `json:"node_traffic_reset_period"`          // monthly / quarterly / yearly
	Nodes                             []int64           `json:"nodes"`                              // 关联节点 ID
	SubscribeFileIDs                  []int64           `json:"subscribe_file_ids,omitempty"`       // 关联订阅 ID
	SubscribeMultipliers              map[int64]float64 `json:"subscribe_multipliers,omitempty"`    // subscribe_id → 倍率
	SubscribeSpeedLimits              map[int64]float64 `json:"subscribe_speed_limits,omitempty"`   // subscribe_id → 限速 (Mbps)
	SubscribeTrafficLimits            map[int64]float64 `json:"subscribe_traffic_limits,omitempty"` // subscribe_id → 流量额度 (GB)
	SubscribeDeviceLimits             map[int64]int     `json:"subscribe_device_limits,omitempty"`  // subscribe_id → 设备数限制
	NodeMultipliers                   map[int64]float64 `json:"node_multipliers,omitempty"`         // node_id → 倍率;遗留套餐为 nil = 全部按 1
	SpeedLimitMbps                    float64           `json:"speed_limit_mbps"`                   // 限速 (Mbps)，0=不限
	DeviceLimit                       int               `json:"device_limit"`                       // 设备数限制，0=不限
	// 套餐级 per-node 限速覆盖。map 含 key 即生效:0 = 显式不限速,>0 = 该值;不含 key = 不限速。
	NodeSpeedLimits map[int64]float64 `json:"node_speed_limits,omitempty"`
	// 套餐固定节点独立流量额度，单位 GB。0/缺省均表示该节点不限流量；
	// 套餐总流量字段保留仅用于旧 API/数据库兼容，不再作为回退额度。
	NodeTrafficLimits map[int64]float64 `json:"node_traffic_limits,omitempty"`
	// 套餐级 per-node 客户端数覆盖。语义同上。
	NodeDeviceLimits map[int64]int            `json:"node_device_limits,omitempty"`
	AutoSpeedRules   []AutoSpeedLimitRule     `json:"auto_speed_rules,omitempty"`
	ServerGrants     []PackageServerGrant     `json:"server_grants"`
	ForwardingGrants []PackageForwardingGrant `json:"forwarding_grants"`
	ShortCode        string                   `json:"short_code"`
	TrafficMode      string                   `json:"traffic_mode"`
	TemplateFilename  string                   `json:"template_filename"` // 套餐绑的 V3 模板;空 = 走系统默认模板
	BlockCNIP         bool                     `json:"block_cn_ip"`       // 套餐用户流量屏蔽 CN IP
	OutboundPolicy    *OutboundPolicy          `json:"outbound_policy,omitempty"`
	OutboundScopeMode string                   `json:"outbound_scope_mode,omitempty"` // "all" (默认) | "selected"
	OutboundNodeIDs   []int64                  `json:"outbound_node_ids,omitempty"`
	OutboundServerIDs []int64                  `json:"outbound_server_ids,omitempty"`
	OutboundPolicies  []PackageOutboundRule    `json:"outbound_policies,omitempty"`
	CreatedAt         time.Time                `json:"created_at"`
	UpdatedAt        time.Time                `json:"updated_at"`
}

// PackageServerGrant describes the self-service node authorization created by
// a package. The assignment window is the grant window, so dates deliberately
// do not live in the template entry.
type PackageServerGrant struct {
	ServerID                int64    `json:"server_id"`
	MaxActiveNodes          int      `json:"max_active_nodes"`
	SpeedLimitMbps          float64  `json:"speed_limit_mbps"`
	ConnectionLimit         int      `json:"connection_limit"`
	TrafficLimitBytes       int64    `json:"traffic_limit_bytes"`
	BillingMode             string   `json:"billing_mode"`
	ResetPolicy             string   `json:"reset_policy"`
	ResetDay                int      `json:"reset_day"`
	AllowedProtocols        []string `json:"allowed_protocols"`
	AllowedProtocolProfiles []string `json:"allowed_protocol_profiles"`
}

// PackageForwardingGrant describes the forwarding authorization created by a
// package. TunnelID is the stable database id; tunnel APIs also expose it next
// to their public id.
type PackageForwardingGrant struct {
	TunnelID                  int64   `json:"tunnel_id"`
	MaxActiveForwards         int     `json:"max_active_forwards"`
	PerForwardSpeedMbps       float64 `json:"per_forward_speed_mbps"`
	PerForwardConnectionLimit int     `json:"per_forward_connection_limit"`
	TrafficLimitBytes         int64   `json:"traffic_limit_bytes"`
	BillingModeOverride       *string `json:"billing_mode_override,omitempty"`
}

func (p *Package) TrafficMultiplier() int64 {
	if p.TrafficMode == "twoway" {
		return 2
	}
	return 1
}

// MultiplierForNode 返回某节点在该套餐内的倍率。**每个节点(含 routed 出站节点)的倍率都是独立的**:
// 只看该节点自己在 NodeMultipliers 里的配置,没配 → 1.0(默认权重)。
// 不再回退到父/根节点 —— routed 节点虽与根节点共用同一 inbound,但在 xray 里是不同的 user(email/UUID),
// 流量能按 email 精确归属到具体 routed 节点(见 GetUserWeightedTraffic 的子账号路径),故各算各的倍率,
// 不该被根节点倍率覆盖。
func (p *Package) MultiplierForNode(nodeID int64) float64 {
	if p == nil || len(p.NodeMultipliers) == 0 {
		return 1.0
	}
	if m, ok := p.NodeMultipliers[nodeID]; ok && m > 0 {
		return m
	}
	return 1.0
}

// serializeNodeMultipliers 把 map 序列化为 JSON,**清理掉不在 nodes 列表里的残留 key**
// (取消勾选节点时 UI 可能没同步删 map 项,在这里兜底);全部省略默认值 1.0 节省空间。
// nil/空/全是 1.0 → 返回 "{}"。
func serializeNodeMultipliers(m map[int64]float64, nodes []int64) string {
	if len(m) == 0 {
		return "{}"
	}
	keep := make(map[string]float64, len(m))
	allowed := make(map[int64]bool, len(nodes))
	for _, id := range nodes {
		allowed[id] = true
	}
	for id, v := range m {
		if !allowed[id] {
			continue
		}
		if v <= 0 || v == 1.0 {
			continue
		}
		keep[fmt.Sprintf("%d", id)] = v
	}
	if len(keep) == 0 {
		return "{}"
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// serializeNodeFloatMap 把 node_id → float 的 map 序列化为 JSON。
// 与 serializeNodeMultipliers 不同:**0 值必须保留**(0 = 显式不限速,有语义)。
// 当 nodes 非 nil 时按白名单过滤(套餐场景);nodes = nil 时不过滤(用户 override,套餐可能切换)。
func serializeNodeFloatMap(m map[int64]float64, nodes []int64) string {
	if len(m) == 0 {
		return "{}"
	}
	var allowed map[int64]bool
	if nodes != nil {
		allowed = make(map[int64]bool, len(nodes))
		for _, id := range nodes {
			allowed[id] = true
		}
	}
	keep := make(map[string]float64, len(m))
	for id, v := range m {
		if allowed != nil && !allowed[id] {
			continue
		}
		// 允许 0(显式不限速)。负数视为无效跳过。
		if v < 0 {
			continue
		}
		keep[fmt.Sprintf("%d", id)] = v
	}
	if len(keep) == 0 {
		return "{}"
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// serializeNodeIntMap 把 node_id → int 的 map 序列化为 JSON。语义同 serializeNodeFloatMap。
func serializeNodeIntMap(m map[int64]int, nodes []int64) string {
	if len(m) == 0 {
		return "{}"
	}
	var allowed map[int64]bool
	if nodes != nil {
		allowed = make(map[int64]bool, len(nodes))
		for _, id := range nodes {
			allowed[id] = true
		}
	}
	keep := make(map[string]int, len(m))
	for id, v := range m {
		if allowed != nil && !allowed[id] {
			continue
		}
		if v < 0 {
			continue
		}
		keep[fmt.Sprintf("%d", id)] = v
	}
	if len(keep) == 0 {
		return "{}"
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// unmarshalStringKeyedMap 把 {"123": 1.5} 这类 JSON 反序列化为 map[int64]float64。
// 出错时 *out 保持 nil。
func unmarshalStringKeyedMap(s string, out *map[int64]float64) {
	tmp := map[string]float64{}
	if err := json.Unmarshal([]byte(s), &tmp); err != nil || len(tmp) == 0 {
		return
	}
	m := make(map[int64]float64, len(tmp))
	for k, v := range tmp {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil {
			continue
		}
		m[id] = v
	}
	if len(m) > 0 {
		*out = m
	}
}

// unmarshalStringKeyedIntMap 把 {"123": 5} 这类 JSON 反序列化为 map[int64]int。
func unmarshalStringKeyedIntMap(s string, out *map[int64]int) {
	tmp := map[string]int{}
	if err := json.Unmarshal([]byte(s), &tmp); err != nil || len(tmp) == 0 {
		return
	}
	m := make(map[int64]int, len(tmp))
	for k, v := range tmp {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil {
			continue
		}
		m[id] = v
	}
	if len(m) > 0 {
		*out = m
	}
}

// SpeedLimitMbpsForNode 返回某节点在该套餐内的限速值,以及 map 是否含 key。
// found=true 时该值是套餐对此节点的"显式设置"(可能为 0,表示显式不限速);
// found=false 时调用方应继续 fallback 到 SpeedLimitMbps。
// routed 子节点(自身不在套餐 NodeSpeedLimits 里)传入 parentNodeID,自动回退到父物理节点。
func (p *Package) SpeedLimitMbpsForNode(nodeID int64, parentNodeID *int64) (float64, bool) {
	if p == nil {
		return 0, false
	}
	if v, ok := p.NodeSpeedLimits[nodeID]; ok {
		return v, true
	}
	if parentNodeID != nil {
		if v, ok := p.NodeSpeedLimits[*parentNodeID]; ok {
			return v, true
		}
	}
	return 0, false
}

// TrafficLimitGBForNode returns the independent fixed-node traffic quota.
// Unlike speed/device settings, traffic does not inherit from a physical
// parent: each selected physical or routed node owns a distinct usage bucket.
func (p *Package) TrafficLimitGBForNode(nodeID int64) (float64, bool) {
	if p == nil {
		return 0, false
	}
	v, ok := p.NodeTrafficLimits[nodeID]
	return v, ok
}

// DeviceLimitForNode 返回某节点在该套餐内的客户端数,以及 map 是否含 key。语义同 SpeedLimitMbpsForNode。
func (p *Package) DeviceLimitForNode(nodeID int64, parentNodeID *int64) (int, bool) {
	if p == nil {
		return 0, false
	}
	if v, ok := p.NodeDeviceLimits[nodeID]; ok {
		return v, true
	}
	if parentNodeID != nil {
		if v, ok := p.NodeDeviceLimits[*parentNodeID]; ok {
			return v, true
		}
	}
	return 0, false
}

type AutoSpeedLimitRule struct {
	Type             string  `json:"type"`              // "sustained" | "burst"
	ThresholdMbps    float64 `json:"threshold_mbps"`    // 触发阈值 (Mbps)
	SustainedSeconds int     `json:"sustained_seconds"` // sustained: 持续时长; burst: 单次最短时长
	WindowSeconds    int     `json:"window_seconds"`    // burst: 时间窗口
	BurstCount       int     `json:"burst_count"`       // burst: 窗口内触发次数
	LimitMbps        float64 `json:"limit_mbps"`        // 限速后速率 (Mbps)
	LimitDuration    int     `json:"limit_duration"`    // 限速持续时间 (秒)
}

// OutboundCustomRule defines a custom domain or IP routing rule for a node's outbound policy.
type OutboundCustomRule struct {
	Type        string   `json:"type"`         // "domain" | "ip"
	Values      []string `json:"values"`       // domain/geosite or ip/geoip entries
	OutboundTag string   `json:"outbound_tag"` // "IPv4" | "blocked" | "warp" | "warp-v4" | "warp-v6" | "direct"
}

// OutboundPolicy defines quick per-node Xray outbound routing shortcuts.
type OutboundPolicy struct {
	GoogleIPv4    bool                 `json:"google_ipv4,omitempty"`
	GoogleWarp    bool                 `json:"google_warp,omitempty"`
	BlockCNIP     bool                 `json:"block_cn_ip,omitempty"`
	ForceIPv4     bool                 `json:"force_ipv4,omitempty"`
	OpenAIIPv4    bool                 `json:"openai_ipv4,omitempty"`
	StreamingWarp bool                 `json:"streaming_warp,omitempty"`
	BlockAds      bool                 `json:"block_ads,omitempty"`
	BlockBT       bool                 `json:"block_bt,omitempty"`
	CustomRules   []OutboundCustomRule `json:"custom_rules,omitempty"`
}

// PackageOutboundRule binds an OutboundPolicy to a specific subset (or all) of a package's nodes and servers.
type PackageOutboundRule struct {
	ID        string         `json:"id,omitempty"`
	Name      string         `json:"name,omitempty"`
	Policy    OutboundPolicy `json:"policy"`
	ScopeMode string         `json:"scope_mode,omitempty"` // "all" | "selected"
	NodeIDs   []int64        `json:"node_ids,omitempty"`
	ServerIDs []int64        `json:"server_ids,omitempty"`
}

func (r PackageOutboundRule) AppliesToNode(nodeID int64) bool {
	if r.ScopeMode != "selected" {
		return true
	}
	for _, id := range r.NodeIDs {
		if id == nodeID {
			return true
		}
	}
	return false
}

func (r PackageOutboundRule) AppliesToServer(serverID int64) bool {
	if r.ScopeMode != "selected" {
		return true
	}
	for _, id := range r.ServerIDs {
		if id == serverID {
			return true
		}
	}
	return false
}

// EffectiveOutboundPolicies returns the package's normalized list of scoped outbound rules,
// falling back to legacy single OutboundPolicy / BlockCNIP when OutboundPolicies is empty.
func (p *Package) EffectiveOutboundPolicies() []PackageOutboundRule {
	if p == nil {
		return nil
	}
	if len(p.OutboundPolicies) > 0 {
		out := make([]PackageOutboundRule, len(p.OutboundPolicies))
		copy(out, p.OutboundPolicies)
		return out
	}
	if legacy := p.EffectiveOutboundPolicy(); legacy != nil {
		scopeMode := p.OutboundScopeMode
		if scopeMode != "selected" {
			scopeMode = "all"
		}
		return []PackageOutboundRule{{
			ID:        "default",
			Policy:    *legacy,
			ScopeMode: scopeMode,
			NodeIDs:   p.OutboundNodeIDs,
			ServerIDs: p.OutboundServerIDs,
		}}
	}
	return nil
}

// EffectiveOutboundPolicy returns the package's normalized outbound policy,
// preserving backward compatibility with legacy block_cn_ip.
func (p *Package) EffectiveOutboundPolicy() *OutboundPolicy {
	if p == nil {
		return nil
	}
	if p.OutboundPolicy != nil {
		cp := *p.OutboundPolicy
		return &cp
	}
	if p.BlockCNIP {
		return &OutboundPolicy{BlockCNIP: true}
	}
	return nil
}

// OutboundAppliesToNode reports whether the package outbound policy applies to nodeID.
func (p *Package) OutboundAppliesToNode(nodeID int64) bool {
	if p == nil {
		return false
	}
	if p.OutboundScopeMode != "selected" {
		return true
	}
	for _, id := range p.OutboundNodeIDs {
		if id == nodeID {
			return true
		}
	}
	return false
}

// OutboundAppliesToServer reports whether the package outbound policy applies to self-created nodes on serverID.
func (p *Package) OutboundAppliesToServer(serverID int64) bool {
	if p == nil {
		return false
	}
	if p.OutboundScopeMode != "selected" {
		return true
	}
	for _, id := range p.OutboundServerIDs {
		if id == serverID {
			return true
		}
	}
	return false
}

// Node代表存储在数据库中的代理节点。
type Node struct {
	ID                int64
	Username          string
	RawURL            string
	NodeName          string
	Protocol          string
	ParsedConfig      string
	ClashConfig       string
	Enabled           bool
	Tag               string
	Tags              []string // 多标签支持（兼容旧版单Tag）
	OriginalServer    string
	OriginalDomain    string // IP 解析功能专用：解析为 IP 前的原始域名（用于"恢复域名"）。与 OriginalServer（服务器名/路由键）严格区分
	InboundTag        string // 关联入站标签（用于将节点链接到入站）
	InboundMutationID string // 创建该远端入站的 mutation_id；删除时作为所有权 fencing token
	ChainProxyNodeID  *int64 // 链式代理目标节点 ID
	NodeType          string // 'physical' (默认)、'routed' (路由出站) 或 'forwarded' (转发克隆)
	ParentNodeID      *int64 // routed 节点指向其父物理节点
	RoutedOutboundTag string // routed 节点专用:绑定的 outbound tag(空 = 非 routed 节点);常用查询展示
	RoutedOwner       string // routed 节点专用:'shared'(默认,admin 创建,进入套餐池) | 'user'(用户私有路由出站)
	RelayOrigServer   string // 中转:配置中转后记录的原服务器地址(空=未配置中转);此时 clash server 为中转地址
	RelayOrigPort     int    // 中转:原服务器端口
	OutboundPolicy    *OutboundPolicy
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// RoutedNodeDetail 路由出站节点的完整元数据,通过专用 GetRoutedNodeDetail 读取。
// 包含 Node 基本字段 + routed_* 字段。
type RoutedNodeDetail struct {
	Node
	RoutedOutboundTag     string
	RoutedOutboundJSON    string
	RoutedRuleMarktag     string
	RoutedAdminEmail      string
	RoutedAdminCredential string
}

// SubscribeFile 表示订阅文件配置。
type SubscribeFile struct {
	Generation                *SubscriptionGeneration
	ID                        int64
	Name                      string
	Description               string
	URL                       string
	Type                      string
	Filename                  string
	FileShortCode             string // 用于短链接的 3 字符代码（自动生成）
	CustomShortCode           string // 用户自定义短码（唯一，优先）
	AutoSyncCustomRules       bool
	TemplateFilename          string   // 绑定的 V3 模板文件名
	SelectedTags              []string // 选中的节点标签（DB 中 JSON 数组）— legacy,与 SelectedNodeIDs 二选一
	SelectedNodeIDs           []int64  // 选中的节点 ID（DB 中 JSON 数组）— 优先于 SelectedTags;空 → 回退 tag 过滤
	SelectedCustomRuleIDs     []int64  // 该订阅生效的覆写规则 ID（空=全部启用的生效）
	SelectedOverrideScriptIDs []int64  // 该订阅生效的覆写脚本 ID（空=全部启用的生效）
	StatsServerIDs            string   // 流量统计服务器 ID（逗号分隔 remote_servers.id）
	TrafficLimit              *float64 // 手动流量上限(GB)，nil=跟随服务器
	SortOrder                 int
	RawOutput                 bool
	CreatedBy                 string // 创建者用户名
	AutoUpdateInterval        int    // 自动更新间隔(秒), 0=不自动更新
	LastSyncAt                *time.Time
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
}

// UserSettings 代表用户特定的配置。
type UserSettings struct {
	Username             string
	ForceSyncExternal    bool
	MatchRule            string     // "节点名称"或"服务器端口"
	SyncScope            string     // "saved_only"或"all" - 同步外部订阅的范围
	KeepNodeName         bool       // 同步时保留原始节点名称
	CacheExpireMinutes   int        // 缓存过期时间（分钟）
	SyncTraffic          bool       // 同步外部订阅的流量信息
	NodeNameFilter       string     // 正则表达式过滤节点名称
	AppendSubInfo        bool       // 同步外部订阅时把剩余流量/天数拼到节点名后
	CustomRulesEnabled   bool       // 启用自定义规则功能
	EnableShortLink      bool       // 启用订阅短链接功能
	UseNewTemplateSystem bool       // 使用新的模板系统（基于数据库），默认true
	EnableProxyProvider  bool       // 启用代理提供商功能
	NodeOrder            []int64    // 节点显示顺序（节点 ID 数组）
	DebugEnabled         bool       // 启用调试日志记录到文件
	DebugLogPath         string     // 当前调试日志文件的路径
	DebugStartedAt       *time.Time // 调试日志记录何时开始
	CreatedAt            time.Time
	UpdatedAt            time.Time
}

// SystemConfig 代表所有用户共享的全局系统配置。
type SystemConfig struct {
	ProxyGroupsSourceURL          string // 代理组配置的远程 URL
	ClientCompatibilityMode       bool   // 自动过滤客户端不兼容的节点
	EnableShortLink               bool   // 全局启用订阅短链接
	SpeedCollectInterval          int    // 网速采集间隔（秒），默认 3
	TrafficCollectInterval        int    // 流量采集间隔（秒），默认 60
	TrafficCheckInterval          int    // 流量限额检查间隔（秒），默认 120
	HeartbeatInterval             int    // 心跳间隔（秒），默认 30
	AgentLogEnabled               bool   // 是否打印 agent 交互日志，默认关闭
	NotifyEnabled                 bool
	TelegramBotToken              string
	TelegramChatID                string
	NotifyLogin                   bool
	NotifySubscribeFetch          bool
	NotifyDailyTraffic            bool
	NotifyServerOffline           bool
	NotifyServerOnline            bool
	NotifyTrafficThreshold        bool
	NotifyDailyTrafficTime        string // "HH:MM"，默认 "08:00"
	NotifyTrafficThresholdPercent int    // 0-100，默认 80

	// Phase 2: 9 个新通知开关 + 2 个参数(默认全 false / 0,需 admin 在系统设置主动开)
	NotifyTrafficThreshold80      bool   // 用户流量达 80% 预警
	NotifyOverLimit               bool   // 用户流量超 100%(已踢)
	NotifyPackageExpiring         bool   // 套餐 N 天内到期
	NotifyPackageExpiringDays     int    // N 默认 3
	NotifyPackageExpired          bool   // 套餐已到期
	NotifyUserRegistered          bool   // 新用户注册
	NotifyTelegramBound           bool   // 用户首次绑定 TG
	NotifyCertResult              bool   // 证书申请成败
	NotifyAgentLongOffline        bool   // agent 长期离线
	NotifyAgentLongOfflineMinutes int    // 默认 30
	NotifyDeviceLimitExceeded     bool   // 设备数超限(agent 上报触发)
	EnableOverrideScripts         bool   // 启用覆写脚本功能
	SubscriptionOutputFormat      string // 订阅序列化格式: "yaml"(default) or "json"。仅影响 Clash 客户端输出。
	SilentMode                    bool   // 静默模式：所有请求返回404，仅订阅接口可用
	SilentModeTimeout             int    // 获取订阅后恢复访问的分钟数，默认15
	EnableManagementFeatures      bool   // 启用管理功能（模板、订阅管理等菜单）
	DefaultTemplateFilename       string // 默认模板文件名（rule_templates/目录下）
	// 根路径短链接:直接 GET /<code>(无 /x/ 前缀)会尝试匹配同 code 的 /x/ 短链;命中则放行,
	// 未命中按安全规则计入暴力枚举失败计数。
	EnableRootShortLinks bool

	// 节点名称倍率前缀:订阅生成时,套餐内 multiplier != 1 的节点 name 前面加
	// "{Left}{multiplier}{Right}" 前缀;Left/Right 默认 「」,用户可改。
	NodeNameMultiplierPrefixEnabled bool
	NodeNameMultiplierLeft          string
	NodeNameMultiplierRight         string
}

// ExternalSubscription表示用户导入的外部订阅URL。
type ExternalSubscription struct {
	ID          int64
	Username    string
	Name        string
	URL         string
	UserAgent   string // User-Agent 请求头
	NodeCount   int
	LastSyncAt  *time.Time
	Upload      int64      // 已上传流量（字节）
	Download    int64      // 已下载流量（字节）
	Total       int64      // 总流量（字节）
	Expire      *time.Time // 过期时间
	TrafficMode string     // 流量统计方式: "download", "upload", "both"
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// CustomRule 表示 DNS、规则或规则提供者的自定义规则。
type CustomRule struct {
	ID        int64
	Name      string
	Type      string // "dns"、"规则"、"规则提供者"
	Mode      string // "替换"、"前置"
	Content   string
	Enabled   bool
	CreatedBy string // 创建者用户名(用户权限隔离);'' 视为 admin 历史数据
	CreatedAt time.Time
	UpdatedAt time.Time
}

// OverrideScript 表示 JavaScript 覆写脚本。
type OverrideScript struct {
	ID        int64
	Username  string
	Name      string
	Hook      string // "post_fetch" | "pre_save_nodes"
	Content   string
	Enabled   bool
	SortOrder int
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CustomRuleApplication 跟踪自定义规则应用了哪些内容来订阅文件
type CustomRuleApplication struct {
	ID              int64
	SubscribeFileID int64
	CustomRuleID    int64
	RuleType        string // "dns"、"规则"、"规则提供者"
	RuleMode        string // "替换"、"前置"
	AppliedContent  string // 已应用的 JSON 序列化内容
	ContentHash     string // 内容的 SHA256 哈希值用于快速比较
	AppliedAt       time.Time
}

// ProxyProviderConfig 表示代理提供程序配置。
type ProxyProviderConfig struct {
	ID                        int64
	Username                  string
	ExternalSubscriptionID    int64
	Name                      string
	Type                      string
	Interval                  int
	Proxy                     string
	SizeLimit                 int
	Header                    string
	HealthCheckEnabled        bool
	HealthCheckURL            string
	HealthCheckInterval       int
	HealthCheckTimeout        int
	HealthCheckLazy           bool
	HealthCheckExpectedStatus int
	Filter                    string
	ExcludeFilter             string
	ExcludeType               string
	GeoIPFilter               string
	Override                  string
	ProcessMode               string
	CreatedAt                 time.Time
	UpdatedAt                 time.Time
}

// XrayServer 表示 Xray 服务器配置。
type XrayServer struct {
	ID                   int64     `json:"id"`
	Name                 string    `json:"name"`
	Host                 string    `json:"host"`
	Port                 int       `json:"port"`
	Description          string    `json:"description,omitempty"`
	IsPrimary            bool      `json:"is_primary"`
	ProcessID            int       `json:"process_id"`
	ConfigPath           string    `json:"config_path,omitempty"`
	TrafficLimit         int64     `json:"traffic_limit"`
	TrafficResetDay      int       `json:"traffic_reset_day"`
	TrafficUsedOffset    int64     `json:"traffic_used_offset"`
	TrafficUsed          int64     `json:"traffic_used"`           // 计算字段
	CurrentUploadSpeed   int64     `json:"current_upload_speed"`   // 实时上传速度
	CurrentDownloadSpeed int64     `json:"current_download_speed"` // 实时下载速度
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

// 远程服务器的连接模式常量。
const (
	ConnectionModePush      = "push"
	ConnectionModePull      = "pull"
	ConnectionModeWebSocket = "websocket"
	ConnectionModeAuto      = "auto"
)

// 远程服务器状态常量。
const (
	RemoteServerStatusPending   = "pending"
	RemoteServerStatusConnected = "connected"
	RemoteServerStatusOffline   = "offline"
)

// BatchInbound 表示批量入站配置。
type BatchInbound struct {
	ID        int64
	BatchID   string
	Tag       string
	ServerID  int64
	Protocol  string
	Port      int
	CreatedAt time.Time
}

// BatchOutb​​ound 表示批量出站配置。
type BatchOutbound struct {
	ID        int64
	BatchID   string
	Tag       string
	ServerID  int64
	Protocol  string
	CreatedAt time.Time
}

// XrayModeProbe collects host telemetry over an outbound connection.
const XrayModeProbe = "probe"

// RemoteServer 代表远程服务器配置。
type RemoteServer struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Token         string     `json:"token"` // 服务器令牌（代理持有，用于推送到服务器）- 保留用于向后兼容
	Status        string     `json:"status"`
	LastHeartbeat *time.Time `json:"last_heartbeat,omitempty"`
	IPAddress     string     `json:"ip_address,omitempty"`
	// IPAddressV6 由 agent 在 dual-stack 服务器上单独探测后上报。
	// 用途:master HTTP 反向请求时,v4 dial 失败 → fallback 试 v6。
	// 空值 = agent 不支持上报 / 服务器无 v6 → 退化为只走 v4(与历史行为一致)。
	IPAddressV6 string `json:"ip_address_v6,omitempty"`
	// IPv6Enabled 管理员开关(默认 true)。关闭后:服务管理不显示 v6、添加节点不可选 v6。
	// 与 ip_address_v6 是否为空解耦 —— 因为 agent 上报空 v6 时后端 COALESCE 会保留旧地址,
	// 单靠"地址是否为空"无法表达"用户主动关闭了 v6"。
	IPv6Enabled bool `json:"ipv6_enabled"`
	// AutoUpdateAgent 是否自动平滑更新 Agent (默认 true)。创建与编辑时可在高级区关闭。
	AutoUpdateAgent bool `json:"auto_update_agent"`
	// OfflineNotified 当前离线周期是否已发过下线通知。配合 offline_since 做"容忍阈值"防抖:
	// 离线满阈值秒才发下线通知(offline_notified 置 1);重连时只有 offline_notified=1 才补发上线通知。
	OfflineNotified bool `json:"offline_notified"`
	// WarpInstalled agent 已注册 Cloudflare WARP(warp.json 存在 + device_id 非空)。
	// agent 在 auth + heartbeat 时上报;master 用来在 server 卡片渲染空心 W 图标 badge。
	WarpInstalled        bool       `json:"warp_installed"`
	Domain               string     `json:"domain,omitempty"`
	BootTime             *time.Time `json:"boot_time,omitempty"`
	XrayBootTime         *time.Time `json:"xray_boot_time,omitempty"`
	BootCount            int        `json:"boot_count"`
	XrayBootCount        int        `json:"xray_boot_count"`
	TokenExpiresAt       *time.Time `json:"token_expires_at,omitempty"`
	LastTokenRefresh     *time.Time `json:"last_token_refresh,omitempty"`
	ConnectionMode       string     `json:"connection_mode"`
	PullAddress          string     `json:"pull_address,omitempty"`
	PullPort             int        `json:"pull_port,omitempty"`
	PullToken            string     `json:"pull_token,omitempty"` // 代理令牌（服务器持有，用于从代理拉取）- 旧字段名称
	LastPullAt           *time.Time `json:"last_pull_at,omitempty"`
	PushFailCount        int        `json:"push_fail_count"`
	LastPushFail         *time.Time `json:"last_push_fail,omitempty"`
	FallbackToPull       bool       `json:"fallback_to_pull"`
	FallbackAt           *time.Time `json:"fallback_at,omitempty"`
	CurrentUploadSpeed   int64      `json:"current_upload_speed"`
	CurrentDownloadSpeed int64      `json:"current_download_speed"`
	SpeedUpdatedAt       *time.Time `json:"speed_updated_at,omitempty"`
	XrayRunning          bool       `json:"xray_running"`
	XrayVersion          string     `json:"xray_version,omitempty"`
	XrayScannedAt        *time.Time `json:"xray_scanned_at,omitempty"`
	ListenPort           int        `json:"listen_port,omitempty"`
	InstallPlatform      string     `json:"install_platform,omitempty"`
	TrafficLimit         int64      `json:"traffic_limit"`
	TrafficResetDay      int        `json:"traffic_reset_day"`
	// 双令牌系统字段
	AgentToken            string     `json:"agent_token,omitempty"` // 代理令牌（服务器持有，用于从代理拉取）
	AgentTokenExpiresAt   *time.Time `json:"agent_token_expires_at,omitempty"`
	LastAgentTokenRefresh *time.Time `json:"last_agent_token_refresh,omitempty"`
	Use443                bool       `json:"use_443"`                       // 是否使用443端口与nginx+xray隧道
	StealSelf             bool       `json:"steal_self"`                    // 安装/重装时是否允许自动接管本机443
	StealMode             string     `json:"steal_mode,omitempty"`          // "tunnel" | "fallback"，默认 tunnel
	NginxMode             string     `json:"nginx_mode"`                    // "managed"(Arcway 管理) | "reuse_existing"(复用系统 Nginx)
	SiteType              string     `json:"site_type,omitempty"`           // "static" | "proxy"
	SiteValue             string     `json:"site_value,omitempty"`          // 静态路径或反向代理地址
	XrayMode              string     `json:"xray_mode"`                     // "embedded" (默认全托管) 或 "external"(接管现有环境)
	TimeOffsetSeconds     *int64     `json:"time_offset_seconds,omitempty"` // agent 与主控的时钟偏差（秒）
	TrafficUsedOffset     int64      `json:"traffic_used_offset"`
	// 流量统计规则: "both"(默认,上行+下行) / "upload"(仅上行) / "download"(仅下行)
	// 影响:主控聚合该服务器节点流量时按规则累加。**用户流量不受此字段影响**,
	// 用户已用流量按套餐 traffic_mode(oneway/twoway)单独算。
	TrafficStatsMode string `json:"traffic_stats_mode"`
	// TrafficSource 服务器"已用流量"的数据源 — "xray"(默认,聚合 node_traffic,跟节点视图口径一致)
	// 或 "system"(用 agent 上报的 /proc/net/dev 累计 RX/TX,跟 VPS 服务商网卡计费口径一致)。
	// 节点视图 / 用户视图 / 套餐 enforcement 不受此字段影响,它们恒为 xray 维度。
	TrafficSource string `json:"traffic_source"`
	CountryCode   string `json:"country_code,omitempty"`
	// SystemRxCycle / SystemTxCycle 当前 cycle(reset_day 之间)内累加的系统网卡 RX/TX 字节,
	// 用于 traffic_source='system' 时算 server.traffic_used = SystemRxCycle + SystemTxCycle + offset(按 stats_mode)。
	SystemRxCycle int64 `json:"system_rx_cycle"`
	SystemTxCycle int64 `json:"system_tx_cycle"`
	// SystemLastSeenRx / SystemLastSeenTx 上次 agent 上报的 /proc/net/dev 累计值,
	// 用于算 delta 与 reboot 检测:RX 倒退(同 boot_time 下)= /proc 异常,差跳过 1 次后续正常;
	// SystemBootTimeUnix 跟 agent 上报的值对比变化 → 正常 reboot,基线重建不计 delta。
	SystemLastSeenRx       int64      `json:"system_last_seen_rx"`
	SystemLastSeenTx       int64      `json:"system_last_seen_tx"`
	SystemBootTimeUnix     int64      `json:"system_boot_time_unix"`
	SystemTrafficUpdatedAt *time.Time `json:"system_traffic_updated_at,omitempty"`
	// DDNS 自动同步:agent 心跳上报 IP 变化时,主控自动调 DNS provider API 更新 pull_address 域名的 A/AAAA 记录
	DDNSEnabled      bool       `json:"ddns_enabled"`
	DDNSProviderID   int64      `json:"ddns_provider_id"` // 0=自动(按证书),>0=显式指定 dns_providers.id
	DDNSLastSyncedAt *time.Time `json:"ddns_last_synced_at,omitempty"`
	DDNSLastError    string     `json:"ddns_last_error,omitempty"`
	DDNSPending      bool       `json:"ddns_pending"` // 正在同步中
	// LastTrafficResetAt 最近一次按 traffic_reset_day 自动重置服务器流量的时间(防同月反复重置)
	LastTrafficResetAt *time.Time `json:"last_traffic_reset_at,omitempty"`
	IsFederated        bool       `json:"is_federated"`      // 是否为接入的"分享服务器"(联邦)，非持久化字段
	FederationPrefix   string     `json:"federation_prefix"` // 分享服务器上新增入站的 tag 前缀，非持久化字段
	DeletedAt          *time.Time `json:"deleted_at,omitempty"`
	PurgeAfter         *time.Time `json:"purge_after,omitempty"`
	DeleteReason       string     `json:"delete_reason,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

func (server RemoteServer) UsesPortableAgent() bool {
	return server.InstallPlatform == "windows" || server.InstallPlatform == "openwrt"
}

// NodeTraffic 表示节点的流量统计信息。
type NodeTraffic struct {
	ID            int64     `json:"id"`
	ServerID      int64     `json:"server_id"`
	Tag           string    `json:"tag"`
	Type          string    `json:"type"`
	Uplink        int64     `json:"uplink"`
	Downlink      int64     `json:"downlink"`
	TotalUplink   int64     `json:"total_uplink"`
	TotalDownlink int64     `json:"total_downlink"`
	LastUplink    int64     `json:"last_uplink"`
	LastDownlink  int64     `json:"last_downlink"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ServerSystemTrafficSnapshot 每日 00:00 拍摄的"该 server 此时的 system_rx_cycle / system_tx_cycle"。
// 前端服务器视图 traffic_source='system' 模式下,用 (当前 cycle - 选定日期 baseline) 算今日/本周/本月增量。
type ServerSystemTrafficSnapshot struct {
	ServerID int64  `json:"server_id"`
	Date     string `json:"date"`
	RxCycle  int64  `json:"rx_cycle"`
	TxCycle  int64  `json:"tx_cycle"`
}

// UserTraffic 表示用户的流量统计信息。
type UserTraffic struct {
	ID            int64     `json:"id"`
	ServerID      int64     `json:"server_id"`
	Username      string    `json:"username"`
	Uplink        int64     `json:"uplink"`
	Downlink      int64     `json:"downlink"`
	TotalUplink   int64     `json:"total_uplink"`
	TotalDownlink int64     `json:"total_downlink"`
	LastUplink    int64     `json:"last_uplink"`
	LastDownlink  int64     `json:"last_downlink"`
	CycleStart    time.Time `json:"cycle_start"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// TrafficSnapshot 代表每日流量快照。
type TrafficSnapshot struct {
	ID               int64
	ServerID         int64
	Date             string
	InboundUplink    int64
	InboundDownlink  int64
	OutboundUplink   int64
	OutboundDownlink int64
	UserUplink       int64
	UserDownlink     int64
	CreatedAt        time.Time
}

type NodeTrafficSnapshot struct {
	ID       int64  `json:"id"`
	ServerID int64  `json:"server_id"`
	Tag      string `json:"tag"`
	// Type 区分 'inbound' / 'outbound',前端按 type='inbound' 过滤减 server 视图 baseline,
	// 避免老 schema 无 type 时 sum(inbound+outbound snap) 大于 sum(inbound live) → 减出负数 clamp 0。
	Type     string `json:"type"`
	Date     string `json:"date"`
	Uplink   int64  `json:"uplink"`
	Downlink int64  `json:"downlink"`
}

type UserTrafficSnapshot struct {
	ID       int64  `json:"id"`
	ServerID int64  `json:"server_id"`
	Username string `json:"username"`
	Date     string `json:"date"`
	Uplink   int64  `json:"uplink"`
	Downlink int64  `json:"downlink"`
}

var (
	allowedTrafficMethods = map[string]struct{}{
		TrafficMethodUp:   {},
		TrafficMethodDown: {},
		TrafficMethodBoth: {},
	}
)

// 初始化存储在给定路径或 DSN 中的新的 SQLite 支持的存储库。
func NewTrafficRepository(path string) (*TrafficRepository, error) {
	if path == "" {
		return nil, errors.New("traffic repository path is empty")
	}

	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("create traffic data directory: %w", err)
		}
	}

	// 把裸路径转成 file: URI 并挂载 per-connection pragma(busy_timeout / WAL / synchronous)。
	// :memory: 与已是 file: URI 的 DSN 保持原样;后者由调用方负责挂载需要的 pragma。
	dsn := path
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		dsn = "file:" + path + "?" + sqliteDSNPragma
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}

	db.SetMaxOpenConns(sqliteMaxOpenConns)
	db.SetMaxIdleConns(sqliteMaxIdleConns)
	// 空闲连接最多留 5 分钟就回收 — 释放其持有的 WAL 读快照,让 checkpoint 能抽干旧帧。
	// (不设时 idle conn 永不回收,长跑容器里旧读标记会一直钉住 WAL。)
	db.SetConnMaxIdleTime(5 * time.Minute)

	// 兜底再 Exec 一次 — DSN _pragma 在某些 modernc.org/sqlite 版本路径异常时可能不生效,
	// 这里在第一个 conn 上强制设一次 journal_mode 让整库进入 WAL(db-level、persistent),
	// 并设 journal_size_limit 让 checkpoint 后 -wal 文件缩回。
	if _, err := db.Exec(pragmaJournalMode); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable wal: %w", err)
	}
	if _, err := db.Exec("PRAGMA journal_size_limit=67108864"); err != nil {
		log.Printf("[storage] set journal_size_limit failed (non-fatal): %v", err)
	}
	if _, err := db.Exec("PRAGMA secure_delete=ON"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable secure delete: %w", err)
	}

	repo := &TrafficRepository{db: db}
	if err := repo.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return repo, nil
}

// 关闭会释放底层数据库资源。
func (r *TrafficRepository) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

// Checkpoint 强制 WAL 检查点以确保所有数据都写入主数据库文件。
// 这在创建备份之前很有用。
func (r *TrafficRepository) Checkpoint() error {
	if r == nil || r.db == nil {
		return nil
	}
	_, err := r.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

func (r *TrafficRepository) migrate() error {
	const trafficSchema = `
CREATE TABLE IF NOT EXISTS traffic_records (
    date TEXT PRIMARY KEY,
    total_limit INTEGER NOT NULL,
    total_used INTEGER NOT NULL,
    total_remaining INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

	if _, err := r.db.Exec(trafficSchema); err != nil {
		return fmt.Errorf("migrate traffic_records: %w", err)
	}

	// 节点测速结果。source: master_local(主控本机) / 预留 home_tester。
	const speedTestResultsSchema = `
CREATE TABLE IF NOT EXISTS speed_test_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'master_local',
    down_mbps REAL NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT -1,
    test_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT NOT NULL DEFAULT '',
    tested_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_speed_test_node ON speed_test_results(node_id);
`
	if _, err := r.db.Exec(speedTestResultsSchema); err != nil {
		return fmt.Errorf("migrate speed_test_results: %w", err)
	}
	// 出口 IP 列(老库幂等加列):测速时经代理回显的对端 IP,用于核对出站链路是否符合预期。
	if err := r.ensureTableColumn("speed_test_results", "egress_ip", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate speed_test_results.egress_ip: %w", err)
	}

	// 家用测速端:反向 WS 连入主控,凭 token_hash 认证。
	const speedTestersSchema = `
CREATE TABLE IF NOT EXISTS speed_testers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL DEFAULT '',
    last_seen TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(speedTestersSchema); err != nil {
		return fmt.Errorf("migrate speed_testers: %w", err)
	}

	// 服务器线路测速与节点代理测速语义不同，独立存储，避免 node_id=0 污染节点最新结果。
	const lineSpeedTestResultsSchema = `
CREATE TABLE IF NOT EXISTS line_speedtest_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('master', 'remote')),
    server_id INTEGER NOT NULL DEFAULT 0,
    server_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'failed')),
    error TEXT NOT NULL DEFAULT '',
    ping_ms REAL NOT NULL DEFAULT 0,
    download_mbps REAL NOT NULL DEFAULT 0,
    upload_mbps REAL NOT NULL DEFAULT 0,
    jitter_ms REAL,
    packet_loss_percent REAL,
    isp TEXT NOT NULL DEFAULT '',
    egress_ip TEXT NOT NULL DEFAULT '',
    test_server TEXT NOT NULL DEFAULT '',
    server_location TEXT NOT NULL DEFAULT '',
    implementation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_line_speedtest_target
    ON line_speedtest_results(target_kind, server_id, id DESC);
`
	if _, err := r.db.Exec(lineSpeedTestResultsSchema); err != nil {
		return fmt.Errorf("migrate line_speedtest_results: %w", err)
	}
	// 异步任务无法跨主控进程恢复。启动时把遗留 running 明确收口，避免前端永久轮询。
	if _, err := r.db.Exec(`UPDATE line_speedtest_results
		SET status = 'failed', error = '主控重启，测速任务未完成', completed_at = CURRENT_TIMESTAMP
		WHERE status = 'running'`); err != nil {
		return fmt.Errorf("recover stale line speedtest jobs: %w", err)
	}

	const userTrafficRecordsSchema = `
CREATE TABLE IF NOT EXISTS user_traffic_records (
    username TEXT NOT NULL,
    date TEXT NOT NULL,
    total_limit INTEGER NOT NULL,
    total_used INTEGER NOT NULL,
    total_remaining INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (username, date)
);
`
	if _, err := r.db.Exec(userTrafficRecordsSchema); err != nil {
		return fmt.Errorf("migrate user_traffic_records: %w", err)
	}
	if _, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS user_billed_traffic_daily (
		date TEXT PRIMARY KEY,
		billed_bytes INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("migrate user_billed_traffic_daily: %w", err)
	}

	const userTokenSchema = `
CREATE TABLE IF NOT EXISTS user_tokens (
    username TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

	if _, err := r.db.Exec(userTokenSchema); err != nil {
		return fmt.Errorf("migrate user_tokens: %w", err)
	}

	// 每用户 API 令牌(供 MCP / 程序化访问)。与订阅 token、全局 api_token 隔离;
	// 库里只存 token 的 sha256(token_hash),明文仅创建时返回一次。鉴权时按 hash 解析出 username,
	// 权限完全等同该用户登录态(普通用户令牌调 admin 接口会被 RequireAdmin 拦截)。
	const userAPITokenSchema = `
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL,
    name         TEXT NOT NULL DEFAULT '',
    token_hash   TEXT NOT NULL UNIQUE,
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_user_api_tokens_username ON user_api_tokens(username);
`
	if _, err := r.db.Exec(userAPITokenSchema); err != nil {
		return fmt.Errorf("migrate user_api_tokens: %w", err)
	}

	// 如果 user_short_code 列不存在，则将其添加到 user_tokens 表中（3 字符代码）
	if err := r.ensureUserTokenColumn("user_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// 为user_short_code创建唯一索引（仅适用于非空值）
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_tokens_user_short_code ON user_tokens(user_short_code) WHERE user_short_code != '';`); err != nil {
		return fmt.Errorf("create user_short_code index: %w", err)
	}

	// 为没有用户短代码的现有用户生成用户短代码
	if err := r.generateMissingUserShortCodes(); err != nil {
		return fmt.Errorf("generate missing user short codes: %w", err)
	}

	const sessionSchema = `
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    auth_epoch INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
`

	if _, err := r.db.Exec(sessionSchema); err != nil {
		return fmt.Errorf("migrate sessions: %w", err)
	}
	if err := r.ensureTableColumn("sessions", "auth_epoch", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return fmt.Errorf("migrate sessions.auth_epoch: %w", err)
	}
	// Sessions created before credential/session revocation was made atomic may
	// survive a password change. Epoch 1 is also the column default so a brief
	// rollback to an older binary cannot mint sessions that a later upgrade trusts.
	if _, err := r.db.Exec(`DELETE FROM sessions WHERE auth_epoch < ?`, currentAuthSessionEpoch); err != nil {
		return fmt.Errorf("revoke legacy sessions: %w", err)
	}

	const userSchema = `
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    email TEXT,
    nickname TEXT,
    avatar_url TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

	if _, err := r.db.Exec(userSchema); err != nil {
		return fmt.Errorf("migrate users: %w", err)
	}

	if err := r.ensureUserColumn("email", "TEXT"); err != nil {
		return err
	}

	// users.email 反查索引 — ResolveUsernameByEmail 在 collector 每个 tick 对每个 email 都查一次,
	// 用户量上百时全表扫累积可观。email 字段允许 NULL,索引会忽略 NULL 行,体积小。
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`); err != nil {
		return fmt.Errorf("create idx_users_email: %w", err)
	}

	if err := r.ensureUserColumn("nickname", "TEXT"); err != nil {
		return err
	}

	if err := r.ensureUserColumn("avatar_url", "TEXT"); err != nil {
		return err
	}

	if err := r.syncNicknames(); err != nil {
		return err
	}

	if err := r.ensureUserColumn("role", "TEXT NOT NULL DEFAULT 'user'"); err != nil {
		return err
	}

	if err := r.ensureUserColumn("is_active", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	if err := r.ensureUserColumn("remark", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("is_over_limit", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("over_limit_revoke_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("totp_secret", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("totp_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("recovery_codes", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}

	// 给历史遗留、从未登录的用户补建 user_tokens(含 user_short_code),否则用户管理看不到订阅链接。
	// 必须在 users 与 user_tokens 表都建好后跑;新用户由 CreateUser 即时补齐。
	if err := r.ensureAllUsersHaveTokens(); err != nil {
		return fmt.Errorf("ensure all users have tokens: %w", err)
	}

	// === Telegram bot 相关 ===
	// users 加 3 列:tg_id / tg_handle / 绑定时间。tg_id 用 INTEGER 是因为 TG userId 是 int64,
	// 部分唯一索引(WHERE telegram_id IS NOT NULL)允许多用户都 NULL,但已绑必须唯一。
	if err := r.ensureUserColumn("telegram_id", "INTEGER"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("telegram_username", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("telegram_bound_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 用户自助通知开关(/notify on):默认关,开启后 bot 每日推流量 + 临期到期提醒。
	if err := r.ensureUserColumn("tg_notify_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 每月按 reset_day 自动重置流量周期 — 用 last_reset_at 防止 enforcer 同一天反复触发 reset
	if err := r.ensureUserColumn("last_reset_at", "TIMESTAMP"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_telegram_id ON users(telegram_id) WHERE telegram_id IS NOT NULL;`); err != nil {
		return fmt.Errorf("create telegram_id index: %w", err)
	}

	// invite_codes:邀请码主表。kind=new 创建新账号,kind=bind 绑定到已有账号。
	// 设计要点:revoked + used_count < max_uses + expires_at(若设)未到 三者都满足才算"可用"。
	// package_id 仅 kind=new 时有用;kind=bind 必须填 bind_username,锁定到一个具体账号。
	const inviteCodeSchema = `
CREATE TABLE IF NOT EXISTS invite_codes (
    code           TEXT PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('new', 'bind')),
    bind_username  TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL,
    package_id     INTEGER,
    max_uses       INTEGER NOT NULL DEFAULT 1,
    used_count     INTEGER NOT NULL DEFAULT 0,
    expires_at     TIMESTAMP,
    revoked        INTEGER NOT NULL DEFAULT 0,
    remark         TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    duration_months INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_invite_codes_created_by ON invite_codes(created_by);
CREATE INDEX IF NOT EXISTS idx_invite_codes_kind ON invite_codes(kind);
`
	if _, err := r.db.Exec(inviteCodeSchema); err != nil {
		return fmt.Errorf("migrate invite_codes: %w", err)
	}
	// 老库补列(已存在则忽略错误):kind=new 注册时账号有效期 = now + N 月。
	_, _ = r.db.Exec("ALTER TABLE invite_codes ADD COLUMN duration_months INTEGER NOT NULL DEFAULT 0")
	if err := r.ensureTableColumn("invite_codes", "purpose", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureTableColumn("invite_codes", "allow_package_change", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// invite_code_uses:邀请码使用记录(单次邀请码 max_uses=1 时唯一,但多次邀请码允许多行)。
	// 主键 (code, username) 防止同一用户重复消耗同一码。
	const inviteCodeUsesSchema = `
CREATE TABLE IF NOT EXISTS invite_code_uses (
    code       TEXT NOT NULL,
    username   TEXT NOT NULL,
    tg_id      INTEGER,
    used_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (code, username)
);
CREATE INDEX IF NOT EXISTS idx_invite_code_uses_username ON invite_code_uses(username);
`
	if _, err := r.db.Exec(inviteCodeUsesSchema); err != nil {
		return fmt.Errorf("migrate invite_code_uses: %w", err)
	}
	if _, err := r.db.Exec(tgInviteAttemptsSchema); err != nil {
		return fmt.Errorf("migrate TG invite attempts: %w", err)
	}

	// tg_audit:所有 TG 操作审计(注册/绑定/解绑/admin 命令)。
	// 用于排查"TG 账号被盗后接管"事件;默认 90 天 retention(扫描任务可后续加)。
	const tgAuditSchema = `
CREATE TABLE IF NOT EXISTS tg_audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    tg_id     INTEGER,
    username  TEXT NOT NULL DEFAULT '',
    action    TEXT NOT NULL,
    detail    TEXT NOT NULL DEFAULT '',
    at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tg_audit_tg_id ON tg_audit(tg_id);
CREATE INDEX IF NOT EXISTS idx_tg_audit_username ON tg_audit(username);
CREATE INDEX IF NOT EXISTS idx_tg_audit_at ON tg_audit(at);
`
	if _, err := r.db.Exec(tgAuditSchema); err != nil {
		return fmt.Errorf("migrate tg_audit: %w", err)
	}

	if err := migrateOAuthIdentities(r.db); err != nil {
		return fmt.Errorf("migrate user_oauth_identities: %w", err)
	}

	const historySchema = `
CREATE TABLE IF NOT EXISTS rule_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(filename, version)
);
`

	if _, err := r.db.Exec(historySchema); err != nil {
		return fmt.Errorf("migrate rule_versions: %w", err)
	}

	const subscriptionSchema = `
CREATE TABLE IF NOT EXISTS subscription_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT '',
    description TEXT,
    rule_filename TEXT NOT NULL,
    buttons TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);
`

	if _, err := r.db.Exec(subscriptionSchema); err != nil {
		return fmt.Errorf("migrate subscription_links: %w", err)
	}

	// 如果不存在，则将short_url列添加到subscription_links表中
	if err := r.ensureSubscriptionLinkColumn("short_url", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// 为short_url创建唯一索引（仅适用于非空值）
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscription_links_short_url ON subscription_links(short_url) WHERE short_url != '';`); err != nil {
		return fmt.Errorf("create short_url index: %w", err)
	}

	const nodesSchema = `
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    raw_url TEXT NOT NULL,
    node_name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    parsed_config TEXT NOT NULL,
    clash_config TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    tag TEXT NOT NULL DEFAULT '手动输入',
    tags TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_nodes_username ON nodes(username);
CREATE INDEX IF NOT EXISTS idx_nodes_protocol ON nodes(protocol);
CREATE INDEX IF NOT EXISTS idx_nodes_enabled ON nodes(enabled);
`

	if _, err := r.db.Exec(nodesSchema); err != nil {
		return fmt.Errorf("migrate nodes: %w", err)
	}

	// 如果现有节点表不存在，则将标签列添加到现有节点表中
	if err := r.ensureNodeColumn("tag", "TEXT NOT NULL DEFAULT '手动输入'"); err != nil {
		return err
	}

	// 多标签支持 — 兼容旧版架构:tag 是单标签兼容入口,tags 是 JSON 数组多标签。
	// 启动时一次性把已有 tag 同步进 tags(幂等):tags 为空 '[]' 且 tag 非空时,把 tag 包成单元素 JSON 数组。
	// 注意 SQL 字符串拼接里反斜杠转义:REPLACE 把 tag 内部的 " 转成 \" ,防止 JSON 解析失败。
	if err := r.ensureNodeColumn("tags", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	_, _ = r.db.Exec(`UPDATE nodes SET tags = '["' || REPLACE(tag, '"', '\"') || '"]'
                      WHERE (tags = '[]' OR tags = '') AND tag != '' AND tag IS NOT NULL`)

	// 如果不存在，则将original_server列添加到现有节点表中
	if err := r.ensureNodeColumn("original_server", "TEXT"); err != nil {
		return err
	}

	// IP 解析功能专用列：记录解析为 IP 前的原始域名（与 original_server 区分，后者是服务器名/路由键）
	if err := r.ensureNodeColumn("original_domain", "TEXT"); err != nil {
		return err
	}

	// 如果 inbound_tag 列不存在，则将其添加到现有节点表中
	if err := r.ensureNodeColumn("inbound_tag", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("inbound_mutation_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("chain_proxy_node_id", "INTEGER"); err != nil {
		return err
	}

	// 路由出站(routed node)字段:把一条 routing rule + 一个 outbound 当作虚拟节点
	// 挂在物理父节点下,被套餐绑定后自动给用户开子账号并加入 rule.user 数组。
	// node_type = 'physical' (默认) | 'routed' | 'forwarded'
	if err := r.ensureNodeColumn("node_type", "TEXT NOT NULL DEFAULT 'physical'"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("parent_node_id", "INTEGER"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_outbound_tag", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_outbound_json", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_rule_marktag", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_admin_email", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_admin_credential", "TEXT"); err != nil {
		return err
	}
	// routed_owner: 'shared' (默认, 管理员创建, 进入套餐池) | 'user' (普通用户私有路由出站)
	if err := r.ensureNodeColumn("routed_owner", "TEXT NOT NULL DEFAULT 'shared'"); err != nil {
		return err
	}

	// 中转(relay):节点配置中转后,clash server/port 指向中转地址,这两列记原服务器地址/端口,
	// 用于列表展示「原服务器」+ 取消中转时还原。relay_orig_server 非空 ⟺ 该节点已配置中转。
	if err := r.ensureNodeColumn("relay_orig_server", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("relay_orig_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("outbound_policy_json", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	const nodeSecretsSchema = `
CREATE TABLE IF NOT EXISTS node_secrets (
    node_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TRIGGER IF NOT EXISTS trg_nodes_delete_secret
AFTER DELETE ON nodes
BEGIN
    DELETE FROM node_secrets WHERE node_id = OLD.id;
END;
`
	if _, err := r.db.Exec(nodeSecretsSchema); err != nil {
		return fmt.Errorf("migrate node secrets: %w", err)
	}

	// 确保列存在后创建标签索引
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_nodes_tag ON nodes(tag);`); err != nil {
		return fmt.Errorf("create tag index: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(node_type);`); err != nil {
		return fmt.Errorf("create node_type index: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_node_id);`); err != nil {
		return fmt.Errorf("create parent_node_id index: %w", err)
	}

	const subscribeFilesSchema = `
CREATE TABLE IF NOT EXISTS subscribe_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    url TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('create','import','upload','package')),
    filename TEXT NOT NULL,
    expire_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);
CREATE INDEX IF NOT EXISTS idx_subscribe_files_type ON subscribe_files(type);
`

	if _, err := r.db.Exec(subscribeFilesSchema); err != nil {
		return fmt.Errorf("migrate subscribe_files: %w", err)
	}
	if err := r.ensureUniqueSubscribeFilenames(); err != nil {
		return err
	}

	// 用户-订阅关联表（多对多关系）
	// 关联到 subscribe_files 表
	const userSubscriptionsSchema = `
CREATE TABLE IF NOT EXISTS user_subscriptions (
    username TEXT NOT NULL,
    subscription_id INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (username, subscription_id),
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE,
    FOREIGN KEY(subscription_id) REFERENCES subscribe_files(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_username ON user_subscriptions(username);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_subscription_id ON user_subscriptions(subscription_id);
`

	if _, err := r.db.Exec(userSubscriptionsSchema); err != nil {
		return fmt.Errorf("migrate user_subscriptions: %w", err)
	}
	if err := r.ensureTableColumn("user_subscriptions", "source_type", "TEXT NOT NULL DEFAULT 'manual'"); err != nil {
		return fmt.Errorf("migrate user_subscriptions.source_type: %w", err)
	}
	if err := r.ensureTableColumn("user_subscriptions", "source_package_id", "INTEGER DEFAULT NULL"); err != nil {
		return fmt.Errorf("migrate user_subscriptions.source_package_id: %w", err)
	}

	const userSettingsSchema = `
CREATE TABLE IF NOT EXISTS user_settings (
    username TEXT PRIMARY KEY,
    force_sync_external INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
`

	if _, err := r.db.Exec(userSettingsSchema); err != nil {
		return fmt.Errorf("migrate user_settings: %w", err)
	}

	// 如果不存在，则将 match_rule 列添加到 user_settings 表中
	if err := r.ensureUserSettingsColumn("match_rule", "TEXT NOT NULL DEFAULT 'node_name'"); err != nil {
		return err
	}

	// 如果 user_settings 表不存在，则将其添加到 user_settings 表中
	if err := r.ensureUserSettingsColumn("cache_expire_minutes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 如果不存在，则将sync_traffic列添加到user_settings表中
	if err := r.ensureUserSettingsColumn("sync_traffic", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 如果不存在，则将sync_scope列添加到user_settings表中
	if err := r.ensureUserSettingsColumn("sync_scope", "TEXT NOT NULL DEFAULT 'saved_only'"); err != nil {
		return err
	}

	// 如果不存在，则将 keep_node_name 列添加到 user_settings 表中
	if err := r.ensureUserSettingsColumn("keep_node_name", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	const externalSubscriptionsSchema = `
CREATE TABLE IF NOT EXISTS external_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    node_count INTEGER NOT NULL DEFAULT 0,
    last_sync_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE,
    UNIQUE(username, url)
);
CREATE INDEX IF NOT EXISTS idx_external_subscriptions_username ON external_subscriptions(username);
CREATE INDEX IF NOT EXISTS idx_external_subscriptions_url ON external_subscriptions(url);
`

	if _, err := r.db.Exec(externalSubscriptionsSchema); err != nil {
		return fmt.Errorf("migrate external_subscriptions: %w", err)
	}

	// 将流量字段添加到 external_subscriptions 表
	if err := r.ensureExternalSubscriptionColumn("upload", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("download", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("total", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("expire", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("user_agent", "TEXT NOT NULL DEFAULT 'clash-meta/2.4.0'"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("traffic_mode", "TEXT NOT NULL DEFAULT 'both'"); err != nil {
		return err
	}

	// 将 custom_rules_enabled 添加到 user_settings 表
	if err := r.ensureUserSettingsColumn("custom_rules_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将enable_short_link添加到user_settings表
	if err := r.ensureUserSettingsColumn("enable_short_link", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将 use_new_template_system 添加到 user_settings 表（默认 true）
	if err := r.ensureUserSettingsColumn("use_new_template_system", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	// 将enable_proxy_provider添加到user_settings表中
	if err := r.ensureUserSettingsColumn("enable_proxy_provider", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将node_name_filter添加到user_settings表（正则表达式过滤节点名称）
	if err := r.ensureUserSettingsColumn("node_name_filter", "TEXT NOT NULL DEFAULT '剩余|流量|到期|订阅|时间|重置'"); err != nil {
		return err
	}

	// 将node_order添加到user_settings表（用于显示顺序的节点ID的JSON数组）
	if err := r.ensureUserSettingsColumn("node_order", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}

	// 同步外部订阅时拼接订阅元信息(剩余流量/天数)到节点名。
	if err := r.ensureUserSettingsColumn("append_sub_info", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将调试日志记录字段添加到 user_settings 表
	if err := r.ensureUserSettingsColumn("debug_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserSettingsColumn("debug_log_path", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureUserSettingsColumn("debug_started_at", "TIMESTAMP"); err != nil {
		return err
	}

	// 将 file_short_code 列添加到 subscribe_files 表（3 字符代码）
	if err := r.ensureSubscribeFileColumn("file_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// 将 expire_at 列添加到 subscribe_files 表
	if err := r.ensureSubscribeFileColumn("expire_at", "TIMESTAMP"); err != nil {
		return err
	}

	// 在 subscribe_files 中为 file_short_code 创建唯一索引（仅适用于非空值）
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscribe_files_file_short_code ON subscribe_files(file_short_code) WHERE file_short_code != '';`); err != nil {
		return fmt.Errorf("create subscribe_files file_short_code index: %w", err)
	}

	// 为没有的现有 subscribe_files 生成文件短代码
	if err := r.generateMissingFileShortCodes(); err != nil {
		return fmt.Errorf("generate missing file short codes: %w", err)
	}

	// 自定义短码支持
	if err := r.ensureSubscribeFileColumn("custom_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscribe_files_custom_short_code ON subscribe_files(custom_short_code) WHERE custom_short_code != '';`); err != nil {
		return fmt.Errorf("create subscribe_files custom_short_code index: %w", err)
	}
	if err := r.ensureUserTokenColumn("custom_user_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_tokens_custom_user_short_code ON user_tokens(custom_user_short_code) WHERE custom_user_short_code != '';`); err != nil {
		return fmt.Errorf("create custom_user_short_code index: %w", err)
	}

	// 为全局设置创建system_config表
	const systemConfigSchema = `
CREATE TABLE IF NOT EXISTS system_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    proxy_groups_source_url TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(systemConfigSchema); err != nil {
		return fmt.Errorf("migrate system_config: %w", err)
	}

	// 确保 system_config 恰好只有一行（单例模式）
	const ensureSystemConfigRow = `
INSERT INTO system_config (id, proxy_groups_source_url)
SELECT 1, ''
WHERE NOT EXISTS (SELECT 1 FROM system_config WHERE id = 1);
`
	if _, err := r.db.Exec(ensureSystemConfigRow); err != nil {
		return fmt.Errorf("seed system_config: %w", err)
	}

	// 将 client_compatibility_mode 列添加到 system_config 表
	if err := r.ensureSystemConfigColumn("client_compatibility_mode", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	if err := r.ensureSystemConfigColumn("enable_short_link", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	if err := r.ensureSystemConfigColumn("speed_collect_interval", "INTEGER NOT NULL DEFAULT 3"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("traffic_collect_interval", "INTEGER NOT NULL DEFAULT 60"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("traffic_check_interval", "INTEGER NOT NULL DEFAULT 120"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("heartbeat_interval", "INTEGER NOT NULL DEFAULT 30"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("agent_log_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	if err := r.ensureSystemConfigColumn("notify_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("telegram_bot_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_login", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_subscribe_fetch", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_daily_traffic", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_server_offline", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_server_online", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_traffic_threshold", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_daily_traffic_time", "TEXT NOT NULL DEFAULT '08:00'"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_traffic_threshold_percent", "INTEGER NOT NULL DEFAULT 80"); err != nil {
		return err
	}

	// Phase 2: 9 个新通知开关 + 2 个数值参数(默认全 false / 默认值)
	if err := r.ensureSystemConfigColumn("notify_traffic_threshold_80", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_over_limit", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_package_expiring", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_package_expiring_days", "INTEGER NOT NULL DEFAULT 3"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_package_expired", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_user_registered", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_telegram_bound", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_cert_result", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_agent_long_offline", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_agent_long_offline_minutes", "INTEGER NOT NULL DEFAULT 30"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_device_limit_exceeded", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	const customRulesSchema = `
CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('dns','rules','rule-providers')),
    mode TEXT NOT NULL CHECK (mode IN ('replace','prepend','append')),
    content TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, type)
);
CREATE INDEX IF NOT EXISTS idx_custom_rules_type ON custom_rules(type);
CREATE INDEX IF NOT EXISTS idx_custom_rules_enabled ON custom_rules(enabled);
`

	if _, err := r.db.Exec(customRulesSchema); err != nil {
		return fmt.Errorf("migrate custom_rules: %w", err)
	}

	// 迁移现有的 custom_rules 表以支持"追加"模式
	if err := r.migrateCustomRulesAppendMode(); err != nil {
		return fmt.Errorf("migrate custom_rules append mode: %w", err)
	}

	// 将 auto_sync_custom_rules 列添加到 subscribe_files 表
	if err := r.ensureSubscribeFileColumn("auto_sync_custom_rules", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("template_filename", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("selected_custom_rule_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("selected_override_script_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("selected_tags", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	// 节点选择(取代 selected_tags 的精确粒度;非空 → 按 ID 过滤;空 → 回退 selected_tags 兼容老数据)
	if err := r.ensureSubscribeFileColumn("selected_node_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("stats_server_ids", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("traffic_limit", "REAL"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("sort_order", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("raw_output", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("auto_update_interval", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("last_sync_at", "DATETIME"); err != nil {
		return err
	}

	if err := r.ensureSubscribeFileColumn("generation_config", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS subscription_node_health (
 owner TEXT NOT NULL, fingerprint TEXT NOT NULL, failures INTEGER NOT NULL DEFAULT 0,
 checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, latency REAL NOT NULL DEFAULT 0,
 PRIMARY KEY(owner,fingerprint))`); err != nil {
		return err
	}

	// 老 schema 的 subscribe_files.type CHECK 只允许 ('create','import','upload')，
	// 但代码层（subscribe_files.go SubscribeTypePackage）已经在写 'package'，导致 PackageAssign
	// 的 autoGenerateSubscription 写入失败。这里 idempotent rebuild 加上 'package'。
	if err := r.ensureSubscribeFileTypeAllowsPackage(); err != nil {
		return fmt.Errorf("migrate subscribe_files type CHECK: %w", err)
	}

	// 用户权限功能:custom_rules 加 created_by 列(custom_rules 表已在前面创建)。
	// templates 的 created_by 迁移下移到 templates 建表之后(见下方),否则全新库会因表未建而报错。
	// (override_scripts 已有 username, subscribe_files 已有 created_by。)历史行 created_by='' 视为 admin 创建。
	if err := r.ensureTableColumn("custom_rules", "created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate custom_rules.created_by: %w", err)
	}

	// 创建 custom_rule_applications 表用于跟踪应用的内容
	const customRuleApplicationsSchema = `
CREATE TABLE IF NOT EXISTS custom_rule_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscribe_file_id INTEGER NOT NULL,
    custom_rule_id INTEGER NOT NULL,
    rule_type TEXT NOT NULL,
    rule_mode TEXT NOT NULL,
    applied_content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (subscribe_file_id) REFERENCES subscribe_files(id) ON DELETE CASCADE,
    FOREIGN KEY (custom_rule_id) REFERENCES custom_rules(id) ON DELETE CASCADE,
    UNIQUE(subscribe_file_id, custom_rule_id, rule_type)
);
CREATE INDEX IF NOT EXISTS idx_custom_rule_applications_file ON custom_rule_applications(subscribe_file_id);
CREATE INDEX IF NOT EXISTS idx_custom_rule_applications_rule ON custom_rule_applications(custom_rule_id);
`

	if _, err := r.db.Exec(customRuleApplicationsSchema); err != nil {
		return fmt.Errorf("migrate custom_rule_applications: %w", err)
	}

	const overrideScriptsSchema = `
CREATE TABLE IF NOT EXISTS override_scripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    hook TEXT NOT NULL,
    content TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_override_scripts_username ON override_scripts(username);
CREATE INDEX IF NOT EXISTS idx_override_scripts_hook ON override_scripts(hook);
`
	if _, err := r.db.Exec(overrideScriptsSchema); err != nil {
		return fmt.Errorf("migrate override_scripts: %w", err)
	}

	if err := r.ensureSystemConfigColumn("enable_override_scripts", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("ensure enable_override_scripts column: %w", err)
	}
	if err := r.ensureSystemConfigColumn("subscription_output_format", "TEXT NOT NULL DEFAULT 'yaml'"); err != nil {
		return fmt.Errorf("ensure subscription_output_format column: %w", err)
	}
	if err := r.ensureSystemConfigColumn("silent_mode", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("ensure silent_mode column: %w", err)
	}
	if err := r.ensureSystemConfigColumn("silent_mode_timeout", "INTEGER NOT NULL DEFAULT 15"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("enable_management_features", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("enable_root_short_links", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("default_template_filename", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// 节点名称倍率前缀:订阅生成时把套餐内 multiplier != 1 的节点 name 前缀加上 "{left}{mult}{right}"
	if err := r.ensureSystemConfigColumn("node_name_multiplier_prefix_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("node_name_multiplier_left", "TEXT NOT NULL DEFAULT '「'"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("node_name_multiplier_right", "TEXT NOT NULL DEFAULT '」'"); err != nil {
		return err
	}

	const xrayServersSchema = `
CREATE TABLE IF NOT EXISTS xray_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    description TEXT,
    is_local INTEGER NOT NULL DEFAULT 0,
    is_primary INTEGER NOT NULL DEFAULT 0,
    process_id INTEGER NOT NULL DEFAULT 0,
    config_path TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host, port)
);
CREATE INDEX IF NOT EXISTS idx_xray_servers_is_local ON xray_servers(is_local);
`

	if _, err := r.db.Exec(xrayServersSchema); err != nil {
		return fmt.Errorf("migrate xray_servers: %w", err)
	}

	// 如果不存在，则将 is_primary 列添加到 xray_servers（对于现有数据库）
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0")

	// 确保列存在后为 is_primary 创建索引
	_, _ = r.db.Exec("CREATE INDEX IF NOT EXISTS idx_xray_servers_is_primary ON xray_servers(is_primary)")

	// 添加流量限制并重置列到 xray_servers（如果不存在）
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN traffic_limit INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN traffic_reset_day INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN traffic_used_offset INTEGER NOT NULL DEFAULT 0")

	// 包表 - 存储包模板
	const packagesSchema = `
CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
    cycle_days INTEGER NOT NULL DEFAULT 30,
    is_reset INTEGER NOT NULL DEFAULT 0,
    reset_day INTEGER NOT NULL DEFAULT 1,
    node_traffic_reset_period TEXT NOT NULL DEFAULT 'monthly',
    nodes TEXT DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_packages_name ON packages(name);
`

	if _, err := r.db.Exec(packagesSchema); err != nil {
		return fmt.Errorf("migrate packages: %w", err)
	}
	if err := r.ensureTableColumn("packages", "node_traffic_reset_period", "TEXT NOT NULL DEFAULT 'monthly'"); err != nil {
		return fmt.Errorf("migrate package node traffic reset period: %w", err)
	}

	// 如果不存在，则将节点列添加到包表中
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN nodes TEXT DEFAULT '[]'")

	// 如果不存在，则将 short_code 列添加到包表中
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN short_code TEXT DEFAULT ''")
	// Optional entitlement bundle entries. Existing packages remain node-only.
	if err := r.ensureTableColumn("packages", "server_grants", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate package server grants: %w", err)
	}
	if err := r.ensureTableColumn("packages", "forwarding_grants", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate package forwarding grants: %w", err)
	}
	if err := r.ensureTableColumn("packages", "node_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package node module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "server_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package server module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "forwarding_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package forwarding module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package subscribe module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_multipliers", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe multipliers: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_speed_limits", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe speed limits: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_traffic_limits", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe traffic limits: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_device_limits", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe device limits: %w", err)
	}

	// 节点倍率(套餐级 per-node):JSON {"<node_id>": multiplier}。空 = 全部按 1.0
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_multipliers TEXT DEFAULT '{}'")

	// 为已有 package 补全短码
	if err := r.generateMissingPackageShortCodes(); err != nil {
		return fmt.Errorf("generate missing package short codes: %w", err)
	}

	// 如果不存在，则将 package_id 列添加到用户表中
	const addPackageIDColumn = `
ALTER TABLE users ADD COLUMN package_id INTEGER REFERENCES packages(id) ON DELETE SET NULL;
`
	// 如果列已存在则忽略错误
	_, _ = r.db.Exec(addPackageIDColumn)

	// 添加包裹分配跟踪字段（如果不存在）
	const addPackageFields = `
ALTER TABLE users ADD COLUMN package_start_date TIMESTAMP;
ALTER TABLE users ADD COLUMN package_end_date TIMESTAMP;
`
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN package_start_date TIMESTAMP")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN package_end_date TIMESTAMP")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN is_reset INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN reset_day INTEGER NOT NULL DEFAULT 1")
	if err := r.ensureTableColumn("users", "node_traffic_reset_period", "TEXT NOT NULL DEFAULT 'monthly'"); err != nil {
		return fmt.Errorf("migrate user node traffic reset period: %w", err)
	}

	// 系统设置表 - 存储全局系统配置
	const systemSettingsSchema = `
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(systemSettingsSchema); err != nil {
		return fmt.Errorf("迁移 system_settings: %w", err)
	}

	// 如果不存在则初始化 API token
	if err := r.initializeAPIToken(); err != nil {
		return fmt.Errorf("初始化 api token: %w", err)
	}

	// 远程服务器表 - 存储远程 RelayDock Agent 实例
	const remoteServersSchema = `
CREATE TABLE IF NOT EXISTS remote_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'connected', 'offline')),
    last_heartbeat TIMESTAMP,
    ip_address TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_remote_servers_token ON remote_servers(token);
CREATE INDEX IF NOT EXISTS idx_remote_servers_status ON remote_servers(status);
`
	if _, err := r.db.Exec(remoteServersSchema); err != nil {
		return fmt.Errorf("migrate remote_servers: %w", err)
	}

	// 安装事务锁跨进程持久化，避免 Agent 首连/scan_result 的自动配置在安装脚本
	// 尚可能回滚时改写 Xray 或 Nginx。nonce 只保存 SHA-256；ready_at 表示主控
	// 已完成管理面探测，prepared_at 表示 desired state 已下发，completed_at 是
	// 支持 Finalize 网络重试的完成墓碑。
	const remoteServerInstallationsSchema = `
CREATE TABLE IF NOT EXISTS remote_server_installations (
    server_id INTEGER PRIMARY KEY,
    nonce_hash TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    started_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ready_at INTEGER,
    prepared_at INTEGER,
    completed_at INTEGER,
    rolling_back_at INTEGER,
    aborted_at INTEGER,
    FOREIGN KEY (server_id) REFERENCES remote_servers(id) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(remoteServerInstallationsSchema); err != nil {
		return fmt.Errorf("migrate remote_server_installations: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "prepared_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.prepared_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "completed_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.completed_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "rolling_back_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.rolling_back_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "aborted_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.aborted_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "started_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.started_at: %w", err)
	}
	// Legacy in-flight rows predate renewable leases. Their original start time
	// cannot be recovered, so pin it to their existing expiry rather than grant
	// them a fresh two-hour renewal window after an upgrade.
	if _, err := r.db.Exec(`UPDATE remote_server_installations SET started_at = expires_at WHERE started_at IS NULL`); err != nil {
		return fmt.Errorf("backfill remote_server_installations.started_at: %w", err)
	}

	// Admin-issued install commands carry a five-minute, single-consumption
	// download ticket. Only its SHA-256 digest is persisted; the long-lived node
	// token is never embedded in the command copied into shell history.
	const remoteServerInstallTicketsSchema = `
CREATE TABLE IF NOT EXISTS remote_server_install_tickets (
    ticket_hash TEXT PRIMARY KEY CHECK (length(ticket_hash) = 64),
    server_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    FOREIGN KEY (server_id) REFERENCES remote_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_remote_server_install_tickets_server
    ON remote_server_install_tickets(server_id, expires_at);
`
	if _, err := r.db.Exec(remoteServerInstallTicketsSchema); err != nil {
		return fmt.Errorf("migrate remote_server_install_tickets: %w", err)
	}

	if _, err := r.db.Exec(remoteProbeSwitchSchema); err != nil {
		return fmt.Errorf("migrate probe switches: %w", err)
	}

	// 添加新列以进行重启检测和令牌刷新
	if err := r.ensureRemoteServerColumn("boot_time", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_boot_time", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("boot_count", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_boot_count", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("token_expires_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_token_refresh", "TIMESTAMP"); err != nil {
		return err
	}
	// 混合流量同步的连接模式字段
	if err := r.ensureRemoteServerColumn("connection_mode", "TEXT NOT NULL DEFAULT 'push'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("pull_address", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("pull_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("pull_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_pull_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 自动回退字段
	if err := r.ensureRemoteServerColumn("push_fail_count", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_push_fail", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("fallback_to_pull", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("fallback_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 实时速度场
	if err := r.ensureRemoteServerColumn("current_upload_speed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("current_download_speed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("speed_updated_at", "TIMESTAMP"); err != nil {
		return err
	}
	// X 射线状态字段（来自扫描）
	if err := r.ensureRemoteServerColumn("xray_running", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_version", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_scanned_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("install_platform", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("listen_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_limit", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_reset_day", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("domain", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// dual-stack IPv6 字段 — master HTTP 反向请求 v4 失败时 fallback 试 v6
	if err := r.ensureRemoteServerColumn("ip_address_v6", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// IPv6 启用开关(管理员控制)。默认 1(启用)保持历史行为:已有服务器不受影响。
	if err := r.ensureRemoteServerColumn("ipv6_enabled", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	// 上下线通知容忍阈值防抖:offline_since=检测到离线的时刻;offline_notified=本次离线周期是否已发下线通知。
	if err := r.ensureRemoteServerColumn("offline_since", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("offline_notified", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// WARP 安装状态 — agent 在 auth/heartbeat 时上报,master 用于 server 卡片 W badge 显示
	if err := r.ensureRemoteServerColumn("warp_installed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 双令牌系统字段
	if err := r.ensureRemoteServerColumn("agent_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("agent_token_expires_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_agent_token_refresh", "TIMESTAMP"); err != nil {
		return err
	}
	// 443端口模式（nginx隧道）
	if err := r.ensureRemoteServerColumn("use_443", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 单独保存安装时的接管授权。历史 steal_mode 默认值曾是 tunnel，不能据此
	// 推断允许重装脚本接管 443；已有记录安全地迁移为关闭。
	if err := r.ensureRemoteServerColumn("steal_self", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("steal_mode", "TEXT NOT NULL DEFAULT 'tunnel'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("nginx_mode", "TEXT NOT NULL DEFAULT 'managed'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("site_type", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("site_value", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("time_offset_seconds", "INTEGER"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_mode", "TEXT NOT NULL DEFAULT 'external'"); err != nil {
		return err
	}
	// External-mode Agent installation can intentionally finish before Xray is
	// present. Keep the deferred first configuration durable so a failed panel
	// deployment can be retried without treating it as an ordinary core update.
	if err := r.ensureRemoteServerColumn("xray_bootstrap_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_used_offset", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 服务器层流量统计规则: both / upload / download
	// 影响节点流量聚合该服务器贡献的方向,用户流量仍按套餐 traffic_mode 算,二者独立。
	if err := r.ensureRemoteServerColumn("sort_order", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_stats_mode", "TEXT NOT NULL DEFAULT 'both'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("country_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// traffic_source 决定 server.traffic_used 的数据源:
	//   'xray'(默认,向后兼容)  → SUM(node_traffic.uplink+downlink),跟现有口径一致
	//   'system'               → 服务器系统级网卡累计 RX/TX,跟 VPS 计费口径一致
	// 节点视图 / 用户视图 / 套餐 enforcement 永远走 xray 维度,不受此字段影响。
	if err := r.ensureRemoteServerColumn("traffic_source", "TEXT NOT NULL DEFAULT 'xray'"); err != nil {
		return err
	}
	// 系统流量 cycle 累计(reset_day 触发时归零)+ 上次 agent 上报快照(用于算 delta 与 reboot 检测)
	if err := r.ensureRemoteServerColumn("system_rx_cycle", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_tx_cycle", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_last_seen_rx", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_last_seen_tx", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// system_boot_time_unix 跟 agent 上报的 boot_time_unix 对比,变化 = 系统重启,重建基线不计 delta;
	// 不变但 rx_total 倒退 = 单次 /proc 异常,跳一次也不计 delta(防止瞬时回滚导致错误大 delta)。
	if err := r.ensureRemoteServerColumn("system_boot_time_unix", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_traffic_updated_at", "TIMESTAMP"); err != nil {
		return err
	}

	// DDNS 自动同步:agent 上报 IP 变化时,通过 DNS provider API 把 pull_address 域名的 A/AAAA 记录指到新 IP
	// ddns_provider_id=0 → 自动模式(用 FindCertificateForDomain 找匹配的通配符证书,取其 dns_provider_id)
	// ddns_provider_id>0 → 显式指定 DNS provider
	if err := r.ensureRemoteServerColumn("ddns_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_provider_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_last_synced_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_last_error", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 服务器按 traffic_reset_day 自动重置流量时,记录上次重置时间(防同月反复)
	if err := r.ensureRemoteServerColumn("last_traffic_reset_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 默认自动更新 Agent (1=开启, 0=关闭)
	if err := r.ensureRemoteServerColumn("auto_update_agent", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	// 服务器软删除回收站字段
	if err := r.ensureRemoteServerColumn("deleted_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("purge_after", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("delete_reason", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	_, _ = r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_remote_servers_deleted_at ON remote_servers(deleted_at)`)
	if err := r.migrateWebSSH(); err != nil {
		return err
	}
	if err := r.migrateMonitoring(); err != nil {
		return err
	}
	if err := r.migrateHostInfo(); err != nil {
		return err
	}

	// 套餐总限速/总流量列保留用于数据库和旧客户端兼容，但产品模型已改为
	// 资源明细额度。启动迁移会清除历史聚合值，避免旧值继续被误展示或执行。
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN speed_limit_mbps REAL NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN device_limit INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN auto_speed_limit_json TEXT DEFAULT ''")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN traffic_mode TEXT NOT NULL DEFAULT 'oneway'")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN template_filename TEXT NOT NULL DEFAULT ''")

	// 用户限速覆写字段
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN speed_limit_override REAL")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN device_limit_override INTEGER")

	// 用户套餐总流量覆写(bytes)。NULL=继承套餐,0=显式不限,>0=覆写值。
	// 不设 DEFAULT,让历史用户迁移后保持既有的套餐口径。
	if err := r.ensureUserColumn("traffic_limit_override", "INTEGER"); err != nil {
		return err
	}

	// 套餐/用户 per-node 限速 + 客户端数(map[node_id] → 值;0=显式不限速,不含 key=继承上层)
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_speed_limits TEXT DEFAULT '{}'")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_traffic_limits TEXT DEFAULT '{}'")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_device_limits TEXT DEFAULT '{}'")
	if err := r.ensureTableColumn("packages", "subscribe_file_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate packages.subscribe_file_ids: %w", err)
	}
	if err := r.ensureTableColumn("packages", "block_cn_ip", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate packages.block_cn_ip: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_policy_json", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate packages.outbound_policy_json: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_scope_mode", "TEXT NOT NULL DEFAULT 'all'"); err != nil {
		return fmt.Errorf("migrate packages.outbound_scope_mode: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_node_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate packages.outbound_node_ids: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_server_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate packages.outbound_server_ids: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_policies_json", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate packages.outbound_policies_json: %w", err)
	}
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN node_speed_limit_overrides TEXT DEFAULT '{}'")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN node_device_limit_overrides TEXT DEFAULT '{}'")
	if err := r.ensureUserColumn("node_traffic_limit_overrides", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate users.node_traffic_limit_overrides: %w", err)
	}
	if _, err := r.db.Exec("UPDATE packages SET traffic_limit_bytes = 0, speed_limit_mbps = 0, auto_speed_limit_json = '' WHERE traffic_limit_bytes != 0 OR speed_limit_mbps != 0 OR COALESCE(auto_speed_limit_json, '') != ''"); err != nil {
		return fmt.Errorf("normalize legacy package aggregate limits: %w", err)
	}
	if _, err := r.db.Exec("UPDATE users SET traffic_limit_override = NULL, speed_limit_override = NULL WHERE traffic_limit_override IS NOT NULL OR speed_limit_override IS NOT NULL"); err != nil {
		return fmt.Errorf("clear legacy user aggregate limits: %w", err)
	}

	// 批量入站表 - 跟踪跨多个服务器批量添加的入站
	const batchInboundsSchema = `
CREATE TABLE IF NOT EXISTS batch_inbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_batch_inbounds_batch_id ON batch_inbounds(batch_id);
CREATE INDEX IF NOT EXISTS idx_batch_inbounds_server_id ON batch_inbounds(server_id);
CREATE INDEX IF NOT EXISTS idx_batch_inbounds_tag ON batch_inbounds(tag);
`
	if _, err := r.db.Exec(batchInboundsSchema); err != nil {
		return fmt.Errorf("migrate batch_inbounds: %w", err)
	}

	// 批量出站表 - 跟踪跨多个服务器批量添加的出站
	const batchOutboundsSchema = `
CREATE TABLE IF NOT EXISTS batch_outbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_batch_outbounds_batch_id ON batch_outbounds(batch_id);
CREATE INDEX IF NOT EXISTS idx_batch_outbounds_server_id ON batch_outbounds(server_id);
CREATE INDEX IF NOT EXISTS idx_batch_outbounds_tag ON batch_outbounds(tag);
`
	if _, err := r.db.Exec(batchOutboundsSchema); err != nil {
		return fmt.Errorf("migrate batch_outbounds: %w", err)
	}

	// 节点流量表 - 存储每个服务器的入站/出站流量
	const nodeTrafficSchema = `
CREATE TABLE IF NOT EXISTS node_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('inbound', 'outbound')),
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    total_uplink INTEGER NOT NULL DEFAULT 0,
    total_downlink INTEGER NOT NULL DEFAULT 0,
    last_uplink INTEGER NOT NULL DEFAULT 0,
    last_downlink INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, tag, type),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_node_traffic_server_id ON node_traffic(server_id);
CREATE INDEX IF NOT EXISTS idx_node_traffic_tag ON node_traffic(tag);
CREATE INDEX IF NOT EXISTS idx_node_traffic_type ON node_traffic(type);
`
	if _, err := r.db.Exec(nodeTrafficSchema); err != nil {
		return fmt.Errorf("migrate node_traffic: %w", err)
	}

	// 用户流量表 - 存储每个服务器的用户流量
	const userTrafficSchema = `
CREATE TABLE IF NOT EXISTS user_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    total_uplink INTEGER NOT NULL DEFAULT 0,
    total_downlink INTEGER NOT NULL DEFAULT 0,
    last_uplink INTEGER NOT NULL DEFAULT 0,
    last_downlink INTEGER NOT NULL DEFAULT 0,
    cycle_start TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, username),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_traffic_server_id ON user_traffic(server_id);
CREATE INDEX IF NOT EXISTS idx_user_traffic_username ON user_traffic(username);
`
	if _, err := r.db.Exec(userTrafficSchema); err != nil {
		return fmt.Errorf("migrate user_traffic: %w", err)
	}

	// user_email_traffic 跟 user_traffic 字段完全对齐,只是 key 换成 email — 保留 Xray stats 的
	// per-client 维度。collector 同一次循环里同时 UPSERT user_traffic(按 username 聚合,套餐扣减
	// 等热路径继续走它)和 user_email_traffic(per-email,前端 drilldown 等细粒度场景用)。
	// 必须在下面 rateCols 给本表加列之前建表,否则全新安装首启会报 no such table。
	const userEmailTrafficSchema = `
CREATE TABLE IF NOT EXISTS user_email_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    total_uplink INTEGER NOT NULL DEFAULT 0,
    total_downlink INTEGER NOT NULL DEFAULT 0,
    last_uplink INTEGER NOT NULL DEFAULT 0,
    last_downlink INTEGER NOT NULL DEFAULT 0,
    cycle_base_uplink INTEGER NOT NULL DEFAULT 0,
    cycle_base_downlink INTEGER NOT NULL DEFAULT 0,
    billable_bytes INTEGER NOT NULL DEFAULT 0,
    billable_fraction REAL NOT NULL DEFAULT 0,
    billable_initialized INTEGER NOT NULL DEFAULT 0,
    billable_username TEXT NOT NULL DEFAULT '',
    cycle_start TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, email),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_email_traffic_server_id ON user_email_traffic(server_id);
CREATE INDEX IF NOT EXISTS idx_user_email_traffic_email ON user_email_traffic(email);
`
	if _, err := r.db.Exec(userEmailTrafficSchema); err != nil {
		return fmt.Errorf("migrate user_email_traffic: %w", err)
	}
	// 周期基线:月度重置时把 uplink/downlink 的当前值抬进 cycle_base_*,判定/展示只看 (uplink - base)。
	// 相比直接把 uplink 清零,这样保住了 total_* 的历史累计,也不需要动 collector 的 delta 逻辑。
	// 存量行 base=0 → 增量 == 当前累计值,与升级前行为完全一致。
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN cycle_base_uplink INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN cycle_base_downlink INTEGER NOT NULL DEFAULT 0")
	// 计费用量在采集时按当时的套餐模式和节点倍率固化。存量行 initialized=0，
	// 首次采集/读取时按迁移时规则建立一次基线，之后套餐变更只影响新增流量。
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_bytes INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_fraction REAL NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_initialized INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_username TEXT NOT NULL DEFAULT ''")

	// 流量快照表 - 存储每日流量快照以了解历史趋势
	const trafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    inbound_uplink INTEGER NOT NULL DEFAULT 0,
    inbound_downlink INTEGER NOT NULL DEFAULT 0,
    outbound_uplink INTEGER NOT NULL DEFAULT 0,
    outbound_downlink INTEGER NOT NULL DEFAULT 0,
    user_uplink INTEGER NOT NULL DEFAULT 0,
    user_downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, date),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_traffic_snapshots_server_id ON traffic_snapshots(server_id);
CREATE INDEX IF NOT EXISTS idx_traffic_snapshots_date ON traffic_snapshots(date);
`
	if _, err := r.db.Exec(trafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate traffic_snapshots: %w", err)
	}

	const nodeTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS node_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    date TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, tag, date)
);
CREATE INDEX IF NOT EXISTS idx_node_traffic_snapshots_date ON node_traffic_snapshots(date);
`
	if _, err := r.db.Exec(nodeTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate node_traffic_snapshots: %w", err)
	}

	// 老库快照表无 type 列 → 前端 serverOverviewList 无法过滤,sum(inbound+outbound snap) 远大于
	// sum(inbound live) → 减出负数 clamp 0 → 全部 server 今日/本周流量显示 0。
	// 兜底:ADD COLUMN type DEFAULT 'inbound' + 用 node_traffic 当前 (server_id, tag, type) 映射 backfill。
	// 已删除节点对应的历史 snapshot 行保持默认值 — server 视图也展示不到这些 tag,影响可忽略。
	if err := r.ensureTableColumn("node_traffic_snapshots", "type", "TEXT NOT NULL DEFAULT 'inbound'"); err != nil {
		return fmt.Errorf("ensure node_traffic_snapshots.type column: %w", err)
	}

	// backfill 与 rebuild 必须配套:
	// - 老 UNIQUE(server_id, tag, date) 下,(server,tag,date) 只能有一行 → UPDATE type 安全
	// - 新 UNIQUE(server_id, tag, type, date) 下,inbound/outbound 两行可共存 → 再跑 backfill
	//   会把 inbound 行 type 改成 outbound,撞上已存在的 outbound 行 → UNIQUE 冲突,启动失败
	// 所以:只在「即将 rebuild」时跑 backfill,且必须在 rebuild 之前(rebuild 会把 type 搬到新表)
	needsRebuild, err := r.nodeTrafficSnapshotsNeedsRebuild()
	if err != nil {
		log.Printf("[Migrate] check node_traffic_snapshots unique: %v", err)
	} else if needsRebuild {
		const backfillNodeSnapshotType = `
UPDATE node_traffic_snapshots AS s
SET type = (
    SELECT nt.type FROM node_traffic nt
    WHERE nt.server_id = s.server_id AND nt.tag = s.tag
    LIMIT 1
)
WHERE EXISTS (
    SELECT 1 FROM node_traffic nt
    WHERE nt.server_id = s.server_id AND nt.tag = s.tag AND nt.type = 'outbound'
)`
		if _, err := r.db.Exec(backfillNodeSnapshotType); err != nil {
			return fmt.Errorf("backfill node_traffic_snapshots.type: %w", err)
		}

		// 历史 bug:UNIQUE(server_id, tag, date) 没含 type → 同 (server, tag, date) 但不同 type
		// (一个 tag 同时是 inbound 和 outbound,常见于 routed 节点)的两行 INSERT 时,后者 ON CONFLICT
		// UPDATE 覆盖前者,snapshot 表只剩一行,字段值是「后插入那条 type 的数值」。
		// 前端按 type 分别查 baseline 时,某 type 的 baseline 拿到对手 type 的数值(uplink/downlink 错位),
		// downlink 被错位 baseline 减成 0 → 「下行 0」假象。
		// 修复:rebuild table 把 UNIQUE 改成 (server_id, tag, type, date)。
		log.Printf("[Migrate] node_traffic_snapshots UNIQUE missing type column, rebuilding table")
		if err := r.rebuildNodeTrafficSnapshots(); err != nil {
			return fmt.Errorf("rebuild node_traffic_snapshots: %w", err)
		}
	}

	const userTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS user_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    date TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, username, date)
);
CREATE INDEX IF NOT EXISTS idx_user_traffic_snapshots_date ON user_traffic_snapshots(date);
`
	if _, err := r.db.Exec(userTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate user_traffic_snapshots: %w", err)
	}

	// 用户-邮箱级流量快照 — 与 user_email_traffic 同粒度(server_id, email,其中 email=<username>__<inbound_tag>)。
	// 节点详情(node-users)/用户详情(user-nodes)按时间范围算"用户在某节点的增量"时,减这张表的 baseline。
	// user_traffic_snapshots 只到 username 级、且口径是 user_traffic 表,粒度和源都对不上详情(详情走 user_email_traffic),
	// 所以单独建一张 email 级快照表。存 cycle-delta(uplink/downlink),跟 user_email_traffic 一致。
	const userEmailTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS user_email_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    date TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, email, date)
);
CREATE INDEX IF NOT EXISTS idx_user_email_traffic_snapshots_date ON user_email_traffic_snapshots(date);
`
	if _, err := r.db.Exec(userEmailTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate user_email_traffic_snapshots: %w", err)
	}

	// 服务器系统级流量快照 — daily snapshot 之 system 维度。
	// 每天 00:00 跟 node_traffic_snapshots / user_traffic_snapshots 一起拍,记下"此刻的 rx_cycle / tx_cycle"。
	// 前端服务器视图 traffic_source='system' 模式下用 (当前 cycle - 该日 baseline) 算今日/本周/本月增量,
	// 跟 xray path 的 node snapshot 减法语义一致 — UI 三个时间按钮在 system 模式下也能工作。
	const serverSystemTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS server_system_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    rx_cycle INTEGER NOT NULL DEFAULT 0,
    tx_cycle INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, date)
);
CREATE INDEX IF NOT EXISTS idx_server_system_traffic_snapshots_date ON server_system_traffic_snapshots(date);
`
	if _, err := r.db.Exec(serverSystemTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate server_system_traffic_snapshots: %w", err)
	}

	// ACL4SSR 规则配置模板表
	const templatesSchema = `
CREATE TABLE IF NOT EXISTS templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'clash' CHECK (category IN ('clash','surge')),
    template_url TEXT NOT NULL DEFAULT '',
    rule_source TEXT NOT NULL DEFAULT '',
    use_proxy INTEGER NOT NULL DEFAULT 0,
    enable_include_all INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);
CREATE INDEX IF NOT EXISTS idx_templates_category ON templates(category);
`

	if _, err := r.db.Exec(templatesSchema); err != nil {
		return fmt.Errorf("migrate templates: %w", err)
	}

	// 用户权限功能:templates 加 created_by 列(必须在 templates 建表之后,否则全新库会"no such table")。
	if err := r.ensureTableColumn("templates", "created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate templates.created_by: %w", err)
	}

	// 代理提供商配置表
	const proxyProviderConfigsSchema = `
CREATE TABLE IF NOT EXISTS proxy_provider_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    external_subscription_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'http',
    interval INTEGER DEFAULT 3600,
    proxy TEXT DEFAULT 'DIRECT',
    size_limit INTEGER DEFAULT 0,
    header TEXT,
    health_check_enabled INTEGER DEFAULT 1,
    health_check_url TEXT DEFAULT 'https://www.gstatic.com/generate_204',
    health_check_interval INTEGER DEFAULT 300,
    health_check_timeout INTEGER DEFAULT 5000,
    health_check_lazy INTEGER DEFAULT 1,
    health_check_expected_status INTEGER DEFAULT 204,
    filter TEXT,
    exclude_filter TEXT,
    exclude_type TEXT,
    geo_ip_filter TEXT,
    override TEXT,
    process_mode TEXT DEFAULT 'client',
    access_token_hash TEXT NOT NULL DEFAULT '',
    access_token_ciphertext TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (external_subscription_id) REFERENCES external_subscriptions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_proxy_provider_configs_username ON proxy_provider_configs(username);
CREATE INDEX IF NOT EXISTS idx_proxy_provider_configs_external_subscription_id ON proxy_provider_configs(external_subscription_id);
`
	if _, err := r.db.Exec(proxyProviderConfigsSchema); err != nil {
		return fmt.Errorf("migrate proxy_provider_configs: %w", err)
	}

	// 添加 geo_ip_filter 列（为旧数据库迁移）
	if err := r.ensureProxyProviderConfigColumn("geo_ip_filter", "TEXT"); err != nil {
		return fmt.Errorf("ensure geo_ip_filter column: %w", err)
	}
	if err := r.ensureProxyProviderConfigColumn("access_token_hash", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("ensure proxy provider access token hash: %w", err)
	}
	if err := r.ensureProxyProviderConfigColumn("access_token_ciphertext", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("ensure proxy provider access token ciphertext: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_provider_configs_access_token_hash ON proxy_provider_configs(access_token_hash) WHERE access_token_hash != ''`); err != nil {
		return fmt.Errorf("create proxy provider access token index: %w", err)
	}
	// Legacy databases can contain duplicate owner/name pairs that prevent a
	// unique index from being installed. Keep those rows available for manual
	// repair, while triggers prevent every new insert or rename from extending
	// the inconsistency. The error text intentionally contains "unique" so the
	// storage API maps trigger aborts to ErrProxyProviderConfigExists.
	const proxyProviderOwnerNameTriggers = `
CREATE TRIGGER IF NOT EXISTS trg_proxy_provider_configs_owner_name_insert
BEFORE INSERT ON proxy_provider_configs
WHEN NEW.name != '' AND EXISTS (
    SELECT 1 FROM proxy_provider_configs
    WHERE username = NEW.username AND name = NEW.name
)
BEGIN
    SELECT RAISE(ABORT, 'proxy provider owner-name unique conflict');
END;
CREATE TRIGGER IF NOT EXISTS trg_proxy_provider_configs_owner_name_update
BEFORE UPDATE OF username, name ON proxy_provider_configs
WHEN NEW.name != '' AND EXISTS (
    SELECT 1 FROM proxy_provider_configs
    WHERE username = NEW.username AND name = NEW.name AND id != OLD.id
)
BEGIN
    SELECT RAISE(ABORT, 'proxy provider owner-name unique conflict');
END;
`
	if _, err := r.db.Exec(proxyProviderOwnerNameTriggers); err != nil {
		return fmt.Errorf("create proxy provider owner-name triggers: %w", err)
	}
	var duplicateProviderNames int
	if err := r.db.QueryRow(`
		SELECT COUNT(*) FROM (
			SELECT username, name FROM proxy_provider_configs
			WHERE name != '' GROUP BY username, name HAVING COUNT(*) > 1
		)`).Scan(&duplicateProviderNames); err != nil {
		return fmt.Errorf("check duplicate proxy provider names: %w", err)
	}
	if duplicateProviderNames == 0 {
		if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_provider_configs_owner_name ON proxy_provider_configs(username, name) WHERE name != ''`); err != nil {
			return fmt.Errorf("create proxy provider owner-name index: %w", err)
		}
	} else {
		// Preserve legacy rows instead of making the service unbootable. The
		// triggers reject additional duplicates and the renderer fails closed
		// until an owner resolves the existing conflict.
		log.Printf("[Migrate] skipped proxy provider owner-name index: %d duplicate name group(s) require manual resolution", duplicateProviderNames)
	}

	// 证书表 - 存储由 ACME 管理的 SSL/TLS 证书
	const certificatesSchema = `
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    email TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'letsencrypt',
    cert_path TEXT,
    key_path TEXT,
    cert_pem TEXT,
    key_pem TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'valid', 'expired', 'failed')),
    expiry_date TIMESTAMP,
    issue_date TIMESTAMP,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    challenge_mode TEXT NOT NULL DEFAULT 'dns' CHECK (challenge_mode IN ('standalone', 'webroot', 'dns', 'manual')),
    webroot_path TEXT,
    remote_server_id INTEGER NOT NULL DEFAULT 0,
    message TEXT,
    dns_provider_id INTEGER NOT NULL DEFAULT 0,
    deploy_target TEXT NOT NULL DEFAULT 'none',
    deploy_cert_path TEXT,
    deploy_key_path TEXT,
    auto_deploy INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(username, domain, remote_server_id)
);
CREATE INDEX IF NOT EXISTS idx_certificates_domain ON certificates(domain);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
CREATE INDEX IF NOT EXISTS idx_certificates_remote_server_id ON certificates(remote_server_id);
CREATE INDEX IF NOT EXISTS idx_certificates_expiry_date ON certificates(expiry_date);
`
	if _, err := r.db.Exec(certificatesSchema); err != nil {
		return fmt.Errorf("migrate certificates: %w", err)
	}

	// 迁移：为现有数据库添加新列
	for _, col := range []struct{ name, def string }{
		{"dns_provider_id", "INTEGER NOT NULL DEFAULT 0"},
		{"deploy_target", "TEXT NOT NULL DEFAULT 'none'"},
		{"deploy_cert_path", "TEXT"},
		{"deploy_key_path", "TEXT"},
		{"auto_deploy", "INTEGER NOT NULL DEFAULT 0"},
		{"username", "TEXT NOT NULL DEFAULT ''"},
	} {
		r.db.Exec(fmt.Sprintf("ALTER TABLE certificates ADD COLUMN %s %s", col.name, col.def))
	}

	// 迁移：如果 CHECK 约束或 UNIQUE 约束已过时，则重建表
	var checkSQL string
	row := r.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='certificates'`)
	if row.Scan(&checkSQL) == nil && (!strings.Contains(checkSQL, "'dns'") || !strings.Contains(checkSQL, "'manual'") || !strings.Contains(checkSQL, "username") || strings.Contains(checkSQL, "UNIQUE(domain, remote_server_id)")) {
		r.db.Exec(`ALTER TABLE certificates RENAME TO _certificates_old`)
		r.db.Exec(certificatesSchema)
		r.db.Exec(`INSERT INTO certificates (id, username, domain, email, provider, cert_path, key_path, cert_pem, key_pem,
			status, expiry_date, issue_date, auto_renew, challenge_mode, webroot_path, remote_server_id,
			message, dns_provider_id, deploy_target, deploy_cert_path, deploy_key_path, auto_deploy, created_at, updated_at)
			SELECT id, COALESCE(username, ''), domain, email, provider, cert_path, key_path, cert_pem, key_pem,
			status, expiry_date, issue_date, auto_renew, challenge_mode, webroot_path, remote_server_id,
			message, dns_provider_id, deploy_target, deploy_cert_path, deploy_key_path, auto_deploy, created_at, updated_at
			FROM _certificates_old`)
		r.db.Exec(`DROP TABLE _certificates_old`)
	}
	r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_certificates_username ON certificates(username)`)

	// DNS 提供商表 - 存储可重复使用的 DNS API 凭据
	const dnsProvidersSchema = `
CREATE TABLE IF NOT EXISTS dns_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    credentials TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(username, name)
);
`
	if _, err := r.db.Exec(dnsProvidersSchema); err != nil {
		return fmt.Errorf("migrate dns_providers: %w", err)
	}
	r.db.Exec("ALTER TABLE dns_providers ADD COLUMN username TEXT NOT NULL DEFAULT ''")
	var checkDNSProviderSQL string
	row = r.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='dns_providers'`)
	if row.Scan(&checkDNSProviderSQL) == nil && (strings.Contains(checkDNSProviderSQL, "name TEXT NOT NULL UNIQUE") || !strings.Contains(checkDNSProviderSQL, "username")) {
		r.db.Exec(`ALTER TABLE dns_providers RENAME TO _dns_providers_old`)
		r.db.Exec(dnsProvidersSchema)
		r.db.Exec(`INSERT INTO dns_providers (id, username, name, provider_type, credentials, created_at, updated_at)
			SELECT id, COALESCE(username, ''), name, provider_type, credentials, created_at, updated_at FROM _dns_providers_old`)
		r.db.Exec(`DROP TABLE _dns_providers_old`)
	}
	r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_dns_providers_username ON dns_providers(username)`)

	const userInboundConfigsSchema = `
CREATE TABLE IF NOT EXISTS user_inbound_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    inbound_tag TEXT NOT NULL,
    protocol TEXT NOT NULL,
    credential_json TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(userInboundConfigsSchema); err != nil {
		return fmt.Errorf("migrate user_inbound_configs: %w", err)
	}
	// 历史去重(同 username+server_id+inbound_tag 保留最早一条)+ 唯一索引:根治并发绑套餐写入的
	// 「同用户同入站多条凭据」。加了唯一索引后 SaveUserInboundConfig 的 ON CONFLICT DO NOTHING 才生效,
	// DB 层兜底不再产生重复。DELETE 去重 + CREATE UNIQUE INDEX IF NOT EXISTS 均幂等,可每次启动跑。
	if _, err := r.db.Exec(`DELETE FROM user_inbound_configs WHERE id NOT IN (
		SELECT MIN(id) FROM user_inbound_configs GROUP BY username, server_id, inbound_tag)`); err != nil {
		return fmt.Errorf("dedup user_inbound_configs: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_inbound_configs_uniq
		ON user_inbound_configs(username, server_id, inbound_tag)`); err != nil {
		return fmt.Errorf("index user_inbound_configs: %w", err)
	}

	const userOutboundsSchema = `
CREATE TABLE IF NOT EXISTS user_outbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    inbound_tag TEXT NOT NULL,
    outbound_tag TEXT NOT NULL,
    outbound_json TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(userOutboundsSchema); err != nil {
		return fmt.Errorf("migrate user_outbounds: %w", err)
	}

	// 用户子账号:一个 RelayDock 用户在某 routed 节点上的 Xray client 凭据。
	// is_active=0 表示已下线(从 inbound clients + routing rule.user 移除),但凭据保留供续费恢复用。
	const userSubaccountsSchema = `
CREATE TABLE IF NOT EXISTS user_subaccounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    routed_node_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    credential_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    revoke_pending INTEGER NOT NULL DEFAULT 0,
    activation_pending INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(routed_node_id, username),
    UNIQUE(routed_node_id, email),
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_subacc_user ON user_subaccounts(username);
CREATE INDEX IF NOT EXISTS idx_subacc_email ON user_subaccounts(email);
CREATE INDEX IF NOT EXISTS idx_subacc_routed ON user_subaccounts(routed_node_id);
`
	if _, err := r.db.Exec(userSubaccountsSchema); err != nil {
		return fmt.Errorf("migrate user_subaccounts: %w", err)
	}
	if err := r.ensureTableColumn("user_subaccounts", "revoke_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate user_subaccounts.revoke_pending: %w", err)
	}
	if err := r.ensureTableColumn("user_subaccounts", "activation_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate user_subaccounts.activation_pending: %w", err)
	}

	// xray 配置快照:主控维护的 agent xray 完整 config.json 版本链,用于
	//   (1) 跑路兜底 — agent 端 VPS 跑路换机后,从主控下发 current 一键恢复
	//   (2) 反向兜底 — 主控端跑路新部署后,从 agent 自动拉回 current 反向恢复
	//   (3) 历史回滚 — 用户配置改错可挑历史 snapshot 下发回滚
	//   (4) inbound list cache 的 source — 套餐绑/解绑批量算 cred 时,从 current snapshot 派生 inbound protocol/settings
	// status 状态机:
	//   - 'current': 每 server 至多 1 行,代表"主控所知 agent 当前实际配置"
	//   - 'old':     被替换的历史版本,可用于回滚展示
	//   - 'pending_recovery': agent 之前 status=offline 后重连且 hash 漂移,master 不自动接管,
	//                        把上报内容写到这个状态等用户在 UI 决策(恢复 current / 接受为新 current)
	// source 标识:
	//   - 'agent_report':        首连 / 重连同步时由 agent 上报创建
	//   - 'master_write':        master 主动写 agent 配置后 refresh 创建
	//   - 'manual_accept':       用户在 UI 上接受 pending_recovery 升级为 current
	const xrayConfigSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS server_xray_config_snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    config_json TEXT    NOT NULL,
    config_hash TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES remote_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_xray_snap_server_status ON server_xray_config_snapshots(server_id, status);
CREATE INDEX IF NOT EXISTS idx_xray_snap_server_created ON server_xray_config_snapshots(server_id, created_at DESC);
`
	if _, err := r.db.Exec(xrayConfigSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate server_xray_config_snapshots: %w", err)
	}
	// Repair any historical split-brain rows before enforcing the invariant.
	// The newest current snapshot wins; pending recovery also keeps only the
	// newest candidate. Old snapshots remain available for manual rollback.
	if _, err := r.db.Exec(`UPDATE server_xray_config_snapshots
		SET status = 'old'
		WHERE status = 'current'
		  AND id NOT IN (
			SELECT MAX(id) FROM server_xray_config_snapshots
			WHERE status = 'current' GROUP BY server_id
		  )`); err != nil {
		return fmt.Errorf("repair duplicate current xray snapshots: %w", err)
	}
	if _, err := r.db.Exec(`DELETE FROM server_xray_config_snapshots
		WHERE status = 'pending_recovery'
		  AND id NOT IN (
			SELECT MAX(id) FROM server_xray_config_snapshots
			WHERE status = 'pending_recovery' GROUP BY server_id
		  )`); err != nil {
		return fmt.Errorf("repair duplicate pending xray snapshots: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_xray_snap_one_current
		ON server_xray_config_snapshots(server_id) WHERE status = 'current'`); err != nil {
		return fmt.Errorf("enforce one current xray snapshot: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_xray_snap_one_pending
		ON server_xray_config_snapshots(server_id) WHERE status = 'pending_recovery'`); err != nil {
		return fmt.Errorf("enforce one pending xray snapshot: %w", err)
	}

	// 用户路由出站操作日志:记录每条创建/删除,用于每日次数限制。
	// 单条 routing 变更都会触发 agent 重启 xray,所以必须按"操作次数"限速而不仅按"当前持有数量"。
	const userRoutedOutboundActionsSchema = `
CREATE TABLE IF NOT EXISTS user_routed_outbound_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_uroa_user_time ON user_routed_outbound_actions(username, created_at);
`
	if _, err := r.db.Exec(userRoutedOutboundActionsSchema); err != nil {
		return fmt.Errorf("migrate user_routed_outbound_actions: %w", err)
	}

	const trafficThresholdNotifiedSchema = `
CREATE TABLE IF NOT EXISTS traffic_threshold_notified (
    server_id INTEGER PRIMARY KEY,
    notified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(trafficThresholdNotifiedSchema); err != nil {
		return fmt.Errorf("migrate traffic_threshold_notified: %w", err)
	}

	const userTrafficThresholdNotifiedSchema = `
CREATE TABLE IF NOT EXISTS user_traffic_threshold_notified (
    username TEXT PRIMARY KEY,
    limit_bytes INTEGER NOT NULL,
    notified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(userTrafficThresholdNotifiedSchema); err != nil {
		return fmt.Errorf("migrate user_traffic_threshold_notified: %w", err)
	}

	const announcementSchema = `
CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL DEFAULT 'general',
    title TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    node_id INTEGER NOT NULL DEFAULT 0,
    via_bot INTEGER NOT NULL DEFAULT 1,
    via_miniapp INTEGER NOT NULL DEFAULT 1,
    via_web INTEGER NOT NULL DEFAULT 0,
    web_withdrawn_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    bot_delivered_at TIMESTAMP
);
`
	if _, err := r.db.Exec(announcementSchema); err != nil {
		return fmt.Errorf("migrate announcements: %w", err)
	}
	// Older announcement tables predate node targeting and bot delivery state.
	// CREATE TABLE IF NOT EXISTS does not add columns to those installations, so
	// repair them before creating an index or issuing the new SELECT statements.
	if err := r.ensureTableColumn("announcements", "node_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate announcements node_id: %w", err)
	}
	if err := r.ensureTableColumn("announcements", "bot_delivered_at", "TIMESTAMP"); err != nil {
		return fmt.Errorf("migrate announcements bot_delivered_at: %w", err)
	}
	if err := r.ensureTableColumn("announcements", "via_web", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate announcements via_web: %w", err)
	}
	if err := r.ensureTableColumn("announcements", "web_withdrawn_at", "TIMESTAMP"); err != nil {
		return fmt.Errorf("migrate announcements web_withdrawn_at: %w", err)
	}
	if _, err := r.db.Exec(announcementWebSchema); err != nil {
		return fmt.Errorf("migrate web announcement reads: %w", err)
	}
	const announcementBotDeliverySchema = `
CREATE TABLE IF NOT EXISTS announcement_bot_deliveries (
    announcement_id INTEGER NOT NULL,
    telegram_id INTEGER NOT NULL,
    delivered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (announcement_id, telegram_id),
    FOREIGN KEY (announcement_id) REFERENCES announcements(id) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(announcementBotDeliverySchema + announcementTargetsSchema + announcementRecallSchema); err != nil {
		return fmt.Errorf("migrate announcement_bot_deliveries: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_announcements_active
		ON announcements(via_bot, via_miniapp, bot_delivered_at, expires_at, created_at)`); err != nil {
		return fmt.Errorf("migrate announcements index: %w", err)
	}

	// 服务器分享(联邦)相关表:必须在迁移阶段建好,因为 ListRemoteServers 会 EXISTS 查询 federated_servers。
	if err := r.ensureSharedServersTable(context.Background()); err != nil {
		return fmt.Errorf("migrate shared_servers: %w", err)
	}
	if err := r.ensureFederatedServersTable(context.Background()); err != nil {
		return fmt.Errorf("migrate federated_servers: %w", err)
	}
	if err := r.migrateManagedNodes(); err != nil {
		return err
	}
	if err := r.migrateDirectNodeGrants(); err != nil {
		return err
	}
	if err := r.migrateUserManagedNodeCreations(); err != nil {
		return err
	}
	if err := r.migrateManagedInboundResources(); err != nil {
		return err
	}
	if err := r.migrateWireGuardProbePeers(); err != nil {
		return err
	}
	if err := r.migrateRemoteInboundOwnership(); err != nil {
		return err
	}
	if err := r.migrateRemoteInboundDesired(); err != nil {
		return err
	}
	if err := r.migrateForwarding(); err != nil {
		return err
	}
	if err := r.migrateUserAuthorizationModes(); err != nil {
		return err
	}
	if err := r.migrateRemoteServerDeletionTasks(); err != nil {
		return err
	}

	// 一次性数据修复:旧 ResolveUsernameByEmail 不识别 users.email 作为主账号 inbound 的 client.email,
	// 把流量记到 username=email 的孤行(如 user_traffic.username='share@2ha.me' 而不是 'share')。
	// 修复后需把孤行 merge 回 username 行 — last_uplink/downlink 必须相加(下一轮 collector 会按合并后
	// 的 cumulative 算 delta,基线必须包含两个旧客户端的累计)。
	if err := r.mergeOrphanEmailTrafficRows(context.Background()); err != nil {
		return fmt.Errorf("migrate user_traffic email merge: %w", err)
	}
	if err := r.initializeLegacyBillableTraffic(context.Background()); err != nil {
		return fmt.Errorf("migrate collection-time billable traffic: %w", err)
	}

	// 一次性清理:扫 xray snapshot 表把已废弃 marktag(如 fix_openai)的 routing.rules 移除 + 重算 hash,
	// 跟 agent 端 removeDeprecatedRoutingRules 双端对齐,避免 agent 升级重启上报新 config 时
	// hash 不一致触发"配置漂移待恢复"提示。函数本身幂等,失败不阻塞启动。
	if err := r.MigrateRemoveDeprecatedRulesFromSnapshots(context.Background()); err != nil {
		log.Printf("[Migrate] remove deprecated routing rules from snapshots: %v", err)
	}

	// 针对历史缺少 traffic_records 快照的环境进行补偿回填(从已有的按日系统流量快照表 server_system_traffic_snapshots 聚合)
	var recordsCount int
	if err := r.db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM traffic_records").Scan(&recordsCount); err == nil && recordsCount == 0 {
		_, _ = r.db.ExecContext(context.Background(), `
			INSERT OR IGNORE INTO traffic_records (date, total_limit, total_used, total_remaining)
			SELECT date, 0, SUM(rx_cycle + tx_cycle), 0
			FROM server_system_traffic_snapshots
			GROUP BY date
		`)
	}

	// 确保所有物理节点的 username 为 admin（若为空），避免默认客户端无法归因到管理员
	_, _ = r.db.ExecContext(context.Background(), `UPDATE nodes SET username = 'admin' WHERE (username IS NULL OR username = '')`)

	// 修复历史未归因的物理客户端为 admin
	_, _ = r.db.ExecContext(context.Background(), `UPDATE user_email_traffic SET billable_username = 'admin' WHERE (billable_username IS NULL OR billable_username = '')`)

	// 针对 user_traffic 中周期流量为 0 但 user_email_traffic 已有累计的 admin 记录，补偿同步当前周期流量
	_, _ = r.db.ExecContext(context.Background(), `
		UPDATE user_traffic
		SET uplink = (SELECT COALESCE(SUM(uet.uplink), 0) FROM user_email_traffic uet WHERE uet.server_id = user_traffic.server_id AND uet.billable_username = user_traffic.username),
		    downlink = (SELECT COALESCE(SUM(uet.downlink), 0) FROM user_email_traffic uet WHERE uet.server_id = user_traffic.server_id AND uet.billable_username = user_traffic.username),
		    updated_at = CURRENT_TIMESTAMP
		WHERE uplink = 0 AND downlink = 0
		  AND EXISTS (SELECT 1 FROM user_email_traffic uet WHERE uet.server_id = user_traffic.server_id AND uet.billable_username = user_traffic.username AND (uet.uplink > 0 OR uet.downlink > 0))
	`)

	return r.migrateIntradayTraffic()
}

// mergeOrphanEmailTrafficRows 一次性数据修复(幂等):
//
// 把 user_traffic 中 username 等于某个 users.email 的"孤行"合并到对应 username 行,
// last_*/total_* 相加(基线累计),然后删除孤行。同样处理 user_email_traffic.email 的展示一致性
// 不需要 — user_email_traffic 本就 by email,无需迁移。
//
// 幂等标记写入 system_settings,key='_migrate_merge_email_traffic_done'。下次启动检测到就跳过。
func (r *TrafficRepository) mergeOrphanEmailTrafficRows(ctx context.Context) error {
	const doneKey = "_migrate_merge_email_traffic_done"
	var done string
	_ = r.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, doneKey).Scan(&done)
	if done == "1" {
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// 合并 — ON CONFLICT 时 total_*/last_* 相加,保留下一轮 delta 计算的基线正确。
	if _, err := tx.ExecContext(ctx, `
INSERT INTO user_traffic (server_id, username, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at)
SELECT src.server_id, u.username,
       src.uplink, src.downlink,
       src.total_uplink, src.total_downlink,
       src.last_uplink, src.last_downlink,
       src.cycle_start, src.updated_at
FROM user_traffic src
JOIN users u ON u.email = src.username
WHERE u.email IS NOT NULL AND u.email != '' AND u.username != u.email
ON CONFLICT(server_id, username) DO UPDATE SET
    total_uplink   = user_traffic.total_uplink   + excluded.total_uplink,
    total_downlink = user_traffic.total_downlink + excluded.total_downlink,
    last_uplink    = user_traffic.last_uplink    + excluded.last_uplink,
    last_downlink  = user_traffic.last_downlink  + excluded.last_downlink,
    updated_at     = CURRENT_TIMESTAMP
`); err != nil {
		return fmt.Errorf("merge orphan rows: %w", err)
	}

	// 删除已合并的孤行。
	if _, err := tx.ExecContext(ctx, `
DELETE FROM user_traffic
WHERE username IN (
    SELECT email FROM users WHERE email IS NOT NULL AND email != '' AND username != email
)
`); err != nil {
		return fmt.Errorf("delete merged rows: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO system_settings (key, value) VALUES (?, '1')
ON CONFLICT(key) DO UPDATE SET value = '1'
`, doneKey); err != nil {
		return fmt.Errorf("mark migration done: %w", err)
	}

	return tx.Commit()
}


func (r *TrafficRepository) ensureUserColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(users)`)
	if err != nil {
		return fmt.Errorf("users table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE users ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) ensureUserTokenColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(user_tokens)`)
	if err != nil {
		return fmt.Errorf("user_tokens table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE user_tokens ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) ensureSubscriptionLinkColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(subscription_links)`)
	if err != nil {
		return fmt.Errorf("subscription_links table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE subscription_links ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) ensureNodeColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(nodes)`)
	if err != nil {
		return fmt.Errorf("nodes table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE nodes ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

// nodeTrafficSnapshotsNeedsRebuild 检测 node_traffic_snapshots 的 UNIQUE 约束是否漏 type 列。
// 用 PRAGMA index_list 找所有 UNIQUE index,逐个用 index_info 查列名集合;
// 任一 UNIQUE 同时包含 server_id+tag+date 但**不**包含 type → 旧 schema bug,需要 rebuild。
func (r *TrafficRepository) nodeTrafficSnapshotsNeedsRebuild() (bool, error) {
	rows, err := r.db.Query(`PRAGMA index_list(node_traffic_snapshots)`)
	if err != nil {
		return false, fmt.Errorf("index_list: %w", err)
	}
	defer rows.Close()
	type idxInfo struct {
		name   string
		unique int
	}
	var indexes []idxInfo
	for rows.Next() {
		var seq int
		var name, origin string
		var uniq, partial int
		if err := rows.Scan(&seq, &name, &uniq, &origin, &partial); err != nil {
			return false, fmt.Errorf("scan index_list: %w", err)
		}
		if uniq == 1 {
			indexes = append(indexes, idxInfo{name: name, unique: uniq})
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	for _, idx := range indexes {
		cols, err := r.db.Query(fmt.Sprintf(`PRAGMA index_info(%q)`, idx.name))
		if err != nil {
			return false, fmt.Errorf("index_info %s: %w", idx.name, err)
		}
		colSet := make(map[string]bool)
		for cols.Next() {
			var seqno, cid int
			var colName string
			if err := cols.Scan(&seqno, &cid, &colName); err != nil {
				cols.Close()
				return false, fmt.Errorf("scan index_info: %w", err)
			}
			colSet[strings.ToLower(colName)] = true
		}
		cols.Close()
		// 旧 UNIQUE 形状:含 server_id + tag + date 但不含 type
		if colSet["server_id"] && colSet["tag"] && colSet["date"] && !colSet["type"] {
			return true, nil
		}
	}
	return false, nil
}

// rebuildNodeTrafficSnapshots 重建表把 UNIQUE 改为 (server_id, tag, type, date)。
// 流程:RENAME 旧表 → CREATE 新表 → COPY 数据 → DROP 旧表 → CREATE INDEX。
// 全程单事务,失败回滚。COPY 时用 GROUP BY (server_id, tag, type, date) 去重保住任意一份
// (历史 bug 期间多 type 行已被覆盖,COPY 时若有残留重复直接 max() 聚合,以最大值为准最接近真实)。
func (r *TrafficRepository) rebuildNodeTrafficSnapshots() error {
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	stmts := []string{
		`ALTER TABLE node_traffic_snapshots RENAME TO node_traffic_snapshots_old`,
		`CREATE TABLE node_traffic_snapshots (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			server_id INTEGER NOT NULL,
			tag TEXT NOT NULL,
			type TEXT NOT NULL DEFAULT 'inbound',
			date TEXT NOT NULL,
			uplink INTEGER NOT NULL DEFAULT 0,
			downlink INTEGER NOT NULL DEFAULT 0,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(server_id, tag, type, date)
		)`,
		`INSERT INTO node_traffic_snapshots(server_id, tag, type, date, uplink, downlink, created_at)
			SELECT server_id, tag, COALESCE(type, 'inbound'), date, MAX(uplink), MAX(downlink), MAX(created_at)
			FROM node_traffic_snapshots_old
			GROUP BY server_id, tag, COALESCE(type, 'inbound'), date`,
		`DROP TABLE node_traffic_snapshots_old`,
		`CREATE INDEX IF NOT EXISTS idx_node_traffic_snapshots_date ON node_traffic_snapshots(date)`,
	}
	for _, s := range stmts {
		if _, err := tx.Exec(s); err != nil {
			return fmt.Errorf("rebuild step (%s): %w", strings.SplitN(s, " ", 3)[1], err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit rebuild: %w", err)
	}
	log.Printf("[Migrate] node_traffic_snapshots rebuilt with UNIQUE(server_id, tag, type, date)")
	return nil
}

// ensureTableColumn 通用列迁移:表名作参数,列不存在时 ALTER ADD。
// 注意 table 必须是代码内写死的常量(非用户输入),避免 SQL 注入。
func (r *TrafficRepository) ensureTableColumn(table, name, definition string) error {
	rows, err := r.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return fmt.Errorf("%s table info: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan %s table info: %w", table, err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}
	if _, err := r.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, name, definition)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, name, err)
	}
	return nil
}

func (r *TrafficRepository) ensureUserSettingsColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(user_settings)`)
	if err != nil {
		return fmt.Errorf("user_settings table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE user_settings ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) migrateCustomRulesAppendMode() error {
	// 通过尝试插入虚拟行来检查表是否已经支持"追加"模式
	// 如果失败，我们需要重新创建表
	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback()

	// 检查追加模式是否已经支持
	_, err = tx.Exec(`INSERT INTO custom_rules (name, type, mode, content) VALUES ('__test_append__', 'rules', 'append', 'test')`)
	if err == nil {
		// 支持追加模式，清理测试行
		tx.Exec(`DELETE FROM custom_rules WHERE name = '__test_append__'`)
		tx.Commit()
		return nil
	}

	// 需要迁移 - 使用新约束重新创建表
	// 1. 重命名旧表
	if _, err := tx.Exec(`ALTER TABLE custom_rules RENAME TO custom_rules_old`); err != nil {
		return fmt.Errorf("rename old table: %w", err)
	}

	// 2. 使用更新的约束创建新表
	const newTableSchema = `
CREATE TABLE custom_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('dns','rules','rule-providers')),
    mode TEXT NOT NULL CHECK (mode IN ('replace','prepend','append')),
    content TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, type)
);
CREATE INDEX IF NOT EXISTS idx_custom_rules_type ON custom_rules(type);
CREATE INDEX IF NOT EXISTS idx_custom_rules_enabled ON custom_rules(enabled);
`
	if _, err := tx.Exec(newTableSchema); err != nil {
		return fmt.Errorf("create new table: %w", err)
	}

	// 3.从旧表复制数据
	if _, err := tx.Exec(`
		INSERT INTO custom_rules (id, name, type, mode, content, enabled, created_at, updated_at)
		SELECT id, name, type, mode, content, enabled, created_at, updated_at
		FROM custom_rules_old
	`); err != nil {
		return fmt.Errorf("copy data: %w", err)
	}

	// 4. 删除旧表
	if _, err := tx.Exec(`DROP TABLE custom_rules_old`); err != nil {
		return fmt.Errorf("drop old table: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}

	return nil
}

func (r *TrafficRepository) ensureSubscribeFileColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(subscribe_files)`)
	if err != nil {
		return fmt.Errorf("subscribe_files table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE subscribe_files ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

// ensureSubscribeFileTypeAllowsPackage 把 subscribe_files.type 的 CHECK 约束扩成支持 'package'。
// 老 schema 是 CHECK (type IN ('create','import','upload'))，但代码层早就有 SubscribeTypePackage='package'，
// PackageAssign 自动生成订阅会因为约束失败。SQLite 不支持改 CHECK，只能 rebuild 表。
// idempotent：检测到 sql 里已有 'package' 直接 return。
func (r *TrafficRepository) ensureSubscribeFileTypeAllowsPackage() error {
	var schema string
	err := r.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='subscribe_files'`).Scan(&schema)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil // 表还不存在，新装会用包含 'package' 的 schema（本次部署同时改了 schema 常量）
		}
		return fmt.Errorf("read subscribe_files schema: %w", err)
	}
	if strings.Contains(schema, "'package'") {
		return nil
	}

	oldCheck := "CHECK (type IN ('create','import','upload'))"
	newCheck := "CHECK (type IN ('create','import','upload','package'))"
	if !strings.Contains(schema, oldCheck) {
		// 不是预期的老 CHECK，可能 schema 已经手动改过别的形态，保守起见不动
		return fmt.Errorf("subscribe_files schema 未找到预期 CHECK 子句，请手工检查:\n%s", schema)
	}

	newTableSQL := strings.Replace(schema, oldCheck, newCheck, 1)
	// 只替换 CREATE TABLE 语句里的表名（首个出现）
	newTableSQL = strings.Replace(newTableSQL, "subscribe_files", "subscribe_files_new", 1)

	tx, err := r.db.Begin()
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.Exec(newTableSQL); err != nil {
		return fmt.Errorf("create subscribe_files_new: %w  sql=%s", err, newTableSQL)
	}
	// 字段顺序一致，可以直接 SELECT *
	if _, err := tx.Exec("INSERT INTO subscribe_files_new SELECT * FROM subscribe_files"); err != nil {
		return fmt.Errorf("copy rows: %w", err)
	}
	if _, err := tx.Exec("DROP TABLE subscribe_files"); err != nil {
		return fmt.Errorf("drop old: %w", err)
	}
	if _, err := tx.Exec("ALTER TABLE subscribe_files_new RENAME TO subscribe_files"); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	// 重建 indexes（DROP TABLE 把它们也带走了）
	idxStmts := []string{
		`CREATE INDEX IF NOT EXISTS idx_subscribe_files_type ON subscribe_files(type)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscribe_files_file_short_code ON subscribe_files(file_short_code) WHERE file_short_code != ''`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscribe_files_custom_short_code ON subscribe_files(custom_short_code) WHERE custom_short_code != ''`,
	}
	for _, s := range idxStmts {
		if _, err := tx.Exec(s); err != nil {
			return fmt.Errorf("rebuild index: %w  sql=%s", err, s)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

func (r *TrafficRepository) ensureExternalSubscriptionColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(external_subscriptions)`)
	if err != nil {
		return fmt.Errorf("external_subscriptions table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE external_subscriptions ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) ensureProxyProviderConfigColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(proxy_provider_configs)`)
	if err != nil {
		return fmt.Errorf("proxy_provider_configs table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE proxy_provider_configs ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) ensureSystemConfigColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(system_config)`)
	if err != nil {
		return fmt.Errorf("system_config table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE system_config ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) ensureRemoteServerColumn(name, definition string) error {
	rows, err := r.db.Query(`PRAGMA table_info(remote_servers)`)
	if err != nil {
		return fmt.Errorf("remote_servers table info: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			cid        int
			colName    string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &colName, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan table info: %w", err)
		}
		if strings.EqualFold(colName, name) {
			return nil
		}
	}

	alter := fmt.Sprintf("ALTER TABLE remote_servers ADD COLUMN %s %s", name, definition)
	if _, err := r.db.Exec(alter); err != nil {
		return fmt.Errorf("add column %s: %w", name, err)
	}

	return nil
}

func (r *TrafficRepository) syncNicknames() error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if _, err := r.db.Exec(`UPDATE users SET nickname = username WHERE nickname IS NULL OR nickname = ''`); err != nil {
		return fmt.Errorf("sync nicknames: %w", err)
	}

	return nil
}


// UserSubaccount 记录一个 RelayDock 用户在某 routed 节点上的 Xray client 凭据。

// 初始化 API token（如果不存在）

// 远程服务器CRUD操作
// 更新远程服务器的基本信息（名称、域、流量设置、连接模式、Xray模式）。
// ==================== 流量快照 CRUD ====================

