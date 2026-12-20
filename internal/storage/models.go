package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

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
	NodeDeviceLimits  map[int64]int            `json:"node_device_limits,omitempty"`
	AutoSpeedRules    []AutoSpeedLimitRule     `json:"auto_speed_rules,omitempty"`
	ServerGrants      []PackageServerGrant     `json:"server_grants"`
	ForwardingGrants  []PackageForwardingGrant `json:"forwarding_grants"`
	ShortCode         string                   `json:"short_code"`
	TrafficMode       string                   `json:"traffic_mode"`
	TemplateFilename  string                   `json:"template_filename"` // 套餐绑的 V3 模板;空 = 走系统默认模板
	BlockCNIP         bool                     `json:"block_cn_ip"`       // 套餐用户流量屏蔽 CN IP
	OutboundPolicy    *OutboundPolicy          `json:"outbound_policy,omitempty"`
	OutboundScopeMode string                   `json:"outbound_scope_mode,omitempty"` // "all" (默认) | "selected"
	OutboundNodeIDs   []int64                  `json:"outbound_node_ids,omitempty"`
	OutboundServerIDs []int64                  `json:"outbound_server_ids,omitempty"`
	OutboundPolicies  []PackageOutboundRule    `json:"outbound_policies,omitempty"`
	CreatedAt         time.Time                `json:"created_at"`
	UpdatedAt         time.Time                `json:"updated_at"`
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
	NginxMode             string     `json:"nginx_mode"`                    // "managed"(RelayDock 管理) | "reuse_existing"(复用系统 Nginx)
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
	// 账单与价值统计字段（对齐 Komari）
	Price        float64 `json:"price"`                // 0=不显示, -1=免费, >0=实际价格
	Currency     string  `json:"currency"`             // 货币符号（¥ $ € £ ₽ ₣ ₹ ₫ ฿ 等）
	BillingCycle int     `json:"billing_cycle"`        // 计费周期（天）
	ExpiredAt    string  `json:"expired_at,omitempty"` // 到期日期（YYYY-MM-DD，避免时区偏移）
	AutoRenewal  bool    `json:"auto_renewal"`         // 过期且在线时自动顺延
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
