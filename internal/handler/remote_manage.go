package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"


	"github.com/violetaini/relaydock/internal/event"
	"github.com/violetaini/relaydock/internal/storage"
)

// RemoteManageHandler 处理需要转发到子服务器的管理请求
type RemoteManageHandler struct {
	repo                *storage.TrafficRepository
	wsHandler           *RemoteWSHandler
	httpClient          *http.Client
	certHandler         *CertificateHandler
	crypto              *CryptoConfig
	pullSessions        sync.Map // serverID (int64) → *securechan.Session
	fedSessions         sync.Map // serverID (int64) → *securechan.Session (联邦:消费方↔拥有方)
	stealSelfDeployer   func(ctx context.Context, serverID int64) error
	inboundCache        *InboundCache // 从 xray config snapshot 派生,套餐绑/换绑 cred 计算用,setter 注入
	xrayVersionsMu      sync.Mutex
	xrayVersions        []XrayCoreVersion
	xrayVersionsAt      time.Time
	xrayVersionsErr     string
	xrayVersionsFetch   chan struct{}
	publishInboundEvent func(event.InboundEvent) error
	limiterPusher       *LimiterConfigPusher
	forwardNodeYAMLSync *YAMLSyncManager
}

func (h *RemoteManageHandler) SetForwardNodeYAMLSync(manager *YAMLSyncManager) {
	h.forwardNodeYAMLSync = manager
}

const (
	defaultRemoteOperationTimeout = 30 * time.Second
	warpRemoteOperationTimeout    = 75 * time.Second
	lineSpeedOperationTimeout     = 5 * time.Minute
)

func remoteOperationTimeout(path string) time.Duration {
	if strings.HasPrefix(path, "/api/child/line-speedtest/") {
		return lineSpeedOperationTimeout
	}
	if strings.HasPrefix(path, "/api/child/warp/") {
		return warpRemoteOperationTimeout
	}
	return defaultRemoteOperationTimeout
}

func remoteTransportContext(parent context.Context, path string) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, remoteOperationTimeout(path))
}

// SetInboundCache 注入 inbound cache。nil = 不启用 cache(套餐绑回退到逐节点 GET inbounds 老路径)。
func (h *RemoteManageHandler) SetInboundCache(c *InboundCache) {
	h.inboundCache = c
}

// SetLimiterPusher injects the full-replace limiter publisher used as the
// acknowledgement gate for database-authoritative WireGuard restoration.
func (h *RemoteManageHandler) SetLimiterPusher(p *LimiterConfigPusher) {
	h.limiterPusher = p
}

// 创建一个新的远程管理处理程序
func NewRemoteManageHandler(repo *storage.TrafficRepository, wsHandler *RemoteWSHandler) *RemoteManageHandler {
	return &RemoteManageHandler{
		repo:                repo,
		wsHandler:           wsHandler,
		publishInboundEvent: event.GetBus().Publish,
		httpClient: &http.Client{
			// Per-operation contexts still enforce the shorter default/WARP
			// deadlines; the client ceiling must allow a full line speed test.
			Timeout: lineSpeedOperationTimeout,
		},
	}
}

// 设置安装后自动部署的证书处理程序。
func (h *RemoteManageHandler) SetCertificateHandler(ch *CertificateHandler) {
	h.certHandler = ch
}

func (h *RemoteManageHandler) SetCrypto(cc *CryptoConfig) {
	h.crypto = cc
}

func (h *RemoteManageHandler) SetStealSelfDeployer(deployer func(ctx context.Context, serverID int64) error) {
	h.stealSelfDeployer = deployer
}

// remoteInstallationAllowsAutoDeploy is deliberately fail-closed: an active
// install may still roll back Xray/Nginx, and an unreadable lock state must not
// be treated as permission to race that rollback.
func remoteInstallationAllowsAutoDeploy(ctx context.Context, repo *storage.TrafficRepository, serverID int64, source string) bool {
	if repo == nil {
		log.Printf("[%s] Skip automatic deployment for server %d: installation lock repository unavailable", source, serverID)
		return false
	}
	active, err := repo.IsRemoteServerInstallationActive(ctx, serverID)
	if err != nil {
		log.Printf("[%s] Skip automatic deployment for server %d: cannot read installation lock: %v", source, serverID, err)
		return false
	}
	if active {
		log.Printf("[%s] Skip automatic deployment for server %d: installation transaction is active", source, serverID)
		return false
	}
	return true
}

func withRemoteInstallationSafeMutation(ctx context.Context, repo *storage.TrafficRepository, serverID int64, source string, action func(context.Context) error) error {
	if repo == nil {
		err := errors.New("installation lock repository unavailable")
		log.Printf("[%s] Skip mutation for server %d: %v", source, serverID, err)
		return err
	}
	err := repo.WithRemoteServerMutationLease(ctx, serverID, action)
	if err != nil {
		if errors.Is(err, storage.ErrRemoteInstallationActive) {
			log.Printf("[%s] Skip mutation for server %d: installation transaction is active", source, serverID)
		} else {
			log.Printf("[%s] Mutation for server %d failed closed: %v", source, serverID, err)
		}
	}
	return err
}

// hasNonTemplateContent 判断一份 xray config 是不是"用户有内容"的(而非空模板)。
// 标准:
//   - 至少 1 个 tag != "api" 的 inbound,或
//   - 至少 1 个 tag != "direct" && tag != "block" 的 outbound,或
//   - 任何 routing.rules
//
// 任一满足即认为有内容,不应被默认模板覆盖。
func hasNonTemplateContent(cfgJSON string) bool {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		// parse 失败也别覆盖 — 让用户介入修复
		return true
	}
	if ibs, ok := cfg["inbounds"].([]any); ok {
		for _, raw := range ibs {
			if m, ok := raw.(map[string]any); ok {
				if tag, _ := m["tag"].(string); tag != "" && tag != "api" {
					return true
				}
			}
		}
	}
	if obs, ok := cfg["outbounds"].([]any); ok {
		for _, raw := range obs {
			if m, ok := raw.(map[string]any); ok {
				if tag, _ := m["tag"].(string); tag != "" && tag != "direct" && tag != "block" {
					return true
				}
			}
		}
	}
	if r, ok := cfg["routing"].(map[string]any); ok {
		if rules, ok := r["rules"].([]any); ok && len(rules) > 0 {
			return true
		}
	}
	return false
}

// deviceKickPrev 主控内存:per (serverID, email) → 上次见到的累计 kick 值。
// agent 每次 scan_result 上报累计值,主控算 delta = current - prev_seen;delta > 0 → tg 通知。
// agent 重启会让累计值回到 0,主控这里检测到 current < prev → 重置 prev = current(避免负 delta 误触发)。
var deviceKickPrevMu sync.Mutex
var deviceKickPrev = make(map[string]int64) // key = fmt.Sprintf("%d|%s", serverID, email)

// handleConnLimitKickDelta:agent 上报的累计"连接数超限被拒次数"(payload.DeviceKicks,现语义=连接超限),
// 主控算 delta>0 → 解析 用户名 + 节点名 → 连接数超限通知(5min 节流兜底)。
func (h *RemoteManageHandler) handleConnLimitKickDelta(ctx context.Context, serverID int64, kicks map[string]int64) {
	deviceKickPrevMu.Lock()
	defer deviceKickPrevMu.Unlock()
	var serverName string
	if srv, err := h.repo.GetRemoteServer(ctx, serverID); err == nil && srv != nil {
		serverName = srv.Name
	}
	for email, current := range kicks {
		key := fmt.Sprintf("%d|%s", serverID, email)
		prev, seen := deviceKickPrev[key]
		if !seen || current < prev {
			// 第一次见或 agent 重启了累计值,记当前值即可,不产生 delta(避免误触发)
			deviceKickPrev[key] = current
			continue
		}
		delta := int(current - prev)
		if delta > 0 {
			deviceKickPrev[key] = current
			username := h.repo.ResolveUsernameByEmail(ctx, email)
			if username == "" {
				username = email
			}
			nodeName := h.repo.ResolveNodeNameByEmail(ctx, serverName, email)
			SendConnLimitExceededNotification(ctx, username, nodeName, delta)
		}
	}
}

// 处理通过 WebSocket 从代理收到的扫描结果。
func (h *RemoteManageHandler) HandleScanResult(serverID int64, payload WSScanResultPayload) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	leasedCtx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(ctx, serverID)
	if err != nil {
		if !errors.Is(err, storage.ErrRemoteInstallationActive) {
			log.Printf("[Remote Manage] Failed to acquire scan-result lease for server %d: %v", serverID, err)
		}
		return
	}
	defer release()
	ctx = leasedCtx

	// 更新数据库中的 X 射线状态;若状态翻转则发 TG 通知(复用服务器上下线开关)
	prevRunning, err := h.repo.UpdateRemoteServerXrayStatus(ctx, serverID, payload.XrayRunning, payload.XrayVersion)
	if err != nil {
		log.Printf("[Remote Manage] Failed to update Xray status for server %d: %v", serverID, err)
	} else if prevRunning != payload.XrayRunning {
		if server, gErr := h.repo.GetRemoteServer(ctx, serverID); gErr == nil && server != nil {
			SendXrayStatusChangeNotification(ctx, server.Name, server.IPAddress, payload.XrayRunning)
		}
	}

	// Phase 3B: device kicks delta 触发设备超限通知。
	// payload.DeviceKicks 是累计量(自 agent 启动起单调递增),主控内存记录上次见到的值,算 delta。
	// 设备超限通知给 admin,文案带 email + delta。同一 email 5min 节流由 notifyAsync 兜底。
	if len(payload.DeviceKicks) > 0 {
		h.handleConnLimitKickDelta(ctx, serverID, payload.DeviceKicks)
	}

	if payload.XrayRunning {
		// Agent inventory is observation only. Database-owned nodes drive the
		// desired inbound set; runtime-only listeners are removed, never imported.
		result, reconcileErr := h.reconcileDatabaseOwnedInboundsLeased(ctx, serverID, "")
		h.logDatabaseInboundReconcile(serverID, "scan_result", result, reconcileErr)
	} else {
		// A scan is observability only. Xray may be deliberately stopped by an
		// administrator, and a failed scan must never write a config or start it.
		// Initial installation and explicit panel actions remain the only paths
		// that deploy or start an Xray core.
		log.Printf("[Remote Manage] Server %d reported Xray stopped; preserving administrator control", serverID)
	}
}

// RemoteWriteJSON 写入 JSON 响应
func remoteWriteJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// RemoteWriteError 写入错误响应
func remoteWriteError(w http.ResponseWriter, status int, message string) {
	// Cloudflare 等 CDN 会把源站 5xx 响应替换成自己的错误页(Error 502 Bad Gateway),
	// 导致真实错误信息(agent 转发失败 / xray·nginx 启动失败原因)丢失。
	// CF 默认透传 4xx,所以把 5xx 统一降为 4xx(语义上是"无法完成该远程操作"),
	// body 仍带真实 error/message,前端 onError 逻辑不变即可拿到真实原因。
	httpStatus := status
	if status >= 500 {
		httpStatus = http.StatusBadRequest
	}
	remoteWriteJSON(w, httpStatus, map[string]any{
		"success": false,
		"error":   message,
		"message": message,
		"status":  status,
	})
}

func remoteWriteForwardError(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	if errors.Is(err, storage.ErrRemoteInstallationActive) || errors.Is(err, errPortableNginx) {
		status = http.StatusConflict
	}
	remoteWriteError(w, status, err.Error())
}

// remoteHTTPStatusError means the peer returned a complete HTTP response. For
// inbound mutations this is a definitive rejection, unlike a timeout, broken
// connection, unreadable body, or decrypt failure where the Agent may already
// have applied the request.
type remoteHTTPStatusError struct {
	Status  int
	Body    []byte
	Message string
}

func (e *remoteHTTPStatusError) Error() string {
	if e == nil {
		return "remote server rejected request"
	}
	if message := strings.TrimSpace(e.Message); message != "" {
		return message
	}
	return fmt.Sprintf("remote server returned status %d: %s", e.Status, string(e.Body))
}

func remoteHTTPStatusErrorFromBody(status int, body []byte) error {
	message := ""
	var response map[string]interface{}
	if json.Unmarshal(body, &response) == nil {
		message = strings.TrimSpace(wireGuardStringValue(response["error"]))
		if message == "" {
			message = strings.TrimSpace(wireGuardStringValue(response["message"]))
		}
	}
	return &remoteHTTPStatusError{Status: status, Body: append([]byte(nil), body...), Message: message}
}

func isDefinitiveInboundMutationRejection(err error) bool {
	var statusErr *remoteHTTPStatusError
	if errors.As(err, &statusErr) {
		return true
	}
	var wsStatusErr *HTTPLikeError
	return errors.As(err, &wsStatusErr)
}

// remoteWritePartialError 表示远程多步操作的主动作已经生效，但后置同步未完成。
// 用 409 保证 CDN 不替换 body，并让客户端明确知道不应把该请求当成全部成功。
func remoteWritePartialError(w http.ResponseWriter, message string, mutationIDs ...string) {
	payload := map[string]any{
		"success": false,
		"partial": true,
		"error":   message,
		"message": message,
		"status":  http.StatusBadGateway,
	}
	if len(mutationIDs) > 0 {
		if mutationID := strings.TrimSpace(mutationIDs[0]); mutationID != "" {
			payload["mutation_id"] = mutationID
		}
	}
	remoteWriteJSON(w, http.StatusConflict, payload)
}

func remoteWriteUncertainMutationError(w http.ResponseWriter, message, mutationID string) {
	payload := map[string]any{
		"success":           false,
		"partial":           true,
		"uncertain":         true,
		"reconcile_pending": true,
		"error":             message,
		"message":           message,
		"status":            http.StatusBadGateway,
	}
	if mutationID = strings.TrimSpace(mutationID); mutationID != "" {
		payload["mutation_id"] = mutationID
	}
	remoteWriteJSON(w, http.StatusConflict, payload)
}

