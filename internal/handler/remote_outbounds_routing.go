package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

// ================== X 射线出库管理 ==================

// 将出站管理请求代理到远程服务器
func (h *RemoteManageHandler) HandleOutbounds(w http.ResponseWriter, r *http.Request) {
	serverID := r.URL.Query().Get("server_id")
	if serverID == "" {
		remoteWriteError(w, http.StatusBadRequest, "server_id required")
		return
	}

	id, err := strconv.ParseInt(serverID, 10, 64)
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	var body []byte
	if r.Method == http.MethodPost {
		body, err = io.ReadAll(r.Body)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to read body")
			return
		}
		// Hook: action=add 且 outbound 是 TLS 且 pinnedPeerCertSha256 缺失 → TLS dial 拿对端证书 sha256 自动注入
		// 失败直接 400 返给前端,提示用户手动填(替代已废弃的 allowInsecure)
		if newBody, hookErr := autoInjectPinnedCertSha256(r.Context(), body); hookErr != nil {
			remoteWriteError(w, http.StatusBadRequest, hookErr.Error())
			return
		} else if newBody != nil {
			body = newBody
		}
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, r.Method, "/api/child/outbounds", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// autoInjectPinnedCertSha256 解析 outbound add 请求体,若 TLS outbound 缺 pinnedPeerCertSha256
// 则 TLS dial 抓 peer cert sha256 注入。非 add 动作 / 非 TLS / 已填 sha256 → 返回 (nil, nil) 不动 body。
// 失败返回错误(前端会展开 sha256 输入框让用户手动填)。
func autoInjectPinnedCertSha256(ctx context.Context, body []byte) ([]byte, error) {
	if len(body) == 0 {
		return nil, nil
	}
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, nil // 不是 JSON 就不动,让 forward 把原 body 透传
	}
	action, _ := req["action"].(string)
	if strings.ToLower(strings.TrimSpace(action)) != "add" {
		return nil, nil
	}
	ob, _ := req["outbound"].(map[string]any)
	if ob == nil {
		return nil, nil
	}
	ss, _ := ob["streamSettings"].(map[string]any)
	if ss == nil {
		return nil, nil
	}
	if sec, _ := ss["security"].(string); strings.ToLower(strings.TrimSpace(sec)) != "tls" {
		return nil, nil
	}
	tlsObj, _ := ss["tlsSettings"].(map[string]any)
	if tlsObj == nil {
		tlsObj = map[string]any{}
		ss["tlsSettings"] = tlsObj
	}
	// 已填 sha256 → 跳过
	if existing, _ := tlsObj["pinnedPeerCertSha256"].(string); strings.TrimSpace(existing) != "" {
		return nil, nil
	}

	// 提取 address/port:支持 vnext[0] (VLESS/VMess) 或 servers[0] (Trojan/Shadowsocks)
	addr, port := extractOutboundTarget(ob)
	if addr == "" || port == 0 {
		return nil, fmt.Errorf("无法识别 outbound 目标地址,请在 tlsSettings.pinnedPeerCertSha256 手动填写证书 SHA256")
	}

	sni, _ := tlsObj["serverName"].(string)
	alpn := ""
	if alpnArr, ok := tlsObj["alpn"].([]any); ok && len(alpnArr) > 0 {
		parts := make([]string, 0, len(alpnArr))
		for _, a := range alpnArr {
			if s, ok := a.(string); ok {
				parts = append(parts, s)
			}
		}
		alpn = strings.Join(parts, ",")
	}

	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	sha, err := fetchPeerCertSha256(dialCtx, addr, port, sni, alpn)
	if err != nil {
		return nil, fmt.Errorf("自动获取对端证书 SHA256 失败 (%s:%d): %v;请在 tlsSettings.pinnedPeerCertSha256 手动填写", addr, port, err)
	}
	tlsObj["pinnedPeerCertSha256"] = sha
	// 顺手清掉 allowInsecure(xray 已废弃,留着没意义)
	delete(tlsObj, "allowInsecure")
	return json.Marshal(req)
}

// extractOutboundTarget 从 xray outbound JSON 中提取目标 address/port。
// 支持 settings.vnext[0] (VLESS/VMess) 和 settings.servers[0] (Trojan/Shadowsocks/Socks/HTTP)。
func extractOutboundTarget(ob map[string]any) (string, int) {
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return "", 0
	}
	pickAddrPort := func(m map[string]any) (string, int) {
		addr, _ := m["address"].(string)
		var port int
		switch v := m["port"].(type) {
		case float64:
			port = int(v)
		case int:
			port = v
		case int64:
			port = int(v)
		case string:
			if p, err := strconv.Atoi(v); err == nil {
				port = p
			}
		}
		return strings.TrimSpace(addr), port
	}
	if a, p := pickAddrPort(settings); a != "" && p > 0 {
		return a, p
	}
	if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
		if first, ok := vnext[0].(map[string]any); ok {
			if a, p := pickAddrPort(first); a != "" && p > 0 {
				return a, p
			}
		}
	}
	if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
		if first, ok := servers[0].(map[string]any); ok {
			if a, p := pickAddrPort(first); a != "" && p > 0 {
				return a, p
			}
		}
	}
	return "", 0
}

// ================== X 射线路由管理 ==================

func isRoutingRuleHotAction(action string) bool {
	switch action {
	case "add_rule_hot", "replace_rule_hot", "remove_rule_hot", "move_rule_hot":
		return true
	default:
		return false
	}
}

func routingRemoteHTTPFailure(err error) (status int, body []byte, message string, ok bool) {
	var statusErr *remoteHTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.Status, statusErr.Body, statusErr.Error(), true
	}
	var wsStatusErr *HTTPLikeError
	if !errors.As(err, &wsStatusErr) {
		return 0, nil, "", false
	}
	normalized := remoteHTTPStatusErrorFromBody(wsStatusErr.Status, wsStatusErr.Body)
	if errors.As(normalized, &statusErr) {
		return statusErr.Status, statusErr.Body, statusErr.Error(), true
	}
	return wsStatusErr.Status, wsStatusErr.Body, wsStatusErr.Error(), true
}

func isUnsupportedRoutingRuleHotAction(err error) bool {
	status, body, message, ok := routingRemoteHTTPFailure(err)
	if !ok || status != http.StatusBadRequest {
		return false
	}
	message = strings.ToLower(strings.TrimSpace(message + " " + string(body)))
	return strings.Contains(message, "invalid action") || strings.Contains(message, "set_hot required")
}

func remoteWriteRoutingMutationError(w http.ResponseWriter, err error) {
	status, _, message, ok := routingRemoteHTTPFailure(err)
	if ok && status >= 400 && status < 500 {
		remoteWriteError(w, status, message)
		return
	}
	remoteWriteForwardError(w, err)
}

func routingMutationStatusError(status int, message string) error {
	body, _ := json.Marshal(map[string]interface{}{
		"success": false,
		"error":   message,
		"message": message,
	})
	return &remoteHTTPStatusError{Status: status, Body: body, Message: message}
}

func (h *RemoteManageHandler) performRemoteRoutingRuleHotAction(ctx context.Context, serverID int64, body []byte, request ChildRoutingRequest) ([]byte, error) {
	action := strings.ToLower(strings.TrimSpace(request.Action))
	if !isRoutingRuleHotAction(action) {
		return nil, routingMutationStatusError(http.StatusBadRequest, "invalid routing rule action")
	}
	leasedCtx, release, err := acquireRemoteMutationLease(ctx, h, serverID)
	if err != nil {
		return nil, err
	}
	defer release()
	lock := acquireRoutingMutateLock(serverID)
	defer lock.Unlock()

	// New Agents perform the mutation and expected_rule comparison under their
	// local Xray config lock. This owner-side routing lock also orders the atomic
	// request with legacy GET + set_hot transactions and Reality route sync.
	result, err := h.forwardToRemoteServer(suppressDatabaseInboundPostWrite(leasedCtx), serverID, http.MethodPost, "/api/child/routing", body)
	if err == nil {
		return result, nil
	}
	if !isUnsupportedRoutingRuleHotAction(err) {
		return nil, err
	}

	// Legacy Agents only understand set_hot. The owner performs this fallback so
	// federated consumers cannot race an owner-side routing transaction.
	routing, err := fetchRoutedRoutingSnapshot(leasedCtx, h, serverID)
	if err != nil {
		return nil, fmt.Errorf("failed to read current routing: %w", err)
	}
	candidate, err := mutateRoutingRules(routing, action, request)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errRoutingRuleChanged) {
			status = http.StatusConflict
		}
		return nil, routingMutationStatusError(status, err.Error())
	}
	if err := setRoutedRoutingHot(leasedCtx, h, serverID, candidate); err != nil {
		return nil, fmt.Errorf("failed to hot-apply routing: %w", err)
	}
	response := map[string]interface{}{
		"success": true,
		"message": "Routing rule updated and persisted without restarting Xray.",
	}
	if action == "move_rule_hot" {
		response["routing"] = candidate
	}
	return json.Marshal(response)
}

// 代理将管理请求路由到远程服务器
func (h *RemoteManageHandler) HandleRouting(w http.ResponseWriter, r *http.Request) {
	serverID := r.URL.Query().Get("server_id")
	if serverID == "" {
		remoteWriteError(w, http.StatusBadRequest, "server_id required")
		return
	}

	id, err := strconv.ParseInt(serverID, 10, 64)
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	var body []byte
	if r.Method == http.MethodPost {
		body, err = io.ReadAll(r.Body)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to read body")
			return
		}
		var request ChildRoutingRequest
		if err := json.Unmarshal(body, &request); err != nil {
			remoteWriteError(w, http.StatusBadRequest, "invalid request body")
			return
		}
		action := strings.ToLower(strings.TrimSpace(request.Action))
		if isRoutingRuleHotAction(action) {
			result, routeErr := h.performRemoteRoutingRuleHotAction(r.Context(), id, body, request)
			if routeErr != nil {
				remoteWriteRoutingMutationError(w, routeErr)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(result)
			return
		}
		leasedCtx, release, leaseErr := acquireRemoteMutationLease(r.Context(), h, id)
		if leaseErr != nil {
			remoteWriteForwardError(w, leaseErr)
			return
		}
		defer release()
		r = r.WithContext(leasedCtx)
		routingLock := acquireRoutingMutateLock(id)
		defer routingLock.Unlock()
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, r.Method, "/api/child/routing", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// ==================扫描==================

// 将扫描请求代理到远程服务器并将入站同步到节点
func (h *RemoteManageHandler) HandleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	serverID := r.URL.Query().Get("server_id")
	if serverID == "" {
		remoteWriteError(w, http.StatusBadRequest, "server_id required")
		return
	}

	id, err := strconv.ParseInt(serverID, 10, 64)
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "invalid server_id")
		return
	}
	leasedCtx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(r.Context(), id)
	if errors.Is(err, storage.ErrRemoteInstallationActive) {
		remoteWriteError(w, http.StatusConflict, "server installation is active; retry after it completes")
		return
	}
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, "unable to acquire server mutation lease")
		return
	}
	defer release()
	r = r.WithContext(leasedCtx)

	result, err := h.forwardToRemoteServer(r.Context(), id, "POST", "/api/child/scan", nil)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	// 解析扫描结果以更新数据库中的 X 射线状态
	var scanResult struct {
		Success     bool   `json:"success"`
		XrayRunning bool   `json:"xray_running"`
		XrayVersion string `json:"xray_version"`
	}
	if err := json.Unmarshal(result, &scanResult); err == nil && scanResult.Success {
		// 更新数据库中的 X 射线状态;状态翻转时发 TG 通知
		prev, updateErr := h.repo.UpdateRemoteServerXrayStatus(r.Context(), id, scanResult.XrayRunning, scanResult.XrayVersion)
		if updateErr != nil {
			log.Printf("[Remote Manage] Failed to update Xray status for server %d: %v", id, updateErr)
		} else if prev != scanResult.XrayRunning {
			if server, gErr := h.repo.GetRemoteServer(r.Context(), id); gErr == nil && server != nil {
				SendXrayStatusChangeNotification(r.Context(), server.Name, server.IPAddress, scanResult.XrayRunning)
			}
		}

		// Xray 正在运行时，以数据库记录覆盖远端入站。扫描结果绝不
		// 反向创建、认领或更新订阅节点。
		if scanResult.XrayRunning {
			reconcileResult, reconcileErr := h.reconcileDatabaseOwnedInboundsLeased(r.Context(), id, "")
			h.logDatabaseInboundReconcile(id, "manual_scan", reconcileResult, reconcileErr)
			var response map[string]interface{}
			if err := json.Unmarshal(result, &response); err == nil {
				response["removed_unmanaged_inbounds"] = reconcileResult.Removed
				response["restored_managed_inbounds"] = reconcileResult.Restored
				response["updated_managed_inbounds"] = reconcileResult.Updated
				if reconcileErr != nil {
					response["reconcile_error"] = reconcileErr.Error()
				}
				result, _ = json.Marshal(response)
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// preserveLegacyManagedWireGuardOwnership keeps consistent pre-fence evidence
