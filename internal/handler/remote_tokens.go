package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

// 重置服务器令牌（代理用于推送到服务器）
func (h *RemoteManageHandler) HandleResetServerToken(w http.ResponseWriter, r *http.Request) {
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

	ctx := r.Context()
	leasedCtx, release, err := h.repo.AcquireRemoteServerMutationLease(ctx, id)
	if errors.Is(err, storage.ErrRemoteInstallationActive) {
		remoteWriteError(w, http.StatusConflict, "server installation is active; retry after it completes")
		return
	}
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, "unable to acquire server mutation lease")
		return
	}
	defer release()
	ctx = leasedCtx

	// 获取当前服务器信息以查找旧令牌
	server, err := h.repo.GetRemoteServer(ctx, id)
	if err != nil {
		remoteWriteError(w, http.StatusNotFound, "server not found")
		return
	}
	oldToken := server.Token

	// 重置令牌
	newToken, expiresAt, err := h.repo.ResetServerToken(ctx, id)
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	guardSynced := syncRemoteExpiryGuardAgentTokenWithWS(ctx, h.repo, h.wsHandler, id, newToken) == nil
	if !guardSynced {
		log.Printf("[Token Reset] Failed to synchronize expiry guard token for server %d", id)
	}

	// 尝试通过 WebSocket 将新令牌推送到连接的代理
	pushSuccess := false
	if h.wsHandler != nil && h.wsHandler.IsConnected(oldToken) {
		if err := h.wsHandler.SendTokenUpdate(oldToken, newToken, *expiresAt); err != nil {
			log.Printf("[Token Reset] Failed to push token update to agent: %v", err)
		} else {
			pushSuccess = true
			log.Printf("[Token Reset] Successfully pushed new token to server %s", server.Name)
		}
	}

	remoteWriteJSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"server_token": newToken,
		"expires_at":   expiresAt.Format(time.RFC3339),
		"pushed":       pushSuccess,
		"guard_synced": guardSynced,
		"message":      "Server token reset successfully",
	})
}

// 重置代理令牌（服务器使用它从代理中拉取）
func (h *RemoteManageHandler) HandleResetAgentToken(w http.ResponseWriter, r *http.Request) {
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

	ctx := r.Context()
	leasedCtx, release, err := h.repo.AcquireRemoteServerMutationLease(ctx, id)
	if errors.Is(err, storage.ErrRemoteInstallationActive) {
		remoteWriteError(w, http.StatusConflict, "server installation is active; retry after it completes")
		return
	}
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, "unable to acquire server mutation lease")
		return
	}
	defer release()
	ctx = leasedCtx

	// 重置代理令牌
	newToken, expiresAt, err := h.repo.ResetAgentToken(ctx, id)
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	remoteWriteJSON(w, http.StatusOK, map[string]any{
		"success":     true,
		"agent_token": newToken,
		"expires_at":  expiresAt.Format(time.RFC3339),
		"message":     "Agent token reset successfully",
	})
}

// 重置服务器令牌和代理令牌
func (h *RemoteManageHandler) HandleResetAllTokens(w http.ResponseWriter, r *http.Request) {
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

	ctx := r.Context()
	leasedCtx, release, err := h.repo.AcquireRemoteServerMutationLease(ctx, id)
	if errors.Is(err, storage.ErrRemoteInstallationActive) {
		remoteWriteError(w, http.StatusConflict, "server installation is active; retry after it completes")
		return
	}
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, "unable to acquire server mutation lease")
		return
	}
	defer release()
	ctx = leasedCtx

	// 获取当前服务器信息以查找旧令牌
	server, err := h.repo.GetRemoteServer(ctx, id)
	if err != nil {
		remoteWriteError(w, http.StatusNotFound, "server not found")
		return
	}
	oldToken := server.Token

	// 重置所有令牌
	serverToken, serverExpiresAt, agentToken, agentExpiresAt, err := h.repo.ResetAllTokens(ctx, id)
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, err.Error())
		return
	}
	guardSynced := syncRemoteExpiryGuardAgentTokenWithWS(ctx, h.repo, h.wsHandler, id, serverToken) == nil
	if !guardSynced {
		log.Printf("[Token Reset] Failed to synchronize expiry guard token for server %d", id)
	}

	// 尝试通过 WebSocket 将新的服务器令牌推送到连接的代理
	pushSuccess := false
	if h.wsHandler != nil && h.wsHandler.IsConnected(oldToken) {
		if err := h.wsHandler.SendTokenUpdate(oldToken, serverToken, *serverExpiresAt); err != nil {
			log.Printf("[Token Reset] Failed to push token update to agent: %v", err)
		} else {
			pushSuccess = true
			log.Printf("[Token Reset] Successfully pushed new token to server %s", server.Name)
		}
	}

	remoteWriteJSON(w, http.StatusOK, map[string]any{
		"success":                 true,
		"server_token":            serverToken,
		"server_token_expires_at": serverExpiresAt.Format(time.RFC3339),
		"agent_token":             agentToken,
		"agent_token_expires_at":  agentExpiresAt.Format(time.RFC3339),
		"pushed":                  pushSuccess,
		"guard_synced":            guardSynced,
		"message":                 "All tokens reset successfully",
	})
}

// isXrayConfigError 判断 xray 重启失败是否源于「配置本身」(JSON 解析 / config 构建失败)。
// 这类错误重启多少次、清 nginx stream、停 nginx 都救不了 —— config 不改就永远起不来。
// 内嵌模式下,主控对坏配置反复升级重启会挤占 / 阻塞 agent 的 WS 心跳,把它误判成「断联」
// (见:负载均衡 burstObservatory 缺 pingConfig 导致整机假性掉线的事故)。命中则跳过后续升级重试。
func isXrayConfigError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, kw := range []string{
		"failed to parse json config",
		"infra/conf",
		"requires a valid",
		"failed to build",
		"unknown config id",
		"failed to load",
	} {
		if strings.Contains(msg, kw) {
			return true
		}
	}
	return false
}

func (h *RemoteManageHandler) restartXrayWithRecovery(ctx context.Context, serverID int64, logPrefix string) error {
	leasedCtx, release, err := h.repo.AcquireRemoteServerMutationLease(ctx, serverID)
	if err != nil {
		return err
	}
	defer release()
	ctx = leasedCtx
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return fmt.Errorf("读取服务器 Nginx 模式失败: %w", err)
	}
	nginxMode := normalizedRemoteNginxMode(server)

	// restartAndVerify 改成 polling — 之前固定 sleep N 秒固然简单但显著拖慢套餐绑定/批量操作:
	// 主控对每条 server restart 都等满 sleep 时长,套餐里多 routed 节点跨多台 server 时
	// total wait ≈ 最慢 server 的 sleep 时长。xray 实际重启通常 < 500ms,polling 能把
	// 多数情况从 sleep 2s 砍到 ~200ms,batch 绑定/解绑直接感知"立刻完成"。
	restartAndVerify := func(maxWait time.Duration) error {
		controlPayload, _ := json.Marshal(map[string]string{"service": "xray", "action": "restart", "nginx_mode": nginxMode})
		controlResult, err := h.forwardToRemoteServer(ctx, serverID, http.MethodPost, "/api/child/services/control", controlPayload)
		if err != nil {
			return err
		}
		var controlAck struct {
			Success bool   `json:"success"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(controlResult, &controlAck); err != nil || !controlAck.Success {
			return fmt.Errorf("Agent did not acknowledge Xray restart: %s", strings.TrimSpace(controlAck.Message))
		}
		// 先给 100ms 让 service 退出再 polling,避免恰好 catch 到老进程残留 running 状态。
		time.Sleep(100 * time.Millisecond)
		deadline := time.Now().Add(maxWait)
		var lastErr error
		for {
			statusResult, err := h.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/services/status", nil)
			if err == nil {
				var statusResp struct {
					Xray *struct {
						Running bool `json:"running"`
					} `json:"xray"`
				}
				if jerr := json.Unmarshal(statusResult, &statusResp); jerr == nil && statusResp.Xray != nil && statusResp.Xray.Running {
					return nil
				}
				lastErr = fmt.Errorf("xray not yet running")
			} else {
				lastErr = fmt.Errorf("failed to check xray status: %v", err)
			}
			if time.Now().After(deadline) {
				if lastErr == nil {
					return fmt.Errorf("xray process exited after restart (likely port conflict)")
				}
				return lastErr
			}
			time.Sleep(150 * time.Millisecond)
		}
	}

	// 第一轮:polling 最多 2 秒 — 正常 xray 启动通常 < 500ms
	if err := restartAndVerify(2 * time.Second); err == nil {
		return nil
	} else {
		log.Printf("[%s] Xray restart attempt 1 failed on server %d: %v", logPrefix, serverID, err)
		// config 本身错误(如 burstObservatory 缺 pingConfig / anytls 未知协议 / JSON 解析失败):
		// 后面的升级重试(等更久、清 nginx stream、停 nginx 重启)全都无济于事,只会反复折腾、
		// 拖垮 agent。直接返回,让用户去修配置 —— 不进入升级重启风暴。
		if isXrayConfigError(err) {
			log.Printf("[%s] server %d: xray 配置错误,跳过升级重启(需改配置才能恢复): %v", logPrefix, serverID, err)
			return err
		}
	}

	// 第二轮:可能只是启动慢,polling 久一点
	if err := restartAndVerify(5 * time.Second); err == nil {
		log.Printf("[%s] Xray restarted on server %d after longer wait", logPrefix, serverID)
		return nil
	} else {
		if server.UsesPortableAgent() {
			return err
		}
		log.Printf("[%s] Xray restart attempt 2 failed on server %d: %v, trying stream cleanup", logPrefix, serverID, err)
		if nginxMode == remoteNginxModeReuseExisting {
			return fmt.Errorf("xray 重启失败: %v；该服务器正在复用系统 Nginx，RelayDock 已停止恢复流程，不会清理、停止或重启外部 Nginx", err)
		}
	}

	// 第三轮：清理 nginx stream 端口冲突后重试
	clearPayload, _ := json.Marshal(map[string]any{"port": 443, "nginx_mode": nginxMode})
	clearResult, clearErr := h.forwardToRemoteServer(ctx, serverID, http.MethodPost, "/api/child/nginx/clear-stream-port", clearPayload)
	if clearErr == nil {
		var clearResp struct {
			Removed int `json:"removed"`
		}
		json.Unmarshal(clearResult, &clearResp)
		if clearResp.Removed > 0 {
			log.Printf("[%s] Removed %d stream config(s) on server %d, retrying", logPrefix, clearResp.Removed, serverID)
			if err := restartAndVerify(3 * time.Second); err == nil {
				log.Printf("[%s] Xray restarted after stream cleanup on server %d", logPrefix, serverID)
				return nil
			}
		}
	} else {
		log.Printf("[%s] Stream cleanup failed on server %d: %v", logPrefix, serverID, clearErr)
	}

	// 第四轮兜底：先停 nginx 释放端口 → 重启 xray → 再启 nginx
	log.Printf("[%s] All normal attempts failed on server %d, trying nginx stop → xray restart → nginx start", logPrefix, serverID)
	h.forwardToRemoteServer(ctx, serverID, http.MethodPost, "/api/child/services/control", []byte(`{"service":"nginx","action":"stop"}`))
	time.Sleep(1 * time.Second)

	if err := restartAndVerify(3 * time.Second); err != nil {
		// xray 还是起不来，把 nginx 恢复
		h.forwardToRemoteServer(ctx, serverID, http.MethodPost, "/api/child/services/control", []byte(`{"service":"nginx","action":"start"}`))
		log.Printf("[%s] Xray restart failed even after stopping nginx on server %d: %v", logPrefix, serverID, err)
		return fmt.Errorf("xray restart failed after all recovery attempts: %v", err)
	}

	// xray 起来了，恢复 nginx
	h.forwardToRemoteServer(ctx, serverID, http.MethodPost, "/api/child/services/control", []byte(`{"service":"nginx","action":"start"}`))
	log.Printf("[%s] Xray restarted via nginx stop/start fallback on server %d", logPrefix, serverID)
	return nil
}
