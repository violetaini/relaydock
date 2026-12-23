package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

// agentAutoUpdateWake 唤醒自动更新检查(带缓冲、合并重复通知)。
// 新节点首次连接时由 WS auth 路径触发,避免新装的旧版 Agent 要等
// 下一轮 15 分钟周期检查才升级。
var agentAutoUpdateWake = make(chan struct{}, 1)

// NotifyAgentFirstConnected 请求尽快执行一轮 Agent 自动更新检查。
// 非阻塞:已有待处理唤醒时直接合并。
func NotifyAgentFirstConnected() {
	select {
	case agentAutoUpdateWake <- struct{}{}:
	default:
	}
}

// StartAgentAutoUpdater 启动 Agent 后台自动平滑升级检查任务。
// 对标记了 auto_update_agent=true 的已连接服务器，周期性检查 GitHub Release，
// 当检测到新版本时在后台自动执行升级。
func StartAgentAutoUpdater(ctx context.Context, vh *AgentVersionHandler, rm *RemoteManageHandler, repo *storage.TrafficRepository) {
	if vh == nil || rm == nil || repo == nil {
		return
	}

	// 启动后先等待 2 分钟，让主控与各 Agent 完成握手建立稳定连接
	initialTimer := time.NewTimer(2 * time.Minute)
	defer initialTimer.Stop()

	runCheck := func() {
		latest, latestErr := vh.fetchLatest(ctx)
		if latest == "" || latestErr != "" {
			return
		}

		servers, err := repo.ListRemoteServers(ctx)
		if err != nil {
			return
		}

		for _, s := range servers {
			// 仅针对开启了自动更新、状态为 connected、且非联邦分享的受管服务器
			if !s.AutoUpdateAgent || s.Status != storage.RemoteServerStatusConnected || s.IsFederated {
				continue
			}
			if s.UsesPortableAgent() || s.XrayMode == storage.XrayModeProbe {
				if rm.wsHandler == nil {
					continue
				}
				conn, ok := rm.wsHandler.GetConnectionByServerID(s.ID)
				if !ok || !conn.Capabilities.Stream || !conn.Capabilities.AgentSelfUpgrade {
					continue
				}
			}

			current, _ := vh.fetchAgentCurrent(ctx, s.ID)
			if isUpgradeAvailable(current, latest) {
				log.Printf("[Agent Auto-Update] Server %d (%s) has newer agent available (current: %q, latest: %q); starting auto-update", s.ID, s.Name, current, latest)

				// 构造升级请求并执行
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("/api/admin/remote/agent/upgrade-stream?server_id=%d", s.ID), nil)
				rec := httptest.NewRecorder()
				rm.forwardUpgradeStream(rec, req, s.ID)

				if !agentUpgradeConfirmed(rec) {
					log.Printf("[Agent Auto-Update] Server %d (%s) upgrade not confirmed (HTTP %d)", s.ID, s.Name, rec.Code)
					continue
				}
				log.Printf("[Agent Auto-Update] Server %d (%s) verified upgrade", s.ID, s.Name)
			}
		}
	}

	select {
	case <-ctx.Done():
		return
	case <-initialTimer.C:
		runCheck()
	case <-agentAutoUpdateWake:
		runCheck()
	}

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runCheck()
		case <-agentAutoUpdateWake:
			runCheck()
		}
	}
}

// The Agent's complete event precedes restart. Only the panel's final result
// can confirm that the server came back with a new version.
func agentUpgradeConfirmed(rec *httptest.ResponseRecorder) bool {
	if rec.Code != http.StatusOK {
		return false
	}
	body := bytes.TrimSpace(rec.Body.Bytes())
	line := body[bytes.LastIndexByte(body, '\n')+1:]
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	var result struct {
		Type        string
		Success     bool
		PostVersion string `json:"post_version"`
	}
	return ok && json.Unmarshal(data, &result) == nil && result.Type == "result" && result.Success && result.PostVersion != ""
}
