package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// 代理对远程服务器的服务状态请求
func (h *RemoteManageHandler) HandleServicesStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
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

	result, err := h.forwardToRemoteServer(r.Context(), id, "GET", "/api/child/services/status", nil)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 将服务控制请求代理到远程服务器
func (h *RemoteManageHandler) HandleServiceControl(w http.ResponseWriter, r *http.Request) {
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

	body, err := io.ReadAll(r.Body)
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "failed to read body")
		return
	}

	// xray 启动/重启时使用带恢复的逻辑
	var req struct {
		Service string `json:"service"`
		Action  string `json:"action"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		remoteWriteError(w, http.StatusBadRequest, "invalid service control request")
		return
	}
	server, err := h.repo.GetRemoteServer(r.Context(), id)
	if err != nil {
		remoteWriteError(w, http.StatusNotFound, "server not found")
		return
	}
	nginxMode := normalizedRemoteNginxMode(server)
	if req.Service == "nginx" && nginxMode == remoteNginxModeReuseExisting {
		remoteWriteError(w, http.StatusConflict, "该服务器正在复用系统已有 Nginx；RelayDock 不会启动、停止或重启外部 Nginx")
		return
	}
	body, _ = json.Marshal(map[string]string{"service": req.Service, "action": req.Action, "nginx_mode": nginxMode})
	if req.Service == "xray" && (req.Action == "start" || req.Action == "restart") {
		// 使用独立 context，避免同机 tunnel 模式下请求断开导致 context canceled
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := h.restartXrayWithRecovery(ctx, id, "ServiceControl"); err != nil {
			remoteWriteForwardError(w, err)
			return
		}
		remoteWriteJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": fmt.Sprintf("Service xray %sed successfully", req.Action),
		})
		return
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, "POST", "/api/child/services/control", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 代理 xray 安装请求到远程服务器
func (h *RemoteManageHandler) HandleXrayInstall(w http.ResponseWriter, r *http.Request) {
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
	if !h.requireExternalManagedXray(r.Context(), w, id) {
		return
	}
	installBody, targetVersion, errorStatus, err := h.prepareXrayInstallPayload(r.Context(), id, r)
	if err != nil {
		remoteWriteError(w, errorStatus, err.Error())
		return
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, "POST", "/api/child/xray/install", installBody)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}
	if targetVersion != "" {
		verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
		defer cancel()
		if err := h.waitForXrayInstall(verifyCtx, id, targetVersion); err != nil {
			remoteWriteError(w, http.StatusConflict, "Xray installed, but version verification failed: "+err.Error())
			return
		}
	}

	// install 完成后异步自动触发"下发配置"动作 — 等价于用户手动点 UI 上的下发配置按钮。
	// 走同一份 DeployStealSelfConfig:按 server.StealMode dispatch 到 fallback / tunnel / default
	// 模板,与内置 xray 完全一致。否则装完 agent 跑的是"只有 api 入站"的默认配置,业务不通,
	// 用户必须手动再点一次"下发配置"才能用 — 这一步是冗余的。
	//
	// install 后 agent xray 启动 + RPC 就绪有几秒延迟,先等再 deploy。
	// 失败只 log,不影响 install 响应 — 用户仍可手动点"下发配置"重试。
	go func() {
		deployCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		select {
		case <-time.After(3 * time.Second):
		case <-deployCtx.Done():
			return
		}
		if err := withRemoteInstallationSafeMutation(deployCtx, h.repo, id, "Post-Xray-install deploy", func(actionCtx context.Context) error {
			return h.DeployStealSelfConfig(actionCtx, id)
		}); err != nil {
			log.Printf("[Remote Manage] Post-install auto-deploy failed for server %d: %v (user can retry via UI 下发配置)", id, err)
			return
		}
		log.Printf("[Remote Manage] Post-install auto-deploy succeeded for server %d", id)
	}()

	// 成功安装 xray 后触发自动部署证书
	if h.certHandler != nil {
		go h.certHandler.DeployAutoDeployCertificates(id)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 代理对远程服务器的 xray 删除请求
func (h *RemoteManageHandler) HandleXrayRemove(w http.ResponseWriter, r *http.Request) {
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
	if !h.requireExternalManagedXray(r.Context(), w, id) {
		return
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, "POST", "/api/child/xray/remove", nil)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 将 xray 配置请求代理到远程服务器
func (h *RemoteManageHandler) HandleXrayConfig(w http.ResponseWriter, r *http.Request) {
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
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		body, err = io.ReadAll(r.Body)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to read body")
			return
		}
		var request map[string]interface{}
		if err := json.Unmarshal(body, &request); err != nil {
			remoteWriteError(w, http.StatusBadRequest, "invalid Xray config request")
			return
		}
		configJSON := strings.TrimSpace(wireGuardStringValue(request["config"]))
		canonical, canonicalErr := h.canonicalizeDatabaseInbounds(r.Context(), id, configJSON)
		if canonicalErr != nil {
			remoteWriteError(w, http.StatusConflict, "无法校验数据库入站配置: "+canonicalErr.Error())
			return
		}
		requestedInbounds, _ := xrayConfigInbounds(configJSON)
		canonicalInbounds, _ := xrayConfigInbounds(canonical)
		requestedJSON, _ := json.Marshal(requestedInbounds)
		canonicalJSON, _ := json.Marshal(canonicalInbounds)
		if string(requestedJSON) != string(canonicalJSON) {
			remoteWriteError(w, http.StatusConflict, "代理入站由节点管理维护；原始 Xray 配置只能修改出站、路由和其他非入站设置")
			return
		}
		request["config"] = canonical
		body, err = json.Marshal(request)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to normalize Xray config request")
			return
		}
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, r.Method, "/api/child/xray/config", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// HandleXrayTestConfig 把前端的 xray 配置预检请求转发到 agent。
// 前端在 dialog 点"保存"前先调一次本接口,失败则不下发,直接 toast 错误内容。
// agent 端不论 embedded/external 都会用 xray-core 库或 xray cli 验证 (见 ManageHandler.HandleXrayTestConfig)。
func (h *RemoteManageHandler) HandleXrayTestConfig(w http.ResponseWriter, r *http.Request) {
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
	body, err := io.ReadAll(r.Body)
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "failed to read body")
		return
	}
	result, err := h.forwardToRemoteServer(r.Context(), id, http.MethodPost, "/api/child/xray/test-config", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 代理 nginx 安装请求到远程服务器
func (h *RemoteManageHandler) HandleNginxInstall(w http.ResponseWriter, r *http.Request) {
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

	server, ok := h.requireManagedRemoteNginx(r.Context(), w, id)
	if !ok {
		return
	}

	var body []byte
	if server.Domain != "" {
		body, _ = json.Marshal(map[string]string{"domain": server.Domain})
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, "POST", "/api/child/nginx/install", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	// nginx 安装成功后触发自动部署证书
	if h.certHandler != nil {
		go h.certHandler.DeployAutoDeployCertificates(id)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 代理 nginx 删除对远程服务器的请求
func (h *RemoteManageHandler) HandleNginxRemove(w http.ResponseWriter, r *http.Request) {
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
	if _, ok := h.requireManagedRemoteNginx(r.Context(), w, id); !ok {
		return
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, "POST", "/api/child/nginx/remove", nil)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}
