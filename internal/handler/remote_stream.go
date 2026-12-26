package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

// ================== SSE 流安装/删除 ==================

func remoteSSEError(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	b, _ := json.Marshal(map[string]string{"type": "error", "message": msg})
	fmt.Fprintf(w, "data: %s\n\n", b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

type remoteSSECompletionTracker struct {
	writer    io.Writer
	mu        sync.Mutex
	pending   string
	completed bool
	failed    bool
}

func (t *remoteSSECompletionTracker) Write(p []byte) (int, error) {
	n, err := t.writer.Write(p)
	if n == 0 {
		return n, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pending += string(p[:n])
	for {
		lineEnd := strings.IndexByte(t.pending, '\n')
		if lineEnd < 0 {
			break
		}
		line := strings.TrimSpace(t.pending[:lineEnd])
		t.pending = t.pending[lineEnd+1:]
		t.observeLine(line)
	}
	return n, err
}

func (t *remoteSSECompletionTracker) observeLine(line string) {
	if !strings.HasPrefix(line, "data:") {
		return
	}
	var event struct {
		Type    string `json:"type"`
		Success *bool  `json:"success"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &event); err != nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(event.Type)) {
	case "error":
		t.failed = true
	case "complete":
		if event.Success != nil && *event.Success {
			t.completed = true
		} else {
			t.failed = true
		}
	}
}

func (t *remoteSSECompletionTracker) succeeded() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if strings.TrimSpace(t.pending) != "" {
		t.observeLine(strings.TrimSpace(t.pending))
		t.pending = ""
	}
	return t.completed && !t.failed
}

func (h *RemoteManageHandler) forwardStreamToRemote(w http.ResponseWriter, r *http.Request, serverID int64, agentPath string) bool {
	return h.forwardStreamToRemoteBody(w, r, serverID, agentPath, nil)
}

func (h *RemoteManageHandler) forwardStreamToRemoteBody(w http.ResponseWriter, r *http.Request, serverID int64, agentPath string, body []byte) bool {
	return h.forwardStreamToRemoteWithinBody(w, r, serverID, agentPath, body, 5*time.Minute)
}

func (h *RemoteManageHandler) forwardStreamToRemoteWithin(w http.ResponseWriter, r *http.Request, serverID int64, agentPath string, timeout time.Duration) bool {
	return h.forwardStreamToRemoteWithinBody(w, r, serverID, agentPath, nil, timeout)
}

func (h *RemoteManageHandler) forwardStreamToRemoteWithinBody(w http.ResponseWriter, r *http.Request, serverID int64, agentPath string, body []byte, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	forwarded := false
	err := h.repo.WithRemoteServerMutationLease(ctx, serverID, func(leasedCtx context.Context) error {
		forwarded = h.forwardStreamToRemoteLeasedBody(w, r.WithContext(leasedCtx), serverID, agentPath, body)
		return nil
	})
	if errors.Is(err, storage.ErrRemoteInstallationActive) {
		remoteWriteError(w, http.StatusConflict, "server installation is active; retry after it completes")
		return false
	} else if err != nil {
		remoteSSEError(w, "unable to acquire server mutation lease: "+err.Error())
		return false
	}
	return forwarded
}

func (h *RemoteManageHandler) forwardStreamToRemoteLeased(w http.ResponseWriter, r *http.Request, serverID int64, agentPath string) bool {
	return h.forwardStreamToRemoteLeasedBody(w, r, serverID, agentPath, nil)
}

func (h *RemoteManageHandler) forwardStreamToRemoteLeasedBody(w http.ResponseWriter, r *http.Request, serverID int64, agentPath string, body []byte) bool {
	server, err := h.repo.GetRemoteServer(r.Context(), serverID)
	if err != nil {
		remoteSSEError(w, "server not found: "+err.Error())
		return false
	}
	if server.Status != "connected" {
		remoteSSEError(w, "server not connected")
		return false
	}

	// WS-first 流式 RPC:agent capabilities.stream=true 时直接走 WS,绕开反向 HTTP 的 IP 漂移痛点。
	// 写 SSE headers 必须在 try 之前 — 数据帧会立刻通过 out 写出,前端 EventSource 看到 headers
	// 才会开始解析事件。
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, _ := w.(http.Flusher)
	tracker := &remoteSSECompletionTracker{writer: w}
	// forwardStreamToRemote 给整个操作设置了 5 分钟上限，包括租约等待、
	// WS 尝试、HTTP 回退和响应读取；这里继续把同一 context 传给传输层。
	if ok, err := h.tryWSRPCStream(r.Context(), serverID, http.MethodPost, agentPath, body, tracker, flusher, 5*time.Minute); ok {
		if err != nil {
			log.Printf("[Remote Manage] WS stream %s for server %s ended with error (no fallback): %v", agentPath, server.Name, err)
		}
		return err == nil && tracker.succeeded()
	}

	// IP 候选清单:v4 优先,v6 兜底。dial 失败才 fallback;一旦 200 OK 且开始读流就不再 fallback
	// (避免双重执行 install / upgrade 这类幂等性差的操作)。
	candidates := buildAgentURLCandidates(server, agentPath)
	if len(candidates) == 0 {
		remoteSSEError(w, "server IP address unknown")
		return false
	}

	var resp *http.Response
	for i, childURL := range candidates {
		log.Printf("[Remote Manage] Forwarding stream %s to server %s (%s)", agentPath, server.Name, childURL)

		var requestBody io.Reader
		if body != nil {
			requestBody = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, childURL, requestBody)
		if err != nil {
			if i+1 < len(candidates) {
				log.Printf("[Remote Manage] stream candidate %s req-build failed (%v), trying next", childURL, err)
				continue
			}
			remoteSSEError(w, "failed to create request: "+err.Error())
			return false
		}
		req.Header.Set("Authorization", "Bearer "+server.Token)
		req.Header.Set("User-Agent", version.AgentUserAgent)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		client := &http.Client{} // SSE 生命周期由请求 context 的硬上限控制。
		r2, err := client.Do(req)
		if err != nil {
			if i+1 < len(candidates) {
				log.Printf("[Remote Manage] stream candidate %s dial failed (%v), trying next", childURL, err)
				continue
			}
			remoteSSEError(w, "agent unreachable: "+err.Error())
			return false
		}
		// 4xx/5xx 也算"这个 candidate 失败",尝试下一个 — agent install/upgrade 类幂等性差,
		// 但 4xx 通常是 token/auth/path 错,fallback 也是同样 4xx,代价 = 1 次多发,可接受
		if r2.StatusCode >= 400 {
			body, _ := io.ReadAll(r2.Body)
			r2.Body.Close()
			if i+1 < len(candidates) {
				log.Printf("[Remote Manage] stream candidate %s returned %d, trying next", childURL, r2.StatusCode)
				continue
			}
			remoteSSEError(w, fmt.Sprintf("agent error %d: %s", r2.StatusCode, string(body)))
			return false
		}
		resp = r2
		break
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)
	if !ok {
		remoteSSEError(w, "streaming not supported")
		return false
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 256*1024), 256*1024)
	for scanner.Scan() {
		line := scanner.Text()
		fmt.Fprintf(tracker, "%s\n", line)
		flusher.Flush()
		select {
		case <-r.Context().Done():
			return false
		default:
		}
	}
	if err := scanner.Err(); err != nil {
		log.Printf("[Remote Manage] HTTP stream %s for server %s ended with error: %v", agentPath, server.Name, err)
		return false
	}
	return tracker.succeeded()
}

func (h *RemoteManageHandler) requireExternalManagedXray(ctx context.Context, w http.ResponseWriter, serverID int64) bool {
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		remoteWriteError(w, http.StatusNotFound, "server not found: "+err.Error())
		return false
	}
	servers, err := h.repo.ListRemoteServers(ctx)
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, "unable to verify server ownership: "+err.Error())
		return false
	}
	for _, candidate := range servers {
		if candidate.ID == serverID && candidate.IsFederated {
			remoteWriteError(w, http.StatusConflict, "共享服务器的 Xray 核心由拥有方控制端管理")
			return false
		}
	}
	if server.XrayMode == "embedded" {
		remoteWriteError(w, http.StatusConflict, "内嵌 Xray 随 Agent 更新，不能调用外置 Xray 安装或卸载程序")
		return false
	}
	return true
}

func (h *RemoteManageHandler) remoteXrayServiceStatus(ctx context.Context, serverID int64) (*ChildServiceStatus, error) {
	result, err := h.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/services/status", nil)
	if err != nil {
		return nil, err
	}
	var status ChildServicesStatusResponse
	if err := json.Unmarshal(result, &status); err != nil {
		return nil, fmt.Errorf("decode Agent service status: %w", err)
	}
	if !status.Success || status.Xray == nil {
		return nil, errors.New("Agent service status omitted Xray state")
	}
	return status.Xray, nil
}

func (h *RemoteManageHandler) waitForXrayInstall(ctx context.Context, serverID int64, targetVersion string) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, statusErr := h.remoteXrayServiceStatus(ctx, serverID)
		ready := statusErr == nil && status.Installed && status.Running
		if ready && (targetVersion == "" || reportedXrayVersionMatches(status.Version, targetVersion)) {
			return nil
		}
		if time.Now().After(deadline) {
			if statusErr != nil {
				return fmt.Errorf("verify installed Xray: %w", statusErr)
			}
			if !status.Installed || !status.Running {
				return fmt.Errorf("Agent reports Xray installed=%v running=%v", status.Installed, status.Running)
			}
			return fmt.Errorf("Agent reports Xray version %q, expected %s", status.Version, targetVersion)
		}
		select {
		case <-time.After(250 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (h *RemoteManageHandler) completeXrayStreamInstall(ctx context.Context, serverID int64, deployDeferredConfig bool) error {
	return h.completeXrayStreamInstallVersion(ctx, serverID, deployDeferredConfig, "")
}

func (h *RemoteManageHandler) completeXrayStreamInstallVersion(ctx context.Context, serverID int64, deployDeferredConfig bool, targetVersion string) error {
	leasedCtx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(ctx, serverID)
	if err != nil {
		return err
	}
	defer release()

	if err := h.waitForXrayInstall(leasedCtx, serverID, targetVersion); err != nil {
		return err
	}

	server, err := h.repo.GetRemoteServer(leasedCtx, serverID)
	if err != nil {
		return err
	}
	if !deployDeferredConfig {
		return nil
	}
	if !server.StealSelf {
		return h.repo.SetRemoteServerXrayBootstrapPending(leasedCtx, serverID, false)
	}
	deployer := h.DeployStealSelfConfig
	if h.stealSelfDeployer != nil {
		deployer = h.stealSelfDeployer
	}
	if err := deployer(leasedCtx, serverID); err != nil {
		return fmt.Errorf("deploy deferred Xray configuration: %w", err)
	}
	if err := h.repo.SetRemoteServerXrayBootstrapPending(leasedCtx, serverID, false); err != nil {
		return fmt.Errorf("clear deferred Xray configuration state: %w", err)
	}
	return nil
}

func (h *RemoteManageHandler) HandleXrayInstallStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	if err != nil {
		remoteSSEError(w, "invalid server_id")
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
	operationCtx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrRemoteInstallationActive) {
			remoteWriteError(w, http.StatusConflict, "server installation is active; retry after it completes")
		} else {
			remoteSSEError(w, "unable to serialize Xray installation: "+err.Error())
		}
		return
	}
	defer release()
	r = r.WithContext(operationCtx)
	previousStatus, err := h.remoteXrayServiceStatus(r.Context(), id)
	if err != nil {
		remoteSSEError(w, "unable to inspect Xray before installation: "+err.Error())
		return
	}
	firstInstall := !previousStatus.Installed
	bootstrapPending, err := h.repo.RemoteServerXrayBootstrapPending(r.Context(), id)
	if err != nil {
		remoteSSEError(w, "unable to inspect deferred Xray configuration state: "+err.Error())
		return
	}
	bootstrapCompletion := firstInstall || bootstrapPending
	streamSucceeded := h.forwardStreamToRemoteBody(w, r, id, "/api/child/xray/install-stream", installBody)

	// 安装完成后自动扫描更新 xray 状态
	go h.refreshXrayStatus(id)
	if !streamSucceeded {
		return
	}
	postCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 90*time.Second)
	defer cancel()
	if err := h.completeXrayStreamInstallVersion(postCtx, id, bootstrapCompletion, targetVersion); err != nil {
		remoteSSEError(w, "Xray installed, but post-install verification failed: "+err.Error())
		return
	}
	if bootstrapCompletion && h.certHandler != nil {
		go h.certHandler.DeployAutoDeployCertificates(id)
	}
}

func (h *RemoteManageHandler) HandleXrayRemoveStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	if err != nil {
		remoteSSEError(w, "invalid server_id")
		return
	}
	if !h.requireExternalManagedXray(r.Context(), w, id) {
		return
	}
	h.forwardStreamToRemote(w, r, id, "/api/child/xray/remove-stream")

	// 卸载完成后更新 xray 状态
	go h.refreshXrayStatus(id)
}

func (h *RemoteManageHandler) refreshXrayStatus(serverID int64) {
	time.Sleep(2 * time.Second)
	h.refreshXrayStatusNow(serverID)
}

func (h *RemoteManageHandler) refreshXrayStatusNow(serverID int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	leasedCtx, release, err := h.repo.AcquireRemoteServerMutationLease(ctx, serverID)
	if err != nil {
		if !errors.Is(err, storage.ErrRemoteInstallationActive) {
			log.Printf("[Remote Manage] refreshXrayStatus lease failed for server %d: %v", serverID, err)
		}
		return
	}
	defer release()
	ctx = leasedCtx

	result, err := h.forwardToRemoteServer(ctx, serverID, "GET", "/api/child/services/status", nil)
	if err != nil {
		log.Printf("[Remote Manage] refreshXrayStatus failed for server %d: %v", serverID, err)
		return
	}

	var status struct {
		Xray *struct {
			Running bool   `json:"running"`
			Version string `json:"version"`
		} `json:"xray"`
	}
	if err := json.Unmarshal(result, &status); err != nil || status.Xray == nil {
		return
	}

	version := ""
	if status.Xray.Version != "" {
		version = status.Xray.Version
	}
	prev, err := h.repo.UpdateRemoteServerXrayStatus(ctx, serverID, status.Xray.Running, version)
	if err != nil {
		log.Printf("[Remote Manage] refreshXrayStatus: failed to update DB for server %d: %v", serverID, err)
	} else {
		log.Printf("[Remote Manage] refreshXrayStatus: server %d xray_running=%v", serverID, status.Xray.Running)
		if prev != status.Xray.Running {
			if server, gErr := h.repo.GetRemoteServer(ctx, serverID); gErr == nil && server != nil {
				SendXrayStatusChangeNotification(ctx, server.Name, server.IPAddress, status.Xray.Running)
			}
		}
	}
}

func (h *RemoteManageHandler) HandleNginxInstallStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	if err != nil {
		remoteSSEError(w, "invalid server_id")
		return
	}

	server, ok := h.requireManagedRemoteNginxSSE(r.Context(), w, id)
	if !ok {
		return
	}

	agentPath := "/api/child/nginx/install-stream"
	if server.Domain != "" {
		agentPath += "?domain=" + server.Domain
	}
	h.forwardStreamToRemote(w, r, id, agentPath)

	// 流完成后触发自动部署证书
	if h.certHandler != nil {
		go h.certHandler.DeployAutoDeployCertificates(id)
	}
}

func (h *RemoteManageHandler) HandleNginxRemoveStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	if err != nil {
		remoteSSEError(w, "invalid server_id")
		return
	}
	if _, ok := h.requireManagedRemoteNginxSSE(r.Context(), w, id); !ok {
		return
	}
	h.forwardStreamToRemote(w, r, id, "/api/child/nginx/remove-stream")
}

func (h *RemoteManageHandler) HandleAgentUpgradeStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	if err != nil {
		remoteSSEError(w, "invalid server_id")
		return
	}
	h.forwardUpgradeStream(w, r, id)
}

// forwardUpgradeStream 是升级专用版本的 SSE 转发,在 forwardStreamToRemote 基础上加了:
//  1. 主控侧 5min 硬超时 — 老 agent 的 sseStreamCmd 会卡死,通用 forward 无 timeout 浏览器会一直转
//  2. 升级成功检测 — 用 system-info.agent_version 前后对比;无 agent_version 字段的老 agent 退化为
//     "ping 是否变化"(老 binary 没重启 → 旧 PID 还在响应原 conn;若新 binary 起来 → 短暂 502 然后恢复)
//  3. 失败时往 SSE 末尾追一条 {type:"result", success:false, hint:"..."} — 前端可据此提示
//     用户哪几台需要手工 ssh 上去跑 upgrade-agent.sh
func (h *RemoteManageHandler) forwardUpgradeStream(w http.ResponseWriter, r *http.Request, serverID int64) {
	err := h.repo.WithRemoteServerMutationLease(r.Context(), serverID, func(leasedCtx context.Context) error {
		h.forwardUpgradeStreamLeased(w, r.WithContext(leasedCtx), serverID)
		return nil
	})
	if errors.Is(err, storage.ErrRemoteInstallationActive) {
		remoteSSEError(w, "server installation is active; retry after it completes")
	} else if err != nil {
		remoteSSEError(w, "unable to acquire server mutation lease: "+err.Error())
	}
}

func (h *RemoteManageHandler) forwardUpgradeStreamLeased(w http.ResponseWriter, r *http.Request, serverID int64) {
	const upgradeTimeout = 5 * time.Minute

	server, err := h.repo.GetRemoteServer(r.Context(), serverID)
	if err != nil {
		remoteSSEError(w, "server not found: "+err.Error())
		return
	}
	if server.Status != "connected" {
		remoteSSEError(w, "server not connected")
		return
	}

	// 进入升级流程前先 mark — 升级期间 agent 必然要退出 + 重连一次,WS cleanup 和 handleAuth
	// 会跳过上下线通知,防止批量升级一台一对 → Telegram 风控爆。
	// 窗口 2min 兜底:GitHub CDN 慢 + agent 重启 + WS 重连,正常 <30s,留够冗余。
	MarkServerUpgrading(serverID, 2*time.Minute)

	// 拿升级前的 agent_version 和当前 WS 连接实例作对比基线
	var preConn *RemoteWSConnection
	if h.wsHandler != nil {
		if conn, ok := h.wsHandler.GetConnectionByServerID(serverID); ok {
			preConn = conn
		}
	}
	preVersion := h.probeAgentVersion(r.Context(), serverID)

	// WS-first:capabilities.stream=true 时走 WS,数据帧用 io.MultiWriter fork 一份给
	// markerWriter,继续扫 "Binary replaced" 关键字,verify 路径完全跟 HTTP 一致。
	// 升级末期 agent 必然重启 → WS 断 → CallAgentStream 返回 stream interrupted 错误,
	// 但 markerWriter 已经看到 Binary replaced(那是脚本最后一步,先于重启输出),正常进 verify。
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	if flusher, ok := w.(http.Flusher); ok {
		mw := &markerWriter{marker: []byte("Binary replaced")}
		out := io.MultiWriter(w, mw)
		ctx, cancel := context.WithTimeout(r.Context(), upgradeTimeout)
		wsOk, wsErr := h.tryWSRPCStream(ctx, serverID, http.MethodPost, "/api/child/agent/upgrade-stream", nil, out, flusher, upgradeTimeout)
		deadlineExceeded := errors.Is(ctx.Err(), context.DeadlineExceeded)
		cancel()
		if wsOk {
			// 已走 WS 路径,直接 verify(agent 重启导致 wsErr 非 nil 是预期内的,不阻塞 verify)
			sawBinaryReplaced := mw.matched
			timeoutHit := deadlineExceeded || (wsErr != nil && (errors.Is(wsErr, context.DeadlineExceeded) ||
				strings.Contains(wsErr.Error(), "timed out") || strings.Contains(wsErr.Error(), "timeout")))
			h.upgradeVerify(w, flusher, server.Name, serverID, preVersion, preConn, sawBinaryReplaced, timeoutHit)
			return
		}
		// WS 不可用,继续走下面老 HTTP 路径(headers 已经写过,无副作用)
	}

	if server.UsesPortableAgent() || server.XrayMode == storage.XrayModeProbe {
		remoteSSEError(w, "当前便携版/探针 Agent 版本暂不支持在线自升级，请先在「接入凭据」执行最新安装命令升级一次；升级后将支持在线与自动升级。")
		return
	}

	// v4-first → v6-fallback 候选清单
	candidates := buildAgentURLCandidates(server, "/api/child/agent/upgrade-stream")
	if len(candidates) == 0 {
		remoteSSEError(w, "server IP address unknown")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), upgradeTimeout)
	defer cancel()

	var resp *http.Response
	for i, childURL := range candidates {
		log.Printf("[Remote Manage] Forwarding upgrade stream to server %s (%s) preVersion=%q", server.Name, childURL, preVersion)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, childURL, nil)
		if err != nil {
			if i+1 < len(candidates) {
				log.Printf("[Remote Manage] upgrade-stream %s req-build failed (%v), trying next", childURL, err)
				continue
			}
			remoteSSEError(w, "failed to create request: "+err.Error())
			return
		}
		req.Header.Set("Authorization", "Bearer "+server.Token)
		req.Header.Set("User-Agent", version.AgentUserAgent)

		streamClient := &http.Client{
			Transport: &http.Transport{
				ResponseHeaderTimeout: 30 * time.Second,
			},
		}
		r2, err := streamClient.Do(req)
		if err != nil {
			if i+1 < len(candidates) {
				log.Printf("[Remote Manage] upgrade-stream %s dial failed (%v), trying next", childURL, err)
				continue
			}
			remoteSSEError(w, "agent unreachable: "+err.Error())
			return
		}
		if r2.StatusCode >= 400 {
			body, _ := io.ReadAll(r2.Body)
			r2.Body.Close()
			if i+1 < len(candidates) {
				log.Printf("[Remote Manage] upgrade-stream %s returned %d, trying next", childURL, r2.StatusCode)
				continue
			}
			remoteSSEError(w, fmt.Sprintf("agent error %d: %s", r2.StatusCode, string(body)))
			return
		}
		resp = r2
		break
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, ok := w.(http.Flusher)
	if !ok {
		remoteSSEError(w, "streaming not supported")
		return
	}

	// 透传 SSE,同时记录是否看到 "Binary replaced" 标记 — 那是 agent 脚本里最后一条 echo,
	// 看到代表脚本跑到了最后一步;没看到代表脚本中途卡死或失败。
	sawBinaryReplaced := false
	timeoutHit := false
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 256*1024), 256*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "Binary replaced") {
			sawBinaryReplaced = true
		}
		fmt.Fprintf(w, "%s\n", line)
		flusher.Flush()
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				timeoutHit = true
			}
			goto verify
		default:
		}
	}
	if ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		timeoutHit = true
	}

verify:
	h.upgradeVerify(w, flusher, server.Name, serverID, preVersion, preConn, sawBinaryReplaced, timeoutHit)
}

// upgradeVerify 抽出来供 WS 路径和 HTTP 路径共用:
//   - 当 sawBinaryReplaced=true 时轮询等待新 Agent 进程完成重启与 WS 重连(最多 35s,兼容旧版 os.Exit+RestartSec=5s 与新版 syscall.Exec <1s),
//     并跳过升级前残留的旧 preConn 实例,防止将尚未断开的旧 WS 缓存版本号误判为“版本号未变”。
func (h *RemoteManageHandler) upgradeVerify(w io.Writer, flusher http.Flusher, serverName string, serverID int64, preVersion string, preConn *RemoteWSConnection, sawBinaryReplaced, timeoutHit bool) {
	h.upgradeVerifyWithTimings(w, flusher, serverName, serverID, preVersion, preConn, sawBinaryReplaced, timeoutHit, 2*time.Second, time.Second, 35*time.Second)
}

func (h *RemoteManageHandler) upgradeVerifyWithTimings(w io.Writer, flusher http.Flusher, serverName string, serverID int64, preVersion string, preConn *RemoteWSConnection, sawBinaryReplaced, timeoutHit bool, initialWait, pollInterval, maxWait time.Duration) {
	postVersion := ""
	if sawBinaryReplaced && !timeoutHit {
		fmt.Fprint(w, ": keepalive\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		if initialWait > 0 {
			time.Sleep(initialWait)
		}
		deadline := time.Now().Add(maxWait - initialWait)
		tick := 0
		for {
			if h.wsHandler != nil {
				if conn, ok := h.wsHandler.GetConnectionByServerID(serverID); ok && conn != preConn && conn.AgentVersion != "" {
					postVersion = conn.AgentVersion
					if preVersion == "" || postVersion != preVersion {
						break
					}
				}
			} else {
				postVersion = h.probeAgentVersionHTTP(context.Background(), serverID)
				if postVersion != "" && (preVersion == "" || postVersion != preVersion) {
					break
				}
			}
			if time.Now().After(deadline) {
				break
			}
			tick++
			if tick%2 == 0 {
				fmt.Fprint(w, ": keepalive\n\n")
				if flusher != nil {
					flusher.Flush()
				}
			}
			time.Sleep(pollInterval)
		}
		if postVersion == "" {
			postVersion = h.probeAgentVersion(context.Background(), serverID)
		}
	} else {
		if initialWait > 0 {
			time.Sleep(initialWait)
		}
		postVersion = h.probeAgentVersion(context.Background(), serverID)
	}

	result := upgradeResult(preVersion, postVersion, sawBinaryReplaced, timeoutHit)
	resultJSON, _ := json.Marshal(result)
	fmt.Fprintf(w, "data: %s\n\n", resultJSON)
	if flusher != nil {
		flusher.Flush()
	}
	log.Printf("[Remote Manage] Upgrade verification for %s: pre=%q post=%q sawReplaced=%v timeout=%v → %+v",
		serverName, preVersion, postVersion, sawBinaryReplaced, timeoutHit, result)
}

// markerWriter 实现 io.Writer 但**不保存原文**,只跟踪给定 marker 字串是否出现过。
// 配合 io.MultiWriter 给 WS 路径用 — 让 master 既能透传字节给前端,又能扫到升级脚本的
// 最后一条 echo "Binary replaced",维持跟 HTTP 路径一致的 verify 判断口径。
//
// 跨写入边界的处理:保留上一次写入的最后 len(marker)-1 字节,与本次拼接后再扫,
// 避免单次 buf 切到 "Binary replac" + "ed" 时漏报。
type markerWriter struct {
	marker  []byte
	matched bool
	tail    []byte // 上次留下来的尾巴(长度 ≤ len(marker)-1)
}

func (m *markerWriter) Write(p []byte) (int, error) {
	if m.matched {
		return len(p), nil
	}
	combined := append(m.tail, p...)
	if bytes.Contains(combined, m.marker) {
		m.matched = true
		m.tail = nil
		return len(p), nil
	}
	overlap := len(m.marker) - 1
	if len(combined) > overlap {
		m.tail = append(m.tail[:0], combined[len(combined)-overlap:]...)
	} else {
		m.tail = combined
	}
	return len(p), nil
}

// probeAgentVersion GET 一次 system-info 取 agent_version,失败返回空字符串。
// 5s 超时 — 我们只想瞄一眼,不希望卡这条主流程。
func (h *RemoteManageHandler) probeAgentVersion(parent context.Context, serverID int64) string {
	// WS-first:auth 上报的版本优先(端口隐身后反向 HTTP 不可达)。
	// 升级后 agent 重连会带新版本覆盖 wsConn.AgentVersion,所以升级后再 probe 仍准。
	if h.wsHandler != nil {
		if conn, ok := h.wsHandler.GetConnectionByServerID(serverID); ok && conn.AgentVersion != "" {
			return conn.AgentVersion
		}
	}
	return h.probeAgentVersionHTTP(parent, serverID)
}

func (h *RemoteManageHandler) probeAgentVersionHTTP(parent context.Context, serverID int64) string {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	body, err := h.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/system/info", nil)
	if err != nil {
		return ""
	}
	var info struct {
		AgentVersion string `json:"agent_version"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return ""
	}
	return strings.TrimSpace(info.AgentVersion)
}

// upgradeResult 推导升级最终结果,根据前后版本号 + 脚本输出标记综合判断。
// 用于追加到 SSE 末尾告诉前端是否真的升级成功了 — 这是因为 agent 自身 SSE 在卡死/部分失败场景
// 不能保证有 type=complete/error 事件,主控这边再兜一道。
func upgradeResult(preVersion, postVersion string, sawBinaryReplaced, timeoutHit bool) map[string]any {
	r := map[string]any{
		"type":         "result",
		"pre_version":  preVersion,
		"post_version": postVersion,
	}

	switch {
	case postVersion != "" && preVersion != "" && isUpgradeAvailable(preVersion, postVersion):
		r["success"] = true
		r["message"] = fmt.Sprintf("升级成功:v%s → v%s", preVersion, postVersion)
	case postVersion != "" && preVersion == "" && sawBinaryReplaced:
		// 旧 agent 没上报版本,但脚本完整跑完且现在能查到版本号 → 大概率成功
		r["success"] = true
		r["message"] = fmt.Sprintf("升级成功:agent v%s(旧版本无法识别,以脚本完成 + 当前可查为准)", postVersion)
	case timeoutHit:
		r["success"] = false
		r["message"] = "升级超时，请检查 Agent 到 GitHub 和代理的连接。旧版 Agent 可能需要手动升级一次。"
		r["hint"] = "old_agent_stuck"
	case !sawBinaryReplaced:
		r["success"] = false
		r["message"] = "未完成安装，请查看升级日志中的下载、验签或写入错误。"
		r["hint"] = "script_aborted"
	case preVersion != "" && postVersion == preVersion:
		r["success"] = false
		r["message"] = fmt.Sprintf("升级失败:版本号未变(v%s)。可能 agent 进程没真正重启,或 sseStreamCmd 卡死。请手工 ssh 跑 upgrade-agent.sh", preVersion)
		r["hint"] = "no_restart"
	case preVersion == "" && postVersion == "":
		r["success"] = false
		r["message"] = "升级状态未知:agent 老版本不上报 version,无法自动确认。建议手工 ssh 检查 /usr/local/bin/relaydock-agent 时间戳"
		r["hint"] = "unknown_old_agent"
	default:
		r["success"] = false
		r["hint"] = "version_unconfirmed"
		r["message"] = "未确认 Agent 已运行更新版本，请检查重连状态和当前版本。"
	}
	return r
}

func (h *RemoteManageHandler) HandleAgentUninstallStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	remoteWriteError(w, http.StatusGone, "旧 Agent 卸载入口已停用；请在服务管理中使用“卸载 Agent 并删除服务器”")
}
