package handler

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/securechan"
	"github.com/violetaini/relaydock/internal/storage"
)

const (
	probeSwitchMessage = "probe_switch_v1"
	probeSwitchTTL     = 12 * time.Minute
)

//go:embed probe_switch.sh
var probeSwitchBody string

func probeSwitchTicket(r *http.Request) (string, bool) {
	ticket, ok := remoteBearerToken(r.Header.Get("Authorization"))
	if !ok || len(ticket) != 64 {
		return "", false
	}
	_, err := hex.DecodeString(ticket)
	return ticket, err == nil
}

// HandleProbeSwitch is exposed only to the installation founder.
func (h *XrayServerHandler) HandleProbeSwitch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		id, _ := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
		if id <= 0 {
			writeJSONError(w, http.StatusBadRequest, "无效的服务器 ID")
			return
		}
		job, err := h.repo.GetRemoteProbeSwitch(r.Context(), id)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "无法读取切换状态")
			return
		}
		status := "idle"
		if job != nil {
			switch {
			case job.Result != "":
				status = job.Result
			case job.Active():
				status = "switching"
			default:
				status = "timeout"
			}
		}
		supported, reason := h.probeSwitchSupport(r.Context(), r, id)
		writeJSON(w, http.StatusOK, map[string]any{
			"success":   true,
			"status":    status,
			"supported": supported,
			"reason":    reason,
		})
	case http.MethodPost:
		h.beginProbeSwitch(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *XrayServerHandler) probeSwitchSupport(ctx context.Context, r *http.Request, id int64) (bool, string) {
	server, err := h.repo.GetRemoteServer(ctx, id)
	if err != nil {
		return false, "服务器不存在"
	}
	_, fedErr := h.repo.GetFederatedServer(ctx, id)
	if !errors.Is(fedErr, storage.ErrFederatedServerNotFound) {
		return false, "联邦节点不支持模式切换"
	}
	if server.XrayMode != "embedded" && server.XrayMode != storage.XrayModeProbe {
		return false, "接管模式已下线，仅 Agent 全托管与纯探针节点支持互切"
	}
	if server.ConnectionMode != storage.ConnectionModeWebSocket {
		return false, "仅标准 WebSocket 接入节点支持切换（当前：" + server.ConnectionMode + "）"
	}
	if server.StealSelf || server.Use443 {
		return false, "已启用防探测复用或 443 共用端口的节点暂不支持切换"
	}
	if server.XrayMode == storage.XrayModeProbe {
		if _, err := configuredPanelSourceIPs(); err != nil {
			return false, "切换到全托管前需在主控配置出口 IP"
		}
	}
	if h.masterPublicKeyBase64() == "" {
		return false, "主控未配置加密公钥，暂不支持签名切换"
	}
	if masterURL, _, urlErr := h.effectiveRemoteInstallMasterURL(ctx, r); urlErr != nil || !strings.HasPrefix(masterURL, "https://") {
		return false, "主控需使用 HTTPS 地址才支持切换"
	}
	if h.wsHandler == nil {
		return false, "Agent WebSocket 服务未就绪"
	}
	peer, online := h.wsHandler.GetConnectionByServerID(id)
	if !online {
		return false, "Agent 当前离线，请等待 WebSocket 重连"
	}
	if !peer.Encrypted {
		return false, "Agent 未启用加密 WebSocket（请检查节点 config.yaml 中的 master_public_key 或重新安装 Agent）"
	}
	if peer.xrayMode != server.XrayMode {
		return false, "Agent 运行模式与面板记录不一致，请刷新节点状态后重试"
	}
	if !peer.Capabilities.ProbeSwitch {
		return false, probeSwitchDetailReason(peer.probeSwitchDetail, peer.AgentVersion)
	}
	return true, ""
}

func probeSwitchDetailReason(detail, agentVersion string) string {
	if unit, ok := strings.CutPrefix(detail, "service_unit_mismatch:"); ok {
		return "当前服务单元为 " + unit + "（仅支持标准 relaydock-agent / relaydock-probe 服务）"
	}
	switch detail {
	case "not_root":
		return "Agent 未以 root 权限运行，无法切换系统服务"
	case "master_public_key_missing":
		return "节点 config.yaml 缺少 master_public_key，无法校验签名脚本"
	case "master_url_not_https":
		return "节点 config.yaml 中的 master_url 不是 HTTPS 地址"
	case "unsupported_xray_mode":
		return "Agent 当前运行模式不支持切换"
	case "connection_mode_not_websocket":
		return "节点 config.yaml 中的 connection_mode 需设为 websocket"
	case "config_path_mismatch":
		return "Agent 配置文件路径非标准路径（/etc/relaydock-agent/config.yaml 或 /opt/relaydock-probe/config.yaml）"
	case "systemd_not_running", "systemd_unit_unknown", "systemd_unit_mismatch":
		return "仅 Linux systemd 标准服务部署支持自动切换"
	case "missing_systemd_run", "missing_bash":
		return "目标主机缺少 systemd-run 或 bash，无法执行切换脚本"
	case "unsupported_platform":
		return "当前主机系统不支持自动切换"
	default:
		if trimmed := strings.TrimSpace(agentVersion); trimmed == "" || compareSemver(trimmed, "0.4.24") < 0 {
			return "请先将 Agent 升级到支持模式切换的最新版本并重连"
		}
		return "Agent 未上报切换支持（请升级 Agent 并确认通过标准 HTTPS WebSocket + systemd 运行）"
	}
}

func (h *XrayServerHandler) beginProbeSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   int64  `json:"id"`
		Mode string `json:"mode"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID <= 0 || (req.Mode != storage.XrayModeProbe && req.Mode != "embedded") {
		writeJSONError(w, http.StatusBadRequest, "无效的探针模式")
		return
	}
	ctx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(r.Context(), req.ID)
	if err != nil {
		writeJSONError(w, http.StatusConflict, "服务器当前有管理操作执行中")
		return
	}
	defer release()
	server, err := h.repo.GetRemoteServer(ctx, req.ID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "服务器不存在")
		return
	}
	if server.XrayMode == req.Mode {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "status": "success"})
		return
	}
	_, fedErr := h.repo.GetFederatedServer(ctx, req.ID)
	if !errors.Is(fedErr, storage.ErrFederatedServerNotFound) ||
		server.ConnectionMode != storage.ConnectionModeWebSocket ||
		(server.XrayMode != "embedded" && server.XrayMode != storage.XrayModeProbe) ||
		server.StealSelf || server.Use443 {
		writeJSONError(w, http.StatusConflict, "切换仅支持本面板管理的标准 WebSocket 节点")
		return
	}
	if req.Mode == "embedded" {
		if _, err := configuredPanelSourceIPs(); err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, "切换到全托管前需要配置主控出口 IP")
			return
		}
	}
	if h.wsHandler == nil {
		writeJSONError(w, http.StatusConflict, "Agent 当前离线")
		return
	}
	peer, connected := h.wsHandler.GetConnectionByServerID(req.ID)
	if !connected || !peer.Encrypted || peer.xrayMode != server.XrayMode || !peer.Capabilities.ProbeSwitch {
		writeJSONError(w, http.StatusConflict, "请使用支持切换的 Agent，并保持加密 WebSocket 在线")
		return
	}
	ticketBytes := make([]byte, 32)
	if _, err := randRead(ticketBytes); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "无法创建切换任务")
		return
	}
	ticket := hex.EncodeToString(ticketBytes)
	if err := h.repo.CreateRemoteProbeSwitch(ctx, req.ID, server.XrayMode, req.Mode, ticket, time.Now().Add(probeSwitchTTL)); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "无法保存切换任务")
		return
	}
	payload, _ := json.Marshal(map[string]string{"ticket": ticket})
	if err := h.wsHandler.sendEncryptedMessageWithTimeout(peer, WSMessage{Type: probeSwitchMessage, Payload: payload}, 4*time.Second); err != nil {
		_ = h.repo.FinishRemoteProbeSwitch(context.WithoutCancel(ctx), req.ID, ticket, "failed")
		writeJSONError(w, http.StatusBadGateway, "无法向 Agent 下发切换任务")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"success": true, "status": "switching"})
}

func (h *XrayServerHandler) HandleProbeSwitchScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ticket, ok := probeSwitchTicket(r)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	job, err := h.repo.RemoteProbeSwitchByTicket(r.Context(), ticket)
	if err != nil || !job.Active() {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	server, err := h.repo.GetRemoteServer(r.Context(), job.ServerID)
	if err != nil || server.XrayMode != job.From {
		http.Error(w, "Switch source mode changed", http.StatusConflict)
		return
	}
	masterURL, _, err := h.effectiveRemoteInstallMasterURL(r.Context(), r)
	if err != nil || !strings.HasPrefix(masterURL, "https://") || h.masterPublicKeyBase64() == "" {
		http.Error(w, "An HTTPS master with a public key is required", http.StatusServiceUnavailable)
		return
	}
	nonce, err := generateSecureToken()
	if err != nil {
		http.Error(w, "Unable to initialize installation", http.StatusInternalServerError)
		return
	}
	target := *server
	target.XrayMode = job.Target
	var install string
	if job.Target == storage.XrayModeProbe {
		install = strings.Replace(h.probeInstallScript(&target, masterURL, "", ""), "\nchanged=1\n", "\nstop_switch_source\nchanged=1\n", 1)
	} else {
		capture := &probeInstallCapture{headers: make(http.Header)}
		h.writeManagedInstallScript(capture, r, &target, nonce)
		if capture.status >= 400 || capture.Len() == 0 {
			http.Error(w, "Managed installer is unavailable", http.StatusServiceUnavailable)
			return
		}
		install = strings.Replace(capture.String(), "\nMUTATION_STARTED=1\n", "\nstop_switch_source\nMUTATION_STARTED=1\n", 1)
		install = strings.Replace(install, "\nxray_mode: ${XRAY_MODE}\n", "\nxray_mode: ${XRAY_MODE}\npreserve_xray_config: true\n", 1)
	}
	if !strings.Contains(install, "\nstop_switch_source\n") {
		http.Error(w, "Switch installer preflight hook is missing", http.StatusServiceUnavailable)
		return
	}
	consumed, err := h.repo.ConsumeRemoteProbeSwitch(r.Context(), ticket, nonce)
	if err != nil || !consumed {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	script := fmt.Sprintf("#!/bin/bash\nSOURCE_MODE=%s\nTARGET_MODE=%s\nMASTER_URL=%s\nSWITCH_TICKET=%s\nSWITCH_IDENTITY=%s\n%s\n",
		shellSingleQuote(job.From), shellSingleQuote(job.Target), shellSingleQuote(masterURL),
		shellSingleQuote(ticket), shellSingleQuote(h.masterPublicKeyBase64()+":"+strconv.FormatInt(server.ID, 10)), strings.Replace(normalizeShellScript(probeSwitchBody), "# @RELAYDOCK_INSTALLER@", install, 1))
	signature := securechan.Sign(h.crypto.Identity.PrivateKey, []byte(script))
	w.Header().Set("X-RelayDock-Switch-Signature", base64.StdEncoding.EncodeToString(signature))
	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprint(w, script)
}

type probeInstallCapture struct {
	bytes.Buffer
	headers http.Header
	status  int
}

func (c *probeInstallCapture) Header() http.Header    { return c.headers }
func (c *probeInstallCapture) WriteHeader(status int) { c.status = status }

func (h *XrayServerHandler) HandleProbeSwitchResult(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ticket, ok := probeSwitchTicket(r)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	job, err := h.repo.RemoteProbeSwitchByTicket(r.Context(), ticket)
	if err != nil || job == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	result := strings.TrimSpace(r.Header.Get("X-RelayDock-Switch-Result"))
	if result != "success" && result != "failed" {
		http.Error(w, "Invalid result", http.StatusBadRequest)
		return
	}
	if result == "success" && job.Result != "success" {
		if h.wsHandler == nil {
			http.Error(w, "Target Agent is not ready", http.StatusConflict)
			return
		}
		peer, connected := h.wsHandler.GetConnectionByServerID(job.ServerID)
		if !connected || !peer.Encrypted || peer.xrayMode != job.Target {
			http.Error(w, "Target Agent is not ready", http.StatusConflict)
			return
		}
		if job.Target == "embedded" {
			completed, err := h.repo.RemoteProbeSwitchInstallComplete(r.Context(), job.ServerID)
			if err != nil || !completed || !peer.xrayReady {
				http.Error(w, "Managed installation is not finalized", http.StatusConflict)
				return
			}
		}
	}
	if err := h.repo.FinishRemoteProbeSwitch(r.Context(), job.ServerID, ticket, result); err != nil {
		http.Error(w, "Switch is no longer active", http.StatusConflict)
		return
	}
	if result == "success" && job.Target == "embedded" && h.remoteManager != nil {
		go h.remoteManager.refreshXrayStatusNow(job.ServerID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}
