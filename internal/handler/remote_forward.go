package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/violetaini/relaydock/internal/securechan"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/version"
)

// 将 nginx 配置请求代理到远程服务器
func (h *RemoteManageHandler) HandleNginxConfig(w http.ResponseWriter, r *http.Request) {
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
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		if _, ok := h.requireManagedRemoteNginx(r.Context(), w, id); !ok {
			return
		}
	}

	var body []byte
	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		body, err = io.ReadAll(r.Body)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to read body")
			return
		}
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, r.Method, "/api/child/nginx/config", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 将系统信息请求代理到远程服务器
func (h *RemoteManageHandler) HandleSystemInfo(w http.ResponseWriter, r *http.Request) {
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

	result, err := h.forwardToRemoteServer(r.Context(), id, "GET", "/api/child/system/info", nil)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// 通过 HTTP 将请求转发到远程服务器
func (h *RemoteManageHandler) ForwardToServer(ctx context.Context, serverID int64, method, path string, body []byte) ([]byte, error) {
	return h.forwardToRemoteServer(ctx, serverID, method, path, body)
}

// BroadcastMasterURLUpdate 向所有已连接的非本机 agent 推送新的 master_url。
func (h *RemoteManageHandler) BroadcastMasterURLUpdate(ctx context.Context, newMasterURL string) {
	if effective, ok, err := EffectiveConfiguredAgentMasterURL(ctx, h.repo); err == nil && ok && effective != "" {
		newMasterURL = effective
	}
	if strings.TrimSpace(newMasterURL) == "" {
		return
	}
	servers, err := h.repo.ListRemoteServers(ctx)
	if err != nil {
		log.Printf("[BroadcastMasterURL] Failed to list servers: %v", err)
		return
	}

	payload, _ := json.Marshal(map[string]string{"master_url": newMasterURL})

	for _, s := range servers {
		if s.Status != "connected" {
			continue
		}
		// 跳过本机 agent（偷自己场景，master_url 为 127.0.0.1）
		if s.IPAddress == "127.0.0.1" || s.IPAddress == "::1" {
			continue
		}
		resp, err := h.forwardToRemoteServer(ctx, s.ID, http.MethodPost, "/api/child/agent/update-master-url", payload)
		if err != nil {
			log.Printf("[BroadcastMasterURL] Server %d (%s): failed: %v", s.ID, s.Name, err)
			continue
		}
		log.Printf("[BroadcastMasterURL] Server %d (%s): %s", s.ID, s.Name, string(resp))
	}
}

// ForwardToAgent 导出包装,供联邦(分享服务器)转发使用。
func (h *RemoteManageHandler) ForwardToAgent(ctx context.Context, serverID int64, method, path string, body []byte) ([]byte, error) {
	return h.forwardToRemoteServer(ctx, serverID, method, path, body)
}

// isSessionInvalidErr 判断错误是否意味着 securechan 会话失效,需要重新协商密钥后重试。
// 覆盖三种信号:
//   - agent/拥有方"无会话"返回 412 "no session, re-negotiate"
//   - agent 解密我方请求失败返回 400 "decrypt failed"(我方持有的会话已过期/被新 KX 覆盖,与对端错位)
//   - 我方解密对端响应失败 "decrypt response/federation response"(同上,会话错位)
//
// 密钥轮换窗口(agent 会话 1h TTL 过期 / 同 token 并发请求触发重新 KX 覆盖旧会话)会出现后两种,
// 仅靠重协商一次即可自愈(doPullKeyExchange 是 KX+请求+明文响应一次往返,不涉及解密,必定成功)。
func isSessionInvalidErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "412") ||
		strings.Contains(s, "re-negotiate") ||
		strings.Contains(s, "decrypt")
}

func (h *RemoteManageHandler) forwardToRemoteServer(ctx context.Context, serverID int64, method, path string, body []byte) ([]byte, error) {
	// A line speed test is a long-lived measurement, not an Agent/Xray mutation.
	// Keep this exact POST out of the installation lease. This method is also
	// used by FederationHandler on the owning control plane, so the exception
	// must live here rather than only in the consumer-side caller.
	if method == http.MethodGet || method == http.MethodHead || isLineSpeedtestRun(method, path) {
		return h.forwardToRemoteServerLeased(ctx, serverID, method, path, body)
	}
	var response []byte
	err := h.repo.WithRemoteServerMutationLease(ctx, serverID, func(leasedCtx context.Context) error {
		var forwardErr error
		response, forwardErr = h.forwardToRemoteServerLeased(leasedCtx, serverID, method, path, body)
		return forwardErr
	})
	// Reconcile in the request lifecycle, after the ordinary mutation lease has
	// been released. This avoids detached goroutines outliving tests/shutdown and
	// lets an exclusive outer operation reuse its lease. Authority-generated hot
	// mutations suppress this hook to prevent recursive reconciliation.
	if err == nil && shouldRefreshXraySnapshotAfter(method, path) &&
		!databaseInboundPostWriteSuppressed(ctx) && agentMutationAcknowledged(path, body, response) {
		// The owning control plane performs authority reconciliation for shared
		// servers. Running the consumer's database intent against the same Agent
		// would otherwise delete the owner's listeners.
		if _, fedErr := h.repo.GetFederatedServer(ctx, serverID); errors.Is(fedErr, storage.ErrFederatedServerNotFound) {
			held, exclusive := h.repo.RemoteServerMutationLeaseState(ctx, serverID)
			switch {
			case exclusive:
				result, reconcileErr := h.reconcileDatabaseOwnedInboundsLeased(suppressDatabaseInboundPostWrite(ctx), serverID, "")
				h.logDatabaseInboundReconcile(serverID, "post_write", result, reconcileErr)
			case held:
				// Client and package transactions already hold a shared lease and
				// update their database intent before the Agent mutation. A full
				// authority pass cannot upgrade that lease and is redundant here.
			default:
				h.refreshXraySnapshot(ctx, serverID)
			}
		} else if fedErr != nil {
			log.Printf("[XrayAuthority] post-write server=%d ownership check skipped: %v", serverID, fedErr)
		}
	}
	return response, err
}

func isLineSpeedtestRun(method, path string) bool {
	return method == http.MethodPost && path == "/api/child/line-speedtest/run"
}

func (h *RemoteManageHandler) forwardToRemoteServerLeased(ctx context.Context, serverID int64, method, path string, body []byte) (respBody []byte, err error) {
	// 联邦(分享)服务器:不直连 agent,改走拥有方主控的 /api/federation/manage。
	// Only the explicit not-found sentinel may fall back to a direct Agent call;
	// treating a database read failure as a local server can bypass the owner
	// relay during a transient storage fault.
	if fed, ferr := h.repo.GetFederatedServer(ctx, serverID); ferr == nil {
		transportCtx, cancel := remoteTransportContext(ctx, path)
		defer cancel()
		return h.doFederationRequest(transportCtx, fed, method, path, body)
	} else if !errors.Is(ferr, storage.ErrFederatedServerNotFound) {
		return nil, fmt.Errorf("resolve federated server: %w", ferr)
	}
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return nil, fmt.Errorf("server not found: %v", err)
	}
	if server.XrayMode == storage.XrayModeProbe {
		return nil, errors.New("monitoring probe does not support remote management")
	}
	cleanPath := strings.TrimSuffix(strings.SplitN(path, "?", 2)[0], "/")
	if server.UsesPortableAgent() && portableNginxOperation(cleanPath, body) {
		return nil, errPortableNginx
	}
	if (method == http.MethodPost || method == http.MethodPut) && cleanPath == "/api/child/xray/config" {
		body, err = h.canonicalizeDatabaseXrayConfigRequest(ctx, serverID, body)
		if err != nil {
			return nil, fmt.Errorf("canonicalize database-authoritative Xray config: %w", err)
		}
		var request struct {
			Config string `json:"config"`
		}
		if err := json.Unmarshal(body, &request); err != nil {
			return nil, fmt.Errorf("decode canonical database-authoritative Xray config: %w", err)
		}
		if err := h.requireDatabaseWireGuardConfigPolicyACKLeased(ctx, serverID, request.Config); err != nil {
			return nil, fmt.Errorf("prepare database-authoritative WireGuard config: %w", err)
		}
	}
	if method == http.MethodPost && cleanPath == "/api/child/inbounds" && !databaseInboundIntentAlreadyStaged(ctx) {
		body, err = h.stageDatabaseInboundMutation(ctx, serverID, body)
		if err != nil {
			return nil, err
		}
	}

	// WS-first:agent 上报 capabilities.rpc=true 且 WS 当前已连接 → 走反向 RPC,
	// 绕开 db.IPAddress 漂移 / agent 公网端口不可达 / 中间代理瞬时撕连 等 HTTP 反向请求痛点。
	// 只在以下情况 fallback 到 HTTP:
	//   - agent 老二进制不支持 RPC(Capabilities.RPC=false)→ tryWSRPC 直接 return nil,false
	//   - WS 临时断开 / RPC 调用超时 → tryWSRPC 返回 ErrWSRPCUnavailable
	//   - 业务级错误(handler 返回非 2xx)直接透传,**不** fallback(语义错就是错)
	wsCtx, cancelWS := remoteTransportContext(ctx, path)
	wsResp, ok, wsErr := h.tryWSRPC(wsCtx, serverID, method, path, body)
	cancelWS()
	if ok {
		respBody, err = wsResp, wsErr
		return respBody, err
	}
	if server.UsesPortableAgent() {
		return nil, errors.New("Windows and OpenWrt management requires an active encrypted WebSocket")
	}

	// A stalled reverse-RPC attempt must not consume the HTTP fallback budget.
	// Give the fallback its own transport deadline while still honoring caller
	// cancellation through the shared parent context.
	fallbackCtx, cancelFallback := remoteTransportContext(ctx, path)
	defer cancelFallback()

	if server.Status != "connected" {
		return nil, fmt.Errorf("server not connected (status: %s)", server.Status)
	}

	// IP 候选清单:v4 优先,v6 兜底(空字段自动跳过)。用统一 helper 消灭旧 strings.LastIndex IPv6 截断 bug。
	candidates := buildAgentURLCandidates(server, path)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("server IP address unknown")
	}

	// 逐个 candidate 尝试:成功即返回;任何错误都 fallback 到下一个候选(代价 = 业务 4xx 多发一次,可接受)。
	// 单候选场景下退化为现状(只走一次,不重试)。
	for i, childURL := range candidates {
		log.Printf("[Remote Manage] Forwarding %s %s to server %s (%s)", method, path, server.Name, childURL)

		var attemptResp []byte
		var attemptErr error

		if h.crypto == nil || h.crypto.Identity == nil {
			attemptResp, attemptErr = h.doPlainPullRequest(fallbackCtx, method, childURL, server.Token, body)
		} else {
			sessionVal, ok := h.pullSessions.Load(serverID)
			if !ok {
				attemptResp, attemptErr = h.doPullKeyExchange(fallbackCtx, serverID, method, childURL, server.Token, body)
			} else {
				session := sessionVal.(*securechan.Session)
				attemptResp, attemptErr = h.doEncryptedPullRequest(fallbackCtx, method, childURL, server.Token, body, session)
				if isSessionInvalidErr(attemptErr) {
					h.pullSessions.Delete(serverID)
					log.Printf("[Remote Manage] Pull session invalid for server %d (%v), re-negotiating", serverID, attemptErr)
					attemptResp, attemptErr = h.doPullKeyExchange(fallbackCtx, serverID, method, childURL, server.Token, body)
				}
			}
		}

		if attemptErr == nil {
			return attemptResp, nil
		}
		if i+1 < len(candidates) {
			log.Printf("[Remote Manage] candidate %s failed (%v), trying next", childURL, attemptErr)
			continue
		}
		// 最后一个候选,直接把 err 透传给上层(同原行为)
		return attemptResp, attemptErr
	}
	return nil, fmt.Errorf("server %d: all IP candidates exhausted", serverID)
}

// doFederationRequest 把一条远程管理命令通过拥有方主控的 /api/federation/manage 转发(分享服务器)。
// 在 HTTPS 之上叠加"令牌揭示的 ECDH"端到端加密:已有会话则加密发送,无会话则先做密钥交换,
// 会话失效(412/re-negotiate)自动重新协商。
func (h *RemoteManageHandler) doFederationRequest(ctx context.Context, fed storage.FederatedServer, method, path string, body []byte) ([]byte, error) {
	payload, _ := json.Marshal(map[string]string{
		"method": method,
		"path":   path,
		"body":   base64.StdEncoding.EncodeToString(body),
	})

	if sessionVal, ok := h.fedSessions.Load(fed.ServerID); ok {
		session := sessionVal.(*securechan.Session)
		respBody, err := h.doEncryptedFederationRequest(ctx, fed, payload, session)
		if isSessionInvalidErr(err) {
			h.fedSessions.Delete(fed.ServerID)
			log.Printf("[Federation] session invalid for server %d (%v), re-negotiating", fed.ServerID, err)
			return h.doFederationKeyExchange(ctx, fed, payload)
		}
		return respBody, err
	}
	return h.doFederationKeyExchange(ctx, fed, payload)
}

// doFederationKeyExchange 发起密钥交换:明文发送 payload + 临时公钥,从响应头取拥有方临时公钥建会话。
func (h *RemoteManageHandler) doFederationKeyExchange(ctx context.Context, fed storage.FederatedServer, payload []byte) ([]byte, error) {
	consPriv, consPub, err := securechan.GenerateEphemeral()
	if err != nil {
		return h.doPlainFederationRequest(ctx, fed, payload)
	}
	url := strings.TrimRight(fed.OwnerURL, "/") + "/api/federation/manage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create federation request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Share-Token", fed.ShareToken)
	req.Header.Set("User-Agent", version.AgentUserAgent)
	req.Header.Set(fedKeyExchangeHeader, encodeKey(consPub))

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("federation request failed: %v", err)
	}
	defer resp.Body.Close()
	respBody, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		return nil, fmt.Errorf("read federation response: %v", rerr)
	}
	if resp.StatusCode >= 400 {
		return nil, federationErrorFromBody(resp.StatusCode, respBody)
	}

	// 拥有方支持加密时回带临时公钥,建会话供后续请求复用;不支持则保持明文(自动降级)。
	if kx := resp.Header.Get(fedKeyExchangeHeader); kx != "" {
		if ownerPub, ok := decodeKey(kx); ok {
			if session, derr := deriveFederationSession(consPriv, ownerPub, consPub, fed.ShareToken, true); derr == nil {
				h.fedSessions.Store(fed.ServerID, session)
				log.Printf("[Federation] key exchange completed for server %d", fed.ServerID)
			}
		}
	}
	return respBody, nil
}

// doEncryptedFederationRequest 用已建立的会话加密 payload 发送,并解密响应。
func (h *RemoteManageHandler) doEncryptedFederationRequest(ctx context.Context, fed storage.FederatedServer, payload []byte, session *securechan.Session) ([]byte, error) {
	encrypted, err := session.Encrypt(payload)
	if err != nil {
		return nil, fmt.Errorf("encrypt federation payload: %w", err)
	}
	url := strings.TrimRight(fed.OwnerURL, "/") + "/api/federation/manage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(encrypted))
	if err != nil {
		return nil, fmt.Errorf("create federation request: %v", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Share-Token", fed.ShareToken)
	req.Header.Set("User-Agent", version.AgentUserAgent)
	req.Header.Set("X-Encrypted", "1")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("federation request failed: %v", err)
	}
	defer resp.Body.Close()
	respBody, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		return nil, fmt.Errorf("read federation response: %v", rerr)
	}
	// 拥有方对响应(含错误)加密,先解密再判状态码。
	if resp.Header.Get("X-Encrypted") == "1" {
		decrypted, derr := session.Decrypt(respBody)
		if derr != nil {
			return nil, fmt.Errorf("decrypt federation response: %w", derr)
		}
		respBody = decrypted
	}
	if resp.StatusCode >= 400 {
		return nil, federationErrorFromBody(resp.StatusCode, respBody)
	}
	return respBody, nil
}

func (h *RemoteManageHandler) doPlainFederationRequest(ctx context.Context, fed storage.FederatedServer, payload []byte) ([]byte, error) {
	url := strings.TrimRight(fed.OwnerURL, "/") + "/api/federation/manage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create federation request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Share-Token", fed.ShareToken)
	req.Header.Set("User-Agent", version.AgentUserAgent)
	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("federation request failed: %v", err)
	}
	defer resp.Body.Close()
	respBody, rerr := io.ReadAll(resp.Body)
	if rerr != nil {
		return nil, fmt.Errorf("read federation response: %v", rerr)
	}
	if resp.StatusCode >= 400 {
		return nil, federationErrorFromBody(resp.StatusCode, respBody)
	}
	return respBody, nil
}

func federationErrorFromBody(status int, body []byte) error {
	return remoteHTTPStatusErrorFromBody(status, body)
}

func (h *RemoteManageHandler) doPlainPullRequest(ctx context.Context, method, childURL, token string, body []byte) ([]byte, error) {
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, childURL, bytes.NewReader(body))
	} else {
		req, err = http.NewRequestWithContext(ctx, method, childURL, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", version.AgentUserAgent)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	if resp.StatusCode >= 400 {
		return nil, remoteHTTPStatusErrorFromBody(resp.StatusCode, respBody)
	}

	return respBody, nil
}

func (h *RemoteManageHandler) doPullKeyExchange(ctx context.Context, serverID int64, method, childURL, token string, body []byte) ([]byte, error) {
	masterPriv, masterPub, err := securechan.GenerateEphemeral()
	if err != nil {
		return h.doPlainPullRequest(ctx, method, childURL, token, body)
	}

	sig := securechan.Sign(h.crypto.Identity.PrivateKey, masterPub)
	kxHeader := base64.StdEncoding.EncodeToString(masterPub) + "|" + base64.StdEncoding.EncodeToString(sig)

	var req *http.Request
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, childURL, bytes.NewReader(body))
	} else {
		req, err = http.NewRequestWithContext(ctx, method, childURL, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", version.AgentUserAgent)
	req.Header.Set("X-Key-Exchange", kxHeader)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	if resp.StatusCode >= 400 {
		return nil, remoteHTTPStatusErrorFromBody(resp.StatusCode, respBody)
	}

	if kxResp := resp.Header.Get("X-Key-Exchange"); kxResp != "" {
		agentEphPub, err := base64.StdEncoding.DecodeString(kxResp)
		if err == nil && len(agentEphPub) == 32 {
			sharedSecret, err := securechan.ComputeSharedSecret(masterPriv, agentEphPub)
			if err == nil {
				session, err := securechan.DeriveSession(sharedSecret, agentEphPub, masterPub, true)
				if err == nil {
					h.pullSessions.Store(serverID, session)
					log.Printf("[Remote Manage] Pull key exchange completed for server %d", serverID)
				}
			}
		}
	}

	return respBody, nil
}

func (h *RemoteManageHandler) doEncryptedPullRequest(ctx context.Context, method, childURL, token string, body []byte, session *securechan.Session) ([]byte, error) {
	var reqBody []byte
	if body != nil {
		encrypted, err := session.Encrypt(body)
		if err != nil {
			return nil, fmt.Errorf("encrypt: %w", err)
		}
		reqBody = encrypted
	}

	var req *http.Request
	var err error
	if reqBody != nil {
		req, err = http.NewRequestWithContext(ctx, method, childURL, bytes.NewReader(reqBody))
	} else {
		req, err = http.NewRequestWithContext(ctx, method, childURL, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", version.AgentUserAgent)
	req.Header.Set("X-Encrypted", "1")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	// agent 对所有响应都加密(含错误响应),必须先解密再判断状态码,
	// 否则错误响应体仍是密文,前端 toast 会显示乱码。
	if resp.Header.Get("X-Encrypted") == "1" {
		decrypted, derr := session.Decrypt(respBody)
		if derr != nil {
			return nil, fmt.Errorf("decrypt response: %w", derr)
		}
		respBody = decrypted
	}

	if resp.StatusCode >= 400 {
		return nil, remoteHTTPStatusErrorFromBody(resp.StatusCode, respBody)
	}

	return respBody, nil
}
