package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/violetaini/relaydock/internal/storage"
)

// HandleCreateManagedNode creates a remote inbound and only reports success when
// the corresponding database node exists. The legacy raw inbound endpoint keeps
// its low-level semantics; this endpoint is the transactional UI workflow.
func (h *RemoteManageHandler) HandleCreateManagedNode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	serverID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("server_id")), 10, 64)
	if err != nil || serverID <= 0 {
		remoteWriteError(w, http.StatusBadRequest, "invalid server_id")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "failed to read body")
		return
	}
	var request map[string]interface{}
	if err := json.Unmarshal(body, &request); err != nil {
		remoteWriteError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	action, _ := request["action"].(string)
	if action != "" && !strings.EqualFold(strings.TrimSpace(action), "add") {
		remoteWriteError(w, http.StatusBadRequest, "managed node creation only supports action=add")
		return
	}
	request["action"] = "add"
	mutationID, _ := r.Context().Value(managedNodeMutationIDContextKey{}).(string)
	mutationID = strings.TrimSpace(mutationID)
	if mutationID == "" {
		mutationID = "managed-node:" + uuid.NewString()
	}
	request["mutation_id"] = mutationID
	nodeName, _ := request["node_name"].(string)
	nodeName = strings.TrimSpace(nodeName)
	if nodeName == "" {
		remoteWriteError(w, http.StatusBadRequest, "node_name is required")
		return
	}
	request["node_name"] = nodeName
	inbound, _ := request["inbound"].(map[string]interface{})
	tag, _ := inbound["tag"].(string)
	protocol, _ := inbound["protocol"].(string)
	tag = strings.TrimSpace(tag)
	if inbound == nil || tag == "" || strings.TrimSpace(protocol) == "" {
		remoteWriteError(w, http.StatusBadRequest, "inbound.tag and inbound.protocol are required")
		return
	}
	if canonicalManagedProtocol(protocol) == "wireguard" {
		remoteWriteError(w, http.StatusUnprocessableEntity, "WireGuard 客户端私钥不能写入受管订阅节点；请使用专用一次性 WireGuard 入站创建流程")
		return
	}
	inbound["tag"] = tag
	var outboundPolicy *storage.OutboundPolicy
	if rawPolicy, hasPolicy := request["outbound_policy"]; hasPolicy && rawPolicy != nil {
		if encoded, merr := json.Marshal(rawPolicy); merr == nil {
			var parsed storage.OutboundPolicy
			if json.Unmarshal(encoded, &parsed) == nil {
				outboundPolicy = &parsed
			}
		}
		delete(request, "outbound_policy")
	}
	applyManagedRealityCompatibility(request)
	body, err = json.Marshal(request)
	if err != nil {
		remoteWriteError(w, http.StatusBadRequest, "failed to normalize request")
		return
	}
	server, err := h.repo.GetRemoteServer(r.Context(), serverID)
	if err != nil || server == nil {
		remoteWriteError(w, http.StatusNotFound, "server not found")
		return
	}
	if !server.XrayRunning || (server.Status != "online" && server.Status != "connected") {
		remoteWriteError(w, http.StatusConflict, "目标服务器或 Xray 当前不在线")
		return
	}
	if _, found, lookupErr := h.findManagedNode(r.Context(), server.Name, tag); lookupErr != nil {
		remoteWriteError(w, http.StatusInternalServerError, "failed to validate inbound tag")
		return
	} else if found {
		remoteWriteError(w, http.StatusConflict, "该服务器已存在相同入站 Tag 的节点")
		return
	}

	forwardRequest := r.Clone(r.Context())
	forwardRequest.Body = io.NopCloser(bytes.NewReader(body))
	forwardRequest.ContentLength = int64(len(body))
	recorder := &managedNodeResponseRecorder{header: make(http.Header)}
	h.HandleInbounds(recorder, forwardRequest)
	if recorder.status >= http.StatusBadRequest {
		if !managedNodeResponseIsPartial(recorder) {
			copyHTTPResponse(w, recorder)
			return
		}
		rollbackErr := h.rollbackManagedNode(r, serverID, server.Name, tag, mutationID)
		message := managedNodeResponseMessage(recorder, "入站后置同步失败")
		if rollbackErr != nil {
			remoteWriteError(w, http.StatusBadGateway, message+"；自动回滚也失败: "+rollbackErr.Error())
			return
		}
		remoteWriteError(w, http.StatusBadGateway, message+"；已回滚远程入站和节点记录")
		return
	}
	if success, message := managedNodeResponseSuccess(recorder); !success {
		rollbackErr := h.rollbackManagedNode(r, serverID, server.Name, tag, mutationID)
		if rollbackErr != nil {
			remoteWriteError(w, http.StatusBadGateway, message+"；自动回滚也失败: "+rollbackErr.Error())
			return
		}
		remoteWriteError(w, http.StatusBadGateway, message+"；已回滚远程入站和节点记录")
		return
	}

	node, found, lookupErr := h.findManagedNode(r.Context(), server.Name, tag)
	if lookupErr == nil && !found {
		lookupErr = errors.New("入站已创建，但节点同步未生成记录")
	}
	if lookupErr != nil {
		if rollbackErr := h.rollbackManagedNode(r, serverID, server.Name, tag, mutationID); rollbackErr != nil {
			remoteWriteError(w, http.StatusBadGateway, "节点同步失败，自动回滚也失败: "+lookupErr.Error()+"；"+rollbackErr.Error())
			return
		}
		remoteWriteError(w, http.StatusBadGateway, "节点同步失败，已回滚远程入站和节点记录: "+lookupErr.Error())
		return
	}

	var outboundWarning string
	if outboundPolicy != nil {
		node.OutboundPolicy = outboundPolicy
		if updated, uerr := h.repo.UpdateNode(r.Context(), node); uerr != nil {
			outboundWarning = "节点已创建，但出站策略未保存。请在节点编辑中重试：" + uerr.Error()
		} else {
			node = updated
			if syncErr := SyncNodeOutboundPolicyHot(r.Context(), h, serverID, tag, outboundPolicy); syncErr != nil {
				outboundWarning = "节点已创建，但出站策略未确认生效。请在节点编辑中重试：" + syncErr.Error()
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	response := map[string]interface{}{
		"success": true,
		"message": "受管节点已创建",
		"node_id": node.ID,
		"node":    convertNode(node),
	}
	if outboundWarning != "" {
		response["outbound_policy_warning"] = outboundWarning
	}
	json.NewEncoder(w).Encode(response)
}

func managedNodeResponseIsPartial(recorder *managedNodeResponseRecorder) bool {
	var response struct {
		Partial bool `json:"partial"`
	}
	return json.Unmarshal(recorder.body.Bytes(), &response) == nil && response.Partial
}

func managedNodeResponseMessage(recorder *managedNodeResponseRecorder, fallback string) string {
	var response struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(recorder.body.Bytes(), &response) == nil {
		if message := strings.TrimSpace(response.Message); message != "" {
			return message
		}
		if message := strings.TrimSpace(response.Error); message != "" {
			return message
		}
	}
	return fallback
}

func managedNodeResponseSuccess(recorder *managedNodeResponseRecorder) (bool, string) {
	var response struct {
		Success        *bool  `json:"success"`
		Message        string `json:"message"`
		Error          string `json:"error"`
		Warning        string `json:"warning"`
		RuntimeWarning string `json:"runtime_warning"`
	}
	if json.Unmarshal(recorder.body.Bytes(), &response) != nil || response.Success == nil {
		return false, "Agent 返回了无法确认的创建结果"
	}
	if !*response.Success {
		message := strings.TrimSpace(response.Message)
		if message == "" {
			message = strings.TrimSpace(response.Error)
		}
		if message == "" {
			message = "Agent 拒绝创建入站"
		}
		return false, message
	}
	if warning := strings.TrimSpace(response.Warning); warning != "" {
		message := strings.TrimSpace(response.Message)
		if message == "" {
			message = "Agent 创建结果包含警告: " + warning
		} else {
			message += " (" + warning + ")"
		}
		return false, message
	}
	if warning := strings.TrimSpace(response.RuntimeWarning); warning != "" {
		return false, "Agent 运行态结果不可信: " + warning
	}
	return true, ""
}

func (h *RemoteManageHandler) rollbackManagedNode(r *http.Request, serverID int64, serverName, tag, mutationID string) error {
	rollbackBody, _ := json.Marshal(map[string]interface{}{"action": "remove", "tag": tag, "mutation_id": mutationID})
	// Preserve authorization/server-lease values while allowing rollback to
	// finish after the originating HTTP request is canceled.
	rollbackRequest := r.Clone(context.WithoutCancel(r.Context()))
	rollbackRequest.Body = io.NopCloser(bytes.NewReader(rollbackBody))
	rollbackRequest.ContentLength = int64(len(rollbackBody))
	rollbackRequest.URL = cloneURLWithQuery(r, serverID)
	rollbackRecorder := &managedNodeResponseRecorder{header: make(http.Header)}
	h.HandleInbounds(rollbackRecorder, rollbackRequest)
	if rollbackRecorder.status >= http.StatusBadRequest {
		return errors.New(managedNodeResponseMessage(rollbackRecorder, fmt.Sprintf("回滚 HTTP %d", rollbackRecorder.status)))
	}
	if success, message := managedNodeResponseSuccess(rollbackRecorder); !success {
		return errors.New(message)
	}
	if err := validateManagedWireGuardMutationACK(rollbackRecorder.body.Bytes(), mutationID); err != nil {
		return err
	}
	if _, err := h.repo.DeleteNodesByInboundTagMutation(context.Background(), serverName, tag, mutationID); err != nil {
		return fmt.Errorf("清理节点记录失败: %w", err)
	}
	return nil
}

type managedNodeResponseRecorder struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *managedNodeResponseRecorder) Header() http.Header    { return r.header }
func (r *managedNodeResponseRecorder) WriteHeader(status int) { r.status = status }
func (r *managedNodeResponseRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(body)
}

func copyHTTPResponse(w http.ResponseWriter, source *managedNodeResponseRecorder) {
	for key, values := range source.header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	status := source.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(source.body.Bytes())
}

func cloneURLWithQuery(r *http.Request, serverID int64) *url.URL {
	next := *r.URL
	query := next.Query()
	query.Set("server_id", strconv.FormatInt(serverID, 10))
	next.RawQuery = query.Encode()
	return &next
}

func (h *RemoteManageHandler) findManagedNode(ctx context.Context, serverName, inboundTag string) (storage.Node, bool, error) {
	nodes, err := h.repo.ListAllNodes(ctx)
	if err != nil {
		return storage.Node{}, false, err
	}
	for _, node := range nodes {
		if node.OriginalServer == serverName && node.InboundTag == inboundTag {
			return node, true, nil
		}
	}
	return storage.Node{}, false, nil
}

// 过滤入站响应，移除空 tag 和 tag="api" 的入站
func (h *RemoteManageHandler) filterInboundsResponse(result []byte) []byte {
	var resp struct {
		Success  bool                     `json:"success"`
		Inbounds []map[string]interface{} `json:"inbounds"`
		Message  string                   `json:"message,omitempty"`
	}

	if err := json.Unmarshal(result, &resp); err != nil {
		return result
	}

	// 过滤入站列表
	filtered := make([]map[string]interface{}, 0, len(resp.Inbounds))
	for _, ib := range resp.Inbounds {
		tag, _ := ib["tag"].(string)
		source, _ := ib["_source"].(string)

		// 跳过 tag="api" 的入站
		if tag == "api" {
			continue
		}
		// 跳过空 tag 的 runtime_only 入站
		if tag == "" && source == "runtime_only" {
			continue
		}
		// 对于空 tag 的配置入站，生成名称
		if tag == "" && source == "config" {
			protocol, _ := ib["protocol"].(string)
			port := 0
			if p, ok := ib["port"].(float64); ok {
				port = int(p)
			}
			if protocol != "" && port > 0 {
				ib["tag"] = fmt.Sprintf("%s-%d", protocol, port)
				ib["_generated_tag"] = true
			}
		}
		filtered = append(filtered, ib)
	}

	resp.Inbounds = filtered
	newResult, err := json.Marshal(resp)
	if err != nil {
		return result
	}
	return newResult
}

// 自动将入站同步到节点表
func (h *RemoteManageHandler) autoSyncInboundToNodes(ctx context.Context, serverID int64, inbound map[string]interface{}) {
	protocol, _ := inbound["protocol"].(string)
	if canonicalManagedProtocol(protocol) == "wireguard" {
		// A usable WireGuard client profile includes a private key that intentionally
		// never enters the panel, so this inbound has no subscription node to sync.
		return
	}

	// 获取远程服务器信息
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		log.Printf("[Remote Manage] Failed to get remote server %d: %v", serverID, err)
		return
	}

	// Domain → 非私有的 PullAddress → IPAddress 优先序
	serverHost := chooseClashServerHost(server)
	if serverHost == "" {
		log.Printf("[Remote Manage] No server address available for server %d", serverID)
		return
	}

	// tunnel 模式：仅当入站端口 == tunnel-in 的 settings.port 时，使用 443 端口（但 server 保持用 IP，域名可能走 CDN）
	tunnelPort := 0
	if server.Domain != "" && (server.StealMode == "tunnel" || server.StealMode == "") {
		inboundPort := 0
		if p, ok := inbound["port"].(float64); ok {
			inboundPort = int(p)
		} else if p, ok := inbound["port"].(int); ok {
			inboundPort = p
		}
		if inboundPort > 0 {
			tunnelInSettingsPort := h.getTunnelInSettingsPort(ctx, serverID)
			if tunnelInSettingsPort > 0 && inboundPort == tunnelInSettingsPort {
				tunnelPort = 443
			}
		}
	}
	// WSS 入站 → 客户端视角 (port 443, sni, Host header)。覆盖上面 tunnel 端口判断,因为
	// listen=127.0.0.1 的 WSS 入站本来就跟 tunnel 互斥。
	if effPort, effHost := applyWSSClientRewrite(inbound, server); effPort > 0 {
		tunnelPort = effPort
		serverHost = effHost
	}
	clashProxy, err := h.inboundToClashProxy(inbound, serverHost, server.Name, tunnelPort)
	if err != nil {
		log.Printf("[Remote Manage] Failed to convert inbound to Clash proxy: %v", err)
		return
	}

	// 序列化为 JSON（与 HandleSyncInboundsToNodes 保持一致）
	clashJSON, err := json.Marshal(clashProxy)
	if err != nil {
		log.Printf("[Remote Manage] Failed to marshal Clash proxy to JSON: %v", err)
		return
	}

	// 获取入站标签
	inboundTag, _ := inbound["tag"].(string)
	nodeName, _ := clashProxy["name"].(string)

	// 创建节点
	node := storage.Node{
		Username:       "admin", // 默认为管理员
		NodeName:       nodeName,
		Protocol:       protocol,
		ClashConfig:    string(clashJSON),
		ParsedConfig:   string(clashJSON),
		Enabled:        true,
		Tag:            fmt.Sprintf("远程:%s", server.Name),
		OriginalServer: server.Name,
		InboundTag:     inboundTag,
	}

	_, err = h.repo.CreateNode(ctx, node)
	if err != nil {
		log.Printf("[Remote Manage] Failed to create node for inbound %s: %v", inboundTag, err)
		return
	}

	if h.limiterPusher != nil {
		go h.limiterPusher.PushToServer(context.Background(), serverID)
	}
	log.Printf("[Remote Manage] Auto-synced inbound %s to nodes table for server %s", inboundTag, server.Name)
}

// 自动删除入站对应的节点
func (h *RemoteManageHandler) autoDeleteInboundNodes(ctx context.Context, serverID int64, inboundTag string) {
	// 获取远程服务器信息
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		log.Printf("[Remote Manage] Failed to get remote server %d for node deletion: %v", serverID, err)
		return
	}

	// 删除对应的节点
	deleted, err := h.repo.DeleteNodesByInboundTag(ctx, server.Name, inboundTag)
	if err != nil {
		log.Printf("[Remote Manage] Failed to delete nodes for inbound %s: %v", inboundTag, err)
		return
	}

	if deleted > 0 {
		log.Printf("[Remote Manage] Auto-deleted %d node(s) for inbound %s on server %s", deleted, inboundTag, server.Name)
	}
}
