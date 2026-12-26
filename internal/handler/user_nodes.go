package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/proxyparser/substore"
)

const (
	maxUserOutboundBodyBytes = 64 << 10
	maxUserOutboundsPerUser  = 20
)

var validUserOutboundTagPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,47}$`)

var allowedUserOutboundProtocols = map[string]bool{
	"vless":       true,
	"vmess":       true,
	"trojan":      true,
	"shadowsocks": true,
	"socks":       true,
	"http":        true,
	"hysteria2":   true,
	"tuic":        true,
	"anytls":      true,
	"wireguard":   true,
	"chitanda":    true,
	"tsubasa":     true,
}

func validateUserOutboundHost(ctx context.Context, raw string) error {
	host := strings.TrimSpace(raw)
	if host == "" {
		return errors.New("outbound 目标地址不能为空")
	}
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	host = strings.Trim(host, "[]")
	if _, err := resolvePublicProbeHost(ctx, host); err != nil {
		return fmt.Errorf("outbound 禁止指向内网或保留地址 (%s)", host)
	}
	return nil
}

func validateUserOutboundConfig(ctx context.Context, outbound map[string]interface{}) error {
	if outbound == nil {
		return errors.New("outbound 不能为空")
	}
	protocol, _ := outbound["protocol"].(string)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if !allowedUserOutboundProtocols[protocol] {
		return fmt.Errorf("普通用户不允许添加 %q 类型的出站协议", protocol)
	}
	if _, forbidden := outbound["sendThrough"]; forbidden {
		return errors.New("普通用户不允许配置 sendThrough")
	}
	if streamSettings, ok := outbound["streamSettings"].(map[string]interface{}); ok {
		if _, hasSockopt := streamSettings["sockopt"]; hasSockopt {
			return errors.New("普通用户不允许配置 streamSettings.sockopt")
		}
	}
	settings, ok := outbound["settings"].(map[string]interface{})
	if !ok || len(settings) == 0 {
		return errors.New("outbound settings 不能为空")
	}
	hostCount := 0
	checkArray := func(key, addrField string) error {
		arr, exists := settings[key]
		if !exists {
			return nil
		}
		items, ok := arr.([]interface{})
		if !ok || len(items) == 0 || len(items) > 4 {
			return fmt.Errorf("outbound settings.%s 数量无效", key)
		}
		for _, raw := range items {
			m, ok := raw.(map[string]interface{})
			if !ok {
				return fmt.Errorf("outbound settings.%s 元素格式无效", key)
			}
			addr, _ := m[addrField].(string)
			if err := validateUserOutboundHost(ctx, addr); err != nil {
				return err
			}
			hostCount++
		}
		return nil
	}
	if err := checkArray("vnext", "address"); err != nil {
		return err
	}
	if err := checkArray("servers", "address"); err != nil {
		return err
	}
	if err := checkArray("peers", "endpoint"); err != nil {
		return err
	}
	for _, field := range []string{"server", "address"} {
		if addr, ok := settings[field].(string); ok && strings.TrimSpace(addr) != "" {
			if err := validateUserOutboundHost(ctx, addr); err != nil {
				return err
			}
			hostCount++
		}
	}
	if hostCount == 0 {
		return errors.New("outbound 缺少有效的公网目标服务器地址")
	}
	return nil
}

type UserNodesHandler struct {
	repo         *storage.TrafficRepository
	remoteManage *RemoteManageHandler
}

func NewUserNodesHandler(repo *storage.TrafficRepository, rm *RemoteManageHandler) *UserNodesHandler {
	return &UserNodesHandler{repo: repo, remoteManage: rm}
}

type userNodeInfo struct {
	ID             int64  `json:"id"`
	NodeName       string `json:"node_name"`
	Protocol       string `json:"protocol"`
	OriginalServer string `json:"original_server"`
	InboundTag     string `json:"inbound_tag"`
	Enabled        bool   `json:"enabled"`
	Tag            string `json:"tag"`
}

// HandleListNodes GET /api/user/nodes — 返回用户套餐内的节点列表
func (h *UserNodesHandler) HandleListNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	ctx := r.Context()
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var nodeIDs []int64
	if userIsAdmin(ctx, h.repo, username) {
		adminNodes, err := h.repo.ListNodes(ctx, username)
		if err == nil {
			for _, n := range adminNodes {
				if n.Enabled && (n.NodeType == "" || n.NodeType == "physical") {
					nodeIDs = append(nodeIDs, n.ID)
				}
			}
		}
	} else {
		resolvedIDs, err := ResolveEffectiveUserNodeIDs(ctx, h.repo, username, time.Now().UTC())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "获取有效节点失败")
			return
		}
		nodeIDs = resolvedIDs
	}

	var nodes []userNodeInfo
	for _, nodeID := range nodeIDs {
		node, err := h.repo.GetNodeByID(ctx, nodeID)
		if err != nil {
			continue
		}
		nodes = append(nodes, userNodeInfo{
			ID:             node.ID,
			NodeName:       node.NodeName,
			Protocol:       node.Protocol,
			OriginalServer: node.OriginalServer,
			InboundTag:     node.InboundTag,
			Enabled:        node.Enabled,
			Tag:            node.Tag,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"nodes":   nodes,
	})
}

type addOutboundRequest struct {
	NodeID   int64                  `json:"node_id"`
	Outbound map[string]interface{} `json:"outbound"`
}

// HandleOutbound 处理出站的增删操作: POST 添加, DELETE 删除
func (h *UserNodesHandler) HandleOutbound(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		h.handleAddOutbound(w, r)
	case http.MethodDelete:
		h.handleRemoveOutbound(w, r)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (h *UserNodesHandler) handleAddOutbound(w http.ResponseWriter, r *http.Request) {

	ctx := r.Context()
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUserOutboundBodyBytes)
	var req addOutboundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体格式错误")
		return
	}
	if req.NodeID <= 0 || req.Outbound == nil {
		writeJSONError(w, http.StatusBadRequest, "node_id 和 outbound 为必填项")
		return
	}

	outboundTag, _ := req.Outbound["tag"].(string)
	outboundTag = strings.TrimSpace(outboundTag)
	if !validUserOutboundTagPattern.MatchString(outboundTag) {
		writeJSONError(w, http.StatusBadRequest, "outbound tag 仅支持 1-48 位字母、数字和连字符")
		return
	}
	if err := validateUserOutboundConfig(ctx, req.Outbound); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if existingOutbounds, lerr := h.repo.GetUserOutbounds(ctx, username); lerr == nil && len(existingOutbounds) >= maxUserOutboundsPerUser {
		writeJSONError(w, http.StatusForbidden, fmt.Sprintf("个人自定义出站数量已达上限 (%d)", maxUserOutboundsPerUser))
		return
	}

	// 校验节点属于用户的套餐
	node, serverID, err := h.validateNodeAccess(ctx, username, req.NodeID)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	leasedCtx, release, ok := acquireRemoteServerMutationLeaseHTTP(w, h.repo, ctx, serverID)
	if !ok {
		return
	}
	defer release()
	ctx = leasedCtx
	node, lockedServerID, err := h.validateNodeAccess(ctx, username, req.NodeID)
	if err != nil || lockedServerID != serverID {
		writeJSONError(w, http.StatusConflict, "节点授权或所属服务器发生变化,请重试")
		return
	}

	// 获取用户在该入站中的 email
	email, err := h.getUserEmailForInbound(ctx, username, serverID, node.InboundTag)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// 为出站 tag 添加用户前缀，防止冲突
	namespacedTag := fmt.Sprintf("user_%s_%s", username, outboundTag)
	req.Outbound["tag"] = namespacedTag

	// 1. 添加出站到子服务器
	outboundBody, _ := json.Marshal(map[string]interface{}{
		"action":   "add",
		"outbound": req.Outbound,
	})
	result, err := h.remoteManage.forwardToRemoteServer(ctx, serverID, "POST", "/api/child/outbounds", outboundBody)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("添加出站失败: %v", err))
		return
	}

	var outboundResp map[string]interface{}
	json.Unmarshal(result, &outboundResp)
	if success, _ := outboundResp["success"].(bool); !success {
		msg, _ := outboundResp["error"].(string)
		if msg == "" {
			msg, _ = outboundResp["message"].(string)
		}
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("添加出站失败: %s", msg))
		return
	}

	// 2. 添加路由规则：user=[email] + inboundTag → outboundTag
	rule := map[string]interface{}{
		"type":        "field",
		"user":        []string{email},
		"inboundTag":  []string{node.InboundTag},
		"outboundTag": namespacedTag,
	}
	routingBody, _ := json.Marshal(map[string]interface{}{
		"action": "add_rule",
		"rule":   rule,
	})
	routingLock := acquireRoutingMutateLock(serverID)
	routingResult, err := h.remoteManage.forwardToRemoteServer(ctx, serverID, "POST", "/api/child/routing", routingBody)
	routingLock.Unlock()
	if err != nil {
		h.rollbackAddedUserOutbound(ctx, serverID, email, namespacedTag)
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("添加路由规则失败: %v", err))
		return
	}
	var routingResp map[string]interface{}
	if err := json.Unmarshal(routingResult, &routingResp); err != nil {
		h.rollbackAddedUserOutbound(ctx, serverID, email, namespacedTag)
		writeJSONError(w, http.StatusBadGateway, "添加路由规则返回无效")
		return
	}
	if success, _ := routingResp["success"].(bool); !success {
		h.rollbackAddedUserOutbound(ctx, serverID, email, namespacedTag)
		writeJSONError(w, http.StatusBadGateway, "添加路由规则未被 Agent 确认")
		return
	}

	// 3. 保存记录
	outboundJSON, _ := json.Marshal(req.Outbound)
	if err := h.repo.SaveUserOutbound(ctx, storage.UserOutbound{
		Username:     username,
		ServerID:     serverID,
		InboundTag:   node.InboundTag,
		OutboundTag:  namespacedTag,
		OutboundJSON: string(outboundJSON),
	}); err != nil {
		h.rollbackAddedUserOutbound(ctx, serverID, email, namespacedTag)
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("保存出站记录失败: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":      true,
		"message":      "出站添加成功",
		"outbound_tag": namespacedTag,
	})
}

type removeOutboundRequest struct {
	NodeID      int64  `json:"node_id"`
	OutboundTag string `json:"outbound_tag"`
}

func (h *UserNodesHandler) handleRemoveOutbound(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req removeOutboundRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体格式错误")
		return
	}
	if req.NodeID <= 0 || req.OutboundTag == "" {
		writeJSONError(w, http.StatusBadRequest, "node_id 和 outbound_tag 为必填项")
		return
	}

	// 校验节点属于用户的套餐
	node, serverID, err := h.validateNodeAccess(ctx, username, req.NodeID)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	leasedCtx, release, ok := acquireRemoteServerMutationLeaseHTTP(w, h.repo, ctx, serverID)
	if !ok {
		return
	}
	defer release()
	ctx = leasedCtx
	node, lockedServerID, err := h.validateNodeAccess(ctx, username, req.NodeID)
	if err != nil || lockedServerID != serverID {
		writeJSONError(w, http.StatusConflict, "节点授权或所属服务器发生变化,请重试")
		return
	}

	// 校验出站记录属于该用户
	existing, err := h.repo.GetUserOutbound(ctx, username, serverID, req.OutboundTag)
	if err != nil || existing == nil {
		writeJSONError(w, http.StatusNotFound, "出站记录不存在")
		return
	}

	// 获取用户 email 用于匹配路由规则
	email, _ := h.getUserEmailForInbound(ctx, username, serverID, node.InboundTag)

	// 1. 先删除路由规则（通过匹配 user+outboundTag）
	if email != "" {
		if err := h.removeRoutingRule(ctx, serverID, email, req.OutboundTag); err != nil {
			writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("删除路由规则失败: %v", err))
			return
		}
	}

	// 2. 删除出站
	removeBody, _ := json.Marshal(map[string]interface{}{
		"action": "remove",
		"tag":    req.OutboundTag,
	})
	removeResult, err := h.remoteManage.forwardToRemoteServer(ctx, serverID, "POST", "/api/child/outbounds", removeBody)
	if err == nil {
		err = applyAgentConfigMutationACK(ctx, h.remoteManage, serverID, "UserOutboundRemove", removeResult)
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("删除出站失败: %v", err))
		return
	}

	// 3. 删除数据库记录
	if err := h.repo.DeleteUserOutbound(ctx, username, serverID, req.OutboundTag); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("删除出站记录失败: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "出站删除成功",
	})
}

// HandleListOutbounds GET /api/user/nodes/outbounds — 查看用户添加的所有出站
func (h *UserNodesHandler) HandleListOutbounds(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	ctx := r.Context()
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	outbounds, err := h.repo.GetUserOutbounds(ctx, username)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "获取出站列表失败")
		return
	}

	type outboundInfo struct {
		ID          int64                  `json:"id"`
		ServerID    int64                  `json:"server_id"`
		InboundTag  string                 `json:"inbound_tag"`
		OutboundTag string                 `json:"outbound_tag"`
		Outbound    map[string]interface{} `json:"outbound"`
		CreatedAt   string                 `json:"created_at"`
	}

	var items []outboundInfo
	for _, o := range outbounds {
		var outboundConfig map[string]interface{}
		json.Unmarshal([]byte(o.OutboundJSON), &outboundConfig)
		items = append(items, outboundInfo{
			ID:          o.ID,
			ServerID:    o.ServerID,
			InboundTag:  o.InboundTag,
			OutboundTag: o.OutboundTag,
			Outbound:    outboundConfig,
			CreatedAt:   o.CreatedAt.Format("2006-01-02 15:04:05"),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":   true,
		"outbounds": items,
	})
}

// validateNodeAccess 校验节点属于用户套餐，返回节点信息和服务器ID
func (h *UserNodesHandler) validateNodeAccess(ctx context.Context, username string, nodeID int64) (storage.Node, int64, error) {
	user, err := h.repo.GetUser(ctx, username)
	if err != nil {
		return storage.Node{}, 0, fmt.Errorf("获取用户失败")
	}
	if !user.IsActive {
		return storage.Node{}, 0, fmt.Errorf("账号已停用")
	}
	found := false
	packageAllowed := packageAssignmentActive(user, time.Now())
	if packageAllowed {
		if overLimit, limitErr := h.repo.IsUserOverLimit(ctx, username); limitErr != nil || overLimit {
			packageAllowed = false
		}
	}
	if packageAllowed {
		if pkg, packageErr := h.repo.GetPackage(ctx, user.PackageID); packageErr == nil && pkg != nil {
			pkgQuota, quotaErr := evaluatePackageQuotaState(ctx, h.repo, &user, pkg)
			if quotaErr == nil && !pkgQuota.PackageOver && !pkgQuota.NodeModuleOver && !pkgQuota.SubscribeNodeDenied[nodeID] {
				usage, usageErr := h.repo.GetUserNodeTraffic(ctx, username, []int64{nodeID}, pkg)
				if usageErr == nil && !userNodeTrafficExceeded(&user, pkg, usage, nodeID) {
					for _, nid := range pkg.Nodes {
						if nid == nodeID {
							found = true
							break
						}
					}
					if !found && len(pkg.SubscribeFileIDs) > 0 {
						_, subNodeIDs := h.repo.GetPackageSubscribeNodeMap(ctx, pkg.SubscribeFileIDs)
						for _, nid := range subNodeIDs {
							if nid == nodeID {
								found = true
								break
							}
						}
					}
				}
			}
		}
	}
	if !found {
		found = hasEffectiveManagedNodeAccess(ctx, h.repo, username, nodeID)
	}
	if !found {
		directNodeIDs, directErr := h.repo.ListEffectiveDirectNodeIDs(ctx, username, time.Now().UTC())
		if directErr != nil {
			return storage.Node{}, 0, fmt.Errorf("获取固定授权节点失败")
		}
		for _, directNodeID := range directNodeIDs {
			if directNodeID == nodeID {
				found = true
				break
			}
		}
	}
	if !found {
		return storage.Node{}, 0, fmt.Errorf("您无权使用该节点")
	}

	node, err := h.repo.GetNodeByID(ctx, nodeID)
	if err != nil {
		return storage.Node{}, 0, fmt.Errorf("节点不存在")
	}
	if !node.Enabled {
		return storage.Node{}, 0, fmt.Errorf("节点已停用")
	}
	if node.InboundTag == "" || node.OriginalServer == "" {
		return storage.Node{}, 0, fmt.Errorf("该节点未关联远程服务器")
	}

	server, err := h.repo.GetRemoteServerByName(ctx, node.OriginalServer)
	if err != nil {
		return storage.Node{}, 0, fmt.Errorf("远程服务器不存在: %s", node.OriginalServer)
	}

	return node, server.ID, nil
}

// getUserEmailForInbound 获取用户在指定服务器入站中的 email
func (h *UserNodesHandler) getUserEmailForInbound(ctx context.Context, username string, serverID int64, inboundTag string) (string, error) {
	cfg, err := h.repo.GetUserInboundConfig(ctx, username, serverID, inboundTag)
	if err != nil {
		return "", fmt.Errorf("未找到用户在该节点的凭据，请确认套餐已正确分配")
	}

	var cred map[string]interface{}
	if err := json.Unmarshal([]byte(cfg.CredentialJSON), &cred); err != nil {
		return "", fmt.Errorf("解析凭据失败")
	}

	email, _ := cred["email"].(string)
	if email == "" {
		// socks/http 协议使用 user 字段
		email, _ = cred["user"].(string)
	}
	if email == "" {
		return "", fmt.Errorf("凭据中未找到 email")
	}

	return email, nil
}

// removeRoutingRule 从子服务器的路由配置中删除匹配的规则
func (h *UserNodesHandler) removeRoutingRule(ctx context.Context, serverID int64, email, outboundTag string) error {
	return removeRoutingRulesMatchingHot(ctx, h.remoteManage, serverID, "remove user outbound rule", func(rule map[string]interface{}) bool {
		ruleOutbound, _ := rule["outboundTag"].(string)
		if ruleOutbound != outboundTag {
			return false
		}
		switch users := rule["user"].(type) {
		case []interface{}:
			for _, rawUser := range users {
				if user, _ := rawUser.(string); user == email {
					return true
				}
			}
		case []string:
			for _, user := range users {
				if user == email {
					return true
				}
			}
		}
		return false
	})
}

func (h *UserNodesHandler) rollbackAddedOutbound(ctx context.Context, serverID int64, outboundTag string) {
	removeBody, _ := json.Marshal(map[string]interface{}{"action": "remove", "tag": outboundTag})
	if response, err := h.remoteManage.forwardToRemoteServer(ctx, serverID, "POST", "/api/child/outbounds", removeBody); err != nil {
		log.Printf("[UserNodes] rollback outbound %s on server %d failed: %v", outboundTag, serverID, err)
	} else if err := applyAgentConfigMutationACK(ctx, h.remoteManage, serverID, "UserOutboundRollback", response); err != nil {
		log.Printf("[UserNodes] rollback outbound %s on server %d was not acknowledged: %v", outboundTag, serverID, err)
	}
}

func (h *UserNodesHandler) rollbackAddedUserOutbound(ctx context.Context, serverID int64, email, outboundTag string) {
	if err := h.removeRoutingRule(ctx, serverID, email, outboundTag); err != nil {
		log.Printf("[UserNodes] rollback routing rule for outbound %s on server %d failed: %v", outboundTag, serverID, err)
	}
	h.rollbackAddedOutbound(ctx, serverID, outboundTag)
}

type PublicNodeResponseItem struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	CountryCode string   `json:"country_code"`
	Enabled     bool     `json:"enabled"`
	Online      bool     `json:"online"`
	Tags        []string `json:"tags"`
	Link        string   `json:"link,omitempty"`
}

// HandlePublicNodes GET /api/user/nodes/public — 返回用户专享、脱敏并经过安全过滤的节点列表
func (h *UserNodesHandler) HandlePublicNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	ctx := r.Context()
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	isAdmin := userIsAdmin(ctx, h.repo, username)
	var rawNodes []storage.Node
	if isAdmin {
		adminNodes, err := h.repo.ListNodes(ctx, username)
		if err == nil {
			for _, n := range adminNodes {
				if n.Enabled && (n.NodeType == "" || n.NodeType == "physical") {
					rawNodes = append(rawNodes, n)
				}
			}
		}
	} else {
		resolvedIDs, err := ResolveEffectiveUserNodeIDs(ctx, h.repo, username, time.Now().UTC())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "获取有效节点失败")
			return
		}
		for _, nodeID := range resolvedIDs {
			if node, err := h.repo.GetNodeByID(ctx, nodeID); err == nil {
				rawNodes = append(rawNodes, node)
			}
		}
		rawNodes = substituteNodesForUser(ctx, h.repo, username, rawNodes)
	}

	servers, _ := h.repo.ListRemoteServers(ctx)
	serverMap := make(map[string]storage.RemoteServer, len(servers))
	for _, s := range servers {
		serverMap[s.Name] = s
	}

	uriProducer := substore.NewURIProducer()
	var list []PublicNodeResponseItem
	for _, node := range rawNodes {
		cc := inferCountryCodeFromName(node.NodeName)
		if cc == "UN" && len(node.Tag) == 2 {
			cc = strings.ToUpper(node.Tag)
		}
		isOnline := node.Enabled
		serverDomain := ""
		if s, ok := serverMap[node.OriginalServer]; ok {
			if geo := resolveServerCountryCode(ctx, h.repo, s); geo != "" {
				cc = geo
			}
			isOnline = node.Enabled && (s.Status == "online" || s.Status == "connected")
			serverDomain = s.Domain
		}

		tags := node.Tags
		if len(tags) == 0 && node.Tag != "" {
			tags = []string{node.Tag}
		}

		safeLink := ""
		if item, uerr := makeNodeURIItem(username, node, uriProducer, serverDomain); uerr == nil && item.URI != "" {
			safeLink = item.URI
		} else if isAdmin {
			lower := strings.ToLower(strings.TrimSpace(node.RawURL))
			if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
				safeLink = node.RawURL
			}
		}

		list = append(list, PublicNodeResponseItem{
			ID:          node.ID,
			Name:        node.NodeName,
			Protocol:    node.Protocol,
			CountryCode: cc,
			Enabled:     node.Enabled,
			Online:      isOnline,
			Tags:        tags,
			Link:        safeLink,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"nodes":   list,
	})
}
