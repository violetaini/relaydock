package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/violetaini/relaydock/internal/logger"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/proxyparser"
	"github.com/violetaini/relaydock/internal/proxyparser/substore"
	"github.com/violetaini/relaydock/internal/safefetch"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/util"
	"gopkg.in/yaml.v3"
)

// ConvertNilToEmptyStringInMap 递归地将 nil 值转换为映射中的空字符串
func convertNilToEmptyStringInMap(m map[string]any) {
	for k, v := range m {
		if v == nil {
			m[k] = ""
		} else if subMap, ok := v.(map[string]any); ok {
			convertNilToEmptyStringInMap(subMap)
		} else if slice, ok := v.([]any); ok {
			for i, item := range slice {
				if item == nil {
					slice[i] = ""
				} else if itemMap, ok := item.(map[string]any); ok {
					convertNilToEmptyStringInMap(itemMap)
				}
			}
		}
	}
}

// Legacy YAML files are persistent subscription snapshots. WireGuard client
// identities are rendered from the encrypted database on demand, so writing a
// hydrated WireGuard config here would create a second plaintext copy on disk.
func shouldSyncNodeToLegacyYAML(node storage.Node) bool {
	return node.ClashConfig != "" && !strings.EqualFold(strings.TrimSpace(node.Protocol), "wireguard")
}

// 安全地进行 URL 解码，解码失败时返回原字符串
func safeURLDecode(s string) string {
	if s == "" {
		return s
	}
	decoded, err := url.QueryUnescape(s)
	if err != nil {
		return s
	}
	return decoded
}

// decodeProxyURLFields 对代理节点中可能包含 URL 编码的字段进行解码
// 主要处理 path、host 等字段，支持 ws-opts、h2-opts、grpc-opts 等传输层配置
func decodeProxyURLFields(proxy map[string]any) {
	// 处理 ws-opts
	if wsOpts, ok := proxy["ws-opts"].(map[string]any); ok {
		if path, ok := wsOpts["path"].(string); ok {
			wsOpts["path"] = safeURLDecode(path)
		}
		if headers, ok := wsOpts["headers"].(map[string]any); ok {
			if host, ok := headers["Host"].(string); ok {
				headers["Host"] = safeURLDecode(host)
			}
		}
	}

	// 处理 h2-opts
	if h2Opts, ok := proxy["h2-opts"].(map[string]any); ok {
		if path, ok := h2Opts["path"].(string); ok {
			h2Opts["path"] = safeURLDecode(path)
		}
		if host, ok := h2Opts["host"].(string); ok {
			h2Opts["host"] = safeURLDecode(host)
		}
		// host 也可能是数组
		if hosts, ok := h2Opts["host"].([]any); ok {
			for i, h := range hosts {
				if hs, ok := h.(string); ok {
					hosts[i] = safeURLDecode(hs)
				}
			}
		}
	}

	// 处理 grpc-opts
	if grpcOpts, ok := proxy["grpc-opts"].(map[string]any); ok {
		if serviceName, ok := grpcOpts["grpc-service-name"].(string); ok {
			grpcOpts["grpc-service-name"] = safeURLDecode(serviceName)
		}
	}

	// 处理顶层的 path 和 host 字段（某些协议可能直接放在顶层）
	if path, ok := proxy["path"].(string); ok {
		proxy["path"] = safeURLDecode(path)
	}
	if host, ok := proxy["host"].(string); ok {
		proxy["host"] = safeURLDecode(host)
	}

	// 处理 sni 和 servername 字段（TLS 相关）
	if sni, ok := proxy["sni"].(string); ok {
		proxy["sni"] = safeURLDecode(sni)
	}
	if servername, ok := proxy["servername"].(string); ok {
		proxy["servername"] = safeURLDecode(servername)
	}
}

type nodesHandler struct {
	repo            *storage.TrafficRepository
	subscribeDir    string
	yamlSyncManager *YAMLSyncManager
	remoteManage    *RemoteManageHandler
	fetchClient     *http.Client
}

// 返回一个管理代理节点的仅管理处理程序。
func NewNodesHandler(repo *storage.TrafficRepository, subscribeDir string, remoteManage *RemoteManageHandler) http.Handler {
	if repo == nil {
		panic("nodes handler requires repository")
	}

	return &nodesHandler{
		repo:            repo,
		subscribeDir:    subscribeDir,
		yamlSyncManager: NewYAMLSyncManager(subscribeDir, repo),
		remoteManage:    remoteManage,
		fetchClient:     safefetch.NewClient(30*time.Second, maxSubscriptionBytes),
	}
}

// fetchNodeForAccess 按权限获取节点:管理员可取任意节点,普通用户只能取自己创建的(否则 NotFound)。
func (h *nodesHandler) fetchNodeForAccess(ctx context.Context, id int64, username string, isAdmin bool) (storage.Node, error) {
	if isAdmin {
		return h.repo.GetNodeByID(ctx, id)
	}
	return h.repo.GetNode(ctx, id, username)
}

// deleteNodeForAccess 按权限删除节点:管理员可删任意,普通用户只能删自己的。
func (h *nodesHandler) deleteNodeForAccess(ctx context.Context, id int64, username string, isAdmin bool, expectedMutationID string) error {
	if isAdmin {
		return h.repo.DeleteNodeByIDIfMutation(ctx, id, expectedMutationID)
	}
	return h.repo.DeleteNodeIfMutation(ctx, id, username, expectedMutationID)
}

func (h *nodesHandler) acquireNodeDeletionLease(w http.ResponseWriter, r *http.Request, nodeIDs []int64) (func(), bool) {
	release, err := h.repo.AcquireNodeDeletionLease(r.Context(), nodeIDs)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeHasActiveDirectGrant) {
			status = http.StatusConflict
		}
		writeError(w, status, err)
		return nil, false
	}
	return release, true
}

func (h *nodesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/admin/nodes")
	path = strings.Trim(path, "/")

	// 普通用户开放:列表 / 单节点分享 URI / 标签 / 解析订阅 / 批量导入(自己的外部节点) / 查看关联入站。
	// 仅管理员:手动单个新增、改名/改标签/改服务器/改配置、删除/清空/批量删改
	//（这些写操作会同步到共享 YAML 订阅文件,影响管理员)。
	isAdmin := userIsAdmin(r.Context(), h.repo, auth.UsernameFromContext(r.Context()))
	denyNonAdmin := func() bool {
		if !isAdmin {
			writeError(w, http.StatusForbidden, errors.New("该操作仅管理员可用"))
			return true
		}
		return false
	}

	switch {
	case path == "" && r.Method == http.MethodGet:
		h.handleList(w, r)
	case path == "" && r.Method == http.MethodPost:
		if denyNonAdmin() {
			return
		}
		h.handleCreate(w, r)
	case path == "batch" && r.Method == http.MethodPost:
		h.handleBatchCreate(w, r)
	case path == "fetch-subscription" && r.Method == http.MethodPost:
		h.handleFetchSubscription(w, r)
	case path == "parse-uris" && r.Method == http.MethodPost:
		h.handleParseURIs(w, r)
	case strings.HasSuffix(path, "/related-inbounds") && r.Method == http.MethodGet:
		idSegment := strings.TrimSuffix(path, "/related-inbounds")
		h.handleGetRelatedInbounds(w, r, idSegment)
	case strings.HasSuffix(path, "/uri") && r.Method == http.MethodGet:
		idSegment := strings.TrimSuffix(path, "/uri")
		h.handleGetURI(w, r, idSegment)
	case strings.HasSuffix(path, "/server") && r.Method == http.MethodPut:
		if denyNonAdmin() {
			return
		}
		idSegment := strings.TrimSuffix(path, "/server")
		h.handleUpdateServer(w, r, idSegment)
	case strings.HasSuffix(path, "/restore-server") && r.Method == http.MethodPut:
		if denyNonAdmin() {
			return
		}
		idSegment := strings.TrimSuffix(path, "/restore-server")
		h.handleRestoreServer(w, r, idSegment)
	case strings.HasSuffix(path, "/config") && r.Method == http.MethodPut:
		if denyNonAdmin() {
			return
		}
		idSegment := strings.TrimSuffix(path, "/config")
		h.handleUpdateConfig(w, r, idSegment)
	case strings.HasSuffix(path, "/relay") && r.Method == http.MethodPut:
		if denyNonAdmin() {
			return
		}
		h.handleSetRelay(w, r, strings.TrimSuffix(path, "/relay"))
	case strings.HasSuffix(path, "/relay") && r.Method == http.MethodDelete:
		if denyNonAdmin() {
			return
		}
		h.handleCancelRelay(w, r, strings.TrimSuffix(path, "/relay"))
	case path != "" && path != "batch" && path != "fetch-subscription" && !strings.HasSuffix(path, "/server") && !strings.HasSuffix(path, "/restore-server") && !strings.HasSuffix(path, "/config") && !strings.HasSuffix(path, "/relay") && !strings.HasSuffix(path, "/related-inbounds") && (r.Method == http.MethodPut || r.Method == http.MethodPatch):
		// 普通用户也放行:handleUpdate 内部按归属限制 —— fetchNodeForAccess 只取本人节点(套餐/admin
		// 节点取不到 → 404),且普通用户被强制为"只能改名称"。归属自己的节点(含自建路由出站)可改名。
		h.handleUpdate(w, r, path)
	case path != "" && path != "batch" && path != "fetch-subscription" && !strings.HasSuffix(path, "/relay") && !strings.HasSuffix(path, "/related-inbounds") && r.Method == http.MethodDelete:
		if denyNonAdmin() {
			return
		}
		h.handleDelete(w, r, path)
	case path == "clear" && r.Method == http.MethodPost:
		if denyNonAdmin() {
			return
		}
		h.handleClearAll(w, r)
	case path == "batch-delete" && r.Method == http.MethodPost:
		if denyNonAdmin() {
			return
		}
		h.handleBatchDelete(w, r)
	case path == "batch-rename" && r.Method == http.MethodPost:
		if denyNonAdmin() {
			return
		}
		h.handleBatchRename(w, r)
	case path == "tags" && r.Method == http.MethodGet:
		h.handleListTags(w, r)
	case path != "" && !strings.Contains(path, "/") && path != "batch" && path != "fetch-subscription" && path != "clear" && path != "batch-delete" && path != "batch-rename" && r.Method == http.MethodGet:
		h.handleGetSingle(w, r, path)
	default:
		allowed := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
		methodNotAllowed(w, allowed...)
	}
}

func (h *nodesHandler) handleGetURI(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}
	nodeID, err := strconv.ParseInt(strings.Trim(idSegment, "/"), 10, 64)
	if err != nil || nodeID <= 0 {
		writeBadRequest(w, "无效的节点 ID")
		return
	}

	var node storage.Node
	if userIsAdmin(r.Context(), h.repo, username) {
		node, err = h.repo.GetNodeByID(r.Context(), nodeID)
		if err != nil {
			writeError(w, http.StatusNotFound, errors.New("节点不存在"))
			return
		}
	} else {
		visible, listErr := collectUserVisibleNodes(r.Context(), h.repo, username)
		if listErr != nil {
			writeError(w, http.StatusInternalServerError, listErr)
			return
		}
		visible = substituteNodesForUser(r.Context(), h.repo, username, visible)
		found := false
		for _, candidate := range visible {
			if candidate.ID == nodeID {
				node = candidate
				found = true
				break
			}
		}
		if !found {
			writeError(w, http.StatusNotFound, errors.New("节点不存在或当前用户无权访问"))
			return
		}
	}

	serverDomain := ""
	if isDatabaseManagedNode(&node) {
		server, lookupErr := h.repo.GetRemoteServerByName(r.Context(), node.OriginalServer)
		if lookupErr != nil && !errors.Is(lookupErr, storage.ErrRemoteServerNotFound) {
			writeError(w, http.StatusInternalServerError, errors.New("读取服务器节点域名失败"))
			return
		}
		if server != nil {
			serverDomain = server.Domain
		}
	}
	item, err := makeNodeURIItem(username, node, substore.NewURIProducer(), serverDomain)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (h *nodesHandler) handleList(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	// 数据隔离:管理员看全部节点,但屏蔽"普通用户私有"节点。
	// 反向过滤逻辑:只有当节点 username 属于现存普通用户时才屏蔽;
	// admin 用户/legacy "admin" 字面字符串/已不存在的用户名 → 一律保留。
	//
	// 例外:?include_private=1 — 套餐管理 tooltip / 节点关联 dialog 等需要 id→name 全量映射,
	// 不能漏 routed_owner='user' 子节点或用户私有节点,否则 tooltip 显示成 "node-272" 这种 fallback。
	// 仅 admin 视角生效(普通用户走下面 user 路径,不进这个 if)。
	if userIsAdmin(r.Context(), h.repo, username) {
		nodes, err := h.repo.ListAllNodes(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		nodes = filterNodesExcludingRecycled(r.Context(), h.repo, nodes)
		if r.URL.Query().Get("include_private") == "1" {
			respondJSON(w, http.StatusOK, map[string]any{"nodes": convertAdminNodes(r.Context(), h.repo, nodes)})
			return
		}
		nonAdmins, err := h.repo.ListNonAdminUsernames(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		filtered := make([]storage.Node, 0, len(nodes))
		for _, n := range nodes {
			if nonAdmins[n.Username] {
				continue
			}
			filtered = append(filtered, n)
		}
		respondJSON(w, http.StatusOK, map[string]any{"nodes": convertAdminNodes(r.Context(), h.repo, filtered)})
		return
	}

	// 普通用户:自己导入的节点 + 绑定套餐内的节点(只读)。
	nodes, err := collectUserVisibleNodes(r.Context(), h.repo, username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	// Keep authorization and credential readiness separate. An authorized node
	// stays visible while provisioning is pending, but its owner credential is
	// never returned. Ready nodes carry the user's substituted credential.
	authorizedNodes := nodes
	nodes = substituteNodesForUser(r.Context(), h.repo, username, authorizedNodes)
	readyByID := make(map[int64]bool, len(nodes))
	for _, node := range nodes {
		readyByID[node.ID] = true
	}

	// 节点级倍率:根据用户绑定套餐查 multiplier(routed 子节点用 parent 回退),仅当 != 1 时写入响应
	dto := convertNodes(nodes)
	// 安全:普通用户视角绝不暴露中转节点的真实源站地址。clash/parsed 的 server/port 已是中转地址,
	// relay_orig_*(被中转替换掉的真实地址)只供 admin 管理/取消中转。剥离后前端 relay_orig_server
	// 为空 → 不显示"原服务器"行,只显示中转地址。
	for i := range dto {
		dto[i].CredentialState = "ready"
		dto[i].RelayOrigServer = ""
		dto[i].RelayOrigPort = 0
	}
	for _, node := range authorizedNodes {
		if readyByID[node.ID] {
			continue
		}
		// Preserve only non-secret inventory metadata. Empty configs also keep
		// QR/config/subscription paths fail closed until provisioning succeeds.
		node.RawURL = ""
		node.ClashConfig = ""
		node.ParsedConfig = ""
		node.RelayOrigServer = ""
		node.RelayOrigPort = 0
		pending := convertNode(node)
		pending.ManagedMultiUser = false
		pending.CredentialState = "pending"
		dto = append(dto, pending)
	}
	if user, uerr := h.repo.GetUser(r.Context(), username); uerr == nil && packageAssignmentActive(user, time.Now()) {
		if pkg, perr := h.repo.GetPackage(r.Context(), user.PackageID); perr == nil && pkg != nil && len(pkg.NodeMultipliers) > 0 {
			for i := range dto {
				m := pkg.MultiplierForNode(dto[i].ID)
				if m != 1.0 {
					dto[i].Multiplier = m
				}
			}
		}
	}
	populateNodesTraffic(r.Context(), h.repo, dto, nodes, nil)
	respondJSON(w, http.StatusOK, map[string]any{
		"nodes": dto,
	})
}

// prepareImportedNode enforces the trust boundary between ordinary imports and
// nodes managed by an Agent. Imports are subscription inventory only: matching
// a managed server's hostname never grants ownership of an Xray inbound.
func (h *nodesHandler) prepareImportedNode(_ context.Context, node *storage.Node, _ bool) {
	if node == nil {
		return
	}
	node.ClashConfig, _, _, _ = sanitizeManagedShadowsocksConfig(node.ClashConfig)
	node.ParsedConfig, _, _, _ = sanitizeManagedShadowsocksConfig(node.ParsedConfig)
	node.OriginalServer = ""
	node.InboundTag = ""
	node.InboundMutationID = ""
	node.ChainProxyNodeID = nil
}

func managedShadowsocksConfigCipher(config map[string]any) string {
	cipher, _ := config["cipher"].(string)
	if strings.TrimSpace(cipher) == "" {
		cipher, _ = config["method"].(string)
	}
	return strings.ToLower(strings.TrimSpace(cipher))
}

func isClassicManagedShadowsocksCipher(cipher string) bool {
	switch strings.ToLower(strings.TrimSpace(cipher)) {
	case "aes-128-gcm", "aes-256-gcm":
		return true
	default:
		return false
	}
}

// sanitizeManagedShadowsocksConfig removes server-owned metadata from a JSON
// config before it crosses an API trust boundary. The returned marker flag is
// true only for the exact boolean value written by managed-node reconciliation.
func sanitizeManagedShadowsocksConfig(raw string) (sanitized string, marker bool, cipher string, valid bool) {
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil || config == nil {
		return raw, false, "", false
	}

	cipher = managedShadowsocksConfigCipher(config)
	marker, markerPresent := storage.ManagedMarkerValue(config)
	if !markerPresent {
		return raw, marker, cipher, true
	}

	storage.DeleteManagedMarker(config)
	encoded, err := json.Marshal(config)
	if err != nil {
		return raw, false, cipher, false
	}
	return string(encoded), marker, cipher, true
}

func setManagedShadowsocksMarker(raw string) string {
	var config map[string]any
	if err := json.Unmarshal([]byte(raw), &config); err != nil || config == nil {
		return raw
	}
	storage.SetManagedMarker(config)
	encoded, err := json.Marshal(config)
	if err != nil {
		return raw
	}
	return string(encoded)
}

func hasTrustedManagedShadowsocksCapability(node storage.Node) bool {
	_, marker, cipher, valid := sanitizeManagedShadowsocksConfig(node.ClashConfig)
	nodeType := strings.ToLower(strings.TrimSpace(node.NodeType))
	if nodeType == "" {
		nodeType = "physical"
	}
	return valid && marker && isClassicManagedShadowsocksCipher(cipher) &&
		canonicalManagedProtocol(node.Protocol) == "shadowsocks" &&
		nodeType == "physical" && isDatabaseManagedNode(&node)
}

func hasTrustedManagedChitandaCapability(node storage.Node) bool {
	_, marker, _, valid := sanitizeManagedShadowsocksConfig(node.ClashConfig)
	nodeType := strings.ToLower(strings.TrimSpace(node.NodeType))
	if nodeType == "" {
		nodeType = "physical"
	}
	return valid && marker &&
		(canonicalManagedProtocol(node.Protocol) == "chitanda" || canonicalManagedProtocol(node.Protocol) == "tsubasa") &&
		nodeType == "physical" && isDatabaseManagedNode(&node)
}

// prepareManagedNodeConfigUpdate strips any client-supplied marker. A trusted
// marker survives only when a server-bound physical classic-AES, Chitanda, or
// Tsubasa node keeps the same multi-user capability.
func prepareManagedNodeConfigUpdate(existing storage.Node, incomingClash, incomingParsed string) (string, string) {
	_, _, oldCipher, oldValid := sanitizeManagedShadowsocksConfig(existing.ClashConfig)
	cleanClash, _, newCipher, newValid := sanitizeManagedShadowsocksConfig(incomingClash)
	cleanParsed, _, parsedCipher, parsedValid := sanitizeManagedShadowsocksConfig(incomingParsed)

	preserveSS := hasTrustedManagedShadowsocksCapability(existing) && oldValid && newValid &&
		isClassicManagedShadowsocksCipher(oldCipher) && oldCipher == newCipher
	existingProto := canonicalManagedProtocol(existing.Protocol)
	preserveChitanda := hasTrustedManagedChitandaCapability(existing) && oldValid && newValid &&
		(existingProto == "chitanda" || existingProto == "tsubasa")
	if preserveSS || preserveChitanda {
		cleanClash = setManagedShadowsocksMarker(cleanClash)
		if parsedValid && (preserveChitanda || parsedCipher == oldCipher) {
			cleanParsed = setManagedShadowsocksMarker(cleanParsed)
		}
	}
	return cleanClash, cleanParsed
}

func isDatabaseManagedNode(node *storage.Node) bool {
	return node != nil && strings.TrimSpace(node.OriginalServer) != "" && strings.TrimSpace(node.InboundTag) != ""
}

// buildUserCredMapForCreator 给某个用户构造 (server_name, inbound_tag) → credential_json 映射,
// 给 applyUserCredentials 用。从 user_inbound_configs 表拉,跟 PackageSubscribeHandler.buildUserCredentialMap 同源。
//
// 复用点:nodes.go substituteNodesForUser + subscription.go generateFromTemplate(模板订阅) 都用这个。
// 抽成包级函数避免重复 + 也避免漏改一处的安全隐患。
func buildUserCredMapForCreator(ctx context.Context, repo *storage.TrafficRepository, username string) map[credKey]string {
	if username == "" {
		return nil
	}
	userConfigs, err := repo.GetUserInboundConfigs(ctx, username)
	if err != nil || len(userConfigs) == 0 {
		return nil
	}
	servers, err := repo.ListRemoteServers(ctx)
	if err != nil {
		return nil
	}
	idToName := make(map[int64]string, len(servers))
	for _, s := range servers {
		idToName[s.ID] = s.Name
	}
	m := make(map[credKey]string, len(userConfigs))
	for _, cfg := range userConfigs {
		if name, ok := idToName[cfg.ServerID]; ok {
			if credentialJSON, ok := subscriptionCredentialJSON(ctx, repo, cfg); ok {
				m[credKey{name, cfg.InboundTag}] = credentialJSON
			}
		}
	}
	return m
}

// substituteNodesForUser 把节点列表里的 clash_config 替换成该用户视角的版本。
//   - 普通节点:applyUserCredentials 改 uuid / password 等
//   - routed 节点:buildRoutedProxyForUser 用 user_subaccounts 凭据重建(没子账号即 drop)
//
// 受管节点替换/重建失败时必须丢弃，绝不能把 admin 原始凭据作为回退值下发。
// collectUserVisibleNodes 收集某用户可见的节点:自己导入的 + 套餐 pkg.Nodes + 套餐内 shared routed 子节点(去重)。
// 与 handleList 普通用户路径口径一致;不做凭据替换(调用方按需 substituteNodesForUser)。
func collectUserVisibleNodes(ctx context.Context, repo *storage.TrafficRepository, username string) ([]storage.Node, error) {
	nodes, err := repo.ListNodes(ctx, username)
	if err != nil {
		return nil, err
	}
	seen := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		seen[n.ID] = true
	}
	if user, uerr := repo.GetUser(ctx, username); uerr == nil && packageAssignmentActive(user, time.Now()) {
		overLimit, limitErr := repo.IsUserOverLimit(ctx, username)
		if limitErr == nil && !overLimit {
			if pkg, perr := repo.GetPackage(ctx, user.PackageID); perr == nil && pkg != nil {
				for _, nid := range pkg.Nodes {
					if seen[nid] {
						continue
					}
					if pn, nerr := repo.GetNodeByID(ctx, nid); nerr == nil {
						nodes = append(nodes, pn)
						seen[nid] = true
					}
				}
				// 套餐内父节点派生的 shared routed 子节点也随套餐对用户可见(见 handleList 同段注释)。
				if children, cerr := repo.ListSharedRoutedByParentIDs(ctx, pkg.Nodes); cerr == nil {
					for _, cn := range children {
						if seen[cn.ID] {
							continue
						}
						nodes = append(nodes, cn)
						seen[cn.ID] = true
					}
				}
			}
		}
	}
	managedNodeIDs, managedErr := effectiveManagedNodeIDs(ctx, repo, username)
	if managedErr != nil {
		return nil, managedErr
	}
	for _, nodeID := range managedNodeIDs {
		if seen[nodeID] {
			continue
		}
		if node, nodeErr := repo.GetNodeByID(ctx, nodeID); nodeErr == nil {
			nodes = append(nodes, node)
			seen[nodeID] = true
		}
	}
	directNodeIDs, directErr := repo.ListAuthorizedDirectNodeIDs(ctx, username, time.Now().UTC())
	if directErr != nil {
		return nil, directErr
	}
	for _, nodeID := range directNodeIDs {
		if seen[nodeID] {
			continue
		}
		if node, nodeErr := repo.GetNodeByID(ctx, nodeID); nodeErr == nil {
			nodes = append(nodes, node)
			seen[nodeID] = true
		}
	}
	return filterNodesExcludingRecycled(ctx, repo, nodes), nil
}

func filterNodesExcludingRecycled(ctx context.Context, repo *storage.TrafficRepository, nodes []storage.Node) []storage.Node {
	if len(nodes) == 0 || repo == nil {
		return nodes
	}
	_, recycledNames, err := repo.ListRecycledRemoteServerSets(ctx)
	if err != nil || len(recycledNames) == 0 {
		return nodes
	}
	filtered := make([]storage.Node, 0, len(nodes))
	for _, n := range nodes {
		if recycledNames[strings.TrimSpace(n.OriginalServer)] {
			continue
		}
		filtered = append(filtered, n)
	}
	return filtered
}

func substituteNodesForUser(ctx context.Context, repo *storage.TrafficRepository, username string, nodes []storage.Node) []storage.Node {
	if len(nodes) == 0 {
		return nodes
	}
	credMap := buildUserCredMapForCreator(ctx, repo, username)
	if credMap == nil {
		credMap = map[credKey]string{}
	}
	out := make([]storage.Node, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "routed" {
			// routed 节点必须有 active 子账号才能给用户;没的话整个节点过滤掉,
			// 避免把 admin 的 routed 父凭据(uuid)泄露给无权用户。
			proxy, ok := buildRoutedProxyForUser(ctx, repo, n, username)
			if !ok {
				continue
			}
			raw, err := json.Marshal(proxy)
			if err != nil {
				continue
			}
			n.ClashConfig = string(raw)
			n.ParsedConfig = string(raw)
			out = append(out, n)
			continue
		}
		if n.ClashConfig == "" {
			if strings.TrimSpace(n.OriginalServer) != "" || strings.TrimSpace(n.InboundTag) != "" {
				continue
			}
			out = append(out, n)
			continue
		}
		var proxy map[string]any
		if err := json.Unmarshal([]byte(n.ClashConfig), &proxy); err != nil {
			// Managed nodes fail closed: returning an unparsed config would expose
			// the template owner's credential. Personal external nodes remain usable.
			if strings.TrimSpace(n.OriginalServer) == "" && strings.TrimSpace(n.InboundTag) == "" {
				out = append(out, n)
			}
			continue
		}
		if !applyUserCredentials(proxy, n, credMap) {
			continue
		}
		raw, err := json.Marshal(proxy)
		if err != nil {
			continue
		}
		n.ClashConfig = string(raw)
		// Managed nodes persist the owner proxy in both fields. Keep the user
		// response internally consistent so parsed_config cannot expose the owner
		// credential after clash_config has been replaced.
		if strings.TrimSpace(n.OriginalServer) != "" || strings.TrimSpace(n.InboundTag) != "" {
			n.ParsedConfig = string(raw)
		}
		out = append(out, n)
	}
	return out
}

func (h *nodesHandler) handleCreate(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	var req nodeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}
	req.parseChainProxyNodeID()

	// 校验节点名称不为空
	if strings.TrimSpace(req.NodeName) == "" {
		logger.Info("[节点创建] 节点名称为空")
		writeBadRequest(w, "节点名称不能为空")
		return
	}

	// 校验节点名称是否重复（数据库层面）
	exists, err := h.repo.CheckNodeNameExists(r.Context(), req.NodeName, username, 0)
	if err != nil {
		logger.Info("[节点创建] 检查节点名称重复失败", "error", err)
		writeError(w, http.StatusInternalServerError, errors.New("服务器错误"))
		return
	}
	if exists {
		logger.Info("[节点创建] 节点名称重复", "node_name", req.NodeName)
		writeBadRequest(w, fmt.Sprintf("节点名称 \"%s\" 已存在，请使用其他名称", req.NodeName))
		return
	}

	// 校验Clash配置格式
	if req.ClashConfig != "" {
		var clashConfig map[string]interface{}
		if err := json.Unmarshal([]byte(req.ClashConfig), &clashConfig); err != nil {
			logger.Info("[节点创建] Clash配置格式错误", "error", err)
			writeBadRequest(w, "Clash配置格式错误")
			return
		}

		// 确保配置中的name与节点名称一致
		if configName, ok := clashConfig["name"].(string); !ok || configName != req.NodeName {
			logger.Info("[节点创建] 配置name不匹配: 节点名=, 配置名", "node_name", req.NodeName, "param", clashConfig["name"])
			writeBadRequest(w, "Clash配置中的name字段必须与节点名称一致")
			return
		}
	}

	logger.Info("[节点创建] 校验通过 - 节点名称, 用户", "node_name", req.NodeName, "user", username)

	node := storage.Node{
		Username:         username,
		RawURL:           req.RawURL,
		NodeName:         req.NodeName,
		Protocol:         req.Protocol,
		ParsedConfig:     req.ParsedConfig,
		ClashConfig:      req.ClashConfig,
		Enabled:          req.Enabled,
		Tag:              req.Tag,
		Tags:             req.Tags,
		InboundTag:       req.InboundTag,
		ChainProxyNodeID: req.ChainProxyNodeID,
		OutboundPolicy:   req.OutboundPolicy,
	}

	// Manual creation is import-only. Server ownership is established only by
	// the managed-node transaction after an Agent ACK.
	h.prepareImportedNode(r.Context(), &node, userIsAdmin(r.Context(), h.repo, username))

	created, err := h.repo.CreateNode(r.Context(), node)
	if err != nil {
		logger.Info("[节点创建] 数据库创建失败", "error", err)
		writeError(w, http.StatusBadRequest, err)
		return
	}

	logger.Info("[节点创建] 成功 - ID, 节点名称", "id", created.ID, "node_name", created.NodeName)

	respondJSON(w, http.StatusCreated, map[string]any{
		"node": convertNode(created),
	})
}

func (h *nodesHandler) handleBatchCreate(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var req struct {
		Nodes []nodeRequest `json:"nodes"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}

	if len(req.Nodes) == 0 {
		writeBadRequest(w, "节点列表不能为空")
		return
	}
	isAdmin := userIsAdmin(r.Context(), h.repo, username)
	maxBatch := 500
	if !isAdmin {
		maxBatch = 200
	}
	if len(req.Nodes) > maxBatch {
		writeBadRequest(w, fmt.Sprintf("单次最多批量导入 %d 个节点", maxBatch))
		return
	}

	nodes := make([]storage.Node, 0, len(req.Nodes))
	for _, n := range req.Nodes {
		// 允许 Clash 订阅节点没有 RawURL，但必须有 NodeName 和 ClashConfig
		if n.NodeName == "" || n.ClashConfig == "" {
			continue
		}
		nodes = append(nodes, storage.Node{
			Username:     username,
			RawURL:       n.RawURL, // 可以为空（Clash 订阅节点）
			NodeName:     n.NodeName,
			Protocol:     n.Protocol,
			ParsedConfig: n.ParsedConfig,
			ClashConfig:  n.ClashConfig,
			Enabled:      n.Enabled,
			Tag:          n.Tag,
			InboundTag:   n.InboundTag,
		})
	}

	if len(nodes) == 0 {
		writeBadRequest(w, "没有有效的节点可以保存")
		return
	}

	// Batch creation is also import-only; no caller may smuggle a server binding
	// or inbound tag through subscription inventory.
	for i := range nodes {
		h.prepareImportedNode(r.Context(), &nodes[i], isAdmin)
	}

	created, err := h.repo.BatchCreateNodes(r.Context(), nodes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}

	respondJSON(w, http.StatusCreated, map[string]any{
		"nodes": convertNodes(created),
	})
}

func (h *nodesHandler) handleUpdate(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}

	isAdmin := userIsAdmin(r.Context(), h.repo, username)
	existing, err := h.fetchNodeForAccess(r.Context(), id, username, isAdmin)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	// 保存旧节点名称以进行 YAML 同步
	oldNodeName := existing.NodeName

	var req struct {
		nodeRequest
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}
	req.parseChainProxyNodeID()
	if isAdmin && existing.NodeType == "forwarded" && (req.ClashConfig != "" || req.ParsedConfig != "" || req.Protocol != "" || req.RawURL != "") {
		writeBadRequest(w, "转发节点的配置由目标节点继承，请使用转发目标选择器修改")
		return
	}
	if isAdmin && req.hasChainProxyNodeID() && req.ChainProxyNodeID != nil {
		if !isDatabaseManagedNode(&existing) {
			writeBadRequest(w, "导入节点只用于订阅、测速和用户分配，不能设置链式代理")
			return
		}
		target, targetErr := h.repo.GetNodeByID(r.Context(), *req.ChainProxyNodeID)
		if targetErr != nil {
			writeBadRequest(w, "链式代理目标节点不存在")
			return
		}
		if !isDatabaseManagedNode(&target) {
			writeBadRequest(w, "导入节点不能作为链式代理目标")
			return
		}
	}

	// 普通用户:只能改自己节点的「名称」。归属已由 fetchNodeForAccess 限制为本人节点(套餐/admin
	// 节点取不到 → 404)。强制只保留 NodeName、其余字段沿用原节点,防止越权改配置/协议/标签/启用状态。
	if !isAdmin {
		req.nodeRequest = nodeRequest{NodeName: req.NodeName}
		req.Enabled = nil
	}

	if isAdmin && (req.ClashConfig != "" || req.ParsedConfig != "") {
		effectiveClash := req.ClashConfig
		if effectiveClash == "" {
			effectiveClash = existing.ClashConfig
		}
		effectiveParsed := req.ParsedConfig
		if effectiveParsed == "" {
			effectiveParsed = existing.ParsedConfig
		}

		preparedClash, preparedParsed := prepareManagedNodeConfigUpdate(
			existing,
			effectiveClash,
			effectiveParsed,
		)
		if req.ClashConfig != "" {
			req.ClashConfig = preparedClash
		}
		if req.ParsedConfig != "" {
			req.ParsedConfig = preparedParsed
		} else if req.ClashConfig != "" {
			// A cipher change must also clear the capability marker from the
			// stored parsed mirror, even when the request omitted that field.
			existing.ParsedConfig = preparedParsed
		}
	}

	// 如果节点名称被修改，需要校验新名称
	if req.NodeName != "" && req.NodeName != oldNodeName {
		// 校验节点名称不为空
		if strings.TrimSpace(req.NodeName) == "" {
			logger.Info("[节点更新] 节点名称为空")
			writeBadRequest(w, "节点名称不能为空")
			return
		}

		// 校验节点名称是否重复（在节点所有者的命名空间内）
		exists, err := h.repo.CheckNodeNameExists(r.Context(), req.NodeName, existing.Username, id)
		if err != nil {
			logger.Info("[节点更新] 检查节点名称重复失败", "error", err)
			writeError(w, http.StatusInternalServerError, errors.New("服务器错误"))
			return
		}
		if exists {
			logger.Info("[节点更新] 节点名称重复", "node_name", req.NodeName)
			writeBadRequest(w, fmt.Sprintf("节点名称 \"%s\" 已存在，请使用其他名称", req.NodeName))
			return
		}
	}

	// 如果Clash配置被修改，需要校验格式
	if req.ClashConfig != "" {
		var clashConfig map[string]interface{}
		if err := json.Unmarshal([]byte(req.ClashConfig), &clashConfig); err != nil {
			logger.Info("[节点更新] Clash配置格式错误", "error", err)
			writeBadRequest(w, "Clash配置格式错误")
			return
		}

		// 确保配置中的name与节点名称一致
		newNodeName := req.NodeName
		if newNodeName == "" {
			newNodeName = oldNodeName
		}
		if configName, ok := clashConfig["name"].(string); !ok || configName != newNodeName {
			logger.Info("[节点更新] 配置name不匹配: 节点名=, 配置名", "value", newNodeName, "param", clashConfig["name"])
			writeBadRequest(w, "Clash配置中的name字段必须与节点名称一致")
			return
		}
	}

	logger.Info("[节点更新] 校验通过 - 节点ID, 旧名称, 新名称", "value", id, "param", oldNodeName, "node_name", req.NodeName)

	// 更新字段
	if req.RawURL != "" {
		existing.RawURL = req.RawURL
	}
	if req.NodeName != "" {
		existing.NodeName = req.NodeName
	}
	if req.Protocol != "" {
		existing.Protocol = req.Protocol
	}
	if req.ParsedConfig != "" {
		existing.ParsedConfig = req.ParsedConfig
	}
	if req.ClashConfig != "" {
		existing.ClashConfig = req.ClashConfig
	}
	if req.Tag != "" {
		existing.Tag = req.Tag
	}
	// 多标签:前端发了 tags 则覆盖(空数组也是覆盖,代表"全部清空");没发的话保持旧值
	if req.Tags != nil {
		existing.Tags = req.Tags
	}
	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.hasChainProxyNodeID() {
		existing.ChainProxyNodeID = req.ChainProxyNodeID
	}
	outboundPolicyChanged := false
	if isAdmin && req.OutboundPolicy != nil {
		existing.OutboundPolicy = req.OutboundPolicy
		outboundPolicyChanged = true
	}

	updated, err := h.repo.UpdateNode(r.Context(), existing)
	if err != nil {
		logger.Info("[节点更新] 数据库更新失败", "error", err)
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	logger.Info("[节点更新] 数据库更新成功 - 节点ID, 节点名称", "id", updated.ID, "node_name", updated.NodeName)

	response := map[string]any{"node": convertNode(updated)}
	if outboundPolicyChanged && updated.OriginalServer != "" && updated.InboundTag != "" {
		sid, syncErr := resolveServerIDByName(r.Context(), h.repo, updated.OriginalServer)
		if syncErr == nil {
			if sid == 0 || h.remoteManage == nil {
				syncErr = errors.New("服务器不可用")
			} else {
				syncErr = SyncNodeOutboundPolicyHot(r.Context(), h.remoteManage, sid, updated.InboundTag, updated.OutboundPolicy)
			}
		}
		if syncErr != nil {
			logger.Info("[节点更新] 同步出站策略规则失败", "id", updated.ID, "server", updated.OriginalServer, "error", syncErr)
			response["outbound_policy_warning"] = "节点已保存，但出站策略未确认生效。请检查服务器后重试：" + syncErr.Error()
		}
	}

	// 使用同步管理器将节点更改同步到 YAML 文件
	if shouldSyncNodeToLegacyYAML(updated) {
		newNodeName := updated.NodeName
		if err := h.yamlSyncManager.SyncNode(oldNodeName, newNodeName, updated.ClashConfig); err != nil {
			// 记录错误但不要使请求失败
			// 节点更新成功，YAML 同步已尽力
			// 如果需要，您可以在此处添加日志记录
		}
	}

	respondJSON(w, http.StatusOK, response)
}

func (h *nodesHandler) handleUpdateServer(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}

	existing, err := h.fetchNodeForAccess(r.Context(), id, username, userIsAdmin(r.Context(), h.repo, username))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	var req struct {
		Server string `json:"server"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}

	if req.Server == "" {
		writeBadRequest(w, "服务器地址不能为空")
		return
	}

	// 更新前保存原始域名到 OriginalDomain（专用字段，不能用 OriginalServer——那是服务器名/路由键）
	var currentClashConfig map[string]any
	if err := json.Unmarshal([]byte(existing.ClashConfig), &currentClashConfig); err == nil {
		if currentServer, ok := currentClashConfig["server"].(string); ok && currentServer != "" {
			existing.OriginalDomain = currentServer
		}
	}

	// 更新 ParsedConfig 中的 server 字段
	var parsedConfig map[string]any
	if err := json.Unmarshal([]byte(existing.ParsedConfig), &parsedConfig); err == nil {
		parsedConfig["server"] = req.Server
		if updatedParsed, err := json.Marshal(parsedConfig); err == nil {
			existing.ParsedConfig = string(updatedParsed)
		}
	}

	// 更新 ClashConfig 中的 server 字段
	var clashConfig map[string]any
	if err := json.Unmarshal([]byte(existing.ClashConfig), &clashConfig); err == nil {
		clashConfig["server"] = req.Server
		if updatedClash, err := json.Marshal(clashConfig); err == nil {
			existing.ClashConfig = string(updatedClash)
		}
	}

	// OriginalServer is lifecycle ownership, not a guess derived from the
	// client-facing endpoint. Managed nodes keep their server binding when an
	// administrator resolves a hostname, configures a relay, or edits the
	// advertised address. Imported inventory can never gain that binding here.
	if !isDatabaseManagedNode(&existing) {
		existing.OriginalServer = ""
		existing.InboundTag = ""
		existing.InboundMutationID = ""
	}

	updated, err := h.repo.UpdateNode(r.Context(), existing)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	// 使用同步管理器将节点更改同步到 YAML 文件（服务器地址更新）
	if shouldSyncNodeToLegacyYAML(updated) {
		nodeName := updated.NodeName
		if err := h.yamlSyncManager.SyncNode(nodeName, nodeName, updated.ClashConfig); err != nil {
			// 记录错误但不要使请求失败
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"node": convertNode(updated),
	})
}

func (h *nodesHandler) handleRestoreServer(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}

	existing, err := h.fetchNodeForAccess(r.Context(), id, username, userIsAdmin(r.Context(), h.repo, username))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	// 检查原始域名是否存在
	if existing.OriginalDomain == "" {
		writeBadRequest(w, "节点没有保存原始域名")
		return
	}

	// 从 original_domain 恢复服务器地址
	originalServer := existing.OriginalDomain

	// 更新 ParsedConfig 中的 server 字段
	var parsedConfig map[string]any
	if err := json.Unmarshal([]byte(existing.ParsedConfig), &parsedConfig); err == nil {
		parsedConfig["server"] = originalServer
		if updatedParsed, err := json.Marshal(parsedConfig); err == nil {
			existing.ParsedConfig = string(updatedParsed)
		}
	}

	// 更新 ClashConfig 中的 server 字段
	var clashConfig map[string]any
	if err := json.Unmarshal([]byte(existing.ClashConfig), &clashConfig); err == nil {
		clashConfig["server"] = originalServer
		if updatedClash, err := json.Marshal(clashConfig); err == nil {
			existing.ClashConfig = string(updatedClash)
		}
	}

	// 恢复后清除 original_domain（OriginalServer 路由键保持不变）
	existing.OriginalDomain = ""

	updated, err := h.repo.UpdateNode(r.Context(), existing)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	// 使用同步管理器将节点更改同步到 YAML 文件（恢复服务器地址）
	if shouldSyncNodeToLegacyYAML(updated) {
		nodeName := updated.NodeName
		if err := h.yamlSyncManager.SyncNode(nodeName, nodeName, updated.ClashConfig); err != nil {
			// 记录错误但不要使请求失败
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"node": convertNode(updated),
	})
}

// clashConfigServerPort 从 clash/parsed JSON 串里读出 server + port。ok=false 表示解析失败或缺 server。
func clashConfigServerPort(cfgJSON string) (server string, port int, ok bool) {
	var m map[string]any
	if json.Unmarshal([]byte(cfgJSON), &m) != nil {
		return "", 0, false
	}
	server, _ = m["server"].(string)
	switch v := m["port"].(type) {
	case float64:
		port = int(v)
	case int:
		port = v
	}
	if server == "" {
		return "", 0, false
	}
	return server, port, true
}

// setClashConfigServerPort 把 clash/parsed JSON 串的 server/port 改成给定值,返回新串。
// 解析失败则原样返回(不破坏配置);port<=0 时只改 server、不动 port。
func setClashConfigServerPort(cfgJSON, server string, port int) string {
	var m map[string]any
	if json.Unmarshal([]byte(cfgJSON), &m) != nil {
		return cfgJSON
	}
	m["server"] = server
	if port > 0 {
		m["port"] = port
	}
	b, err := json.Marshal(m)
	if err != nil {
		return cfgJSON
	}
	return string(b)
}

// applyRelayToNode 给节点挂中转:首次设置时把当前 clash 的 server/port 记为「原服务器」(relay_orig_*),
// 再把 clash + parsed 的 server/port 都改成中转地址。已配置中转时再次调用=改中转目标,不重记原值。
// relayPort<=0 时沿用节点当前 clash 端口(满足「端口默认填节点端口」)。
func applyRelayToNode(n *storage.Node, relayServer string, relayPort int) {
	if strings.TrimSpace(n.RelayOrigServer) == "" {
		if s, p, ok := clashConfigServerPort(n.ClashConfig); ok {
			n.RelayOrigServer = s
			n.RelayOrigPort = p
		}
	}
	if relayPort <= 0 {
		if _, p, ok := clashConfigServerPort(n.ClashConfig); ok {
			relayPort = p
		}
	}
	n.ClashConfig = setClashConfigServerPort(n.ClashConfig, relayServer, relayPort)
	n.ParsedConfig = setClashConfigServerPort(n.ParsedConfig, relayServer, relayPort)
}

// cancelRelayOnNode 取消中转:把 clash + parsed 的 server/port 还原为 relay_orig_*,再清空这两列。
func cancelRelayOnNode(n *storage.Node) {
	if strings.TrimSpace(n.RelayOrigServer) == "" {
		return
	}
	n.ClashConfig = setClashConfigServerPort(n.ClashConfig, n.RelayOrigServer, n.RelayOrigPort)
	n.ParsedConfig = setClashConfigServerPort(n.ParsedConfig, n.RelayOrigServer, n.RelayOrigPort)
	n.RelayOrigServer = ""
	n.RelayOrigPort = 0
}

// handleSetRelay 设置/修改节点中转:PUT /api/admin/nodes/{id}/relay  {relay_server, relay_port}
func (h *nodesHandler) handleSetRelay(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}
	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}
	existing, err := h.fetchNodeForAccess(r.Context(), id, username, userIsAdmin(r.Context(), h.repo, username))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	if !isDatabaseManagedNode(&existing) {
		writeBadRequest(w, "导入节点只用于订阅、测速和用户分配，不能设置中转")
		return
	}
	var req struct {
		RelayServer string `json:"relay_server"`
		RelayPort   int    `json:"relay_port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}
	req.RelayServer = strings.TrimSpace(req.RelayServer)
	if req.RelayServer == "" {
		writeBadRequest(w, "中转服务器地址不能为空")
		return
	}
	if req.RelayPort < 0 || req.RelayPort > 65535 {
		writeBadRequest(w, "中转端口不合法")
		return
	}

	applyRelayToNode(&existing, req.RelayServer, req.RelayPort)

	updated, err := h.repo.UpdateNode(r.Context(), existing)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	if shouldSyncNodeToLegacyYAML(updated) {
		_ = h.yamlSyncManager.SyncNode(updated.NodeName, updated.NodeName, updated.ClashConfig)
	}
	respondJSON(w, http.StatusOK, map[string]any{"node": convertNode(updated)})
}

// handleCancelRelay 取消节点中转:DELETE /api/admin/nodes/{id}/relay。clash server/port 还原为原服务器。
func (h *nodesHandler) handleCancelRelay(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}
	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}
	existing, err := h.fetchNodeForAccess(r.Context(), id, username, userIsAdmin(r.Context(), h.repo, username))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	if strings.TrimSpace(existing.RelayOrigServer) == "" {
		writeBadRequest(w, "该节点未配置中转")
		return
	}

	cancelRelayOnNode(&existing)

	updated, err := h.repo.UpdateNode(r.Context(), existing)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	if shouldSyncNodeToLegacyYAML(updated) {
		_ = h.yamlSyncManager.SyncNode(updated.NodeName, updated.NodeName, updated.ClashConfig)
	}
	respondJSON(w, http.StatusOK, map[string]any{"node": convertNode(updated)})
}

func (h *nodesHandler) handleUpdateConfig(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}

	var req struct {
		ClashConfig string `json:"clash_config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}

	// 支持标准 Clash YAML（proxies: - ... / - name: ... / 单对象映射）与 JSON 格式
	clashConfigMap, normalizedConfigJSON, err := parseClashNodeConfigPayload(req.ClashConfig)
	if err != nil {
		writeBadRequest(w, "Clash 配置格式不正确: "+err.Error())
		return
	}

	// 验证必填字段
	requiredFields := []string{"name", "type", "server", "port"}
	for _, field := range requiredFields {
		if val, ok := clashConfigMap[field]; !ok || val == nil || fmt.Sprint(val) == "" {
			writeBadRequest(w, fmt.Sprintf("配置缺少必需字段: %s", field))
			return
		}
	}

	// 获取现有节点(按权限:管理员任意,普通用户仅自己的)
	node, err := h.fetchNodeForAccess(r.Context(), id, username, userIsAdmin(r.Context(), h.repo, username))
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	oldNodeName := node.NodeName
	if node.NodeType == "forwarded" {
		writeBadRequest(w, "转发节点的配置由目标节点继承，请使用转发目标选择器修改")
		return
	}

	// The raw editor receives marker-free JSON. Preserve the server-owned
	// capability only for a same-cipher edit of the same managed physical node.
	preparedClash, preparedParsed := prepareManagedNodeConfigUpdate(node, normalizedConfigJSON, normalizedConfigJSON)
	node.ClashConfig = preparedClash
	node.ParsedConfig = preparedParsed

	// 如果更改，请从配置中更新节点名称
	if nameValue, ok := clashConfigMap["name"]; ok {
		if newName, ok := nameValue.(string); ok && newName != "" {
			node.NodeName = newName
		}
	}

	// 更新数据库中的节点
	updated, err := h.repo.UpdateNode(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	// 使用同步管理器同步到 YAML 订阅文件
	if shouldSyncNodeToLegacyYAML(updated) {
		// 如果节点名称发生更改，请将 YAML 文件中的旧名称更新为新名称
		newNodeName := updated.NodeName
		if err := h.yamlSyncManager.SyncNode(oldNodeName, newNodeName, updated.ClashConfig); err != nil {
			// 记录错误但不要使请求失败
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"node": convertNode(updated),
	})
}

func parseClashNodeConfigPayload(raw string) (map[string]any, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("配置内容不能为空")
	}

	var candidate map[string]any
	if err := json.Unmarshal([]byte(trimmed), &candidate); err != nil || candidate == nil {
		var yamlRoot any
		if yamlErr := yaml.Unmarshal([]byte(trimmed), &yamlRoot); yamlErr != nil {
			return nil, "", yamlErr
		}
		switch root := yamlRoot.(type) {
		case map[string]any:
			if proxiesVal, hasProxies := root["proxies"]; hasProxies {
				proxiesList, ok := proxiesVal.([]any)
				if !ok || len(proxiesList) == 0 {
					return nil, "", errors.New("proxies 列表不能为空")
				}
				firstProxy, ok := proxiesList[0].(map[string]any)
				if !ok {
					return nil, "", errors.New("proxies 列表中第一个元素必须是节点映射")
				}
				candidate = firstProxy
			} else {
				candidate = root
			}
		case []any:
			if len(root) == 0 {
				return nil, "", errors.New("节点列表不能为空")
			}
			firstProxy, ok := root[0].(map[string]any)
			if !ok {
				return nil, "", errors.New("列表中第一个元素必须是节点映射")
			}
			candidate = firstProxy
		default:
			return nil, "", errors.New("必须提供有效的 Clash 节点对象或 proxies 列表")
		}
	}

	stringFields := []string{
		"name", "type", "server", "uuid", "cipher", "password", "psk",
		"flow", "servername", "sni", "client-fingerprint", "fingerprint",
		"network", "plugin",
	}
	for _, field := range stringFields {
		if val, exists := candidate[field]; exists && val != nil {
			if _, isStr := val.(string); !isStr {
				candidate[field] = fmt.Sprint(val)
			}
		}
	}
	if realityOpts, ok := candidate["reality-opts"].(map[string]any); ok {
		for _, k := range []string{"public-key", "short-id"} {
			if val, exists := realityOpts[k]; exists && val != nil {
				if _, isStr := val.(string); !isStr {
					realityOpts[k] = fmt.Sprint(val)
				}
			}
		}
	}

	candidate = util.SanitizeClashProxyMap(candidate)
	normalizedBytes, err := json.Marshal(candidate)
	if err != nil {
		return nil, "", err
	}
	return candidate, string(normalizedBytes), nil
}

func (h *nodesHandler) handleDelete(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}

	// 检查delete_inbound参数是否设置
	deleteInbound := r.URL.Query().Get("delete_inbound") == "true"

	isAdmin := userIsAdmin(r.Context(), h.repo, username)

	// 在删除之前获取节点名称以进行 YAML 同步(按权限:管理员任意,普通用户仅自己的)
	// 如果没有找到节点，我们仍然继续删除（可能已经在其他地方删除了）
	node, err := h.fetchNodeForAccess(r.Context(), id, username, isAdmin)
	nodeNotFound := errors.Is(err, storage.ErrNodeNotFound)
	if err != nil && !nodeNotFound {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	// 远程闭环:routed 清 rule+outbound+client,physical 清 inbound(并兜底刷 nginx)。单删 / 批删共用 helper。
	if !nodeNotFound {
		release, ok := h.acquireNodeDeletionLease(w, r, []int64{node.ID})
		if !ok {
			return
		}
		defer release()
		if err := h.cleanupRemoteForNode(r.Context(), &node); err != nil {
			writeError(w, http.StatusBadGateway, fmt.Errorf("远程入站清理失败，已保留本地节点和加密凭据: %w", err))
			return
		}
	}

	// 删除节点(按权限:管理员任意,普通用户仅自己的)
	expectedMutationID := ""
	if !nodeNotFound {
		expectedMutationID = node.InboundMutationID
	}
	if err := h.deleteNodeForAccess(r.Context(), id, username, isAdmin, expectedMutationID); err != nil {
		if errors.Is(err, storage.ErrNodeMutationChanged) {
			writeError(w, http.StatusConflict, errors.New("节点已被新一代入站替换，未删除当前节点"))
			return
		}
		if !errors.Is(err, storage.ErrNodeNotFound) {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		// 未找到节点是可以接受的 - 它已被删除
	}

	// Only remove related local batch records after the remote lifecycle and the
	// authoritative node deletion both succeeded. A failed remote cleanup must
	// leave all local recovery state intact.
	var deletedInboundCount int
	if !nodeNotFound && deleteInbound && node.NodeName != "" {
		batches, err := h.repo.GetBatchInboundsByTag(r.Context(), node.NodeName)
		if err == nil && len(batches) > 0 {
			if err := h.repo.DeleteBatchInboundsByTag(r.Context(), node.NodeName); err == nil {
				deletedInboundCount = len(batches)
			}
		}
	}

	// 使用同步管理器将删除同步到 YAML 文件
	if !nodeNotFound && node.NodeName != "" {
		if err := h.yamlSyncManager.DeleteNode(node.NodeName); err != nil {
			// 记录错误但不要使请求失败
		}
	}

	resp := map[string]any{"status": "deleted"}
	if deletedInboundCount > 0 {
		resp["deleted_inbound_count"] = deletedInboundCount
	}
	respondJSON(w, http.StatusOK, resp)
}

// handleGetSingle handles GET /api/admin/nodes/{id} (admin or owning user).
func (h *nodesHandler) handleGetSingle(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}
	nodeID, err := strconv.ParseInt(strings.TrimSpace(idSegment), 10, 64)
	if err != nil || nodeID <= 0 {
		writeBadRequest(w, "无效的节点 ID")
		return
	}
	if userIsAdmin(r.Context(), h.repo, username) {
		node, err := h.repo.GetNodeByID(r.Context(), nodeID)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, storage.ErrNodeNotFound) {
				status = http.StatusNotFound
			}
			writeError(w, status, err)
			return
		}
		respondJSON(w, http.StatusOK, map[string]any{"node": convertNode(node)})
		return
	}
	visible, err := collectUserVisibleNodes(r.Context(), h.repo, username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	visible = substituteNodesForUser(r.Context(), h.repo, username, visible)
	for _, candidate := range visible {
		if candidate.ID == nodeID {
			respondJSON(w, http.StatusOK, map[string]any{"node": convertNode(candidate)})
			return
		}
	}
	writeError(w, http.StatusNotFound, errors.New("节点不存在或无权访问"))
}

// 通过 inbound_tag 返回与节点关联的批次入站（仅管理员可查全局 batch_inbounds，防止跨租户元数据泄露）
func (h *nodesHandler) handleGetRelatedInbounds(w http.ResponseWriter, r *http.Request, idSegment string) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}
	if !userIsAdmin(r.Context(), h.repo, username) {
		writeError(w, http.StatusForbidden, errors.New("仅管理员可查看关联入站"))
		return
	}

	id, err := strconv.ParseInt(idSegment, 10, 64)
	if err != nil || id <= 0 {
		writeBadRequest(w, "无效的节点标识")
		return
	}

	// 获取节点以找到其入站标签
	node, err := h.repo.GetNode(r.Context(), id, username)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, storage.ErrNodeNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}

	// 查找具有匹配标记的批次入站（如果设置了 InboundTag，则使用 InboundTag，否则回退到 NodeName 以实现向后兼容性）
	var inbounds []storage.BatchInbound
	searchTag := node.InboundTag
	if searchTag == "" {
		searchTag = node.NodeName
	}
	if searchTag != "" {
		inbounds, err = h.repo.GetBatchInboundsByTag(r.Context(), searchTag)
		if err != nil {
			// 不是严重错误，只是返回空列表
			inbounds = []storage.BatchInbound{}
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"node_name":   node.NodeName,
		"inbound_tag": node.InboundTag,
		"inbounds":    inbounds,
		"count":       len(inbounds),
	})
}

func (h *nodesHandler) handleClearAll(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	// Clear the remote lifecycle first. A failed managed inbound cleanup keeps
	// that local node and its encrypted client identity so the operation can be
	// retried instead of leaving an unrecoverable remote peer behind.
	nodes, err := h.repo.ListNodes(r.Context(), username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	nodeIDs := make([]int64, 0, len(nodes))
	for i := range nodes {
		nodeIDs = append(nodeIDs, nodes[i].ID)
	}
	release, ok := h.acquireNodeDeletionLease(w, r, nodeIDs)
	if !ok {
		return
	}
	defer release()
	ready := make([]storage.Node, 0, len(nodes))
	failed := make([]string, 0)
	for i := range nodes {
		if err := h.cleanupRemoteForNode(r.Context(), &nodes[i]); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", nodes[i].NodeName, err))
			continue
		}
		ready = append(ready, nodes[i])
	}

	deletedNames := make([]string, 0, len(ready))
	deleted := 0
	for _, node := range ready {
		err := h.repo.DeleteNodeIfMutation(r.Context(), node.ID, username, node.InboundMutationID)
		if err != nil && !errors.Is(err, storage.ErrNodeNotFound) {
			if errors.Is(err, storage.ErrNodeMutationChanged) {
				failed = append(failed, fmt.Sprintf("%s: 节点已被新一代入站替换", node.NodeName))
				continue
			}
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		deleted++
		if node.NodeName != "" {
			deletedNames = append(deletedNames, node.NodeName)
		}
	}
	if len(deletedNames) > 0 {
		if err := h.yamlSyncManager.BatchDeleteNodes(deletedNames); err != nil {
			// YAML compatibility output is best effort; the authoritative node
			// record has already been removed.
		}
	}
	if len(failed) > 0 {
		respondJSON(w, http.StatusBadGateway, map[string]any{
			"status":   "partial",
			"deleted":  deleted,
			"retained": len(failed),
			"error":    "部分节点的远程入站清理失败，已保留本地节点和加密凭据: " + strings.Join(failed, "; "),
		})
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{"status": "cleared", "deleted": deleted})
}

func (h *nodesHandler) handleBatchDelete(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	var req struct {
		NodeIDs []int64 `json:"node_ids"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}

	if len(req.NodeIDs) == 0 {
		writeBadRequest(w, "节点ID列表不能为空")
		return
	}

	isAdmin := userIsAdmin(r.Context(), h.repo, username)

	// 只处理调用者有权访问的节点(管理员任意,普通用户仅自己的)。
	// 保留完整 *storage.Node:后续 cleanupRemoteForNode 需要 NodeType + RoutedOutboundTag 判断分支,
	// 之前 nodeInfo 只存 inboundTag → routed 节点走 deleteRemoteInbound 误删父 inbound、漏清 outbound/rule。
	accessibleIDs := make([]int64, 0, len(req.NodeIDs))
	nodes := make([]storage.Node, 0, len(req.NodeIDs))
	for _, id := range req.NodeIDs {
		node, err := h.fetchNodeForAccess(r.Context(), id, username, isAdmin)
		if err != nil {
			continue
		}
		accessibleIDs = append(accessibleIDs, id)
		nodes = append(nodes, node)
	}
	release, ok := h.acquireNodeDeletionLease(w, r, accessibleIDs)
	if !ok {
		return
	}
	defer release()

	// Clear each node's own remote inbound before cleaning shared outbound
	// references. Failed managed inbound cleanup retains its local node/secret;
	// it must not be included in the subsequent destructive cleanup.
	readyIDs := make([]int64, 0, len(accessibleIDs))
	readyNodes := make([]storage.Node, 0, len(nodes))
	failed := make([]string, 0)
	for i := range nodes {
		if err := h.cleanupRemoteInboundForNode(r.Context(), &nodes[i]); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", nodes[i].NodeName, err))
			continue
		}
		readyIDs = append(readyIDs, nodes[i].ID)
		readyNodes = append(readyNodes, nodes[i])
	}
	h.cleanupOutboundsTargetingNodes(r.Context(), readyNodes)

	// 从数据库中删除节点(按权限)
	deletedCount := 0
	deletedNames := make([]string, 0, len(readyNodes))
	for index, id := range readyIDs {
		if err := h.deleteNodeForAccess(r.Context(), id, username, isAdmin, readyNodes[index].InboundMutationID); err != nil {
			if errors.Is(err, storage.ErrNodeMutationChanged) {
				failed = append(failed, fmt.Sprintf("%s: 节点已被新一代入站替换", readyNodes[index].NodeName))
				continue
			}
			if !errors.Is(err, storage.ErrNodeNotFound) {
				continue
			}
		}
		deletedCount++
		if readyNodes[index].NodeName != "" {
			deletedNames = append(deletedNames, readyNodes[index].NodeName)
		}
	}

	// 使用同步管理器批量同步删除 YAML 文件
	if len(deletedNames) > 0 {
		if err := h.yamlSyncManager.BatchDeleteNodes(deletedNames); err != nil {
			// 记录错误但不要使请求失败
		}
	}
	if len(failed) > 0 {
		respondJSON(w, http.StatusBadGateway, map[string]any{
			"status":   "partial",
			"deleted":  deletedCount,
			"retained": len(failed),
			"total":    len(req.NodeIDs),
			"error":    "部分节点的远程入站清理失败，已保留本地节点和加密凭据: " + strings.Join(failed, "; "),
		})
		return
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"status":  "deleted",
		"deleted": deletedCount,
		"total":   len(req.NodeIDs),
	})
}

// cleanupRemoteForNode 删节点(单删/批删)统一闭环入口:按节点类型选清理路径。
//   - routed:清 routing rule + outbound + inbound 内 admin/sub clients(对称 routed_outbound.create)
//   - physical:清 inbound(并在 WSS 场景兜底刷新 nginx,见 deleteRemoteInbound 末尾)
//   - 无 originalServer / 全空:跳过(纯导入节点,本来没远程资源)
//
// 设计:本 helper 替代各调用方手抄 if-else 的旧模式,降低单删/批删行为分歧风险(批删之前漏判 routed)。
// RoutedAdminEmail 不在 storage.Node 上(只在 RoutedNodeDetail),helper 内 routed 分支自动 fetch detail。
func (h *nodesHandler) cleanupRemoteForNode(ctx context.Context, node *storage.Node) error {
	if node == nil {
		return nil
	}
	// Confirm its own managed inbound is gone before deleting outbounds that use
	// this node as their target. This preserves the node and its private key if
	// the remote Agent is unavailable.
	if err := h.cleanupRemoteInboundForNode(ctx, node); err != nil {
		return err
	}
	// These outbounds may live on any server and are independent from the
	// node's OriginalServer, so retain the existing best-effort cleanup after
	// the managed inbound has been safely removed.
	h.cleanupOutboundsTargetingNode(ctx, node)
	return nil
}

// cleanupRemoteInboundForNode 清节点自身在其 OriginalServer 上的 inbound / routed 出站。
// 外部/手动导入节点没有 OriginalServer,直接返回(不发远程请求)。
func (h *nodesHandler) cleanupRemoteInboundForNode(ctx context.Context, node *storage.Node) error {
	if node == nil || node.OriginalServer == "" {
		return nil
	}
	if node.NodeType == "routed" && node.RoutedOutboundTag != "" {
		adminEmail := ""
		if detail, err := h.repo.GetRoutedNodeDetail(ctx, node.ID); err == nil {
			adminEmail = detail.RoutedAdminEmail
		}
		h.deleteRemoteRoutedOutbound(ctx, node.OriginalServer, node.RoutedOutboundTag, node.InboundTag, adminEmail, node.ID)
		return nil
	}
	if node.InboundTag != "" {
		if h.remoteManage != nil {
			if sid, serr := resolveServerIDByName(ctx, h.repo, node.OriginalServer); serr == nil && sid > 0 {
				_ = CleanupNodeRoutingPoliciesHot(ctx, h.remoteManage, sid, node.InboundTag)
			}
		}
		return h.deleteRemoteInbound(ctx, node.OriginalServer, node.InboundTag, node.InboundMutationID)
	}
	return nil
}

// deleteRemoteRoutedOutbound:routed 节点删除时清掉服务器侧的 routing rule + outbound + inbound 内 admin/sub clients。
// 同 outboundTag 的 rule 可能不止一条(理论上 sync 单一对一,防御性地全删);outbound 按 tag 删一次。
// inbound 内的占位 client(admin 占位 + 全部 sub 子账号)对称 routed_outbound.create 的 add client 步骤,
// 不清会污染 inbound clients(后续重建会 dup,且数据冗余)。
func (h *nodesHandler) deleteRemoteRoutedOutbound(ctx context.Context, serverName, outboundTag, inboundTag, adminEmail string, nodeID int64) {
	if h.remoteManage == nil {
		return
	}
	server, err := h.repo.GetRemoteServerByName(ctx, serverName)
	if err != nil {
		log.Printf("[Nodes] routed delete: lookup server %q failed: %v", serverName, err)
		return
	}
	leasedCtx, release, err := acquireRemoteMutationLease(ctx, h.remoteManage, server.ID)
	if err != nil {
		log.Printf("[Nodes] routed delete: acquire server %q mutation lease failed: %v", serverName, err)
		return
	}
	defer release()
	ctx = leasedCtx
	// 1. routing rules by outboundTag. Expected-rule guarded mutations prevent
	// a concurrent writer from shifting an index underneath this cleanup.
	if err := removeRoutingRulesMatchingHot(ctx, h.remoteManage, server.ID, "remove routed node rules", func(rule map[string]interface{}) bool {
		tag, _ := rule["outboundTag"].(string)
		return tag == outboundTag
	}); err != nil {
		log.Printf("[Nodes] routed delete: remove rules (server=%s tag=%s) failed: %v", serverName, outboundTag, err)
	}
	// 2. outbound by tag
	rmOut, _ := json.Marshal(map[string]string{"action": "remove", "tag": outboundTag})
	if _, err := h.remoteManage.forwardToRemoteServer(ctx, server.ID, "POST", "/api/child/outbounds", rmOut); err != nil {
		log.Printf("[Nodes] routed delete: remove outbound (server=%s tag=%s) failed: %v", serverName, outboundTag, err)
	} else {
		log.Printf("[Nodes] routed delete: cleared rule+outbound %s on %s", outboundTag, serverName)
	}
	// 3. 清 inbound 内 admin/sub 占位 client(对称 routed_outbound.create:194-207)
	if inboundTag != "" {
		subaccs, _ := h.repo.ListSubaccountsByRoutedNode(ctx, nodeID)
		for _, sa := range subaccs {
			if sa.Email != "" {
				if err := removeClientFromInbound(ctx, h.remoteManage, server.ID, inboundTag, sa.Email); err != nil {
					log.Printf("[Nodes] routed delete: remove sub client (server=%s inbound=%s email=%s) failed: %v", serverName, inboundTag, sa.Email, err)
				}
			}
		}
		if adminEmail != "" {
			if err := removeClientFromInbound(ctx, h.remoteManage, server.ID, inboundTag, adminEmail); err != nil {
				log.Printf("[Nodes] routed delete: remove admin client (server=%s inbound=%s email=%s) failed: %v", serverName, inboundTag, adminEmail, err)
			}
		}
	}
}

// outboundTargetsAddr 判断一个 xray outbound 的目标地址是否落在 addrSet 且端口为 port。
// 同时兼容 Xray v26.12+ 扁平 settings.address/port 与旧版 settings.vnext[] / settings.servers[]。
func outboundTargetsAddr(ob map[string]any, addrSet map[string]bool, port int) bool {
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return false
	}
	matchMap := func(m map[string]any) bool {
		if m == nil {
			return false
		}
		addr, _ := m["address"].(string)
		if !addrSet[addr] {
			return false
		}
		p := 0
		switch v := m["port"].(type) {
		case float64:
			p = int(v)
		case int:
			p = v
		case int64:
			p = int(v)
		}
		return p == port
	}
	if matchMap(settings) {
		return true
	}
	check := func(arrKey string) bool {
		arr, _ := settings[arrKey].([]interface{})
		for _, e := range arr {
			em, _ := e.(map[string]any)
			if matchMap(em) {
				return true
			}
		}
		return false
	}
	return check("vnext") || check("servers")
}

// cleanupOutboundsTargetingNode 删节点 B 时,扫所有 connected 服务器的 xray outbounds,
// 凡目标地址 == B 的地址(B.clash server / B 所属 server 的 ip·域名·pull_address)且端口 == B 端口,
// 视为「以 B 为出口的出站」(landing/user/routed 三种来源统一覆盖)→ 删该 outbound + 引用其 tag 的 routing rule。
func (h *nodesHandler) cleanupOutboundsTargetingNode(ctx context.Context, node *storage.Node) {
	if node == nil {
		return
	}
	// 委托批量版:单删也享受「每台服务器只 GET 一次 + 并发 + 短超时」,避免单节点也要串行卡所有服务器。
	h.cleanupOutboundsTargetingNodes(ctx, []storage.Node{*node})
}

// outboundTarget 一个待删节点的落地地址集 + 端口,用于比对 agent 出站是否指向它。
type outboundTarget struct {
	addrSet map[string]bool
	port    int
}

// cleanupOutboundsTargetingNodes 批量清理「以这些节点为落地出口」的 agent 出站 + 引用它们的 routing rule。
//
// 关键:一台服务器的出站列表在整批删除期间不变,故对每台 connected 服务器**只 GET 一次** outbounds,
// 在内存里比对**所有**待删节点。相比旧的「每节点都遍历所有服务器」,远程调用从 O(N节点×M服务器) 降到 O(M服务器)。
// 每台并发 + 短超时:单台慢/不可达(WS RPC 超时→HTTP 兜底)不再拖垮整批(旧实现下 N×M×30s = 几分钟并超时失败)。
// 尽力而为:超时/失败即跳过,残留的失效出站无害(指向已删地址),后续可手动或重连时清理。
func (h *nodesHandler) cleanupOutboundsTargetingNodes(ctx context.Context, nodes []storage.Node) {
	if h.remoteManage == nil || len(nodes) == 0 {
		return
	}

	// 为每个节点算出 (addrSet, port);addrSet 空或 port==0 的节点无从比对,跳过。
	targets := make([]outboundTarget, 0, len(nodes))
	for i := range nodes {
		node := &nodes[i]
		var clash map[string]any
		if json.Unmarshal([]byte(node.ClashConfig), &clash) != nil {
			continue
		}
		port := 0
		switch v := clash["port"].(type) {
		case float64:
			port = int(v)
		case int:
			port = v
		}
		if port == 0 {
			continue
		}
		addrSet := map[string]bool{}
		if s, _ := clash["server"].(string); strings.TrimSpace(s) != "" {
			addrSet[s] = true
		}
		if node.OriginalServer != "" {
			if srv, err := h.repo.GetRemoteServerByName(ctx, node.OriginalServer); err == nil && srv != nil {
				for _, a := range []string{srv.IPAddress, srv.Domain, srv.PullAddress} {
					if a = strings.TrimSpace(a); a != "" {
						addrSet[a] = true
					}
				}
			}
		}
		if len(addrSet) == 0 {
			continue
		}
		targets = append(targets, outboundTarget{addrSet: addrSet, port: port})
	}
	if len(targets) == 0 {
		return
	}

	servers, err := h.repo.ListRemoteServers(ctx)
	if err != nil {
		return
	}

	// 每台 connected 服务器只 GET 一次 outbounds,并发(上限 8)+ 短超时(尽力而为)。
	const scanTimeout = 8 * time.Second
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range servers {
		srv := servers[i]
		if srv.Status != storage.RemoteServerStatusConnected {
			continue // 离线服务器跳过,残留待其重连后另行处理
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(srv storage.RemoteServer) {
			defer wg.Done()
			defer func() { <-sem }()

			sctx, cancel := context.WithTimeout(ctx, scanTimeout)
			raw, err := h.remoteManage.forwardToRemoteServer(sctx, srv.ID, "GET", "/api/child/outbounds", nil)
			cancel()
			if err != nil {
				return
			}
			var resp struct {
				Success   bool             `json:"success"`
				Outbounds []map[string]any `json:"outbounds"`
			}
			if json.Unmarshal(raw, &resp) != nil {
				return
			}
			for _, ob := range resp.Outbounds {
				tag, _ := ob["tag"].(string)
				if tag == "" {
					continue
				}
				for _, t := range targets {
					if outboundTargetsAddr(ob, t.addrSet, t.port) {
						h.removeOutboundAndRules(ctx, srv.ID, srv.Name, tag)
						break // 该出站已命中并删除,不再比对其它 target
					}
				}
			}
		}(srv)
	}
	wg.Wait()
}

// removeOutboundAndRules 删指定 server 上的 outbound(by tag)+ 所有引用该 outboundTag 的 routing rule
// (逆序删避免 index 漂移,复用 deleteRemoteRoutedOutbound 同款范式)+ best-effort 删 user_outbounds 行。
func (h *nodesHandler) removeOutboundAndRules(ctx context.Context, serverID int64, serverName, tag string) {
	leasedCtx, release, err := acquireRemoteMutationLease(ctx, h.remoteManage, serverID)
	if err != nil {
		log.Printf("[Nodes] cleanup outbound-target: acquire server %s mutation lease failed: %v", serverName, err)
		return
	}
	defer release()
	ctx = leasedCtx

	if err := removeRoutingRulesMatchingHot(ctx, h.remoteManage, serverID, "remove outbound target rules", func(rule map[string]interface{}) bool {
		outboundTag, _ := rule["outboundTag"].(string)
		return outboundTag == tag
	}); err != nil {
		log.Printf("[Nodes] cleanup outbound-target: remove rules (server=%s tag=%s) failed: %v", serverName, tag, err)
	}
	rmOut, _ := json.Marshal(map[string]string{"action": "remove", "tag": tag})
	if _, err := h.remoteManage.forwardToRemoteServer(ctx, serverID, "POST", "/api/child/outbounds", rmOut); err != nil {
		log.Printf("[Nodes] cleanup outbound-target: remove outbound (server=%s tag=%s) failed: %v", serverName, tag, err)
	} else {
		log.Printf("[Nodes] cleanup outbound-target: removed outbound+rules %s on %s (targets deleted node)", tag, serverName)
	}
	_ = h.repo.DeleteUserOutboundByServerTag(ctx, serverID, tag)
}

func (h *nodesHandler) deleteRemoteInbound(ctx context.Context, serverName, inboundTag, mutationID string) error {
	if h.remoteManage == nil {
		return errors.New("远程管理器不可用")
	}

	server, err := h.repo.GetRemoteServerByName(ctx, serverName)
	if err != nil {
		return fmt.Errorf("查找远程服务器 %q 失败: %w", serverName, err)
	}
	leasedCtx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(ctx, server.ID)
	if err != nil {
		return fmt.Errorf("锁定远程服务器 %q 入站变更失败: %w", serverName, err)
	}
	defer release()
	ctx = leasedCtx

	// Serialize the pre-delete snapshot, delete and any dependent Reality/WSS
	// repair with managed inbound creation on the same server. The snapshot is
	// required because the Agent cannot classify the inbound after it is gone.
	lock := wssServerLock(server.ID)
	lock.Lock()
	defer lock.Unlock()
	removalState, stateErr := h.remoteManage.inspectInboundRemovalSyncState(ctx, server.ID, inboundTag)
	if stateErr != nil {
		log.Printf("[Nodes] Failed to snapshot remote inbound %s on server %s before deletion: %v", inboundTag, serverName, stateErr)
	}

	body, _ := json.Marshal(map[string]string{
		"action":      "remove",
		"tag":         inboundTag,
		"mutation_id": strings.TrimSpace(mutationID),
	})

	raw, err := h.remoteManage.forwardToRemoteServer(ctx, server.ID, "POST", "/api/child/inbounds", body)
	if err != nil {
		return fmt.Errorf("删除远程入站 %s/%s 失败: %w", serverName, inboundTag, err)
	}
	if err := requireRemoteInboundRemovalSuccess(raw, mutationID); err != nil {
		if errors.Is(err, errRemoteInboundRemovalSuperseded) {
			if reconcileErr := h.remoteManage.reconcileRemoteInboundOwnershipFromAgent(ctx, server.ID, inboundTag); reconcileErr != nil {
				return fmt.Errorf("删除远程入站 %s/%s 失败: %w；刷新当前所有权也失败: %v", serverName, inboundTag, err, reconcileErr)
			}
		}
		return fmt.Errorf("删除远程入站 %s/%s 失败: %w", serverName, inboundTag, err)
	}
	log.Printf("[Nodes] Deleted remote inbound %s on server %s", inboundTag, serverName)
	if strings.TrimSpace(mutationID) != "" {
		_, err = h.repo.DeleteManagedInboundResourceByServerTagMutation(ctx, server.ID, inboundTag, mutationID)
	} else {
		_, err = h.repo.DeleteManagedInboundResourceByServerTag(ctx, server.ID, inboundTag)
	}
	if err != nil {
		log.Printf("[Nodes] Failed to delete managed inbound resource %s on server %s: %v", inboundTag, serverName, err)
	}
	if strings.TrimSpace(mutationID) != "" {
		if _, err := h.repo.DeleteRemoteInboundOwnershipIfMutation(ctx, server.ID, inboundTag, mutationID); err != nil {
			return fmt.Errorf("远程入站已删除，但本地所有权记录清理失败: %w", err)
		}
	}

	if stateErr != nil {
		// Do not guess after deletion. An unconditional WSS rewrite here can
		// disturb unrelated nginx sites when the removed inbound was plain WS.
		return nil
	}
	if len(removalState.realityDomains) > 0 || removalState.realityPort > 0 {
		if err := h.remoteManage.restoreTunnelRouteForReality(ctx, server.ID, removalState.realityDomains, removalState.realityPort); err != nil {
			log.Printf("[Nodes] Restore Reality route after delete inbound %s on server=%d failed: %v", inboundTag, server.ID, err)
		}
	}
	if removalState.wasWSS {
		if err := h.remoteManage.SyncWSSNginx(ctx, server.ID); err != nil {
			log.Printf("[Nodes] SyncWSSNginx after delete inbound %s on server=%d failed: %v", inboundTag, server.ID, err)
		}
	}
	return nil
}

func requireRemoteInboundRemovalSuccess(raw []byte, expectedMutationID string) error {
	if err := requireRemoteMutationSuccess(raw, "删除远程入站"); err != nil {
		return err
	}
	var response struct {
		MutationID string `json:"mutation_id"`
		Superseded bool   `json:"superseded"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return errors.New("Agent 返回了无法确认的删除远程入站结果")
	}
	expectedMutationID = strings.TrimSpace(expectedMutationID)
	if expectedMutationID != "" && strings.TrimSpace(response.MutationID) != expectedMutationID {
		return errors.New("Agent 未回显匹配的 mutation_id")
	}
	if response.Superseded {
		return errRemoteInboundRemovalSuperseded
	}
	return nil
}

var errRemoteInboundRemovalSuperseded = errors.New("同 Tag 入站已被新一代配置替换，旧节点不能删除它")

func requireRemoteMutationSuccess(raw []byte, operation string) error {
	var response struct {
		Success        *bool  `json:"success"`
		Message        string `json:"message"`
		Error          string `json:"error"`
		Warning        string `json:"warning"`
		RuntimeWarning string `json:"runtime_warning"`
	}
	if err := json.Unmarshal(raw, &response); err != nil || response.Success == nil {
		return fmt.Errorf("Agent 返回了无法确认的%s结果", operation)
	}
	if !*response.Success {
		message := strings.TrimSpace(response.Message)
		if message == "" {
			message = strings.TrimSpace(response.Error)
		}
		if message == "" {
			message = "Agent 拒绝执行" + operation
		}
		return errors.New(message)
	}
	if warning := strings.TrimSpace(response.Warning); warning != "" {
		return fmt.Errorf("Agent %s结果包含警告: %s", operation, warning)
	}
	if warning := strings.TrimSpace(response.RuntimeWarning); warning != "" {
		return fmt.Errorf("Agent %s运行态结果不可信: %s", operation, warning)
	}
	return nil
}

func (h *nodesHandler) handleBatchRename(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	var req struct {
		Updates []struct {
			NodeID  int64  `json:"node_id"`
			NewName string `json:"new_name"`
		} `json:"updates"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}

	if len(req.Updates) == 0 {
		writeBadRequest(w, "更新列表不能为空")
		return
	}

	isAdmin := userIsAdmin(r.Context(), h.repo, username)

	successCount := 0
	failCount := 0
	var updatedNodes []nodeDTO
	var yamlUpdates []NodeUpdate // 收集 YAML 同步更新

	for _, update := range req.Updates {
		if update.NewName == "" {
			failCount++
			continue
		}

		// 获取现有节点(按权限:管理员任意,普通用户仅自己的)
		node, err := h.fetchNodeForAccess(r.Context(), update.NodeID, username, isAdmin)
		if err != nil {
			failCount++
			continue
		}

		// 保存 YAML 同步的旧名称
		oldNodeName := node.NodeName

		// 更新节点名称
		node.NodeName = update.NewName

		// 更新 ClashConfig JSON 中的名称
		var clashConfig map[string]any
		if err := json.Unmarshal([]byte(node.ClashConfig), &clashConfig); err == nil {
			clashConfig["name"] = update.NewName
			if updatedClash, err := json.Marshal(clashConfig); err == nil {
				node.ClashConfig = string(updatedClash)
			}
		}

		// 更新 ParsedConfig JSON 中的名称
		var parsedConfig map[string]any
		if err := json.Unmarshal([]byte(node.ParsedConfig), &parsedConfig); err == nil {
			parsedConfig["name"] = update.NewName
			if updatedParsed, err := json.Marshal(parsedConfig); err == nil {
				node.ParsedConfig = string(updatedParsed)
			}
		}

		// 保存到数据库
		updated, err := h.repo.UpdateNode(r.Context(), node)
		if err != nil {
			failCount++
			continue
		}

		// 收集 YAML 同步更新（不立即同步）
		if shouldSyncNodeToLegacyYAML(updated) {
			yamlUpdates = append(yamlUpdates, NodeUpdate{
				OldName:         oldNodeName,
				NewName:         update.NewName,
				ClashConfigJSON: updated.ClashConfig,
			})
		}

		successCount++
		updatedNodes = append(updatedNodes, convertNode(updated))
	}

	// 批量同步到 YAML 文件（只读写文件一次）
	if len(yamlUpdates) > 0 {
		if err := h.yamlSyncManager.BatchSyncNodes(yamlUpdates); err != nil {
			// 记录错误但不要使请求失败
			logger.Info("[批量重命名] YAML 同步失败", "error", err)
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"status":  "renamed",
		"success": successCount,
		"failed":  failCount,
		"total":   len(req.Updates),
		"nodes":   updatedNodes,
	})
}

type nodeRequest struct {
	RawURL       string `json:"raw_url"`
	NodeName     string `json:"node_name"`
	Protocol     string `json:"protocol"`
	ParsedConfig string `json:"parsed_config"`
	ClashConfig  string `json:"clash_config"`
	Enabled      bool   `json:"enabled"`
	Tag          string `json:"tag"`
	// Tags 多标签数组 — 前端 multi-select 输出。storage.serializeNodeTags 会自动把 Tag 与 Tags 同步,
	// 任一字段为空都会用另一个兜底,所以老前端只发 Tag 也能正常工作。
	Tags                []string        `json:"tags,omitempty"`
	InboundTag          string          `json:"inbound_tag"`
	ChainProxyNodeID    *int64          `json:"-"`
	RawChainProxyNodeID json.RawMessage `json:"chain_proxy_node_id"`
	// 中转(relay):创建时若填写中转服务器,后端把 clash/parsed 的 server/port 换成中转地址,原值记到 relay_orig_*。
	RelayServer    string                  `json:"relay_server"`
	RelayPort      int                     `json:"relay_port"`
	OutboundPolicy *storage.OutboundPolicy `json:"outbound_policy,omitempty"`
}

func (r *nodeRequest) hasChainProxyNodeID() bool {
	return r.RawChainProxyNodeID != nil
}

func (r *nodeRequest) parseChainProxyNodeID() {
	if r.RawChainProxyNodeID == nil || string(r.RawChainProxyNodeID) == "null" {
		r.ChainProxyNodeID = nil
		return
	}
	var id int64
	if json.Unmarshal(r.RawChainProxyNodeID, &id) == nil {
		r.ChainProxyNodeID = &id
	}
}

type nodeDTO struct {
	ID                           int64  `json:"id"`
	RawURL                       string `json:"raw_url"`
	NodeName                     string `json:"node_name"`
	Protocol                     string `json:"protocol"`
	ParsedConfig                 string `json:"parsed_config"`
	ClashConfig                  string `json:"clash_config"`
	ManagedMultiUser             bool   `json:"managed_multi_user"`
	DirectGrantEligible          bool   `json:"direct_grant_eligible"`
	PackageEligible              bool   `json:"package_eligible"`
	SubscriptionEligible         bool   `json:"subscription_eligible"`
	SubscriptionIneligibleReason string `json:"subscription_ineligible_reason,omitempty"`
	CredentialState              string `json:"credential_state,omitempty"`
	Enabled                      bool   `json:"enabled"`
	// Tag 是用户自定义分类标签(VIP / Asia / 测试),前端节点页用它做过滤、分组显示、批量更新。
	// 必须下发,否则前端改了 tag 拉回来缺字段,显示永远是原状态,等同"修改不起作用"。
	Tag string `json:"tag"`
	// Tags 多标签数组;Tag 是 Tags[0] 的别名(向后兼容)。前端优先读 tags,fallback 用 tag。
	Tags              []string `json:"tags,omitempty"`
	OriginalServer    string   `json:"original_server"`
	OriginalDomain    string   `json:"original_domain"`
	InboundTag        string   `json:"inbound_tag"`
	ChainProxyNodeID  *int64   `json:"chain_proxy_node_id"`
	NodeType          string   `json:"node_type"`      // 'physical' | 'routed' | 'forwarded'
	ParentNodeID      *int64   `json:"parent_node_id"` // routed 节点指向其父物理节点
	ForwardNodeID     *int64   `json:"forward_node_id,omitempty"`
	ForwardTargetHost string   `json:"forward_target_host,omitempty"`
	RoutedOutboundTag string   `json:"routed_outbound_tag"`    // routed 节点专用:绑定的出站 tag(便于 UI 直接展示)
	RoutedOwner       string   `json:"routed_owner,omitempty"` // routed 节点专用:'shared'(admin 套餐分配) | 'user'(用户私有)
	CreatedBy         string   `json:"created_by,omitempty"`   // routed 节点专用:创建者用户名(user 视角下用于鉴别"是不是我创建的")
	// Multiplier 仅在普通用户视角(其绑定套餐内有 NodeMultipliers 配置)下注入。admin 视角省略字段
	// (一个节点可能在多个套餐里有不同倍率,无法单值显示);== 1 时也省略,前端按"未设置"对待。
	Multiplier float64 `json:"multiplier,omitempty"`
	// 中转(relay):relay_orig_server 非空表示该节点已配置中转 —— clash server/port 是中转地址,
	// 这两个字段是被中转替换掉的原服务器地址/端口,前端在「服务器地址」下方显示 + 用于编辑/取消中转。
	RelayOrigServer string                  `json:"relay_orig_server,omitempty"`
	RelayOrigPort   int                     `json:"relay_orig_port,omitempty"`
	OutboundPolicy  *storage.OutboundPolicy `json:"outbound_policy,omitempty"`
	CountryCode     string                  `json:"country_code,omitempty"`
	TrafficUsed     int64                   `json:"traffic_used"`
	TrafficUplink   int64                   `json:"traffic_uplink"`
	TrafficDownlink int64                   `json:"traffic_downlink"`
	CreatedAt       time.Time               `json:"created_at"`
	UpdatedAt       time.Time               `json:"updated_at"`
}

type nodeURIItem struct {
	Username string `json:"username"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Protocol string `json:"protocol"`
	NodeType string `json:"node_type"`
	URI      string `json:"uri"`
}

func makeNodeURIItem(username string, node storage.Node, producer *substore.URIProducer, serverDomains ...string) (nodeURIItem, error) {
	if strings.TrimSpace(node.ClashConfig) == "" {
		return nodeURIItem{}, errors.New("当前节点没有可用于生成二维码的客户端配置")
	}
	clashConfig, _, _, _ := sanitizeManagedShadowsocksConfig(node.ClashConfig)
	var proxy map[string]any
	if err := json.Unmarshal([]byte(clashConfig), &proxy); err != nil || proxy == nil {
		return nodeURIItem{}, errors.New("当前节点的客户端配置格式无效")
	}
	// Generate from current server metadata, rather than a possibly stale IP in
	// the stored proxy. Forwarded nodes use their ENTRY server's domain. Relays,
	// routed proxies and explicitly IPv6 endpoints retain their selected entry.
	if len(serverDomains) > 0 && strings.TrimSpace(serverDomains[0]) != "" && isDatabaseManagedNode(&node) && node.RelayOrigServer == "" && node.NodeType != "routed" {
		host, _ := proxy["server"].(string)
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || ip.To4() != nil {
			domain, err := normalizeForwardTargetDomain(serverDomains[0])
			if err != nil {
				return nodeURIItem{}, errors.New("服务器节点域名无效，请在服务器管理中修正")
			}
			proxy["server"] = domain
		}
	}
	protocol, _ := proxy["type"].(string)
	protocol = strings.ToLower(strings.TrimSpace(protocol))
	if protocol == "" {
		protocol = strings.ToLower(strings.TrimSpace(node.Protocol))
		proxy["type"] = protocol
	}
	// Clash 使用 socks，URI producer 使用 socks5；两者表示同一协议。
	if protocol == "socks" {
		protocol = "socks5"
		proxy["type"] = protocol
	}
	var uri string
	var err error
	if protocol == "wireguard" {
		uri, err = encodeCanonicalWireGuardURI(proxy)
	} else {
		uri, err = producer.ProduceOne(substore.Proxy(proxy))
	}
	if err != nil || strings.TrimSpace(uri) == "" {
		label := strings.ToUpper(strings.TrimSpace(node.Protocol))
		if label == "" {
			label = "当前协议"
		}
		return nodeURIItem{}, fmt.Errorf("%s 暂不支持生成单节点分享二维码", label)
	}
	return nodeURIItem{
		Username: username,
		NodeID:   node.ID,
		NodeName: node.NodeName,
		Protocol: node.Protocol,
		NodeType: node.NodeType,
		URI:      uri,
	}, nil
}

// NewNodeURIsHandler GET /api/admin/node-uris(admin):返回 每个用户 × 其可见节点 的成品分享 URI。
// 凭据用各用户子账户填充(substituteNodesForUser),URI 由后端 substore.URIProducer 生成 —— 不走前端。
func NewNodeURIsHandler(repo *storage.TrafficRepository) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ctx := r.Context()
		servers, err := repo.ListRemoteServers(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		domains := make(map[string]string, len(servers))
		for _, server := range servers {
			domains[server.Name] = server.Domain
		}
		users, err := repo.ListUsers(ctx, 10000)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		prod := substore.NewURIProducer()
		items := make([]nodeURIItem, 0)
		for _, u := range users {
			nodes, nerr := collectUserVisibleNodes(ctx, repo, u.Username)
			if nerr != nil {
				continue
			}
			// 注入该用户凭据;routed 无 active 子账号的节点会被过滤掉(只留用户有权的)。
			nodes = substituteNodesForUser(ctx, repo, u.Username, nodes)
			for _, n := range nodes {
				if strings.TrimSpace(n.ClashConfig) == "" {
					continue
				}
				item, perr := makeNodeURIItem(u.Username, n, prod, domains[n.OriginalServer])
				if perr != nil {
					continue
				}
				items = append(items, item)
			}
		}
		respondJSON(w, http.StatusOK, map[string]any{"items": items})
	})
}

func convertNode(node storage.Node) nodeDTO {
	clashConfig, _, _, _ := sanitizeManagedShadowsocksConfig(node.ClashConfig)
	parsedConfig, _, _, _ := sanitizeManagedShadowsocksConfig(node.ParsedConfig)
	managedMultiUser := hasTrustedManagedShadowsocksCapability(node) || hasTrustedManagedChitandaCapability(node)
	packageEligible, _ := isPackageNodeMultiUserEligible(node)
	subscriptionEligible, subscriptionReason := subscriptionNodeAccountingEligibility(node)
	return nodeDTO{
		ID:                           node.ID,
		RawURL:                       node.RawURL,
		NodeName:                     node.NodeName,
		Protocol:                     node.Protocol,
		ParsedConfig:                 parsedConfig,
		ClashConfig:                  clashConfig,
		ManagedMultiUser:             managedMultiUser,
		PackageEligible:              packageEligible,
		SubscriptionEligible:         subscriptionEligible,
		SubscriptionIneligibleReason: subscriptionReason,
		Enabled:                      node.Enabled,
		Tag:                          node.Tag,
		Tags:                         node.Tags,
		OriginalServer:               node.OriginalServer,
		OriginalDomain:               node.OriginalDomain,
		InboundTag:                   node.InboundTag,
		ChainProxyNodeID:             node.ChainProxyNodeID,
		NodeType:                     node.NodeType,
		ParentNodeID:                 node.ParentNodeID,
		RoutedOutboundTag:            node.RoutedOutboundTag,
		RoutedOwner:                  node.RoutedOwner,
		CreatedBy:                    node.Username, // nodes 表里 username = 创建/拥有者
		RelayOrigServer:              node.RelayOrigServer,
		RelayOrigPort:                node.RelayOrigPort,
		OutboundPolicy:               node.OutboundPolicy,
		CreatedAt:                    node.CreatedAt,
		UpdatedAt:                    node.UpdatedAt,
	}
}

func convertAdminNodes(ctx context.Context, repo *storage.TrafficRepository, nodes []storage.Node) []nodeDTO {
	result := convertNodes(nodes)
	if hosts, err := repo.ForwardNodeTargetHosts(ctx); err == nil {
		for i, node := range nodes {
			result[i].ForwardTargetHost = hosts[node.ID]
		}
	}
	if targets, err := repo.ForwardNodeTargets(ctx); err == nil {
		for i, node := range nodes {
			if target, ok := targets[node.ID]; ok {
				result[i].ForwardNodeID = &target
			}
		}
	}
	servers, err := repo.ListRemoteServers(ctx)
	if err != nil {
		return result
	}
	byName := make(map[string]storage.RemoteServer, len(servers))
	countryByServerID := make(map[int64]string, len(servers))
	for _, server := range servers {
		byName[server.Name] = server
	}
	for i, node := range nodes {
		server, ok := byName[node.OriginalServer]
		eligible := ok && storage.DirectNodeGrantEligible(node, server)
		if eligible && canonicalManagedProtocol(node.Protocol) == "wireguard" {
			provisionable, provenanceErr := repo.ManagedWireGuardNodeProvisionable(ctx, node.ID)
			eligible = provenanceErr == nil && provisionable
		}
		result[i].DirectGrantEligible = eligible
		if ok {
			cc, cached := countryByServerID[server.ID]
			if !cached {
				cc = resolveServerCountryCode(ctx, repo, server)
				countryByServerID[server.ID] = cc
			}
			if cc != "" {
				result[i].CountryCode = cc
			}
		}
		if result[i].CountryCode == "" {
			if inferred := inferCountryCodeFromName(node.NodeName); inferred != "" && inferred != "UN" {
				result[i].CountryCode = inferred
			} else if tagCC := publicCountryCode(node.Tag); tagCC != "" {
				result[i].CountryCode = tagCC
			}
		}
	}
	populateNodesTraffic(ctx, repo, result, nodes, byName)
	return result
}

type nodeTrafficLookupKey struct {
	serverID    int64
	tag         string
	trafficType string
}

func populateNodesTraffic(ctx context.Context, repo *storage.TrafficRepository, result []nodeDTO, nodes []storage.Node, byName map[string]storage.RemoteServer) {
	if repo == nil || len(nodes) == 0 || len(result) == 0 {
		return
	}
	if byName == nil {
		servers, err := repo.ListRemoteServers(ctx)
		if err != nil {
			return
		}
		byName = make(map[string]storage.RemoteServer, len(servers))
		for _, s := range servers {
			byName[s.Name] = s
		}
	}
	allNodeTraffic, err := repo.GetAllNodeTraffic(ctx)
	if err != nil || len(allNodeTraffic) == 0 {
		return
	}
	trafficMap := make(map[nodeTrafficLookupKey]storage.NodeTraffic, len(allNodeTraffic))
	for _, nt := range allNodeTraffic {
		trafficMap[nodeTrafficLookupKey{serverID: nt.ServerID, tag: nt.Tag, trafficType: nt.Type}] = nt
	}

	for i, node := range nodes {
		if i >= len(result) {
			break
		}
		server, ok := byName[node.OriginalServer]
		if !ok || server.ID <= 0 {
			continue
		}
		if node.InboundTag != "" {
			if nt, found := trafficMap[nodeTrafficLookupKey{serverID: server.ID, tag: node.InboundTag, trafficType: "inbound"}]; found {
				result[i].TrafficUplink = nt.Uplink
				result[i].TrafficDownlink = nt.Downlink
				result[i].TrafficUsed = nt.Uplink + nt.Downlink
			}
		} else if node.NodeType == "routed" && node.RoutedOutboundTag != "" {
			if nt, found := trafficMap[nodeTrafficLookupKey{serverID: server.ID, tag: node.RoutedOutboundTag, trafficType: "outbound"}]; found {
				result[i].TrafficUplink = nt.Uplink
				result[i].TrafficDownlink = nt.Downlink
				result[i].TrafficUsed = nt.Uplink + nt.Downlink
			}
		}
	}
}

func convertNodes(nodes []storage.Node) []nodeDTO {
	result := make([]nodeDTO, 0, len(nodes))
	for _, node := range nodes {
		result = append(result, convertNode(node))
	}
	return result
}

func sanitizeRoutedNodeDetailForExternal(detail storage.RoutedNodeDetail) storage.RoutedNodeDetail {
	detail.ClashConfig, _, _, _ = sanitizeManagedShadowsocksConfig(detail.ClashConfig)
	detail.ParsedConfig, _, _, _ = sanitizeManagedShadowsocksConfig(detail.ParsedConfig)
	return detail
}

func sanitizeRoutedNodeDetailsForExternal(details []storage.RoutedNodeDetail) []storage.RoutedNodeDetail {
	for index := range details {
		details[index] = sanitizeRoutedNodeDetailForExternal(details[index])
	}
	return details
}

func (h *nodesHandler) handleFetchSubscription(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	var req struct {
		URL               string `json:"url"`
		UserAgent         string `json:"user_agent"`
		ForceNodeSkipCert bool   `json:"force_node_skip_cert"` // 是否给每个导入节点强制写 skip-cert-verify（默认 false，不污染）
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}

	if req.URL == "" {
		writeBadRequest(w, "订阅URL是必填项")
		return
	}

	// 如果没有提供 User-Agent，使用默认值
	userAgent := req.UserAgent
	if userAgent == "" {
		userAgent = "clash-meta/2.4.0"
	}

	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, req.URL, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, errors.New("无效的订阅URL"))
		return
	}

	// 添加User-Agent头
	httpReq.Header.Set("User-Agent", userAgent)

	logger.Info("[订阅获取] 开始请求外部订阅")

	resp, err := h.fetchClient.Do(httpReq)
	if err != nil {
		safeErr := sanitizeSubscriptionRequestError(err)
		logger.Info("[订阅获取] 请求失败", "error", safeErr)
		writeError(w, http.StatusBadRequest, errors.New("无法获取订阅内容"))
		return
	}
	defer resp.Body.Close()

	logger.Info("[订阅获取] 收到响应",
		"status_code", resp.StatusCode,
		"content_length", resp.ContentLength)

	// 读取响应内容
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		logger.Info("[订阅获取] 读取响应体失败", "error", err)
		writeError(w, http.StatusInternalServerError, errors.New("读取订阅内容失败"))
		return
	}

	logger.Info("[订阅获取] 响应体大小", "size", len(body))

	if resp.StatusCode != http.StatusOK {
		logger.Info("[订阅获取] 服务器返回错误状态", "status_code", resp.StatusCode)
		writeError(w, http.StatusBadRequest, fmt.Errorf("订阅服务器返回错误状态: %d", resp.StatusCode))
		return
	}

	// 预处理(base64 / v2ray URI 列表 → 经 proxyparser 统一解析为 proxies YAML)
	if pre, perr := preprocessSubscriptionContent(body); perr == nil {
		body = pre
	}

	// 解析YAML
	var clashConfig struct {
		Proxies []map[string]any `yaml:"proxies"`
	}

	if err := yaml.Unmarshal(body, &clashConfig); err != nil {
		logger.Info("[订阅获取] YAML解析失败")
		writeError(w, http.StatusBadRequest, errors.New("解析订阅内容失败"))
		return
	}

	if len(clashConfig.Proxies) == 0 {
		logger.Info("[订阅获取] 订阅中没有找到代理节点")
		writeError(w, http.StatusBadRequest, errors.New("订阅中没有找到代理节点"))
		return
	}

	logger.Info("[订阅获取] 成功解析订阅", "node_count", len(clashConfig.Proxies))

	// 将 nil 值转换为空字符串并解码所有代理中的 URL 编码字段
	for _, proxy := range clashConfig.Proxies {
		convertNilToEmptyStringInMap(proxy)
		decodeProxyURLFields(proxy)
		if req.ForceNodeSkipCert {
			proxy["skip-cert-verify"] = true
		}
	}

	// 从 Content-Disposition 头中提取订阅名称作为建议的标签
	suggestedTag := ""
	contentDisposition := resp.Header.Get("Content-Disposition")
	if contentDisposition != "" {
		suggestedTag = parseFilenameFromContentDisposition(contentDisposition)
		// 移除文件扩展名
		if suggestedTag != "" {
			suggestedTag = strings.TrimSuffix(suggestedTag, ".yaml")
			suggestedTag = strings.TrimSuffix(suggestedTag, ".yml")
			suggestedTag = strings.TrimSuffix(suggestedTag, ".txt")
		}
	}

	respondJSON(w, http.StatusOK, map[string]any{
		"proxies":       clashConfig.Proxies,
		"count":         len(clashConfig.Proxies),
		"suggested_tag": suggestedTag,
	})
}

// handleParseURIs 解析前端粘贴的节点文本,返回 clash 节点。
// 支持:Clash YAML(整份含 proxies: / 裸 `- name:` 列表 / 单条 {name:...})、多行 URI 链接、base64 订阅文本、
// Surge INI 行。前端直接把原始粘贴内容发来,由 parsePastedProxies 统一识别格式。
func (h *nodesHandler) handleParseURIs(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}
	var req struct {
		Content           string `json:"content"`
		ForceNodeSkipCert bool   `json:"force_node_skip_cert"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeBadRequest(w, "请求格式不正确")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeBadRequest(w, "内容不能为空")
		return
	}
	proxies := parsePastedProxies(req.Content)
	if len(proxies) == 0 {
		writeError(w, http.StatusBadRequest, errors.New("解析失败: 未识别到任何节点(支持 Clash YAML、URI 链接、base64 订阅文本)"))
		return
	}
	for _, proxy := range proxies {
		convertNilToEmptyStringInMap(proxy)
		decodeProxyURLFields(proxy)
		if req.ForceNodeSkipCert {
			proxy["skip-cert-verify"] = true
		}
	}
	respondJSON(w, http.StatusOK, map[string]any{
		"proxies": proxies,
		"count":   len(proxies),
	})
}

// parsePastedProxies 识别并解析"手动粘贴"的节点文本,返回 clash proxy 列表(map)。
// 顺序:①整份 Clash 配置 / base64 / URI 列表(复用订阅拉取同款 preprocess+yaml 管线)
//
//	②裸 `- name:` 列表(无 proxies: 头) ③单条 {name:...} ④proxyparser 兜底(URI/Surge INI)。
func parsePastedProxies(content string) []map[string]any {
	// ① preprocess 会把 base64 / URI 列表转成 proxies-YAML,整份 Clash 配置原样透传。
	body := []byte(content)
	if pre, perr := preprocessSubscriptionContent(body); perr == nil && len(pre) > 0 {
		body = pre
	}
	var full struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(body, &full); err == nil && len(full.Proxies) > 0 {
		return full.Proxies
	}
	// ② 裸列表:用原始内容(避免 preprocess 干扰),`- name:` 序列直接解成 []map。
	var list []map[string]any
	if err := yaml.Unmarshal([]byte(content), &list); err == nil && len(list) > 0 && looksLikeProxy(list[0]) {
		return list
	}
	// ③ 单条代理:{name:..., type:..., server:...}
	var one map[string]any
	if err := yaml.Unmarshal([]byte(content), &one); err == nil && looksLikeProxy(one) {
		return []map[string]any{one}
	}
	// ④ 兜底:纯 URI / Surge INI(preprocess 未覆盖到的场景)
	if p, err := proxyparser.ParseSubscription(content); err == nil && len(p) > 0 {
		return p
	}
	return nil
}

// looksLikeProxy 判定一个 map 是否像 clash 代理节点(有 name 且有 type 或 server),
// 避免把任意 YAML map 误当节点。
func looksLikeProxy(m map[string]any) bool {
	if m == nil {
		return false
	}
	_, hasName := m["name"]
	_, hasType := m["type"]
	_, hasServer := m["server"]
	return hasName && (hasType || hasServer)
}

func (h *nodesHandler) handleListTags(w http.ResponseWriter, r *http.Request) {
	username := auth.UsernameFromContext(r.Context())
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("用户未认证"))
		return
	}

	// 数据隔离:管理员看全部标签,普通用户只看自己节点的标签。
	var allNodes []storage.Node
	var err error
	if userIsAdmin(r.Context(), h.repo, username) {
		allNodes, err = h.repo.ListAllNodes(r.Context())
	} else {
		allNodes, err = h.repo.ListNodes(r.Context(), username)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	seen := make(map[string]bool)
	var tags []string
	for _, node := range allNodes {
		for _, t := range node.Tags {
			if t != "" && !seen[t] {
				seen[t] = true
				tags = append(tags, t)
			}
		}
	}
	if tags == nil {
		tags = []string{}
	}

	respondJSON(w, http.StatusOK, map[string]any{"tags": tags})
}
