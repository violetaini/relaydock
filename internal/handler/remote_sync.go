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

	"github.com/google/uuid"
	"github.com/violetaini/relaydock/internal/storage"
)

// long enough for the latency path to claim it with an Agent-side CAS.
func (h *RemoteManageHandler) preserveLegacyManagedWireGuardOwnership(
	ctx context.Context,
	serverID int64,
	inbound map[string]interface{},
) (bool, error) {
	if canonicalManagedProtocol(wireGuardStringValue(inbound["protocol"])) != "wireguard" {
		return false, nil
	}
	tag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
	if tag == "" {
		return false, nil
	}
	resource, err := h.repo.GetManagedInboundResourceByServerTag(ctx, serverID, tag)
	if errors.Is(err, storage.ErrManagedInboundResourceNotFound) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	mutationID := strings.TrimSpace(resource.MutationID)
	if !strings.HasPrefix(mutationID, "managed-wireguard:") || strings.TrimSpace(strings.TrimPrefix(mutationID, "managed-wireguard:")) == "" {
		return false, nil
	}
	owner, err := h.repo.GetRemoteInboundOwnership(ctx, serverID, tag)
	if err != nil {
		return true, err
	}
	if strings.TrimSpace(owner) != mutationID {
		return false, nil
	}
	if err := managedWireGuardInventoryMatchesResource(inbound, resource); err != nil {
		return false, nil
	}
	nodes, err := h.repo.ListAllNodes(ctx)
	if err != nil {
		return true, err
	}
	matchingNode := false
	for _, node := range nodes {
		if strings.TrimSpace(node.OriginalServer) != strings.TrimSpace(resource.ServerName) ||
			strings.TrimSpace(node.InboundTag) != tag ||
			canonicalManagedProtocol(node.Protocol) != "wireguard" ||
			(node.NodeType != "" && node.NodeType != "physical") {
			continue
		}
		if strings.TrimSpace(node.InboundMutationID) != mutationID {
			return false, nil
		}
		matchingNode = true
	}
	if !matchingNode {
		return false, nil
	}
	if err := h.repo.MarkWireGuardProbePeerPending(ctx, resource.ID); err != nil {
		return true, err
	}
	return true, nil
}

// 将远程服务器的入站同步到节点表（内部使用）
func (h *RemoteManageHandler) syncInboundsToNodesInternal(ctx context.Context, serverID int64) SyncInboundsToNodesResponse {
	return h.syncInboundsToNodes(ctx, serverID, "", false)
}

// syncInboundsToNodes 是真正的实现:auto-sync(WS scan_result)与手动同步(HandleSyncInboundsToNodes)
// 共用一份逻辑,避免两边漂移(历史上手动同步分支没有 claim 逻辑,导致"回落+路由出站"场景下同一 inbound
// 对应的多个外部节点无法被认领,见 issue: hk-n.2ha.me 节点只有 1 个被匹配的反馈)。
//
// serverHostOverride: 写入 clash proxy 配置的 server 字段;空时回退到 server.IPAddress。
// forceOverride: true 时,遇到同名节点先删除再新建(手动同步对话框的"强制覆盖"开关)。
func (h *RemoteManageHandler) syncInboundsToNodes(ctx context.Context, serverID int64, serverHostOverride string, forceOverride bool) SyncInboundsToNodesResponse {
	var response SyncInboundsToNodesResponse
	leasedCtx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(ctx, serverID)
	if err != nil {
		return SyncInboundsToNodesResponse{
			Success: false,
			Errors:  []string{err.Error()},
		}
	}
	defer release()
	response = h.syncInboundsToNodesLeased(leasedCtx, serverID, serverHostOverride, forceOverride)
	return response
}

func (h *RemoteManageHandler) syncInboundsToNodesLeased(ctx context.Context, serverID int64, serverHostOverride string, forceOverride bool) SyncInboundsToNodesResponse {
	response := SyncInboundsToNodesResponse{
		Success:    true,
		SyncedTags: []string{},
		Errors:     []string{},
	}

	// 获取远程服务器信息
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		response.Success = false
		response.Errors = append(response.Errors, fmt.Sprintf("获取服务器信息失败: %v", err))
		return response
	}

	// 调用方显式 override > Domain > 非私有 PullAddress > IPAddress
	serverHost := strings.TrimSpace(serverHostOverride)
	if serverHost == "" {
		serverHost = chooseClashServerHost(server)
	}
	if serverHost == "" {
		response.Success = false
		response.Errors = append(response.Errors, "服务器 IP/域名 均为空")
		return response
	}

	// 从远程服务器获取入站
	result, err := h.forwardToRemoteServer(ctx, serverID, "GET", "/api/child/inbounds", nil)
	if err != nil {
		response.Success = false
		response.Errors = append(response.Errors, fmt.Sprintf("获取入站失败: %v", err))
		return response
	}

	var inboundsResp struct {
		Success  bool                     `json:"success"`
		Inbounds []map[string]interface{} `json:"inbounds"`
	}
	if err := json.Unmarshal(result, &inboundsResp); err != nil {
		response.Success = false
		response.Errors = append(response.Errors, fmt.Sprintf("解析入站失败: %v", err))
		return response
	}

	if !inboundsResp.Success {
		response.Success = false
		response.Errors = append(response.Errors, "远程服务器返回错误")
		return response
	}

	// Reconcile the control-plane generation from authenticated Agent inventory.
	// Node rows receive that generation only together with a confirmed config
	// merge below; ownership alone cannot prove that an old UUID/key is current.
	inventoryMutationByTag := make(map[string]string)
	inventoryMutationKnown := make(map[string]bool)
	for _, inbound := range inboundsResp.Inbounds {
		tag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
		known, _ := inbound["_mutation_fence_known"].(bool)
		if tag == "" || !known {
			continue
		}
		mutationID := strings.TrimSpace(wireGuardStringValue(inbound["_mutation_id"]))
		inventoryMutationKnown[tag] = true
		inventoryMutationByTag[tag] = mutationID
		if mutationID == "" {
			preserve, preserveErr := h.preserveLegacyManagedWireGuardOwnership(ctx, serverID, inbound)
			if preserveErr != nil {
				response.Success = false
				response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 保留旧 WireGuard 所有权失败: %v", tag, preserveErr))
			}
			if preserve {
				continue
			}
			if err := h.repo.ClearRemoteInboundOwnership(ctx, serverID, tag); err != nil {
				response.Success = false
				response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 清理旧入站所有权失败: %v", tag, err))
			}
			continue
		}
		if err := h.repo.SetRemoteInboundOwnership(ctx, serverID, tag, mutationID); err != nil {
			response.Success = false
			response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 回填入站所有权失败: %v", tag, err))
			continue
		}
	}

	// 拉一次全量 xray config,提取 routing.rules 用于构造 email → outboundTag 映射。
	// 这是判定"路由出站节点"的依据 —— 客户端 email 命中 user[] 且规则有具体 outboundTag,即视为该客户端绑定到那条出站。
	// 注意:agent 返回的 config 字段是 JSON 字符串(原文),需要二次 unmarshal,不能直接当 map 读。
	// 拉取失败不算 sync 失败,仅放弃路由识别。
	emailToOutbound := map[string]string{}
	if rawCfg, err := h.forwardToRemoteServer(ctx, serverID, "GET", "/api/child/xray/config", nil); err == nil {
		var cfgResp struct {
			Success bool   `json:"success"`
			Config  string `json:"config"`
		}
		if err := json.Unmarshal(rawCfg, &cfgResp); err == nil && cfgResp.Success && cfgResp.Config != "" {
			var xrayCfg map[string]interface{}
			if err := json.Unmarshal([]byte(cfgResp.Config), &xrayCfg); err == nil {
				if routing, _ := xrayCfg["routing"].(map[string]interface{}); routing != nil {
					if rules, _ := routing["rules"].([]interface{}); rules != nil {
						for _, r := range rules {
							rm, _ := r.(map[string]interface{})
							if rm == nil {
								continue
							}
							outTag, _ := rm["outboundTag"].(string)
							if outTag == "" || outTag == "block" || outTag == "direct" || outTag == "api" {
								continue
							}
							users, _ := rm["user"].([]interface{})
							for _, u := range users {
								if s, ok := u.(string); ok && s != "" {
									emailToOutbound[s] = outTag
								}
							}
						}
					}
				}
			}
		}
	}
	log.Printf("[Remote Manage] Sync server=%q: parsed %d routing user→outbound mappings", server.Name, len(emailToOutbound))

	// 提取 tunnel-in 的 settings.port
	tunnelInSettingsPort := 0
	if server.Domain != "" && (server.StealMode == "tunnel" || server.StealMode == "") {
		for _, ib := range inboundsResp.Inbounds {
			if tag, _ := ib["tag"].(string); tag == "tunnel-in" {
				if s, _ := ib["settings"].(map[string]interface{}); s != nil {
					if p, ok := s["port"].(float64); ok && p > 0 {
						tunnelInSettingsPort = int(p)
					}
				}
				break
			}
		}
	}

	username := h.repo.GetSystemNodeOwner(ctx)

	// Load the managed inventory before repairing clients. An exact physical
	// node match gives us the stable credential that has already been published
	// to users; routed nodes must never become the source of that credential.
	existingNodes, _ := h.repo.ListNodes(ctx, username)
	existingNodeNames := make(map[string]bool)
	existingByTag := make(map[string][]*storage.Node)       // server.Name + ":" + inbound_tag
	existingByFingerprint := make(map[string]*storage.Node) // server.Name + ":" + protocol + ":" + port

	serverAddrSet := map[string]bool{}
	for _, address := range []string{server.IPAddress, server.Domain, server.PullAddress, serverHost} {
		address = strings.TrimSpace(address)
		if address != "" {
			serverAddrSet[address] = true
		}
	}

	for i := range existingNodes {
		node := &existingNodes[i]
		existingNodeNames[node.NodeName] = true
		var config map[string]interface{}
		if err := json.Unmarshal([]byte(node.ClashConfig), &config); err != nil {
			continue
		}
		configServer, _ := config["server"].(string)
		belongs := node.OriginalServer == server.Name || (node.OriginalServer == "" && serverAddrSet[configServer])
		physical := node.NodeType == "" || node.NodeType == "physical"
		if !belongs || !physical {
			continue
		}
		if node.InboundTag != "" {
			key := server.Name + ":" + node.InboundTag
			existingByTag[key] = append(existingByTag[key], node)
		}
		protocol, _ := config["type"].(string)
		port, _ := config["port"].(float64)
		if protocol == "" || port == 0 {
			continue
		}
		fingerprint := fmt.Sprintf("%s:%s:%d", server.Name, normalizeProtocol(protocol), int(port))
		if _, exists := existingByFingerprint[fingerprint]; !exists {
			existingByFingerprint[fingerprint] = node
		}
	}

	// 先确保 admin email 已经在 vless/vmess/trojan inbound 的 clients[] 里。
	// 历史 inbound(从 relaydock 迁过来 / 老 agent 手动加的)往往只有用户原始 client,没有 admin 的 — 流量统计会算到别人头上、
	// admin 也无法以"自己的身份"连。这里给缺失的 inbound 自动补一个 admin client,凭据现场生成,后续同步幂等不重复。
	failedCredentialRepair := make(map[string]bool)
	for index := range inboundsResp.Inbounds {
		inbound := inboundsResp.Inbounds[index]
		protocol, _ := inbound["protocol"].(string)
		// 只对带 clients[] 的协议补 admin client;ss 类协议是入站全局密码,没有 per-client 身份
		if protocol != "vless" && protocol != "vmess" && protocol != "trojan" {
			continue
		}
		tag, _ := inbound["tag"].(string)
		if tag == "" || tag == "api" {
			continue
		}

		// For a panel-managed Reality node, the database credential is the
		// published contract. Restore it to the Agent before deriving a client
		// configuration from the live inbound.
		if existing := existingByTag[server.Name+":"+tag]; len(existing) > 0 && isVLESSRealityInbound(inbound) {
			existingNode := existing[0]
			reconciled, changed, managed, reconcileErr := reconcileManagedRealityInbound(inbound, existingNode, username)
			if reconcileErr != nil {
				response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: Reality 凭据校验失败: %v", tag, reconcileErr))
				failedCredentialRepair[tag] = true
				continue
			}
			if managed {
				if changed {
					mutationID := inventoryMutationByTag[tag]
					if !inventoryMutationKnown[tag] || strings.TrimSpace(mutationID) == "" {
						response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: Agent 未提供 Reality 入站的精确所有权，拒绝整份替换", tag))
						failedCredentialRepair[tag] = true
						continue
					}
					if err := h.replaceInboundForSync(ctx, serverID, reconciled, mutationID); err != nil {
						response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: Reality 凭据修复失败: %v", tag, err))
						failedCredentialRepair[tag] = true
						continue
					}
					log.Printf("[Remote Manage] Restored managed Reality credential (server=%s tag=%s)", server.Name, tag)
				}
				inboundsResp.Inbounds[index] = reconciled
				continue
			}
		}

		settings, _ := inbound["settings"].(map[string]interface{})
		if settings == nil {
			continue
		}
		clients, _ := settings["clients"].([]interface{})
		var refClient map[string]interface{}
		adminIndex := -1
		hasAdmin := false
		for clientIndex, c := range clients {
			cm, _ := c.(map[string]interface{})
			if cm == nil {
				continue
			}
			if e, _ := cm["email"].(string); managedInboundIdentityBelongsToUser(e, username, tag) {
				hasAdmin = true
				adminIndex = clientIndex
				break
			}
			if refClient == nil {
				refClient = cm
			}
		}
		if hasAdmin {
			if adminIndex > 0 {
				ordered := make([]interface{}, 0, len(clients))
				ordered = append(ordered, clients[adminIndex])
				ordered = append(ordered, clients[:adminIndex]...)
				ordered = append(ordered, clients[adminIndex+1:]...)
				settings["clients"] = ordered
				inbound["settings"] = settings
			}
			continue
		}
		// 生成新 client。flow 复用现有 client 的(reality/vision 必须一致);其它字段 agent 端自行补默认
		newClient := map[string]interface{}{"email": username}
		switch protocol {
		case "vless", "vmess":
			newClient["id"] = uuid.New().String()
			if refClient != nil {
				if flow, ok := refClient["flow"].(string); ok && flow != "" {
					newClient["flow"] = flow
				}
			} else if isVLESSRealityInbound(inbound) {
				newClient["flow"] = "xtls-rprx-vision"
			}
		case "trojan":
			newClient["password"] = uuid.New().String()
		}
		if err := addClientToInbound(ctx, h, server.ID, tag, newClient); err != nil {
			log.Printf("[Remote Manage] inject admin client failed (server=%s tag=%s): %v", server.Name, tag, err)
			if isVLESSRealityInbound(inbound) {
				response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: Reality 管理客户端补全失败: %v", tag, err))
				failedCredentialRepair[tag] = true
			}
			continue
		}
		log.Printf("[Remote Manage] Injected admin client into inbound (server=%s tag=%s email=%s protocol=%s)", server.Name, tag, username, protocol)
		// 更新本次循环的 in-memory inbound 视图,后续 routed 检测 / 节点 dedup 才能正确看到 admin client
		settings["clients"] = append([]interface{}{newClient}, clients...)
		inbound["settings"] = settings
	}

	// 处理每个入站并创建节点
	for _, inbound := range inboundsResp.Inbounds {
		tag, _ := inbound["tag"].(string)
		protocol, _ := inbound["protocol"].(string)
		port, _ := inbound["port"].(float64)
		mutationID := inventoryMutationByTag[tag]
		mutationKnown := inventoryMutationKnown[tag]

		if canonicalManagedProtocol(protocol) == "wireguard" {
			// Inventory entries without a client private key are external or historical
			// WireGuard inbounds. Reconcile only their public resource metadata here;
			// the dedicated panel creation path creates ordinary subscription nodes.
			if _, resourceErr := h.upsertWireGuardManagedResource(ctx, serverID, "", "system-sync", inbound, mutationID); resourceErr != nil {
				response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: WireGuard 管理记录同步失败: %v", tag, resourceErr))
			}
			response.SkippedCount++
			continue
		}
		if tag == "api" || isTunnelProtocol(protocol) {
			response.SkippedCount++
			continue
		}
		if failedCredentialRepair[tag] {
			response.SkippedCount++
			continue
		}

		// 将入站转换为 Clash 代理配置(server 保持用 IP,域名可能走 CDN)
		// 即便该 inbound 会被 dedupe skip,我们仍需 clash_config 来 claim 同 server:port:proto 的其它外部节点
		tunnelPort := 0
		if tunnelInSettingsPort > 0 && int(port) == tunnelInSettingsPort {
			tunnelPort = 443
		}
		effectiveServerHost := serverHost
		if effPort, effHost := applyWSSClientRewrite(inbound, server); effPort > 0 {
			tunnelPort = effPort
			effectiveServerHost = effHost
		}
		clashProxy, err := h.inboundToClashProxy(inbound, effectiveServerHost, server.Name, tunnelPort, username)
		if err != nil {
			// A partial inventory entry cannot be converted safely. Never mutate or
			// delete it from a scan: ownership may have changed after discovery.
			if err.Error() == "no settings found" {
				response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: Agent 清单缺少 settings，已跳过且未自动删除", tag))
				response.SkippedCount++
				continue
			}
			response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: %v", tag, err))
			response.SkippedCount++
			continue
		}
		if clashProxy == nil {
			response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 无法生成节点配置", tag))
			response.SkippedCount++
			continue
		}
		clashConfigJSON, err := json.Marshal(clashProxy)
		if err != nil {
			response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 序列化配置失败", tag))
			response.SkippedCount++
			continue
		}

		// dedup key 取 clashProxy 内的 type/port —— 与存量节点 clash_config 字段同源,确保 tunnel 端口映射等规则两边一致
		proxyType, _ := clashProxy["type"].(string)
		proxyPort := 0
		switch p := clashProxy["port"].(type) {
		case float64:
			proxyPort = int(p)
		case int:
			proxyPort = p
		}
		dedupeKey := fmt.Sprintf("%s:%s:%d", server.Name, normalizeProtocol(proxyType), proxyPort)

		// 先尝试 claim 所有匹配的未认领外部节点 — 这一步必须在 dedupe 之前,
		// 因为「回落+路由出站」场景下 1 个 inbound 可能对应 N 个客户端节点(uuid/email 不同),
		// 即使其中 1 个节点已经认领了这个 inbound(导致 dedupe 命中),其余的也仍需要 claim。
		claimedThis := h.tryClaimExternalNodeForSync(ctx, server, protocol, int(port), string(clashConfigJSON), tag, mutationID)
		if claimedThis {
			response.ClaimedCount++
			if tag != "" {
				response.SyncedTags = append(response.SyncedTags, fmt.Sprintf("%s (port:%d) [claimed]", tag, int(port)))
			}
		}

		// Step 1: an exact physical-node match is reconciled, not merely skipped.
		// Live transport/security fields are authoritative, while user-selected
		// endpoint and chain fields remain stable.
		if tag != "" {
			if matchingNodes := existingByTag[server.Name+":"+tag]; len(matchingNodes) > 0 {
				changedCount := 0
				failed := false
				for _, existingNode := range matchingNodes {
					updatedNode, changed, mergeErr := mergeManagedPhysicalNodeConfig(*existingNode, clashProxy)
					if mergeErr != nil {
						response.Errors = append(response.Errors, fmt.Sprintf("tag=%s node=%d: 节点配置校准失败: %v", tag, existingNode.ID, mergeErr))
						failed = true
						continue
					}
					if mutationKnown && updatedNode.InboundMutationID != mutationID {
						updatedNode.InboundMutationID = mutationID
						changed = true
					}
					if !changed {
						continue
					}
					storedNode, updateErr := h.repo.UpdateNode(ctx, updatedNode)
					if updateErr != nil {
						response.Errors = append(response.Errors, fmt.Sprintf("tag=%s node=%d: 节点配置回写失败: %v", tag, existingNode.ID, updateErr))
						failed = true
						continue
					}
					*existingNode = storedNode
					changedCount++
				}
				if failed {
					response.Success = false
				}
				if changedCount > 0 {
					response.SyncedCount += changedCount
					response.SyncedTags = append(response.SyncedTags, fmt.Sprintf("%s (port:%d) [reconciled x%d]", tag, int(port), changedCount))
				} else {
					response.SkippedCount++
				}
				continue
			}
		}

		// Step 2: clash 配置指纹(server+协议+端口)匹配 → skip 创建,但若 agent 这次扫到的 tag 与库里不一致,
		//          把库里 tag 校正成最新值;这样下次同步就能走 Step 1 快速通道。
		if existingNode, ok := existingByFingerprint[dedupeKey]; ok {
			needsUpdate := tag != "" && existingNode.InboundTag != tag
			if mutationKnown && existingNode.InboundMutationID != mutationID {
				needsUpdate = true
			}
			if needsUpdate {
				previousTag := existingNode.InboundTag
				existingNode.InboundTag = tag
				if mutationKnown {
					existingNode.InboundMutationID = mutationID
				}
				if stored, err := h.repo.UpdateNode(ctx, *existingNode); err != nil {
					log.Printf("[Remote Manage] Reconcile node ownership id=%d failed: %v", existingNode.ID, err)
				} else {
					*existingNode = stored
					log.Printf("[Remote Manage] Reconciled inbound_tag id=%d: %q → %q (matched by config fingerprint)", existingNode.ID, previousTag, tag)
					existingByTag[server.Name+":"+tag] = append(existingByTag[server.Name+":"+tag], existingNode)
				}
			}
			response.SkippedCount++
			continue
		}

		// 创建节点名称:如果没有标签,则使用协议:端口
		var nodeName string
		if tag != "" {
			nodeName = fmt.Sprintf("[%s] %s", server.Name, tag)
		} else {
			nodeName = fmt.Sprintf("[%s] %s:%d", server.Name, protocol, int(port))
		}

		// 走到这里已过 Step 1(tag)+ Step 2(fingerprint)两道真重复闸门,撞名一定是"不同物理节点碰巧同名"。
		if existingNodeNames[nodeName] {
			if forceOverride {
				// 强制覆盖:删除同名节点,后面走"创建"路径覆盖
				for _, n := range existingNodes {
					if n.NodeName == nodeName {
						if err := h.repo.DeleteNode(ctx, n.ID, username); err != nil {
							response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 删除旧节点失败: %v", tag, err))
							response.SkippedCount++
							continue
						}
						break
					}
				}
				delete(existingNodeNames, nodeName)
			} else {
				// 撞名 → 加协议后缀保证唯一(否则订阅侧会出现重复 proxy name),而不是 skip 丢节点
				nodeName = storage.UniqueNodeName(nodeName, protocol, existingNodeNames)
			}
		}

		// 如果上一步 claim 命中,本次循环已经处理完,不再走"创建新节点"分支
		if claimedThis {
			response.SyncedCount++
			// claim 后该节点已落库,占用当前 fingerprint/tag,后续同步循环里别再生成重复
			existingByFingerprint[dedupeKey] = &storage.Node{InboundTag: tag}
			if tag != "" {
				existingByTag[server.Name+":"+tag] = append(existingByTag[server.Name+":"+tag], &storage.Node{InboundTag: tag, OriginalServer: server.Name, NodeType: "physical"})
			}
			continue
		}

		// 把 clash 配置的 name 同步成最终 nodeName(撞名改名后必须一致,订阅用的是 clash 配置里的 name)
		clashProxy["name"] = nodeName
		if b, mErr := json.Marshal(clashProxy); mErr == nil {
			clashConfigJSON = b
		}

		// 创建节点
		node := storage.Node{
			Username:          username,
			NodeName:          nodeName,
			Protocol:          protocol,
			ClashConfig:       string(clashConfigJSON),
			ParsedConfig:      string(clashConfigJSON),
			Enabled:           true,
			Tag:               fmt.Sprintf("远程:%s", server.Name),
			OriginalServer:    server.Name,
			InboundTag:        tag,
			InboundMutationID: mutationID,
		}

		if _, err := h.repo.CreateNode(ctx, node); err != nil {
			response.Errors = append(response.Errors, fmt.Sprintf("tag=%s: 创建节点失败: %v", tag, err))
			continue
		}

		response.SyncedCount++
		response.CreatedCount++
		if tag != "" {
			response.SyncedTags = append(response.SyncedTags, fmt.Sprintf("%s (port:%d)", tag, int(port)))
		} else {
			response.SyncedTags = append(response.SyncedTags, fmt.Sprintf("%s:%d", protocol, int(port)))
		}

		// 更新 dedup 索引,防止同一批次同 fingerprint 的入站再次落到这里(理论上 inbound 列表不会重复,纯防御)
		existingByFingerprint[dedupeKey] = &storage.Node{InboundTag: tag}
		if tag != "" {
			existingByTag[server.Name+":"+tag] = append(existingByTag[server.Name+":"+tag], &storage.Node{InboundTag: tag, OriginalServer: server.Name, NodeType: "physical"})
		}
		existingNodeNames[nodeName] = true
	}

	// 同步末尾顺手把该服务器下已存在节点的 clash_config.server 字段刷成当前 serverHost。
	// 主要处理"服务器配过域名后 / IP 漂移后,老节点的 server 字段还停在旧 IP"的场景 — 用户每次同步就自动校正。
	if refreshed, err := h.repo.RefreshNodesServerAddress(ctx, server.Name, serverHost); err != nil {
		log.Printf("[Remote Manage] Refresh node server address failed for %s: %v", server.Name, err)
	} else if refreshed > 0 {
		log.Printf("[Remote Manage] Refreshed %d node(s) server address → %s for %s", refreshed, serverHost, server.Name)
	}
	// v6 节点单独校正到当前 IPv6 地址(RefreshNodesServerAddress 只动 v4/域名节点)
	if v6 := strings.TrimSpace(server.IPAddressV6); v6 != "" {
		if refreshed, err := h.repo.RefreshNodesServerAddressV6(ctx, server.Name, v6); err != nil {
			log.Printf("[Remote Manage] Refresh v6 node server address failed for %s: %v", server.Name, err)
		} else if refreshed > 0 {
			log.Printf("[Remote Manage] Refreshed %d v6 node(s) server address → %s for %s", refreshed, v6, server.Name)
		}
	}

	// 路由出站节点识别:扫所有 inbound 的 clients[],建立 凭据值 → email 映射;
	// 已存在节点的 clash_config 凭据(uuid / password)能在这里反查到 email,且 email 命中 emailToOutbound 时,
	// 把节点升级为 routed_outbound 类型,parent 指向同 inbound 下"非路由"节点(master)。识别失败不阻断 sync。
	if len(emailToOutbound) > 0 {
		// per-inbound 视角:protocol:port → (credToEmail / clients)
		type inboundClientMap struct {
			credToEmail map[string]string                 // uuid|password → email
			emailToCred map[string]map[string]interface{} // email → 完整 client(用来自动建节点)
			rawInbound  map[string]interface{}            // 原始 inbound 引用,后续可调 inboundToClashProxy
		}
		perInbound := map[string]*inboundClientMap{}
		for _, inbound := range inboundsResp.Inbounds {
			protocol, _ := inbound["protocol"].(string)
			port, _ := inbound["port"].(float64)
			if protocol == "" || port == 0 || isTunnelProtocol(protocol) {
				continue
			}
			settings, _ := inbound["settings"].(map[string]interface{})
			if settings == nil {
				continue
			}
			clients, _ := settings["clients"].([]interface{})
			if len(clients) == 0 {
				continue
			}
			tunnelPortForKey := 0
			if tunnelInSettingsPort > 0 && int(port) == tunnelInSettingsPort {
				tunnelPortForKey = 443
			}
			effectivePort := int(port)
			if tunnelPortForKey > 0 {
				effectivePort = tunnelPortForKey
			}
			key := fmt.Sprintf("%s:%s:%d", server.Name, normalizeProtocol(protocol), effectivePort)
			m := &inboundClientMap{
				credToEmail: map[string]string{},
				emailToCred: map[string]map[string]interface{}{},
				rawInbound:  inbound,
			}
			for _, c := range clients {
				cm, _ := c.(map[string]interface{})
				if cm == nil {
					continue
				}
				email, _ := cm["email"].(string)
				if email == "" {
					continue
				}
				m.emailToCred[email] = cm
				if id, ok := cm["id"].(string); ok && id != "" {
					m.credToEmail[id] = email
				}
				if pw, ok := cm["password"].(string); ok && pw != "" {
					m.credToEmail[pw] = email
				}
			}
			perInbound[key] = m
		}

		// 第一遍:按 fingerprint 找该 inbound 下的「master」物理节点 —— 凭据 email 不在 emailToOutbound 里的那个(默认/未路由用户)。
		// 找不到 master 也允许其它路由节点处理,只是 parent 留空。
		masterByFingerprint := map[string]int64{}
		for i := range existingNodes {
			n := &existingNodes[i]
			if n.OriginalServer != server.Name || n.NodeType == "routed" {
				continue
			}
			var cfg map[string]interface{}
			if err := json.Unmarshal([]byte(n.ClashConfig), &cfg); err != nil {
				continue
			}
			proto, _ := cfg["type"].(string)
			port, _ := cfg["port"].(float64)
			if proto == "" || port == 0 {
				continue
			}
			fp := fmt.Sprintf("%s:%s:%d", server.Name, normalizeProtocol(proto), int(port))
			ib := perInbound[fp]
			if ib == nil {
				continue
			}
			var cred string
			for _, k := range []string{"uuid", "password"} {
				if v, _ := cfg[k].(string); v != "" {
					cred = v
					break
				}
			}
			if cred == "" {
				continue
			}
			email := ib.credToEmail[cred]
			if _, isRouted := emailToOutbound[email]; !isRouted {
				// 该节点凭据对应的 email 不在路由规则里 → 视为 master(默认用户)
				if _, exists := masterByFingerprint[fp]; !exists {
					masterByFingerprint[fp] = n.ID
				}
			}
		}

		// 第二遍:已存在的节点凭据对应 email 命中路由规则 → 升级为 routed,parent 指 master
		matchedEmails := map[string]bool{} // 用于第三遍判断"哪些 email 还没节点"
		for i := range existingNodes {
			n := &existingNodes[i]
			if n.OriginalServer != server.Name {
				continue
			}
			var cfg map[string]interface{}
			if err := json.Unmarshal([]byte(n.ClashConfig), &cfg); err != nil {
				continue
			}
			proto, _ := cfg["type"].(string)
			port, _ := cfg["port"].(float64)
			if proto == "" || port == 0 {
				continue
			}
			fp := fmt.Sprintf("%s:%s:%d", server.Name, normalizeProtocol(proto), int(port))
			ib := perInbound[fp]
			if ib == nil {
				continue
			}
			var cred string
			for _, k := range []string{"uuid", "password"} {
				if v, _ := cfg[k].(string); v != "" {
					cred = v
					break
				}
			}
			if cred == "" {
				continue
			}
			email := ib.credToEmail[cred]
			outTag, ok := emailToOutbound[email]
			if !ok {
				continue
			}
			matchedEmails[fp+":"+email] = true
			parentID := masterByFingerprint[fp]
			if err := h.repo.MarkNodeAsRouted(ctx, n.ID, outTag, parentID); err != nil {
				log.Printf("[Remote Manage] MarkNodeAsRouted id=%d email=%q → %s failed: %v", n.ID, email, outTag, err)
				continue
			}
			log.Printf("[Remote Manage] Detected routed node id=%d %q: email=%q → outboundTag=%q parent=%d", n.ID, n.NodeName, email, outTag, parentID)
			// 把这个 routed client 写进 admin 的 user_subaccounts(已存在则刷新凭据/激活状态)。
			// 不写的话:每日流量通知合并子账号失败、套餐分配也找不到这个 routed 节点对应的 admin 子账号。
			if client := ib.emailToCred[email]; client != nil {
				if credJSON, err := json.Marshal(client); err == nil {
					if _, err := h.repo.UpsertUserSubaccount(ctx, storage.UserSubaccount{
						Username: username, RoutedNodeID: n.ID, Email: email, CredentialJSON: string(credJSON), IsActive: true,
					}); err != nil {
						log.Printf("[Remote Manage] UpsertUserSubaccount routed_node=%d email=%q failed: %v", n.ID, email, err)
					}
				}
			}
		}

		// 次级 dedup:扫已有节点,记录已经存在的 (server, inbound_tag, outbound_tag) 三元组,
		// 防止上一次因为凭据映射错(uuid 取了 master 的)留下来的脏数据继续被当成"还没节点"再造一份。
		existingRoutedTriple := map[string]bool{}
		for _, n := range existingNodes {
			if n.OriginalServer != server.Name {
				continue
			}
			if n.NodeType != "routed" || n.RoutedOutboundTag == "" {
				continue
			}
			existingRoutedTriple[n.InboundTag+":"+n.RoutedOutboundTag] = true
		}

		// 第三遍:为没有节点的 routed email 自动建一个 routed 节点
		for fp, ib := range perInbound {
			master, hasMaster := masterByFingerprint[fp]
			if !hasMaster {
				continue // 没找到 master,无法挂 parent,这一轮跳过(等用户先 sync 出 master 物理节点)
			}
			inboundTagStr, _ := ib.rawInbound["tag"].(string)
			for email, client := range ib.emailToCred {
				outTag, isRouted := emailToOutbound[email]
				if !isRouted {
					continue
				}
				if matchedEmails[fp+":"+email] {
					continue // 已有节点的凭据对应该 email
				}
				if existingRoutedTriple[inboundTagStr+":"+outTag] {
					continue // 已经有一个 routed 节点占据这条 outbound,即便凭据值错了也不再追加
				}
				// 用 inboundToClashProxy 构造 clash 配置,然后把凭据字段替换为本 client 的
				tunnelPortForKey := 0
				port, _ := ib.rawInbound["port"].(float64)
				if tunnelInSettingsPort > 0 && int(port) == tunnelInSettingsPort {
					tunnelPortForKey = 443
				}
				effectiveServerHostForKey := serverHost
				if effPort, effHost := applyWSSClientRewrite(ib.rawInbound, server); effPort > 0 {
					tunnelPortForKey = effPort
					effectiveServerHostForKey = effHost
				}
				proxy, err := h.inboundToClashProxy(ib.rawInbound, effectiveServerHostForKey, server.Name, tunnelPortForKey)
				if err != nil || proxy == nil {
					log.Printf("[Remote Manage] auto-create routed node for email=%q skip: build clash failed: %v", email, err)
					continue
				}
				// xray 客户端的字段 ↔ clash 字段映射(vless/vmess/trojan):
				//   client.id ↔ proxy.uuid (vless/vmess)
				//   client.password ↔ proxy.password (trojan/ss)
				//   client.email 透传方便后续反查
				if id, ok := client["id"].(string); ok && id != "" {
					proxy["uuid"] = id
				}
				if pw, ok := client["password"].(string); ok && pw != "" {
					proxy["password"] = pw
				}
				if flow, ok := client["flow"].(string); ok && flow != "" {
					proxy["flow"] = flow
				}
				if aid, ok := client["alterId"]; ok {
					proxy["alterId"] = aid
				}
				if cipher, ok := client["cipher"].(string); ok && cipher != "" {
					proxy["cipher"] = cipher
				}
				nodeName := fmt.Sprintf("[%s] %s · %s", server.Name, inboundTagStr, email)
				proxy["name"] = nodeName
				cfgJSON, err := json.Marshal(proxy)
				if err != nil {
					continue
				}
				protocolStr, _ := ib.rawInbound["protocol"].(string)
				node := storage.Node{
					Username:       username,
					NodeName:       nodeName,
					Protocol:       protocolStr,
					ClashConfig:    string(cfgJSON),
					ParsedConfig:   string(cfgJSON),
					Enabled:        true,
					Tag:            fmt.Sprintf("远程:%s", server.Name),
					OriginalServer: server.Name,
					InboundTag:     inboundTagStr,
				}
				created, err := h.repo.CreateNode(ctx, node)
				if err != nil {
					log.Printf("[Remote Manage] auto-create routed node for email=%q failed: %v", email, err)
					continue
				}
				// 同步给 admin 注册子账号 — 同 Pass 2 的理由
				if credJSON, err := json.Marshal(client); err == nil {
					if _, err := h.repo.UpsertUserSubaccount(ctx, storage.UserSubaccount{
						Username: username, RoutedNodeID: created.ID, Email: email, CredentialJSON: string(credJSON), IsActive: true,
					}); err != nil {
						log.Printf("[Remote Manage] UpsertUserSubaccount routed_node=%d email=%q failed: %v", created.ID, email, err)
					}
				}
				// CreateNode 没有写 node_type/parent/routed_outbound_tag,补一刀
				if err := h.repo.MarkNodeAsRouted(ctx, created.ID, outTag, master); err != nil {
					log.Printf("[Remote Manage] auto-create: MarkNodeAsRouted id=%d failed: %v", created.ID, err)
				}
				existingRoutedTriple[inboundTagStr+":"+outTag] = true
				response.SyncedCount++
				response.CreatedCount++
				log.Printf("[Remote Manage] Auto-created routed node id=%d email=%q → outboundTag=%q parent=%d", created.ID, email, outTag, master)
			}
		}
	}

	if h.limiterPusher != nil && response.CreatedCount+response.ClaimedCount > 0 {
		go h.limiterPusher.PushToServer(context.Background(), server.ID)
	}
	response.Message = fmt.Sprintf("已同步 %d 个节点(绑定 %d 个，新增 %d 个)，跳过 %d 个",
		response.SyncedCount, response.ClaimedCount, response.CreatedCount, response.SkippedCount)
	if len(response.Errors) > 0 {
		response.Success = false
	}
	return response
}

// protocolEquivalent 判断 clash type 和 xray protocol 是否等价。
// clash 用 `type: ss/vless/vmess/trojan`,xray 用 `protocol: shadowsocks/vless/vmess/trojan`,
// 这里把 ss <-> shadowsocks 同等化(其他名字一致)。
func protocolEquivalent(clashType, xrayProtocol string) bool {
	return normalizeProtocol(clashType) == normalizeProtocol(xrayProtocol)
}

// normalizeProtocol 把 clash type 和 xray protocol 统一成同一个规范形式,
// 便于参与 dedup key 拼装(参与字符串匹配 而不只是相等判断)。
func normalizeProtocol(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "ss" {
		return "shadowsocks"
	}
	return s
}

// 同样的等价判断,也给 NodeSyncListener / 别处用。在 event 包里也有 tryClaim,
// 那边自己也保留一份语义一致的判断;此处不导出避免跨包耦合。

// MatchRemoteServerByNodeHost 给定一个 clash 配置(JSON),如果它的 server 字段命中
// 任一已注册 remote_server 的 IPAddress/Domain/PullAddress,返回那台 server。
// 用于"导入节点时识别它是否指向 relaydock 已管理的 server",从而自动 claim。
// overrideHost 非空时用它替代 clash.server 匹配 —— 中转节点 clash.server 是中转地址,必须用
// 原始源站地址(relay_orig_server)才能匹配到真实 server。找不到返回 (nil, nil)。
func (h *RemoteManageHandler) MatchRemoteServerByNodeHost(ctx context.Context, clashConfigJSON string, overrideHost string) (*storage.RemoteServer, error) {
	srv := strings.TrimSpace(overrideHost)
	if srv == "" {
		if strings.TrimSpace(clashConfigJSON) == "" {
			return nil, nil
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(clashConfigJSON), &cfg); err != nil {
			return nil, nil
		}
		s, _ := cfg["server"].(string)
		srv = strings.TrimSpace(s)
	}
	if srv == "" {
		return nil, nil
	}
	servers, err := h.repo.ListRemoteServers(ctx)
	if err != nil {
		return nil, err
	}
	for i := range servers {
		s := &servers[i]
		for _, host := range []string{s.IPAddress, s.Domain, s.PullAddress} {
			if strings.TrimSpace(host) == "" {
				continue
			}
			if strings.EqualFold(host, srv) {
				return s, nil
			}
		}
	}
	return nil, nil
}

// tryClaimExternalNodeForSync 在 sync inbounds → nodes 流程里,扫"外部节点"
// (original_server=” AND inbound_tag=”),按 server 地址(IP/Domain/PullAddress 任一)+ port + protocol
// 匹配,把命中的节点全部升级为受管节点(填上 original_server + inbound_tag),返回是否至少 claim 了一个。
//
// 全部 claim 而非 claim 第一个:同一台服务器使用「回落+路由出站」时,订阅里会出现多条
// server+port+protocol 完全相同、只是用户凭据 / email 不同的客户端节点(各自走不同上游路径),
// 都应该匹配到这台服务器,见 Issue: hk-n.2ha.me 多个节点只匹配到 1 个的反馈。
func (h *RemoteManageHandler) tryClaimExternalNodeForSync(ctx context.Context, server *storage.RemoteServer, protocol string, port int, clashConfigJSON, inboundTag, mutationID string) bool {
	candidates := map[string]bool{}
	for _, a := range []string{server.IPAddress, server.Domain, server.PullAddress} {
		a = strings.TrimSpace(a)
		if a != "" {
			candidates[a] = true
		}
	}
	if len(candidates) == 0 {
		return false
	}
	allNodes, err := h.repo.ListAllNodes(ctx)
	if err != nil {
		return false
	}
	claimedAny := false
	for _, n := range allNodes {
		owner, ownerErr := h.repo.GetUser(ctx, n.Username)
		if ownerErr != nil || owner.Role != storage.RoleAdmin {
			continue
		}
		if strings.TrimSpace(n.OriginalServer) != "" || strings.TrimSpace(n.InboundTag) != "" {
			continue
		}
		if n.NodeType == "routed" {
			continue
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(n.ClashConfig), &cfg); err != nil {
			continue
		}
		srv, _ := cfg["server"].(string)
		if !candidates[srv] {
			continue
		}
		var cfgPort int
		switch p := cfg["port"].(type) {
		case float64:
			cfgPort = int(p)
		case int:
			cfgPort = p
		}
		if cfgPort != port {
			continue
		}
		proto, _ := cfg["type"].(string)
		if !protocolEquivalent(proto, protocol) {
			continue
		}
		// 命中:用 agent 转出来的 clash_config 作为「连接配置」基础,但保留原节点名(用户改过的中文名)
		// 以及原 clash_config 里区分各节点的凭据字段(uuid/password/email,因为这是回落+路由出站下区分 route 的关键)
		mergedConfig := clashConfigJSON
		var newCfg map[string]any
		if err := json.Unmarshal([]byte(clashConfigJSON), &newCfg); err == nil {
			if name, _ := cfg["name"].(string); name != "" {
				newCfg["name"] = name
			}
			// 凭据字段 — 多节点共用同一 inbound 时,这些字段是区分路由的关键,必须保留原值
			for _, k := range []string{"uuid", "password", "email", "alterId", "cipher"} {
				if v, ok := cfg[k]; ok {
					newCfg[k] = v
				}
			}
			if updated, err := json.Marshal(newCfg); err == nil {
				mergedConfig = string(updated)
			}
		}
		if err := h.repo.ClaimExternalNode(ctx, n.ID, server.Name, inboundTag, mutationID, fmt.Sprintf("远程:%s", server.Name), mergedConfig); err != nil {
			log.Printf("[Remote Manage] tryClaim node %d failed: %v", n.ID, err)
			continue
		}
		log.Printf("[Remote Manage] Claimed external node id=%d name=%q for %s/%s:%d", n.ID, n.NodeName, server.Name, protocol, port)
		claimedAny = true
	}
	return claimedAny
}

// ================== X射线系统配置==================

// 将 xray 系统配置请求代理到远程服务器
func (h *RemoteManageHandler) HandleXraySystemConfig(w http.ResponseWriter, r *http.Request) {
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
	}

	result, err := h.forwardToRemoteServer(r.Context(), id, r.Method, "/api/child/xray/system-config", body)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// ================== 将入站同步到节点 ==================

// SyncInboundsToNodesRequest 表示将入站同步到节点的请求
type SyncInboundsToNodesRequest struct {
	ServerHost    string `json:"server_host"`    // 远程服务器的对外访问地址
	ForceOverride bool   `json:"force_override"` // 是否强制覆盖已存在的节点
}

// SyncInboundsToNodesResponse 表示同步入站的响应
type SyncInboundsToNodesResponse struct {
	Success      bool     `json:"success"`
	Message      string   `json:"message"`
	SyncedCount  int      `json:"synced_count"`
	ClaimedCount int      `json:"claimed_count"` // 自动绑定已有外部节点的数量
	CreatedCount int      `json:"created_count"` // 新建节点的数量
	SkippedCount int      `json:"skipped_count"`
	SyncedTags   []string `json:"synced_tags,omitempty"`
	Errors       []string `json:"errors,omitempty"`
}

// 将远程服务器的入站同步到节点表(手动触发)。
// 与 WS scan_result 自动同步共用 syncInboundsToNodes 实现 — 不再单独写一份循环逻辑,
// 防止 claim/dedupe/规则跨入口漂移。
func (h *RemoteManageHandler) HandleSyncInboundsToNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		remoteWriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	remoteWriteError(w, http.StatusGone, "入站反向同步已停用；请从节点管理创建服务器节点，导入节点仅用于订阅与用户分配")
}
