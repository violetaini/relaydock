package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/event"
	"github.com/violetaini/relaydock/internal/storage"
)

func (h *RemoteManageHandler) HandleInbounds(w http.ResponseWriter, r *http.Request) {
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
	var inboundReq map[string]interface{}
	var clientSkipCertVerify bool
	if r.Method == http.MethodPost {
		body, err = io.ReadAll(r.Body)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to read body")
			return
		}
		// 解析请求体以获取入站配置
		if err := json.Unmarshal(body, &inboundReq); err != nil {
			remoteWriteError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		clientSkipCertVerify, err = extractManagedClientOptions(inboundReq)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		action := strings.ToLower(strings.TrimSpace(wireGuardStringValue(inboundReq["action"])))
		if action == "" || action == "add" {
			if strings.TrimSpace(wireGuardStringValue(inboundReq["mutation_id"])) == "" {
				inboundReq["mutation_id"] = "managed-inbound:" + uuid.NewString()
			}
			applyManagedInboundSniffing(inboundReq)
			normalizeShadowsocksInboundDefaults(inboundReq)
			normalizeChitandaInboundDefaults(inboundReq)
			inbound, _ := inboundReq["inbound"].(map[string]interface{})
			if err := validateShadowsocks2022ChaChaInbound(inbound); err != nil {
				remoteWriteError(w, http.StatusBadRequest, err.Error())
				return
			}
		} else if action == "remove" {
			tag := strings.TrimSpace(wireGuardStringValue(inboundReq["tag"]))
			if tag == "" {
				remoteWriteError(w, http.StatusBadRequest, "入站 Tag 不能为空")
				return
			}
		}
		body, err = json.Marshal(inboundReq)
		if err != nil {
			remoteWriteError(w, http.StatusBadRequest, "failed to normalize client options")
			return
		}
	}

	// 添加节点(add inbound)时校验:inbound.settings.clients/accounts 只能包含"当前登录账号自己"。
	// 用户卡片在前端已锁死,但后端必须独立校验,防止普通用户绕过前端直接构造请求把别人的 uuid/email 塞进节点。
	// 管理员是节点管理者,可添加任意 client(任意 uuid/email),不受此限制。
	// 注:套餐分配用户走的是 addUserToInbound → forwardToRemoteServer,不经过本 HTTP handler,不受影响。
	var reservedMutationID string
	if r.Method == http.MethodPost && inboundReq != nil {
		action, _ := inboundReq["action"].(string)
		if al := strings.ToLower(action); al == "" || al == "add" {
			uname := auth.UsernameFromContext(r.Context())
			if !userIsAdmin(r.Context(), h.repo, uname) {
				if msg := validateInboundClientsSelfOnly(r.Context(), inboundReq); msg != "" {
					remoteWriteError(w, http.StatusForbidden, msg)
					return
				}
			}
		}
	}

	// POST 是一条多步远程写链：证书落盘、inbound 变更、Reality 路由以及
	// WSS nginx 聚合都必须在同一 server mutation lease 内完成。GET 保持原来的无写租约路径。
	operationCtx := r.Context()
	if r.Method == http.MethodPost {
		leasedCtx, release, leaseErr := h.repo.AcquireRemoteServerExclusiveMutationLease(operationCtx, id)
		if leaseErr != nil {
			remoteWriteForwardError(w, leaseErr)
			return
		}
		defer release()
		operationCtx = leasedCtx
	}
	if r.Method == http.MethodPost && inboundReq != nil &&
		strings.EqualFold(strings.TrimSpace(wireGuardStringValue(inboundReq["action"])), "remove") &&
		strings.TrimSpace(wireGuardStringValue(inboundReq["mutation_id"])) == "" {
		tag := strings.TrimSpace(wireGuardStringValue(inboundReq["tag"]))
		mutationID, resolveErr := h.repo.FindInboundMutationID(operationCtx, id, tag)
		if resolveErr != nil {
			remoteWriteError(w, http.StatusConflict, "无法确认当前入站所有权: "+resolveErr.Error())
			return
		}
		if mutationID == "" {
			// Upgrade adoption: a newer Agent may already have a real sidecar owner
			// while legacy database rows still contain an empty token.
			if adoptionErr := h.reconcileRemoteInboundOwnershipFromAgent(operationCtx, id, tag); adoptionErr == nil {
				mutationID, resolveErr = h.repo.FindInboundMutationID(operationCtx, id, tag)
				if resolveErr != nil {
					remoteWriteError(w, http.StatusConflict, "无法确认迁移后的入站所有权: "+resolveErr.Error())
					return
				}
			}
		}
		if mutationID != "" {
			inboundReq["mutation_id"] = mutationID
			body, err = json.Marshal(inboundReq)
			if err != nil {
				remoteWriteError(w, http.StatusBadRequest, "failed to encode inbound ownership")
				return
			}
		}
	}

	// 删除 reality 入站前，先保存其 serverNames 以便后续恢复路由
	var preDeleteRealityDomains []string
	var preDeleteRealityPort int
	var removedInboundWasWSS bool
	if r.Method == http.MethodPost && inboundReq != nil {
		action, _ := inboundReq["action"].(string)
		if strings.ToLower(action) == "remove" {
			if tag, _ := inboundReq["tag"].(string); tag != "" {
				var removalState inboundRemovalSyncState
				removalState, err = h.inspectInboundRemovalSyncState(operationCtx, id, tag)
				if err != nil {
					remoteWriteError(w, http.StatusBadGateway, fmt.Sprintf("删除前读取入站后置同步信息失败: %v", err))
					return
				}
				preDeleteRealityDomains = removalState.realityDomains
				preDeleteRealityPort = removalState.realityPort
				removedInboundWasWSS = removalState.wasWSS
			}
		}
	}

	// 添加 tls 入站若选了主控托管证书(cert_id),先同步下发证书到 agent 并把路径注入到入站配置,
	// 避免「agent 上没有该证书 → xray 加载失败 → 502」。失败明确报错(已透传,不被 CF 吞)。
	var wssCertID int64
	if r.Method == http.MethodPost && inboundReq != nil {
		if action, _ := inboundReq["action"].(string); (action == "" || strings.ToLower(action) == "add") && !isWSSInboundReq(inboundReq) {
			if newBody, certErr := h.resolveInboundCert(operationCtx, id, inboundReq); certErr != nil {
				remoteWriteError(w, http.StatusBadGateway, "证书处理失败: "+certErr.Error())
				return
			} else if newBody != nil {
				body = newBody
				// 重新 unmarshal 一下,后续 TLS 兜底校验要看到最新的 certificates 值
				_ = json.Unmarshal(body, &inboundReq)
			}
		}
	}

	// VLESS/VMess/Trojan + WSS 入站添加:强制 listen=127.0.0.1、自动分配本地端口、自动随机 path、security=none
	// (TLS 由 nginx 在 443 处理,xray 只接 ws upgrade)。后续 forward 成功再调 syncWSSNginx 聚合渲染。
	// per-server 锁:防止并发添加抢到同一端口。
	if r.Method == http.MethodPost && inboundReq != nil {
		if action, _ := inboundReq["action"].(string); (action == "" || strings.ToLower(action) == "add") && isWSSInboundReq(inboundReq) {
			wssSiteTypeRaw, hasWSSSiteType := inboundReq["wss_site_type"].(string)
			wssSiteValueRaw, hasWSSSiteValue := inboundReq["wss_site_value"].(string)
			delete(inboundReq, "wss_site_type")
			delete(inboundReq, "wss_site_value")
			var wssSiteType, wssSiteValue string
			if hasWSSSiteType || hasWSSSiteValue {
				wssSiteType = strings.TrimSpace(wssSiteTypeRaw)
				if wssSiteType == "" {
					wssSiteType = "static"
				}
				if wssSiteType != "static" && wssSiteType != "proxy" {
					remoteWriteError(w, http.StatusBadRequest, "WSS 伪装站点类型必须为 static 或 proxy")
					return
				}
				wssSiteValue = strings.TrimSpace(wssSiteValueRaw)
				if err := validateSiteValue(wssSiteType, wssSiteValue); err != nil {
					remoteWriteError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			explicitWSSDomain, fallbackWSSHost, extractedWSSCertID := extractWSSRequestDomainAndCert(inboundReq)
			wssCertID = extractedWSSCertID
			domainCandidate := explicitWSSDomain
			if domainCandidate == "" && fallbackWSSHost != "" {
				if server, serverErr := h.repo.GetRemoteServer(operationCtx, id); serverErr == nil && server != nil && strings.TrimSpace(server.Domain) == "" {
					domainCandidate = fallbackWSSHost
				}
			}
			certCtx, prerequisiteErr := h.resolveWSSCertificateContextWithOptions(operationCtx, id, domainCandidate, wssCertID)
			if prerequisiteErr != nil {
				remoteWriteError(w, http.StatusConflict, "WSS 前置检查失败: "+prerequisiteErr.Error())
				return
			}
			if certCtx.server.UsesPortableAgent() {
				siteType, siteValue := certCtx.server.SiteType, certCtx.server.SiteValue
				if hasWSSSiteType || hasWSSSiteValue {
					siteType, siteValue = wssSiteType, wssSiteValue
				}
				if err := h.applyPortableWSS(operationCtx, certCtx, siteType, siteValue, nil, true); err != nil {
					remoteWriteError(w, http.StatusConflict, "WSS 站点检查失败: "+err.Error())
					return
				}
			}
			if hasWSSSiteType || hasWSSSiteValue {
				if err := h.repo.UpdateRemoteServerSiteConfig(operationCtx, id, wssSiteType, wssSiteValue); err != nil {
					remoteWriteError(w, http.StatusInternalServerError, "保存 WSS 伪装站点设置失败: "+err.Error())
					return
				}
			}
			if certCtx.domain != "" && !strings.EqualFold(strings.TrimSpace(certCtx.server.Domain), certCtx.domain) {
				if err := h.repo.UpdateRemoteServerDomain(operationCtx, id, certCtx.domain); err != nil {
					remoteWriteError(w, http.StatusInternalServerError, "保存 WSS 节点域名失败: "+err.Error())
					return
				}
			}
			setWSSInboundHost(inboundReq, certCtx.domain)
			if cleanedBody, marshalErr := json.Marshal(inboundReq); marshalErr == nil {
				body = cleanedBody
			}
			lock := wssServerLock(id)
			lock.Lock()
			defer lock.Unlock()
			newBody, perr := h.preprocessWSSInbound(operationCtx, id, body, inboundReq)
			if perr != nil {
				remoteWriteError(w, http.StatusBadGateway, perr.Error())
				return
			}
			body = newBody
			_ = json.Unmarshal(body, &inboundReq)
		}
	}

	// TLS 入站兜底校验:hysteria2 / vless+tls / trojan 等必须 TLS 的协议,前端漏填证书时
	// xray-core 的错是 "both file and bytes are empty",对用户不友好且让人怀疑后端 bug。
	// 这里在 forward 前明确拒绝并给出用户能看懂的提示。
	if r.Method == http.MethodPost && inboundReq != nil {
		if action, _ := inboundReq["action"].(string); action == "" || strings.ToLower(action) == "add" {
			serverDomain := ""
			if server, serverErr := h.repo.GetRemoteServer(operationCtx, id); serverErr == nil && server != nil {
				serverDomain = server.Domain
			}
			if msg := validateInboundRealityTarget(inboundReq, serverDomain); msg != "" {
				remoteWriteError(w, http.StatusBadRequest, msg)
				return
			}
			if msg := validateInboundWireGuard(inboundReq); msg != "" {
				remoteWriteError(w, http.StatusBadRequest, msg)
				return
			}
			if msg := validateInboundTLS(inboundReq); msg != "" {
				remoteWriteError(w, http.StatusBadRequest, msg)
				return
			}
		}
	}

	// anytls 入站只有内嵌 xray(fork)支持,官方外置 xray 无此协议 → 会以 "unknown config id: anytls" 启动失败。
	// 外置模式直接拒绝(前端也会禁用该选项,这里是绕过前端直连 API 的兜底)。
	if r.Method == http.MethodPost && inboundReq != nil {
		if action, _ := inboundReq["action"].(string); action == "" || strings.ToLower(action) == "add" {
			if inbound, ok := inboundReq["inbound"].(map[string]interface{}); ok {
				if proto, _ := inbound["protocol"].(string); strings.ToLower(proto) == "anytls" || strings.ToLower(proto) == "snell" {
					if server, err := h.repo.GetRemoteServer(operationCtx, id); err == nil && server != nil && server.XrayMode == "external" {
						remoteWriteError(w, http.StatusBadRequest, strings.ToLower(proto)+" 协议需要内嵌 xray,请先将该服务器切换为内嵌模式")
						return
					}
				}
			}
		}
	}

	// 中转(relay):relay_server/relay_port 是前端 wizard 挂在 inbound 上的带外字段,agent/xray 不需要 ——
	// 转发前从 body 里剥掉,仅用于建节点时把 clash server/port 换成中转地址(经 InboundEvent 传给 NodeSyncListener)。
	var relayServer string
	var relayPort int
	if r.Method == http.MethodPost && inboundReq != nil {
		if inbound, ok := inboundReq["inbound"].(map[string]interface{}); ok {
			if rs, _ := inbound["relay_server"].(string); strings.TrimSpace(rs) != "" {
				relayServer = strings.TrimSpace(rs)
				if rp, ok := inbound["relay_port"].(float64); ok {
					relayPort = int(rp)
				}
				delete(inbound, "relay_server")
				delete(inbound, "relay_port")
				if nb, mErr := json.Marshal(inboundReq); mErr == nil {
					body = nb
				}
			}
		}
	}
	if r.Method == http.MethodPost && inboundReq != nil {
		if err := h.validateDatabaseManagedForwardNode(operationCtx, inboundReq); err != nil {
			remoteWriteError(w, http.StatusConflict, err.Error())
			return
		}
	}

	var desiredMutationSnapshot *inboundDesiredMutationSnapshot
	if r.Method == http.MethodPost && inboundReq != nil {
		desiredMutationSnapshot, err = h.captureInboundDesiredMutationSnapshot(operationCtx, id, inboundReq)
		if err != nil {
			remoteWriteError(w, http.StatusInternalServerError, "无法保存入站变更前状态: "+err.Error())
			return
		}
	}

	if r.Method == http.MethodPost && inboundReq != nil {
		action := strings.ToLower(strings.TrimSpace(wireGuardStringValue(inboundReq["action"])))
		if action == "" || action == "add" {
			inbound, _ := inboundReq["inbound"].(map[string]interface{})
			tag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
			mutationID := strings.TrimSpace(wireGuardStringValue(inboundReq["mutation_id"]))
			if tag == "" || mutationID == "" {
				remoteWriteError(w, http.StatusBadRequest, "入站 Tag 和 mutation_id 不能为空")
				return
			}
			// Persist the generation before the remote write. A process crash after
			// the Agent ACK can then never leave a fenced, undeletable tunnel.
			if err := h.repo.SetRemoteInboundOwnership(operationCtx, id, tag, mutationID); err != nil {
				remoteWriteError(w, http.StatusInternalServerError, "无法预存远端入站所有权: "+err.Error())
				return
			}
			reservedMutationID = mutationID
		}
	}

	result, err := h.forwardToRemoteServer(operationCtx, id, r.Method, "/api/child/inbounds", body)
	if err != nil {
		if isDefinitiveInboundMutationRejection(err) {
			if rollbackErr := h.restoreInboundDesiredMutationSnapshot(operationCtx, id, desiredMutationSnapshot); rollbackErr != nil {
				remoteWritePartialError(w, "Agent 已明确拒绝入站变更，但数据库意图回滚失败，需等待对账: "+rollbackErr.Error(), reservedMutationID)
				return
			}
			remoteWriteForwardError(w, err)
			return
		}
		// No complete Agent response means the write may already have committed.
		// Keep the staged desired generation and ownership; reconciliation can then
		// inspect the authenticated Agent fence without hiding a possibly live inlet.
		mutationID := ""
		if desiredMutationSnapshot != nil {
			mutationID = desiredMutationSnapshot.mutationID
		}
		remoteWriteUncertainMutationError(w, "入站变更结果不确定，已保留数据库意图并等待自动对账: "+err.Error(), mutationID)
		return
	}

	// 对于 GET 请求，过滤掉空 tag 和 tag="api" 的入站
	if r.Method == http.MethodGet {
		result = h.filterInboundsResponse(result)
	}

	// 对于 POST 请求，处理添加和删除操作
	if r.Method == http.MethodPost {
		action, _ := inboundReq["action"].(string)
		actionLower := strings.ToLower(action)

		// 检查远程服务器响应是否成功
		var resp map[string]interface{}
		if decodeErr := json.Unmarshal(result, &resp); decodeErr != nil {
			mutationID := strings.TrimSpace(wireGuardStringValue(inboundReq["mutation_id"]))
			remoteWriteUncertainMutationError(w, "Agent 返回了无法解析的入站变更结果，已保留数据库意图并等待自动对账", mutationID)
			return
		}
		success, successPresent := resp["success"].(bool)
		if !successPresent {
			mutationID := strings.TrimSpace(wireGuardStringValue(inboundReq["mutation_id"]))
			remoteWriteUncertainMutationError(w, "Agent 未返回明确的入站变更状态，已保留数据库意图并等待自动对账", mutationID)
			return
		}
		if !success {
			if rollbackErr := h.restoreInboundDesiredMutationSnapshot(operationCtx, id, desiredMutationSnapshot); rollbackErr != nil {
				remoteWritePartialError(w, "Agent 已拒绝入站变更，但数据库意图回滚失败，需等待对账: "+rollbackErr.Error(), reservedMutationID)
				return
			}
			message := strings.TrimSpace(wireGuardStringValue(resp["error"]))
			if message == "" {
				message = strings.TrimSpace(wireGuardStringValue(resp["message"]))
			}
			if message == "" {
				message = "Agent 未确认入站变更"
			}
			remoteWriteError(w, http.StatusBadGateway, message)
			return
		}
		{
			mutationID := strings.TrimSpace(wireGuardStringValue(inboundReq["mutation_id"]))
			if mutationID != "" && strings.TrimSpace(wireGuardStringValue(resp["mutation_id"])) != mutationID {
				if rollbackErr := h.restoreInboundDesiredMutationSnapshot(operationCtx, id, desiredMutationSnapshot); rollbackErr != nil {
					remoteWritePartialError(w, "Agent 未回显匹配的 mutation_id，且数据库意图回滚失败: "+rollbackErr.Error(), mutationID)
					return
				}
				remoteWriteError(w, http.StatusBadGateway, "Agent 未回显匹配的 mutation_id，远端变更结果无法确认")
				return
			}
			superseded, _ := resp["superseded"].(bool)
			if (actionLower == "" || actionLower == "add") && superseded {
				if rollbackErr := h.restoreInboundDesiredMutationSnapshot(operationCtx, id, desiredMutationSnapshot); rollbackErr != nil {
					remoteWritePartialError(w, "该入站创建已被更新代次取代，且数据库意图回滚失败: "+rollbackErr.Error(), mutationID)
					return
				}
				remoteWriteError(w, http.StatusConflict, "该入站创建已被更新代次取代")
				return
			}
			var postSyncErrors []string
			managedWSSAdd := false
			if actionLower == "remove" && superseded {
				if tag := strings.TrimSpace(wireGuardStringValue(inboundReq["tag"])); tag != "" {
					if reconcileErr := h.reconcileRemoteInboundOwnershipFromAgent(operationCtx, id, tag); reconcileErr != nil {
						postSyncErrors = append(postSyncErrors, "刷新当前入站所有权失败: "+reconcileErr.Error())
					}
				}
			}
			if actionLower == "" || actionLower == "add" {
				var pendingWSSEvent *event.InboundEvent
				managedWSSAdd = isWSSInboundReq(inboundReq)
				if inbound, ok := inboundReq["inbound"].(map[string]interface{}); ok {
					tag, _ := inbound["tag"].(string)
					protocol, _ := inbound["protocol"].(string)
					port, _ := inbound["port"].(float64)
					customNodeName, _ := inboundReq["node_name"].(string)
					forwardNodeID, _ := inboundReq["forward_node_id"].(float64) // tunnel「转发已有节点」时携带源节点 ID
					// ip_version: ""/v4(默认) | v6 | both —— 决定生成节点 clash server 用 v4/v6/双节点
					ipVersion, _ := inboundReq["ip_version"].(string)
					switch ipVersion {
					case "v4", "v6", "both":
					default:
						ipVersion = "" // 非法值降级为默认 v4
					}

					// 转换为 map[string]any
					inboundAny := make(map[string]any)
					for k, v := range inbound {
						inboundAny[k] = v
					}
					if clientSkipCertVerify {
						inboundAny[managedClientSkipCertVerifyMarker] = true
					}
					inboundEvent := event.InboundEvent{
						Type:          event.EventInboundAdded,
						ServerID:      id,
						Tag:           tag,
						MutationID:    mutationID,
						Protocol:      protocol,
						Port:          int(port),
						Inbound:       inboundAny,
						NodeName:      customNodeName,
						OwnerUsername: managedNodeOwner(r.Context()),
						ForwardNodeID: int64(forwardNodeID),
						IPVersion:     ipVersion,
						RelayServer:   relayServer,
						RelayPort:     relayPort,
					}
					if canonicalManagedProtocol(protocol) == "wireguard" {
						if _, resourceErr := h.upsertWireGuardManagedResource(
							operationCtx,
							id,
							customNodeName,
							managedInboundCreatedBy(r.Context()),
							inbound,
							mutationID,
						); resourceErr != nil {
							postSyncErrors = append(postSyncErrors, "WireGuard 管理记录同步失败: "+resourceErr.Error())
						}
					}
					if managedWSSAdd {
						pendingWSSEvent = &inboundEvent
					} else {
						if publishErr := h.publishManagedInboundEvent(inboundEvent); publishErr != nil {
							postSyncErrors = append(postSyncErrors, "节点同步失败: "+publishErr.Error())
						}
					}
				}
				// 受管 WS 入站添加成功 → 在同一租约内聚合渲染并等待 Agent ACK。
				if managedWSSAdd {
					if err := h.SyncWSSNginxWithCertificate(operationCtx, id, wssCertID); err != nil {
						postSyncErrors = append(postSyncErrors, "WSS 站点同步失败: "+err.Error())
					} else if pendingWSSEvent != nil {
						if publishErr := h.publishManagedInboundEvent(*pendingWSSEvent); publishErr != nil {
							postSyncErrors = append(postSyncErrors, "节点同步失败: "+publishErr.Error())
						}
					}
				}
				// Reality/tunnel route changes are the final post-sync step. If an
				// earlier database write failed, compensate before touching shared 443
				// routing. The helper itself applies tunnel and routing transactionally.
				if len(postSyncErrors) == 0 {
					if inbound, ok := inboundReq["inbound"].(map[string]interface{}); ok {
						if err := h.cleanupTunnelRouteForReality(operationCtx, id, inbound); err != nil {
							postSyncErrors = append(postSyncErrors, "Reality 路由同步失败: "+err.Error())
						}
					}
				}
			} else if actionLower == "remove" && !superseded {
				// 删除入站：发布事件
				if tag, ok := inboundReq["tag"].(string); ok && tag != "" {
					if mutationID != "" {
						if _, ownershipErr := h.repo.DeleteRemoteInboundOwnershipIfMutation(operationCtx, id, tag, mutationID); ownershipErr != nil {
							postSyncErrors = append(postSyncErrors, "入站所有权清理失败: "+ownershipErr.Error())
						}
					}
					if publishErr := event.GetBus().Publish(event.InboundEvent{
						Type:       event.EventInboundRemoved,
						ServerID:   id,
						Tag:        tag,
						MutationID: mutationID,
					}); publishErr != nil {
						postSyncErrors = append(postSyncErrors, "节点清理失败: "+publishErr.Error())
					}
				}
				// 恢复被 reality 接管的域名到 tunnel-in→nginx 路由
				if len(preDeleteRealityDomains) > 0 || preDeleteRealityPort > 0 {
					if err := h.restoreTunnelRouteForReality(operationCtx, id, preDeleteRealityDomains, preDeleteRealityPort); err != nil {
						postSyncErrors = append(postSyncErrors, "Reality 路由恢复失败: "+err.Error())
					}
				}
				if removedInboundWasWSS {
					if err := h.SyncWSSNginx(operationCtx, id); err != nil {
						postSyncErrors = append(postSyncErrors, "WSS nginx 清理失败: "+err.Error())
					}
				}
			}
			if len(postSyncErrors) > 0 {
				if actionLower == "" || actionLower == "add" {
					if rollbackErr := h.compensateAcknowledgedInboundAdd(operationCtx, id, desiredMutationSnapshot, managedWSSAdd); rollbackErr == nil {
						remoteWriteError(w, http.StatusBadGateway, "入站后置同步失败，远端入站和本地记录已自动回滚: "+strings.Join(postSyncErrors, "; "))
						return
					} else {
						postSyncErrors = append(postSyncErrors, "自动回滚失败: "+rollbackErr.Error())
					}
				}
				remoteWritePartialError(w, "入站主动作已生效，但后置同步未完成: "+strings.Join(postSyncErrors, "; "), mutationID)
				return
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(result)
}

// validateDatabaseManagedForwardNode keeps imported subscription inventory out
// of server-side Xray lifecycle. An imported node can be shared and rendered in
// subscriptions, but only a node already bound to a database-owned inbound may
// be selected as the source for a managed forwarding listener.
func (h *RemoteManageHandler) validateDatabaseManagedForwardNode(ctx context.Context, request map[string]interface{}) error {
	raw, exists := request["forward_node_id"]
	if !exists || raw == nil {
		return nil
	}
	var nodeID int64
	switch value := raw.(type) {
	case float64:
		nodeID = int64(value)
		if value != float64(nodeID) {
			return errors.New("转发源节点 ID 无效")
		}
	case int64:
		nodeID = value
	case int:
		nodeID = int64(value)
	default:
		return errors.New("转发源节点 ID 无效")
	}
	if nodeID <= 0 {
		return nil
	}
	node, err := h.repo.GetNodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			return errors.New("转发源节点不存在")
		}
		return fmt.Errorf("读取转发源节点失败: %w", err)
	}
	if !isDatabaseManagedNode(&node) {
		return errors.New("导入节点只能用于订阅和用户分配，不能创建服务器入站")
	}
	return nil
}

func isShadowsocks2022ChaCha(protocol string, settings map[string]interface{}) bool {
	return canonicalManagedProtocol(protocol) == "shadowsocks" &&
		strings.EqualFold(strings.TrimSpace(wireGuardStringValue(settings["method"])), "2022-blake3-chacha20-poly1305")
}

func validateShadowsocks2022ChaChaInbound(inbound map[string]interface{}) error {
	settings, _ := inbound["settings"].(map[string]interface{})
	if !isShadowsocks2022ChaCha(wireGuardStringValue(inbound["protocol"]), settings) {
		return nil
	}
	for _, key := range []string{"clients", "users"} {
		if value := settings[key]; value != nil {
			users, ok := value.([]interface{})
			if !ok || len(users) > 0 {
				return errors.New("Shadowsocks 2022 ChaCha20 需要独立入站，每个端口只使用一组密钥")
			}
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(wireGuardStringValue(settings["password"]))
	if err != nil || len(key) != 32 {
		return errors.New("Shadowsocks 2022 ChaCha20 密钥必须是 32 字节的 Base64 字符串")
	}
	return nil
}

// normalizeShadowsocksInboundDefaults ensures newly created classic AES-GCM
// Shadowsocks inbounds default to multi-user clients[] mode instead of legacy
// single-password top-level settings, so all supported SS nodes support per-user
// credentials and traffic accounting by default.
func normalizeShadowsocksInboundDefaults(request map[string]interface{}) {
	if request == nil {
		return
	}
	inbound, _ := request["inbound"].(map[string]interface{})
	if inbound == nil {
		return
	}
	if canonicalManagedProtocol(wireGuardStringValue(inbound["protocol"])) != "shadowsocks" {
		return
	}
	settings, _ := inbound["settings"].(map[string]interface{})
	if settings == nil {
		return
	}
	method := strings.ToLower(strings.TrimSpace(wireGuardStringValue(settings["method"])))
	if method != "aes-128-gcm" && method != "aes-256-gcm" {
		return
	}
	topPassword := strings.TrimSpace(wireGuardStringValue(settings["password"]))
	clients, _ := settings["clients"].([]interface{})
	if len(clients) == 0 {
		if topPassword != "" {
			settings["clients"] = []interface{}{
				map[string]interface{}{
					"email":    "admin",
					"method":   method,
					"password": topPassword,
				},
			}
		}
	} else {
		for _, item := range clients {
			if clientMap, ok := item.(map[string]interface{}); ok {
				if strings.TrimSpace(wireGuardStringValue(clientMap["method"])) == "" {
					clientMap["method"] = method
				}
			}
		}
	}
	delete(settings, "method")
	delete(settings, "password")
	if strings.TrimSpace(wireGuardStringValue(settings["network"])) == "" {
		settings["network"] = "tcp,udp"
	}
}

// normalizeChitandaInboundDefaults ensures newly created Chitanda inbounds default
// to multi-user settings.users[] mode (and never send both top-level psk and users,
// which Chitanda core rejects).
func normalizeChitandaInboundDefaults(request map[string]interface{}) {
	if request == nil {
		return
	}
	inbound, _ := request["inbound"].(map[string]interface{})
	if inbound == nil {
		return
	}
	if canonicalManagedProtocol(wireGuardStringValue(inbound["protocol"])) != "chitanda" {
		return
	}
	settings, _ := inbound["settings"].(map[string]interface{})
	if settings == nil {
		return
	}
	topPSK := strings.TrimSpace(wireGuardStringValue(settings["psk"]))
	users, _ := settings["users"].([]interface{})
	if len(users) == 0 {
		if topPSK != "" {
			settings["users"] = []interface{}{
				map[string]interface{}{
					"email": "admin",
					"psk":   topPSK,
					"level": 0,
				},
			}
		}
	}
	if usersAfter, _ := settings["users"].([]interface{}); len(usersAfter) > 0 {
		delete(settings, "psk")
	}
}

// applyManagedInboundSniffing enforces protocol-aware sniffing defaults as a backend
// correctness boundary: advanced JSON and direct API callers pass here too.
// WireGuard must not be sniffed, while forwarding tunnel inbounds are not proxy
// sessions and keep their own configuration untouched.
func applyManagedInboundSniffing(request map[string]interface{}) {
	if request == nil {
		return
	}
	inbound, _ := request["inbound"].(map[string]interface{})
	if inbound == nil {
		return
	}
	protocol := canonicalManagedProtocol(wireGuardStringValue(inbound["protocol"]))
	if isTunnelProtocol(protocol) {
		return
	}
	if protocol == "wireguard" {
		inbound["sniffing"] = map[string]interface{}{"enabled": false}
		return
	}

	sniffing, _ := inbound["sniffing"].(map[string]interface{})
	if sniffing == nil {
		sniffing = make(map[string]interface{})
	}
	sniffing["enabled"] = true
	if _, ok := sniffing["destOverride"]; !ok {
		sniffing["destOverride"] = []interface{}{"http", "tls", "quic"}
	}
	if _, ok := sniffing["routeOnly"]; !ok {
		sniffing["routeOnly"] = false
	}
	inbound["sniffing"] = sniffing
}

const managedRealityMinClientVersion = "1.0.0"

// applyManagedRealityCompatibility keeps panel-managed REALITY nodes usable
// with Mihomo/Clash Meta when a newer Xray core applies a restrictive implicit
// minimum client version. The raw inbound API intentionally remains low-level;
// it preserves a user's omitted field and upstream default. A meaningful value
// supplied by the managed-node caller always wins.
func applyManagedRealityCompatibility(request map[string]interface{}) {
	if request == nil {
		return
	}
	inbound, _ := request["inbound"].(map[string]interface{})
	applyManagedRealityCompatibilityToInbound(inbound)
}

// applyManagedRealityCompatibilityToInbound returns whether it supplied the
// panel compatibility default. It is shared by create/update handling and
// managed-node reconciliation so existing panel-owned REALITY inbounds do not
// retain an implicit minimum after a newer Xray core upgrade.
func applyManagedRealityCompatibilityToInbound(inbound map[string]interface{}) bool {
	if inbound == nil {
		return false
	}
	streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
	if streamSettings == nil {
		return false
	}
	security, _ := streamSettings["security"].(string)
	if !strings.EqualFold(strings.TrimSpace(security), "reality") {
		return false
	}
	realitySettings, _ := streamSettings["realitySettings"].(map[string]interface{})
	if realitySettings == nil {
		return false
	}
	if existing, exists := realitySettings["minClientVer"]; exists {
		switch value := existing.(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				return false
			}
		case nil:
			// JSON null is not a usable explicit version.
		default:
			// Preserve malformed explicit values so Xray validation can report them.
			return false
		}
	}
	realitySettings["minClientVer"] = managedRealityMinClientVersion
	return true
}

type inboundDesiredMutationSnapshot struct {
	action            string
	tag               string
	mutationID        string
	stagedState       string
	previousDesired   *storage.DesiredInbound
	previousOwnership string
}

func (h *RemoteManageHandler) captureInboundDesiredMutationSnapshot(
	ctx context.Context,
	serverID int64,
	request map[string]interface{},
) (*inboundDesiredMutationSnapshot, error) {
	action := strings.ToLower(strings.TrimSpace(wireGuardStringValue(request["action"])))
	if action == "" {
		action = "add"
	}
	var tag, state string
	switch action {
	case "add":
		inbound, _ := request["inbound"].(map[string]interface{})
		tag = strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
		state = storage.DesiredInboundStateActive
	case "remove":
		tag = strings.TrimSpace(wireGuardStringValue(request["tag"]))
		state = storage.DesiredInboundStateDeleted
	default:
		return nil, nil
	}
	if tag == "" || tag == "api" {
		return nil, nil
	}
	previous, err := h.repo.GetDesiredInbound(ctx, serverID, tag)
	if err != nil {
		return nil, fmt.Errorf("capture desired inbound before mutation: %w", err)
	}
	if previous != nil {
		copyValue := *previous
		copyValue.InboundJSON = append(json.RawMessage(nil), previous.InboundJSON...)
		previous = &copyValue
	}
	owner, err := h.repo.GetRemoteInboundOwnership(ctx, serverID, tag)
	if err != nil {
		return nil, fmt.Errorf("capture inbound ownership before mutation: %w", err)
	}
	return &inboundDesiredMutationSnapshot{
		action: action, tag: tag,
		mutationID:        strings.TrimSpace(wireGuardStringValue(request["mutation_id"])),
		stagedState:       state,
		previousDesired:   previous,
		previousOwnership: owner,
	}, nil
}

func (h *RemoteManageHandler) restoreInboundDesiredMutationSnapshot(
	ctx context.Context,
	serverID int64,
	snapshot *inboundDesiredMutationSnapshot,
) error {
	if snapshot == nil {
		return nil
	}
	restored, err := h.repo.RestoreDesiredInboundIfMutation(
		ctx, serverID, snapshot.tag, snapshot.mutationID, snapshot.stagedState, snapshot.previousDesired,
	)
	if err != nil {
		return err
	}
	if !restored {
		return storage.ErrDesiredInboundMutationChanged
	}
	if snapshot.action != "add" || snapshot.mutationID == "" {
		return nil
	}
	restored, err = h.repo.RestoreRemoteInboundOwnershipIfMutation(
		ctx, serverID, snapshot.tag, snapshot.mutationID, snapshot.previousOwnership,
	)
	if err != nil {
		return err
	}
	if !restored {
		return errors.New("inbound ownership mutation changed during rollback")
	}
	return nil
}

func (h *RemoteManageHandler) publishManagedInboundEvent(inboundEvent event.InboundEvent) error {
	if h.publishInboundEvent != nil {
		return h.publishInboundEvent(inboundEvent)
	}
	return event.GetBus().Publish(inboundEvent)
}

func (h *RemoteManageHandler) compensateAcknowledgedInboundAdd(
	ctx context.Context,
	serverID int64,
	snapshot *inboundDesiredMutationSnapshot,
	managedWSS bool,
) error {
	if snapshot == nil || snapshot.action != "add" {
		return errors.New("missing acknowledged inbound rollback snapshot")
	}
	if err := h.rollbackWSSInboundAdd(ctx, serverID, snapshot.tag, snapshot.mutationID); err != nil {
		// The remove result is uncertain. Keep desired state and ownership so the
		// normal database reconciler can converge without hiding a live inbound.
		return fmt.Errorf("热删除远端入站失败，已保留待对账状态: %w", err)
	}

	var cleanupErrors []error
	if err := h.restoreInboundDesiredMutationSnapshot(ctx, serverID, snapshot); err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("恢复数据库入站意图: %w", err))
	}
	if _, err := h.repo.DeleteManagedInboundResourceByServerTagMutation(
		ctx, serverID, snapshot.tag, snapshot.mutationID,
	); err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("清理受管入站资源: %w", err))
	}
	if server, err := h.repo.GetRemoteServer(ctx, serverID); err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("读取节点所属服务器: %w", err))
	} else if _, err := h.repo.DeleteNodesByInboundTagMutation(
		ctx, server.Name, snapshot.tag, snapshot.mutationID,
	); err != nil {
		cleanupErrors = append(cleanupErrors, fmt.Errorf("清理节点记录: %w", err))
	}
	if managedWSS {
		if err := h.SyncWSSNginx(ctx, serverID); err != nil {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("清理 WSS nginx 配置: %w", err))
		}
	}
	return errors.Join(cleanupErrors...)
}

func (h *RemoteManageHandler) reconcileRemoteInboundOwnershipFromAgent(ctx context.Context, serverID int64, tag string) error {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return errors.New("inbound tag is required")
	}
	raw, err := h.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/inbounds", nil)
	if err != nil {
		return err
	}
	var inventory struct {
		Success            bool              `json:"success"`
		MutationFenceKnown bool              `json:"mutation_fence_known"`
		MutationOwners     map[string]string `json:"mutation_owners"`
	}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		return fmt.Errorf("parse Agent inbound ownership: %w", err)
	}
	if !inventory.Success || !inventory.MutationFenceKnown {
		return errors.New("Agent does not expose authoritative inbound ownership")
	}
	if owner := strings.TrimSpace(inventory.MutationOwners[tag]); owner != "" {
		return h.repo.SetRemoteInboundOwnership(ctx, serverID, tag, owner)
	}
	return h.repo.ClearRemoteInboundOwnership(ctx, serverID, tag)
}

func (h *RemoteManageHandler) rollbackWSSInboundAdd(ctx context.Context, serverID int64, tag, mutationID string) error {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return errors.New("入站 Tag 为空")
	}
	body, err := json.Marshal(map[string]interface{}{"action": "remove", "tag": tag, "mutation_id": strings.TrimSpace(mutationID)})
	if err != nil {
		return err
	}
	// Compensation removes an already staged generation. Staging a tombstone
	// here would make the rollback itself become the new durable intent.
	ctx = context.WithValue(ctx, databaseInboundIntentAlreadyStagedKey{}, true)
	result, err := h.forwardToRemoteServer(ctx, serverID, http.MethodPost, "/api/child/inbounds", body)
	if err != nil {
		return err
	}
	var response struct {
		Success    *bool  `json:"success"`
		MutationID string `json:"mutation_id"`
		Superseded bool   `json:"superseded"`
		Error      string `json:"error"`
		Message    string `json:"message"`
	}
	if err := json.Unmarshal(result, &response); err != nil {
		return fmt.Errorf("解析 Agent 回滚响应失败: %w", err)
	}
	if response.Success != nil && *response.Success && !response.Superseded &&
		(strings.TrimSpace(mutationID) == "" || strings.TrimSpace(response.MutationID) == strings.TrimSpace(mutationID)) {
		return nil
	}
	message := strings.TrimSpace(response.Error)
	if message == "" {
		message = strings.TrimSpace(response.Message)
	}
	if message == "" {
		message = "Agent 未确认入站删除"
	}
	return errors.New(message)
}

type managedNodeMutationIDContextKey struct{}

type managedNodeOwnerContextKey struct{}

func withManagedNodeMutationID(ctx context.Context, mutationID string) context.Context {
	mutationID = strings.TrimSpace(mutationID)
	if mutationID == "" {
		return ctx
	}
	return context.WithValue(ctx, managedNodeMutationIDContextKey{}, mutationID)
}

func withManagedNodeOwner(ctx context.Context, username string) context.Context {
	username = strings.TrimSpace(username)
	if username == "" {
		return ctx
	}
	return context.WithValue(ctx, managedNodeOwnerContextKey{}, username)
}

func managedNodeOwner(ctx context.Context) string {
	username, _ := ctx.Value(managedNodeOwnerContextKey{}).(string)
	return strings.TrimSpace(username)
}
