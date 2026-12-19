package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
)

func (h *RemoteManageHandler) HandleValidateSite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ServerID  int64  `json:"server_id"`
		SiteType  string `json:"site_type"`
		SiteValue string `json:"site_value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ServerID == 0 || req.SiteValue == "" {
		remoteWriteError(w, http.StatusBadRequest, "server_id and site_value are required")
		return
	}

	server, err := h.repo.GetRemoteServer(r.Context(), req.ServerID)
	if err != nil {
		remoteWriteError(w, http.StatusNotFound, "server not found")
		return
	}
	if server.UsesPortableAgent() {
		remoteWriteError(w, http.StatusConflict, errPortableNginx.Error())
		return
	}
	if err := validateSiteValue(req.SiteType, req.SiteValue); err != nil {
		remoteWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	payload, _ := json.Marshal(map[string]string{
		"site_type":  req.SiteType,
		"site_value": req.SiteValue,
	})
	resp, err := h.forwardToRemoteServer(r.Context(), req.ServerID, http.MethodPost, "/api/child/validate-site", payload)
	if err != nil {
		remoteWriteError(w, http.StatusBadGateway, fmt.Sprintf("验证失败: %v", err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(resp)
}

func (h *RemoteManageHandler) HandleAddWebsite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		ServerID  int64  `json:"server_id"`
		Domain    string `json:"domain"`
		SiteType  string `json:"site_type"`
		SiteValue string `json:"site_value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ServerID == 0 || req.Domain == "" {
		remoteWriteError(w, http.StatusBadRequest, "server_id and domain are required")
		return
	}

	if err := validateSiteValue(req.SiteType, req.SiteValue); err != nil {
		remoteWriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" {
		remoteWriteError(w, http.StatusBadRequest, "domain is required")
		return
	}

	ctx, release, err := h.repo.AcquireRemoteServerExclusiveMutationLease(r.Context(), req.ServerID)
	if err != nil {
		remoteWriteForwardError(w, err)
		return
	}
	defer release()

	server, err := h.repo.GetRemoteServer(ctx, req.ServerID)
	if err != nil {
		remoteWriteError(w, http.StatusNotFound, "server not found")
		return
	}

	if server.UsesPortableAgent() {
		remoteWriteError(w, http.StatusConflict, errPortableNginx.Error())
		return
	}
	rootDomain := extractRootDomain(domain)

	if h.certHandler == nil {
		remoteWriteError(w, http.StatusConflict, "证书功能未初始化，无法添加 HTTPS 网站")
		return
	}
	cert, certErr := h.findCertificateForRemoteDomain(ctx, domain, req.ServerID)
	if certErr != nil {
		remoteWriteError(w, http.StatusConflict, fmt.Sprintf("未找到可部署的 %s 证书: %v", rootDomain, certErr))
		return
	}
	certName := certDeployFilename(cert.Domain)
	// 1. 生成 nginx domain config(统一渲染:伪装站 location / + ws location)。
	// ws 入站走主域名 fallback,故仅当添加的正是 server 主域名时才聚合 ws location;额外网站域名不带 ws。
	var wssForDomain []wssInboundInfo
	if strings.EqualFold(domain, strings.ToLower(strings.TrimSpace(server.Domain))) {
		wssForDomain, err = h.fetchWSSInboundsStrict(ctx, req.ServerID)
		if err != nil {
			remoteWriteError(w, http.StatusBadGateway, fmt.Sprintf("读取 WSS 入站失败: %v", err))
			return
		}
	}
	domainConf, err := renderStealSelfDomainConf(server.StealMode, req.SiteType, req.SiteValue, domain, certName, wssForDomain)
	if err != nil {
		remoteWriteError(w, http.StatusInternalServerError, fmt.Sprintf("渲染 domain.conf 失败: %v", err))
		return
	}

	// 2. 先同步部署证书并确认 Agent 完成落盘；随后 setup-ssl 负责重载 nginx。
	// 证书和 nginx 配置都是覆盖写入，因此该流程可幂等重试。
	certPayload := WSCertDeployPayload{
		Domain:   rootDomain,
		CertPEM:  cert.CertPEM,
		KeyPEM:   cert.KeyPEM,
		CertPath: fmt.Sprintf("/usr/local/nginx/cert/%s.pem", certName),
		KeyPath:  fmt.Sprintf("/usr/local/nginx/cert/%s.key", certName),
		Reload:   "none",
	}
	if err := h.certHandler.deployToRemoteServerSync(ctx, server, certPayload); err != nil {
		remoteWritePartialError(w, fmt.Sprintf("证书部署未获得 Agent ACK: %v", err))
		return
	}

	// 3. 部署 nginx domain config（不覆盖 nginx.conf）。覆盖写入使重试幂等。
	sslPayload, marshalErr := json.Marshal(map[string]any{
		"domain":        domain,
		"domain_config": domainConf,
		"nginx_mode":    normalizedRemoteNginxMode(server),
	})
	if marshalErr != nil {
		remoteWritePartialError(w, fmt.Sprintf("序列化 nginx 配置失败: %v", marshalErr))
		return
	}
	if _, err := h.forwardToRemoteServer(ctx, req.ServerID, http.MethodPost, "/api/child/nginx/setup-ssl", sslPayload); err != nil {
		remoteWritePartialError(w, fmt.Sprintf("证书已部署，但 nginx 配置失败: %v", err))
		return
	}

	// 4. 读取当前 xray 配置
	xrayResp, err := h.forwardToRemoteServer(ctx, req.ServerID, http.MethodGet, "/api/child/xray/config", nil)
	if err != nil {
		remoteWritePartialError(w, fmt.Sprintf("证书和 nginx 已部署，但读取 xray 配置失败: %v", err))
		return
	}
	var xrayConfigResp struct {
		Success *bool  `json:"success"`
		Config  string `json:"config"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(xrayResp, &xrayConfigResp); err != nil {
		remoteWritePartialError(w, fmt.Sprintf("解析 xray 配置响应失败: %v", err))
		return
	}
	if xrayConfigResp.Success != nil && !*xrayConfigResp.Success {
		message := strings.TrimSpace(xrayConfigResp.Error)
		if message == "" {
			message = strings.TrimSpace(xrayConfigResp.Message)
		}
		remoteWritePartialError(w, "Agent 拒绝读取 xray 配置: "+message)
		return
	}

	var xrayConfig map[string]any
	if err := json.Unmarshal([]byte(xrayConfigResp.Config), &xrayConfig); err != nil {
		remoteWritePartialError(w, fmt.Sprintf("解析 xray 配置失败: %v", err))
		return
	}

	// 5. 修改 xray 配置；添加域名的 helper 会去重，因此重试不会产生重复路由。
	if server.StealMode == "fallback" {
		h.addWebsiteFallbackConfig(xrayConfig, domain)
	} else {
		h.addWebsiteTunnelConfig(xrayConfig, domain)
	}

	updatedConfig, marshalErr := json.MarshalIndent(xrayConfig, "", "    ")
	if marshalErr != nil {
		remoteWritePartialError(w, fmt.Sprintf("序列化 xray 配置失败: %v", marshalErr))
		return
	}
	configPayload, marshalErr := json.Marshal(map[string]string{
		"config": string(updatedConfig),
	})
	if marshalErr != nil {
		remoteWritePartialError(w, fmt.Sprintf("序列化 xray 请求失败: %v", marshalErr))
		return
	}
	if _, err := h.forwardToRemoteServer(ctx, req.ServerID, http.MethodPost, "/api/child/xray/config", configPayload); err != nil {
		remoteWritePartialError(w, fmt.Sprintf("nginx 已部署，但写入 xray 配置失败: %v", err))
		return
	}

	// 6. 重启 xray，必须同步确认恢复流程最终成功。
	if err := h.restartXrayWithRecovery(ctx, req.ServerID, "AddWebsite"); err != nil {
		remoteWritePartialError(w, fmt.Sprintf("配置已写入，但 xray 重启/健康检查失败: %v", err))
		return
	}

	remoteWriteJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": fmt.Sprintf("网站 %s 添加成功", domain),
	})
}

func (h *RemoteManageHandler) addWebsiteTunnelConfig(config map[string]any, domain string) {
	h.addWebsiteTunnelConfigChanged(config, domain)
}

func (h *RemoteManageHandler) addWebsiteTunnelConfigChanged(config map[string]any, domain string) bool {
	routing, _ := config["routing"].(map[string]any)
	if routing == nil {
		return false
	}
	rules, _ := routing["rules"].([]any)

	for _, rule := range rules {
		r, _ := rule.(map[string]any)
		if r == nil {
			continue
		}
		outTag, _ := r["outboundTag"].(string)
		if outTag != "nginx" {
			continue
		}
		inTags, _ := r["inboundTag"].([]any)
		hasTunnelIn := false
		for _, t := range inTags {
			if s, _ := t.(string); s == "tunnel-in" {
				hasTunnelIn = true
				break
			}
		}
		if !hasTunnelIn {
			continue
		}
		domains, _ := r["domain"].([]any)
		for _, d := range domains {
			if s, _ := d.(string); strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(domain)) {
				return false
			}
		}
		r["domain"] = append(domains, domain)
		return true
	}

	newRule := map[string]any{
		"inboundTag":  []any{"tunnel-in"},
		"domain":      []any{domain},
		"outboundTag": "nginx",
	}
	rules = append([]any{newRule}, rules...)
	routing["rules"] = rules
	return true
}

func (h *RemoteManageHandler) removeDomainsFromTunnelNginxRoute(config map[string]any, domainsToRemove []string) bool {
	routing, _ := config["routing"].(map[string]any)
	if routing == nil {
		return false
	}
	rules, _ := routing["rules"].([]any)

	removeSet := make(map[string]struct{})
	for _, d := range domainsToRemove {
		if domain := strings.ToLower(strings.TrimSpace(d)); domain != "" {
			removeSet[domain] = struct{}{}
		}
	}
	if len(removeSet) == 0 {
		return false
	}

	for i, rule := range rules {
		r, _ := rule.(map[string]any)
		if r == nil {
			continue
		}
		outTag, _ := r["outboundTag"].(string)
		if outTag != "nginx" {
			continue
		}
		inTags, _ := r["inboundTag"].([]any)
		hasTunnelIn := false
		for _, t := range inTags {
			if s, _ := t.(string); s == "tunnel-in" {
				hasTunnelIn = true
				break
			}
		}
		if !hasTunnelIn {
			continue
		}

		domains, _ := r["domain"].([]any)
		var remaining []any
		removed := false
		for _, d := range domains {
			if s, _ := d.(string); s != "" {
				if _, found := removeSet[strings.ToLower(strings.TrimSpace(s))]; !found {
					remaining = append(remaining, d)
				} else {
					removed = true
				}
			}
		}
		if !removed {
			return false
		}

		if len(remaining) == 0 {
			routing["rules"] = append(rules[:i], rules[i+1:]...)
		} else {
			r["domain"] = remaining
		}
		return true
	}
	return false
}

func (h *RemoteManageHandler) cleanupTunnelRouteForReality(ctx context.Context, serverID int64, inbound map[string]interface{}) error {
	streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
	if streamSettings == nil {
		return nil
	}
	security, _ := streamSettings["security"].(string)
	if security != "reality" {
		return nil
	}
	realitySettings, _ := streamSettings["realitySettings"].(map[string]interface{})
	if realitySettings == nil {
		return nil
	}
	serverNames, _ := realitySettings["serverNames"].([]interface{})
	if len(serverNames) == 0 {
		return nil
	}

	var domains []string
	for _, sn := range serverNames {
		if s, _ := sn.(string); s != "" {
			domains = append(domains, s)
		}
	}
	if len(domains) == 0 {
		return nil
	}

	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return fmt.Errorf("读取服务器接管状态: %w", err)
	}
	if !databaseTunnelTakeoverEnabled(server) {
		return nil
	}
	leasedCtx, release, err := acquireRemoteMutationLease(ctx, h, serverID)
	if err != nil {
		return fmt.Errorf("锁定 Reality 路由同步: %w", err)
	}
	defer release()
	ctx = leasedCtx
	routingLock := acquireRoutingMutateLock(serverID)
	defer routingLock.Unlock()

	inventory, err := h.fetchAgentInboundInventory(ctx, serverID)
	if err != nil {
		return fmt.Errorf("读取 Agent 入站: %w", err)
	}
	tunnelInbound := findRealitySyncInbound(inventory.Inbounds, "tunnel-in")
	if tunnelInbound == nil {
		return errors.New("已启用 tunnel 接管，但 Agent 中不存在 tunnel-in")
	}

	routing, err := h.fetchRealitySyncRouting(ctx, serverID)
	if err != nil {
		return err
	}
	originalRouting := cloneRealityHotSyncMap(routing)
	if originalRouting == nil {
		return errors.New("无法保存 Reality 路由回滚状态")
	}
	routingConfig := map[string]any{"routing": routing}
	routingChanged := h.removeDomainsFromTunnelNginxRoute(routingConfig, domains)

	inboundTag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
	inboundPortValue, hasInboundPort := wireGuardNumericValue(inbound["port"])
	inboundPort := int(inboundPortValue)
	tunnelChanged := false
	var originalTunnel map[string]interface{}
	mutationID := ""
	if hasInboundPort && inboundPort > 0 && isFirstRealityInboundInventory(inventory.Inbounds, inboundTag) {
		updatedTunnel := cloneRealityHotSyncMap(tunnelInbound)
		originalTunnel = cloneRealityHotSyncMap(tunnelInbound)
		if updatedTunnel == nil || originalTunnel == nil {
			return errors.New("无法保存 tunnel-in 热替换状态")
		}
		settings, _ := updatedTunnel["settings"].(map[string]interface{})
		if settings == nil {
			settings = map[string]interface{}{}
			updatedTunnel["settings"] = settings
		}
		currentPort, currentPortOK := wireGuardNumericValue(settings["port"])
		if !currentPortOK || int(currentPort) != inboundPort {
			settings["port"] = inboundPort
			mutationID = strings.TrimSpace(wireGuardStringValue(tunnelInbound["_mutation_id"]))
			if mutationID == "" {
				mutationID, err = h.repo.FindInboundMutationID(ctx, serverID, "tunnel-in")
				if err != nil {
					return fmt.Errorf("读取 tunnel-in 所有权: %w", err)
				}
			}
			if mutationID == "" {
				return errors.New("tunnel-in 缺少 mutation_id，拒绝无所有权热替换")
			}
			hotCtx := suppressDatabaseInboundPostWrite(ctx)
			if replaceErr := h.replaceInboundForSync(hotCtx, serverID, updatedTunnel, mutationID); replaceErr != nil {
				rollbackErr := h.replaceInboundForSync(hotCtx, serverID, originalTunnel, mutationID)
				return errors.Join(
					fmt.Errorf("热替换 tunnel-in: %w", replaceErr),
					wrapRealitySyncRollbackError("恢复 tunnel-in", rollbackErr),
				)
			}
			tunnelChanged = true
		}
	}

	if routingChanged {
		if routeErr := h.setRealitySyncRoutingHot(ctx, serverID, routing); routeErr != nil {
			routeRollbackErr := h.setRealitySyncRoutingHot(ctx, serverID, originalRouting)
			var tunnelRollbackErr error
			if tunnelChanged {
				tunnelRollbackErr = h.replaceInboundForSync(suppressDatabaseInboundPostWrite(ctx), serverID, originalTunnel, mutationID)
			}
			return errors.Join(
				fmt.Errorf("热更新 Reality 路由: %w", routeErr),
				wrapRealitySyncRollbackError("恢复路由", routeRollbackErr),
				wrapRealitySyncRollbackError("恢复 tunnel-in", tunnelRollbackErr),
			)
		}
	}
	if tunnelChanged || routingChanged {
		log.Printf("[HandleInbounds] Reality hot sync done on server %d: tunnel_changed=%t routing_changed=%t domains=%v", serverID, tunnelChanged, routingChanged, domains)
	}
	return nil
}

func cloneRealityHotSyncMap(value map[string]interface{}) map[string]interface{} {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var cloned map[string]interface{}
	if json.Unmarshal(raw, &cloned) != nil {
		return nil
	}
	return cloned
}

func findRealitySyncInbound(inbounds []map[string]interface{}, tag string) map[string]interface{} {
	for _, inbound := range inbounds {
		if strings.TrimSpace(wireGuardStringValue(inbound["tag"])) == strings.TrimSpace(tag) {
			return inbound
		}
	}
	return nil
}

func isFirstRealityInboundInventory(inbounds []map[string]interface{}, currentTag string) bool {
	for _, inbound := range inbounds {
		tag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
		if tag == "" || tag == strings.TrimSpace(currentTag) {
			continue
		}
		if status := strings.TrimSpace(wireGuardStringValue(inbound["_runtime_status"])); status == "not_running" {
			continue
		}
		streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
		port, validPort := wireGuardNumericValue(inbound["port"])
		if validPort && port >= 1 && port <= 65535 &&
			strings.EqualFold(strings.TrimSpace(wireGuardStringValue(streamSettings["security"])), "reality") {
			return false
		}
	}
	return true
}

func wrapRealitySyncRollbackError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s失败: %w", operation, err)
}

func (h *RemoteManageHandler) fetchRealitySyncRouting(ctx context.Context, serverID int64) (map[string]interface{}, error) {
	raw, err := h.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/routing", nil)
	if err != nil {
		return nil, fmt.Errorf("读取 Agent 路由: %w", err)
	}
	var response struct {
		Success *bool                  `json:"success"`
		Routing map[string]interface{} `json:"routing"`
		Error   string                 `json:"error"`
		Message string                 `json:"message"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return nil, fmt.Errorf("解析 Agent 路由: %w", err)
	}
	if response.Success == nil || !*response.Success {
		message := strings.TrimSpace(response.Error)
		if message == "" {
			message = strings.TrimSpace(response.Message)
		}
		if message == "" {
			message = "Agent 未返回路由"
		}
		return nil, errors.New(message)
	}
	if response.Routing == nil {
		response.Routing = map[string]interface{}{}
	}
	return response.Routing, nil
}

func (h *RemoteManageHandler) setRealitySyncRoutingHot(ctx context.Context, serverID int64, routing map[string]interface{}) error {
	payload, err := json.Marshal(map[string]interface{}{
		"action":  "set_hot",
		"routing": routing,
	})
	if err != nil {
		return fmt.Errorf("序列化热路由请求: %w", err)
	}
	raw, err := h.forwardToRemoteServer(suppressDatabaseInboundPostWrite(ctx), serverID, http.MethodPost, "/api/child/routing", payload)
	if err != nil {
		return err
	}
	var response struct {
		Success *bool  `json:"success"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return fmt.Errorf("解析热路由响应: %w", err)
	}
	if response.Success != nil && *response.Success {
		return nil
	}
	message := strings.TrimSpace(response.Error)
	if message == "" {
		message = strings.TrimSpace(response.Message)
	}
	if message == "" {
		message = "Agent 未确认热路由更新"
	}
	return errors.New(message)
}

type inboundRemovalSyncState struct {
	realityDomains []string
	realityPort    int
	wasWSS         bool
}

// getInboundRemovalSyncState preserves the legacy compact result used by WSS
// callers. Reality deletion paths use inspectInboundRemovalSyncState so they
// can also retarget tunnel-in away from the port that is about to disappear.
func (h *RemoteManageHandler) getInboundRemovalSyncState(ctx context.Context, serverID int64, tag string) ([]string, bool, error) {
	state, err := h.inspectInboundRemovalSyncState(ctx, serverID, tag)
	return state.realityDomains, state.wasWSS, err
}

// inspectInboundRemovalSyncState snapshots all post-delete facts before the
// Agent removes the target. Once the inbound is gone its Reality port and SNI
// set cannot be reconstructed from runtime inventory.
func (h *RemoteManageHandler) inspectInboundRemovalSyncState(ctx context.Context, serverID int64, tag string) (inboundRemovalSyncState, error) {
	var state inboundRemovalSyncState
	resp, err := h.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/inbounds", nil)
	if err != nil {
		return state, err
	}
	var inboundsResp struct {
		Success  *bool                    `json:"success"`
		Inbounds []map[string]interface{} `json:"inbounds"`
		Error    string                   `json:"error"`
		Message  string                   `json:"message"`
	}
	if err := json.Unmarshal(resp, &inboundsResp); err != nil {
		return state, err
	}
	if inboundsResp.Success != nil && !*inboundsResp.Success {
		message := strings.TrimSpace(inboundsResp.Error)
		if message == "" {
			message = strings.TrimSpace(inboundsResp.Message)
		}
		if message == "" {
			message = "Agent rejected inbounds query"
		}
		return state, errors.New(message)
	}
	for _, inb := range inboundsResp.Inbounds {
		inbTag, _ := inb["tag"].(string)
		if inbTag != tag {
			continue
		}
		state.wasWSS = isNginxManagedWSSInbound(inb)
		ss, _ := inb["streamSettings"].(map[string]interface{})
		if ss == nil {
			return state, nil
		}
		if sec, _ := ss["security"].(string); sec != "reality" {
			return state, nil
		}
		if port, ok := wireGuardNumericValue(inb["port"]); ok && port >= 1 && port <= 65535 {
			state.realityPort = int(port)
		}
		rs, _ := ss["realitySettings"].(map[string]interface{})
		if rs == nil {
			return state, nil
		}
		sns, _ := rs["serverNames"].([]interface{})
		for _, sn := range sns {
			if s, _ := sn.(string); s != "" {
				state.realityDomains = append(state.realityDomains, s)
			}
		}
		return state, nil
	}
	return state, nil
}

// restoreTunnelRouteForReality 删除 reality 入站后，将其 serverNames 恢复到 tunnel-in→nginx 路由。
func (h *RemoteManageHandler) restoreTunnelRouteForReality(ctx context.Context, serverID int64, domains []string, removedRealityPorts ...int) error {
	removedRealityPort := 0
	if len(removedRealityPorts) > 0 {
		removedRealityPort = removedRealityPorts[0]
	}
	if len(domains) == 0 && removedRealityPort <= 0 {
		return nil
	}
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return fmt.Errorf("读取服务器接管状态: %w", err)
	}
	if !databaseTunnelTakeoverEnabled(server) {
		return nil
	}
	leasedCtx, release, err := acquireRemoteMutationLease(ctx, h, serverID)
	if err != nil {
		return fmt.Errorf("锁定 Reality 路由恢复: %w", err)
	}
	defer release()
	ctx = leasedCtx
	routingLock := acquireRoutingMutateLock(serverID)
	defer routingLock.Unlock()
	inventory, err := h.fetchAgentInboundInventory(ctx, serverID)
	if err != nil {
		return fmt.Errorf("读取 Agent 入站: %w", err)
	}
	tunnelInbound := findRealitySyncInbound(inventory.Inbounds, "tunnel-in")
	if tunnelInbound == nil {
		return nil
	}

	var routing, originalRouting map[string]interface{}
	routingChanged := false
	if len(domains) > 0 {
		routing, err = h.fetchRealitySyncRouting(ctx, serverID)
		if err != nil {
			return err
		}
		originalRouting = cloneRealityHotSyncMap(routing)
		if originalRouting == nil {
			return errors.New("无法保存 Reality 路由回滚状态")
		}
		routingConfig := map[string]any{"routing": routing}
		for _, domain := range domains {
			domain = strings.TrimSpace(domain)
			if domain != "" && h.addWebsiteTunnelConfigChanged(routingConfig, domain) {
				routingChanged = true
			}
		}
	}

	tunnelChanged := false
	var originalTunnel map[string]interface{}
	mutationID := ""
	currentTarget, currentTargetOK := realityTunnelTargetPort(tunnelInbound)
	if removedRealityPort > 0 && currentTargetOK && currentTarget == removedRealityPort {
		nextPort, nextErr := h.nextDatabaseRealityInboundPort(ctx, serverID, inventory.Inbounds, removedRealityPort)
		if nextErr != nil {
			return nextErr
		}
		if nextPort > 0 {
			originalTunnel = cloneRealityHotSyncMap(tunnelInbound)
			updatedTunnel := cloneRealityHotSyncMap(tunnelInbound)
			if originalTunnel == nil || updatedTunnel == nil {
				return errors.New("无法保存 tunnel-in 热切换状态")
			}
			settings, _ := updatedTunnel["settings"].(map[string]interface{})
			if settings == nil {
				settings = map[string]interface{}{}
				updatedTunnel["settings"] = settings
			}
			settings["port"] = nextPort
			mutationID = strings.TrimSpace(wireGuardStringValue(tunnelInbound["_mutation_id"]))
			if mutationID == "" {
				mutationID, err = h.repo.FindInboundMutationID(ctx, serverID, "tunnel-in")
				if err != nil {
					return fmt.Errorf("读取 tunnel-in 所有权: %w", err)
				}
			}
			if mutationID == "" {
				return errors.New("tunnel-in 缺少 mutation_id，拒绝无所有权热切换")
			}
			hotCtx := suppressDatabaseInboundPostWrite(ctx)
			if replaceErr := h.replaceInboundForSync(hotCtx, serverID, updatedTunnel, mutationID); replaceErr != nil {
				rollbackErr := h.replaceInboundForSync(hotCtx, serverID, originalTunnel, mutationID)
				return errors.Join(
					fmt.Errorf("删除 Reality 后热切换 tunnel-in: %w", replaceErr),
					wrapRealitySyncRollbackError("恢复 tunnel-in", rollbackErr),
				)
			}
			tunnelChanged = true
		}
	}
	if routingChanged {
		if routeErr := h.setRealitySyncRoutingHot(ctx, serverID, routing); routeErr != nil {
			routeRollbackErr := h.setRealitySyncRoutingHot(ctx, serverID, originalRouting)
			var tunnelRollbackErr error
			if tunnelChanged {
				tunnelRollbackErr = h.replaceInboundForSync(suppressDatabaseInboundPostWrite(ctx), serverID, originalTunnel, mutationID)
			}
			return errors.Join(
				fmt.Errorf("热恢复域名 %v 到 tunnel 路由: %w", domains, routeErr),
				wrapRealitySyncRollbackError("恢复路由", routeRollbackErr),
				wrapRealitySyncRollbackError("恢复 tunnel-in", tunnelRollbackErr),
			)
		}
	}
	if tunnelChanged || routingChanged {
		log.Printf("[HandleInbounds] Reality delete hot sync done on server %d: tunnel_changed=%t routing_changed=%t domains=%v", serverID, tunnelChanged, routingChanged, domains)
	}
	return nil
}

func realityTunnelTargetPort(tunnelInbound map[string]interface{}) (int, bool) {
	settings, _ := tunnelInbound["settings"].(map[string]interface{})
	port, ok := wireGuardNumericValue(settings["port"])
	if !ok || port < 1 || port > 65535 {
		return 0, false
	}
	return int(port), true
}

func (h *RemoteManageHandler) nextDatabaseRealityInboundPort(
	ctx context.Context,
	serverID int64,
	inbounds []map[string]interface{},
	removedPort int,
) (int, error) {
	rows, err := h.repo.ListActiveDesiredInbounds(ctx, serverID)
	if err != nil {
		return 0, fmt.Errorf("读取剩余数据库入站: %w", err)
	}
	desiredRealityPorts := make(map[string]int)
	for _, row := range rows {
		inbound, decodeErr := decodeDesiredInbound(row.InboundJSON)
		if decodeErr != nil {
			return 0, fmt.Errorf("解析剩余数据库入站 %s: %w", row.InboundTag, decodeErr)
		}
		streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
		if !strings.EqualFold(strings.TrimSpace(wireGuardStringValue(streamSettings["security"])), "reality") {
			continue
		}
		port, ok := wireGuardNumericValue(inbound["port"])
		if !ok || port < 1 || port > 65535 || int(port) == removedPort {
			continue
		}
		desiredRealityPorts[strings.TrimSpace(row.InboundTag)] = int(port)
	}
	for _, inbound := range inbounds {
		tag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
		desiredPort, databaseOwned := desiredRealityPorts[tag]
		if !databaseOwned {
			continue
		}
		if status := strings.TrimSpace(wireGuardStringValue(inbound["_runtime_status"])); status == "not_running" {
			continue
		}
		streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
		if !strings.EqualFold(strings.TrimSpace(wireGuardStringValue(streamSettings["security"])), "reality") {
			continue
		}
		port, ok := wireGuardNumericValue(inbound["port"])
		if !ok || port < 1 || port > 65535 || int(port) != desiredPort {
			continue
		}
		return int(port), nil
	}
	return 0, nil
}

func (h *RemoteManageHandler) addWebsiteFallbackConfig(config map[string]any, domain string) {
	inbounds, _ := config["inbounds"].([]any)
	for _, inb := range inbounds {
		ib, _ := inb.(map[string]any)
		if ib == nil {
			continue
		}
		settings, _ := ib["settings"].(map[string]any)
		if settings == nil {
			continue
		}
		realitySettings, _ := settings["realitySettings"].(map[string]any)
		if realitySettings == nil {
			continue
		}
		serverNames, _ := realitySettings["serverNames"].([]any)
		for _, sn := range serverNames {
			if s, _ := sn.(string); s == domain {
				return
			}
		}
		realitySettings["serverNames"] = append(serverNames, domain)
		return
	}
}

func (h *RemoteManageHandler) HandleUserSpeeds(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	serverID, err := strconv.ParseInt(r.URL.Query().Get("server_id"), 10, 64)
	if err != nil || serverID <= 0 {
		respondJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "invalid server_id"})
		return
	}

	speeds := h.wsHandler.GetUserSpeeds(serverID)
	respondJSON(w, http.StatusOK, map[string]any{"success": true, "user_speeds": speeds})
}

func toURLSafeBase64(s string) string {
	replacer := strings.NewReplacer("+", "-", "/", "_")
	return strings.TrimRight(replacer.Replace(s), "=")
}
