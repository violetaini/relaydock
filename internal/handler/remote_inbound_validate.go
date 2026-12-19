package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

// ================== X 射线入库管理 ==================

// 将入站管理请求代理到远程服务器
// validateInboundClientsSelfOnly 校验 add inbound 请求里的 clients/users/accounts 只包含当前登录账号自己。
// 返回空字符串表示通过,否则返回错误信息。
//
// 身份口径:xray 的 vless/vmess/trojan/shadowsocks 用 client.email 标识用户;socks/http 用 account.user。
// relaydock 约定 email/user == 用户名。校验要求每一条 client 的身份都等于当前登录用户名。
// 允许 0 条(空 clients,纯创建 inbound 不挂用户的场景)。
func validateInboundClientsSelfOnly(ctx context.Context, inboundReq map[string]interface{}) string {
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		return "无法识别当前登录用户"
	}
	inbound, ok := inboundReq["inbound"].(map[string]interface{})
	if !ok {
		return "" // 没有 inbound 体(可能是别的 action),不拦
	}
	settings, _ := inbound["settings"].(map[string]interface{})
	if settings == nil {
		return ""
	}
	tag := strings.TrimSpace(wireGuardStringValue(inbound["tag"]))
	check := func(entries []interface{}, idField string) string {
		for _, e := range entries {
			m, ok := e.(map[string]interface{})
			if !ok {
				continue
			}
			// 优先 email,其次 idField(user)。两者都为空视为非法(无法归属)。
			identity, _ := m["email"].(string)
			if identity == "" {
				identity, _ = m[idField].(string)
			}
			if !managedInboundIdentityBelongsToUser(identity, username, tag) {
				return fmt.Sprintf("节点只能添加你自己(%s)的用户配置,检测到非法用户 %q", username, identity)
			}
		}
		return ""
	}
	if clients, ok := settings["clients"].([]interface{}); ok {
		if msg := check(clients, "id"); msg != "" {
			return msg
		}
	}
	if users, ok := settings["users"].([]interface{}); ok {
		if msg := check(users, "auth"); msg != "" {
			return msg
		}
	}
	if accounts, ok := settings["accounts"].([]interface{}); ok {
		if msg := check(accounts, "user"); msg != "" {
			return msg
		}
	}
	return ""
}

func managedInboundIdentityBelongsToUser(identity, username, inboundTag string) bool {
	identity, username, inboundTag = strings.TrimSpace(identity), strings.TrimSpace(username), strings.TrimSpace(inboundTag)
	if identity == "" || username == "" {
		return false
	}
	return identity == username || inboundTag != "" && identity == username+"__"+inboundTag
}

// validateInboundTLS 兜底校验入站 TLS 证书完整性。Hysteria2 / VLESS+TLS / Trojan+TLS 等
// 协议必 TLS,前端漏填证书时 xray-core 报 "both file and bytes are empty" 对用户不友好,
// 还容易让人误以为是后端 bug。这里在 forward 前明确拒绝并给出用户能看懂的提示。
//
// 调用时机:在 resolveInboundCert 之后,inboundReq 已经反映了"托管证书路径已注入"的最新形态。
// 兼容 action: "add" / "" 两种入站添加场景;remove/update 不校验。
func validateInboundTLS(inboundReq map[string]interface{}) string {
	inbound, _ := inboundReq["inbound"].(map[string]interface{})
	if inbound == nil {
		return ""
	}
	ss, _ := inbound["streamSettings"].(map[string]interface{})
	if ss == nil {
		return ""
	}
	sec, _ := ss["security"].(string)
	if sec != "tls" {
		return ""
	}
	protocol, _ := inbound["protocol"].(string)
	protocol = canonicalManagedProtocol(protocol)
	tls, _ := ss["tlsSettings"].(map[string]interface{})
	certs, _ := tls["certificates"].([]interface{})
	if len(certs) == 0 {
		return fmt.Sprintf("入站 %s 启用了 TLS,但未配置证书。请在「证书来源」选择主控托管证书,或手动填写 certificateFile + keyFile 路径", strings.ToLower(protocol))
	}
	for i, c := range certs {
		cm, ok := c.(map[string]interface{})
		if !ok {
			return fmt.Sprintf("入站 %s 的 tlsSettings.certificates[%d] 不是对象", strings.ToLower(protocol), i)
		}
		certFile, _ := cm["certificateFile"].(string)
		keyFile, _ := cm["keyFile"].(string)
		certBytes, _ := cm["certificate"].([]interface{})
		keyBytes, _ := cm["key"].([]interface{})
		if strings.TrimSpace(certFile) == "" && len(certBytes) == 0 {
			return fmt.Sprintf("入站 %s 的证书 #%d 没填证书文件路径(certificateFile),也没填证书内联内容(certificate)。请补全后重试", strings.ToLower(protocol), i)
		}
		if strings.TrimSpace(keyFile) == "" && len(keyBytes) == 0 {
			return fmt.Sprintf("入站 %s 的证书 #%d 没填私钥文件路径(keyFile),也没填私钥内联内容(key)。请补全后重试", strings.ToLower(protocol), i)
		}
	}
	return ""
}

const managedClientSkipCertVerifyMarker = "_arcway_client_skip_cert_verify"

// extractManagedClientOptions removes panel-only client preferences before the
// request is sent to the Agent. Xray inbound TLS settings describe the server;
// client certificate verification belongs only in the generated Clash proxy.
func extractManagedClientOptions(inboundReq map[string]interface{}) (bool, error) {
	raw, exists := inboundReq["client_options"]
	if !exists {
		return false, nil
	}
	delete(inboundReq, "client_options")
	options, ok := raw.(map[string]interface{})
	if !ok {
		return false, errors.New("client_options must be an object")
	}
	for key := range options {
		if key != "skip_cert_verify" {
			return false, fmt.Errorf("unsupported client option %q", key)
		}
	}
	rawSkip, exists := options["skip_cert_verify"]
	if !exists {
		return false, nil
	}
	skip, ok := rawSkip.(bool)
	if !ok {
		return false, errors.New("client_options.skip_cert_verify must be a boolean")
	}
	if !skip {
		return false, nil
	}
	inbound, _ := inboundReq["inbound"].(map[string]interface{})
	streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
	security, _ := streamSettings["security"].(string)
	if !strings.EqualFold(strings.TrimSpace(security), "tls") {
		return false, errors.New("client_options.skip_cert_verify is only valid for TLS inbounds")
	}
	return true, nil
}

// validateInboundRealityTarget keeps the server-side REALITY contract strict.
// target is a camouflage TLS peer, not the address clients use to reach this
// node. The current managed presets intentionally require a DNS name and keep
// target aligned with one accepted SNI.
func validateInboundRealityTarget(inboundReq map[string]interface{}, serverDomain string) string {
	inbound, _ := inboundReq["inbound"].(map[string]interface{})
	streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
	security, _ := streamSettings["security"].(string)
	if !strings.EqualFold(strings.TrimSpace(security), "reality") {
		return ""
	}
	realitySettings, _ := streamSettings["realitySettings"].(map[string]interface{})
	target, _ := realitySettings["target"].(string)
	if strings.TrimSpace(target) == "" {
		// Xray still accepts the historical alias, but newly managed configs use target.
		target, _ = realitySettings["dest"].(string)
	}
	if strings.Contains(target, "://") || strings.ContainsAny(target, "/?#") {
		return "Reality 伪装目标必须是域名或域名:端口，不能包含协议、路径或参数"
	}
	targetDomain, targetErr := parseManagedRealityTarget(target)
	if targetErr != nil {
		return "Reality 必须配置有效的伪装目标域名，不能使用 IP 地址"
	}
	serverNames, _ := realitySettings["serverNames"].([]interface{})
	if len(serverNames) == 0 {
		return "Reality serverNames 至少需要一个目标证书覆盖的 SNI"
	}
	targetAccepted := false
	for _, value := range serverNames {
		serverName, _ := value.(string)
		serverName = strings.ToLower(strings.TrimSpace(serverName))
		if validManagedDNSName(serverName) && serverName == targetDomain {
			targetAccepted = true
			break
		}
	}
	if !targetAccepted {
		return "Reality 伪装目标域名必须同时出现在 serverNames 中"
	}
	if ownDomain := normalizeDomainCandidate(serverDomain); ownDomain != "" && ownDomain == targetDomain {
		return "Reality 伪装目标不能使用当前节点自己的域名，否则接管端口后可能形成回环"
	}
	return ""
}

func parseManagedRealityTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", fmt.Errorf("empty target")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid port")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if net.ParseIP(host) != nil || !validManagedDNSName(host) {
		return "", fmt.Errorf("invalid DNS name")
	}
	return host, nil
}

func validManagedDNSName(domain string) bool {
	if len(domain) < 3 || len(domain) > 253 || !strings.Contains(domain, ".") || strings.HasSuffix(domain, ".") {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

// resolveInboundCert 处理「添加 tls 入站时选了主控托管证书」(前端通过带外字段 cert_id 指定):
// 同步把证书下发到该 agent 的 xray 证书目录,再把 tlsSettings.certificates 改写成 agent 上的真实路径,
// 并在 serverName 为空时补成证书域名。返回改写后的 body(未触发则返回 nil);失败返回错误,由调用方透传给前端。
func (h *RemoteManageHandler) resolveInboundCert(ctx context.Context, serverID int64, inboundReq map[string]interface{}) ([]byte, error) {
	inbound, _ := inboundReq["inbound"].(map[string]interface{})
	if inbound == nil {
		return nil, nil
	}
	// cert_id 是前端塞进 inbound 的带外字段(选了主控托管证书时);处理后剥离,不传给 agent。
	certIDf, _ := inbound["cert_id"].(float64)
	certID := int64(certIDf)
	if certID <= 0 {
		return nil, nil // 未选托管证书:用户手填路径或非 tls,不处理
	}
	ss, _ := inbound["streamSettings"].(map[string]interface{})
	if ss == nil {
		return nil, fmt.Errorf("入站缺少 streamSettings,无法应用证书")
	}
	if sec, _ := ss["security"].(string); sec != "tls" {
		return nil, nil // 非 tls 不处理
	}
	if h.certHandler == nil {
		return nil, fmt.Errorf("证书功能未初始化")
	}
	cert, err := h.repo.GetCertificate(ctx, certID)
	if err != nil || cert == nil {
		return nil, fmt.Errorf("所选证书不存在(id=%d)", certID)
	}
	if cert.Status != storage.CertStatusValid {
		return nil, fmt.Errorf("所选证书状态不是 valid")
	}
	if cert.RemoteServerID != 0 && cert.RemoteServerID != serverID {
		return nil, fmt.Errorf("所选证书属于另一台服务器，不能跨节点下发")
	}
	now := time.Now()
	if cert.ExpiryDate != nil && !cert.ExpiryDate.After(now) {
		return nil, fmt.Errorf("所选证书已过期")
	}
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return nil, err
	}
	tlsSettings, _ := ss["tlsSettings"].(map[string]interface{})
	if tlsSettings == nil {
		tlsSettings = map[string]interface{}{}
		ss["tlsSettings"] = tlsSettings
	}
	serverName, _ := tlsSettings["serverName"].(string)
	serverName = strings.ToLower(strings.TrimSpace(serverName))
	if serverName == "" {
		candidates := append([]string{server.Domain, cert.Domain}, certificateDNSNames(cert.CertPEM)...)
		for _, candidate := range candidates {
			candidate = strings.ToLower(strings.TrimSpace(candidate))
			if strings.HasPrefix(candidate, "*.") || !certificateCoversHostname(cert.CertPEM, cert.KeyPEM, candidate, now) {
				continue
			}
			serverName = candidate
			break
		}
	}
	if serverName == "" || !certificateCoversHostname(cert.CertPEM, cert.KeyPEM, serverName, now) {
		return nil, fmt.Errorf("所选证书不覆盖 TLS SNI %q，或证书与私钥不匹配", serverName)
	}
	certPath, keyPath, derr := h.certHandler.DeployCertToServerSync(ctx, server, cert)
	if derr != nil {
		return nil, fmt.Errorf("下发证书到服务器失败: %v", derr)
	}
	tlsSettings["certificates"] = []interface{}{
		map[string]interface{}{"certificateFile": certPath, "keyFile": keyPath},
	}
	tlsSettings["serverName"] = serverName
	delete(inbound, "cert_id") // 剥离带外字段,xray 不认识它
	return json.Marshal(inboundReq)
}
