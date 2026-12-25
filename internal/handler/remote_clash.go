package handler

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/violetaini/relaydock/internal/storage"
)

// chooseClashServerHost 给一台 remote server 选合适的 clash_config.server 值。
// 优先级:Domain → PullAddress (仅当不是 IP) → IPAddress。
//
// 关键规则:PullAddress 是 IP 字符串(v4/v6)→ 跳过,fall to IPAddress。
// 因为 IPAddress 由 agent 心跳实时上报,IP 漂移自动跟随;而 PullAddress 是用户表单写入的静态字符串,
// 漂了不会自己更新,如果用作 clash.server 会让节点指向旧 IP。
// 反过来 PullAddress 是域名/反代地址时保留 — 域名是稳定的,用户特意填的就是要走它。
func chooseClashServerHost(server *storage.RemoteServer) string {
	if server == nil {
		return ""
	}
	if d := strings.TrimSpace(server.Domain); d != "" {
		return d
	}
	if p := strings.TrimSpace(server.PullAddress); p != "" && net.ParseIP(p) == nil {
		return p
	}
	if v4 := strings.TrimSpace(server.IPAddress); v4 != "" {
		return v4
	}
	if server.IPv6Enabled {
		return strings.TrimSpace(server.IPAddressV6)
	}
	return ""
}

// inboundToClashProxy 将 Xray 入站配置转换为 Clash 代理配置。
// tunnelPort > 0 表示服务器使用隧道模式；将其用作节点的外部端口。
func (h *RemoteManageHandler) inboundToClashProxy(inbound map[string]interface{}, serverHost, serverName string, tunnelPort int, preferredEmails ...string) (map[string]interface{}, error) {
	protocol, _ := inbound["protocol"].(string)
	protocol = canonicalManagedProtocol(protocol)
	tag, _ := inbound["tag"].(string)
	port, _ := inbound["port"].(float64)
	settings, _ := inbound["settings"].(map[string]interface{})
	streamSettings, _ := inbound["streamSettings"].(map[string]interface{})

	if settings == nil {
		return nil, fmt.Errorf("no settings found")
	}

	preferredEmail := ""
	if len(preferredEmails) > 0 {
		preferredEmail = strings.TrimSpace(preferredEmails[0])
	}
	selectClient := func(entries []interface{}) map[string]interface{} {
		var first map[string]interface{}
		for _, entry := range entries {
			candidate, _ := entry.(map[string]interface{})
			if candidate == nil {
				continue
			}
			if first == nil {
				first = candidate
			}
			if preferredEmail != "" {
				email, _ := candidate["email"].(string)
				if strings.TrimSpace(email) == preferredEmail {
					return candidate
				}
			}
		}
		return first
	}

	// 获取首选客户/帐户(anytls 用 users[],其他主流协议用 clients[],socks/http 用 accounts[])
	var client map[string]interface{}
	if clients, ok := settings["clients"].([]interface{}); ok && len(clients) > 0 {
		client = selectClient(clients)
	} else if users, ok := settings["users"].([]interface{}); ok && len(users) > 0 {
		client = selectClient(users)
	} else if accounts, ok := settings["accounts"].([]interface{}); ok && len(accounts) > 0 {
		client = selectClient(accounts)
	}

	// shadowsocks server 端 password 在 settings 顶层不在 clients[];socks / http 无认证模式 accounts 可空;
	// dokodemo-door 是端口转发,本来就没 clients/users/accounts。这几个协议允许 client == nil 继续走下游 case 分支。
	// 历史 bug:只放过 shadowsocks → 无认证 SOCKS5 入站扫描时这里报 "no client/account found",
	// syncInboundsToNodes SkippedCount++ → 节点不进 DB → UI 节点列表看不到 + 无法删除。
	noClientProtocols := map[string]bool{"shadowsocks": true, "socks": true, "http": true, "dokodemo-door": true, "chitanda": true}
	if client == nil && !noClientProtocols[protocol] {
		return nil, fmt.Errorf("no client/account found")
	}

	// 节点名称
	nodeName := fmt.Sprintf("[%s] %s", serverName, tag)

	nodePort := int(port)
	if tunnelPort > 0 {
		nodePort = tunnelPort
	}

	proxy := map[string]interface{}{
		"name":   nodeName,
		"server": serverHost,
		"port":   nodePort,
		"udp":    true,
	}

	switch protocol {
	case "vless":
		proxy["type"] = "vless"
		if id, ok := client["id"].(string); ok {
			proxy["uuid"] = id
		}
		// 检查流量
		if flow, ok := client["flow"].(string); ok && flow != "" {
			proxy["flow"] = flow
		}
		// VLESS Reality V2 encryption(mihomo 已支持):服务端的 settings.encryption 客户端配置必须带,
		// 否则握手失败。注意是 settings.encryption(对外下发的密钥),不是 decryption(服务端自己解密)。
		if enc, ok := settings["encryption"].(string); ok && enc != "" && enc != "none" {
			proxy["encryption"] = enc
		}
		// 添加流设置
		if err := h.addStreamSettings(proxy, streamSettings); err != nil {
			return nil, err
		}

	case "vmess":
		proxy["type"] = "vmess"
		if id, ok := client["id"].(string); ok {
			proxy["uuid"] = id
		}
		proxy["alterId"] = 0
		if aid, ok := client["alterId"].(float64); ok {
			proxy["alterId"] = int(aid)
		}
		proxy["cipher"] = "auto"
		if cipher, ok := client["security"].(string); ok && strings.TrimSpace(cipher) != "" {
			proxy["cipher"] = strings.ToLower(strings.TrimSpace(cipher))
		}
		// 添加流设置
		if err := h.addStreamSettings(proxy, streamSettings); err != nil {
			return nil, err
		}

	case "trojan":
		proxy["type"] = "trojan"
		if password, ok := client["password"].(string); ok {
			proxy["password"] = password
		}
		// 检查流量
		if flow, ok := client["flow"].(string); ok && flow != "" {
			proxy["flow"] = flow
		}
		// 添加流设置
		if err := h.addStreamSettings(proxy, streamSettings); err != nil {
			return nil, err
		}
		// mihomo trojan 使用 sni 而非 servername
		if sn, ok := proxy["servername"]; ok {
			proxy["sni"] = sn
			delete(proxy, "servername")
		}

	case "shadowsocks":
		proxy["type"] = "ss"
		method, _ := settings["method"].(string)
		if strings.TrimSpace(method) == "" && client != nil {
			method, _ = client["method"].(string)
		}
		method = strings.ToLower(strings.TrimSpace(method))
		if method != "" {
			proxy["cipher"] = method
		}
		if _, topLevelMethod := settings["method"]; !topLevelMethod && client != nil &&
			(method == "aes-128-gcm" || method == "aes-256-gcm") {
			storage.SetManagedMarker(proxy)
		}
		// SS2022 的 AES 多用户入站使用 `master:userPass` 双段密码。
		// 节点 clash_config 是 admin 视角(也用作直接订阅 / routed 出站模板):
		//   - 有 client → 拼 `master:firstClient.password`(jimlee 等 admin 自用此节点能直接订阅)
		//   - 无 client → 只放 master(空 inbound,后续 user override 时再拼)
		// 订阅生成时 appendUserCredentialOverride 会兜底剥掉冒号后段重拼当前用户密码,所以多用户场景不会三段叠加。
		// 经典 AES 多用户的 method/password 都在选中的 client 上，直接下发该 client 密码。
		// 老式顶层共享密码格式仍可转换供管理员使用，但不会通过托管节点资格检查。
		nodePass, _ := settings["password"].(string)
		if strings.HasPrefix(method, "2022-") && !isShadowsocks2022ChaCha(protocol, settings) {
			if clientPass, ok := client["password"].(string); ok && clientPass != "" {
				nodePass = nodePass + ":" + clientPass
			}
		} else if client != nil && (method == "aes-128-gcm" || method == "aes-256-gcm") {
			nodePass, _ = client["password"].(string)
		}
		if nodePass != "" {
			proxy["password"] = nodePass
		}

	case "hysteria":
		proxy["type"] = "hysteria2"
		if auth, ok := client["auth"].(string); ok {
			proxy["password"] = auth
		}
		if streamSettings != nil {
			if tlsSettings, ok := streamSettings["tlsSettings"].(map[string]interface{}); ok {
				if sni, ok := tlsSettings["serverName"].(string); ok && sni != "" {
					proxy["sni"] = sni
				}
			}
			if hySettings, ok := streamSettings["hysteriaSettings"].(map[string]interface{}); ok {
				if obfsPwd, ok := hySettings["password"].(string); ok && obfsPwd != "" {
					proxy["obfs"] = "salamander"
					proxy["obfs-password"] = obfsPwd
				}
			}
		}

	case "anytls":
		// mihomo anytls(https://wiki.metacubex.one/en/config/proxies/anytls/):password + sni,跟 trojan 几乎一致。
		proxy["type"] = "anytls"
		// anytls 天然支持 UDP(UDP-over-TCP,服务端自动无需配置),默认开启;不依赖 streamSettings
		// 是否为 nil(addStreamSettings 在 streamSettings==nil 时会提前返回、漏设 udp)。
		proxy["udp"] = true
		if password, ok := client["password"].(string); ok {
			proxy["password"] = password
		}
		if err := h.addStreamSettings(proxy, streamSettings); err != nil {
			return nil, err
		}
		if sn, ok := proxy["servername"]; ok {
			proxy["sni"] = sn
			delete(proxy, "servername")
		}

	case "socks", "http":
		if protocol == "socks" {
			proxy["type"] = "socks5"
		} else {
			proxy["type"] = protocol
		}
		// client 为 nil 时(无认证模式),clash 配置不带 username/password,客户端按无认证直连。
		if client != nil {
			if user, ok := client["user"].(string); ok {
				proxy["username"] = user
			}
			if pass, ok := client["pass"].(string); ok {
				proxy["password"] = pass
			}
		}

	case "snell":
		// mihomo/clash snell:type:snell, server, port, psk, version, obfs-opts:{mode,host}(v4/v5);
		// v6:mode(default/unshaped/unsafe-raw)。字段来自 settings.users[] 条目(generateInboundConfig 下发)。
		proxy["type"] = "snell"
		if psk, ok := client["psk"].(string); ok {
			proxy["psk"] = psk
		}
		version := 4
		if v, ok := client["version"].(float64); ok {
			version = int(v)
		} else if v, ok := client["version"].(int); ok {
			version = v
		}
		proxy["version"] = version
		if version == 6 {
			if mode, ok := client["v6Mode"].(string); ok && mode != "" {
				proxy["mode"] = mode
			}
		} else if obfsMode, ok := client["obfsMode"].(string); ok && obfsMode != "" && obfsMode != "none" {
			obfsOpts := map[string]interface{}{"mode": obfsMode}
			if obfsHost, ok := client["obfsHost"].(string); ok && obfsHost != "" {
				obfsOpts["host"] = obfsHost
			}
			proxy["obfs-opts"] = obfsOpts
		}

	case "chitanda":
		proxy["type"] = "chitanda"
		if psk, ok := settings["psk"].(string); ok && psk != "" {
			proxy["psk"] = psk
		} else if client != nil {
			if psk, ok := client["psk"].(string); ok && psk != "" {
				proxy["psk"] = psk
			}
			storage.SetManagedMarker(proxy)
		}
		transport := "h2"
		if t, ok := settings["transport"].(string); ok && t != "" {
			transport = t
		}
		proxy["transport"] = transport
		proxy["udp"] = true
		if qcc, ok := settings["quic_cc"].(string); ok && strings.TrimSpace(qcc) != "" {
			proxy["quic-cc"] = strings.ToLower(strings.TrimSpace(qcc))
		} else {
			proxy["quic-cc"] = "bbr"
		}
		if fm, ok := settings["fec_mode"].(string); ok && strings.TrimSpace(fm) != "" {
			proxy["fec-mode"] = strings.ToLower(strings.TrimSpace(fm))
		} else if fm, ok := settings["fec"].(string); ok && strings.TrimSpace(fm) != "" {
			proxy["fec-mode"] = strings.ToLower(strings.TrimSpace(fm))
		} else {
			proxy["fec-mode"] = "auto"
		}
		if harq, ok := settings["harq"].(bool); ok {
			proxy["harq"] = harq
		} else {
			proxy["harq"] = true
		}
		if cal, ok := settings["calibrate"].(bool); ok {
			proxy["calibrate"] = cal
		} else {
			proxy["calibrate"] = true
		}
		if ql, ok := settings["quic_look"].(bool); ok && ql {
			proxy["quic-look"] = true
			if lt, ok := settings["look_target"].(string); ok && strings.TrimSpace(lt) != "" {
				if host, _, err := net.SplitHostPort(strings.TrimSpace(lt)); err == nil && host != "" {
					proxy["look-name"] = host
				} else {
					proxy["look-name"] = strings.TrimSpace(lt)
				}
			}
		}
		if cip, ok := settings["cipher"].(string); ok && strings.TrimSpace(cip) != "" {
			proxy["cipher"] = strings.ToLower(strings.TrimSpace(cip))
		} else {
			proxy["cipher"] = "aes-256-gcm"
		}

		if transport == "stream" {
			// RawStream: no path, no sni, no tls
			delete(proxy, "sni")
			delete(proxy, "servername")
			if sid, ok := settings["server_id"].(string); ok && sid != "" {
				proxy["server-id"] = sid
			}
		} else if transport == "h1" {
			// H1: pure IP HTTP/1.1, has path, no sni, no tls
			delete(proxy, "sni")
			delete(proxy, "servername")
			if path, ok := settings["path"].(string); ok && path != "" {
				proxy["path"] = path
			} else {
				proxy["path"] = "/api/v1/sync"
			}
		} else {
			// h2, h3, auto: requires TLS
			if path, ok := settings["path"].(string); ok && path != "" {
				proxy["path"] = path
			} else {
				proxy["path"] = "/api/v1/sync"
			}
			if err := h.addStreamSettings(proxy, streamSettings); err != nil {
				return nil, err
			}
			if sni, ok := proxy["servername"].(string); ok && sni != "" {
				proxy["sni"] = sni
			}
			if proxy["sni"] == nil || proxy["sni"] == "" {
				if serverHost != "" && net.ParseIP(serverHost) == nil {
					proxy["sni"] = serverHost
				}
			}
		}

	case "tsubasa":
		proxy["type"] = "tsubasa"
		proxy["udp"] = true
		if pw, ok := settings["password"].(string); ok && pw != "" {
			proxy["password"] = pw
		} else if client != nil {
			if pw, ok := client["password"].(string); ok && pw != "" {
				proxy["password"] = pw
			}
			storage.SetManagedMarker(proxy)
		}
		if look, ok := settings["look"].(string); ok && strings.TrimSpace(look) != "" {
			proxy["look"] = strings.ToLower(strings.TrimSpace(look))
		}
		if lt, ok := settings["look_target"].(string); ok && strings.TrimSpace(lt) != "" {
			if host, _, err := net.SplitHostPort(strings.TrimSpace(lt)); err == nil && host != "" {
				proxy["sni"] = host
			} else {
				proxy["sni"] = strings.TrimSpace(lt)
			}
		}
		if obfs, ok := settings["obfs"].(bool); ok && obfs {
			prefix := "tls"
			if p, ok := settings["obfs_prefix"].(string); ok && strings.TrimSpace(p) != "" {
				prefix = strings.ToLower(strings.TrimSpace(p))
			}
			proxy["obfs"] = prefix
		}
		if fec, ok := settings["fec"].(bool); ok {
			proxy["fec"] = fec
		}
		if harq, ok := settings["harq"].(bool); ok {
			proxy["harq"] = harq
		}

	default:
		return nil, fmt.Errorf("unsupported protocol: %s", protocol)
	}

	if skip, _ := inbound[managedClientSkipCertVerifyMarker].(bool); skip {
		security, _ := streamSettings["security"].(string)
		if strings.EqualFold(strings.TrimSpace(security), "tls") {
			proxy["skip-cert-verify"] = true
		}
	}

	return proxy, nil
}

func canonicalManagedProtocol(protocol string) string {
	switch strings.ToLower(strings.TrimSpace(protocol)) {
	case "ss":
		return "shadowsocks"
	case "hysteria2", "hy2":
		return "hysteria"
	default:
		return strings.ToLower(strings.TrimSpace(protocol))
	}
}

// 将流设置添加到 Clash 代理配置
func (h *RemoteManageHandler) addStreamSettings(proxy map[string]interface{}, streamSettings map[string]interface{}) error {
	if streamSettings == nil {
		return nil
	}

	network, _ := streamSettings["network"].(string)
	security, _ := streamSettings["security"].(string)

	// 设置网络类型（仅非默认 tcp 传输需要显式写出 network 字段）
	if network != "" && !strings.EqualFold(network, "tcp") {
		proxy["network"] = network
	}

	// UDP支持
	proxy["udp"] = true

	// 处理 TLS
	if security == "tls" {
		proxy["tls"] = true
		if tlsSettings, ok := streamSettings["tlsSettings"].(map[string]interface{}); ok {
			if sni, ok := tlsSettings["serverName"].(string); ok && sni != "" {
				proxy["servername"] = sni
			}
			if alpn, ok := tlsSettings["alpn"].([]interface{}); ok && len(alpn) > 0 {
				alpnStrs := make([]string, 0, len(alpn))
				for _, a := range alpn {
					if s, ok := a.(string); ok {
						alpnStrs = append(alpnStrs, s)
					}
				}
				proxy["alpn"] = alpnStrs
			}
			if fp, ok := tlsSettings["fingerprint"].(string); ok && fp != "" {
				proxy["client-fingerprint"] = fp
			}
			// 反查 xray → clash:客户端不支持 pinnedPeerCertSha256,只能退化到 skip-cert-verify。
			// - pinnedPeerCertSha256 非空 → skip-cert-verify=true(客户端宽松,但服务端仍精确锁证书)
			// - allowInsecure(老数据兼容)→ 同上
			pinned, _ := tlsSettings["pinnedPeerCertSha256"].(string)
			allowInsecure, _ := tlsSettings["allowInsecure"].(bool)
			if strings.TrimSpace(pinned) != "" || allowInsecure {
				proxy["skip-cert-verify"] = true
			} else {
				proxy["skip-cert-verify"] = false
			}
		}
	}

	// 处理现实
	if security == "reality" {
		proxy["tls"] = true
		// Reality authenticates the peer with its public key. Keep the client
		// flag false so exported configs do not misleadingly disable TLS checks.
		proxy["skip-cert-verify"] = false
		realitySettings, ok := streamSettings["realitySettings"].(map[string]interface{})
		if !ok {
			return fmt.Errorf("Reality 入站缺少 realitySettings")
		}
		realityOpts := map[string]interface{}{}
		publicKey, err := managedRealityPublicKey(realitySettings)
		if err != nil {
			return err
		}
		realityOpts["public-key"] = publicKey
		// ShortIds 是 Xray 配置中的一个数组
		if shortIds, ok := realitySettings["shortIds"].([]interface{}); ok && len(shortIds) > 0 {
			if sid, ok := shortIds[0].(string); ok {
				realityOpts["short-id"] = sid
			}
		}
		// 后备：单个 ShortId 字段
		if _, exists := realityOpts["short-id"]; !exists {
			if shortId, ok := realitySettings["shortId"].(string); ok {
				realityOpts["short-id"] = shortId
			}
		}
		if spiderX, ok := realitySettings["spiderX"].(string); ok {
			realityOpts["spider-x"] = spiderX
		}
		if len(realityOpts) > 0 {
			proxy["reality-opts"] = realityOpts
		}
		// serverNames 是 Xray 配置中的一个数组
		if serverNames, ok := realitySettings["serverNames"].([]interface{}); ok && len(serverNames) > 0 {
			if sn, ok := serverNames[0].(string); ok && sn != "" {
				proxy["servername"] = strings.ToLower(strings.TrimSpace(sn))
			}
		}
		// 后备：单个 serverName 字段
		if _, exists := proxy["servername"]; !exists {
			if sni, ok := realitySettings["serverName"].(string); ok && sni != "" {
				proxy["servername"] = strings.ToLower(strings.TrimSpace(sni))
			}
		}
		sni, _ := proxy["servername"].(string)
		if net.ParseIP(sni) != nil || !validManagedDNSName(sni) {
			return fmt.Errorf("Reality 入站缺少有效的 serverNames / SNI 域名")
		}
		if fp, ok := realitySettings["fingerprint"].(string); ok && fp != "" {
			proxy["client-fingerprint"] = fp
		}
		// 如果未设置，则为 REALITY 默认客户端指纹
		if _, exists := proxy["client-fingerprint"]; !exists {
			proxy["client-fingerprint"] = "chrome"
		}
	}

	// 处理WebSocket
	if network == "ws" {
		if wsSettings, ok := streamSettings["wsSettings"].(map[string]interface{}); ok {
			wsOpts := map[string]interface{}{}
			if path, ok := wsSettings["path"].(string); ok {
				wsOpts["path"] = path
			}
			var wsHeaders map[string]interface{}
			if headers, ok := wsSettings["headers"].(map[string]interface{}); ok {
				wsHeaders = make(map[string]interface{}, len(headers)+1)
				for key, value := range headers {
					wsHeaders[key] = value
				}
			}
			// Xray's current WebSocket schema uses wsSettings.host. Mihomo still
			// represents the HTTP Host header under ws-opts.headers.Host.
			if host, ok := wsSettings["host"].(string); ok && strings.TrimSpace(host) != "" {
				if wsHeaders == nil {
					wsHeaders = map[string]interface{}{}
				}
				wsHeaders["Host"] = strings.TrimSpace(host)
			}
			if len(wsHeaders) > 0 {
				wsOpts["headers"] = wsHeaders
			}
			if len(wsOpts) > 0 {
				proxy["ws-opts"] = wsOpts
			}
		}
	}

	// 处理 gRPC
	if network == "grpc" {
		if grpcSettings, ok := streamSettings["grpcSettings"].(map[string]interface{}); ok {
			grpcOpts := map[string]interface{}{}
			if serviceName, ok := grpcSettings["serviceName"].(string); ok {
				grpcOpts["grpc-service-name"] = serviceName
			}
			if len(grpcOpts) > 0 {
				proxy["grpc-opts"] = grpcOpts
			}
		}
	}

	// 处理 HTTP/2
	if network == "h2" || network == "http" {
		if httpSettings, ok := streamSettings["httpSettings"].(map[string]interface{}); ok {
			h2Opts := map[string]interface{}{}
			if path, ok := httpSettings["path"].(string); ok {
				h2Opts["path"] = path
			}
			if host, ok := httpSettings["host"].([]interface{}); ok && len(host) > 0 {
				h2Opts["host"] = host
			}
			if len(h2Opts) > 0 {
				proxy["h2-opts"] = h2Opts
			}
		}
	}

	// 处理 XHTTP
	if network == "xhttp" {
		if xhttpSettings, ok := streamSettings["xhttpSettings"].(map[string]interface{}); ok {
			xhttpOpts := map[string]interface{}{
				"headers": map[string]interface{}{},
			}
			if path, ok := xhttpSettings["path"].(string); ok {
				xhttpOpts["path"] = path
			}
			proxy["xhttp-opts"] = xhttpOpts
			if mode, ok := xhttpSettings["mode"].(string); ok && mode != "" {
				proxy["mode"] = mode
			}
		}
	}
	return nil
}

func decodeManagedRealityKey(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	encodings := []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(value)
		if err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("Reality X25519 密钥必须是 32 字节 Base64")
}

func managedRealityPublicKey(settings map[string]interface{}) (string, error) {
	if publicKey, _ := settings["publicKey"].(string); strings.TrimSpace(publicKey) != "" {
		decoded, err := decodeManagedRealityKey(publicKey)
		if err != nil {
			return "", fmt.Errorf("Reality publicKey 无效: %w", err)
		}
		return base64.RawURLEncoding.EncodeToString(decoded), nil
	}
	privateKey, _ := settings["privateKey"].(string)
	decoded, err := decodeManagedRealityKey(privateKey)
	if err != nil {
		return "", fmt.Errorf("Reality 入站缺少可用于派生公钥的有效 privateKey: %w", err)
	}
	key, err := ecdh.X25519().NewPrivateKey(decoded)
	if err != nil {
		return "", fmt.Errorf("Reality privateKey 无法派生公钥: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func (h *RemoteManageHandler) getTunnelInSettingsPort(ctx context.Context, serverID int64) int {
	result, err := h.forwardToRemoteServer(ctx, serverID, "GET", "/api/child/inbounds", nil)
	if err != nil {
		return 0
	}
	var resp struct {
		Inbounds []map[string]interface{} `json:"inbounds"`
	}
	if json.Unmarshal(result, &resp) != nil {
		return 0
	}
	for _, ib := range resp.Inbounds {
		tag, _ := ib["tag"].(string)
		if tag != "tunnel-in" {
			continue
		}
		settings, _ := ib["settings"].(map[string]interface{})
		if settings == nil {
			return 0
		}
		if p, ok := settings["port"].(float64); ok && p > 0 {
			return int(p)
		}
		return 0
	}
	return 0
}

// InboundToClashProxyByServerID 将 Xray 入站配置转换为 Clash 代理 JSON 字符串。
// 这是供事件侦听器使用的导出方法。
func (h *RemoteManageHandler) InboundToClashProxyByServerID(serverID int64, inbound map[string]any) (string, error) {
	ctx := context.Background()
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil {
		return "", fmt.Errorf("get server: %w", err)
	}

	serverHost := chooseClashServerHost(server)
	tunnelPort := 0

	// tunnel 模式:新入站端口正好等于 tunnel-in 的 settings.port,意味着这条入站会被 tunnel 暴露在 443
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

	if serverHost == "" {
		return "", fmt.Errorf("server has no IP or domain")
	}

	inboundMap := make(map[string]interface{})
	for k, v := range inbound {
		inboundMap[k] = v
	}

	if effPort, effHost := applyWSSClientRewrite(inboundMap, server); effPort > 0 {
		tunnelPort = effPort
		serverHost = effHost
	}

	proxy, err := h.inboundToClashProxy(inboundMap, serverHost, server.Name, tunnelPort)
	if err != nil {
		return "", err
	}

	clashJSON, err := json.Marshal(proxy)
	if err != nil {
		return "", fmt.Errorf("marshal clash config: %w", err)
	}

	return string(clashJSON), nil
}

// applyWSSClientRewrite 若 inbound 是受支持的 WSS 入站(network=ws + security=none + listen 127.0.0.1),
// 把 inboundMap 原地改写为"客户端视角"(security=tls, tlsSettings.serverName=domain, wsSettings.host=domain),
// 并返回客户端连接用的端口(443) + serverHost(域名)。
//
// 否则不修改 inboundMap,返回 (0, "")。调用方据此判断是否覆盖默认 tunnelPort/serverHost。
//
// 设计上 server.Domain 必须有 — 没域名 nginx + TLS 链路根本起不来,所以 WSS 入站本来就要求 domain 存在。
func applyWSSClientRewrite(inboundMap map[string]interface{}, server *storage.RemoteServer) (port int, host string) {
	if server == nil || server.Domain == "" {
		return 0, ""
	}
	if !isNginxManagedWSSInbound(inboundMap) {
		return 0, ""
	}
	ss, _ := inboundMap["streamSettings"].(map[string]interface{})

	// 不污染外面持有的 streamSettings,做浅拷贝
	ssCopy := make(map[string]interface{}, len(ss)+1)
	for k, v := range ss {
		ssCopy[k] = v
	}
	ssCopy["security"] = "tls"
	ssCopy["tlsSettings"] = map[string]interface{}{"serverName": server.Domain}

	ws, _ := ssCopy["wsSettings"].(map[string]interface{})
	wsCopy := make(map[string]interface{}, len(ws)+1)
	for k, v := range ws {
		wsCopy[k] = v
	}
	wsCopy["host"] = server.Domain
	ssCopy["wsSettings"] = wsCopy
	inboundMap["streamSettings"] = ssCopy
	return 443, server.Domain
}
