package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/proxyman"
	xrouter "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

var (
	xraySemverExtractPattern        = regexp.MustCompile(`v?(\d+)\.(\d+)\.(\d+)`)
	errLegacyRoutingRequiresRestart = errors.New("legacy external Xray (< v26.4.13) requires restart to load geosite/geoip rules")
)

func parseXraySemver(raw string) (major, minor, patch int, ok bool) {
	match := xraySemverExtractPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if len(match) != 4 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(match[1])
	min, err2 := strconv.Atoi(match[2])
	pat, err3 := strconv.Atoi(match[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

func xrayVersionAtLeast(raw string, wantMajor, wantMinor, wantPatch int) bool {
	maj, min, pat, ok := parseXraySemver(raw)
	if !ok {
		return true
	}
	if maj != wantMajor {
		return maj > wantMajor
	}
	if min != wantMinor {
		return min > wantMinor
	}
	return pat >= wantPatch
}

func xraySupportsGeodataProto(targetVersion string) bool {
	if strings.TrimSpace(targetVersion) == "" {
		return true
	}
	return xrayVersionAtLeast(targetVersion, 26, 4, 13)
}

func xrayUsesFreedomBlockProto(targetVersion string) bool {
	if strings.TrimSpace(targetVersion) == "" {
		return true
	}
	return xrayVersionAtLeast(targetVersion, 26, 12, 22)
}

func normalizeOutboundMapForModernXray(outbound map[string]interface{}) map[string]interface{} {
	if outbound == nil {
		return nil
	}
	raw, err := json.Marshal(outbound)
	if err != nil {
		return outbound
	}
	var cloned map[string]interface{}
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return outbound
	}
	if !normalizeOutboundObjectInPlace(cloned) {
		return outbound
	}
	return cloned
}

func normalizeOutboundObjectInPlace(ob map[string]interface{}) bool {
	if ob == nil {
		return false
	}
	changed := false

	if ps, ok := ob["proxySettings"].(map[string]interface{}); ok {
		if tag, _ := ps["tag"].(string); strings.TrimSpace(tag) != "" {
			stream, _ := ob["streamSettings"].(map[string]interface{})
			if stream == nil {
				stream = map[string]interface{}{}
				ob["streamSettings"] = stream
			}
			sockopt, _ := stream["sockopt"].(map[string]interface{})
			if sockopt == nil {
				sockopt = map[string]interface{}{}
				stream["sockopt"] = sockopt
			}
			if existing, _ := sockopt["dialerProxy"].(string); strings.TrimSpace(existing) == "" {
				sockopt["dialerProxy"] = strings.TrimSpace(tag)
			}
			delete(ob, "proxySettings")
			changed = true
		} else if len(ps) == 0 {
			delete(ob, "proxySettings")
			changed = true
		}
	}

	protocol := strings.ToLower(strings.TrimSpace(outboundString(ob["protocol"])))
	settings, _ := ob["settings"].(map[string]interface{})
	if settings == nil {
		return changed
	}

	switch protocol {
	case "freedom":
		if noise, ok := settings["noise"]; ok && noise != nil {
			if _, hasNoises := settings["noises"]; !hasNoises {
				settings["noises"] = []interface{}{noise}
			}
			delete(settings, "noise")
			changed = true
		}
	case "vless", "vmess":
		if vnext, ok := settings["vnext"].([]interface{}); ok && len(vnext) == 1 {
			if first, ok := vnext[0].(map[string]interface{}); ok {
				users, _ := first["users"].([]interface{})
				if len(users) <= 1 {
					if _, hasAddr := settings["address"]; !hasAddr && first["address"] != nil {
						settings["address"] = first["address"]
					}
					if _, hasPort := settings["port"]; !hasPort && first["port"] != nil {
						settings["port"] = first["port"]
					}
					if len(users) == 1 {
						if u, ok := users[0].(map[string]interface{}); ok {
							for k, v := range u {
								if k == "alterId" || k == "alterid" {
									continue
								}
								if _, exists := settings[k]; !exists {
									settings[k] = v
								}
							}
						}
					}
					delete(settings, "vnext")
					changed = true
				}
			}
		}
	case "trojan", "shadowsocks", "socks", "http":
		if servers, ok := settings["servers"].([]interface{}); ok && len(servers) == 1 {
			if first, ok := servers[0].(map[string]interface{}); ok {
				users, hasUsers := first["users"].([]interface{})
				if !hasUsers || len(users) <= 1 {
					for k, v := range first {
						if k == "users" {
							continue
						}
						if protocol == "trojan" && k == "flow" {
							continue
						}
						if _, exists := settings[k]; !exists {
							settings[k] = v
						}
					}
					if len(users) == 1 {
						if u, ok := users[0].(map[string]interface{}); ok {
							for k, v := range u {
								if _, exists := settings[k]; !exists {
									settings[k] = v
								}
							}
						}
					}
					delete(settings, "servers")
					changed = true
				}
			}
		}
	}

	return changed
}

func buildOutboundConfigForTargetVersion(outbound map[string]interface{}, targetVersion string) (*core.OutboundHandlerConfig, error) {
	normalized := normalizeOutboundMapForModernXray(outbound)
	outboundJSON, err := json.Marshal(normalized)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal outbound: %w", err)
	}

	outboundConfig := &conf.OutboundDetourConfig{}
	if err := json.Unmarshal(outboundJSON, outboundConfig); err != nil {
		return nil, fmt.Errorf("failed to unmarshal outbound config: %w", err)
	}

	rawConfig, err := outboundConfig.Build()
	if err != nil {
		return nil, fmt.Errorf("failed to build outbound config: %w", err)
	}

	if !xrayUsesFreedomBlockProto(targetVersion) {
		if err := adaptOutboundConfigForPre261222(rawConfig, normalized); err != nil {
			return nil, err
		}
	}
	return rawConfig, nil
}

func adaptOutboundConfigForPre261222(rawConfig *core.OutboundHandlerConfig, outbound map[string]interface{}) error {
	if rawConfig == nil || rawConfig.ProxySettings == nil {
		return nil
	}
	protocol := strings.ToLower(strings.TrimSpace(outboundString(outbound["protocol"])))
	if protocol == "blackhole" || isCatchAllFreedomBlockOutbound(outbound) {
		rawConfig.ProxySettings = buildLegacyBlackholeTypedMessage(extractBlockReplyType(outbound))
		return nil
	}
	if protocol == "freedom" {
		if pp := extractFreedomProxyProtocol(outbound); pp > 0 && pp <= 2 {
			if rawConfig.SenderSettings != nil {
				if inst, err := rawConfig.SenderSettings.GetInstance(); err == nil {
					if sc, ok := inst.(*proxyman.SenderConfig); ok && sc.StreamSettings != nil && len(sc.StreamSettings.Tcpmasks) > 0 {
						sc.StreamSettings.Tcpmasks = filterOutProxyProtocolMasks(sc.StreamSettings.Tcpmasks)
						rawConfig.SenderSettings = xserial.ToTypedMessage(sc)
					}
				}
			}
			val := append([]byte(nil), rawConfig.ProxySettings.Value...)
			val = protowire.AppendTag(val, 6, protowire.VarintType)
			val = protowire.AppendVarint(val, uint64(pp))
			rawConfig.ProxySettings.Value = val
		}
	}
	return nil
}

func filterOutProxyProtocolMasks(masks []*xserial.TypedMessage) []*xserial.TypedMessage {
	out := make([]*xserial.TypedMessage, 0, len(masks))
	for _, m := range masks {
		if m != nil && strings.Contains(strings.ToLower(m.Type), "proxyprotocol") {
			continue
		}
		out = append(out, m)
	}
	return out
}

func buildLegacyBlackholeTypedMessage(replyType string) *xserial.TypedMessage {
	var respTyped *xserial.TypedMessage
	switch strings.ToLower(strings.TrimSpace(replyType)) {
	case "http":
		respTyped = &xserial.TypedMessage{Type: "xray.proxy.blackhole.HTTPResponse"}
	default:
		respTyped = &xserial.TypedMessage{Type: "xray.proxy.blackhole.NoneResponse"}
	}
	respBytes, _ := proto.Marshal(respTyped)
	var cfgBytes []byte
	cfgBytes = protowire.AppendTag(cfgBytes, 1, protowire.BytesType)
	cfgBytes = protowire.AppendBytes(cfgBytes, respBytes)
	return &xserial.TypedMessage{
		Type:  "xray.proxy.blackhole.Config",
		Value: cfgBytes,
	}
}

func isCatchAllFreedomBlockOutbound(outbound map[string]interface{}) bool {
	if !strings.EqualFold(strings.TrimSpace(outboundString(outbound["protocol"])), "freedom") {
		return false
	}
	settings, _ := outbound["settings"].(map[string]interface{})
	if settings == nil {
		return false
	}
	rules, _ := settings["firewall"].([]interface{})
	if len(rules) == 0 {
		rules, _ = settings["finalRules"].([]interface{})
	}
	if len(rules) != 1 {
		return false
	}
	first, _ := rules[0].(map[string]interface{})
	if first == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(outboundString(first["action"])), "block") {
		return false
	}
	return first["ip"] == nil && first["port"] == nil && first["network"] == nil
}

func extractBlockReplyType(outbound map[string]interface{}) string {
	settings, _ := outbound["settings"].(map[string]interface{})
	if settings == nil {
		return ""
	}
	if resp, ok := settings["response"].(map[string]interface{}); ok {
		return outboundString(resp["type"])
	}
	rules, _ := settings["firewall"].([]interface{})
	if len(rules) == 0 {
		rules, _ = settings["finalRules"].([]interface{})
	}
	if len(rules) == 1 {
		if first, ok := rules[0].(map[string]interface{}); ok {
			if reply, ok := first["reply"].(map[string]interface{}); ok {
				return outboundString(reply["type"])
			}
		}
	}
	return ""
}

func extractFreedomProxyProtocol(outbound map[string]interface{}) uint32 {
	settings, _ := outbound["settings"].(map[string]interface{})
	if settings == nil {
		return 0
	}
	switch v := settings["proxyProtocol"].(type) {
	case float64:
		if v > 0 {
			return uint32(v)
		}
	case int:
		if v > 0 {
			return uint32(v)
		}
	case uint32:
		return v
	}
	return 0
}

func outboundString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func adaptInboundConfigForTargetVersion(rawConfig *core.InboundHandlerConfig, targetVersion string) *core.InboundHandlerConfig {
	if rawConfig == nil || rawConfig.ReceiverSettings == nil || xraySupportsGeodataProto(targetVersion) {
		return rawConfig
	}
	inst, err := rawConfig.ReceiverSettings.GetInstance()
	if err != nil {
		return rawConfig
	}
	rc, ok := inst.(*proxyman.ReceiverConfig)
	if !ok || rc.SniffingSettings == nil || (len(rc.SniffingSettings.DomainsExcluded) == 0 && len(rc.SniffingSettings.IpsExcluded) == 0) {
		return rawConfig
	}

	legacyDomains := make([]string, 0, len(rc.SniffingSettings.DomainsExcluded))
	for _, rule := range rc.SniffingSettings.DomainsExcluded {
		if d := rule.GetCustom(); d != nil && d.Value != "" {
			switch d.Type {
			case geodata.Domain_Regex:
				legacyDomains = append(legacyDomains, "regexp:"+d.Value)
			default:
				legacyDomains = append(legacyDomains, d.Value)
			}
		}
	}

	cloned := proto.Clone(rc).(*proxyman.ReceiverConfig)
	cloned.SniffingSettings.DomainsExcluded = nil
	cloned.SniffingSettings.IpsExcluded = nil

	sniffBytes, err := proto.Marshal(cloned.SniffingSettings)
	if err != nil {
		return rawConfig
	}
	for _, domain := range legacyDomains {
		sniffBytes = protowire.AppendTag(sniffBytes, 3, protowire.BytesType)
		sniffBytes = protowire.AppendString(sniffBytes, domain)
	}
	cloned.SniffingSettings = nil
	rcBytes, err := proto.Marshal(cloned)
	if err != nil {
		return rawConfig
	}
	rcBytes = protowire.AppendTag(rcBytes, 6, protowire.BytesType)
	rcBytes = protowire.AppendBytes(rcBytes, sniffBytes)

	out := proto.Clone(rawConfig).(*core.InboundHandlerConfig)
	out.ReceiverSettings = &xserial.TypedMessage{
		Type:  rawConfig.ReceiverSettings.Type,
		Value: rcBytes,
	}
	return out
}

func encodeRouterConfigTypedMessageForVersion(cfg *xrouter.Config, targetVersion string) (*xserial.TypedMessage, error) {
	if cfg == nil {
		return nil, errors.New("nil router config")
	}
	if xraySupportsGeodataProto(targetVersion) {
		return xserial.ToTypedMessage(cfg), nil
	}

	legacyBytes, err := marshalLegacyRouterConfigPre26413(cfg)
	if err != nil {
		return nil, err
	}
	return &xserial.TypedMessage{
		Type:  xserial.GetMessageType(cfg),
		Value: legacyBytes,
	}, nil
}

func marshalLegacyRouterConfigPre26413(cfg *xrouter.Config) ([]byte, error) {
	shell := &xrouter.Config{
		DomainStrategy: cfg.DomainStrategy,
		BalancingRule:  cfg.BalancingRule,
		Script:         cfg.Script,
	}
	out, err := proto.Marshal(shell)
	if err != nil {
		return nil, err
	}
	for _, rule := range cfg.Rule {
		if rule == nil {
			continue
		}
		ruleBytes, err := marshalLegacyRoutingRulePre26413(rule)
		if err != nil {
			return nil, err
		}
		out = protowire.AppendTag(out, 2, protowire.BytesType)
		out = protowire.AppendBytes(out, ruleBytes)
	}
	return out, nil
}

func marshalLegacyRoutingRulePre26413(rule *xrouter.RoutingRule) ([]byte, error) {
	base := cloneRoutingRule(rule)
	base.Domain = nil
	base.Ip = nil
	base.SourceIp = nil
	base.LocalIp = nil
	base.LocalOs = nil
	out, err := proto.Marshal(base)
	if err != nil {
		return nil, err
	}

	for _, dr := range rule.Domain {
		if dr == nil {
			continue
		}
		if dr.GetGeosite() != nil {
			return nil, errLegacyRoutingRequiresRestart
		}
		if custom := dr.GetCustom(); custom != nil {
			dBytes, err := proto.Marshal(custom)
			if err != nil {
				return nil, err
			}
			out = protowire.AppendTag(out, 2, protowire.BytesType)
			out = protowire.AppendBytes(out, dBytes)
		}
	}

	appendLegacyGeoIP := func(fieldNum protowire.Number, rules []*geodata.IPRule) error {
		if len(rules) == 0 {
			return nil
		}
		var normalCIDRs []*geodata.CIDR
		var reversedCIDRs []*geodata.CIDR
		for _, ir := range rules {
			if ir == nil {
				continue
			}
			if ir.GetGeoip() != nil {
				return errLegacyRoutingRequiresRestart
			}
			if custom := ir.GetCustom(); custom != nil && custom.Cidr != nil {
				if custom.ReverseMatch {
					reversedCIDRs = append(reversedCIDRs, custom.Cidr)
				} else {
					normalCIDRs = append(normalCIDRs, custom.Cidr)
				}
			}
		}
		encodeGroup := func(cidrs []*geodata.CIDR, reverse bool) error {
			if len(cidrs) == 0 {
				return nil
			}
			var gBytes []byte
			for _, c := range cidrs {
				cBytes, err := proto.Marshal(c)
				if err != nil {
					return err
				}
				gBytes = protowire.AppendTag(gBytes, 2, protowire.BytesType)
				gBytes = protowire.AppendBytes(gBytes, cBytes)
			}
			if reverse {
				gBytes = protowire.AppendTag(gBytes, 3, protowire.VarintType)
				gBytes = protowire.AppendVarint(gBytes, 1)
			}
			out = protowire.AppendTag(out, fieldNum, protowire.BytesType)
			out = protowire.AppendBytes(out, gBytes)
			return nil
		}
		if err := encodeGroup(normalCIDRs, false); err != nil {
			return err
		}
		return encodeGroup(reversedCIDRs, true)
	}

	if err := appendLegacyGeoIP(10, rule.Ip); err != nil {
		return nil, err
	}
	if err := appendLegacyGeoIP(11, rule.SourceIp); err != nil {
		return nil, err
	}
	if err := appendLegacyGeoIP(17, rule.LocalIp); err != nil {
		return nil, err
	}
	return out, nil
}

var _ = (*freedom.Config)(nil)
