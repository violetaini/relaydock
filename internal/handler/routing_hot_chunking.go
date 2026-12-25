package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	xrouter "github.com/xtls/xray-core/app/router"
	routercommand "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

// defaultXrayRoutingAddRuleMaxBytes caps each AddRule gRPC request safely
// below Xray commander's hardcoded 4 MiB (4,194,304 byte) MaxRecvMsgSize limit.
const defaultXrayRoutingAddRuleMaxBytes = 3 * 1024 * 1024

// routingEnvelopeMaxBytes upper-bounds the outer AddRuleRequest + TypedMessage
// wire header overhead so fast proto.Size estimates stay conservatively below limit.
const routingEnvelopeMaxBytes = 256

var errRoutingNoMatch = errors.New("is missing match conditions (network, domain, IP, port, inbound tag, etc.). Add a condition or select TCP + UDP for a fallback rule")

func buildHotRoutingConfig(routing map[string]interface{}) (*xrouter.Config, error) {
	raw, err := json.Marshal(routing)
	if err != nil {
		return nil, fmt.Errorf("marshal routing config: %w", err)
	}
	var config conf.RouterConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, fmt.Errorf("decode routing config: %w", err)
	}
	built, err := config.Build()
	if err != nil {
		return nil, fmt.Errorf("build routing config: %w", err)
	}
	if err := validateRoutingMatches(built); err != nil {
		return nil, err
	}
	return built, nil
}

func validateRoutingMatches(config *xrouter.Config) error {
	for index, rule := range config.Rule {
		if rule == nil {
			continue
		}
		if len(rule.InboundTag)+len(rule.Networks)+len(rule.Protocol)+len(rule.UserEmail)+len(rule.Attributes)+
			len(rule.Ip)+len(rule.SourceIp)+len(rule.LocalIp)+len(rule.Domain)+len(rule.Process)+len(rule.LocalOs) == 0 &&
			rule.PortList == nil && rule.SourcePortList == nil && rule.LocalPortList == nil && rule.VlessRouteList == nil {
			return fmt.Errorf("routing rule #%d %w", index+1, errRoutingNoMatch)
		}
	}
	return nil
}

func applyBuiltRoutingConfigHot(ctx context.Context, routingClient routercommand.RoutingServiceClient, built *xrouter.Config, maxRequestBytes int) error {
	return applyBuiltRoutingConfigHotForVersion(ctx, routingClient, built, maxRequestBytes, "")
}

func applyBuiltRoutingConfigHotForVersion(ctx context.Context, routingClient routercommand.RoutingServiceClient, built *xrouter.Config, maxRequestBytes int, targetVersion string) error {
	requests, err := buildRoutingHotRuleRequestsForVersion(built, maxRequestBytes, targetVersion)
	if err != nil {
		return err
	}
	for _, req := range requests {
		if _, err := routingClient.AddRule(ctx, req); err != nil {
			return fmt.Errorf("replace runtime routing rules: %w", err)
		}
	}
	return nil
}

func buildRoutingHotRuleRequests(built *xrouter.Config, maxRequestBytes int) ([]*routercommand.AddRuleRequest, error) {
	return buildRoutingHotRuleRequestsForVersion(built, maxRequestBytes, "")
}

func buildRoutingHotRuleRequestsForVersion(built *xrouter.Config, maxRequestBytes int, targetVersion string) ([]*routercommand.AddRuleRequest, error) {
	if built == nil {
		return nil, errors.New("build routing config: nil router config")
	}
	if maxRequestBytes <= routingEnvelopeMaxBytes {
		maxRequestBytes = defaultXrayRoutingAddRuleMaxBytes
	}

	fullReq, fullSize, err := buildRoutingAddRuleRequestForVersion(built, false, targetVersion)
	if err != nil {
		return nil, err
	}
	if fullSize <= maxRequestBytes {
		return []*routercommand.AddRuleRequest{fullReq}, nil
	}

	shellCfg := &xrouter.Config{
		DomainStrategy: built.DomainStrategy,
		BalancingRule:  built.BalancingRule,
	}
	shellReq, shellSize, err := buildRoutingAddRuleRequestForVersion(shellCfg, false, targetVersion)
	if err != nil {
		return nil, err
	}
	if shellSize > maxRequestBytes {
		return nil, fmt.Errorf("routing balancers exceed Xray gRPC message limit (%d > %d bytes)", shellSize, maxRequestBytes)
	}

	expanded := make([]*xrouter.RoutingRule, 0, len(built.Rule))
	for index, rule := range built.Rule {
		if rule == nil {
			continue
		}
		parts, err := expandRoutingRuleForMaxBytes(rule, built.DomainStrategy, maxRequestBytes, 0)
		if err != nil {
			return nil, fmt.Errorf("routing rule #%d exceeds Xray gRPC message limit: %w", index+1, err)
		}
		expanded = append(expanded, parts...)
	}

	if len(expanded) == 0 {
		return []*routercommand.AddRuleRequest{shellReq}, nil
	}

	var requests []*routercommand.AddRuleRequest
	for cursor := 0; cursor < len(expanded); {
		isFirstBatch := len(requests) == 0
		var balancers []*xrouter.BalancingRule
		if isFirstBatch {
			balancers = built.BalancingRule
		}

		end := cursor
		configBudget := maxRequestBytes - routingEnvelopeMaxBytes
		if isFirstBatch {
			baseCfgSize := proto.Size(&xrouter.Config{
				DomainStrategy: built.DomainStrategy,
				BalancingRule:  balancers,
			})
			configBudget -= baseCfgSize
		} else {
			configBudget -= proto.Size(&xrouter.Config{DomainStrategy: built.DomainStrategy})
		}

		accumulated := 0
		for end < len(expanded) {
			itemCost := proto.Size(expanded[end]) + 6
			if end > cursor && accumulated+itemCost > configBudget {
				break
			}
			accumulated += itemCost
			end++
			if accumulated >= configBudget {
				break
			}
		}

		var batchReq *routercommand.AddRuleRequest
		for end > cursor {
			candidateCfg := &xrouter.Config{
				DomainStrategy: built.DomainStrategy,
				BalancingRule:  balancers,
				Rule:           expanded[cursor:end],
			}
			req, reqSize, err := buildRoutingAddRuleRequestForVersion(candidateCfg, !isFirstBatch, targetVersion)
			if err != nil {
				return nil, err
			}
			if reqSize <= maxRequestBytes {
				batchReq = req
				break
			}
			end--
		}

		if batchReq == nil {
			if isFirstBatch && len(balancers) > 0 {
				requests = append(requests, shellReq)
				continue
			}
			return nil, fmt.Errorf("routing rule chunk at index %d exceeds Xray gRPC message limit (%d bytes)", cursor, maxRequestBytes)
		}

		requests = append(requests, batchReq)
		cursor = end
	}

	return requests, nil
}

func buildRoutingAddRuleRequest(cfg *xrouter.Config, shouldAppend bool) (*routercommand.AddRuleRequest, int, error) {
	return buildRoutingAddRuleRequestForVersion(cfg, shouldAppend, "")
}

func buildRoutingAddRuleRequestForVersion(cfg *xrouter.Config, shouldAppend bool, targetVersion string) (*routercommand.AddRuleRequest, int, error) {
	message, err := encodeRouterConfigTypedMessageForVersion(cfg, targetVersion)
	if err != nil {
		return nil, 0, err
	}
	if message == nil {
		return nil, 0, errors.New("build routing typed message")
	}
	req := &routercommand.AddRuleRequest{
		Config:       message,
		ShouldAppend: shouldAppend,
	}
	return req, proto.Size(req), nil
}

func cloneRoutingRule(src *xrouter.RoutingRule) *xrouter.RoutingRule {
	if src == nil {
		return nil
	}
	return &xrouter.RoutingRule{
		TargetTag:      src.TargetTag,
		RuleTag:        src.RuleTag,
		Domain:         src.Domain,
		Ip:             src.Ip,
		PortList:       src.PortList,
		Networks:       src.Networks,
		SourceIp:       src.SourceIp,
		SourcePortList: src.SourcePortList,
		UserEmail:      src.UserEmail,
		InboundTag:     src.InboundTag,
		Protocol:       src.Protocol,
		Attributes:     src.Attributes,
		LocalIp:        src.LocalIp,
		LocalPortList:  src.LocalPortList,
		VlessRouteList: src.VlessRouteList,
		Process:        src.Process,
		Webhook:        src.Webhook,
		LocalOs:        src.LocalOs,
	}
}

func singleRuleFitsRequest(rule *xrouter.RoutingRule, strategy xrouter.Config_DomainStrategy, maxRequestBytes int) bool {
	cfg := &xrouter.Config{
		DomainStrategy: strategy,
		Rule:           []*xrouter.RoutingRule{rule},
	}
	if proto.Size(cfg)+routingEnvelopeMaxBytes <= maxRequestBytes {
		return true
	}
	message := xserial.ToTypedMessage(cfg)
	if message == nil {
		return false
	}
	req := &routercommand.AddRuleRequest{
		Config:       message,
		ShouldAppend: true,
	}
	return proto.Size(req) <= maxRequestBytes
}

func expandRoutingRuleForMaxBytes(rule *xrouter.RoutingRule, strategy xrouter.Config_DomainStrategy, maxRequestBytes int, depth int) ([]*xrouter.RoutingRule, error) {
	if singleRuleFitsRequest(rule, strategy, maxRequestBytes) {
		return []*xrouter.RoutingRule{rule}, nil
	}
	if rule.GetRuleTag() != "" || rule.GetWebhook() != nil {
		return nil, errors.New("rules with ruleTag or webhook cannot be split without changing semantics")
	}
	if depth >= 3 {
		return nil, fmt.Errorf("indivisible routing conditions exceed %d bytes", maxRequestBytes)
	}

	if len(rule.Domain) > 1 {
		chunks, err := splitRoutingDomainChunks(rule, strategy, maxRequestBytes, depth)
		if err == nil {
			return chunks, nil
		}
	}

	type ipAccessor struct {
		name string
		get  func(*xrouter.RoutingRule) []*geodata.IPRule
		set  func(*xrouter.RoutingRule, []*geodata.IPRule)
	}
	accessors := []ipAccessor{
		{
			name: "ip",
			get:  func(r *xrouter.RoutingRule) []*geodata.IPRule { return r.Ip },
			set:  func(r *xrouter.RoutingRule, v []*geodata.IPRule) { r.Ip = v },
		},
		{
			name: "sourceIP",
			get:  func(r *xrouter.RoutingRule) []*geodata.IPRule { return r.SourceIp },
			set:  func(r *xrouter.RoutingRule, v []*geodata.IPRule) { r.SourceIp = v },
		},
		{
			name: "localIP",
			get:  func(r *xrouter.RoutingRule) []*geodata.IPRule { return r.LocalIp },
			set:  func(r *xrouter.RoutingRule, v []*geodata.IPRule) { r.LocalIp = v },
		},
	}
	for _, accessor := range accessors {
		entries := accessor.get(rule)
		if canSplitIPRuleSlice(entries) {
			chunks, err := splitRoutingIPRuleChunks(rule, entries, accessor.set, strategy, maxRequestBytes, depth)
			if err == nil {
				return chunks, nil
			}
		}
	}

	return nil, fmt.Errorf("single rule exceeds %d bytes and cannot be split further", maxRequestBytes)
}

func splitRoutingDomainChunks(rule *xrouter.RoutingRule, strategy xrouter.Config_DomainStrategy, maxRequestBytes int, depth int) ([]*xrouter.RoutingRule, error) {
	baseOnly := cloneRoutingRule(rule)
	baseOnly.Domain = rule.Domain[:1]
	if !singleRuleFitsRequest(baseOnly, strategy, maxRequestBytes) {
		noDomain := cloneRoutingRule(rule)
		noDomain.Domain = nil
		expandedBases, err := expandRoutingRuleForMaxBytes(noDomain, strategy, maxRequestBytes, depth+1)
		if err != nil {
			return nil, err
		}
		var result []*xrouter.RoutingRule
		for _, base := range expandedBases {
			combined := cloneRoutingRule(base)
			combined.Domain = rule.Domain
			subChunks, err := splitRoutingDomainChunks(combined, strategy, maxRequestBytes, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, subChunks...)
		}
		return result, nil
	}

	domains := rule.Domain
	var chunks []*xrouter.RoutingRule
	for start := 0; start < len(domains); {
		end := maxFittingEndIndex(len(domains)-start, func(count int) bool {
			candidate := cloneRoutingRule(rule)
			candidate.Domain = domains[start : start+count]
			return singleRuleFitsRequest(candidate, strategy, maxRequestBytes)
		})
		if end == 0 {
			return nil, fmt.Errorf("single domain matcher entry exceeds %d bytes", maxRequestBytes)
		}
		part := cloneRoutingRule(rule)
		part.Domain = domains[start : start+end]
		chunks = append(chunks, part)
		start += end
	}
	return chunks, nil
}

func ipRuleIsReversed(entry *geodata.IPRule) bool {
	if entry == nil {
		return false
	}
	if custom := entry.GetCustom(); custom != nil && custom.GetReverseMatch() {
		return true
	}
	if geo := entry.GetGeoip(); geo != nil && geo.GetReverseMatch() {
		return true
	}
	return false
}

func canSplitIPRuleSlice(entries []*geodata.IPRule) bool {
	if len(entries) <= 1 {
		return false
	}
	for _, entry := range entries {
		if ipRuleIsReversed(entry) {
			return false
		}
	}
	return true
}

func splitRoutingIPRuleChunks(
	rule *xrouter.RoutingRule,
	entries []*geodata.IPRule,
	setter func(*xrouter.RoutingRule, []*geodata.IPRule),
	strategy xrouter.Config_DomainStrategy,
	maxRequestBytes int,
	depth int,
) ([]*xrouter.RoutingRule, error) {
	if len(entries) <= 1 {
		return nil, fmt.Errorf("ip condition exceeds %d bytes", maxRequestBytes)
	}

	baseOnly := cloneRoutingRule(rule)
	setter(baseOnly, entries[:1])
	if !singleRuleFitsRequest(baseOnly, strategy, maxRequestBytes) {
		withoutThisIP := cloneRoutingRule(rule)
		setter(withoutThisIP, nil)
		expandedBases, err := expandRoutingRuleForMaxBytes(withoutThisIP, strategy, maxRequestBytes, depth+1)
		if err != nil {
			return nil, err
		}
		var result []*xrouter.RoutingRule
		for _, base := range expandedBases {
			combined := cloneRoutingRule(base)
			setter(combined, entries)
			subChunks, err := splitRoutingIPRuleChunks(combined, entries, setter, strategy, maxRequestBytes, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, subChunks...)
		}
		return result, nil
	}

	var chunks []*xrouter.RoutingRule
	for start := 0; start < len(entries); {
		end := maxFittingEndIndex(len(entries)-start, func(count int) bool {
			candidate := cloneRoutingRule(rule)
			setter(candidate, entries[start:start+count])
			return singleRuleFitsRequest(candidate, strategy, maxRequestBytes)
		})
		if end == 0 {
			return nil, fmt.Errorf("single IP matcher exceeds %d bytes", maxRequestBytes)
		}
		part := cloneRoutingRule(rule)
		setter(part, entries[start:start+end])
		chunks = append(chunks, part)
		start += end
	}
	return chunks, nil
}

func maxFittingEndIndex(total int, fits func(count int) bool) int {
	if total <= 0 || !fits(1) {
		return 0
	}
	if fits(total) {
		return total
	}
	lo := 1
	step := 1
	for lo+step <= total && fits(lo+step) {
		lo += step
		step *= 2
	}
	hi := lo + step
	if hi > total {
		hi = total + 1
	}
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		if fits(mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
}
