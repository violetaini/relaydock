package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	xrouter "github.com/xtls/xray-core/app/router"
	routercommand "github.com/xtls/xray-core/app/router/command"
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
	// Match the fields used by Xray's BuildCondition without creating matchers or loading geodata again.
	for index, rule := range config.Rule {
		if rule == nil {
			continue
		}
		if len(rule.InboundTag)+len(rule.Networks)+len(rule.Protocol)+len(rule.UserEmail)+len(rule.Attributes)+
			len(rule.Geoip)+len(rule.SourceGeoip)+len(rule.LocalGeoip)+len(rule.Domain)+len(rule.Process) == 0 &&
			rule.PortList == nil && rule.SourcePortList == nil && rule.LocalPortList == nil && rule.VlessRouteList == nil {
			return fmt.Errorf("routing rule #%d %w", index+1, errRoutingNoMatch)
		}
	}
	return nil
}

func applyBuiltRoutingConfigHot(ctx context.Context, routingClient routercommand.RoutingServiceClient, built *xrouter.Config, maxRequestBytes int) error {
	requests, err := buildRoutingHotRuleRequests(built, maxRequestBytes)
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
	if built == nil {
		return nil, errors.New("build routing config: nil router config")
	}
	if maxRequestBytes <= routingEnvelopeMaxBytes {
		maxRequestBytes = defaultXrayRoutingAddRuleMaxBytes
	}

	fullReq, fullSize, err := buildRoutingAddRuleRequest(built, false)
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
	shellReq, shellSize, err := buildRoutingAddRuleRequest(shellCfg, false)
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

		// Estimate packed config wire size in O(1) per rule, then verify exact envelope size.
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
			// Repeated submessage field overhead in protobuf is tag (1 byte) + length varint (<= 5 bytes).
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
			req, reqSize, err := buildRoutingAddRuleRequest(candidateCfg, !isFirstBatch)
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
				// Balancers plus rule #0 exceeded maxRequestBytes together; register balancers first cleanly.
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
	message := xserial.ToTypedMessage(cfg)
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
		Geoip:          src.Geoip,
		PortList:       src.PortList,
		Networks:       src.Networks,
		SourceGeoip:    src.SourceGeoip,
		SourcePortList: src.SourcePortList,
		UserEmail:      src.UserEmail,
		InboundTag:     src.InboundTag,
		Protocol:       src.Protocol,
		Attributes:     src.Attributes,
		LocalGeoip:     src.LocalGeoip,
		LocalPortList:  src.LocalPortList,
		VlessRouteList: src.VlessRouteList,
		Process:        src.Process,
		Webhook:        src.Webhook,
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
	_, reqSize, err := buildRoutingAddRuleRequest(cfg, true)
	return err == nil && reqSize <= maxRequestBytes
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

	type geoipAccessor struct {
		name string
		get  func(*xrouter.RoutingRule) []*xrouter.GeoIP
		set  func(*xrouter.RoutingRule, []*xrouter.GeoIP)
	}
	accessors := []geoipAccessor{
		{
			name: "ip",
			get:  func(r *xrouter.RoutingRule) []*xrouter.GeoIP { return r.Geoip },
			set:  func(r *xrouter.RoutingRule, v []*xrouter.GeoIP) { r.Geoip = v },
		},
		{
			name: "sourceIP",
			get:  func(r *xrouter.RoutingRule) []*xrouter.GeoIP { return r.SourceGeoip },
			set:  func(r *xrouter.RoutingRule, v []*xrouter.GeoIP) { r.SourceGeoip = v },
		},
		{
			name: "localIP",
			get:  func(r *xrouter.RoutingRule) []*xrouter.GeoIP { return r.LocalGeoip },
			set:  func(r *xrouter.RoutingRule, v []*xrouter.GeoIP) { r.LocalGeoip = v },
		},
	}
	for _, accessor := range accessors {
		entries := accessor.get(rule)
		if canSplitGeoIPSlice(entries) {
			chunks, err := splitRoutingGeoIPChunks(rule, entries, accessor.set, strategy, maxRequestBytes, depth)
			if err == nil {
				return chunks, nil
			}
		}
	}

	return nil, fmt.Errorf("single rule exceeds %d bytes and cannot be split further", maxRequestBytes)
}

func splitRoutingDomainChunks(rule *xrouter.RoutingRule, strategy xrouter.Config_DomainStrategy, maxRequestBytes int, depth int) ([]*xrouter.RoutingRule, error) {
	// If non-domain fields themselves exceed budget (e.g. both Domain and Geoip are >3 MiB),
	// first split the non-domain oversized dimension so each piece can then slice Domain cleanly.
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

func canSplitGeoIPSlice(entries []*xrouter.GeoIP) bool {
	if len(entries) == 0 {
		return false
	}
	totalCIDRs := 0
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		if entry.GetReverseMatch() {
			return false
		}
		totalCIDRs += len(entry.Cidr)
	}
	return totalCIDRs > 1
}

func splitRoutingGeoIPChunks(
	rule *xrouter.RoutingRule,
	entries []*xrouter.GeoIP,
	setter func(*xrouter.RoutingRule, []*xrouter.GeoIP),
	strategy xrouter.Config_DomainStrategy,
	maxRequestBytes int,
	depth int,
) ([]*xrouter.RoutingRule, error) {
	cidrs := make([]*xrouter.CIDR, 0)
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		cidrs = append(cidrs, entry.Cidr...)
	}
	if len(cidrs) <= 1 {
		return nil, fmt.Errorf("geoip condition exceeds %d bytes", maxRequestBytes)
	}

	baseOnly := cloneRoutingRule(rule)
	// Empty CountryCode ensures Xray BuildOptimizedGeoIPMatcher creates an exact IPSet for each chunk.
	setter(baseOnly, []*xrouter.GeoIP{{Cidr: cidrs[:1]}})
	if !singleRuleFitsRequest(baseOnly, strategy, maxRequestBytes) {
		withoutThisGeoIP := cloneRoutingRule(rule)
		setter(withoutThisGeoIP, nil)
		expandedBases, err := expandRoutingRuleForMaxBytes(withoutThisGeoIP, strategy, maxRequestBytes, depth+1)
		if err != nil {
			return nil, err
		}
		var result []*xrouter.RoutingRule
		for _, base := range expandedBases {
			combined := cloneRoutingRule(base)
			setter(combined, entries)
			subChunks, err := splitRoutingGeoIPChunks(combined, entries, setter, strategy, maxRequestBytes, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, subChunks...)
		}
		return result, nil
	}

	var chunks []*xrouter.RoutingRule
	for start := 0; start < len(cidrs); {
		end := maxFittingEndIndex(len(cidrs)-start, func(count int) bool {
			candidate := cloneRoutingRule(rule)
			setter(candidate, []*xrouter.GeoIP{{Cidr: cidrs[start : start+count]}})
			return singleRuleFitsRequest(candidate, strategy, maxRequestBytes)
		})
		if end == 0 {
			return nil, fmt.Errorf("single CIDR matcher exceeds %d bytes", maxRequestBytes)
		}
		part := cloneRoutingRule(rule)
		setter(part, []*xrouter.GeoIP{{Cidr: cidrs[start : start+end]}})
		chunks = append(chunks, part)
		start += end
	}
	return chunks, nil
}

// maxFittingEndIndex returns the largest count in [0, total] for which fits(count) is true,
// assuming fits(count) is monotonic non-increasing with respect to count.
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
	} else {
		// fits(lo+step) was false, so upper bound is lo+step (exclusive).
		// Check loop condition guarantees hi fits strictly above valid range.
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
