package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"

	"github.com/violetaini/relaydock/internal/storage"
)

const (
	nodePolicyMarkPrefix     = "node-policy:"
	packageCNBlockMarkPrefix = "pkg-cn-block:"
	packageSelfCNBlockPrefix = "pkg-self-cn-block:"
	packagePolicyMarkPrefix  = "pkg-policy:"
	packageSelfPolicyPrefix  = "pkg-self-policy:"
)

func nodePolicyPrefix(inboundTag string) string {
	return nodePolicyMarkPrefix + strings.TrimSpace(inboundTag) + ":"
}

func matchesNodePolicyMark(mark, prefix string) bool {
	lastSeparator := strings.LastIndexByte(mark, ':')
	return lastSeparator >= 0 && mark[:lastSeparator+1] == prefix
}

func selfPolicyMarkScope(mark string) (string, bool) {
	if suffix := strings.LastIndexByte(mark, ':'); suffix >= 0 {
		if group := strings.LastIndexByte(mark[:suffix], ':'); group >= 0 {
			return mark[:group+1], true
		}
	}
	return "", false
}

func packageCNBlockMarktag(packageID int64) string {
	return fmt.Sprintf("%s%d", packageCNBlockMarkPrefix, packageID)
}

func packagePolicyPrefix(packageID int64) string {
	return fmt.Sprintf("%s%d:", packagePolicyMarkPrefix, packageID)
}

func packageSelfCNBlockMarktag(packageID int64, inboundTag string) string {
	return fmt.Sprintf("%s%d:%s", packageSelfCNBlockPrefix, packageID, strings.TrimSpace(inboundTag))
}

func packageSelfPolicyPrefixForNode(packageID int64, inboundTag string) string {
	return fmt.Sprintf("%s%d:%s:", packageSelfPolicyPrefix, packageID, strings.TrimSpace(inboundTag))
}

func detectBlockAndOutboundTags(ctx context.Context, rm *RemoteManageHandler, serverID int64) (string, map[string]bool, error) {
	raw, err := rm.forwardToRemoteServer(ctx, serverID, http.MethodGet, "/api/child/outbounds", nil)
	if err != nil {
		return "blocked", nil, fmt.Errorf("list outbounds: %w", err)
	}
	var resp struct {
		Outbounds []map[string]interface{} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "blocked", nil, fmt.Errorf("parse outbounds: %w", err)
	}
	existing := make(map[string]bool, len(resp.Outbounds))
	blockTag := ""
	for _, ob := range resp.Outbounds {
		tag, _ := ob["tag"].(string)
		protocol, _ := ob["protocol"].(string)
		if tag != "" {
			existing[tag] = true
		}
		if protocol == "blackhole" || isCatchAllFreedomBlockOutbound(ob) {
			if tag == "blocked" || tag == "block" {
				blockTag = tag
			} else if blockTag == "" && tag != "" {
				blockTag = tag
			}
		}
	}
	if blockTag == "" {
		blockTag = "blocked"
		for n := 1; existing[blockTag]; n++ {
			blockTag = fmt.Sprintf("relaydock-blocked-%d", n)
		}
	}
	return blockTag, existing, nil
}

func ensureRequiredOutboundsHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, needed []string) (string, error) {
	blockTag, existing, err := detectBlockAndOutboundTags(ctx, rm, serverID)
	if err != nil {
		return "blocked", err
	}
	for _, need := range needed {
		targetTag := need
		if need == "blocked" {
			targetTag = blockTag
		}
		if existing[targetTag] {
			continue
		}
		var outboundObj map[string]interface{}
		switch need {
		case "IPv4":
			outboundObj = map[string]interface{}{
				"tag":      "IPv4",
				"protocol": "freedom",
				"settings": map[string]interface{}{
					"domainStrategy": "UseIPv4",
				},
			}
		case "blocked":
			outboundObj = map[string]interface{}{
				"tag":      blockTag,
				"protocol": "blackhole",
				"settings": map[string]interface{}{},
			}
		case "direct":
			outboundObj = map[string]interface{}{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]interface{}{},
			}
		default:
			return blockTag, fmt.Errorf("所需出站 %q 不存在", targetTag)
		}
		payload, _ := json.Marshal(map[string]interface{}{
			"action":   "add",
			"outbound": outboundObj,
		})
		ack, err := rm.forwardToRemoteServer(suppressDatabaseInboundPostWrite(ctx), serverID, http.MethodPost, "/api/child/outbounds", payload)
		if err != nil {
			return blockTag, fmt.Errorf("ensure outbound %s: %w", targetTag, err)
		}
		deferred, err := inspectAgentConfigMutationACK(ack)
		if err != nil {
			return blockTag, fmt.Errorf("ensure outbound %s: %w", targetTag, err)
		}
		if deferred {
			return blockTag, fmt.Errorf("出站 %s 已保存，但 Agent 尚未应用", targetTag)
		}
		existing[targetTag] = true
	}
	return blockTag, nil
}

func buildPolicyRulesWithMarkPrefix(prefix string, inboundTags, userEmails []string, blockTag string, policy *storage.OutboundPolicy) ([]map[string]interface{}, []string) {
	if policy == nil || len(inboundTags) == 0 {
		return nil, nil
	}
	var rules []map[string]interface{}
	neededSet := make(map[string]bool)

	addRule := func(suffix string, extra map[string]interface{}, outboundTag string) {
		resolvedOutbound := outboundTag
		if outboundTag == "blocked" {
			resolvedOutbound = blockTag
		}
		neededSet[outboundTag] = true
		rule := map[string]interface{}{
			"type":        "field",
			"marktag":     prefix + suffix,
			"inboundTag":  inboundTags,
			"outboundTag": resolvedOutbound,
		}
		if len(userEmails) > 0 {
			rule["user"] = userEmails
		}
		for k, v := range extra {
			rule[k] = v
		}
		rules = append(rules, rule)
	}

	// 1. Block rules first
	if policy.BlockCNIP {
		addRule("block-cn", map[string]interface{}{"ip": []string{"geoip:cn"}}, "blocked")
	}
	if policy.BlockAds {
		addRule("block-ads", map[string]interface{}{"domain": []string{"geosite:category-ads-all"}}, "blocked")
	}
	if policy.BlockBT {
		addRule("block-bt", map[string]interface{}{"protocol": []string{"bittorrent"}}, "blocked")
	}

	// 2. Custom rules
	for idx, cr := range policy.CustomRules {
		values := make([]string, 0, len(cr.Values))
		for _, v := range cr.Values {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				values = append(values, trimmed)
			}
		}
		outTag := strings.TrimSpace(cr.OutboundTag)
		if len(values) == 0 || outTag == "" {
			continue
		}
		field := "domain"
		if cr.Type == "ip" {
			field = "ip"
		}
		addRule(fmt.Sprintf("custom-%d", idx), map[string]interface{}{field: values}, outTag)
	}

	// 3. Preset service rules
	if policy.GoogleWarp {
		addRule("google-warp", map[string]interface{}{"domain": []string{"geosite:google"}}, "warp")
	} else if policy.GoogleIPv4 {
		addRule("google-ipv4", map[string]interface{}{"domain": []string{"geosite:google"}}, "IPv4")
	}
	if policy.OpenAIIPv4 {
		addRule("openai-ipv4", map[string]interface{}{"domain": []string{"geosite:openai"}}, "IPv4")
	}
	if policy.StreamingWarp {
		addRule("streaming-warp", map[string]interface{}{"domain": []string{"geosite:openai", "geosite:netflix"}}, "warp")
	}

	// 4. Catch-all Force IPv4
	if policy.ForceIPv4 {
		addRule("force-ipv4", nil, "IPv4")
	}

	needed := make([]string, 0, len(neededSet))
	for k := range neededSet {
		needed = append(needed, k)
	}
	sort.Strings(needed)
	return rules, needed
}

func buildNodePolicyRules(inboundTag, blockTag string, policy *storage.OutboundPolicy) ([]map[string]interface{}, []string) {
	tag := strings.TrimSpace(inboundTag)
	if tag == "" {
		return nil, nil
	}
	return buildPolicyRulesWithMarkPrefix(nodePolicyPrefix(tag), []string{tag}, nil, blockTag, policy)
}

func replaceMarkedRulesBatchHot(
	ctx context.Context,
	rm *RemoteManageHandler,
	serverID int64,
	stripMatcher func(marktag string) bool,
	desiredRules []map[string]interface{},
	needed []string,
) error {
	if rm == nil || serverID <= 0 {
		return nil
	}
	leasedCtx, release, err := acquireRemoteMutationLease(ctx, rm, serverID)
	if err != nil {
		return err
	}
	defer release()
	ctx = leasedCtx
	lock := acquireRoutingMutateLock(serverID)
	defer lock.Unlock()

	blockTag := "blocked"
	if len(needed) > 0 {
		var err error
		blockTag, err = ensureRequiredOutboundsHot(ctx, rm, serverID, needed)
		if err != nil {
			return err
		}
		for _, r := range desiredRules {
			if ot, _ := r["outboundTag"].(string); ot == "blocked" {
				r["outboundTag"] = blockTag
			}
		}
	}

	routing, err := fetchRoutedRoutingSnapshot(ctx, rm, serverID)
	if err != nil {
		return err
	}
	var rawRules []interface{}
	if value := routing["rules"]; value != nil {
		var ok bool
		rawRules, ok = value.([]interface{})
		if !ok {
			return errors.New("Agent routing rules is not an array")
		}
	}
	kept := make([]interface{}, 0, len(rawRules))
	changed := len(desiredRules) > 0
	insertAt := -1
	for _, item := range rawRules {
		m, _ := item.(map[string]interface{})
		if m != nil {
			if mt, _ := m["marktag"].(string); mt != "" && stripMatcher(mt) {
				changed = true
				if insertAt < 0 {
					insertAt = len(kept)
				}
				continue
			}
		}
		kept = append(kept, item)
	}
	if !changed {
		return nil
	}

	nextRules := make([]interface{}, 0, len(desiredRules)+len(kept))
	if insertAt < 0 {
		insertAt = 0
	}
	nextRules = append(nextRules, kept[:insertAt]...)
	for _, r := range desiredRules {
		nextRules = append(nextRules, r)
	}
	nextRules = append(nextRules, kept[insertAt:]...)
	prioritizeOutboundBlocks(nextRules, blockTag)
	before, err := json.Marshal(rawRules)
	if err != nil {
		return err
	}
	after, err := json.Marshal(nextRules)
	if err != nil {
		return err
	}
	if bytes.Equal(before, after) {
		return nil
	}
	routing["rules"] = nextRules
	return setRoutedRoutingHot(ctx, rm, serverID, routing)
}

func prioritizeOutboundBlocks(rules []interface{}, blockTag string) {
	// Keep management traffic first and preserve order within each priority.
	priority := func(item interface{}) int {
		rule, _ := item.(map[string]interface{})
		outbound, _ := rule["outboundTag"].(string)
		if outbound == "api" {
			return 0
		}
		if outbound == blockTag && rule["ip"] != nil && rule["inboundTag"] == nil && rule["user"] == nil {
			return 1
		}
		mark, _ := rule["marktag"].(string)
		if strings.HasPrefix(mark, packageCNBlockMarkPrefix) || strings.HasPrefix(mark, packageSelfCNBlockPrefix) {
			return 1
		}
		if (strings.HasPrefix(mark, nodePolicyMarkPrefix) || strings.HasPrefix(mark, packagePolicyMarkPrefix) || strings.HasPrefix(mark, packageSelfPolicyPrefix)) &&
			(strings.HasSuffix(mark, ":block-cn") || strings.HasSuffix(mark, ":block-ads") || strings.HasSuffix(mark, ":block-bt")) {
			return 1
		}
		// Keep catch-all force-ipv4 rules last so specific domain/IP and routed rules still match first.
		if (strings.HasPrefix(mark, nodePolicyMarkPrefix) || strings.HasPrefix(mark, packagePolicyMarkPrefix) || strings.HasPrefix(mark, packageSelfPolicyPrefix)) &&
			strings.HasSuffix(mark, ":force-ipv4") {
			return 3
		}
		return 2
	}
	sort.SliceStable(rules, func(i, j int) bool { return priority(rules[i]) < priority(rules[j]) })
}

func replaceMarkedRulesHot(
	ctx context.Context,
	rm *RemoteManageHandler,
	serverID int64,
	inboundTags []string,
	userEmails []string,
	primaryPrefix string,
	stripMatcher func(marktag string) bool,
	policy *storage.OutboundPolicy,
) error {
	if rm == nil || serverID <= 0 {
		return nil
	}
	desiredRules, needed := buildPolicyRulesWithMarkPrefix(primaryPrefix, inboundTags, userEmails, "blocked", policy)
	return replaceMarkedRulesBatchHot(ctx, rm, serverID, stripMatcher, desiredRules, needed)
}

// SyncNodeOutboundPolicyHot synchronizes the Xray routing rules for a single node's inboundTag.
func SyncNodeOutboundPolicyHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, inboundTag string, policy *storage.OutboundPolicy) error {
	tag := strings.TrimSpace(inboundTag)
	if tag == "" {
		return nil
	}
	prefix := nodePolicyPrefix(tag)
	return replaceMarkedRulesHot(
		ctx, rm, serverID, []string{tag}, nil, prefix,
		func(mt string) bool { return matchesNodePolicyMark(mt, prefix) },
		policy,
	)
}

// CleanupNodeRoutingPoliciesHot removes all node-policy and package self-created policy rules for inboundTag on serverID.
func CleanupNodeRoutingPoliciesHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, inboundTag string) error {
	if rm == nil || serverID <= 0 || strings.TrimSpace(inboundTag) == "" {
		return nil
	}
	tag := strings.TrimSpace(inboundTag)
	nodePrefix := nodePolicyPrefix(tag)
	return replaceMarkedRulesHot(
		ctx, rm, serverID, nil, nil, "",
		func(mt string) bool {
			if matchesNodePolicyMark(mt, nodePrefix) {
				return true
			}
			if rest, ok := strings.CutPrefix(mt, packageSelfCNBlockPrefix); ok {
				_, inboundTag, found := strings.Cut(rest, ":")
				return found && inboundTag == tag
			}
			if scope, ok := selfPolicyMarkScope(mt); ok && strings.HasPrefix(scope, packageSelfPolicyPrefix) {
				_, inboundTag, found := strings.Cut(strings.TrimPrefix(scope, packageSelfPolicyPrefix), ":")
				return found && inboundTag == tag+":"
			}
			return false
		},
		nil,
	)
}

func resolveServerIDByName(ctx context.Context, repo *storage.TrafficRepository, serverName string) (int64, error) {
	if repo == nil || strings.TrimSpace(serverName) == "" {
		return 0, nil
	}
	srv, err := repo.GetRemoteServerByName(ctx, strings.TrimSpace(serverName))
	if err != nil || srv == nil {
		return 0, err
	}
	return srv.ID, nil
}

// SyncPackageOutboundPolicyHot synchronizes package-scoped outbound policy rules on both
// bound panel nodes (strictly scoped to package users via Xray user[] + inboundTag[])
// and self-created user nodes provisioned from this package's server grants,
// respecting the package's OutboundScopeMode / OutboundNodeIDs / OutboundServerIDs.
func SyncPackageOutboundPolicyHot(ctx context.Context, rm *RemoteManageHandler, repo *storage.TrafficRepository, pkg *storage.Package, previousNodeIDs ...int64) error {
	if rm == nil || repo == nil || pkg == nil || pkg.ID <= 0 {
		return nil
	}
	leasedCtx, release, err := repo.AcquirePackageAuthorizationLease(ctx, pkg.ID)
	if err != nil {
		return err
	}
	defer release()
	ctx = leasedCtx
	pkg, err = repo.GetPackage(ctx, pkg.ID)
	if err != nil {
		return err
	}

	allServers, err := repo.ListRemoteServers(ctx)
	if err != nil {
		return err
	}
	serverByName := make(map[string]int64, len(allServers))
	for _, s := range allServers {
		serverByName[s.Name] = s.ID
	}

	policies := pkg.EffectiveOutboundPolicies()
	usernames, err := repo.ListActiveUsernamesByPackageID(ctx, pkg.ID)
	if err != nil {
		return err
	}

	// Preload package nodes once
	nodesByID := make(map[int64]storage.Node, len(pkg.Nodes))
	relevantServers := make(map[int64]bool)
	for _, nodeID := range pkg.Nodes {
		node, nerr := repo.GetNodeByID(ctx, nodeID)
		if nerr != nil || node.InboundTag == "" || node.OriginalServer == "" || node.NodeType == "routed" {
			continue
		}
		nodesByID[nodeID] = node
		relevantServers[serverByName[node.OriginalServer]] = true
	}
	for _, nodeID := range previousNodeIDs {
		if _, alreadyLoaded := nodesByID[nodeID]; alreadyLoaded {
			continue
		}
		if node, err := repo.GetNodeByID(ctx, nodeID); err == nil && node.InboundTag != "" && node.NodeType != "routed" {
			relevantServers[serverByName[node.OriginalServer]] = true
		}
	}

	pkgMarkPrefix := packagePolicyPrefix(pkg.ID)
	legacyCNMark := packageCNBlockMarktag(pkg.ID)
	stripPkgMatcher := func(mt string) bool {
		return mt == legacyCNMark || strings.HasPrefix(mt, pkgMarkPrefix)
	}

	var syncErrors []error
	for _, srv := range allServers {
		if srv.Status != "online" && srv.Status != "connected" && !relevantServers[srv.ID] {
			continue
		}
		// Collect all rules across every PackageOutboundRule that apply to nodes on this server
		var desiredRules []map[string]interface{}
		neededSet := make(map[string]bool)

		if len(policies) > 0 && len(usernames) > 0 {
			for ruleIdx, ruleItem := range policies {
				var tags []string
				seenTag := make(map[string]bool)
				for _, nodeID := range pkg.Nodes {
					if !ruleItem.AppliesToNode(nodeID) {
						continue
					}
					node, ok := nodesByID[nodeID]
					if !ok || serverByName[node.OriginalServer] != srv.ID {
						continue
					}
					if !seenTag[node.InboundTag] {
						seenTag[node.InboundTag] = true
						tags = append(tags, node.InboundTag)
					}
				}
				if len(tags) == 0 {
					continue
				}
				for tagIdx, tag := range tags {
					emailSet := make(map[string]bool)
					var emails []string
					for _, u := range usernames {
						cfg, cerr := repo.GetUserInboundConfig(ctx, u, srv.ID, tag)
						if cerr != nil {
							continue
						}
						var cred map[string]interface{}
						if json.Unmarshal([]byte(cfg.CredentialJSON), &cred) == nil {
							email, _ := cred["email"].(string)
							if email == "" {
								email, _ = cred["user"].(string)
							}
							if email != "" && !emailSet[email] {
								emailSet[email] = true
								emails = append(emails, email)
							}
						}
					}
					sort.Strings(emails)
					if len(emails) == 0 {
						continue
					}
					rulePrefix := fmt.Sprintf("%s%d:%d:", pkgMarkPrefix, ruleIdx, tagIdx)
					built, needed := buildPolicyRulesWithMarkPrefix(rulePrefix, []string{tag}, emails, "blocked", &ruleItem.Policy)
					desiredRules = append(desiredRules, built...)
					for _, n := range needed {
						neededSet[n] = true
					}
				}
			}
		}

		neededList := make([]string, 0, len(neededSet))
		for n := range neededSet {
			neededList = append(neededList, n)
		}
		sort.Strings(neededList)
		if err := replaceMarkedRulesBatchHot(ctx, rm, srv.ID, stripPkgMatcher, desiredRules, neededList); err != nil {
			log.Printf("[PackageOutboundPolicy] sync pkg=%d server=%s failed: %v", pkg.ID, srv.Name, err)
			syncErrors = append(syncErrors, fmt.Errorf("服务器 %s: %w", srv.Name, err))
		}
	}

	// Sync user self-created nodes from package server grants
	selfNodes, err := repo.ListUserCreatedNodesByPackageID(ctx, pkg.ID)
	if err != nil {
		return err
	}
	for _, item := range selfNodes {
		if err := SyncPackageSelfCreatedNodeOutboundPoliciesHot(ctx, rm, item.ServerID, item.InboundTag, pkg.ID, policies); err != nil {
			log.Printf("[PackageOutboundPolicy] sync self-created node pkg=%d server=%d tag=%s failed: %v", pkg.ID, item.ServerID, item.InboundTag, err)
			syncErrors = append(syncErrors, fmt.Errorf("自建节点 %s（服务器 %d）: %w", item.InboundTag, item.ServerID, err))
		}
	}
	return errors.Join(syncErrors...)
}

// SyncPackageSelfCreatedNodeOutboundPoliciesHot applies or removes all matching package-mandated outbound rules
// for a user's self-created managed node on a granted server.
func SyncPackageSelfCreatedNodeOutboundPoliciesHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, inboundTag string, packageID int64, policies []storage.PackageOutboundRule) error {
	tag := strings.TrimSpace(inboundTag)
	if rm == nil || serverID <= 0 || tag == "" || packageID <= 0 {
		return nil
	}
	prefix := packageSelfPolicyPrefixForNode(packageID, tag)
	legacyCNMark := packageSelfCNBlockMarktag(packageID, tag)
	var desiredRules []map[string]interface{}
	neededSet := make(map[string]bool)
	for ruleIdx, ruleItem := range policies {
		if !ruleItem.AppliesToServer(serverID) {
			continue
		}
		rulePrefix := fmt.Sprintf("%s%d:", prefix, ruleIdx)
		built, needed := buildPolicyRulesWithMarkPrefix(rulePrefix, []string{tag}, nil, "blocked", &ruleItem.Policy)
		desiredRules = append(desiredRules, built...)
		for _, n := range needed {
			neededSet[n] = true
		}
	}
	neededList := make([]string, 0, len(neededSet))
	for n := range neededSet {
		neededList = append(neededList, n)
	}
	sort.Strings(neededList)
	return replaceMarkedRulesBatchHot(
		ctx, rm, serverID,
		func(mt string) bool {
			scope, ok := selfPolicyMarkScope(mt)
			return mt == legacyCNMark || (ok && scope == prefix)
		},
		desiredRules, neededList,
	)
}
