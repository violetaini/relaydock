package handler

import (
	"context"
	"encoding/json"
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
)

func nodePolicyPrefix(inboundTag string) string {
	return nodePolicyMarkPrefix + strings.TrimSpace(inboundTag) + ":"
}

func packageCNBlockMarktag(packageID int64) string {
	return fmt.Sprintf("%s%d", packageCNBlockMarkPrefix, packageID)
}

func packageSelfCNBlockMarktag(packageID int64, inboundTag string) string {
	return fmt.Sprintf("%s%d:%s", packageSelfCNBlockPrefix, packageID, strings.TrimSpace(inboundTag))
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
		if protocol == "blackhole" {
			if tag == "blocked" || tag == "block" {
				blockTag = tag
			} else if blockTag == "" && tag != "" {
				blockTag = tag
			}
		}
	}
	if blockTag == "" {
		blockTag = "blocked"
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
			// warp / warp-v4 / warp-v6 must already exist on server if enabled
			continue
		}
		payload, _ := json.Marshal(map[string]interface{}{
			"action":   "add",
			"outbound": outboundObj,
		})
		if _, err := rm.forwardToRemoteServer(suppressDatabaseInboundPostWrite(ctx), serverID, http.MethodPost, "/api/child/outbounds", payload); err != nil {
			return blockTag, fmt.Errorf("ensure outbound %s: %w", targetTag, err)
		}
		existing[targetTag] = true
	}
	return blockTag, nil
}

func buildNodePolicyRules(inboundTag, blockTag string, policy *storage.OutboundPolicy) ([]map[string]interface{}, []string) {
	if policy == nil || strings.TrimSpace(inboundTag) == "" {
		return nil, nil
	}
	tag := strings.TrimSpace(inboundTag)
	prefix := nodePolicyPrefix(tag)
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
			"inboundTag":  []string{tag},
			"outboundTag": resolvedOutbound,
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
	if policy.GoogleIPv4 {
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

// SyncNodeOutboundPolicyHot synchronizes the Xray routing rules for a single node's inboundTag.
func SyncNodeOutboundPolicyHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, inboundTag string, policy *storage.OutboundPolicy) error {
	if rm == nil || serverID <= 0 || strings.TrimSpace(inboundTag) == "" {
		return nil
	}
	prefix := nodePolicyPrefix(inboundTag)

	// Detect needed outbounds first so we know blockTag
	_, needed := buildNodePolicyRules(inboundTag, "blocked", policy)
	blockTag := "blocked"
	if len(needed) > 0 {
		var err error
		blockTag, err = ensureRequiredOutboundsHot(ctx, rm, serverID, needed)
		if err != nil {
			return err
		}
	}
	desiredRules, _ := buildNodePolicyRules(inboundTag, blockTag, policy)

	routing, err := fetchRoutedRoutingSnapshot(ctx, rm, serverID)
	if err != nil {
		if len(desiredRules) == 0 {
			return nil
		}
		return err
	}
	rawRules, _ := routing["rules"].([]interface{})
	kept := make([]interface{}, 0, len(rawRules))
	changed := len(desiredRules) > 0
	for _, item := range rawRules {
		m, _ := item.(map[string]interface{})
		if m != nil {
			if mt, _ := m["marktag"].(string); strings.HasPrefix(mt, prefix) {
				changed = true
				continue
			}
		}
		kept = append(kept, item)
	}
	if !changed {
		return nil
	}

	nextRules := make([]interface{}, 0, len(desiredRules)+len(kept))
	for _, r := range desiredRules {
		nextRules = append(nextRules, r)
	}
	nextRules = append(nextRules, kept...)
	routing["rules"] = nextRules
	return setRoutedRoutingHot(ctx, rm, serverID, routing)
}

// CleanupNodeRoutingPoliciesHot removes all node-policy and package self-created CN block rules for inboundTag on serverID.
func CleanupNodeRoutingPoliciesHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, inboundTag string) error {
	if rm == nil || serverID <= 0 || strings.TrimSpace(inboundTag) == "" {
		return nil
	}
	tag := strings.TrimSpace(inboundTag)
	nodePrefix := nodePolicyPrefix(tag)
	selfSuffix := ":" + tag
	routing, err := fetchRoutedRoutingSnapshot(ctx, rm, serverID)
	if err != nil {
		return err
	}
	rawRules, _ := routing["rules"].([]interface{})
	kept := make([]interface{}, 0, len(rawRules))
	changed := false
	for _, item := range rawRules {
		m, _ := item.(map[string]interface{})
		if m != nil {
			if mt, _ := m["marktag"].(string); strings.HasPrefix(mt, nodePrefix) || (strings.HasPrefix(mt, packageSelfCNBlockPrefix) && strings.HasSuffix(mt, selfSuffix)) {
				changed = true
				continue
			}
		}
		kept = append(kept, item)
	}
	if !changed {
		return nil
	}
	routing["rules"] = kept
	return setRoutedRoutingHot(ctx, rm, serverID, routing)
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

// SyncPackageCNBlockHot synchronizes package-scoped CN IP block rules on both
// bound panel nodes (strictly scoped to package users via Xray user[] + inboundTag[])
// and self-created user nodes provisioned from this package's server grants.
func SyncPackageCNBlockHot(ctx context.Context, rm *RemoteManageHandler, repo *storage.TrafficRepository, pkg *storage.Package) error {
	if rm == nil || repo == nil || pkg == nil || pkg.ID <= 0 {
		return nil
	}

	allServers, err := repo.ListRemoteServers(ctx)
	if err != nil {
		return err
	}
	serverByName := make(map[string]int64, len(allServers))
	for _, s := range allServers {
		if s.Status == "online" || s.Status == "connected" {
			serverByName[s.Name] = s.ID
		}
	}

	// 1. Collect active usernames on this package
	usernames, err := repo.ListActiveUsernamesByPackageID(ctx, pkg.ID)
	if err != nil {
		return err
	}

	// 2. Group package bound nodes by serverID -> inboundTags
	serverInboundTags := make(map[int64][]string)
	seenTag := make(map[string]bool)
	for _, nodeID := range pkg.Nodes {
		node, nerr := repo.GetNodeByID(ctx, nodeID)
		if nerr != nil || node.InboundTag == "" || node.OriginalServer == "" || node.NodeType == "routed" {
			continue
		}
		sid := serverByName[node.OriginalServer]
		if sid <= 0 {
			continue
		}
		key := fmt.Sprintf("%d|%s", sid, node.InboundTag)
		if seenTag[key] {
			continue
		}
		seenTag[key] = true
		serverInboundTags[sid] = append(serverInboundTags[sid], node.InboundTag)
	}

	// 3. For each enabled server, compute user emails for those inboundTags and update pkg-cn-block:<pkgID>
	pkgMark := packageCNBlockMarktag(pkg.ID)
	for _, srv := range allServers {
		if srv.Status != "online" && srv.Status != "connected" {
			continue
		}
		tags := serverInboundTags[srv.ID]
		var emails []string
		if pkg.BlockCNIP && len(tags) > 0 && len(usernames) > 0 {
			emailSet := make(map[string]bool)
			for _, u := range usernames {
				for _, tag := range tags {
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
			}
			sort.Strings(emails)
		}

		if err := syncServerPackageCNBlockRule(ctx, rm, srv.ID, pkgMark, tags, emails, pkg.BlockCNIP && len(tags) > 0 && len(emails) > 0); err != nil {
			log.Printf("[PackageCNBlock] sync pkg=%d server=%s failed: %v", pkg.ID, srv.Name, err)
		}
	}

	// 4. Sync user self-created nodes from package server grants
	selfNodes, err := repo.ListUserCreatedNodesByPackageID(ctx, pkg.ID)
	if err != nil {
		return err
	}
	for _, item := range selfNodes {
		if err := SyncPackageSelfCreatedNodeCNBlockHot(ctx, rm, item.ServerID, item.InboundTag, pkg.ID, pkg.BlockCNIP); err != nil {
			log.Printf("[PackageCNBlock] sync self-created node pkg=%d server=%d tag=%s failed: %v", pkg.ID, item.ServerID, item.InboundTag, err)
		}
	}
	return nil
}

func syncServerPackageCNBlockRule(ctx context.Context, rm *RemoteManageHandler, serverID int64, marktag string, inboundTags, userEmails []string, enable bool) error {
	blockTag := "blocked"
	if enable {
		var err error
		blockTag, err = ensureRequiredOutboundsHot(ctx, rm, serverID, []string{"blocked"})
		if err != nil {
			return err
		}
	}

	routing, err := fetchRoutedRoutingSnapshot(ctx, rm, serverID)
	if err != nil {
		if !enable {
			return nil
		}
		return err
	}
	rawRules, _ := routing["rules"].([]interface{})
	kept := make([]interface{}, 0, len(rawRules))
	removed := false
	for _, item := range rawRules {
		m, _ := item.(map[string]interface{})
		if m != nil {
			if mt, _ := m["marktag"].(string); mt == marktag {
				removed = true
				continue
			}
		}
		kept = append(kept, item)
	}
	if !enable && !removed {
		return nil
	}

	if enable {
		rule := map[string]interface{}{
			"type":        "field",
			"marktag":     marktag,
			"inboundTag":  inboundTags,
			"user":        userEmails,
			"ip":          []string{"geoip:cn"},
			"outboundTag": blockTag,
		}
		next := make([]interface{}, 0, len(kept)+1)
		next = append(next, rule)
		next = append(next, kept...)
		routing["rules"] = next
	} else {
		routing["rules"] = kept
	}
	return setRoutedRoutingHot(ctx, rm, serverID, routing)
}

// SyncPackageSelfCreatedNodeCNBlockHot applies or removes the package-mandated CN IP block
// for a user's self-created managed node on a granted server.
func SyncPackageSelfCreatedNodeCNBlockHot(ctx context.Context, rm *RemoteManageHandler, serverID int64, inboundTag string, packageID int64, enable bool) error {
	if rm == nil || serverID <= 0 || strings.TrimSpace(inboundTag) == "" || packageID <= 0 {
		return nil
	}
	marktag := packageSelfCNBlockMarktag(packageID, inboundTag)
	blockTag := "blocked"
	if enable {
		var err error
		blockTag, err = ensureRequiredOutboundsHot(ctx, rm, serverID, []string{"blocked"})
		if err != nil {
			return err
		}
	}
	routing, err := fetchRoutedRoutingSnapshot(ctx, rm, serverID)
	if err != nil {
		if !enable {
			return nil
		}
		return err
	}
	rawRules, _ := routing["rules"].([]interface{})
	kept := make([]interface{}, 0, len(rawRules))
	removed := false
	for _, item := range rawRules {
		m, _ := item.(map[string]interface{})
		if m != nil {
			if mt, _ := m["marktag"].(string); mt == marktag {
				removed = true
				continue
			}
		}
		kept = append(kept, item)
	}
	if !enable && !removed {
		return nil
	}
	if enable {
		rule := map[string]interface{}{
			"type":        "field",
			"marktag":     marktag,
			"inboundTag":  []string{strings.TrimSpace(inboundTag)},
			"ip":          []string{"geoip:cn"},
			"outboundTag": blockTag,
		}
		next := make([]interface{}, 0, len(kept)+1)
		next = append(next, rule)
		next = append(next, kept...)
		routing["rules"] = next
	} else {
		routing["rules"] = kept
	}
	return setRoutedRoutingHot(ctx, rm, serverID, routing)
}
