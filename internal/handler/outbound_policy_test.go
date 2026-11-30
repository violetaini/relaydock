package handler

import (
	"context"
	"math"
	"testing"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestOutboundPolicyBlocksPrecedeCatchAllAndKeepAPIFirst(t *testing.T) {
	rules := []interface{}{
		map[string]interface{}{"marktag": "pkg-policy:1:0:force-ipv4", "outboundTag": "IPv4"},
		map[string]interface{}{"marktag": "api-route", "outboundTag": "api"},
		map[string]interface{}{"marktag": "node-policy:in-hk:block-cn", "outboundTag": "blocked"},
		map[string]interface{}{"marktag": "server-block", "outboundTag": "blocked", "ip": []string{"geoip:cn"}},
		map[string]interface{}{"marktag": "custom", "outboundTag": "direct"},
	}
	prioritizeOutboundBlocks(rules, "blocked")
	want := []string{"api-route", "node-policy:in-hk:block-cn", "server-block", "pkg-policy:1:0:force-ipv4", "custom"}
	for i, mark := range want {
		if got := rules[i].(map[string]interface{})["marktag"]; got != mark {
			t.Fatalf("rule %d = %s, want %s", i, got, mark)
		}
	}
}

func TestOutboundPolicyMarkScopeDoesNotMatchNeighborInbound(t *testing.T) {
	if matchesNodePolicyMark("node-policy:a:b:block-cn", nodePolicyPrefix("a")) {
		t.Fatal("node policy matched a different inbound")
	}
	if scope, ok := selfPolicyMarkScope("pkg-self-policy:12:a:b:0:block-cn"); !ok || scope != packageSelfPolicyPrefixForNode(12, "a:b") {
		t.Fatalf("incorrect package self-node scope %q", scope)
	}
}

func TestPositiveFractionalLimitsNeverBecomeUnlimited(t *testing.T) {
	if got := limiterSpeedBytes(0.000001); got != 1 {
		t.Fatalf("positive speed produced %d bytes/sec", got)
	}
	if got := quotaGBToBytes(1e-12); got != 1 || !trafficLimitExceeded(1, got) {
		t.Fatalf("positive quota produced %d bytes", got)
	}
	if _, err := forwardingSpeedBytes(math.MaxFloat64); err == nil {
		t.Fatal("unrepresentable speed was accepted")
	}
}

func TestBuildNodePolicyRules(t *testing.T) {
	policy := &storage.OutboundPolicy{
		GoogleIPv4:    true,
		BlockCNIP:     true,
		ForceIPv4:     true,
		OpenAIIPv4:    true,
		StreamingWarp: true,
		BlockAds:      true,
		BlockBT:       true,
		CustomRules: []storage.OutboundCustomRule{
			{
				Type:        "domain",
				Values:      []string{"example.com", "geosite:apple"},
				OutboundTag: "IPv4",
			},
		},
	}

	rules, needed := buildNodePolicyRules("in-hk-1", "blocked", policy)
	if len(rules) != 8 {
		t.Fatalf("expected 8 rules, got %d", len(rules))
	}
	if rules[0]["marktag"] != "node-policy:in-hk-1:block-cn" {
		t.Fatalf("expected block-cn rule first, got %v", rules[0]["marktag"])
	}
	if rules[len(rules)-1]["marktag"] != "node-policy:in-hk-1:force-ipv4" {
		t.Fatalf("expected force-ipv4 rule last, got %v", rules[len(rules)-1]["marktag"])
	}
	if len(needed) != 3 { // IPv4, blocked, warp
		t.Fatalf("expected 3 needed outbounds, got %v", needed)
	}
}

func TestOutboundPolicyAndPackageBlockCNIPPersistence(t *testing.T) {
	repo, err := storage.NewTrafficRepository(":memory:")
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	defer repo.Close()
	ctx := context.Background()

	node, err := repo.CreateNode(ctx, storage.Node{
		Username:       "admin",
		RawURL:         "vless://11111111-1111-1111-1111-111111111111@example.com:443#hk",
		NodeName:       "hk-policy-test",
		Protocol:       "vless",
		Enabled:        true,
		OriginalServer: "hk-1",
		InboundTag:     "in-hk-1",
		OutboundPolicy: &storage.OutboundPolicy{
			GoogleIPv4: true,
			BlockCNIP:  true,
			CustomRules: []storage.OutboundCustomRule{
				{Type: "ip", Values: []string{"1.1.1.1/32"}, OutboundTag: "warp"},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if node.OutboundPolicy == nil || !node.OutboundPolicy.GoogleIPv4 || !node.OutboundPolicy.BlockCNIP {
		t.Fatalf("expected OutboundPolicy persisted, got %+v", node.OutboundPolicy)
	}
	if len(node.OutboundPolicy.CustomRules) != 1 || node.OutboundPolicy.CustomRules[0].OutboundTag != "warp" {
		t.Fatalf("expected CustomRules persisted, got %+v", node.OutboundPolicy.CustomRules)
	}

	pkgID, err := repo.CreatePackage(ctx, storage.Package{
		Name:        "pkg-cn-block-test",
		CycleDays:   30,
		TrafficMode: "oneway",
		BlockCNIP:   true,
		OutboundPolicy: &storage.OutboundPolicy{
			BlockCNIP:  true,
			GoogleWarp: true,
			CustomRules: []storage.OutboundCustomRule{
				{Type: "domain", Values: []string{"geosite:openai"}, OutboundTag: "warp"},
			},
		},
		OutboundScopeMode: "selected",
		OutboundNodeIDs:   []int64{10, 20},
		OutboundServerIDs: []int64{3},
		OutboundPolicies: []storage.PackageOutboundRule{
			{
				ID:        "rule-cn",
				Policy:    storage.OutboundPolicy{BlockCNIP: true},
				ScopeMode: "selected",
				NodeIDs:   []int64{10},
				ServerIDs: []int64{3},
			},
			{
				ID:        "rule-bt",
				Policy:    storage.OutboundPolicy{BlockBT: true},
				ScopeMode: "selected",
				NodeIDs:   []int64{20},
				ServerIDs: []int64{4},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreatePackage: %v", err)
	}
	pkg, err := repo.GetPackage(ctx, pkgID)
	if err != nil {
		t.Fatalf("GetPackage: %v", err)
	}
	if !pkg.BlockCNIP || pkg.OutboundPolicy == nil || !pkg.OutboundPolicy.GoogleWarp {
		t.Fatalf("expected package OutboundPolicy with GoogleWarp & BlockCNIP, got %+v", pkg.OutboundPolicy)
	}
	if len(pkg.OutboundPolicies) != 2 || !pkg.OutboundPolicies[0].AppliesToNode(10) || pkg.OutboundPolicies[0].AppliesToNode(20) || !pkg.OutboundPolicies[1].AppliesToNode(20) || !pkg.OutboundPolicies[1].AppliesToServer(4) {
		t.Fatalf("expected 2 scoped OutboundPolicies, got %+v", pkg.OutboundPolicies)
	}
	if pkg.OutboundScopeMode != "selected" || !pkg.OutboundAppliesToNode(10) || pkg.OutboundAppliesToNode(99) || !pkg.OutboundAppliesToServer(3) || pkg.OutboundAppliesToServer(4) {
		t.Fatalf("unexpected package outbound scope behavior: mode=%s nodes=%v servers=%v", pkg.OutboundScopeMode, pkg.OutboundNodeIDs, pkg.OutboundServerIDs)
	}

	pkg.BlockCNIP = false
	pkg.OutboundPolicy.BlockCNIP = false
	pkg.OutboundPolicies[0].Policy.BlockCNIP = false
	if err := repo.UpdatePackage(ctx, *pkg); err != nil {
		t.Fatalf("UpdatePackage: %v", err)
	}
	updatedPkg, err := repo.GetPackage(ctx, pkgID)
	if err != nil {
		t.Fatalf("GetPackage after update: %v", err)
	}
	if updatedPkg.BlockCNIP {
		t.Fatalf("expected package BlockCNIP=false after update, got true")
	}
}
