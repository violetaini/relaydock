package handler

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	xrouter "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestOutboundAddressHelpersSupportFlatAndLegacyFormats(t *testing.T) {
	flatVLESS := map[string]any{
		"tag":      "flat-vless",
		"protocol": "vless",
		"settings": map[string]any{
			"address":    "landing.example.com",
			"port":       443,
			"id":         "11111111-2222-4333-8444-555555555555",
			"encryption": "none",
		},
	}
	legacyVLESS := map[string]any{
		"tag":      "legacy-vless",
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": "landing.example.com",
					"port":    443,
					"users": []any{
						map[string]any{"id": "11111111-2222-4333-8444-555555555555", "encryption": "none"},
					},
				},
			},
		},
	}
	addrSet := map[string]bool{"landing.example.com": true}

	for _, ob := range []map[string]any{flatVLESS, legacyVLESS} {
		if !outboundTargetsAddr(ob, addrSet, 443) {
			t.Fatalf("outboundTargetsAddr failed for %v", ob["tag"])
		}
		if addr, port := extractOutboundTarget(ob); addr != "landing.example.com" || port != 443 {
			t.Fatalf("extractOutboundTarget(%v) = (%q, %d)", ob["tag"], addr, port)
		}
		if addr, port := extractOutboundAddr(ob); addr != "landing.example.com" || port != 443 {
			t.Fatalf("extractOutboundAddr(%v) = (%q, %d)", ob["tag"], addr, port)
		}
	}
}

func TestFreedomFirewallBlockDetectionAndDualVersionOutboundBuild(t *testing.T) {
	freedomBlock := map[string]any{
		"tag":      "blocked",
		"protocol": "freedom",
		"settings": map[string]any{
			"firewall": []any{
				map[string]any{"action": "block", "reply": map[string]any{"type": "http"}},
			},
		},
	}
	if !isCatchAllFreedomBlockOutbound(freedomBlock) {
		t.Fatal("expected freedom catch-all firewall block outbound to be detected")
	}

	legacy, err := buildOutboundConfigForTargetVersion(freedomBlock, "26.11.9")
	if err != nil {
		t.Fatalf("legacy build for freedom block: %v", err)
	}
	if legacy.ProxySettings.Type != "xray.proxy.blackhole.Config" {
		t.Fatalf("legacy type = %q, want xray.proxy.blackhole.Config", legacy.ProxySettings.Type)
	}

	modern, err := buildOutboundConfigForTargetVersion(map[string]any{
		"tag":      "blocked",
		"protocol": "blackhole",
		"settings": map[string]any{},
	}, "26.12.22")
	if err != nil {
		t.Fatalf("modern build for blackhole: %v", err)
	}
	if modern.ProxySettings.Type != "xray.proxy.freedom.Config" {
		t.Fatalf("modern type = %q, want xray.proxy.freedom.Config", modern.ProxySettings.Type)
	}
	inst, err := modern.ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	fc, ok := inst.(*freedom.Config)
	if !ok || len(fc.Firewall) != 1 || fc.Firewall[0].Action != freedom.RuleAction_Block {
		t.Fatalf("unexpected modern freedom block config: %+v", inst)
	}

	// Verify legacy freedom proxyProtocol drops TCP finalmask and writes field 6.
	legacyPP, err := buildOutboundConfigForTargetVersion(map[string]any{
		"tag":      "nginx",
		"protocol": "freedom",
		"settings": map[string]any{"redirect": "127.0.0.1:8001", "proxyProtocol": 1},
	}, "26.3.27")
	if err != nil {
		t.Fatal(err)
	}
	if scInst, err := legacyPP.SenderSettings.GetInstance(); err == nil {
		if sc, ok := scInst.(*proxyman.SenderConfig); ok && sc.StreamSettings != nil {
			for _, m := range sc.StreamSettings.Tcpmasks {
				if m != nil && m.Type == "xray.transport.internet.finalmask.tcp.proxyprotocol.Config" {
					t.Fatal("legacy freedom proxyProtocol must strip proxy-protocol TcpMask")
				}
			}
		}
	}
	hasField6 := false
	raw := legacyPP.ProxySettings.Value
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			t.Fatal("invalid wire tag")
		}
		raw = raw[n:]
		if num == 6 && typ == protowire.VarintType {
			val, m := protowire.ConsumeVarint(raw)
			if m < 0 || val != 1 {
				t.Fatalf("field 6 = %d, want 1", val)
			}
			hasField6 = true
			raw = raw[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, raw)
		if m < 0 {
			t.Fatal("invalid wire value")
		}
		raw = raw[m:]
	}
	if !hasField6 {
		t.Fatal("missing field 6 on legacy freedom config")
	}
}

func TestControlPlaneRoutingAndSniffingDualVersionAdaptation(t *testing.T) {
	built, err := buildHotRoutingConfig(map[string]any{
		"domainStrategy": "AsIs",
		"rules": []any{
			map[string]any{
				"type":        "field",
				"domain":      []any{"full:example.com"},
				"ip":          []any{"10.0.0.0/8"},
				"outboundTag": "blocked",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	modernMsg, err := encodeRouterConfigTypedMessageForVersion(built, "26.12.22")
	if err != nil {
		t.Fatal(err)
	}
	var decoded xrouter.Config
	if err := proto.Unmarshal(modernMsg.Value, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Rule) != 1 || len(decoded.Rule[0].Domain) != 1 || len(decoded.Rule[0].Ip) != 1 {
		t.Fatalf("unexpected decoded rule: %+v", decoded.Rule)
	}
	if _, err := encodeRouterConfigTypedMessageForVersion(built, "26.3.27"); err != nil {
		t.Fatalf("custom legacy routing encode failed: %v", err)
	}

	geoCfg := &xrouter.Config{
		Rule: []*xrouter.RoutingRule{
			{
				TargetTag: &xrouter.RoutingRule_Tag{Tag: "blocked"},
				Ip: []*geodata.IPRule{
					{Value: &geodata.IPRule_Geoip{Geoip: &geodata.GeoIPRule{Code: "cn"}}},
				},
			},
		},
	}
	if _, err := encodeRouterConfigTypedMessageForVersion(geoCfg, "26.3.27"); !errors.Is(err, errLegacyRoutingRequiresRestart) {
		t.Fatalf("err = %v, want errLegacyRoutingRequiresRestart", err)
	}

	inCfg := &conf.InboundDetourConfig{}
	if err := json.Unmarshal([]byte(`{
		"tag": "in-1",
		"listen": "127.0.0.1",
		"port": 1080,
		"protocol": "socks",
		"sniffing": {"enabled": true, "destOverride": ["http", "tls"], "domainsExcluded": ["example.com"]}
	}`), inCfg); err != nil {
		t.Fatal(err)
	}
	rawIn, err := inCfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	adapted := adaptInboundConfigForTargetVersion(rawIn, "26.3.27")
	if string(adapted.ReceiverSettings.Value) == string(rawIn.ReceiverSettings.Value) {
		t.Fatal("expected SniffingConfig adaptation for v26.3.27")
	}
}
