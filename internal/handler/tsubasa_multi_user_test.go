package handler

import (
	"testing"

	"github.com/violetaini/relaydock/internal/proxyparser"
	"github.com/violetaini/relaydock/internal/proxyparser/substore"
	"github.com/violetaini/relaydock/internal/storage"
)

func TestTsubasaMultiUserAndURIRoundTrip(t *testing.T) {
	if !supportsPerUserInboundCredential("tsubasa") {
		t.Fatal("expected tsubasa to support per-user inbound credentials")
	}
	if got, err := inboundClientListKey("tsubasa", nil); err != nil || got != "users" {
		t.Fatalf("inboundClientListKey(tsubasa) = %q, %v; want users", got, err)
	}
	if got := inboundCredentialPrimaryKey("tsubasa"); got != "password" {
		t.Fatalf("inboundCredentialPrimaryKey(tsubasa) = %q, want password", got)
	}

	cred, rawJSON, err := generateCredential("tsubasa", storage.User{Username: "alice"}, "", "")
	if err != nil {
		t.Fatalf("generateCredential(tsubasa): %v", err)
	}
	if rawJSON == "" {
		t.Fatal("expected non-empty credential JSON")
	}
	pw, _ := cred["password"].(string)
	if len(pw) < 16 {
		t.Fatalf("expected strong generated tsubasa password, got %q", pw)
	}

	proxy := map[string]interface{}{
		"name":   "JP Tsubasa",
		"type":   "tsubasa",
		"server": "1.2.3.4",
		"port":   40000,
		"look":   "quic",
		"sni":    "cloudflare.com",
		"udp":    true,
	}
	storage.SetManagedMarker(proxy)
	if !applyCredToProxy(proxy, "tsubasa", cred) {
		t.Fatal("applyCredToProxy(tsubasa) returned false")
	}
	if proxy["password"] != pw {
		t.Fatalf("proxy password = %v, want %q", proxy["password"], pw)
	}

	producer := substore.NewURIProducer()
	uri, err := producer.ProduceOne(substore.Proxy(proxy))
	if err != nil {
		t.Fatalf("ProduceOne(tsubasa): %v", err)
	}
	parsed, err := proxyparser.Parse(uri)
	if err != nil {
		t.Fatalf("Parse(%q): %v", uri, err)
	}
	if parsed["type"] != "tsubasa" || parsed["password"] != pw || parsed["look"] != "quic" || parsed["sni"] != "cloudflare.com" {
		t.Fatalf("round-trip parsed tsubasa mismatch: %+v (uri=%q)", parsed, uri)
	}
}
