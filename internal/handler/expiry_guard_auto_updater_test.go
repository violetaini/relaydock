package handler

import (
	"strings"
	"testing"
)

func TestParseChecksumForAsset(t *testing.T) {
	raw := `
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  arcway-expiry-guard-linux-amd64
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb *./arcway-expiry-guard-linux-arm64
cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  relaydock-linux-amd64
`
	sum, ok := parseChecksumForAsset(strings.NewReader(raw), "arcway-expiry-guard-linux-amd64")
	if !ok || sum != strings.Repeat("a", 64) {
		t.Fatalf("amd64 mismatch: ok=%v sum=%s", ok, sum)
	}
	sum, ok = parseChecksumForAsset(strings.NewReader(raw), "arcway-expiry-guard-linux-arm64")
	if !ok || sum != strings.Repeat("b", 64) {
		t.Fatalf("arm64 mismatch: ok=%v sum=%s", ok, sum)
	}
	if _, ok := parseChecksumForAsset(strings.NewReader(raw), "missing"); ok {
		t.Fatalf("expected missing asset not found")
	}
}

func TestShouldAutoUpgradeGuard(t *testing.T) {
	if shouldAutoUpgradeGuard("0.6.233", "0.6.234", false) {
		t.Fatalf("must not trigger when self_upgrade_v1 is false")
	}
	if !shouldAutoUpgradeGuard("0.6.233", "0.6.234", true) {
		t.Fatalf("expected upgrade from 0.6.233 to 0.6.234")
	}
	if shouldAutoUpgradeGuard("0.6.234", "0.6.234", true) {
		t.Fatalf("must not upgrade when already current")
	}
	if shouldAutoUpgradeGuard("0.6.235", "0.6.234", true) {
		t.Fatalf("must not downgrade guard")
	}
}
