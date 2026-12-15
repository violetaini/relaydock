package storage

import "testing"

func TestValidateMonitoringPingTargetICMPRejectsURLs(t *testing.T) {
	for _, raw := range []string{
		"http://www.gstatic.com/generate_204",
		"https://www.google.com/generate_204",
		"https://1.1.1.1",
		"example.com/path",
		"http",
		"https",
	} {
		if _, _, _, _, err := ValidateMonitoringPingTarget("icmp", raw); err == nil {
			t.Fatalf("expected ICMP validation error for %q, got nil", raw)
		}
	}
	for _, raw := range []string{
		"http://1.1.1.1",
		"https://example.com:443",
		"http",
		"https",
	} {
		if _, _, _, _, err := ValidateMonitoringPingTarget("tcp", raw); err == nil {
			t.Fatalf("expected TCP validation error for %q, got nil", raw)
		}
	}

	typ, target, host, _, err := ValidateMonitoringPingTarget("icmp", "8.8.8.8:443")
	if err != nil {
		t.Fatalf("unexpected error stripping port on ICMP: %v", err)
	}
	if typ != "icmp" || target != "8.8.8.8" || host != "8.8.8.8" {
		t.Fatalf("unexpected ICMP result: typ=%q target=%q host=%q", typ, target, host)
	}
	typ, target, host, _, err = ValidateMonitoringPingTarget("icmp", "2001:4860:4860::8888")
	if err != nil || typ != "icmp" || target != "2001:4860:4860::8888" || host != "2001:4860:4860::8888" {
		t.Fatalf("expected IPv6 ICMP literal to succeed, got typ=%q target=%q host=%q err=%v", typ, target, host, err)
	}
}
