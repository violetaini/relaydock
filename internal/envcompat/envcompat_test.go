package envcompat

import "testing"

func TestGetPrefersRelaydock(t *testing.T) {
	t.Setenv("ARCWAY_WEB_ROOT", "/legacy")
	t.Setenv("RELAYDOCK_WEB_ROOT", "/new")
	if got := Get("WEB_ROOT"); got != "/new" {
		t.Fatalf("Get = %q, want /new", got)
	}
}

func TestGetFallsBackToLegacy(t *testing.T) {
	t.Setenv("ARCWAY_WEB_ROOT", "/legacy")
	if got := Get("WEB_ROOT"); got != "/legacy" {
		t.Fatalf("Get = %q, want /legacy", got)
	}
	if _, ok := Lookup("WEB_ROOT"); !ok {
		t.Fatal("Lookup should report legacy value")
	}
}

func TestGetEmpty(t *testing.T) {
	if got := Get("DEFINITELY_UNSET_SUFFIX"); got != "" {
		t.Fatalf("Get = %q, want empty", got)
	}
	if _, ok := Lookup("DEFINITELY_UNSET_SUFFIX"); ok {
		t.Fatal("Lookup should not report unset value")
	}
}
