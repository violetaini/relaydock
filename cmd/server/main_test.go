package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithSecurityHeadersDefaultsAndPreservation(t *testing.T) {
	wrapped := withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/custom" {
			w.Header().Set("X-Frame-Options", "DENY")
		}
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/login", nil))
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q want nosniff", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options=%q want SAMEORIGIN", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("Referrer-Policy=%q want same-origin", got)
	}

	custom := httptest.NewRecorder()
	wrapped.ServeHTTP(custom, httptest.NewRequest(http.MethodGet, "/custom", nil))
	if got := custom.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("handler-set X-Frame-Options=%q want DENY", got)
	}
}

func TestLongLivedRequestPaths(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "/api/admin/remote/xray/install-stream", want: true},
		{path: "/api/admin/remote/agent/upgrade-stream", want: true},
		{path: "/api/admin/update/apply-sse", want: true},
		{path: "/api/ws/dashboard", want: true},
		{path: "/api/public/probe-ws", want: true},
		{path: "/api/remote/ws", want: true},
		{path: "/api/speedtest/tester/ws", want: true},
		{path: "/api/admin/backup/download", want: false},
		{path: "/api/admin/backup/restore", want: false},
		{path: "/api/setup/restore-backup", want: false},
		{path: "/mcp", want: true},
		{path: "/api/login", want: false},
		{path: "/api/admin/remote-servers", want: false},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			if got := isLongLivedRequestPath(test.path); got != test.want {
				t.Fatalf("isLongLivedRequestPath(%q)=%v, want %v", test.path, got, test.want)
			}
		})
	}
}
