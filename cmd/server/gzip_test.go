package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWithGzipCompressesJSONAndJS(t *testing.T) {
	payload := strings.Repeat(`{"node":"tokyo-01","status":"online","traffic":123456},`, 40)
	h := withGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, payload)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/admin/nodes", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", got)
	}
	if rec.Body.Len() >= len(payload)/2 {
		t.Fatalf("expected compressed body < %d bytes, got %d", len(payload)/2, rec.Body.Len())
	}

	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gr.Close()
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	if string(decoded) != payload {
		t.Fatalf("decoded mismatch: got %d bytes, want %d", len(decoded), len(payload))
	}
}

func TestWithGzipSkipsSSEAndWebSocketAndSecureChannel(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		header map[string]string
		ct     string
	}{
		{
			name:   "sse response content-type",
			path:   "/api/admin/events",
			header: map[string]string{"Accept-Encoding": "gzip"},
			ct:     "text/event-stream",
		},
		{
			name:   "websocket upgrade",
			path:   "/api/admin/live",
			header: map[string]string{"Accept-Encoding": "gzip", "Upgrade": "websocket", "Connection": "Upgrade"},
			ct:     "application/json",
		},
		{
			name:   "secure channel encrypted",
			path:   "/api/admin/nodes",
			header: map[string]string{"Accept-Encoding": "gzip", "X-Secure-Channel": "1"},
			ct:     "application/json",
		},
		{
			name:   "binary octet-stream",
			path:   "/api/admin/backup/download",
			header: map[string]string{"Accept-Encoding": "gzip"},
			ct:     "application/octet-stream",
		},
		{
			name:   "q=0 rejects gzip",
			path:   "/api/admin/nodes",
			header: map[string]string{"Accept-Encoding": "gzip;q=0"},
			ct:     "application/json",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Repeat("hello world ", 100)
			h := withGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.ct)
				_, _ = io.WriteString(w, body)
			}))
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if got := rec.Header().Get("Content-Encoding"); got != "" {
				t.Fatalf("expected no Content-Encoding, got %q", got)
			}
			if rec.Body.String() != body {
				t.Fatalf("body mismatch")
			}
		})
	}
}

func TestWithGzipPreservesEmptyStatusOnlyResponse(t *testing.T) {
	h := withGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	req := httptest.NewRequest(http.MethodGet, "/missing", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("unexpected Content-Encoding %q", rec.Header().Get("Content-Encoding"))
	}
}
