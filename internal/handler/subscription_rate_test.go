package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSubscriptionDownloadsShareShortLinkLimit(t *testing.T) {
	limiter := &SubscriptionRateLimiter{ips: make(map[string]*subRateRecord), enabled: true, limit: 1, window: time.Minute}
	r := httptest.NewRequest(http.MethodGet, "/api/user/package-subscribe", nil)
	r.RemoteAddr = "192.0.2.10:12345"
	if !limiter.Allow(GetClientIP(r)) {
		t.Fatal("first short link request was rejected")
	}
	rec := httptest.NewRecorder()
	limiter.LimitDownloads(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("download handler was called after the short link used the quota")
	})).ServeHTTP(rec, r)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("got HTTP %d, want 429", rec.Code)
	}
}
