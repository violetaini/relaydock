package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/violetaini/relaydock/internal/storage"
)

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("offline")
}

func TestUpdateRemoteServerBillingHandlerAndProbeExposure(t *testing.T) {
	repo, err := storage.NewTrafficRepository(t.TempDir() + "/handler_billing.db")
	if err != nil {
		t.Fatalf("new repo: %v", err)
	}
	defer repo.Close()

	ctx := context.Background()
	hiddenSrv := &storage.RemoteServer{Name: "Hidden", Token: "tok-h", Status: storage.RemoteServerStatusConnected}
	paidSrv := &storage.RemoteServer{Name: "Paid", Token: "tok-p", Status: storage.RemoteServerStatusConnected}
	freeSrv := &storage.RemoteServer{Name: "Free", Token: "tok-f", Status: storage.RemoteServerStatusConnected}
	for _, s := range []*storage.RemoteServer{hiddenSrv, paidSrv, freeSrv} {
		if err := repo.CreateRemoteServer(ctx, s); err != nil {
			t.Fatalf("create %s: %v", s.Name, err)
		}
	}

	if err := repo.SetSystemSetting(ctx, probeDisguiseEnabledKey, "1"); err != nil {
		t.Fatalf("enable probe: %v", err)
	}
	if err := repo.SetSystemSetting(ctx, probeDisguiseShowNameKey, "1"); err != nil {
		t.Fatalf("enable probe show name: %v", err)
	}

	xh := &XrayServerHandler{repo: repo}
	invalidated := 0
	xh.SetBillingUpdatedCallback(func() { invalidated++ })

	// Save paid billing.
	body, _ := json.Marshal(map[string]any{
		"server_id":     paidSrv.ID,
		"price":         29,
		"currency":      "$",
		"billing_cycle": 365,
		"expired_at":    "2027-11-29",
		"auto_renewal":  true,
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/billing", bytes.NewReader(body))
	xh.UpdateRemoteServerBilling(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if invalidated != 1 {
		t.Fatalf("expected cache invalidation callback once, got %d", invalidated)
	}

	// Save free billing (-1).
	body, _ = json.Marshal(map[string]any{
		"server_id":     freeSrv.ID,
		"price":         -1,
		"currency":      "¥",
		"billing_cycle": 0,
		"expired_at":    "2099-12-31",
		"auto_renewal":  false,
	})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/billing", bytes.NewReader(body))
	xh.UpdateRemoteServerBilling(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for free billing, got %d: %s", rec.Code, rec.Body.String())
	}

	// Reject invalid negative price.
	body, _ = json.Marshal(map[string]any{"server_id": hiddenSrv.ID, "price": -2})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/billing", bytes.NewReader(body))
	xh.UpdateRemoteServerBilling(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid price, got %d", rec.Code)
	}

	// Verify public probe payload exposes paid & free and omits price for hidden (0).
	ph := NewProbePublicHandler(repo, nil)
	payload, err := ph.buildPayloadUncached(ctx)
	if err != nil {
		t.Fatalf("build payload: %v", err)
	}
	rawServers, ok := payload["servers"].([]probeServer)
	if !ok {
		t.Fatalf("expected []probeServer, got %T", payload["servers"])
	}
	byName := make(map[string]probeServer, len(rawServers))
	for _, s := range rawServers {
		byName[s.Name] = s
	}
	if got := byName["Hidden"]; got.Price != nil || got.Currency != "" {
		t.Fatalf("expected hidden server price/currency omitted, got %+v", got)
	}
	if got := byName["Paid"]; got.Price == nil || *got.Price != 29 || got.Currency != "$" || got.BillingCycle != 365 || got.ExpiredAt != "2027-11-29" || !got.AutoRenewal {
		t.Fatalf("unexpected paid server probe billing: %+v", got)
	}
	if got := byName["Free"]; got.Price == nil || *got.Price != -1 || got.ExpiredAt != "2099-12-31" {
		t.Fatalf("unexpected free server probe billing: %+v", got)
	}
}

func TestExchangeRateHandlerFallback(t *testing.T) {
	h := NewExchangeRateHandler()
	h.client = &http.Client{Transport: failingRoundTripper{}}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/public/exchange-rates", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var resp struct {
		Base   string             `json:"base"`
		Source string             `json:"source"`
		Rates  map[string]float64 `json:"rates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Base != "USD" || resp.Source != "fallback" {
		t.Fatalf("unexpected response metadata: %+v", resp)
	}
	if resp.Rates["CNY"] <= 0 || resp.Rates["USD"] != 1 {
		t.Fatalf("unexpected fallback rates: %+v", resp.Rates)
	}
}
