package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	stdhttp "net/http"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

// SetBillingUpdatedCallback wires cache invalidation whenever server billing changes.
func (h *XrayServerHandler) SetBillingUpdatedCallback(cb func()) {
	// Stored via package-level hook avoided; use field below if needed.
	billingUpdatedMu.Lock()
	billingUpdatedCallbacks[h] = cb
	billingUpdatedMu.Unlock()
}

var (
	billingUpdatedMu        sync.RWMutex
	billingUpdatedCallbacks = make(map[*XrayServerHandler]func())
)

func notifyBillingUpdated(h *XrayServerHandler) {
	billingUpdatedMu.RLock()
	cb := billingUpdatedCallbacks[h]
	billingUpdatedMu.RUnlock()
	if cb != nil {
		cb()
	}
}

// UpdateRemoteServerBilling saves Komari-compatible billing metadata for a managed server.
func (h *XrayServerHandler) UpdateRemoteServerBilling(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.Method != stdhttp.MethodPost && r.Method != stdhttp.MethodPatch && r.Method != stdhttp.MethodPut {
		w.Header().Set("Allow", "POST, PATCH, PUT")
		stdhttp.Error(w, "Method not allowed", stdhttp.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID           int64   `json:"id"`
		ServerID     int64   `json:"server_id"`
		Price        float64 `json:"price"`
		Currency     string  `json:"currency"`
		BillingCycle int     `json:"billing_cycle"`
		ExpiredAt    string  `json:"expired_at"`
		AutoRenewal  bool    `json:"auto_renewal"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		childWriteError(w, stdhttp.StatusBadRequest, "无效的请求参数")
		return
	}
	serverID := req.ServerID
	if serverID <= 0 {
		serverID = req.ID
	}
	if serverID <= 0 {
		childWriteError(w, stdhttp.StatusBadRequest, "缺少 server_id")
		return
	}
	ctx := r.Context()
	server, err := h.repo.GetRemoteServer(ctx, serverID)
	if err != nil || server == nil {
		childWriteError(w, stdhttp.StatusNotFound, "服务器不存在")
		return
	}
	if server.IsFederated {
		childWriteError(w, stdhttp.StatusBadRequest, "共享服务器不支持修改账单设置")
		return
	}
	saved, err := h.repo.UpdateRemoteServerBilling(ctx, serverID, storage.RemoteServerBilling{
		Price:        req.Price,
		Currency:     req.Currency,
		BillingCycle: req.BillingCycle,
		ExpiredAt:    req.ExpiredAt,
		AutoRenewal:  req.AutoRenewal,
	})
	if err != nil {
		if errors.Is(err, storage.ErrInvalidBilling) {
			childWriteError(w, stdhttp.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, storage.ErrRemoteServerNotFound) {
			childWriteError(w, stdhttp.StatusNotFound, "服务器不存在")
			return
		}
		childWriteError(w, stdhttp.StatusInternalServerError, fmt.Sprintf("保存账单设置失败: %s", err.Error()))
		return
	}
	notifyBillingUpdated(h)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":       true,
		"server_id":     serverID,
		"price":         saved.Price,
		"currency":      saved.Currency,
		"billing_cycle": saved.BillingCycle,
		"expired_at":    saved.ExpiredAt,
		"auto_renewal":  saved.AutoRenewal,
	})
}

// StartBillingAutoRenewer checks online servers with auto_renewal enabled and
// advances expired billing dates by their configured natural billing cycle.
func StartBillingAutoRenewer(ctx context.Context, repo *storage.TrafficRepository, wsHandler *RemoteWSHandler, onChanged func()) {
	if repo == nil {
		return
	}
	run := func() {
		renewed, err := repo.AutoRenewExpiredServers(ctx, time.Now(), func(server storage.RemoteServer) bool {
			return (wsHandler != nil && wsHandler.IsConnected(server.Token)) || server.Status == storage.RemoteServerStatusConnected
		})
		if err != nil {
			log.Printf("[BillingAutoRenew] scan failed: %v", err)
			return
		}
		if renewed > 0 {
			log.Printf("[BillingAutoRenew] renewed %d expired online server(s)", renewed)
			if onChanged != nil {
				onChanged()
			}
		}
	}
	run()
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// ExchangeRateHandler serves cached USD-relative exchange rates for the public
// probe asset calculator, falling back to safe built-in defaults when offline.
type ExchangeRateHandler struct {
	mu        sync.RWMutex
	rates     map[string]float64
	source    string
	updatedAt time.Time
	client    *stdhttp.Client
}

var defaultExchangeRates = map[string]float64{
	"USD": 1,
	"CNY": 7.25,
	"EUR": 0.92,
	"GBP": 0.79,
	"JPY": 152.0,
	"HKD": 7.78,
	"TWD": 32.3,
	"SGD": 1.34,
	"CAD": 1.40,
	"AUD": 1.54,
	"KRW": 1400.0,
	"RUB": 98.0,
	"CHF": 0.88,
	"INR": 84.5,
	"VND": 25400.0,
	"THB": 34.5,
}

func NewExchangeRateHandler() *ExchangeRateHandler {
	copied := make(map[string]float64, len(defaultExchangeRates))
	for k, v := range defaultExchangeRates {
		copied[k] = v
	}
	return &ExchangeRateHandler{
		rates:  copied,
		source: "fallback",
		client: &stdhttp.Client{Timeout: 5 * time.Second},
	}
}

func (h *ExchangeRateHandler) ServeHTTP(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if r.Method != stdhttp.MethodGet {
		stdhttp.Error(w, "method not allowed", stdhttp.StatusMethodNotAllowed)
		return
	}
	forceRefresh := strings.TrimSpace(r.URL.Query().Get("refresh")) == "1"
	now := time.Now().UTC()

	h.mu.RLock()
	cacheFresh := !forceRefresh && h.source == "live" && now.Sub(h.updatedAt) < 6*time.Hour
	retryCooldown := !forceRefresh && h.source == "fallback" && !h.updatedAt.IsZero() && now.Sub(h.updatedAt) < 10*time.Minute
	h.mu.RUnlock()

	if !cacheFresh && !retryCooldown {
		if fetched, err := h.fetchLiveRates(r.Context()); err == nil && len(fetched) > 0 {
			h.mu.Lock()
			h.rates = fetched
			h.source = "live"
			h.updatedAt = now
			h.mu.Unlock()
		} else {
			h.mu.Lock()
			if h.source == "" {
				h.source = "fallback"
			}
			h.updatedAt = now
			h.mu.Unlock()
		}
	}

	h.mu.RLock()
	snapshot := make(map[string]float64, len(h.rates))
	for k, v := range h.rates {
		snapshot[k] = v
	}
	source := h.source
	updatedAt := h.updatedAt
	h.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"base":       "USD",
		"source":     source,
		"updated_at": updatedAt.Format(time.RFC3339),
		"rates":      snapshot,
	})
}

func (h *ExchangeRateHandler) fetchLiveRates(ctx context.Context) (map[string]float64, error) {
	req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodGet, "https://open.er-api.com/v6/latest/USD", nil)
	if err != nil {
		return nil, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != stdhttp.StatusOK {
		return nil, fmt.Errorf("exchange rate API status %d", resp.StatusCode)
	}
	var payload struct {
		Result string             `json:"result"`
		Rates  map[string]float64 `json:"rates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Result != "success" || len(payload.Rates) == 0 {
		return nil, errors.New("unexpected exchange rate payload")
	}
	merged := make(map[string]float64, len(defaultExchangeRates))
	for code, fallback := range defaultExchangeRates {
		if v, ok := payload.Rates[code]; ok && v > 0 {
			merged[code] = v
		} else {
			merged[code] = fallback
		}
	}
	merged["USD"] = 1
	return merged, nil
}
