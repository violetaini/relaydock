package storage

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestValidateAndNormalizeBilling(t *testing.T) {
	t.Run("paid with RFC3339 date truncates cleanly", func(t *testing.T) {
		got, err := ValidateAndNormalizeBilling(RemoteServerBilling{
			Price:        29.996,
			Currency:     " ",
			BillingCycle: 365,
			ExpiredAt:    "2027-11-29T00:00:00Z",
			AutoRenewal:  true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Price != 30 {
			t.Fatalf("expected rounded price 30, got %v", got.Price)
		}
		if got.Currency != "$" {
			t.Fatalf("expected default currency '$', got %q", got.Currency)
		}
		if got.ExpiredAt != "2027-11-29" {
			t.Fatalf("expected pure calendar date '2027-11-29', got %q", got.ExpiredAt)
		}
		if !got.AutoRenewal {
			t.Fatal("expected AutoRenewal true")
		}
	})

	t.Run("free (-1) and hidden (0) allowed", func(t *testing.T) {
		for _, price := range []float64{-1, 0} {
			got, err := ValidateAndNormalizeBilling(RemoteServerBilling{Price: price, Currency: "¥"})
			if err != nil {
				t.Fatalf("price %v unexpected error: %v", price, err)
			}
			if got.Price != price {
				t.Fatalf("expected price %v, got %v", price, got.Price)
			}
		}
	})

	t.Run("invalid negative price rejected", func(t *testing.T) {
		_, err := ValidateAndNormalizeBilling(RemoteServerBilling{Price: -5})
		if !errors.Is(err, ErrInvalidBilling) {
			t.Fatalf("expected ErrInvalidBilling, got %v", err)
		}
	})

	t.Run("invalid cycle rejected", func(t *testing.T) {
		_, err := ValidateAndNormalizeBilling(RemoteServerBilling{Price: 10, BillingCycle: -1})
		if !errors.Is(err, ErrInvalidBilling) {
			t.Fatalf("expected ErrInvalidBilling, got %v", err)
		}
	})

	t.Run("invalid date rejected", func(t *testing.T) {
		_, err := ValidateAndNormalizeBilling(RemoteServerBilling{Price: 10, ExpiredAt: "2027-13-40"})
		if !errors.Is(err, ErrInvalidBilling) {
			t.Fatalf("expected ErrInvalidBilling, got %v", err)
		}
	})
}

func TestAdvanceBillingExpiry(t *testing.T) {
	today := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name      string
		expiredAt string
		cycle     int
		wantDate  string
		wantOK    bool
	}{
		{"monthly expired advances by calendar month", "2026-11-25", 30, "2026-12-25", true},
		{"yearly expired advances by calendar year", "2025-12-29", 365, "2026-12-29", true},
		{"custom cycle advances by exact days", "2026-12-10", 45, "2027-01-24", true},
		{"multi-cycle catch-up", "2026-10-01", 30, "2027-01-01", true},
		{"not expired unchanged", "2027-01-10", 30, "2027-01-10", false},
		{"long-term untouched", "2099-12-31", 365, "2099-12-31", false},
		{"zero cycle untouched", "2025-01-01", 0, "2025-01-01", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := AdvanceBillingExpiry(tc.expiredAt, tc.cycle, today)
			if got != tc.wantDate || ok != tc.wantOK {
				t.Fatalf("AdvanceBillingExpiry(%q, %d) = (%q, %v), want (%q, %v)",
					tc.expiredAt, tc.cycle, got, ok, tc.wantDate, tc.wantOK)
			}
		})
	}
}

func TestRemoteServerBillingPersistenceAndAutoRenew(t *testing.T) {
	repo, err := NewTrafficRepository(t.TempDir() + "/billing.db")
	if err != nil {
		t.Fatalf("new repo: %v", err)
	}
	defer repo.Close()

	ctx := context.Background()
	srv := &RemoteServer{
		Name:   "JP Node",
		Token:  "tok-billing-1",
		Status: RemoteServerStatusConnected,
	}
	if err := repo.CreateRemoteServer(ctx, srv); err != nil {
		t.Fatalf("create server: %v", err)
	}

	saved, err := repo.UpdateRemoteServerBilling(ctx, srv.ID, RemoteServerBilling{
		Price:        29,
		Currency:     "¥",
		BillingCycle: 365,
		ExpiredAt:    "2025-12-25",
		AutoRenewal:  true,
	})
	if err != nil {
		t.Fatalf("update billing: %v", err)
	}
	if saved.Currency != "¥" || saved.ExpiredAt != "2025-12-25" || !saved.AutoRenewal {
		t.Fatalf("unexpected saved billing: %+v", saved)
	}

	m, err := repo.GetRemoteServerBillingMap(ctx)
	if err != nil {
		t.Fatalf("get billing map: %v", err)
	}
	got, ok := m[srv.ID]
	if !ok || got.Price != 29 || got.Currency != "¥" || got.BillingCycle != 365 || got.ExpiredAt != "2025-12-25" || !got.AutoRenewal {
		t.Fatalf("unexpected billing map entry: %+v", got)
	}

	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	// Offline should not renew.
	renewed, err := repo.AutoRenewExpiredServers(ctx, now, func(RemoteServer) bool { return false })
	if err != nil {
		t.Fatalf("auto renew offline: %v", err)
	}
	if renewed != 0 {
		t.Fatalf("expected 0 renewals when offline, got %d", renewed)
	}

	// Online should renew to 2026-12-25.
	renewed, err = repo.AutoRenewExpiredServers(ctx, now, func(RemoteServer) bool { return true })
	if err != nil {
		t.Fatalf("auto renew online: %v", err)
	}
	if renewed != 1 {
		t.Fatalf("expected 1 renewal when online, got %d", renewed)
	}

	m, err = repo.GetRemoteServerBillingMap(ctx)
	if err != nil {
		t.Fatalf("get billing map after renew: %v", err)
	}
	if m[srv.ID].ExpiredAt != "2026-12-25" {
		t.Fatalf("expected renewed expired_at '2026-12-25', got %q", m[srv.ID].ExpiredAt)
	}

	// Non-existent server returns ErrRemoteServerNotFound.
	_, err = repo.UpdateRemoteServerBilling(ctx, 999999, RemoteServerBilling{Price: 10})
	if !errors.Is(err, ErrRemoteServerNotFound) {
		t.Fatalf("expected ErrRemoteServerNotFound, got %v", err)
	}
}
