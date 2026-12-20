package storage

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// RemoteServerBilling mirrors Komari's server billing metadata.
// Price semantics: 0 = hidden, -1 = free, > 0 = paid amount.
// ExpiredAt is stored strictly as a calendar date ("YYYY-MM-DD") to avoid
// timezone-induced off-by-one-day shifts when saving across regions.
type RemoteServerBilling struct {
	Price        float64 `json:"price"`
	Currency     string  `json:"currency"`
	BillingCycle int     `json:"billing_cycle"`
	ExpiredAt    string  `json:"expired_at"`
	AutoRenewal  bool    `json:"auto_renewal"`
}

const (
	LongTermExpiryYearThreshold = 2095
	DefaultBillingCurrency      = "$"
)

var (
	// ErrInvalidBilling is returned when server billing input is out of range or malformed.
	ErrInvalidBilling = errors.New("无效的账单配置")
)

// NormalizeBillingCurrency cleans the currency symbol/code, defaulting empty values to "$".
func NormalizeBillingCurrency(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultBillingCurrency
	}
	if utf8.RuneCountInString(trimmed) > 8 {
		trimmed = string([]rune(trimmed)[:8])
	}
	return trimmed
}

// ValidateAndNormalizeBilling checks and normalizes billing input.
func ValidateAndNormalizeBilling(in RemoteServerBilling) (RemoteServerBilling, error) {
	if math.IsNaN(in.Price) || math.IsInf(in.Price, 0) {
		return RemoteServerBilling{}, fmt.Errorf("%w: 价格必须是有效数字", ErrInvalidBilling)
	}
	if in.Price != -1 && in.Price < 0 {
		return RemoteServerBilling{}, fmt.Errorf("%w: 价格只能为 0（不显示）、-1（免费）或大于 0", ErrInvalidBilling)
	}
	if in.Price > 1_000_000_000 {
		return RemoteServerBilling{}, fmt.Errorf("%w: 价格超出允许范围", ErrInvalidBilling)
	}
	// Keep 2 decimal places max only if needed (preserve e.g. 29.99 cleanly).
	if in.Price > 0 {
		in.Price = math.Round(in.Price*100) / 100
	}
	in.Currency = NormalizeBillingCurrency(in.Currency)
	if in.BillingCycle < 0 || in.BillingCycle > 36500 {
		return RemoteServerBilling{}, fmt.Errorf("%w: 计费周期需在 0–36500 天之间", ErrInvalidBilling)
	}
	expired := strings.TrimSpace(in.ExpiredAt)
	if expired != "" {
		// Accept YYYY-MM-DD or RFC3339 prefix gracefully and store pure date.
		if len(expired) >= 10 {
			expired = expired[:10]
		}
		if _, err := time.Parse("2006-01-02", expired); err != nil {
			return RemoteServerBilling{}, fmt.Errorf("%w: 到期时间格式应为 YYYY-MM-DD", ErrInvalidBilling)
		}
	}
	in.ExpiredAt = expired
	return in, nil
}

// UpdateRemoteServerBilling persists billing metadata for a non-deleted remote server.
func (r *TrafficRepository) UpdateRemoteServerBilling(ctx context.Context, serverID int64, in RemoteServerBilling) (RemoteServerBilling, error) {
	normalized, err := ValidateAndNormalizeBilling(in)
	if err != nil {
		return RemoteServerBilling{}, err
	}
	autoRenew := 0
	if normalized.AutoRenewal {
		autoRenew = 1
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE remote_servers
		SET billing_price = ?,
		    billing_currency = ?,
		    billing_cycle = ?,
		    billing_expired_at = ?,
		    billing_auto_renewal = ?,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND deleted_at IS NULL
	`, normalized.Price, normalized.Currency, normalized.BillingCycle, normalized.ExpiredAt, autoRenew, serverID)
	if err != nil {
		return RemoteServerBilling{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return RemoteServerBilling{}, err
	}
	if affected == 0 {
		return RemoteServerBilling{}, ErrRemoteServerNotFound
	}
	return normalized, nil
}

// GetRemoteServerBillingMap returns billing metadata for every non-deleted server.
func (r *TrafficRepository) GetRemoteServerBillingMap(ctx context.Context) (map[int64]RemoteServerBilling, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id,
		       COALESCE(billing_price, 0),
		       COALESCE(NULLIF(billing_currency, ''), '$'),
		       COALESCE(billing_cycle, 0),
		       COALESCE(billing_expired_at, ''),
		       COALESCE(billing_auto_renewal, 0)
		FROM remote_servers
		WHERE deleted_at IS NULL
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]RemoteServerBilling)
	for rows.Next() {
		var id int64
		var b RemoteServerBilling
		var autoRenew int
		if err := rows.Scan(&id, &b.Price, &b.Currency, &b.BillingCycle, &b.ExpiredAt, &autoRenew); err != nil {
			return nil, err
		}
		b.AutoRenewal = autoRenew != 0
		out[id] = b
	}
	return out, rows.Err()
}

// AdvanceBillingExpiry advances an expired YYYY-MM-DD date forward by natural
// calendar steps matching common cycles (month/quarter/half-year/year/N years)
// or exact cycleDays for custom periods. Long-term dates (year >= 2095) are untouched.
func AdvanceBillingExpiry(expiredAt string, cycleDays int, today time.Time) (string, bool) {
	if cycleDays <= 0 || strings.TrimSpace(expiredAt) == "" {
		return expiredAt, false
	}
	dateStr := strings.TrimSpace(expiredAt)
	if len(dateStr) >= 10 {
		dateStr = dateStr[:10]
	}
	parsed, err := time.Parse("2006-01-02", dateStr)
	if err != nil || parsed.Year() >= LongTermExpiryYearThreshold {
		return expiredAt, false
	}
	currentDay := time.Date(today.UTC().Year(), today.UTC().Month(), today.UTC().Day(), 0, 0, 0, 0, time.UTC)
	if !parsed.Before(currentDay) {
		return dateStr, false
	}

	step := func(d time.Time) time.Time {
		switch {
		case cycleDays >= 28 && cycleDays <= 31:
			return d.AddDate(0, 1, 0)
		case cycleDays >= 89 && cycleDays <= 92:
			return d.AddDate(0, 3, 0)
		case cycleDays >= 180 && cycleDays <= 184:
			return d.AddDate(0, 6, 0)
		case cycleDays >= 364 && cycleDays <= 366:
			return d.AddDate(1, 0, 0)
		case cycleDays >= 728 && cycleDays <= 732:
			return d.AddDate(2, 0, 0)
		case cycleDays >= 1092 && cycleDays <= 1097:
			return d.AddDate(3, 0, 0)
		case cycleDays >= 1820 && cycleDays <= 1830:
			return d.AddDate(5, 0, 0)
		default:
			return d.AddDate(0, 0, cycleDays)
		}
	}

	next := parsed
	for i := 0; i < 120 && next.Before(currentDay); i++ {
		next = step(next)
	}
	return next.Format("2006-01-02"), true
}

// AutoRenewExpiredServers advances billing_expired_at for online servers with auto_renewal enabled.
func (r *TrafficRepository) AutoRenewExpiredServers(ctx context.Context, now time.Time, isOnline func(server RemoteServer) bool) (int, error) {
	servers, err := r.ListRemoteServers(ctx)
	if err != nil {
		return 0, err
	}
	billingMap, err := r.GetRemoteServerBillingMap(ctx)
	if err != nil {
		return 0, err
	}
	renewed := 0
	for _, s := range servers {
		b, ok := billingMap[s.ID]
		if !ok || !b.AutoRenewal || b.BillingCycle <= 0 || b.ExpiredAt == "" {
			continue
		}
		if isOnline != nil && !isOnline(s) {
			continue
		}
		nextDate, changed := AdvanceBillingExpiry(b.ExpiredAt, b.BillingCycle, now)
		if !changed || nextDate == b.ExpiredAt {
			continue
		}
		if _, err := r.db.ExecContext(ctx, `
			UPDATE remote_servers
			SET billing_expired_at = ?, updated_at = CURRENT_TIMESTAMP
			WHERE id = ? AND deleted_at IS NULL AND billing_expired_at = ?
		`, nextDate, s.ID, b.ExpiredAt); err == nil {
			renewed++
		}
	}
	return renewed, nil
}
