package storage

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

const StreamingPluginID = "streaming"

// StreamingServices mirrors the agent's curated checker list.
var StreamingServices = []string{
	"netflix", "disney", "youtube", "chatgpt", "spotify",
	"tiktok", "max", "primevideo", "appletv", "bilibili", "meta", "instagram",
}

func ValidStreamingService(service string) bool {
	for _, known := range StreamingServices {
		if service == known {
			return true
		}
	}
	return false
}

type StreamingResult struct {
	ServerID int64  `json:"server_id"`
	Service  string `json:"service"`
	Stack    string `json:"stack"`
	Status   string `json:"status"`
	Region   string `json:"region,omitempty"`
	Detail   string `json:"detail,omitempty"`
	At       int64  `json:"at"`
}

type StreamingConfig struct {
	Enabled        bool     `json:"enabled"`
	IntervalSec    int      `json:"interval_sec"`
	StackMode      string   `json:"stack_mode"` // "dual" | "ipv4" | "ipv6"
	Services       []string `json:"services"`
	PublicServices []string `json:"public_services"`
	ServerIDs      []int64  `json:"server_ids"` // empty = all servers
	Public         bool     `json:"public"`
}

// ShowsPublicService reports whether the service is allowed on the public probe page.
func (c StreamingConfig) ShowsPublicService(service string) bool {
	if !ValidStreamingService(service) {
		return false
	}
	for _, s := range c.PublicServices {
		if s == service {
			return true
		}
	}
	return false
}

func NormalizeStreamingStackMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ipv4", "v4":
		return "ipv4"
	case "ipv6", "v6":
		return "ipv6"
	default:
		return "dual"
	}
}

func (r *TrafficRepository) migrateStreaming() error {
	_, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS streaming_results (
		server_id INTEGER NOT NULL REFERENCES remote_servers(id) ON DELETE CASCADE,
		service TEXT NOT NULL,
		stack TEXT NOT NULL,
		status TEXT NOT NULL,
		region TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		at INTEGER NOT NULL,
		PRIMARY KEY (server_id, service, stack, at)
	) WITHOUT ROWID;
	CREATE INDEX IF NOT EXISTS idx_streaming_results_at ON streaming_results(at);`)
	return err
}

func (r *TrafficRepository) StreamingConfig(ctx context.Context) StreamingConfig {
	cfg := StreamingConfig{
		IntervalSec:    3600,
		StackMode:      "dual",
		Services:       append([]string(nil), StreamingServices...),
		PublicServices: append([]string(nil), StreamingServices...),
	}
	if pluginEnabled, pluginPublic, err := r.StreamingSettings(ctx); err == nil {
		cfg.Enabled = pluginEnabled
		cfg.Public = pluginPublic
	} else {
		if v, err := r.GetSystemSetting(ctx, "streaming_enabled"); err == nil && v == "1" {
			cfg.Enabled = true
		}
		if v, err := r.GetSystemSetting(ctx, "streaming_public"); err == nil && v == "1" {
			cfg.Public = true
		}
	}
	if v, err := r.GetSystemSetting(ctx, "streaming_stack_mode"); err == nil && strings.TrimSpace(v) != "" {
		cfg.StackMode = NormalizeStreamingStackMode(v)
	}
	if v, err := r.GetSystemSetting(ctx, "streaming_interval_sec"); err == nil {
		if sec, err := strconv.Atoi(v); err == nil && sec >= 900 && sec <= 86400 {
			cfg.IntervalSec = sec
		}
	}
	if v, err := r.GetSystemSetting(ctx, "streaming_services"); err == nil && strings.TrimSpace(v) != "" {
		var services []string
		if json.Unmarshal([]byte(v), &services) == nil {
			valid := services[:0]
			for _, svc := range services {
				if ValidStreamingService(svc) {
					valid = append(valid, svc)
				}
			}
			cfg.Services = valid
		}
	}
	if v, err := r.GetSystemSetting(ctx, "streaming_public_services"); err == nil && strings.TrimSpace(v) != "" {
		var pubServices []string
		if json.Unmarshal([]byte(v), &pubServices) == nil {
			valid := make([]string, 0, len(pubServices))
			for _, svc := range pubServices {
				if ValidStreamingService(svc) {
					valid = append(valid, svc)
				}
			}
			cfg.PublicServices = valid
		}
	}
	if v, err := r.GetSystemSetting(ctx, "streaming_server_ids"); err == nil && strings.TrimSpace(v) != "" {
		var ids []int64
		if json.Unmarshal([]byte(v), &ids) == nil {
			cfg.ServerIDs = ids
		}
	}
	return cfg
}

func (r *TrafficRepository) SetStreamingConfig(ctx context.Context, cfg StreamingConfig) error {
	if cfg.IntervalSec < 900 {
		cfg.IntervalSec = 900
	}
	if cfg.IntervalSec > 86400 {
		cfg.IntervalSec = 86400
	}
	services := make([]string, 0, len(cfg.Services))
	for _, svc := range cfg.Services {
		if ValidStreamingService(svc) {
			services = append(services, svc)
		}
	}
	servicesJSON, _ := json.Marshal(services)
	idsJSON, _ := json.Marshal(cfg.ServerIDs)
	boolStr := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	settings := map[string]string{
		"streaming_enabled":      boolStr(cfg.Enabled),
		"streaming_interval_sec": strconv.Itoa(cfg.IntervalSec),
		"streaming_stack_mode":   NormalizeStreamingStackMode(cfg.StackMode),
		"streaming_services":     string(servicesJSON),
		"streaming_server_ids":   string(idsJSON),
		"streaming_public":       boolStr(cfg.Public),
	}
	if cfg.PublicServices != nil {
		pubServices := make([]string, 0, len(cfg.PublicServices))
		for _, svc := range cfg.PublicServices {
			if ValidStreamingService(svc) {
				pubServices = append(pubServices, svc)
			}
		}
		pubJSON, _ := json.Marshal(pubServices)
		settings["streaming_public_services"] = string(pubJSON)
	}
	for key, value := range settings {
		if err := r.SetSystemSetting(ctx, key, value); err != nil {
			return err
		}
	}
	return nil
}

// StreamingSettings reports whether the official streaming plugin is installed and its enabled/public flags.
func (r *TrafficRepository) StreamingSettings(ctx context.Context) (enabled, public bool, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT value FROM system_settings WHERE key = 'streaming_enabled'), '1') = '1',
		COALESCE((SELECT value FROM system_settings WHERE key = 'streaming_public'), '1') = '1'
		FROM installed_plugins WHERE id = 'streaming'`).Scan(&enabled, &public)
	return
}

// SetStreamingSetting updates the streaming plugin enabled/public switch when installed by the founder.
func (r *TrafficRepository) SetStreamingSetting(ctx context.Context, founder string, public, value bool) (bool, error) {
	key := "streaming_enabled"
	if public {
		key = "streaming_public"
	}
	setting := "0"
	if value {
		setting = "1"
	}
	result, err := r.db.ExecContext(ctx, `INSERT INTO system_settings (key, value, updated_at)
		SELECT ?, ?, CURRENT_TIMESTAMP WHERE EXISTS (SELECT 1 FROM installed_plugins WHERE id = 'streaming')
		  AND EXISTS (`+activeFounderSQL+`)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`, key, setting, founder)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

// StreamingEnabledForServer reports whether checks should run on a server:
// the streaming plugin must be installed and enabled, and the server in scope.
func (r *TrafficRepository) StreamingEnabledForServer(ctx context.Context, serverID int64) (StreamingConfig, bool) {
	cfg := r.StreamingConfig(ctx)
	if len(cfg.Services) == 0 {
		return cfg, false
	}
	pluginEnabled, _, err := r.StreamingSettings(ctx)
	if err != nil || !pluginEnabled || !cfg.Enabled {
		return cfg, false
	}
	if len(cfg.ServerIDs) == 0 {
		return cfg, true
	}
	for _, id := range cfg.ServerIDs {
		if id == serverID {
			return cfg, true
		}
	}
	return cfg, false
}

func (r *TrafficRepository) InsertStreamingResults(ctx context.Context, results []StreamingResult) error {
	if len(results) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO streaming_results
		(server_id, service, stack, status, region, detail, at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, res := range results {
		if !ValidStreamingService(res.Service) || (res.Stack != "ipv4" && res.Stack != "ipv6") {
			continue
		}
		if res.Status != "unlocked" && res.Status != "originals" && res.Status != "blocked" && res.Status != "error" && res.Status != "unsupported" {
			continue
		}
		if len(res.Region) > 16 {
			res.Region = res.Region[:16]
		}
		if len(res.Detail) > 200 {
			res.Detail = res.Detail[:200]
		}
		if _, err := stmt.ExecContext(ctx, res.ServerID, res.Service, res.Stack, res.Status, res.Region, res.Detail, res.At); err != nil {
			return err
		}
	}
	// Retention: 30 days.
	if _, err := tx.ExecContext(ctx, `DELETE FROM streaming_results WHERE at < unixepoch() - 30*86400`); err != nil {
		return err
	}
	return tx.Commit()
}

// LatestStreamingResults returns the newest result per server/service/stack.
func (r *TrafficRepository) LatestStreamingResults(ctx context.Context) ([]StreamingResult, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT server_id, service, stack, status, region, detail, at
		FROM streaming_results WHERE (server_id, service, stack, at) IN (
			SELECT server_id, service, stack, MAX(at) FROM streaming_results GROUP BY server_id, service, stack
		) ORDER BY server_id, service, stack`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StreamingResult
	for rows.Next() {
		var res StreamingResult
		if err := rows.Scan(&res.ServerID, &res.Service, &res.Stack, &res.Status, &res.Region, &res.Detail, &res.At); err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, rows.Err()
}

func (r *TrafficRepository) StreamingHistory(ctx context.Context, serverID int64, service, stack string, limit int) ([]StreamingResult, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := r.db.QueryContext(ctx, `SELECT server_id, service, stack, status, region, detail, at
		FROM streaming_results WHERE server_id = ? AND service = ? AND stack = ?
		ORDER BY at DESC LIMIT ?`, serverID, service, stack, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StreamingResult
	for rows.Next() {
		var res StreamingResult
		if err := rows.Scan(&res.ServerID, &res.Service, &res.Stack, &res.Status, &res.Region, &res.Detail, &res.At); err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, rows.Err()
}
