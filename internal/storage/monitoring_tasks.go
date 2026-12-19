package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	monitoringRetentionConfigKey = "monitoring_retention_config"
	monitoringTasksSeededKey     = "monitoring_ping_tasks_seeded"
)

type MonitoringPingTask struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Type           string  `json:"type"` // "icmp", "tcp", "http"
	Target         string  `json:"target"`
	IntervalSec    int     `json:"interval_sec"`
	DefaultEnabled bool    `json:"default_enabled"`
	SortOrder      int     `json:"sort_order"`
	ServerIDs      []int64 `json:"server_ids"`
}

type MonitoringPingPoint struct {
	ServerID  int64    `json:"-"`
	TaskID    int64    `json:"task_id"`
	At        int64    `json:"at"`
	LatencyMs *float64 `json:"latency_ms,omitempty"`
	Failed    float64  `json:"failed"`
}

type MonitoringRetentionConfig struct {
	Bucket1mMinutes int            `json:"bucket_1m_minutes"`
	Bucket5mMinutes int            `json:"bucket_5m_minutes"`
	Bucket1hHours   int            `json:"bucket_1h_hours"`
	Metrics         map[string]int `json:"metrics"`
}

type MonitoringDBStats struct {
	HistoryRows   int64 `json:"history_rows"`
	PingRows      int64 `json:"ping_rows"`
	TaskCount     int64 `json:"task_count"`
	DBSizeBytes   int64 `json:"db_size_bytes"`
	FreelistBytes int64 `json:"freelist_bytes"`
}

var monitoringMetricKeys = []string{"cpu", "memory", "disk", "network", "load", "processes", "ping"}

func DefaultMonitoringRetentionConfig() MonitoringRetentionConfig {
	return MonitoringRetentionConfig{
		Bucket1mMinutes: 600,
		Bucket5mMinutes: 3000,
		Bucket1hHours:   600,
		Metrics: map[string]int{
			"cpu":       30,
			"memory":    30,
			"disk":      30,
			"network":   30,
			"load":      30,
			"processes": 30,
			"ping":      7,
		},
	}
}

func NormalizeMonitoringRetentionConfig(cfg MonitoringRetentionConfig) MonitoringRetentionConfig {
	def := DefaultMonitoringRetentionConfig()
	if cfg.Bucket1mMinutes < 10 {
		cfg.Bucket1mMinutes = def.Bucket1mMinutes
	}
	if cfg.Bucket1mMinutes > 43200 {
		cfg.Bucket1mMinutes = 43200
	}
	if cfg.Bucket5mMinutes < cfg.Bucket1mMinutes {
		cfg.Bucket5mMinutes = max(def.Bucket5mMinutes, cfg.Bucket1mMinutes)
	}
	if cfg.Bucket5mMinutes > 129600 {
		cfg.Bucket5mMinutes = 129600
	}
	if cfg.Bucket1hHours < 24 {
		cfg.Bucket1hHours = def.Bucket1hHours
	}
	if cfg.Bucket1hHours > 8760 {
		cfg.Bucket1hHours = 8760
	}
	out := make(map[string]int, len(monitoringMetricKeys))
	for _, key := range monitoringMetricKeys {
		days, ok := cfg.Metrics[key]
		if !ok {
			days = def.Metrics[key]
		}
		if days < 0 {
			days = 0
		}
		if days > 365 {
			days = 365
		}
		out[key] = days
	}
	cfg.Metrics = out
	return cfg
}

func (c MonitoringRetentionConfig) MetricEnabled(key string) bool {
	if c.Metrics == nil {
		return true
	}
	days, ok := c.Metrics[key]
	if !ok {
		return true
	}
	return days > 0
}

func (c MonitoringRetentionConfig) MaxRetentionDuration() time.Duration {
	maxDays := 7
	for _, key := range monitoringMetricKeys {
		if d := c.Metrics[key]; d > maxDays {
			maxDays = d
		}
	}
	maxDur := time.Duration(maxDays) * 24 * time.Hour
	bucketCap := time.Duration(c.Bucket1hHours) * time.Hour
	if bucketCap > maxDur {
		return bucketCap
	}
	return maxDur
}

func (r *TrafficRepository) migrateMonitoringTasks() error {
	_, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS monitoring_ping_tasks (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		type TEXT NOT NULL DEFAULT 'tcp',
		target TEXT NOT NULL,
		interval_sec INTEGER NOT NULL DEFAULT 60,
		default_enabled INTEGER NOT NULL DEFAULT 0,
		sort_order INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE TABLE IF NOT EXISTS monitoring_ping_task_servers (
		task_id INTEGER NOT NULL REFERENCES monitoring_ping_tasks(id) ON DELETE CASCADE,
		server_id INTEGER NOT NULL REFERENCES remote_servers(id) ON DELETE CASCADE,
		PRIMARY KEY (task_id, server_id)
	) WITHOUT ROWID;
	CREATE INDEX IF NOT EXISTS idx_monitoring_ping_task_servers_server ON monitoring_ping_task_servers(server_id);
	CREATE TABLE IF NOT EXISTS monitoring_ping_history (
		server_id INTEGER NOT NULL REFERENCES remote_servers(id) ON DELETE CASCADE,
		task_id INTEGER NOT NULL REFERENCES monitoring_ping_tasks(id) ON DELETE CASCADE,
		at INTEGER NOT NULL,
		latency_ms REAL,
		failed REAL NOT NULL DEFAULT 0,
		PRIMARY KEY (server_id, task_id, at)
	) WITHOUT ROWID;
	CREATE INDEX IF NOT EXISTS idx_monitoring_ping_history_at ON monitoring_ping_history(at);`)
	if err != nil {
		return err
	}

	var seeded string
	err = r.db.QueryRow(`SELECT value FROM system_settings WHERE key = ?`, monitoringTasksSeededKey).Scan(&seeded)
	if err == nil && seeded == "1" {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	var existing int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM monitoring_ping_tasks`).Scan(&existing); err != nil {
		return err
	}
	if existing == 0 {
		tx, err := r.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		defaults := []struct {
			name   string
			typ    string
			target string
			order  int
		}{
			{name: "Cloudflare", typ: "http", target: "https://1.1.1.1", order: 1},
			{name: "阿里云 DNS", typ: "http", target: "https://223.5.5.5", order: 2},
		}
		for _, item := range defaults {
			res, err := tx.Exec(`INSERT INTO monitoring_ping_tasks (name, type, target, interval_sec, default_enabled, sort_order)
				VALUES (?, ?, ?, 60, 1, ?)`, item.name, item.typ, item.target, item.order)
			if err != nil {
				return err
			}
			taskID, err := res.LastInsertId()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO monitoring_ping_task_servers (task_id, server_id)
				SELECT ?, id FROM remote_servers WHERE deleted_at IS NULL`, taskID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO system_settings (key, value, updated_at)
			VALUES (?, '1', CURRENT_TIMESTAMP)
			ON CONFLICT(key) DO UPDATE SET value = '1', updated_at = CURRENT_TIMESTAMP`, monitoringTasksSeededKey); err != nil {
			return err
		}
		return tx.Commit()
	}

	_, err = r.db.Exec(`INSERT INTO system_settings (key, value, updated_at)
		VALUES (?, '1', CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = '1', updated_at = CURRENT_TIMESTAMP`, monitoringTasksSeededKey)
	return err
}

func (r *TrafficRepository) AttachDefaultMonitoringPingTasks(ctx context.Context, serverID int64) error {
	if r == nil || r.db == nil || serverID <= 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `INSERT OR IGNORE INTO monitoring_ping_task_servers (task_id, server_id)
		SELECT id, ? FROM monitoring_ping_tasks WHERE default_enabled = 1`, serverID)
	return err
}

func ValidateMonitoringPingTarget(typ, target string) (normType, normTarget, host string, port int, err error) {
	normType = strings.ToLower(strings.TrimSpace(typ))
	switch normType {
	case "icmp", "tcp", "http":
	default:
		return "", "", "", 0, errors.New("unsupported ping task type")
	}
	normTarget = strings.TrimSpace(target)
	if normTarget == "" || len(normTarget) > 255 || strings.ContainsAny(normTarget, "\r\n\x00\t ") {
		return "", "", "", 0, errors.New("invalid ping target")
	}
	switch normType {
	case "http":
		rawURL := normTarget
		if !strings.HasPrefix(strings.ToLower(rawURL), "http://") && !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
			rawURL = "https://" + rawURL
		}
		u, parseErr := url.Parse(rawURL)
		if parseErr != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") ||
			strings.EqualFold(u.Hostname(), "http") || strings.EqualFold(u.Hostname(), "https") {
			return "", "", "", 0, errors.New("invalid HTTP ping target")
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			port, parseErr = strconv.Atoi(p)
			if parseErr != nil || port < 1 || port > 65535 {
				return "", "", "", 0, errors.New("invalid HTTP ping port")
			}
		} else if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		normTarget = rawURL
		return normType, normTarget, host, port, nil
	case "tcp":
		if strings.Contains(normTarget, "://") {
			return "", "", "", 0, errors.New("TCP 目标不支持协议前缀，如需 URL 探测请改选 HTTP 类型")
		}
		h, pStr, splitErr := net.SplitHostPort(normTarget)
		if splitErr != nil {
			// Allow host without port and default to 80
			h = strings.Trim(normTarget, "[]")
			port = 80
		} else {
			port, splitErr = strconv.Atoi(pStr)
			if splitErr != nil || port < 1 || port > 65535 {
				return "", "", "", 0, errors.New("invalid TCP port")
			}
		}
		h = strings.TrimSpace(h)
		if h == "" || strings.ContainsAny(h, "/?#") || (net.ParseIP(h) == nil && strings.Contains(h, ":")) ||
			strings.EqualFold(h, "http") || strings.EqualFold(h, "https") {
			return "", "", "", 0, errors.New("invalid TCP host")
		}
		host = h
		return normType, net.JoinHostPort(host, strconv.Itoa(port)), host, port, nil
	default: // icmp
		if strings.Contains(normTarget, "://") {
			return "", "", "", 0, errors.New("ICMP 目标不支持 http:// 或 https:// 协议前缀，如需 URL 探测请改选 HTTP 类型")
		}
		h := normTarget
		if sh, sp, splitErr := net.SplitHostPort(h); splitErr == nil && sh != "" {
			if p, pErr := strconv.Atoi(sp); pErr == nil && p >= 1 && p <= 65535 {
				h = sh
			}
		}
		h = strings.Trim(strings.TrimSpace(h), "[]")
		if h == "" || strings.ContainsAny(h, "/?#") || (net.ParseIP(h) == nil && strings.Contains(h, ":")) ||
			strings.EqualFold(h, "http") || strings.EqualFold(h, "https") {
			return "", "", "", 0, errors.New("invalid ICMP host")
		}
		host = h
		return normType, host, host, 80, nil
	}
}

func (r *TrafficRepository) ListMonitoringPingTasks(ctx context.Context) ([]MonitoringPingTask, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, name, type, target, interval_sec, default_enabled, sort_order
		FROM monitoring_ping_tasks ORDER BY sort_order ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tasks := []MonitoringPingTask{}
	indexByID := map[int64]int{}
	for rows.Next() {
		var t MonitoringPingTask
		var defEnabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.Type, &t.Target, &t.IntervalSec, &defEnabled, &t.SortOrder); err != nil {
			return nil, err
		}
		t.DefaultEnabled = defEnabled != 0
		t.ServerIDs = []int64{}
		indexByID[t.ID] = len(tasks)
		tasks = append(tasks, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(tasks) == 0 {
		return tasks, nil
	}

	sRows, err := r.db.QueryContext(ctx, `SELECT task_id, server_id FROM monitoring_ping_task_servers ORDER BY server_id ASC`)
	if err != nil {
		return nil, err
	}
	defer sRows.Close()
	for sRows.Next() {
		var taskID, serverID int64
		if err := sRows.Scan(&taskID, &serverID); err != nil {
			return nil, err
		}
		if idx, ok := indexByID[taskID]; ok {
			tasks[idx].ServerIDs = append(tasks[idx].ServerIDs, serverID)
		}
	}
	return tasks, sRows.Err()
}

func (r *TrafficRepository) ListMonitoringPingTasksForServer(ctx context.Context, serverID int64) ([]MonitoringPingTask, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT t.id, t.name, t.type, t.target, t.interval_sec, t.default_enabled, t.sort_order
		FROM monitoring_ping_tasks t
		INNER JOIN monitoring_ping_task_servers ts ON ts.task_id = t.id
		WHERE ts.server_id = ?
		ORDER BY t.sort_order ASC, t.id ASC`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tasks := []MonitoringPingTask{}
	for rows.Next() {
		var t MonitoringPingTask
		var defEnabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.Type, &t.Target, &t.IntervalSec, &defEnabled, &t.SortOrder); err != nil {
			return nil, err
		}
		t.DefaultEnabled = defEnabled != 0
		tasks = append(tasks, t)
	}
	return tasks, rows.Err()
}

func (r *TrafficRepository) CreateMonitoringPingTask(ctx context.Context, task MonitoringPingTask) (MonitoringPingTask, error) {
	task.Name = strings.TrimSpace(task.Name)
	if task.Name == "" || len(task.Name) > 80 {
		return MonitoringPingTask{}, errors.New("invalid task name")
	}
	normType, normTarget, _, _, err := ValidateMonitoringPingTarget(task.Type, task.Target)
	if err != nil {
		return MonitoringPingTask{}, err
	}
	task.Type, task.Target = normType, normTarget
	if task.IntervalSec < 3 {
		task.IntervalSec = 3
	}
	if task.IntervalSec > 3600 {
		task.IntervalSec = 3600
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return MonitoringPingTask{}, err
	}
	defer tx.Rollback()

	if task.SortOrder == 0 {
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sort_order), 0) + 1 FROM monitoring_ping_tasks`).Scan(&task.SortOrder)
	}
	defInt := 0
	if task.DefaultEnabled {
		defInt = 1
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO monitoring_ping_tasks (name, type, target, interval_sec, default_enabled, sort_order)
		VALUES (?, ?, ?, ?, ?, ?)`, task.Name, task.Type, task.Target, task.IntervalSec, defInt, task.SortOrder)
	if err != nil {
		return MonitoringPingTask{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return MonitoringPingTask{}, err
	}
	task.ID = id

	cleanServerIDs := make([]int64, 0, len(task.ServerIDs))
	seen := make(map[int64]bool, len(task.ServerIDs))
	for _, sid := range task.ServerIDs {
		if sid <= 0 || seen[sid] {
			continue
		}
		seen[sid] = true
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO monitoring_ping_task_servers (task_id, server_id)
			SELECT ?, id FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, id, sid)
		if err != nil {
			return MonitoringPingTask{}, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			cleanServerIDs = append(cleanServerIDs, sid)
		}
	}
	task.ServerIDs = cleanServerIDs

	if err := tx.Commit(); err != nil {
		return MonitoringPingTask{}, err
	}
	return task, nil
}

func (r *TrafficRepository) UpdateMonitoringPingTask(ctx context.Context, task MonitoringPingTask) (MonitoringPingTask, error) {
	if task.ID <= 0 {
		return MonitoringPingTask{}, sql.ErrNoRows
	}
	task.Name = strings.TrimSpace(task.Name)
	if task.Name == "" || len(task.Name) > 80 {
		return MonitoringPingTask{}, errors.New("invalid task name")
	}
	normType, normTarget, _, _, err := ValidateMonitoringPingTarget(task.Type, task.Target)
	if err != nil {
		return MonitoringPingTask{}, err
	}
	task.Type, task.Target = normType, normTarget
	if task.IntervalSec < 3 {
		task.IntervalSec = 3
	}
	if task.IntervalSec > 3600 {
		task.IntervalSec = 3600
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return MonitoringPingTask{}, err
	}
	defer tx.Rollback()

	defInt := 0
	if task.DefaultEnabled {
		defInt = 1
	}
	res, err := tx.ExecContext(ctx, `UPDATE monitoring_ping_tasks
		SET name = ?, type = ?, target = ?, interval_sec = ?, default_enabled = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?`, task.Name, task.Type, task.Target, task.IntervalSec, defInt, task.ID)
	if err != nil {
		return MonitoringPingTask{}, err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return MonitoringPingTask{}, sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM monitoring_ping_task_servers WHERE task_id = ?`, task.ID); err != nil {
		return MonitoringPingTask{}, err
	}
	cleanServerIDs := make([]int64, 0, len(task.ServerIDs))
	seen := make(map[int64]bool, len(task.ServerIDs))
	for _, sid := range task.ServerIDs {
		if sid <= 0 || seen[sid] {
			continue
		}
		seen[sid] = true
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO monitoring_ping_task_servers (task_id, server_id)
			SELECT ?, id FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, task.ID, sid)
		if err != nil {
			return MonitoringPingTask{}, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			cleanServerIDs = append(cleanServerIDs, sid)
		}
	}
	task.ServerIDs = cleanServerIDs
	if err := tx.Commit(); err != nil {
		return MonitoringPingTask{}, err
	}
	return task, nil
}

func (r *TrafficRepository) DeleteMonitoringPingTask(ctx context.Context, taskID int64) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM monitoring_ping_tasks WHERE id = ?`, taskID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func (r *TrafficRepository) SetServerMonitoringPingTasks(ctx context.Context, serverID int64, taskIDs []int64) error {
	if serverID <= 0 {
		return sql.ErrNoRows
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM remote_servers WHERE id = ? AND deleted_at IS NULL`, serverID).Scan(&exists); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM monitoring_ping_task_servers WHERE server_id = ?`, serverID); err != nil {
		return err
	}
	seen := make(map[int64]bool, len(taskIDs))
	for _, tid := range taskIDs {
		if tid <= 0 || seen[tid] {
			continue
		}
		seen[tid] = true
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO monitoring_ping_task_servers (task_id, server_id)
			SELECT id, ? FROM monitoring_ping_tasks WHERE id = ?`, serverID, tid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *TrafficRepository) SaveMonitoringPingPoints(ctx context.Context, points []MonitoringPingPoint) error {
	if len(points) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO monitoring_ping_history (server_id, task_id, at, latency_ms, failed)
		SELECT ?, ?, ?, ?, ?
		WHERE EXISTS (SELECT 1 FROM remote_servers WHERE id = ? AND deleted_at IS NULL)
		  AND EXISTS (SELECT 1 FROM monitoring_ping_tasks WHERE id = ?)
		  AND EXISTS (SELECT 1 FROM installed_plugins WHERE id = 'monitoring')
		  AND COALESCE((SELECT value FROM system_settings WHERE key = 'monitoring_enabled'), '1') = '1'
		ON CONFLICT(server_id, task_id, at) DO UPDATE SET
			latency_ms = excluded.latency_ms,
			failed = excluded.failed`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, p := range points {
		if _, err := stmt.ExecContext(ctx, p.ServerID, p.TaskID, p.At, p.LatencyMs, p.Failed, p.ServerID, p.TaskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *TrafficRepository) MonitoringPingHistory(ctx context.Context, serverID, from, to, step int64) ([]MonitoringPingPoint, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT task_id, at / ? * ? AS bucket, AVG(latency_ms), AVG(failed)
		FROM monitoring_ping_history
		WHERE server_id = ? AND at >= ? AND at < ?
		GROUP BY task_id, bucket
		ORDER BY bucket ASC, task_id ASC`, step, step, serverID, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonitoringPingPoint{}
	for rows.Next() {
		var p MonitoringPingPoint
		p.ServerID = serverID
		if err := rows.Scan(&p.TaskID, &p.At, &p.LatencyMs, &p.Failed); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *TrafficRepository) GetMonitoringRetentionConfig(ctx context.Context) (MonitoringRetentionConfig, error) {
	raw, err := r.GetSystemSetting(ctx, monitoringRetentionConfigKey)
	if err != nil || strings.TrimSpace(raw) == "" {
		return DefaultMonitoringRetentionConfig(), nil
	}
	var cfg MonitoringRetentionConfig
	if unmarshalErr := json.Unmarshal([]byte(raw), &cfg); unmarshalErr != nil {
		return DefaultMonitoringRetentionConfig(), nil
	}
	return NormalizeMonitoringRetentionConfig(cfg), nil
}

func (r *TrafficRepository) SaveMonitoringRetentionConfig(ctx context.Context, cfg MonitoringRetentionConfig) (MonitoringRetentionConfig, error) {
	norm := NormalizeMonitoringRetentionConfig(cfg)
	data, err := json.Marshal(norm)
	if err != nil {
		return norm, err
	}
	if err := r.SetSystemSetting(ctx, monitoringRetentionConfigKey, string(data)); err != nil {
		return norm, err
	}
	return norm, nil
}

func (r *TrafficRepository) MonitoringDBStats(ctx context.Context) (MonitoringDBStats, error) {
	var stats MonitoringDBStats
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitoring_history`).Scan(&stats.HistoryRows)
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitoring_ping_history`).Scan(&stats.PingRows)
	_ = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM monitoring_ping_tasks`).Scan(&stats.TaskCount)
	var pageCount, pageSize, freelistCount int64
	_ = r.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pageCount)
	_ = r.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize)
	_ = r.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&freelistCount)
	stats.DBSizeBytes = pageCount * pageSize
	stats.FreelistBytes = freelistCount * pageSize
	return stats, nil
}

// ApplyMonitoringRetention downsamples aging history into 5m/1h buckets and prunes expired or disabled metrics.
func (r *TrafficRepository) ApplyMonitoringRetention(ctx context.Context, now time.Time) error {
	cfg, err := r.GetMonitoringRetentionConfig(ctx)
	if err != nil {
		return err
	}
	nowUnix := now.Unix()
	cutoff1m := nowUnix - int64(cfg.Bucket1mMinutes)*60
	cutoff5m := nowUnix - int64(cfg.Bucket5mMinutes)*60
	cutoff1h := nowUnix - int64(cfg.Bucket1hHours)*3600

	// 1. Roll up monitoring_history into 5m buckets (for rows in [cutoff5m, cutoff1m))
	if err := r.rollupMonitoringHistory(ctx, cutoff5m, cutoff1m, 300); err != nil {
		return err
	}
	// 2. Roll up monitoring_history into 1h buckets (for rows < cutoff5m)
	if err := r.rollupMonitoringHistory(ctx, 0, cutoff5m, 3600); err != nil {
		return err
	}
	// 3. Roll up monitoring_ping_history into 5m and 1h buckets
	if err := r.rollupMonitoringPingHistory(ctx, cutoff5m, cutoff1m, 300); err != nil {
		return err
	}
	if err := r.rollupMonitoringPingHistory(ctx, 0, cutoff5m, 3600); err != nil {
		return err
	}

	// 4. Apply per-metric retention days (0 = disable & clear existing)
	type colSpec struct {
		key  string
		cols []string
	}
	specs := []colSpec{
		{key: "cpu", cols: []string{"cpu"}},
		{key: "memory", cols: []string{"memory"}},
		{key: "disk", cols: []string{"disk"}},
		{key: "network", cols: []string{"upload", "download"}},
		{key: "load", cols: []string{"load1"}},
		{key: "processes", cols: []string{"processes"}},
		{key: "ping", cols: []string{"cloudflare", "alidns", "cloudflare_failure", "alidns_failure"}},
	}
	for _, spec := range specs {
		days := cfg.Metrics[spec.key]
		setParts := make([]string, len(spec.cols))
		for i, c := range spec.cols {
			setParts[i] = c + " = NULL"
		}
		setClause := strings.Join(setParts, ", ")
		if days <= 0 {
			if _, err := r.db.ExecContext(ctx, fmt.Sprintf(`UPDATE monitoring_history SET %s`, setClause)); err != nil {
				return err
			}
			continue
		}
		metricCutoff := nowUnix - int64(days)*86400
		if metricCutoff < cutoff1h {
			metricCutoff = cutoff1h
		}
		if _, err := r.db.ExecContext(ctx, fmt.Sprintf(`UPDATE monitoring_history SET %s WHERE at < ?`, setClause), metricCutoff); err != nil {
			return err
		}
	}

	// Delete empty rows and rows past the 1h global bucket horizon
	if _, err := r.db.ExecContext(ctx, `DELETE FROM monitoring_history
		WHERE at < ?
		   OR (cpu IS NULL AND memory IS NULL AND disk IS NULL AND upload IS NULL AND download IS NULL
		       AND load1 IS NULL AND processes IS NULL AND cloudflare IS NULL AND alidns IS NULL
		       AND cloudflare_failure IS NULL AND alidns_failure IS NULL)`, cutoff1h); err != nil {
		return err
	}

	// 5. Prune monitoring_ping_history
	pingDays := cfg.Metrics["ping"]
	if pingDays <= 0 {
		if _, err := r.db.ExecContext(ctx, `DELETE FROM monitoring_ping_history`); err != nil {
			return err
		}
	} else {
		pingCutoff := nowUnix - int64(pingDays)*86400
		if cutoff1h > pingCutoff {
			pingCutoff = cutoff1h
		}
		if _, err := r.db.ExecContext(ctx, `DELETE FROM monitoring_ping_history WHERE at < ?`, pingCutoff); err != nil {
			return err
		}
	}
	return nil
}

func (r *TrafficRepository) rollupMonitoringHistory(ctx context.Context, fromAt, toAt, bucketSec int64) error {
	if toAt <= fromAt || bucketSec <= 60 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT server_id, (at / ?) * ? AS b,
		AVG(cpu), AVG(memory), AVG(disk), AVG(upload), AVG(download), AVG(load1), AVG(processes),
		AVG(cloudflare), AVG(alidns), AVG(cloudflare_failure), AVG(alidns_failure)
		FROM monitoring_history
		WHERE at >= ? AND at < ?
		GROUP BY server_id, b
		HAVING COUNT(*) > 1 OR MIN(at) != b`, bucketSec, bucketSec, fromAt, toAt)
	if err != nil {
		return err
	}
	var merged []MonitoringPoint
	for rows.Next() {
		var p MonitoringPoint
		if err := rows.Scan(&p.ServerID, &p.At, &p.CPU, &p.Memory, &p.Disk, &p.Upload, &p.Download,
			&p.Load1, &p.Processes, &p.Cloudflare, &p.AliDNS, &p.CloudflareFailure, &p.AliDNSFailure); err != nil {
			rows.Close()
			return err
		}
		merged = append(merged, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(merged) == 0 {
		return nil
	}

	delStmt, err := tx.PrepareContext(ctx, `DELETE FROM monitoring_history WHERE server_id = ? AND at >= ? AND at < ?`)
	if err != nil {
		return err
	}
	defer delStmt.Close()
	insStmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO monitoring_history
		(server_id, at, cpu, memory, disk, upload, download, load1, processes, cloudflare, alidns, cloudflare_failure, alidns_failure)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer insStmt.Close()
	for _, p := range merged {
		if _, err := delStmt.ExecContext(ctx, p.ServerID, p.At, p.At+bucketSec); err != nil {
			return err
		}
		if _, err := insStmt.ExecContext(ctx, p.ServerID, p.At, p.CPU, p.Memory, p.Disk, p.Upload, p.Download,
			p.Load1, p.Processes, p.Cloudflare, p.AliDNS, p.CloudflareFailure, p.AliDNSFailure); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *TrafficRepository) rollupMonitoringPingHistory(ctx context.Context, fromAt, toAt, bucketSec int64) error {
	if toAt <= fromAt || bucketSec <= 60 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `SELECT server_id, task_id, (at / ?) * ? AS b, AVG(latency_ms), AVG(failed)
		FROM monitoring_ping_history
		WHERE at >= ? AND at < ?
		GROUP BY server_id, task_id, b
		HAVING COUNT(*) > 1 OR MIN(at) != b`, bucketSec, bucketSec, fromAt, toAt)
	if err != nil {
		return err
	}
	var merged []MonitoringPingPoint
	for rows.Next() {
		var p MonitoringPingPoint
		if err := rows.Scan(&p.ServerID, &p.TaskID, &p.At, &p.LatencyMs, &p.Failed); err != nil {
			rows.Close()
			return err
		}
		merged = append(merged, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(merged) == 0 {
		return nil
	}

	delStmt, err := tx.PrepareContext(ctx, `DELETE FROM monitoring_ping_history WHERE server_id = ? AND task_id = ? AND at >= ? AND at < ?`)
	if err != nil {
		return err
	}
	defer delStmt.Close()
	insStmt, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO monitoring_ping_history (server_id, task_id, at, latency_ms, failed)
		VALUES (?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer insStmt.Close()
	for _, p := range merged {
		if _, err := delStmt.ExecContext(ctx, p.ServerID, p.TaskID, p.At, p.At+bucketSec); err != nil {
			return err
		}
		if _, err := insStmt.ExecContext(ctx, p.ServerID, p.TaskID, p.At, p.LatencyMs, p.Failed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *TrafficRepository) CompactMonitoringDB(ctx context.Context, now time.Time) (MonitoringDBStats, error) {
	if err := r.ApplyMonitoringRetention(ctx, now); err != nil {
		return MonitoringDBStats{}, err
	}
	_, _ = r.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	_, _ = r.db.ExecContext(ctx, `VACUUM`)
	return r.MonitoringDBStats(ctx)
}
