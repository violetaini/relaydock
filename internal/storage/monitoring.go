package storage

import (
	"context"
)

const MonitoringPluginID = "monitoring"

func (r *TrafficRepository) migrateMonitoring() error {
	_, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS monitoring_history (
		server_id INTEGER NOT NULL REFERENCES remote_servers(id) ON DELETE CASCADE,
		at INTEGER NOT NULL,
		cpu REAL, memory REAL, disk REAL, upload REAL, download REAL,
		load1 REAL, processes REAL,
		cloudflare REAL, alidns REAL, cloudflare_failure REAL, alidns_failure REAL,
		PRIMARY KEY (server_id, at)
	) WITHOUT ROWID;
	CREATE INDEX IF NOT EXISTS idx_monitoring_history_at ON monitoring_history(at);
	INSERT OR IGNORE INTO system_settings (key, value, updated_at)
	VALUES ('monitoring_public_key', lower(hex(randomblob(32))), CURRENT_TIMESTAMP);`)
	if err != nil {
		return err
	}
	_, _ = r.db.Exec(`ALTER TABLE monitoring_history ADD COLUMN load1 REAL`)
	_, _ = r.db.Exec(`ALTER TABLE monitoring_history ADD COLUMN processes REAL`)
	if err := r.migrateStreaming(); err != nil {
		return err
	}
	return r.migrateMonitoringTasks()
}

func (r *TrafficRepository) MonitoringPublicKey(ctx context.Context) (string, error) {
	return r.GetSystemSetting(ctx, "monitoring_public_key")
}

func (r *TrafficRepository) MonitoringSettings(ctx context.Context) (enabled, public bool, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT value FROM system_settings WHERE key = 'monitoring_enabled'), '1') = '1',
		COALESCE((SELECT value FROM system_settings WHERE key = 'monitoring_public'), '1') = '1'
		FROM installed_plugins WHERE id = 'monitoring'`).Scan(&enabled, &public)
	return
}

func (r *TrafficRepository) SetMonitoringSetting(ctx context.Context, founder string, public, value bool) (bool, error) {
	key := "monitoring_enabled"
	if public {
		key = "monitoring_public"
	}
	setting := "0"
	if value {
		setting = "1"
	}
	result, err := r.db.ExecContext(ctx, `INSERT INTO system_settings (key, value, updated_at)
		SELECT ?, ?, CURRENT_TIMESTAMP WHERE EXISTS (SELECT 1 FROM installed_plugins WHERE id = 'monitoring')
		  AND EXISTS (`+activeFounderSQL+`)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`, key, setting, founder)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

type MonitoringPoint struct {
	ServerID          int64    `json:"-"`
	At                int64    `json:"at"`
	CPU               *float64 `json:"cpu,omitempty"`
	Memory            *float64 `json:"memory,omitempty"`
	Disk              *float64 `json:"disk,omitempty"`
	Upload            *float64 `json:"upload,omitempty"`
	Download          *float64 `json:"download,omitempty"`
	Load1             *float64 `json:"load1,omitempty"`
	Processes         *float64 `json:"processes,omitempty"`
	Cloudflare        *float64 `json:"cloudflare,omitempty"`
	AliDNS            *float64 `json:"alidns,omitempty"`
	CloudflareFailure *float64 `json:"cloudflare_failure,omitempty"`
	AliDNSFailure     *float64 `json:"alidns_failure,omitempty"`
}

func (r *TrafficRepository) SaveMonitoringPoints(ctx context.Context, points []MonitoringPoint) error {
	if len(points) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO monitoring_history
		(server_id, at, cpu, memory, disk, upload, download, load1, processes, cloudflare, alidns, cloudflare_failure, alidns_failure)
		SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
		WHERE EXISTS (SELECT 1 FROM remote_servers WHERE id = ? AND deleted_at IS NULL)
		  AND EXISTS (SELECT 1 FROM installed_plugins WHERE id = 'monitoring')
		  AND COALESCE((SELECT value FROM system_settings WHERE key = 'monitoring_enabled'), '1') = '1'
		ON CONFLICT(server_id, at) DO UPDATE SET
			cpu = COALESCE(excluded.cpu, cpu), memory = COALESCE(excluded.memory, memory),
			disk = COALESCE(excluded.disk, disk), upload = COALESCE(excluded.upload, upload),
			download = COALESCE(excluded.download, download),
			load1 = COALESCE(excluded.load1, load1), processes = COALESCE(excluded.processes, processes),
			cloudflare = CASE WHEN excluded.cloudflare_failure IS NULL THEN cloudflare ELSE excluded.cloudflare END,
			alidns = CASE WHEN excluded.alidns_failure IS NULL THEN alidns ELSE excluded.alidns END,
			cloudflare_failure = COALESCE(excluded.cloudflare_failure, cloudflare_failure),
			alidns_failure = COALESCE(excluded.alidns_failure, alidns_failure)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, p := range points {
		if _, err := stmt.ExecContext(ctx, p.ServerID, p.At, p.CPU, p.Memory, p.Disk, p.Upload, p.Download,
			p.Load1, p.Processes, p.Cloudflare, p.AliDNS, p.CloudflareFailure, p.AliDNSFailure, p.ServerID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *TrafficRepository) MonitoringHistory(ctx context.Context, serverID, from, to, step int64) ([]MonitoringPoint, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT at / ? * ? AS bucket, AVG(cpu), AVG(memory), AVG(disk),
		AVG(upload), AVG(download), AVG(load1), AVG(processes), AVG(cloudflare), AVG(alidns), AVG(cloudflare_failure), AVG(alidns_failure)
		FROM monitoring_history WHERE server_id = ? AND at >= ? AND at < ?
		GROUP BY bucket ORDER BY bucket`, step, step, serverID, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	points := []MonitoringPoint{}
	for rows.Next() {
		var p MonitoringPoint
		if err := rows.Scan(&p.At, &p.CPU, &p.Memory, &p.Disk, &p.Upload, &p.Download,
			&p.Load1, &p.Processes, &p.Cloudflare, &p.AliDNS, &p.CloudflareFailure, &p.AliDNSFailure); err != nil {
			return nil, err
		}
		points = append(points, p)
	}
	return points, rows.Err()
}

func (r *TrafficRepository) LatestMonitoringPerformance(ctx context.Context, serverID int64) (MonitoringPoint, error) {
	var point MonitoringPoint
	err := r.db.QueryRowContext(ctx, `SELECT at, cpu, memory, disk, load1 FROM monitoring_history
		WHERE server_id = ? AND (cpu IS NOT NULL OR memory IS NOT NULL OR disk IS NOT NULL OR load1 IS NOT NULL)
		ORDER BY at DESC LIMIT 1`, serverID).Scan(&point.At, &point.CPU, &point.Memory, &point.Disk, &point.Load1)
	return point, err
}

func (r *TrafficRepository) PruneMonitoringHistory(ctx context.Context, before int64) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM monitoring_history WHERE at < ?`, before); err != nil {
		return err
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM monitoring_ping_history WHERE at < ?`, before)
	return err
}
