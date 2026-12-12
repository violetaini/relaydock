package storage

import (
	"context"
	"fmt"
	"time"
)

const intradayBucketSeconds = 300

func (r *TrafficRepository) migrateIntradayTraffic() error {
	// The source triggers run only on counter ingestion. Cycle resets, server
	// offsets and initial baselines never produce an intraday increment.
	const schema = `
CREATE TABLE IF NOT EXISTS traffic_intraday (
    username TEXT NOT NULL,
    bucket_at INTEGER NOT NULL,
    used_bytes INTEGER NOT NULL,
    PRIMARY KEY (username, bucket_at)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_traffic_intraday_bucket ON traffic_intraday(bucket_at);
INSERT OR IGNORE INTO system_settings(key, value) VALUES ('traffic_intraday_started_at', CAST(unixepoch() AS TEXT));

DROP TRIGGER IF EXISTS traffic_intraday_system;
CREATE TRIGGER traffic_intraday_system
AFTER UPDATE OF system_last_seen_rx, system_last_seen_tx ON remote_servers
WHEN NEW.deleted_at IS NULL AND NEW.traffic_source = 'system' AND
     (NEW.system_rx_cycle > OLD.system_rx_cycle OR NEW.system_tx_cycle > OLD.system_tx_cycle)
BEGIN
    INSERT INTO traffic_intraday(username, bucket_at, used_bytes)
    SELECT '', (unixepoch() / 300) * 300, delta FROM (
        SELECT CASE NEW.traffic_stats_mode
            WHEN 'upload' THEN NEW.system_tx_cycle - OLD.system_tx_cycle
            WHEN 'download' THEN NEW.system_rx_cycle - OLD.system_rx_cycle
            WHEN 'max' THEN MAX(NEW.system_rx_cycle, NEW.system_tx_cycle) - MAX(OLD.system_rx_cycle, OLD.system_tx_cycle)
            ELSE (NEW.system_rx_cycle - OLD.system_rx_cycle) + (NEW.system_tx_cycle - OLD.system_tx_cycle)
        END AS delta
    ) WHERE delta > 0
    ON CONFLICT(username, bucket_at) DO UPDATE SET used_bytes = used_bytes +
        MIN(excluded.used_bytes, 9223372036854775807 - used_bytes);
END;

DROP TRIGGER IF EXISTS traffic_intraday_xray;
CREATE TRIGGER traffic_intraday_xray
AFTER UPDATE OF last_uplink, last_downlink ON node_traffic
WHEN (NEW.uplink > OLD.uplink OR NEW.downlink > OLD.downlink)
BEGIN
    INSERT INTO traffic_intraday(username, bucket_at, used_bytes)
    SELECT '', (unixepoch() / 300) * 300, delta FROM (
        SELECT CASE traffic_stats_mode
            WHEN 'upload' THEN NEW.uplink - OLD.uplink
            WHEN 'download' THEN NEW.downlink - OLD.downlink
            WHEN 'max' THEN (
                SELECT MAX(up, down) - MAX(up - (NEW.uplink - OLD.uplink), down - (NEW.downlink - OLD.downlink))
                FROM (SELECT SUM(uplink) AS up, SUM(downlink) AS down FROM node_traffic WHERE server_id = NEW.server_id)
            )
            ELSE (NEW.uplink - OLD.uplink) + (NEW.downlink - OLD.downlink)
        END AS delta
        FROM remote_servers WHERE id = NEW.server_id AND deleted_at IS NULL AND COALESCE(traffic_source, 'xray') != 'system'
    ) WHERE delta > 0
    ON CONFLICT(username, bucket_at) DO UPDATE SET used_bytes = used_bytes +
        MIN(excluded.used_bytes, 9223372036854775807 - used_bytes);
END;

CREATE TRIGGER IF NOT EXISTS traffic_intraday_user_rename AFTER UPDATE OF username ON users
WHEN NEW.username != OLD.username
BEGIN
    UPDATE traffic_intraday SET username = NEW.username WHERE username = OLD.username;
END;
CREATE TRIGGER IF NOT EXISTS traffic_intraday_user_delete AFTER DELETE ON users
BEGIN
    DELETE FROM traffic_intraday WHERE username = OLD.username;
END;`
	if _, err := r.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate intraday traffic: %w", err)
	}
	return nil
}

// Record only collected billable deltas. Keep this in the same transaction as
// the per-email counters, just like the daily billing rollup.
func recordUserIntradayTraffic(ctx context.Context, q trafficReadWriter, username string, at time.Time, billedBytes int64) error {
	_, err := q.ExecContext(ctx, `
INSERT INTO traffic_intraday(username, bucket_at, used_bytes)
SELECT ?, ?, ? FROM users WHERE username = ? AND role = ?
ON CONFLICT(username, bucket_at) DO UPDATE SET used_bytes = used_bytes +
    MIN(excluded.used_bytes, 9223372036854775807 - used_bytes)`,
		username, at.Unix()/intradayBucketSeconds*intradayBucketSeconds, billedBytes, username, RoleUser)
	return err
}

type IntradayTrafficPoint struct {
	At        int64 `json:"at"`
	UsedBytes int64 `json:"used_bytes"`
}

func (r *TrafficRepository) ListIntradayTraffic(ctx context.Context, username string, from, to time.Time) (int64, []IntradayTrafficPoint, error) {
	var recordingSince int64
	err := r.db.QueryRowContext(ctx, `SELECT CAST(value AS INTEGER) FROM system_settings WHERE key = 'traffic_intraday_started_at'`).Scan(&recordingSince)
	if err != nil {
		return 0, nil, err
	}
	rows, err := r.db.QueryContext(ctx, `SELECT bucket_at, used_bytes FROM traffic_intraday WHERE username = ? AND bucket_at >= ? AND bucket_at < ? ORDER BY bucket_at`, username, from.Unix()/intradayBucketSeconds*intradayBucketSeconds, to.Unix())
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	points := make([]IntradayTrafficPoint, 0)
	for rows.Next() {
		var point IntradayTrafficPoint
		if err := rows.Scan(&point.At, &point.UsedBytes); err != nil {
			return 0, nil, err
		}
		points = append(points, point)
	}
	return recordingSince, points, rows.Err()
}

func (r *TrafficRepository) PruneIntradayTraffic(ctx context.Context, now time.Time) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM traffic_intraday WHERE bucket_at < ?`, now.Add(-72*time.Hour).Unix())
	return err
}
