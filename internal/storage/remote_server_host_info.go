package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// RemoteServerHostInfo stores static host OS and hardware attributes reported by an agent.
type RemoteServerHostInfo struct {
	ServerID  int64
	OSName    string
	OSVersion string
	HostArch  string
	CPUModel  string
	CPUCores  int
}

func (r *TrafficRepository) migrateHostInfo() error {
	_, err := r.db.Exec(`
CREATE TABLE IF NOT EXISTS remote_server_host_info (
	server_id INTEGER PRIMARY KEY,
	os_name TEXT NOT NULL DEFAULT '',
	os_version TEXT NOT NULL DEFAULT '',
	host_arch TEXT NOT NULL DEFAULT '',
	cpu_model TEXT NOT NULL DEFAULT '',
	cpu_cores INTEGER NOT NULL DEFAULT 0,
	updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);`)
	return err
}

// UpsertRemoteServerHostInfo persists non-empty host metadata fields for a server without
// touching the wide remote_servers table schema or clearing fields omitted by legacy agents.
func (r *TrafficRepository) UpsertRemoteServerHostInfo(ctx context.Context, serverID int64, info RemoteServerHostInfo) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if serverID <= 0 {
		return errors.New("server_id is required")
	}
	info.OSName = strings.TrimSpace(info.OSName)
	info.OSVersion = strings.TrimSpace(info.OSVersion)
	info.HostArch = strings.TrimSpace(info.HostArch)
	info.CPUModel = strings.TrimSpace(info.CPUModel)
	if info.CPUCores < 0 {
		info.CPUCores = 0
	}
	if info.OSName == "" && info.OSVersion == "" && info.HostArch == "" && info.CPUModel == "" && info.CPUCores == 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
INSERT INTO remote_server_host_info (server_id, os_name, os_version, host_arch, cpu_model, cpu_cores, updated_at)
VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
ON CONFLICT(server_id) DO UPDATE SET
	os_name    = CASE WHEN excluded.os_name <> '' THEN excluded.os_name ELSE remote_server_host_info.os_name END,
	os_version = CASE WHEN excluded.os_version <> '' THEN excluded.os_version ELSE remote_server_host_info.os_version END,
	host_arch  = CASE WHEN excluded.host_arch <> '' THEN excluded.host_arch ELSE remote_server_host_info.host_arch END,
	cpu_model  = CASE WHEN excluded.cpu_model <> '' THEN excluded.cpu_model ELSE remote_server_host_info.cpu_model END,
	cpu_cores  = CASE WHEN excluded.cpu_cores > 0 THEN excluded.cpu_cores ELSE remote_server_host_info.cpu_cores END,
	updated_at = CURRENT_TIMESTAMP`,
		serverID, info.OSName, info.OSVersion, info.HostArch, info.CPUModel, info.CPUCores)
	if err != nil {
		return err
	}
	if inferred := inferInstallPlatformFromOS(info.OSName); inferred != "" {
		if _, err := r.db.ExecContext(ctx, `
UPDATE remote_servers
SET install_platform = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ? AND deleted_at IS NULL AND COALESCE(install_platform, '') <> ?`,
			inferred, serverID, inferred); err != nil {
			return err
		}
	}
	return nil
}

func inferInstallPlatformFromOS(osName string) string {
	lower := strings.ToLower(strings.TrimSpace(osName))
	if lower == "" {
		return ""
	}
	switch {
	case strings.Contains(lower, "windows"):
		return "windows"
	case strings.Contains(lower, "openwrt"),
		strings.Contains(lower, "istoreos"),
		strings.Contains(lower, "immortalwrt"),
		strings.Contains(lower, "lede"):
		return "openwrt"
	default:
		return "linux"
	}
}

// GetRemoteServerHostInfo returns persisted host metadata for a single server if available.
func (r *TrafficRepository) GetRemoteServerHostInfo(ctx context.Context, serverID int64) (RemoteServerHostInfo, bool, error) {
	if r == nil || r.db == nil || serverID <= 0 {
		return RemoteServerHostInfo{}, false, nil
	}
	var info RemoteServerHostInfo
	info.ServerID = serverID
	err := r.db.QueryRowContext(ctx, `
SELECT os_name, os_version, host_arch, cpu_model, cpu_cores
FROM remote_server_host_info
WHERE server_id = ?`, serverID).Scan(&info.OSName, &info.OSVersion, &info.HostArch, &info.CPUModel, &info.CPUCores)
	if err == sql.ErrNoRows {
		return RemoteServerHostInfo{}, false, nil
	}
	if err != nil {
		return RemoteServerHostInfo{}, false, err
	}
	return info, true, nil
}

// GetRemoteServerHostInfoMap loads all persisted host metadata keyed by server_id.
func (r *TrafficRepository) GetRemoteServerHostInfoMap(ctx context.Context) (map[int64]RemoteServerHostInfo, error) {
	if r == nil || r.db == nil {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
SELECT server_id, os_name, os_version, host_arch, cpu_model, cpu_cores
FROM remote_server_host_info`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]RemoteServerHostInfo)
	for rows.Next() {
		var info RemoteServerHostInfo
		if err := rows.Scan(&info.ServerID, &info.OSName, &info.OSVersion, &info.HostArch, &info.CPUModel, &info.CPUCores); err != nil {
			return nil, err
		}
		out[info.ServerID] = info
	}
	return out, rows.Err()
}
