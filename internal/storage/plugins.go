package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

type InstalledPlugin struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Name        string `json:"name"`
	Publisher   string `json:"publisher"`
	Description string `json:"description"`
	Capability  string `json:"capability"`
}

const activeFounderSQL = `SELECT 1 FROM users WHERE username = ? AND installation_founder = 1 AND is_active = 1 AND role = 'admin'`

func (r *TrafficRepository) InstalledPlugins(ctx context.Context) ([]InstalledPlugin, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, version, name, publisher, description, capability FROM installed_plugins ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var plugins []InstalledPlugin
	for rows.Next() {
		var plugin InstalledPlugin
		if err := rows.Scan(&plugin.ID, &plugin.Version, &plugin.Name, &plugin.Publisher, &plugin.Description, &plugin.Capability); err != nil {
			return nil, err
		}
		plugins = append(plugins, plugin)
	}
	return plugins, rows.Err()
}

func archiveSHA256(archive []byte) string {
	sum := sha256.Sum256(archive)
	return hex.EncodeToString(sum[:])
}

func (r *TrafficRepository) InstallPlugin(ctx context.Context, founder string, plugin InstalledPlugin, archive []byte) (bool, error) {
	res, err := r.db.ExecContext(ctx, `INSERT INTO installed_plugins
		(id, version, name, publisher, description, capability, sha256, archive)
		SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (`+activeFounderSQL+`)
		ON CONFLICT(id) DO NOTHING`,
		plugin.ID, plugin.Version, plugin.Name, plugin.Publisher, plugin.Description, plugin.Capability, archiveSHA256(archive), archive, founder)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *TrafficRepository) RemovePlugin(ctx context.Context, founder, id string) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM installed_plugins WHERE id = ? AND EXISTS (`+activeFounderSQL+`)`, id, founder)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return false, err
	}
	if id == MonitoringPluginID {
		if _, err := tx.ExecContext(ctx, `DELETE FROM system_settings WHERE key IN ('monitoring_enabled', 'monitoring_public')`); err != nil {
			return false, err
		}
	}
	if id == StreamingPluginID {
		if _, err := tx.ExecContext(ctx, `DELETE FROM system_settings WHERE key IN ('streaming_enabled', 'streaming_public')`); err != nil {
			return false, err
		}
	}
	err = tx.Commit()
	return err == nil, err
}

func (r *TrafficRepository) InstalledPluginArchive(ctx context.Context, id string) (version, digest string, archive []byte, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT version, sha256, archive FROM installed_plugins WHERE id = ?`, id).Scan(&version, &digest, &archive)
	return
}

func (r *TrafficRepository) ReplaceInstalledPlugin(ctx context.Context, previous string, plugin InstalledPlugin, archive []byte) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE installed_plugins
		SET version = ?, name = ?, publisher = ?, description = ?, capability = ?, sha256 = ?, archive = ?
		WHERE id = ? AND version = ?`,
		plugin.Version, plugin.Name, plugin.Publisher, plugin.Description, plugin.Capability, archiveSHA256(archive), archive, plugin.ID, previous)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *TrafficRepository) InstalledPluginVersion(ctx context.Context, id string) (version string, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT version FROM installed_plugins WHERE id = ?`, id).Scan(&version)
	return
}

const pluginsAutoUpdateKey = "auto_update_plugins"

// GetPluginsAutoUpdateEnabled reports whether automatic updates for installed plugins are enabled (default true).
func (r *TrafficRepository) GetPluginsAutoUpdateEnabled(ctx context.Context) (bool, error) {
	return r.getBoolSystemSetting(ctx, pluginsAutoUpdateKey, true)
}

// SetPluginsAutoUpdateEnabled persists the installed-plugins auto-update preference.
func (r *TrafficRepository) SetPluginsAutoUpdateEnabled(ctx context.Context, enabled bool) error {
	return r.setBoolSystemSetting(ctx, pluginsAutoUpdateKey, enabled)
}
