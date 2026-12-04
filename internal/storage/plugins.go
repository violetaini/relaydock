package storage

import "context"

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

func (r *TrafficRepository) InstallPlugin(ctx context.Context, founder string, plugin InstalledPlugin, archive []byte) (bool, error) {
	res, err := r.db.ExecContext(ctx, `INSERT INTO installed_plugins
		(id, version, name, publisher, description, capability, archive)
		SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (`+activeFounderSQL+`)
		ON CONFLICT(id) DO NOTHING`, plugin.ID, plugin.Version, plugin.Name, plugin.Publisher, plugin.Description, plugin.Capability, archive, founder)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *TrafficRepository) RemovePlugin(ctx context.Context, founder, id string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `DELETE FROM installed_plugins WHERE id = ? AND EXISTS (`+activeFounderSQL+`)`, id, founder)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (r *TrafficRepository) InstalledPluginArchive(ctx context.Context, id string) (version string, archive []byte, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT version, archive FROM installed_plugins WHERE id = ?`, id).Scan(&version, &archive)
	return
}

func (r *TrafficRepository) ReplaceInstalledPluginArchive(ctx context.Context, id, previous, version string, archive []byte) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		"UPDATE installed_plugins SET version = ?, archive = ? WHERE id = ? AND version = ?",
		version, archive, id, previous)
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
