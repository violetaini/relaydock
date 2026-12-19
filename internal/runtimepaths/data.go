// Package runtimepaths centralizes process-local storage locations shared by
// the control plane and its isolated update helper.
package runtimepaths

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/violetaini/relaydock/internal/envcompat"
)

// DataDirectory returns the directory containing the control plane database
// and persistent keys. Both the main service and update helper must use this
// resolver so a rollback snapshots the database the service actually opens.
func DataDirectory() (string, error) {
	if configured := strings.TrimSpace(envcompat.Get("DATA_DIR")); configured != "" {
		if !filepath.IsAbs(configured) {
			return "", errors.New("ARCWAY_DATA_DIR must be an absolute path")
		}
		return filepath.Clean(configured), nil
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.Join(workingDirectory, "data"), nil
}

// DatabasePath resolves the SQLite database inside dataDirectory with
// rename-phase-3 dual detection: an existing relaydock.db wins, an
// existing legacy arcway.db keeps being used (no forced migration of
// live installs), and a fresh directory gets relaydock.db.
func DatabasePath(dataDirectory string) string {
	if _, err := os.Stat(filepath.Join(dataDirectory, "relaydock.db")); err == nil {
		return filepath.Join(dataDirectory, "relaydock.db")
	}
	if _, err := os.Stat(filepath.Join(dataDirectory, "arcway.db")); err == nil {
		return filepath.Join(dataDirectory, "arcway.db")
	}
	return filepath.Join(dataDirectory, "relaydock.db")
}

// MasterKeyPath is DatabasePath's counterpart for the master identity key.
// The key content is never rewritten; only the filename differs for fresh
// installs.
func MasterKeyPath(dataDirectory string) string {
	if _, err := os.Stat(filepath.Join(dataDirectory, "relaydock_master.key")); err == nil {
		return filepath.Join(dataDirectory, "relaydock_master.key")
	}
	if _, err := os.Stat(filepath.Join(dataDirectory, "arcway_master.key")); err == nil {
		return filepath.Join(dataDirectory, "arcway_master.key")
	}
	return filepath.Join(dataDirectory, "relaydock_master.key")
}
