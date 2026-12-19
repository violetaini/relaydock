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
// rename-phase-3 dual detection. A fresh directory gets relaydock.db and
// a legacy-only directory keeps arcway.db (no forced migration). When
// BOTH exist the larger file wins: a stale empty relaydock.db left by an
// old experiment must never shadow the live legacy database (this bit a
// real deployment in v0.6.147).
func DatabasePath(dataDirectory string) string {
	relaydockPath := filepath.Join(dataDirectory, "relaydock.db")
	legacyPath := filepath.Join(dataDirectory, "arcway.db")
	relaydockInfo, relaydockErr := os.Stat(relaydockPath)
	legacyInfo, legacyErr := os.Stat(legacyPath)
	switch {
	case relaydockErr == nil && legacyErr == nil:
		if legacyInfo.Size() > relaydockInfo.Size() {
			return legacyPath
		}
		return relaydockPath
	case legacyErr == nil:
		return legacyPath
	default:
		return relaydockPath
	}
}

// MasterKeyPath is DatabasePath's counterpart for the master identity key.
// The key content is never rewritten; only the filename differs for fresh
// installs.
func MasterKeyPath(dataDirectory string) string {
	// When both exist the legacy key is the original that encrypted the
	// stored secrets; a stray relaydock_master.key must not shadow it.
	if _, err := os.Stat(filepath.Join(dataDirectory, "arcway_master.key")); err == nil {
		return filepath.Join(dataDirectory, "arcway_master.key")
	}
	return filepath.Join(dataDirectory, "relaydock_master.key")
}
