// Package envcompat reads RelayDock configuration from the environment
// with legacy Arcway names as fallback (rename phase 2: dual recognition).
// RELAYDOCK_<name> wins when set (even to an empty value is NOT treated as
// set; empty falls through to the legacy name, matching os.Getenv usage).
package envcompat

import (
	"os"
	"strings"
)

// Get returns RELAYDOCK_<suffix> if non-empty, else ARCWAY_<suffix>.
// suffix is the part after the prefix, e.g. Get("WEB_ROOT").
func Get(suffix string) string {
	if value := os.Getenv("RELAYDOCK_" + suffix); value != "" {
		return value
	}
	return os.Getenv("ARCWAY_" + suffix)
}

// Lookup reports the first non-empty of RELAYDOCK_<suffix>, ARCWAY_<suffix>.
func Lookup(suffix string) (string, bool) {
	if value, ok := os.LookupEnv("RELAYDOCK_" + suffix); ok && strings.TrimSpace(value) != "" {
		return value, true
	}
	if value, ok := os.LookupEnv("ARCWAY_" + suffix); ok && strings.TrimSpace(value) != "" {
		return value, true
	}
	return "", false
}
