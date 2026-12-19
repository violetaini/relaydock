package runtimepaths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDataDirectoryUsesAbsoluteEnvironmentOverride(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "arcway-data")
	t.Setenv("ARCWAY_DATA_DIR", directory)

	got, err := DataDirectory()
	if err != nil {
		t.Fatalf("DataDirectory() error = %v", err)
	}
	if got != directory {
		t.Fatalf("DataDirectory() = %q, want %q", got, directory)
	}
}

func TestDataDirectoryRejectsRelativeEnvironmentOverride(t *testing.T) {
	t.Setenv("ARCWAY_DATA_DIR", "relative-data")
	if _, err := DataDirectory(); err == nil {
		t.Fatal("DataDirectory() accepted a relative directory")
	}
}

func TestDatabasePathDualDetection(t *testing.T) {
	dir := t.TempDir()
	if got := DatabasePath(dir); filepath.Base(got) != "relaydock.db" {
		t.Fatalf("fresh dir = %s, want relaydock.db", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "arcway.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DatabasePath(dir); filepath.Base(got) != "arcway.db" {
		t.Fatalf("legacy dir = %s, want arcway.db", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "relaydock.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DatabasePath(dir); filepath.Base(got) != "relaydock.db" {
		t.Fatalf("both present = %s, want relaydock.db", got)
	}
}

func TestMasterKeyPathDualDetection(t *testing.T) {
	dir := t.TempDir()
	if got := MasterKeyPath(dir); filepath.Base(got) != "relaydock_master.key" {
		t.Fatalf("fresh dir = %s, want relaydock_master.key", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "arcway_master.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := MasterKeyPath(dir); filepath.Base(got) != "arcway_master.key" {
		t.Fatalf("legacy dir = %s, want arcway_master.key", got)
	}
}
