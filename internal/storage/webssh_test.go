package storage

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestInstallationFounderStaysPinnedAcrossRenameDeletionAndRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	repo, err := NewTrafficRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { repo.Close() }()
	create := func(name string) {
		t.Helper()
		if err := repo.CreateUser(ctx, name, "", "", "unused", RoleAdmin, ""); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string, want bool) {
		t.Helper()
		if got, err := repo.IsInstallationFounder(ctx, name); err != nil || got != want {
			t.Fatalf("founder %q = %v, %v; want %v", name, got, err, want)
		}
	}
	create("first")
	create("second")
	if err := repo.UpdateUserStatus(ctx, "first", false); err != nil {
		t.Fatal(err)
	}
	check("first", true)
	check("second", false)
	if err := repo.RenameUser(ctx, "first", "renamed"); err != nil {
		t.Fatal(err)
	}
	check("renamed", true)
	if _, err := repo.db.ExecContext(ctx, `DELETE FROM users WHERE username = ?`, "renamed"); err != nil {
		t.Fatal(err)
	}
	create("renamed")
	repo.Close()
	repo, err = NewTrafficRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	check("renamed", false)
	check("second", false)
}

func TestWebSSHMigrationPinsEarliestExistingAdminAndPersistsNodeOverride(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "test.db")
	repo, err := NewTrafficRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { repo.Close() }()
	// Simulate an existing installation with no prior founder marker.
	if _, err := repo.db.Exec(`DROP TRIGGER pin_founder_on_admin_insert;
		DROP TRIGGER pin_founder_on_admin_promotion;
		INSERT INTO users (username, password_hash, role, is_active, created_at)
		VALUES ('later', '', 'admin', 1, '2026-01-02'), ('earliest', '', 'admin', 0, '2026-01-01');`); err != nil {
		t.Fatal(err)
	}
	node := RemoteServer{Name: "fixture", Token: "webssh-fixture"}
	if err := repo.CreateRemoteServer(ctx, &node); err != nil {
		t.Fatal(err)
	}
	repo.Close()
	repo, err = NewTrafficRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := repo.IsInstallationFounder(ctx, "earliest"); err != nil || !got {
		t.Fatalf("legacy founder = %v, %v", got, err)
	}
	if enabled, _, err := repo.WebSSHEnabled(ctx, node.ID); !errors.Is(err, sql.ErrNoRows) || enabled || node.ID <= 0 {
		t.Fatalf("legacy node with no plugin = %v, %v (id %d)", enabled, err, node.ID)
	}
	if updated, err := repo.SetWebSSHEnabled(ctx, "later", node.ID, false); err != nil || updated {
		t.Fatalf("ordinary admin changed the node setting: %v, %v", updated, err)
	}
	if updated, err := repo.SetWebSSHEnabled(ctx, "earliest", node.ID, false); err != nil || updated {
		t.Fatalf("inactive founder changed the node setting: %v, %v", updated, err)
	}
	if err := repo.UpdateUserStatus(ctx, "earliest", true); err != nil {
		t.Fatal(err)
	}
	plugin := InstalledPlugin{ID: "webssh", Version: "1.0.0", Capability: "webssh.v1", Name: "fixture"}
	if created, err := repo.InstallPlugin(ctx, "earliest", plugin, []byte("fixture archive")); err != nil || !created {
		t.Fatalf("active founder could not install: %v, %v", created, err)
	}
	if enabled, nodeEnabled, err := repo.WebSSHEnabled(ctx, node.ID); err != nil || !enabled || !nodeEnabled {
		t.Fatalf("installed plugin node defaults = %v, %v, %v", enabled, nodeEnabled, err)
	}
	if updated, err := repo.SetWebSSHEnabled(ctx, "earliest", node.ID, false); err != nil || !updated {
		t.Fatalf("active founder could not disable WebSSH: %v, %v", updated, err)
	}
	repo.Close()
	repo, err = NewTrafficRepository(path)
	if err != nil {
		t.Fatal(err)
	}
	if enabled, nodeEnabled, err := repo.WebSSHEnabled(ctx, node.ID); err != nil || !enabled || nodeEnabled {
		t.Fatalf("node override lost after restart: %v, %v, %v", enabled, nodeEnabled, err)
	}
	federated := RemoteServer{Name: "shared-node", Token: "shared-tok"}
	if err := repo.CreateRemoteServer(ctx, &federated); err != nil {
		t.Fatal(err)
	}
	if err := repo.SetFederatedServer(ctx, federated.ID, "https://owner.example", "share-tok", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.WebSSHEnabled(ctx, federated.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows for federated server WebSSH lookup, got %v", err)
	}
	if updated, err := repo.SetWebSSHEnabled(ctx, "earliest", federated.ID, false); err != nil || updated {
		t.Fatalf("federated server should not be writable by WebSSH toggle: %v, %v", updated, err)
	}
}
