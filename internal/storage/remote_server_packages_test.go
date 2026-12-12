package storage

import (
	"errors"
	"testing"
	"time"
)

func TestPermanentServerDeleteDetachesOnlyTargetPackageEntries(t *testing.T) {
	repo, ctx, server, node := seedDirectNodeGrantTest(t)
	peer := RemoteServer{Name: "peer", Token: "peer-token", Status: RemoteServerStatusConnected, XrayMode: "embedded"}
	if err := repo.CreateRemoteServer(ctx, &peer); err != nil {
		t.Fatal(err)
	}
	other, err := repo.CreateNode(ctx, Node{Username: "admin", NodeName: "Peer", RawURL: "vless://peer@example.test", OriginalServer: peer.Name, Protocol: "vless", InboundTag: "peer-in", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	pkgID, err := repo.CreatePackage(ctx, Package{
		Name: "mixed", Nodes: []int64{node.ID, other.ID},
		ServerGrants:      []PackageServerGrant{{ServerID: server.ID}, {ServerID: peer.ID, MaxActiveNodes: 3}},
		NodeMultipliers:   map[int64]float64{node.ID: 2, other.ID: 3},
		NodeSpeedLimits:   map[int64]float64{node.ID: 4, other.ID: 5},
		NodeTrafficLimits: map[int64]float64{node.ID: 6, other.ID: 7},
		NodeDeviceLimits:  map[int64]int{node.ID: 8, other.ID: 9},
		OutboundPolicies: []PackageOutboundRule{
			{ScopeMode: "selected", NodeIDs: []int64{node.ID}, ServerIDs: []int64{server.ID, peer.ID}},
			{ScopeMode: "selected", NodeIDs: []int64{other.ID}},
		},
		OutboundScopeMode: "selected", OutboundNodeIDs: []int64{node.ID, other.ID}, OutboundServerIDs: []int64{server.ID, peer.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	onlyID, err := repo.CreatePackage(ctx, Package{Name: "fixed only", Nodes: []int64{node.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.AssignPackageToUser(ctx, "alice", onlyID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false, 0); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteRemoteServer(ctx, server.ID); !errors.Is(err, ErrRemoteServerPackageReference) {
		t.Fatalf("ordinary deletion: %v", err)
	}
	if _, err := repo.db.ExecContext(ctx, `CREATE TRIGGER fail_server_delete BEFORE DELETE ON remote_servers BEGIN SELECT RAISE(ABORT,'test rollback'); END`); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteRemoteServerAndDetachPackages(ctx, server.ID); err == nil {
		t.Fatal("expected rollback")
	}
	if pkg, err := repo.GetPackage(ctx, pkgID); err != nil || len(pkg.Nodes) != 2 || len(pkg.ServerGrants) != 2 {
		t.Fatalf("package changed on failure: %+v %v", pkg, err)
	}
	if _, err := repo.db.ExecContext(ctx, `DROP TRIGGER fail_server_delete`); err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteRemoteServerAndDetachPackages(ctx, server.ID); err != nil {
		t.Fatal(err)
	}
	pkg, err := repo.GetPackage(ctx, pkgID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Nodes) != 1 || pkg.Nodes[0] != other.ID || len(pkg.ServerGrants) != 1 || pkg.ServerGrants[0].ServerID != peer.ID || pkg.ServerGrants[0].MaxActiveNodes != 3 ||
		len(pkg.NodeMultipliers) != 1 || pkg.NodeMultipliers[other.ID] != 3 || len(pkg.NodeSpeedLimits) != 1 || pkg.NodeSpeedLimits[other.ID] != 5 ||
		len(pkg.NodeTrafficLimits) != 1 || pkg.NodeTrafficLimits[other.ID] != 7 || len(pkg.NodeDeviceLimits) != 1 || pkg.NodeDeviceLimits[other.ID] != 9 ||
		len(pkg.OutboundNodeIDs) != 1 || pkg.OutboundNodeIDs[0] != other.ID || len(pkg.OutboundServerIDs) != 1 || pkg.OutboundServerIDs[0] != peer.ID {
		t.Fatalf("unexpected remaining package: %+v", pkg)
	}
	if len(pkg.OutboundPolicies) != 2 || pkg.OutboundPolicies[0].ScopeMode != "selected" || len(pkg.OutboundPolicies[0].NodeIDs) != 0 ||
		len(pkg.OutboundPolicies[0].ServerIDs) != 1 || pkg.OutboundPolicies[0].ServerIDs[0] != peer.ID || !pkg.OutboundPolicies[1].AppliesToNode(other.ID) {
		t.Fatalf("unexpected outbound scopes: %+v", pkg.OutboundPolicies)
	}
	if pkg, err := repo.GetPackage(ctx, onlyID); err != nil || len(pkg.Nodes) != 0 || len(pkg.ServerGrants) != 0 {
		t.Fatalf("last node: %+v %v", pkg, err)
	}
	if users, err := repo.ListActiveUsernamesByPackageID(ctx, onlyID); err != nil || len(users) != 1 || users[0] != "alice" {
		t.Fatalf("assignment: %v %v", users, err)
	}
}

func TestPermanentServerDeleteDoesNotBypassDirectGrant(t *testing.T) {
	repo, ctx, server, node := seedDirectNodeGrantTest(t)
	if _, err := repo.CreatePackage(ctx, Package{Name: "fixed", Nodes: []int64{node.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.UpsertManualUserNodeGrant(ctx, "alice", node.ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := repo.ValidateRemoteServerDeletion(ctx, server.ID); err == nil || errors.Is(err, ErrRemoteServerPackageReference) {
		t.Fatalf("masked direct grant: %v", err)
	}
	if err := repo.DeleteRemoteServerAndDetachPackages(ctx, server.ID); err == nil {
		t.Fatal("bypassed active grant")
	}
}
