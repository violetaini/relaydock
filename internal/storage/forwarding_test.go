package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/tunnelidentity"
)

func TestLegacyForwardedNodeMigrationUsesDesiredTunnelProvenance(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy-forwarded.db")
	repo, err := NewTrafficRepository(path)
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	if err := repo.CreateUser(ctx, "admin", "admin@example.test", "Admin", "hash", RoleAdmin, ""); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	server := RemoteServer{
		Name: "legacy-forward-edge", Token: "legacy-forward-token", Status: RemoteServerStatusConnected,
		IPAddress: "203.0.113.80", XrayMode: "embedded",
	}
	if err := repo.CreateRemoteServer(ctx, &server); err != nil {
		t.Fatalf("CreateRemoteServer: %v", err)
	}
	originServer := RemoteServer{
		Name: "legacy-forward-origin", Token: "legacy-origin-token", Status: RemoteServerStatusConnected,
		IPAddress: "198.51.100.80", XrayMode: "embedded",
	}
	if err := repo.CreateRemoteServer(ctx, &originServer); err != nil {
		t.Fatalf("CreateRemoteServer(origin): %v", err)
	}
	originConfig := `{"name":"origin-source","port":443,"server":"origin.example.test","type":"vless","uuid":"shared-source-uuid"}`
	if _, err := repo.CreateNode(ctx, Node{
		Username: "admin", NodeName: "origin-source", Protocol: "vless", ClashConfig: originConfig,
		ParsedConfig: originConfig, Enabled: true, Tag: "origin", OriginalServer: originServer.Name,
		InboundTag: "origin-vless",
	}); err != nil {
		t.Fatalf("CreateNode(origin source): %v", err)
	}

	createBoundNode := func(name, inboundTag string, port int, host, uuid string) Node {
		t.Helper()
		config, marshalErr := json.Marshal(map[string]any{
			"name": name, "type": "vless", "server": host,
			"port": port, "uuid": uuid,
		})
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		node, createErr := repo.CreateNode(ctx, Node{
			Username: "admin", NodeName: name, Protocol: "vless", ClashConfig: string(config),
			ParsedConfig: string(config), Enabled: true, Tag: "administrator-custom-label",
			OriginalServer: server.Name, InboundTag: inboundTag,
		})
		if createErr != nil {
			t.Fatalf("CreateNode(%s): %v", name, createErr)
		}
		return node
	}
	legacyClone := createBoundNode("legacy-clone", "customer-chosen-entry", 2443, server.IPAddress, "shared-source-uuid")
	ordinaryNode := createBoundNode("ordinary-node", "ordinary-vless", 2443, server.IPAddress, "ordinary-uuid")
	deletedTunnelNode := createBoundNode("deleted-tunnel-node", "removed-custom-entry", 2444, server.IPAddress, "shared-source-uuid")
	coincidentNode := createBoundNode("coincident-node", "coincident-custom-entry", 2555, server.IPAddress, "unrelated-import-uuid")
	wrongListenerNode := createBoundNode("wrong-listener-node", "wrong-listener-entry", 2666, "unrelated.example.test", "shared-source-uuid")

	tunnelJSON := json.RawMessage(`{"tag":"customer-chosen-entry","listen":"0.0.0.0","port":2443,"protocol":"tunnel","settings":{"address":"origin.example.test","port":443,"network":"tcp,udp"}}`)
	ordinaryJSON := json.RawMessage(`{"tag":"ordinary-vless","listen":"0.0.0.0","port":2443,"protocol":"vless","settings":{"clients":[]}}`)
	deletedTunnelJSON := json.RawMessage(`{"tag":"removed-custom-entry","listen":"0.0.0.0","port":2444,"protocol":"dokodemo-door","settings":{"address":"origin.example.test","port":443,"network":"tcp,udp"}}`)
	coincidentJSON := json.RawMessage(`{"tag":"coincident-custom-entry","listen":"0.0.0.0","port":2555,"protocol":"tunnel","settings":{"address":"origin.example.test","port":443,"network":"tcp,udp"}}`)
	wrongListenerJSON := json.RawMessage(`{"tag":"wrong-listener-entry","listen":"0.0.0.0","port":2666,"protocol":"tunnel","settings":{"address":"origin.example.test","port":443,"network":"tcp,udp"}}`)
	if _, err := repo.UpsertActiveDesiredInbound(ctx, server.ID, deletedTunnelNode.InboundTag, "deleted-generation",
		deletedTunnelJSON); err != nil {
		t.Fatalf("UpsertActiveDesiredInbound(deleted tunnel): %v", err)
	}
	if _, err := repo.MarkDesiredInboundDeleted(ctx, server.ID, deletedTunnelNode.InboundTag, "deleted-generation"); err != nil {
		t.Fatalf("MarkDesiredInboundDeleted: %v", err)
	}
	snapshot, err := json.Marshal(map[string]any{
		"inbounds":  []any{tunnelJSON, ordinaryJSON, deletedTunnelJSON, coincidentJSON, wrongListenerJSON},
		"outbounds": []any{},
	})
	if err != nil {
		t.Fatalf("marshal legacy Xray snapshot: %v", err)
	}
	if _, err := repo.UpsertCurrentXraySnapshot(ctx, server.ID, string(snapshot), XraySnapshotSourceMasterWrite); err != nil {
		t.Fatalf("UpsertCurrentXraySnapshot: %v", err)
	}
	offer, err := repo.CreateSelfServiceNodeOffer(ctx, legacyClone.ID, server.ID, "admin")
	if err != nil {
		t.Fatalf("CreateSelfServiceNodeOffer: %v", err)
	}
	ordinaryOffer, err := repo.CreateSelfServiceNodeOffer(ctx, ordinaryNode.ID, server.ID, "admin")
	if err != nil {
		t.Fatalf("CreateSelfServiceNodeOffer(ordinary): %v", err)
	}
	if err := repo.Close(); err != nil {
		t.Fatalf("close seed repository: %v", err)
	}

	repo, err = NewTrafficRepository(path)
	if err != nil {
		t.Fatalf("reopen repository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	assertNodeType := func(nodeID int64, want string) {
		t.Helper()
		node, getErr := repo.GetNodeByID(ctx, nodeID)
		if getErr != nil {
			t.Fatalf("GetNodeByID(%d): %v", nodeID, getErr)
		}
		if node.NodeType != want {
			t.Fatalf("node %d type = %q, want %q", nodeID, node.NodeType, want)
		}
		if node.Tag != "administrator-custom-label" {
			t.Fatalf("node %d tag = %q, migration changed mutable metadata", nodeID, node.Tag)
		}
	}
	assertNodeType(legacyClone.ID, "forwarded")
	assertNodeType(ordinaryNode.ID, "physical")
	assertNodeType(deletedTunnelNode.ID, "physical")
	assertNodeType(coincidentNode.ID, "physical")
	assertNodeType(wrongListenerNode.ID, "physical")
	storedOffer, err := repo.GetSelfServiceNodeOffer(ctx, offer.ID)
	if err != nil {
		t.Fatalf("GetSelfServiceNodeOffer: %v", err)
	}
	if storedOffer.Enabled {
		t.Fatal("legacy forwarded node offer remained enabled")
	}
	storedOrdinaryOffer, err := repo.GetSelfServiceNodeOffer(ctx, ordinaryOffer.ID)
	if err != nil {
		t.Fatalf("GetSelfServiceNodeOffer(ordinary): %v", err)
	}
	if !storedOrdinaryOffer.Enabled {
		t.Fatal("ordinary physical node offer was disabled")
	}
	if err := repo.migrateLegacyForwardedNodes(ctx); err != nil {
		t.Fatalf("idempotent migrateLegacyForwardedNodes: %v", err)
	}
	assertNodeType(legacyClone.ID, "forwarded")
}

type forwardingStorageFixture struct {
	repo    *TrafficRepository
	ctx     context.Context
	tunnel  *TunnelTemplate
	grant   *UserTunnelGrant
	servers []RemoteServer
}

func forwardingBillingModePtr(mode string) *string {
	return &mode
}

func newForwardingStorageFixture(t *testing.T) forwardingStorageFixture {
	t.Helper()
	repo, err := NewTrafficRepository(filepath.Join(t.TempDir(), "forwarding.db"))
	if err != nil {
		t.Fatalf("NewTrafficRepository: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	ctx := context.Background()
	for _, username := range []string{"admin", "alice", "bob"} {
		role := RoleUser
		if username == "admin" {
			role = RoleAdmin
		}
		if err := repo.CreateUser(ctx, username, username+"@example.test", username, "hash", role, ""); err != nil {
			t.Fatalf("CreateUser(%s): %v", username, err)
		}
	}
	servers := make([]RemoteServer, 2)
	for i := range servers {
		servers[i] = RemoteServer{Name: "edge-" + string(rune('a'+i)), Token: "token-" + string(rune('a'+i)), Status: RemoteServerStatusConnected, IPAddress: "203.0.113." + string(rune('1'+i)), XrayMode: "embedded"}
		if err := repo.CreateRemoteServer(ctx, &servers[i]); err != nil {
			t.Fatalf("CreateRemoteServer: %v", err)
		}
		if _, err := repo.UpdateRemoteServerXrayStatus(ctx, servers[i].ID, true, "test"); err != nil {
			t.Fatalf("UpdateRemoteServerXrayStatus: %v", err)
		}
	}
	tunnel, err := repo.CreateTunnelTemplate(ctx, TunnelTemplate{
		Name: "HK to US", State: TunnelStateActive, Network: ForwardNetworkTCP, BillingMode: ManagedBillingBoth,
		TrafficMultiplierMilli: 2000, AllowManagedTarget: true, PortRangeStart: 39000, PortRangeEnd: 40000, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{{ServerID: servers[0].ID}, {ServerID: servers[1].ID}},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate: %v", err)
	}
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	grant, err := repo.CreateUserTunnelGrant(ctx, UserTunnelGrant{
		Username: "alice", TunnelID: tunnel.ID, Enabled: true, StartsAt: now.Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 100,
		BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget:  true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateUserTunnelGrant: %v", err)
	}
	return forwardingStorageFixture{repo: repo, ctx: ctx, tunnel: tunnel, grant: grant, servers: servers}
}

func (f forwardingStorageFixture) createForward(t *testing.T, name string) *UserForwardRule {
	t.Helper()
	forward, err := f.repo.CreateUserForward(f.ctx, CreateUserForwardInput{
		Username: "alice", Name: name, GrantPublicID: f.grant.PublicID,
		TargetNodeID: 42, TargetHost: "198.51.100.42", TargetPort: 443,
		SourceCIDRs: []string{"198.51.100.0/24"}, EffectiveExpiresAt: f.grant.ExpiresAt,
		Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	return forward
}

func TestForwardingStorageOwnershipPortsAndIdentity(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	first := fixture.createForward(t, "first")
	second := fixture.createForward(t, "second")
	if len(first.Hops) != 2 || len(second.Hops) != 2 {
		t.Fatalf("unexpected hops: first=%d second=%d", len(first.Hops), len(second.Hops))
	}
	for i, hop := range first.Hops {
		if hop.ListenPort < 1024 || hop.ListenPort > 65535 {
			t.Fatalf("hop %d port=%d outside dedicated pool", i, hop.ListenPort)
		}
		if hop.ResourceID == "" || hop.ResourceTag != tunnelidentity.Tag(hop.ResourceID) {
			t.Fatalf("hop identity mismatch: %+v", hop)
		}
		if hop.ListenPort == second.Hops[i].ListenPort {
			t.Fatalf("server %d reused port %d", hop.ServerID, hop.ListenPort)
		}
		if i == 0 {
			if hop.ListenPort != first.AllocatedEntryPort || second.Hops[0].ListenPort != second.AllocatedEntryPort {
				t.Fatalf("hop 0 does not match allocated entry port: first=%+v second=%+v", first.Hops, second.Hops)
			}
		}
		if i < len(first.Hops)-1 && hop.NextPort != first.Hops[i+1].ListenPort {
			t.Fatalf("hop %d next port=%d want hop %d listen port %d", i, hop.NextPort, i+1, first.Hops[i+1].ListenPort)
		}
	}
	if _, err := fixture.repo.GetUserForward(fixture.ctx, first.PublicID, "bob"); !errors.Is(err, ErrUserForwardNotFound) {
		t.Fatalf("cross-user lookup error=%v, want not found", err)
	}
	audits, err := fixture.repo.ListForwardAudit(fixture.ctx, "alice", "user_forward", first.ID, 10)
	if err != nil || len(audits) != 1 || audits[0].Action != "create" {
		t.Fatalf("unexpected audit: %+v err=%v", audits, err)
	}
}

func TestTunnelGrantRequiresExplicitBillingMode(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	now := time.Now().UTC()
	base := UserTunnelGrant{
		Username: "bob", TunnelID: fixture.tunnel.ID, Enabled: true, StartsAt: now,
		MaxActiveForwards: 1, AllowManagedTarget: true, CreatedBy: "admin",
	}
	if _, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, base); !errors.Is(err, ErrForwardingInvalid) {
		t.Fatalf("nil billing mode error=%v want=%v", err, ErrForwardingInvalid)
	}
	empty := " "
	base.BillingModeOverride = &empty
	if _, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, base); !errors.Is(err, ErrForwardingInvalid) {
		t.Fatalf("empty billing mode error=%v want=%v", err, ErrForwardingInvalid)
	}
	base.BillingModeOverride = forwardingBillingModePtr(ManagedBillingUpload)
	grant, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, base)
	if err != nil {
		t.Fatalf("upload billing mode: %v", err)
	}
	if grant.BillingModeOverride == nil || *grant.BillingModeOverride != ManagedBillingUpload {
		t.Fatalf("stored upload billing mode=%v", grant.BillingModeOverride)
	}
}

func TestDeleteRemoteServerRejectsForwardingReferences(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	serverID := fixture.servers[0].ID
	if err := fixture.repo.ValidateRemoteServerDeletion(fixture.ctx, serverID); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("ValidateRemoteServerDeletion error=%v, want forwarding conflict", err)
	}
	if err := fixture.repo.DeleteRemoteServer(fixture.ctx, serverID); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("DeleteRemoteServer error=%v, want forwarding conflict", err)
	}
	if server, err := fixture.repo.GetRemoteServer(fixture.ctx, serverID); err != nil || server == nil {
		t.Fatalf("referenced server was deleted: server=%v err=%v", server, err)
	}
}

func TestForwardingConcurrentPortAllocation(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	const count = 12
	ports := make(chan int, count)
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			forward, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
				Username: "alice", Name: "concurrent-" + time.Now().Add(time.Duration(i)).Format("150405.000000000"),
				GrantPublicID: fixture.grant.PublicID, TargetNodeID: int64(100 + i),
				TargetHost: "198.51.100.42", TargetPort: 443, Actor: "alice",
			})
			if err != nil {
				errs <- err
				return
			}
			ports <- forward.AllocatedEntryPort
		}(i)
	}
	wg.Wait()
	close(errs)
	close(ports)
	for err := range errs {
		t.Errorf("concurrent CreateUserForward: %v", err)
	}
	seen := map[int]bool{}
	for port := range ports {
		if seen[port] {
			t.Fatalf("duplicate entry port %d", port)
		}
		seen[port] = true
	}
	if len(seen) != count {
		t.Fatalf("created=%d want=%d", len(seen), count)
	}
}

func TestForwardingTCPUDPExplicitCommonPortAndAtomicConflict(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	third := RemoteServer{
		Name: "edge-c", Token: "token-c", Status: RemoteServerStatusConnected,
		IPAddress: "203.0.113.3", XrayMode: "embedded",
	}
	if err := fixture.repo.CreateRemoteServer(fixture.ctx, &third); err != nil {
		t.Fatalf("CreateRemoteServer(third): %v", err)
	}
	if _, err := fixture.repo.UpdateRemoteServerXrayStatus(fixture.ctx, third.ID, true, "test"); err != nil {
		t.Fatalf("UpdateRemoteServerXrayStatus(third): %v", err)
	}

	tunnel, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "three-hop tcp+udp", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000,
		AllowManagedTarget: true, PortRangeStart: 2033, PortRangeEnd: 2034, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{
			{ServerID: fixture.servers[0].ID},
			{ServerID: fixture.servers[1].ID},
			{ServerID: third.ID},
		},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate: %v", err)
	}
	var allocated int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE server_id IN (?,?,?)`, fixture.servers[0].ID, fixture.servers[1].ID, third.ID).Scan(&allocated); err != nil {
		t.Fatalf("count allocations after template creation: %v", err)
	}
	if allocated != 0 {
		t.Fatalf("template creation reserved %d ports", allocated)
	}

	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	grant, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, UserTunnelGrant{
		Username: "alice", TunnelID: tunnel.ID, Enabled: true, StartsAt: now.Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 10,
		BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget:  true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateUserTunnelGrant: %v", err)
	}

	create := func(name string, port int) (*UserForwardRule, error) {
		return fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
			Username: "alice", Name: name, GrantPublicID: grant.PublicID,
			TargetNodeID: 2033, TargetHost: "198.51.100.42", TargetPort: 8443,
			RequestedEntryPort: port, EffectiveExpiresAt: &expires, Actor: "alice",
		})
	}
	for i, conflictNetwork := range []string{ForwardNetworkTCP, ForwardNetworkUDP} {
		port := 2033 + i
		if _, err := fixture.repo.db.ExecContext(fixture.ctx, `INSERT INTO server_port_allocations(server_id,network,port,owner_type,owner_id) VALUES(?,?,?,'test',?)`, fixture.servers[0].ID, conflictNetwork, port, 900+i); err != nil {
			t.Fatalf("seed %s conflict: %v", conflictNetwork, err)
		}
		if _, err := create("conflict-"+conflictNetwork, port); !errors.Is(err, ErrForwardingConflict) {
			t.Fatalf("explicit port with %s conflict error=%v, want conflict", conflictNetwork, err)
		}
		var rules int
		if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id=?`, grant.ID).Scan(&rules); err != nil {
			t.Fatalf("count rolled-back forwards: %v", err)
		}
		if rules != 0 {
			t.Fatalf("explicit conflict left %d partial forward rules", rules)
		}
		if _, err := fixture.repo.db.ExecContext(fixture.ctx, `DELETE FROM server_port_allocations WHERE owner_type='test' AND owner_id=?`, 900+i); err != nil {
			t.Fatalf("remove seeded conflict: %v", err)
		}
	}

	forward, err := create("same-2033", 2033)
	if err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	if forward.Network != ForwardNetworkTCPUDP || forward.RequestedEntryPort != 2033 || forward.AllocatedEntryPort != 2033 || len(forward.Hops) != 3 {
		t.Fatalf("unexpected explicit forward: %+v", forward)
	}
	if forward.Hops[0].ListenPort != 2033 {
		t.Fatalf("hop 0 listen port=%d want 2033", forward.Hops[0].ListenPort)
	}
	for i, hop := range forward.Hops {
		if i < len(forward.Hops)-1 && hop.NextPort != forward.Hops[i+1].ListenPort {
			t.Fatalf("hop %d next port=%d want hop %d listen port %d", i, hop.NextPort, i+1, forward.Hops[i+1].ListenPort)
		}
	}
	if forward.Hops[len(forward.Hops)-1].NextPort != 8443 {
		t.Fatalf("last hop next port=%d want 8443", forward.Hops[len(forward.Hops)-1].NextPort)
	}
	protocolCounts := map[string]int{}
	rows, err := fixture.repo.db.QueryContext(fixture.ctx, `SELECT network,COUNT(*) FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id IN (SELECT id FROM user_forward_hops WHERE forward_id=?) GROUP BY network`, forward.ID)
	if err != nil {
		t.Fatalf("query protocol allocations: %v", err)
	}
	for rows.Next() {
		var network string
		var count int
		if err := rows.Scan(&network, &count); err != nil {
			rows.Close()
			t.Fatalf("scan protocol allocation: %v", err)
		}
		protocolCounts[network] = count
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close protocol allocations: %v", err)
	}
	if protocolCounts[ForwardNetworkTCP] != 3 || protocolCounts[ForwardNetworkUDP] != 3 {
		t.Fatalf("protocol allocations=%v, want tcp=3 udp=3", protocolCounts)
	}
	if _, err := fixture.repo.ReallocateUserForwardPorts(fixture.ctx, forward.PublicID, "alice"); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("explicit forward reallocation error=%v, want conflict", err)
	}
	if _, err := create("duplicate-2033", 2033); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("duplicate explicit port error=%v, want conflict", err)
	}
	var rules, reservations int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM user_forward_rules WHERE grant_id=?`, grant.ID).Scan(&rules); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id IN (SELECT id FROM user_forward_hops WHERE forward_id=?)`, forward.ID).Scan(&reservations); err != nil {
		t.Fatal(err)
	}
	if rules != 1 || reservations != 6 {
		t.Fatalf("conflict was not atomic: rules=%d reservations=%d", rules, reservations)
	}
}

func TestForwardingBillingMigrationMaterializesLegacyGrantAndPackageModes(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE tunnel_templates SET billing_mode='download' WHERE id=?`, fixture.tunnel.ID); err != nil {
		t.Fatal(err)
	}
	packageID, err := fixture.repo.CreatePackage(fixture.ctx, Package{
		Name: "legacy-forward-billing", TrafficLimitBytes: 1024, CycleDays: 30, ResetDay: 1,
		ForwardingGrants: []PackageForwardingGrant{{
			TunnelID: fixture.tunnel.ID, MaxActiveForwards: 2,
			BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyPackageJSON, err := json.Marshal([]map[string]any{{
		"tunnel_id": fixture.tunnel.ID, "max_active_forwards": 2,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE packages SET forwarding_grants=? WHERE id=?`, string(legacyPackageJSON), packageID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `
DROP TABLE IF EXISTS user_tunnel_grants_billing_legacy;
CREATE TABLE user_tunnel_grants_billing_legacy (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 username TEXT NOT NULL, tunnel_id INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
 starts_at TIMESTAMP NOT NULL, expires_at TIMESTAMP,
 max_active_forwards INTEGER NOT NULL DEFAULT 1 CHECK(max_active_forwards >= 0),
 per_forward_speed_mbps REAL NOT NULL DEFAULT 0 CHECK(per_forward_speed_mbps >= 0),
 per_forward_connection_limit INTEGER NOT NULL DEFAULT 0 CHECK(per_forward_connection_limit >= 0),
 traffic_limit_bytes INTEGER NOT NULL DEFAULT 0 CHECK(traffic_limit_bytes >= 0),
 billing_mode_override TEXT CHECK(billing_mode_override IS NULL OR billing_mode_override IN ('download','both')),
 allow_managed_target INTEGER NOT NULL DEFAULT 1,
 allow_custom_public_target INTEGER NOT NULL DEFAULT 0 CHECK(allow_custom_public_target = 0),
 source_type TEXT NOT NULL DEFAULT 'manual', source_package_id INTEGER,
 version INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(username, tunnel_id)
);
INSERT INTO user_tunnel_grants_billing_legacy(
 id,public_id,username,tunnel_id,enabled,starts_at,expires_at,max_active_forwards,
 per_forward_speed_mbps,per_forward_connection_limit,traffic_limit_bytes,billing_mode_override,
 allow_managed_target,allow_custom_public_target,source_type,source_package_id,version,created_by,created_at,updated_at)
SELECT id,public_id,username,tunnel_id,enabled,starts_at,expires_at,max_active_forwards,
 per_forward_speed_mbps,per_forward_connection_limit,traffic_limit_bytes,NULL,
 allow_managed_target,allow_custom_public_target,source_type,source_package_id,version,created_by,created_at,updated_at
FROM user_tunnel_grants;
DROP TABLE user_tunnel_grants;
ALTER TABLE user_tunnel_grants_billing_legacy RENAME TO user_tunnel_grants;`); err != nil {
		t.Fatalf("install legacy tunnel grant schema: %v", err)
	}

	if err := fixture.repo.migrateForwarding(); err != nil {
		t.Fatalf("migrateForwarding: %v", err)
	}
	if err := fixture.repo.migrateForwarding(); err != nil {
		t.Fatalf("idempotent migrateForwarding: %v", err)
	}
	grant, err := fixture.repo.GetUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if grant.BillingModeOverride == nil || *grant.BillingModeOverride != ManagedBillingDownload {
		t.Fatalf("migrated grant billing mode=%v want=%q", grant.BillingModeOverride, ManagedBillingDownload)
	}
	pkg, err := fixture.repo.GetPackage(fixture.ctx, packageID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.ForwardingGrants) != 1 || pkg.ForwardingGrants[0].BillingModeOverride == nil ||
		*pkg.ForwardingGrants[0].BillingModeOverride != ManagedBillingDownload {
		t.Fatalf("migrated package forwarding grants=%+v", pkg.ForwardingGrants)
	}
	var notNull, supportsUpload int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT "notnull" FROM pragma_table_info('user_tunnel_grants') WHERE name='billing_mode_override'`).Scan(&notNull); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT instr(lower(sql),'''upload''')>0 FROM sqlite_master WHERE type='table' AND name='user_tunnel_grants'`).Scan(&supportsUpload); err != nil {
		t.Fatal(err)
	}
	if notNull != 1 || supportsUpload != 1 {
		t.Fatalf("migrated grant constraints not_null=%d supports_upload=%d", notNull, supportsUpload)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE user_tunnel_grants SET billing_mode_override=NULL WHERE id=?`, grant.ID); err == nil {
		t.Fatal("billing_mode_override accepted NULL after migration")
	}
}

func TestForwardingConstraintMigrationPreservesLegacyTCPData(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	legacyForward := fixture.createForward(t, "legacy-tcp")
	legacyPorts := []int{39001, 39002}
	if len(legacyForward.Hops) != len(legacyPorts) {
		t.Fatalf("legacy hops=%d want=%d", len(legacyForward.Hops), len(legacyPorts))
	}
	tx, err := fixture.repo.db.BeginTx(fixture.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(fixture.ctx, `DELETE FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id IN (SELECT id FROM user_forward_hops WHERE forward_id=?)`, legacyForward.ID); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	for i, hop := range legacyForward.Hops {
		nextPort := legacyForward.TargetPort
		if i+1 < len(legacyForward.Hops) {
			nextPort = legacyPorts[i+1]
		}
		if _, err := tx.ExecContext(fixture.ctx, `UPDATE user_forward_hops SET listen_port=?,next_port=?,observed_state='active',applied_generation=generation WHERE id=?`, legacyPorts[i], nextPort, hop.ID); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(fixture.ctx, `INSERT INTO server_port_allocations(server_id,network,port,owner_type,owner_id) VALUES(?,'tcp',?,'forward_hop',?)`, hop.ServerID, legacyPorts[i], hop.ID); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
	}
	if _, err := tx.ExecContext(fixture.ctx, `UPDATE user_forward_rules SET allocated_entry_port=?,observed_state='active',applied_generation=generation WHERE id=?`, legacyPorts[0], legacyForward.ID); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	legacyGeneration := legacyForward.Generation

	_, err = fixture.repo.db.ExecContext(fixture.ctx, `
DROP TABLE IF EXISTS tunnel_templates_legacy;
CREATE TABLE tunnel_templates_legacy (
 id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE,
 name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','draining','suspended')),
 network TEXT NOT NULL DEFAULT 'tcp' CHECK(network = 'tcp'),
 billing_mode TEXT NOT NULL DEFAULT 'both' CHECK(billing_mode IN ('download','both')),
 traffic_multiplier_milli INTEGER NOT NULL DEFAULT 1000 CHECK(traffic_multiplier_milli > 0),
 max_total_forwards INTEGER NOT NULL DEFAULT 0 CHECK(max_total_forwards >= 0),
 allow_managed_target INTEGER NOT NULL DEFAULT 1 CHECK(allow_managed_target IN (0,1)),
 allow_custom_public_target INTEGER NOT NULL DEFAULT 0 CHECK(allow_custom_public_target = 0),
 port_range_start INTEGER NOT NULL DEFAULT 39000 CHECK(port_range_start BETWEEN 39000 AND 40000),
 port_range_end INTEGER NOT NULL DEFAULT 40000 CHECK(port_range_end BETWEEN 39000 AND 40000),
 version INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK(port_range_start <= port_range_end)
);
INSERT INTO tunnel_templates_legacy(id,public_id,name,description,state,network,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,version,created_by,created_at,updated_at)
SELECT id,public_id,name,description,state,CASE WHEN network='tcp_udp' THEN 'tcp' ELSE network END,billing_mode,traffic_multiplier_milli,max_total_forwards,allow_managed_target,allow_custom_public_target,port_range_start,port_range_end,version,created_by,created_at,updated_at FROM tunnel_templates;
DROP TABLE tunnel_templates;
ALTER TABLE tunnel_templates_legacy RENAME TO tunnel_templates;

DROP TABLE IF EXISTS user_forward_rules_legacy;
CREATE TABLE user_forward_rules_legacy AS
SELECT id,public_id,grant_id,username,name,target_type,target_node_id,target_host,target_port,CASE WHEN network='tcp_udp' THEN 'tcp' ELSE network END AS network,source_cidrs,allocated_entry_port,desired_state,observed_state,suspend_reason,generation,applied_generation,effective_expires_at,billing_mode_snapshot,traffic_multiplier_milli_snapshot,last_error_code,last_error_detail,created_at,updated_at FROM user_forward_rules;
DROP TABLE user_forward_rules;
ALTER TABLE user_forward_rules_legacy RENAME TO user_forward_rules;
`)
	if err != nil {
		t.Fatalf("install legacy forwarding schema: %v", err)
	}

	if err := fixture.repo.migrateForwarding(); err != nil {
		t.Fatalf("migrateForwarding: %v", err)
	}
	if err := fixture.repo.migrateForwarding(); err != nil {
		t.Fatalf("migrateForwarding idempotent rerun: %v", err)
	}

	tunnel, err := fixture.repo.GetTunnelTemplate(fixture.ctx, fixture.tunnel.PublicID)
	if err != nil {
		t.Fatalf("GetTunnelTemplate after migration: %v", err)
	}
	if tunnel.Network != ForwardNetworkTCPUDP || tunnel.PortRangeStart != 39000 || tunnel.PortRangeEnd != 40000 {
		t.Fatalf("legacy tunnel changed during migration: %+v", tunnel)
	}
	forward, err := fixture.repo.GetUserForward(fixture.ctx, legacyForward.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward after migration: %v", err)
	}
	if forward.Network != ForwardNetworkTCPUDP || forward.RequestedEntryPort != 0 || forward.AllocatedEntryPort != legacyPorts[0] {
		t.Fatalf("legacy forward changed during migration: %+v", forward)
	}
	if forward.Generation != legacyGeneration+1 || forward.AppliedGeneration != 0 || forward.ObservedState != ForwardObservedPending {
		t.Fatalf("legacy forward was not queued for tcp_udp apply: %+v", forward)
	}
	for i, hop := range forward.Hops {
		if hop.ListenPort != legacyPorts[i] || hop.Generation != legacyForward.Hops[i].Generation+1 || hop.AppliedGeneration != 0 || hop.ObservedState != ForwardObservedPending {
			t.Fatalf("legacy hop %d migration mismatch: %+v", i, hop)
		}
	}
	var allocationCount int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id IN (SELECT id FROM user_forward_hops WHERE forward_id=?)`, forward.ID).Scan(&allocationCount); err != nil {
		t.Fatalf("count migrated allocations: %v", err)
	}
	if allocationCount != len(forward.Hops)*2 {
		t.Fatalf("migrated allocation count=%d want=%d", allocationCount, len(forward.Hops)*2)
	}
	var requestedColumn, templateConstraint, forwardConstraint int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM pragma_table_info('user_forward_rules') WHERE name='requested_entry_port'`).Scan(&requestedColumn); err != nil {
		t.Fatalf("inspect requested_entry_port: %v", err)
	}
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT instr(lower(sql),'tcp_udp')>0 AND instr(lower(sql),'between 1 and 65535')>0 FROM sqlite_master WHERE type='table' AND name='tunnel_templates'`).Scan(&templateConstraint); err != nil {
		t.Fatalf("inspect tunnel template constraints: %v", err)
	}
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT instr(lower(sql),'tcp_udp')>0 AND instr(lower(sql),'requested_entry_port')>0 FROM sqlite_master WHERE type='table' AND name='user_forward_rules'`).Scan(&forwardConstraint); err != nil {
		t.Fatalf("inspect forward constraints: %v", err)
	}
	if requestedColumn != 1 || templateConstraint != 1 || forwardConstraint != 1 {
		t.Fatalf("migration schema incomplete: requested=%d template=%d forward=%d", requestedColumn, templateConstraint, forwardConstraint)
	}

	created, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "post-migration 2033", Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000,
		PortRangeStart: 2033, PortRangeEnd: 2033, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{{ServerID: fixture.servers[0].ID}, {ServerID: fixture.servers[1].ID}},
	})
	if err != nil {
		t.Fatalf("create tcp_udp template after migration: %v", err)
	}
	if created.Network != ForwardNetworkTCPUDP || created.PortRangeStart != 2033 || created.PortRangeEnd != 2033 {
		t.Fatalf("unexpected post-migration template: %+v", created)
	}
}

func TestForwardingMigrationSkipsConflictingUDPAllocation(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "legacy-conflict")
	hop := forward.Hops[0]
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `DELETE FROM server_port_allocations WHERE network='udp' AND owner_type='forward_hop' AND owner_id IN (SELECT id FROM user_forward_hops WHERE forward_id=?)`, forward.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE user_forward_rules SET network='tcp',observed_state='active',applied_generation=generation WHERE id=?`, forward.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE user_forward_hops SET observed_state='active',applied_generation=generation WHERE forward_id=?`, forward.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `INSERT INTO server_port_allocations(server_id,network,port,owner_type,owner_id) VALUES(?,'udp',?,'test',991)`, hop.ServerID, hop.ListenPort); err != nil {
		t.Fatal(err)
	}

	if err := fixture.repo.migrateForwardingChecks(); err != nil {
		t.Fatalf("migration must not fail on conflicting UDP allocation: %v", err)
	}
	migrated, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if migrated.Network != ForwardNetworkTCPUDP || migrated.ObservedState != ForwardObservedPending || migrated.AppliedGeneration != 0 || migrated.Generation != forward.Generation+1 {
		t.Fatalf("conflicted legacy forward was not queued for reconciliation: %+v", migrated)
	}
	var conflictingOwner, hopUDP int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE server_id=? AND network='udp' AND port=? AND owner_type='test' AND owner_id=991`, hop.ServerID, hop.ListenPort).Scan(&conflictingOwner); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE network='udp' AND owner_type='forward_hop' AND owner_id=?`, hop.ID).Scan(&hopUDP); err != nil {
		t.Fatal(err)
	}
	if conflictingOwner != 1 || hopUDP != 0 {
		t.Fatalf("unexpected UDP allocations: conflicting_owner=%d hop_udp=%d", conflictingOwner, hopUDP)
	}
}

func TestForwardingMigrationSerializesConcurrentCanonicalization(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "concurrent-migration")
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE user_forward_rules SET network='tcp',observed_state='active',applied_generation=generation WHERE id=?`, forward.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE user_forward_hops SET observed_state='active',applied_generation=generation WHERE forward_id=?`, forward.ID); err != nil {
		t.Fatal(err)
	}

	blocker, err := fixture.repo.db.BeginTx(fixture.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.ExecContext(fixture.ctx, `UPDATE users SET updated_at=updated_at WHERE username='bob'`); err != nil {
		_ = blocker.Rollback()
		t.Fatal(err)
	}

	started := make(chan struct{}, 2)
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			started <- struct{}{}
			done <- fixture.repo.migrateForwardingChecks()
		}()
	}
	<-started
	<-started
	// Both migrations are now contending behind the existing SQLite writer.
	// Releasing it makes BEGIN IMMEDIATE serialize their schema reads and writes.
	time.Sleep(50 * time.Millisecond)
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent migration %d: %v", i, err)
		}
	}

	migrated, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if migrated.Network != ForwardNetworkTCPUDP || migrated.Generation != forward.Generation+1 || migrated.AppliedGeneration != 0 || migrated.ObservedState != ForwardObservedPending {
		t.Fatalf("concurrent migration was not idempotent: before=%+v after=%+v", forward, migrated)
	}
	for i, hop := range migrated.Hops {
		if hop.Generation != forward.Hops[i].Generation+1 || hop.AppliedGeneration != 0 || hop.ObservedState != ForwardObservedPending {
			t.Fatalf("hop %d was canonicalized more than once: before=%+v after=%+v", i, forward.Hops[i], hop)
		}
	}
}

func TestForwardingReallocationSerializesWithDesiredStateChange(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "reallocate-delete-race")

	blocker, err := fixture.repo.db.BeginTx(fixture.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.ExecContext(fixture.ctx, `UPDATE user_forward_rules SET desired_state='deleted' WHERE id=?`, forward.ID); err != nil {
		_ = blocker.Rollback()
		t.Fatal(err)
	}

	reallocateDone := make(chan error, 1)
	go func() {
		_, reallocateErr := fixture.repo.ReallocateUserForwardPorts(context.Background(), forward.PublicID, "alice")
		reallocateDone <- reallocateErr
	}()
	waitForManagedNodeLease(t, fixture.repo, func() { _ = blocker.Rollback() })

	desiredDone := make(chan error, 1)
	go func() {
		_, desiredErr := fixture.repo.SetUserForwardDesired(context.Background(), forward.PublicID, "alice", ForwardDesiredDeleted, ForwardObservedCleanupPending, "none", "alice")
		desiredDone <- desiredErr
	}()
	select {
	case err := <-desiredDone:
		_ = blocker.Rollback()
		t.Fatalf("desired-state update bypassed reallocation lease: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-reallocateDone; !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("reallocation error=%v want=%v", err, ErrForwardingConflict)
	}
	if err := <-desiredDone; err != nil {
		t.Fatalf("SetUserForwardDesired: %v", err)
	}

	after, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if after.AllocatedEntryPort != forward.AllocatedEntryPort || len(after.Hops) != len(forward.Hops) {
		t.Fatalf("conflicted reallocation changed route: before=%+v after=%+v", forward, after)
	}
	for i, hop := range after.Hops {
		if hop.ListenPort != forward.Hops[i].ListenPort || hop.ResourceID != forward.Hops[i].ResourceID || hop.ResourceTag != forward.Hops[i].ResourceTag {
			t.Fatalf("conflicted reallocation changed hop %d: before=%+v after=%+v", i, forward.Hops[i], hop)
		}
	}
	var allocations int
	if err := fixture.repo.db.QueryRowContext(fixture.ctx, `SELECT COUNT(*) FROM server_port_allocations WHERE owner_type='forward_hop' AND owner_id IN (SELECT id FROM user_forward_hops WHERE forward_id=?)`, forward.ID).Scan(&allocations); err != nil {
		t.Fatal(err)
	}
	if allocations != len(forward.Hops)*2 {
		t.Fatalf("conflicted reallocation changed allocations: got=%d want=%d", allocations, len(forward.Hops)*2)
	}
}

func TestForwardingMutationsSharePortAllocationLease(t *testing.T) {
	tests := []struct {
		name string
		run  func(context.Context, forwardingStorageFixture, *UserForwardRule) error
	}{
		{
			name: "reallocate",
			run: func(ctx context.Context, fixture forwardingStorageFixture, forward *UserForwardRule) error {
				_, err := fixture.repo.ReallocateUserForwardPorts(ctx, forward.PublicID, "alice")
				return err
			},
		},
		{
			name: "system suspend",
			run: func(ctx context.Context, fixture forwardingStorageFixture, forward *UserForwardRule) error {
				_, err := fixture.repo.PrepareUserForwardSystemSuspend(ctx, forward.PublicID, "alice", "quota_exceeded")
				return err
			},
		},
		{
			name: "system apply",
			run: func(ctx context.Context, fixture forwardingStorageFixture, forward *UserForwardRule) error {
				_, err := fixture.repo.PrepareUserForwardSystemApply(ctx, forward.PublicID, "alice")
				return err
			},
		},
		{
			name: "desired state",
			run: func(ctx context.Context, fixture forwardingStorageFixture, forward *UserForwardRule) error {
				_, err := fixture.repo.SetUserForwardDesired(ctx, forward.PublicID, "alice", ForwardDesiredInactive, ForwardObservedProvisioning, "user_disabled", "alice")
				return err
			},
		},
		{
			name: "finalize delete",
			run: func(ctx context.Context, fixture forwardingStorageFixture, forward *UserForwardRule) error {
				return fixture.repo.FinalizeUserForwardDelete(ctx, forward.ID)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newForwardingStorageFixture(t)
			forward := fixture.createForward(t, test.name)
			fixture.repo.managedNodeMu.Lock()
			locked := true
			defer func() {
				if locked {
					fixture.repo.managedNodeMu.Unlock()
				}
			}()

			done := make(chan error, 1)
			go func() {
				done <- test.run(context.Background(), fixture, forward)
			}()
			select {
			case err := <-done:
				fixture.repo.managedNodeMu.Unlock()
				locked = false
				t.Fatalf("operation bypassed port-allocation lease: %v", err)
			case <-time.After(50 * time.Millisecond):
			}

			fixture.repo.managedNodeMu.Unlock()
			locked = false
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("operation failed after lease release: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("operation did not finish after port-allocation lease release")
			}
		})
	}
}

func TestForwardingGrantExpiryBumpsGenerationAndUsageBillsEntryOnce(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "metered")
	entry := forward.Hops[0]
	middle := forward.Hops[1]
	if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 0, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 100, 200, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, middle.ServerID, middle.ResourceTag, "inbound", 0, 0, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, middle.ServerID, middle.ResourceTag, "inbound", 10_000, 20_000, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
		t.Fatalf("SyncUserForwardUsage: %v", err)
	}
	usage, err := fixture.repo.GetUserForwardUsage(fixture.ctx, forward.ID)
	if err != nil || usage.UplinkBytes != 100 || usage.DownlinkBytes != 200 {
		t.Fatalf("entry usage=%+v err=%v", usage, err)
	}
	grants, err := fixture.repo.ListUserTunnelGrants(fixture.ctx, "alice")
	if err != nil || len(grants) != 1 || grants[0].UsedBytes != 600 {
		t.Fatalf("billed grant=%+v err=%v", grants, err)
	}
	download := ManagedBillingDownload
	modeInput := *fixture.grant
	modeInput.BillingModeOverride = &download
	if _, err := fixture.repo.UpdateUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice", modeInput, fixture.grant.Version, "admin"); !errors.Is(err, ErrForwardingBillingModeConflict) {
		t.Fatalf("billing change after usage error=%v, want %v", err, ErrForwardingBillingModeConflict)
	}
	beforeExpiry, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	newExpiry := time.Now().UTC().Add(72 * time.Hour).Truncate(time.Second)
	updatedInput := *fixture.grant
	updatedInput.ExpiresAt = &newExpiry
	updated, err := fixture.repo.UpdateUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice", updatedInput, fixture.grant.Version, "admin")
	if err != nil {
		t.Fatalf("UpdateUserTunnelGrant: %v", err)
	}
	if updated.ExpiresAt == nil || !updated.ExpiresAt.Equal(newExpiry) {
		t.Fatalf("grant expiry=%v want=%v", updated.ExpiresAt, newExpiry)
	}
	refreshed, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Generation != beforeExpiry.Generation+1 || refreshed.Hops[0].Generation != beforeExpiry.Hops[0].Generation+1 {
		t.Fatalf("generation not bumped: forward=%d hop=%d", refreshed.Generation, refreshed.Hops[0].Generation)
	}
	if refreshed.EffectiveExpiresAt == nil || !refreshed.EffectiveExpiresAt.Equal(newExpiry) {
		t.Fatalf("effective expiry=%v want=%v", refreshed.EffectiveExpiresAt, newExpiry)
	}
}

func TestForwardingUsageHonorsEveryExplicitBillingMode(t *testing.T) {
	tests := []struct {
		mode string
		want int64
	}{
		{mode: ManagedBillingBoth, want: 600},
		{mode: ManagedBillingUpload, want: 200},
		{mode: ManagedBillingDownload, want: 400},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			fixture := newForwardingStorageFixture(t)
			if tt.mode != ManagedBillingBoth {
				input := *fixture.grant
				input.BillingModeOverride = forwardingBillingModePtr(tt.mode)
				updated, err := fixture.repo.UpdateUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice", input, fixture.grant.Version, "admin")
				if err != nil {
					t.Fatalf("set %s billing mode: %v", tt.mode, err)
				}
				fixture.grant = updated
			}
			forward := fixture.createForward(t, "metered-"+tt.mode)
			if forward.BillingModeSnapshot != tt.mode {
				t.Fatalf("forward snapshot=%q want=%q", forward.BillingModeSnapshot, tt.mode)
			}
			entry := forward.Hops[0]
			if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 0, 0, false); err != nil {
				t.Fatal(err)
			}
			if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 100, 200, false); err != nil {
				t.Fatal(err)
			}
			if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
				t.Fatal(err)
			}
			grants, err := fixture.repo.ListUserTunnelGrants(fixture.ctx, "alice")
			if err != nil || len(grants) != 1 || grants[0].UsedBytes != tt.want {
				t.Fatalf("%s billed grants=%+v err=%v want=%d", tt.mode, grants, err, tt.want)
			}
			if _, err := fixture.repo.SetUserForwardDesired(fixture.ctx, forward.PublicID, "alice", ForwardDesiredDeleted, ForwardObservedCleanupPending, "none", "alice"); err != nil {
				t.Fatal(err)
			}
			if err := fixture.repo.FinalizeUserForwardDelete(fixture.ctx, forward.ID); err != nil {
				t.Fatal(err)
			}
			grants, err = fixture.repo.ListUserTunnelGrants(fixture.ctx, "alice")
			if err != nil || len(grants) != 1 || grants[0].UsedBytes != tt.want {
				t.Fatalf("%s archived grants=%+v err=%v want=%d", tt.mode, grants, err, tt.want)
			}
		})
	}
}

func TestForwardingBillingChangeUpdatesUnusedSnapshotsOnly(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "unused-snapshot")
	input := *fixture.grant
	input.BillingModeOverride = forwardingBillingModePtr(ManagedBillingUpload)
	updated, err := fixture.repo.UpdateUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice", input, fixture.grant.Version, "admin")
	if err != nil {
		t.Fatalf("change unused grant billing mode: %v", err)
	}
	forward, err = fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if forward.BillingModeSnapshot != ManagedBillingUpload {
		t.Fatalf("unused forward snapshot=%q want=%q", forward.BillingModeSnapshot, ManagedBillingUpload)
	}

	entry := forward.Hops[0]
	if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 10, 20, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	input = *updated
	input.BillingModeOverride = forwardingBillingModePtr(ManagedBillingDownload)
	if _, err := fixture.repo.UpdateUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice", input, updated.Version, "admin"); !errors.Is(err, ErrForwardingBillingModeConflict) {
		t.Fatalf("change used grant billing mode error=%v want=%v", err, ErrForwardingBillingModeConflict)
	}
	stored, err := fixture.repo.GetUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if stored.BillingModeOverride == nil || *stored.BillingModeOverride != ManagedBillingUpload {
		t.Fatalf("failed update changed grant mode: %+v", stored)
	}
	forward, err = fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if forward.BillingModeSnapshot != ManagedBillingUpload {
		t.Fatalf("failed update changed forward snapshot: %+v", forward)
	}
}

func TestForwardingSeedsEntryTrafficBaselineBeforeFirstCollectorSample(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "first-sample")
	entry := forward.Hops[0]

	// This is deliberately the collector's first non-zero sample. Forward
	// creation must already have inserted the zero baseline for this tag.
	if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 100, 200, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
		t.Fatalf("SyncUserForwardUsage: %v", err)
	}
	usage, err := fixture.repo.GetUserForwardUsage(fixture.ctx, forward.ID)
	if err != nil || usage.UplinkBytes != 100 || usage.DownlinkBytes != 200 {
		t.Fatalf("first collector sample was not billed: usage=%+v err=%v", usage, err)
	}
	grants, err := fixture.repo.ListUserTunnelGrants(fixture.ctx, "alice")
	if err != nil || len(grants) != 1 || grants[0].UsedBytes != 600 {
		t.Fatalf("first collector sample grant billing=%+v err=%v", grants, err)
	}
}

func TestForwardingDeleteArchivesUsageAndRecreateCannotResetQuota(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	grantInput := *fixture.grant
	grantInput.TrafficLimitBytes = 1200
	grant, err := fixture.repo.UpdateUserTunnelGrant(fixture.ctx, fixture.grant.PublicID, "alice", grantInput, fixture.grant.Version, "admin")
	if err != nil {
		t.Fatalf("set traffic limit: %v", err)
	}

	recordAndDelete := func(name string) {
		t.Helper()
		forward := fixture.createForward(t, name)
		entry := forward.Hops[0]
		if err := fixture.repo.UpsertNodeTraffic(fixture.ctx, entry.ServerID, entry.ResourceTag, "inbound", 100, 200, false); err != nil {
			t.Fatal(err)
		}
		if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := fixture.repo.SetUserForwardDesired(fixture.ctx, forward.PublicID, "alice", ForwardDesiredDeleted, ForwardObservedCleanupPending, "none", "alice"); err != nil {
			t.Fatal(err)
		}
		if err := fixture.repo.FinalizeUserForwardDelete(fixture.ctx, forward.ID); err != nil {
			t.Fatal(err)
		}
		if err := fixture.repo.FinalizeUserForwardDelete(fixture.ctx, forward.ID); err != nil {
			t.Fatalf("repeated finalization must be idempotent: %v", err)
		}
	}

	recordAndDelete("first")
	grants, err := fixture.repo.ListUserTunnelGrants(fixture.ctx, "alice")
	if err != nil || len(grants) != 1 || grants[0].UsedBytes != 600 {
		t.Fatalf("archived usage after first delete=%+v err=%v", grants, err)
	}
	recordAndDelete("replacement")
	grants, err = fixture.repo.ListUserTunnelGrants(fixture.ctx, "alice")
	if err != nil || len(grants) != 1 || grants[0].UsedBytes != 1200 || grants[0].State != "over_limit" {
		t.Fatalf("archived usage after recreate=%+v err=%v", grants, err)
	}
	_, err = fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "quota-reset-attempt", GrantPublicID: grant.PublicID,
		TargetNodeID: 42, TargetHost: "198.51.100.42", TargetPort: 443, Actor: "alice",
	})
	if !errors.Is(err, ErrForwardingForbidden) {
		t.Fatalf("create after exhausted archived quota error=%v, want forbidden", err)
	}
}

func TestBidirectionalForwardingSameEntryPort(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	tunnelForward, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "A to B", State: TunnelStateActive, BillingMode: ManagedBillingBoth,
		PortRangeStart: 2000, PortRangeEnd: 3000,
		CreatedBy: "admin", Hops: []TunnelTemplateHop{{ServerID: fixture.servers[0].ID}, {ServerID: fixture.servers[1].ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tunnelReverse, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "B to A", State: TunnelStateActive, BillingMode: ManagedBillingBoth,
		PortRangeStart: 2000, PortRangeEnd: 3000,
		CreatedBy: "admin", Hops: []TunnelTemplateHop{{ServerID: fixture.servers[1].ID}, {ServerID: fixture.servers[0].ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(24 * time.Hour)
	grantFwd, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, UserTunnelGrant{
		Username: "alice", TunnelID: tunnelForward.ID, Enabled: true, StartsAt: time.Now().UTC().Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 10, BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget: true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	grantRev, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, UserTunnelGrant{
		Username: "alice", TunnelID: tunnelReverse.ID, Enabled: true, StartsAt: time.Now().UTC().Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 10, BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget: true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create forward from A to B with entry port 2022
	fwd, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "fwd-a-b", GrantPublicID: grantFwd.PublicID,
		TargetNodeID: 1, TargetHost: "198.51.100.1", TargetPort: 443,
		RequestedEntryPort: 2022, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("create forward A->B with port 2022: %v", err)
	}
	if fwd.AllocatedEntryPort != 2022 || fwd.Hops[0].ListenPort != 2022 {
		t.Fatalf("fwd entry port=%d hop0=%d want 2022", fwd.AllocatedEntryPort, fwd.Hops[0].ListenPort)
	}

	// Create reverse forward from B to A ALSO with entry port 2022
	rev, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "rev-b-a", GrantPublicID: grantRev.PublicID,
		TargetNodeID: 2, TargetHost: "198.51.100.2", TargetPort: 443,
		RequestedEntryPort: 2022, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("create reverse B->A with port 2022 (should succeed): %v", err)
	}
	if rev.AllocatedEntryPort != 2022 || rev.Hops[0].ListenPort != 2022 {
		t.Fatalf("rev entry port=%d hop0=%d want 2022", rev.AllocatedEntryPort, rev.Hops[0].ListenPort)
	}

	// Verify both tunnels are valid and non-conflicting
	if fwd.Hops[0].NextPort != fwd.Hops[1].ListenPort {
		t.Fatalf("fwd broken chain: hop0.next=%d hop1.listen=%d", fwd.Hops[0].NextPort, fwd.Hops[1].ListenPort)
	}
	if rev.Hops[0].NextPort != rev.Hops[1].ListenPort {
		t.Fatalf("rev broken chain: hop0.next=%d hop1.listen=%d", rev.Hops[0].NextPort, rev.Hops[1].ListenPort)
	}
	// Verify neither intermediate hop squatted on 2022 on the opposite server
	if fwd.Hops[1].ListenPort == 2022 {
		t.Fatalf("fwd hop 1 squatted on 2022")
	}
	if rev.Hops[1].ListenPort == 2022 {
		t.Fatalf("rev hop 1 squatted on 2022")
	}
}

func TestSyncServerIPDriftForwards(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	forward := fixture.createForward(t, "drift-test")

	if len(forward.Hops) < 2 {
		t.Fatalf("expected at least 2 hops, got %d", len(forward.Hops))
	}
	hop0 := forward.Hops[0]
	hop1 := forward.Hops[1]

	oldNextHost := hop0.NextHost
	newIP := "198.51.100.99"

	affectedIDs, err := fixture.repo.SyncServerIPDriftForwards(fixture.ctx, hop1.ServerID, newIP)
	if err != nil {
		t.Fatalf("SyncServerIPDriftForwards failed: %v", err)
	}

	found := false
	for _, id := range affectedIDs {
		if id == forward.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected forward ID %d in affectedIDs %v", forward.ID, affectedIDs)
	}

	updated, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward failed: %v", err)
	}
	if updated.Hops[0].NextHost != newIP {
		t.Fatalf("hop0 NextHost = %q, want %q (old was %q)", updated.Hops[0].NextHost, newIP, oldNextHost)
	}
	if updated.Hops[0].Generation <= hop0.Generation {
		t.Fatalf("hop0 generation did not increment: %d <= %d", updated.Hops[0].Generation, hop0.Generation)
	}
	if updated.Hops[0].AppliedGeneration != 0 {
		t.Fatalf("hop0 applied_generation was not reset to 0: got %d", updated.Hops[0].AppliedGeneration)
	}
	if updated.Generation <= forward.Generation {
		t.Fatalf("forward generation did not increment: %d <= %d", updated.Generation, forward.Generation)
	}
}

func TestTunnelAcceptsDomainTargetAndConnectHost(t *testing.T) {
	fixture := newForwardingStorageFixture(t)

	// Verify CreateTunnelTemplate accepts domain in ConnectHost
	tunTmpl, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "domain-tun", CreatedBy: "admin", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000, PortRangeStart: 1024, PortRangeEnd: 65535,
		Hops: []TunnelTemplateHop{
			{Position: 0, ServerID: fixture.servers[0].ID},
			{Position: 1, ServerID: fixture.servers[1].ID, ConnectHost: "transit.ddns.example.com"},
		},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate with domain ConnectHost failed: %v", err)
	}
	if tunTmpl.Hops[1].ConnectHost != "transit.ddns.example.com" {
		t.Fatalf("got connect_host=%q want transit.ddns.example.com", tunTmpl.Hops[1].ConnectHost)
	}

	// Grant access
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	grant, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, UserTunnelGrant{
		PublicID: "grant-domain-test", Username: "alice", TunnelID: tunTmpl.ID, State: TunnelStateActive, Enabled: true,
		StartsAt: now.Add(-time.Hour), ExpiresAt: &expires, MaxActiveForwards: 10,
		BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowCustomPublicTarget: true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateUserTunnelGrant failed: %v", err)
	}

	// Create forward with custom target domain
	fwd, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "domain-target-fwd", GrantPublicID: grant.PublicID,
		TargetType: "custom", TargetHost: "target.ddns.example.com", TargetPort: 8443,
		RequestedEntryPort: 0, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward with domain target failed: %v", err)
	}
	if fwd.TargetHost != "target.ddns.example.com" {
		t.Fatalf("got fwd.TargetHost=%q want target.ddns.example.com", fwd.TargetHost)
	}
	// Exit hop should have next_host = target.ddns.example.com
	exitHop := fwd.Hops[len(fwd.Hops)-1]
	if exitHop.NextHost != "target.ddns.example.com" {
		t.Fatalf("exit hop next_host=%q want target.ddns.example.com", exitHop.NextHost)
	}
	// Hop 0 next_host should be transit.ddns.example.com (from connect_host)
	if fwd.Hops[0].NextHost != "transit.ddns.example.com" {
		t.Fatalf("hop 0 next_host=%q want transit.ddns.example.com", fwd.Hops[0].NextHost)
	}
}

func TestUpdateTunnelTemplatePortRangeAllowsFullRangeAndBlocksOutOfRangeForwards(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)

	tunTmpl, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "port-range-check", CreatedBy: "admin", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000, PortRangeStart: 1024, PortRangeEnd: 65535,
		Hops: []TunnelTemplateHop{
			{Position: 0, ServerID: fixture.servers[0].ID},
			{Position: 1, ServerID: fixture.servers[1].ID},
		},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate failed: %v", err)
	}

	// Expanding range to 1..65535 succeeds when no forwards exist.
	tunTmpl.PortRangeStart = 1
	tunTmpl.PortRangeEnd = 65535
	tunTmpl, err = fixture.repo.UpdateTunnelTemplate(fixture.ctx, tunTmpl.PublicID, *tunTmpl, tunTmpl.Version, "admin")
	if err != nil {
		t.Fatalf("UpdateTunnelTemplate(1..65535) failed: %v", err)
	}
	if tunTmpl.PortRangeStart != 1 || tunTmpl.PortRangeEnd != 65535 {
		t.Fatalf("got range %d..%d want 1..65535", tunTmpl.PortRangeStart, tunTmpl.PortRangeEnd)
	}

	grant, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, UserTunnelGrant{
		PublicID: "grant-port-range", Username: "alice", TunnelID: tunTmpl.ID, State: TunnelStateActive, Enabled: true,
		StartsAt: now.Add(-time.Hour), ExpiresAt: &expires, MaxActiveForwards: 10,
		BillingModeOverride:     forwardingBillingModePtr(ManagedBillingBoth),
		AllowCustomPublicTarget: true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateUserTunnelGrant failed: %v", err)
	}

	// Create a forward using a low port (< 1024) on entry hop.
	fwd, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "low-port-fwd", GrantPublicID: grant.PublicID,
		TargetType: "custom", TargetHost: "1.1.1.1", TargetPort: 443,
		RequestedEntryPort: 443, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward(port=443) failed: %v", err)
	}
	transitPort := fwd.Hops[1].ListenPort

	// Narrowing range so entry port 443 is excluded must fail with ErrForwardingConflict.
	narrow := *tunTmpl
	narrow.PortRangeStart = 1024
	narrow.PortRangeEnd = 65535
	if _, err := fixture.repo.UpdateTunnelTemplate(fixture.ctx, tunTmpl.PublicID, narrow, tunTmpl.Version, "admin"); !errors.Is(err, ErrForwardingConflict) || !strings.Contains(err.Error(), "443") {
		t.Fatalf("narrow excluding entry port err=%v, want ErrForwardingConflict mentioning 443", err)
	}

	// Narrowing range so transit hop listen port is excluded must fail with ErrForwardingConflict.
	narrowTransit := *tunTmpl
	narrowTransit.PortRangeStart = 1
	narrowTransit.PortRangeEnd = transitPort - 1
	if transitPort > 444 {
		if _, err := fixture.repo.UpdateTunnelTemplate(fixture.ctx, tunTmpl.PublicID, narrowTransit, tunTmpl.Version, "admin"); !errors.Is(err, ErrForwardingConflict) || !strings.Contains(err.Error(), fmt.Sprintf("%d", transitPort)) {
			t.Fatalf("narrow excluding transit port %d err=%v, want ErrForwardingConflict", transitPort, err)
		}
	}

	// Narrowing range that still covers both entry port and transit port must succeed.
	minPort, maxPort := 443, transitPort
	if transitPort < minPort {
		minPort, maxPort = transitPort, 443
	}
	cover := *tunTmpl
	cover.PortRangeStart = minPort
	cover.PortRangeEnd = maxPort
	tunTmpl, err = fixture.repo.UpdateTunnelTemplate(fixture.ctx, tunTmpl.PublicID, cover, tunTmpl.Version, "admin")
	if err != nil {
		t.Fatalf("UpdateTunnelTemplate covering existing ports (%d..%d) failed: %v", minPort, maxPort, err)
	}

	// Once the forward is marked deleted, any valid range 1..65535 is allowed again.
	if _, err := fixture.repo.db.ExecContext(fixture.ctx, `UPDATE user_forward_rules SET desired_state='deleted' WHERE id=?`, fwd.ID); err != nil {
		t.Fatalf("mark forward deleted: %v", err)
	}
	reopen := *tunTmpl
	reopen.PortRangeStart = 1000
	reopen.PortRangeEnd = 2000
	if _, err := fixture.repo.UpdateTunnelTemplate(fixture.ctx, tunTmpl.PublicID, reopen, tunTmpl.Version, "admin"); err != nil {
		t.Fatalf("UpdateTunnelTemplate after deleting forward failed: %v", err)
	}
}
