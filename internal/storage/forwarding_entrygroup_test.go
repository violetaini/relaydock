package storage

import (
	"errors"
	"testing"
	"time"
)

// entryGroupFixture builds the dual-entry shape: entry group
// (servers[0] + third) -> exit servers[1], with one forward created.
func entryGroupFixture(t *testing.T) (forwardingStorageFixture, RemoteServer, *UserForwardRule) {
	t.Helper()
	fixture := newForwardingStorageFixture(t)
	third := RemoteServer{Name: "edge-c", Token: "token-c", Status: RemoteServerStatusConnected, IPAddress: "203.0.113.3", XrayMode: "embedded"}
	if err := fixture.repo.CreateRemoteServer(fixture.ctx, &third); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.UpdateRemoteServerXrayStatus(fixture.ctx, third.ID, true, "test"); err != nil {
		t.Fatal(err)
	}
	tunnel, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "dual-entry", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000,
		AllowManagedTarget: true, PortRangeStart: 39000, PortRangeEnd: 40000, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{
			{Strategy: TunnelStrategyFailover, Members: []TunnelHopMember{
				{ServerID: fixture.servers[0].ID},
				{ServerID: third.ID},
			}},
			{ServerID: fixture.servers[1].ID},
		},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate: %v", err)
	}
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	grant, err := fixture.repo.CreateUserTunnelGrant(fixture.ctx, UserTunnelGrant{
		Username: "alice", TunnelID: tunnel.ID, Enabled: true, StartsAt: now.Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 10, PerForwardSpeedMbps: 50,
		BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget:  true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	forward, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "dual-entry-fwd", GrantPublicID: grant.PublicID,
		TargetNodeID: 42, TargetHost: "198.51.100.42", TargetPort: 443,
		RequestedEntryPort: 39500, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	return fixture, third, forward
}

func TestEntryGroupInstantiation(t *testing.T) {
	fixture, third, forward := entryGroupFixture(t)
	if forward.AllocatedEntryPort != 39500 || len(forward.Hops) != 3 {
		t.Fatalf("entry port/hops: port=%d hops=%+v", forward.AllocatedEntryPort, forward.Hops)
	}
	entryA, entryB, exit := forward.Hops[0], forward.Hops[1], forward.Hops[2]
	if entryA.Position != 0 || entryB.Position != 0 || exit.Position != 1 {
		t.Fatalf("positions: %+v", forward.Hops)
	}
	if entryA.ServerID != fixture.servers[0].ID || entryB.ServerID != third.ID || exit.ServerID != fixture.servers[1].ID {
		t.Fatalf("member servers: %+v", forward.Hops)
	}
	// Both entry members listen on the same fixed entry port.
	if entryA.ListenPort != 39500 || entryB.ListenPort != 39500 {
		t.Fatalf("entry listen ports: %d %d", entryA.ListenPort, entryB.ListenPort)
	}
	// Both entry members target the exit hop.
	for _, entry := range []UserForwardHop{entryA, entryB} {
		if entry.NextPort != exit.ListenPort || entry.NextHost != fixture.servers[1].IPAddress {
			t.Fatalf("entry next %s:%d want %s:%d", entry.NextHost, entry.NextPort, fixture.servers[1].IPAddress, exit.ListenPort)
		}
	}
	if entryA.ResourceTag == entryB.ResourceTag || entryA.ResourceID == entryB.ResourceID {
		t.Fatalf("entry members share identity: %+v %+v", entryA, entryB)
	}
	// Port allocations and collector baselines exist on both entry servers.
	for _, entry := range []UserForwardHop{entryA, entryB} {
		var allocations, baselines int
		if err := fixture.repo.db.QueryRowContext(fixture.ctx,
			`SELECT COUNT(*) FROM server_port_allocations WHERE server_id=? AND port=39500 AND owner_type='forward_hop' AND owner_id=?`,
			entry.ServerID, entry.ID).Scan(&allocations); err != nil {
			t.Fatal(err)
		}
		if allocations != 2 { // tcp + udp
			t.Fatalf("server %d allocations=%d want 2", entry.ServerID, allocations)
		}
		if err := fixture.repo.db.QueryRowContext(fixture.ctx,
			`SELECT COUNT(*) FROM node_traffic WHERE server_id=? AND tag=? AND type='inbound'`,
			entry.ServerID, entry.ResourceTag).Scan(&baselines); err != nil {
			t.Fatal(err)
		}
		if baselines != 1 {
			t.Fatalf("server %d baseline rows=%d want 1", entry.ServerID, baselines)
		}
	}
}

func TestEntryGroupBillingSumsMembersOnce(t *testing.T) {
	fixture, _, forward := entryGroupFixture(t)
	setCounter := func(hop UserForwardHop, up, down int64) {
		t.Helper()
		if _, err := fixture.repo.db.ExecContext(fixture.ctx,
			`INSERT INTO node_traffic(server_id,tag,type,uplink,downlink,total_uplink,total_downlink,last_uplink,last_downlink)
			 VALUES(?,?,'inbound',?,?,0,0,0,0)
			 ON CONFLICT(server_id,tag,type) DO UPDATE SET uplink=excluded.uplink, downlink=excluded.downlink`,
			hop.ServerID, hop.ResourceTag, up, down); err != nil {
			t.Fatal(err)
		}
	}
	setCounter(forward.Hops[0], 100, 1000)
	setCounter(forward.Hops[1], 50, 500)
	setCounter(forward.Hops[2], 999999, 999999) // exit hop must never be billed
	if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	usage, err := fixture.repo.GetUserForwardUsage(fixture.ctx, forward.ID)
	if err != nil {
		t.Fatal(err)
	}
	if usage.UplinkBytes != 150 || usage.DownlinkBytes != 1500 {
		t.Fatalf("usage=%+v want up=150 down=1500", usage)
	}
	// Re-sync without new traffic must not double count.
	if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	usage, _ = fixture.repo.GetUserForwardUsage(fixture.ctx, forward.ID)
	if usage.UplinkBytes != 150 || usage.DownlinkBytes != 1500 {
		t.Fatalf("usage after re-sync=%+v want up=150 down=1500", usage)
	}
	// Traffic on the second entry only is billed exactly once.
	setCounter(forward.Hops[1], 60, 700)
	if err := fixture.repo.SyncUserForwardUsage(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	usage, _ = fixture.repo.GetUserForwardUsage(fixture.ctx, forward.ID)
	if usage.UplinkBytes != 160 || usage.DownlinkBytes != 1700 {
		t.Fatalf("usage after second-entry traffic=%+v want up=160 down=1700", usage)
	}
}

func TestEntryGroupRequestedPortChangeMovesAllMembers(t *testing.T) {
	fixture, third, forward := entryGroupFixture(t)
	updated, err := fixture.repo.UpdateUserForward(fixture.ctx, forward.PublicID, "alice", UpdateUserForwardInput{
		Name: forward.Name, RequestedEntryPort: 39600, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("UpdateUserForward: %v", err)
	}
	if updated.AllocatedEntryPort != 39600 {
		t.Fatalf("allocated=%d want 39600", updated.AllocatedEntryPort)
	}
	for _, hop := range updated.Hops {
		if hop.Position == 0 && hop.ListenPort != 39600 {
			t.Fatalf("entry hop on server %d listen=%d want 39600", hop.ServerID, hop.ListenPort)
		}
	}
	// A port occupied on only the second entry server must conflict and
	// leave both members on the old port.
	if _, err := fixture.repo.db.ExecContext(fixture.ctx,
		`INSERT INTO server_port_allocations(server_id,network,port,owner_type,owner_id) VALUES(?,'tcp',39700,'other',1)`,
		third.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.UpdateUserForward(fixture.ctx, forward.PublicID, "alice", UpdateUserForwardInput{
		Name: forward.Name, RequestedEntryPort: 39700, Actor: "alice",
	}); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("conflicting port change err=%v want conflict", err)
	}
	after, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if after.AllocatedEntryPort != 39600 {
		t.Fatalf("allocated after conflict=%d want 39600", after.AllocatedEntryPort)
	}
	for _, hop := range after.Hops {
		if hop.Position == 0 && hop.ListenPort != 39600 {
			t.Fatalf("entry hop moved despite conflict: %+v", hop)
		}
	}
}

func TestSingleHopMultiEntryDirectTarget(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	tunnel, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "dual-entry-direct", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000,
		AllowManagedTarget: true, PortRangeStart: 39000, PortRangeEnd: 40000, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{
			{Strategy: TunnelStrategyRoundRobin, Members: []TunnelHopMember{
				{ServerID: fixture.servers[0].ID},
				{ServerID: fixture.servers[1].ID},
			}},
		},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate single-hop group: %v", err)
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
		t.Fatal(err)
	}
	forward, err := fixture.repo.CreateUserForward(fixture.ctx, CreateUserForwardInput{
		Username: "alice", Name: "direct", GrantPublicID: grant.PublicID,
		TargetNodeID: 42, TargetHost: "198.51.100.42", TargetPort: 443,
		RequestedEntryPort: 39501, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	if len(forward.Hops) != 2 {
		t.Fatalf("hops=%+v want 2 entry members", forward.Hops)
	}
	for _, hop := range forward.Hops {
		if hop.ListenPort != 39501 || hop.NextHost != "198.51.100.42" || hop.NextPort != 443 {
			t.Fatalf("direct entry hop: %+v", hop)
		}
	}
	// One hop group is still a single-server-class route for direction:
	// multi-member does not make it bidirectional-capable.
	if _, _, err := fixture.repo.SwitchTunnelTemplateDirection(fixture.ctx, tunnel.PublicID, TunnelDirectionBidirectional, "", "admin"); !errors.Is(err, ErrForwardingInvalid) {
		t.Fatalf("single-hop-group bidirectional err=%v want invalid", err)
	}
}

func TestEntryGroupDirectionMirror(t *testing.T) {
	fixture, third, _ := entryGroupFixture(t)
	templates, err := fixture.repo.ListTunnelTemplates(fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var primary *TunnelTemplate
	for i := range templates {
		if templates[i].Name == "dual-entry" {
			primary = &templates[i]
		}
	}
	if primary == nil {
		t.Fatal("dual-entry template not found")
	}
	_, partner, err := fixture.repo.SwitchTunnelTemplateDirection(fixture.ctx, primary.PublicID, TunnelDirectionBidirectional, "", "admin")
	if err != nil {
		t.Fatalf("to bidirectional: %v", err)
	}
	if partner == nil || len(partner.Hops) != 2 {
		t.Fatalf("partner=%+v", partner)
	}
	// Reverse entry = forward exit; reverse exit group = forward entry group.
	if len(partner.Hops[0].EffectiveMembers()) != 1 || partner.Hops[0].EffectiveMembers()[0].ServerID != fixture.servers[1].ID {
		t.Fatalf("reverse entry: %+v", partner.Hops[0])
	}
	reverseExit := partner.Hops[1].EffectiveMembers()
	if len(reverseExit) != 2 || reverseExit[0].ServerID != fixture.servers[0].ID || reverseExit[1].ServerID != third.ID {
		t.Fatalf("reverse exit group: %+v", partner.Hops[1])
	}
	if partner.Hops[1].EffectiveStrategy() != TunnelStrategyFailover {
		t.Fatalf("reverse exit strategy=%s", partner.Hops[1].EffectiveStrategy())
	}
	// Idempotent re-switch finds the same partner (mirror detection with groups).
	_, again, err := fixture.repo.SwitchTunnelTemplateDirection(fixture.ctx, primary.PublicID, TunnelDirectionBidirectional, "", "admin")
	if err != nil || again == nil || again.ID != partner.ID {
		t.Fatalf("idempotent partner=%+v err=%v", again, err)
	}
}
