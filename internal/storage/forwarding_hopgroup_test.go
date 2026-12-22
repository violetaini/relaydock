package storage

import (
	"testing"
	"time"
)

func TestTunnelHopGroupInstantiation(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	third := RemoteServer{Name: "edge-c", Token: "token-c", Status: RemoteServerStatusConnected, IPAddress: "203.0.113.3", XrayMode: "embedded"}
	if err := fixture.repo.CreateRemoteServer(fixture.ctx, &third); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.UpdateRemoteServerXrayStatus(fixture.ctx, third.ID, true, "test"); err != nil {
		t.Fatal(err)
	}
	tunnel, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, TunnelTemplate{
		Name: "grouped", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000,
		AllowManagedTarget: true, PortRangeStart: 39000, PortRangeEnd: 40000, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{
			{ServerID: fixture.servers[0].ID},
			{Strategy: TunnelStrategyFailover, Members: []TunnelHopMember{
				{ServerID: fixture.servers[1].ID, Weight: 2},
				{ServerID: third.ID},
			}},
		},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate: %v", err)
	}
	if len(tunnel.Hops) != 2 || len(tunnel.Hops[1].Members) != 2 || tunnel.Hops[1].Strategy != TunnelStrategyFailover {
		t.Fatalf("unexpected grouped hops: %+v", tunnel.Hops)
	}
	if tunnel.Hops[0].Strategy != TunnelStrategySingle || len(tunnel.Hops[0].Members) != 1 {
		t.Fatalf("legacy hop not single-member: %+v", tunnel.Hops[0])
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
		Username: "alice", Name: "grouped-fwd", GrantPublicID: grant.PublicID,
		TargetNodeID: 42, TargetHost: "198.51.100.42", TargetPort: 443,
		RequestedEntryPort: 39500, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	if forward.AllocatedEntryPort != 39500 || len(forward.Hops) != 3 {
		t.Fatalf("entry port/hops: port=%d hops=%+v", forward.AllocatedEntryPort, forward.Hops)
	}
	// Group members share one logical port; entry targets that port.
	if forward.Hops[1].ListenPort != forward.Hops[2].ListenPort {
		t.Fatalf("group ports differ: %d vs %d", forward.Hops[1].ListenPort, forward.Hops[2].ListenPort)
	}
	if forward.Hops[0].NextPort != forward.Hops[1].ListenPort {
		t.Fatalf("entry next port %d != group port %d", forward.Hops[0].NextPort, forward.Hops[1].ListenPort)
	}
	if forward.Hops[1].MemberIndex != 0 || forward.Hops[2].MemberIndex != 1 ||
		forward.Hops[2].Priority != 1 || forward.Hops[1].Weight != 2 ||
		forward.Hops[1].Strategy != TunnelStrategyFailover {
		t.Fatalf("member fields: %+v", forward.Hops)
	}
	// Pause/resume state covers all member rows.
	if _, err := fixture.repo.SetUserForwardDesired(fixture.ctx, forward.PublicID, "alice", ForwardDesiredInactive, ForwardObservedProvisioning, "user_disabled", "alice"); err != nil {
		t.Fatal(err)
	}
	paused, err := fixture.repo.GetUserForward(fixture.ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, hop := range paused.Hops {
		if hop.DesiredState != ForwardDesiredInactive {
			t.Fatalf("hop %d desired=%s want inactive", hop.ID, hop.DesiredState)
		}
	}
	if paused.AllocatedEntryPort != 39500 {
		t.Fatalf("entry port changed on pause: %d", paused.AllocatedEntryPort)
	}
}

func TestTunnelHopGroupValidation(t *testing.T) {
	fixture := newForwardingStorageFixture(t)
	base := TunnelTemplate{
		Name: "bad", State: TunnelStateActive, Network: ForwardNetworkTCPUDP,
		BillingMode: ManagedBillingBoth, TrafficMultiplierMilli: 1000,
		AllowManagedTarget: true, PortRangeStart: 39000, PortRangeEnd: 40000, CreatedBy: "admin",
	}
	bad := base
	bad.Hops = []TunnelTemplateHop{{Strategy: TunnelStrategySingle, Members: []TunnelHopMember{
		{ServerID: fixture.servers[0].ID}, {ServerID: fixture.servers[1].ID},
	}}}
	if _, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, bad); err == nil {
		t.Fatal("single strategy with two members accepted")
	}
	dup := base
	dup.Hops = []TunnelTemplateHop{{Strategy: TunnelStrategyFailover, Members: []TunnelHopMember{
		{ServerID: fixture.servers[0].ID}, {ServerID: fixture.servers[0].ID},
	}}}
	if _, err := fixture.repo.CreateTunnelTemplate(fixture.ctx, dup); err == nil {
		t.Fatal("duplicate member server accepted")
	}
}
