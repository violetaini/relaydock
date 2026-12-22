package storage

import (
	"errors"
	"testing"
	"time"
)

func TestSwitchTunnelDirectionSingleHopRejected(t *testing.T) {
	f := newForwardingStorageFixture(t)
	single, err := f.repo.CreateTunnelTemplate(f.ctx, TunnelTemplate{
		Name: "DMIT入口", State: TunnelStateActive, Network: ForwardNetworkTCPUDP, BillingMode: ManagedBillingBoth,
		TrafficMultiplierMilli: 1000, PortRangeStart: 1, PortRangeEnd: 65535, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{{ServerID: f.servers[0].ID}},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate: %v", err)
	}
	if _, _, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, single.PublicID, TunnelDirectionBidirectional, "", "admin"); !errors.Is(err, ErrForwardingInvalid) {
		t.Fatalf("single-hop bidirectional error=%v want invalid", err)
	}
	// Single stays single as a no-op.
	if _, partner, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, single.PublicID, TunnelDirectionSingle, "", "admin"); err != nil || partner != nil {
		t.Fatalf("single no-op partner=%v err=%v", partner, err)
	}
}

func TestSwitchTunnelDirectionCreatesAndDeletesReverse(t *testing.T) {
	f := newForwardingStorageFixture(t)
	primary, partner, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionBidirectional, "", "admin")
	if err != nil {
		t.Fatalf("to bidirectional: %v", err)
	}
	if primary.ID != f.tunnel.ID || partner == nil || partner.ID == primary.ID {
		t.Fatalf("primary=%+v partner=%+v", primary, partner)
	}
	if partner.Name != primary.Name || partner.TrafficMultiplierMilli != primary.TrafficMultiplierMilli ||
		partner.PortRangeStart != primary.PortRangeStart || partner.PortRangeEnd != primary.PortRangeEnd ||
		partner.BillingMode != primary.BillingMode || partner.Network != primary.Network {
		t.Fatalf("partner fields diverge: %+v vs %+v", partner, primary)
	}
	if len(partner.Hops) != 2 || partner.Hops[0].ServerID != f.servers[1].ID || partner.Hops[1].ServerID != f.servers[0].ID {
		t.Fatalf("partner hops not mirrored: %+v", partner.Hops)
	}
	// Idempotent: switching again returns the same partner.
	_, again, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionBidirectional, "", "admin")
	if err != nil || again == nil || again.ID != partner.ID {
		t.Fatalf("idempotent partner=%+v err=%v", again, err)
	}
	// Back to single deletes the partner, primary untouched.
	if _, gone, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionSingle, partner.PublicID, "admin"); err != nil || gone != nil {
		t.Fatalf("to single gone=%v err=%v", gone, err)
	}
	if _, err := f.repo.GetTunnelTemplate(f.ctx, partner.PublicID); !errors.Is(err, ErrTunnelTemplateNotFound) {
		t.Fatalf("partner still exists err=%v", err)
	}
	if _, err := f.repo.GetTunnelTemplate(f.ctx, f.tunnel.PublicID); err != nil {
		t.Fatalf("primary lost: %v", err)
	}
}

func TestSwitchTunnelDirectionSingleBlockedByReverseGrantAndForward(t *testing.T) {
	f := newForwardingStorageFixture(t)
	_, partner, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionBidirectional, "", "admin")
	if err != nil {
		t.Fatalf("to bidirectional: %v", err)
	}
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	grant, err := f.repo.CreateUserTunnelGrant(f.ctx, UserTunnelGrant{
		Username: "alice", TunnelID: partner.ID, Enabled: true, StartsAt: now.Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 100,
		BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget:  true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateUserTunnelGrant: %v", err)
	}
	if _, _, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionSingle, partner.PublicID, "admin"); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("grant-blocked error=%v want conflict", err)
	}
	if _, err := f.repo.CreateUserForward(f.ctx, CreateUserForwardInput{
		Username: "alice", Name: "reverse-forward", GrantPublicID: grant.PublicID,
		TargetNodeID: 42, TargetHost: "198.51.100.42", TargetPort: 443,
		SourceCIDRs: []string{"198.51.100.0/24"}, EffectiveExpiresAt: grant.ExpiresAt, Actor: "alice",
	}); err != nil {
		t.Fatalf("CreateUserForward: %v", err)
	}
	if _, _, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionSingle, partner.PublicID, "admin"); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("forward-blocked error=%v want conflict", err)
	}
	if _, err := f.repo.GetTunnelTemplate(f.ctx, partner.PublicID); err != nil {
		t.Fatalf("partner must survive blocked switch: %v", err)
	}
}
