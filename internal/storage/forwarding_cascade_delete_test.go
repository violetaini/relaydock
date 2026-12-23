package storage

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestCascadeDeleteTunnelTemplateImpactAndCleanup(t *testing.T) {
	f := newForwardingStorageFixture(t)
	_, partner, err := f.repo.SwitchTunnelTemplateDirection(f.ctx, f.tunnel.PublicID, TunnelDirectionBidirectional, "", "admin")
	if err != nil {
		t.Fatalf("to bidirectional: %v", err)
	}
	now := time.Now().UTC()
	expires := now.Add(24 * time.Hour)
	partnerGrant, err := f.repo.CreateUserTunnelGrant(f.ctx, UserTunnelGrant{
		Username: "bob", TunnelID: partner.ID, Enabled: true, StartsAt: now.Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 10,
		BillingModeOverride: forwardingBillingModePtr(ManagedBillingBoth),
		AllowManagedTarget:  true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatalf("CreateUserTunnelGrant partner: %v", err)
	}
	forward := f.createForward(t, "cascade-forward")
	// Package referencing both directions plus an unrelated tunnel entry.
	other, err := f.repo.CreateTunnelTemplate(f.ctx, TunnelTemplate{
		Name: "other", State: TunnelStateActive, Network: ForwardNetworkTCP, BillingMode: ManagedBillingBoth,
		TrafficMultiplierMilli: 1000, PortRangeStart: 41000, PortRangeEnd: 42000, CreatedBy: "admin",
		Hops: []TunnelTemplateHop{{ServerID: f.servers[0].ID}},
	})
	if err != nil {
		t.Fatalf("CreateTunnelTemplate other: %v", err)
	}
	grantsJSON, _ := json.Marshal([]PackageForwardingGrant{
		{TunnelID: f.tunnel.ID, MaxActiveForwards: 5},
		{TunnelID: partner.ID, MaxActiveForwards: 5},
		{TunnelID: other.ID, MaxActiveForwards: 3},
	})
	if _, err := f.repo.db.ExecContext(f.ctx, `INSERT INTO packages(name,forwarding_grants) VALUES(?,?)`, "pkg", string(grantsJSON)); err != nil {
		t.Fatalf("insert package: %v", err)
	}
	onlyJSON, _ := json.Marshal([]PackageForwardingGrant{{TunnelID: f.tunnel.ID, MaxActiveForwards: 1}})
	if _, err := f.repo.db.ExecContext(f.ctx, `INSERT INTO packages(name,forwarding_grants) VALUES(?,?)`, "only-pkg", string(onlyJSON)); err != nil {
		t.Fatalf("insert only package: %v", err)
	}

	impact, err := f.repo.GetTunnelTemplateDeleteImpact(f.ctx, f.tunnel.PublicID)
	if err != nil {
		t.Fatalf("impact: %v", err)
	}
	if len(impact.Templates) != 2 || len(impact.Forwards) != 1 || impact.Forwards[0].PublicID != forward.PublicID {
		t.Fatalf("impact templates/forwards: %+v", impact)
	}
	if len(impact.Grants) != 2 {
		t.Fatalf("impact grants: %+v", impact.Grants)
	}
	if len(impact.Packages) != 2 {
		t.Fatalf("impact packages: %+v", impact.Packages)
	}
	remaining := map[string]int{}
	for _, p := range impact.Packages {
		remaining[p.Name] = p.RemainingGrants
	}
	if remaining["pkg"] != 1 || remaining["only-pkg"] != 0 {
		t.Fatalf("remaining grants: %v", remaining)
	}

	// Live forward blocks the storage cascade (handler cleans nodes first).
	if _, err := f.repo.DeleteTunnelTemplateCascade(f.ctx, f.tunnel.PublicID, "admin"); !errors.Is(err, ErrForwardingConflict) {
		t.Fatalf("cascade with live forward err=%v want conflict", err)
	}
	if _, err := f.repo.GetTunnelTemplate(f.ctx, f.tunnel.PublicID); err != nil {
		t.Fatalf("template must survive blocked cascade: %v", err)
	}

	// Simulate handler node cleanup finalizing the forward.
	if _, err := f.repo.SetUserForwardDesired(f.ctx, forward.PublicID, "alice", ForwardDesiredDeleted, ForwardObservedCleanupPending, "none", "admin"); err != nil {
		t.Fatalf("mark deleted: %v", err)
	}
	if err := f.repo.FinalizeUserForwardDelete(f.ctx, forward.ID); err != nil {
		t.Fatalf("finalize: %v", err)
	}

	done, err := f.repo.DeleteTunnelTemplateCascade(f.ctx, f.tunnel.PublicID, "admin")
	if err != nil {
		t.Fatalf("cascade: %v", err)
	}
	if len(done.Templates) != 2 {
		t.Fatalf("done templates: %+v", done.Templates)
	}
	for _, tpl := range []*TunnelTemplate{f.tunnel, partner} {
		if _, err := f.repo.GetTunnelTemplate(f.ctx, tpl.PublicID); !errors.Is(err, ErrTunnelTemplateNotFound) {
			t.Fatalf("template %s still exists err=%v", tpl.PublicID, err)
		}
	}
	if _, err := f.repo.GetTunnelTemplate(f.ctx, other.PublicID); err != nil {
		t.Fatalf("unrelated template lost: %v", err)
	}
	var grantCount int
	if err := f.repo.db.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM user_tunnel_grants WHERE id IN (?,?)`, f.grant.ID, partnerGrant.ID).Scan(&grantCount); err != nil || grantCount != 0 {
		t.Fatalf("grants left=%d err=%v", grantCount, err)
	}
	rows, err := f.repo.db.QueryContext(f.ctx, `SELECT name,forwarding_grants FROM packages ORDER BY id`)
	if err != nil {
		t.Fatalf("packages query: %v", err)
	}
	defer rows.Close()
	kept := map[string][]PackageForwardingGrant{}
	for rows.Next() {
		var name, raw string
		if err := rows.Scan(&name, &raw); err != nil {
			t.Fatalf("scan package: %v", err)
		}
		var parsed []PackageForwardingGrant
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("parse package grants: %v", err)
		}
		kept[name] = parsed
	}
	if len(kept["pkg"]) != 1 || kept["pkg"][0].TunnelID != other.ID {
		t.Fatalf("pkg grants after cascade: %+v", kept["pkg"])
	}
	if len(kept["only-pkg"]) != 0 {
		t.Fatalf("only-pkg must be kept with no forwarding grants: %+v", kept["only-pkg"])
	}
	audit, err := f.repo.ListForwardAudit(f.ctx, "", "tunnel_template", f.tunnel.ID, 10)
	if err != nil || len(audit) == 0 || audit[0].Action != "cascade_delete" || audit[0].Details == "" {
		t.Fatalf("audit: %+v err=%v", audit, err)
	}
}
