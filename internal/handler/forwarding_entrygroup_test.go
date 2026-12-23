package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

type entryGroupHandlerFixture struct {
	fixture forwardingHandlerFixture
	entryB  storage.RemoteServer
	grant   *storage.UserTunnelGrant
	forward *storage.UserForwardRule
}

// newEntryGroupHandlerFixture adds a second entry server to the standard
// fixture and creates a dual-entry forward: (entry + entry2) -> target.
func newEntryGroupHandlerFixture(t *testing.T) entryGroupHandlerFixture {
	t.Helper()
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	entryB := storage.RemoteServer{Name: "entry2", Token: "entry2-token", Status: storage.RemoteServerStatusConnected, IPAddress: "203.0.113.11", XrayMode: "embedded"}
	if err := fixture.repo.CreateRemoteServer(ctx, &entryB); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.UpdateRemoteServerXrayStatus(ctx, entryB.ID, true, "test"); err != nil {
		t.Fatal(err)
	}
	entryID := fixture.forward.Hops[0].ServerID
	exitID := fixture.forward.Hops[1].ServerID
	tunnel, err := fixture.repo.CreateTunnelTemplate(ctx, storage.TunnelTemplate{
		Name: "dual entry", State: storage.TunnelStateActive, BillingMode: storage.ManagedBillingDownload,
		TrafficMultiplierMilli: 1000, CreatedBy: "admin",
		Hops: []storage.TunnelTemplateHop{
			{Strategy: storage.TunnelStrategyFailover, Members: []storage.TunnelHopMember{
				{ServerID: entryID}, {ServerID: entryB.ID},
			}},
			{ServerID: exitID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	billingMode := storage.ManagedBillingDownload
	grant, err := fixture.repo.CreateUserTunnelGrant(ctx, storage.UserTunnelGrant{
		Username: "alice", TunnelID: tunnel.ID, Enabled: true, StartsAt: now.Add(-time.Hour),
		ExpiresAt: &expires, MaxActiveForwards: 4, BillingModeOverride: &billingMode,
		AllowManagedTarget: true, CreatedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	forward, err := fixture.repo.CreateUserForward(ctx, storage.CreateUserForwardInput{
		Username: "alice", Name: "dual-entry", GrantPublicID: grant.PublicID,
		TargetNodeID: fixture.nodeID, TargetHost: "198.51.100.20", TargetPort: 443,
		SourceCIDRs: []string{"198.51.100.0/24"}, EffectiveExpiresAt: &expires, Actor: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.handler.deployForward(ctx, forward); err != nil {
		t.Fatal(err)
	}
	forward, err = fixture.repo.GetUserForward(ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	return entryGroupHandlerFixture{fixture: fixture, entryB: entryB, grant: grant, forward: forward}
}

func TestEntryGroupDeploySpecsAndDTO(t *testing.T) {
	eg := newEntryGroupHandlerFixture(t)
	f := eg.forward
	if len(f.Hops) != 3 || f.ObservedState != storage.ForwardObservedActive {
		t.Fatalf("forward hops/state: %+v", f)
	}
	specs := map[string]ForwardTunnelSpec{}
	eg.fixture.deployer.mu.Lock()
	for _, spec := range eg.fixture.deployer.specs {
		specs[spec.ResourceID] = spec
	}
	eg.fixture.deployer.mu.Unlock()
	entryA, entryB, exit := f.Hops[0], f.Hops[1], f.Hops[2]
	for _, entry := range []storage.UserForwardHop{entryA, entryB} {
		spec, ok := specs[entry.ResourceID]
		if !ok {
			t.Fatalf("no deploy spec for entry member %+v", entry)
		}
		if spec.ListenPort != f.AllocatedEntryPort || spec.ServerID != entry.ServerID {
			t.Fatalf("entry spec listen/server: %+v", spec)
		}
		if len(spec.Targets) != 1 || spec.Targets[0].Host != "198.51.100.20" || spec.Targets[0].Port != exit.ListenPort {
			t.Fatalf("entry spec targets: %+v", spec.Targets)
		}
		if len(spec.SourceCIDRs) != 1 || spec.SourceCIDRs[0] != "198.51.100.0/24" {
			t.Fatalf("entry spec source cidrs: %v", spec.SourceCIDRs)
		}
	}
	exitSpec, ok := specs[exit.ResourceID]
	if !ok {
		t.Fatal("no deploy spec for exit hop")
	}
	// Exit whitelist must contain both entry member IPs.
	joined := strings.Join(exitSpec.SourceCIDRs, ",")
	if !strings.Contains(joined, "203.0.113.10/32") || !strings.Contains(joined, "203.0.113.11/32") {
		t.Fatalf("exit source cidrs=%v want both entry IPs", exitSpec.SourceCIDRs)
	}

	dto := eg.fixture.handler.userForwardDTO(context.Background(), *f)
	if len(dto.Entries) != 2 {
		t.Fatalf("dto entries=%+v want 2", dto.Entries)
	}
	if dto.Entries[0].EntryHost != "203.0.113.10" || dto.Entries[1].EntryHost != "203.0.113.11" {
		t.Fatalf("dto entry hosts: %+v", dto.Entries)
	}
	for _, entry := range dto.Entries {
		if entry.EntryPort != f.AllocatedEntryPort || entry.ServerID == 0 || entry.ServerName == "" {
			t.Fatalf("dto entry: %+v", entry)
		}
	}
	if dto.EntryHost != dto.Entries[0].EntryHost || dto.EntryPort != f.AllocatedEntryPort {
		t.Fatalf("compat entry fields: host=%s port=%d", dto.EntryHost, dto.EntryPort)
	}
}

func TestEntryGroupClientConfigHasBothEntries(t *testing.T) {
	eg := newEntryGroupHandlerFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/api/user/forwards/"+eg.forward.PublicID+"/client-config", nil)
	rec := httptest.NewRecorder()
	eg.fixture.handler.writeForwardClientConfig(rec, req, eg.forward, "alice")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Config  map[string]any   `json:"config"`
		Configs []map[string]any `json:"configs"`
		Entries []struct {
			EntryHost string `json:"entry_host"`
			EntryPort int    `json:"entry_port"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Configs) != 2 || len(body.Entries) != 2 {
		t.Fatalf("configs=%d entries=%d body=%s", len(body.Configs), len(body.Entries), rec.Body.String())
	}
	servers := map[string]bool{}
	for _, cfg := range body.Configs {
		servers[cfg["server"].(string)] = true
		if int(cfg["port"].(float64)) != eg.forward.AllocatedEntryPort {
			t.Fatalf("config port=%v want %d", cfg["port"], eg.forward.AllocatedEntryPort)
		}
		if !strings.Contains(cfg["name"].(string), "·") {
			t.Fatalf("config name not entry-suffixed: %v", cfg["name"])
		}
	}
	if !servers["203.0.113.10"] || !servers["203.0.113.11"] {
		t.Fatalf("config servers=%v want both entries", servers)
	}
	if body.Config["server"] != body.Configs[0]["server"] {
		t.Fatalf("compat config=%v want first entry", body.Config)
	}
}

func TestEntryGroupSuspendResumeSystemSuspendCoverAllMembers(t *testing.T) {
	eg := newEntryGroupHandlerFixture(t)
	ctx := context.Background()
	state := func(resourceID string) string {
		eg.fixture.deployer.mu.Lock()
		defer eg.fixture.deployer.mu.Unlock()
		return eg.fixture.deployer.state[resourceID]
	}
	entryA, entryB, exit := eg.forward.Hops[0], eg.forward.Hops[1], eg.forward.Hops[2]

	if err := eg.fixture.handler.suspendForward(ctx, eg.forward, "alice"); err != nil {
		t.Fatal(err)
	}
	if state(entryA.ResourceID) != "suspended" || state(entryB.ResourceID) != "suspended" {
		t.Fatalf("suspend states: %s %s", state(entryA.ResourceID), state(entryB.ResourceID))
	}
	if state(exit.ResourceID) != "active" {
		t.Fatalf("exit hop should stay deployed on suspend, state=%s", state(exit.ResourceID))
	}

	paused, err := eg.fixture.repo.GetUserForward(ctx, eg.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := eg.fixture.handler.resumeForward(ctx, paused, "alice"); err != nil {
		t.Fatal(err)
	}
	if state(entryA.ResourceID) != "active" || state(entryB.ResourceID) != "active" {
		t.Fatalf("resume states: %s %s", state(entryA.ResourceID), state(entryB.ResourceID))
	}

	active, err := eg.fixture.repo.GetUserForward(ctx, eg.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := eg.fixture.handler.systemSuspendForwardLocked(ctx, active, "grant_inactive"); err != nil {
		t.Fatal(err)
	}
	if state(entryA.ResourceID) != "suspended" || state(entryB.ResourceID) != "suspended" {
		t.Fatalf("system suspend states: %s %s", state(entryA.ResourceID), state(entryB.ResourceID))
	}
}

func TestEntryGroupLimiterSnapshotsCoverAllMembers(t *testing.T) {
	eg := newEntryGroupHandlerFixture(t)
	ctx := context.Background()
	grant := *eg.grant
	grant.PerForwardSpeedMbps = 80
	if _, err := eg.fixture.repo.UpdateUserTunnelGrant(ctx, grant.PublicID, grant.Username, grant, grant.Version, "admin"); err != nil {
		t.Fatal(err)
	}
	pusher := NewLimiterConfigPusher(eg.fixture.repo, nil)
	for _, entry := range eg.forward.Hops[:2] {
		snapshots, err := pusher.buildForwardingLimiterSnapshots(ctx, entry.ServerID)
		if err != nil {
			t.Fatal(err)
		}
		payload, ok := findForwardingLimiterPayload(snapshots, entry.ResourceTag)
		if !ok || !payload.InboundSharedLimit || payload.NodeLimit != 10_000_000 {
			t.Fatalf("server %d limiter snapshot=%+v found=%t", entry.ServerID, payload, ok)
		}
	}
	serverIDs, err := pusher.collectServerIDsForUser(ctx, "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	found := map[int64]bool{}
	for _, id := range serverIDs {
		found[id] = true
	}
	for _, entry := range eg.forward.Hops[:2] {
		if !found[entry.ServerID] {
			t.Fatalf("collectServerIDsForUser=%v missing entry server %d", serverIDs, entry.ServerID)
		}
	}
}

func TestTunnelLBRequiredServerIDs(t *testing.T) {
	group := func(strategy string, ids ...int64) storage.TunnelTemplateHop {
		members := make([]storage.TunnelHopMember, len(ids))
		for i, id := range ids {
			members[i] = storage.TunnelHopMember{ServerID: id}
		}
		return storage.TunnelTemplateHop{Strategy: strategy, Members: members}
	}
	cases := []struct {
		name string
		hops []storage.TunnelTemplateHop
		want []int64
	}{
		{"dual entry single exit", []storage.TunnelTemplateHop{group("failover", 1, 2), group("single", 3)}, nil},
		{"single entry group exit", []storage.TunnelTemplateHop{group("single", 1), group("failover", 2, 3)}, []int64{1}},
		{"dual entry group exit", []storage.TunnelTemplateHop{group("failover", 1, 2), group("round_robin", 3, 4)}, []int64{1, 2}},
		{"single hop group", []storage.TunnelTemplateHop{group("failover", 1, 2)}, nil},
		{"non-single strategy single member next", []storage.TunnelTemplateHop{group("single", 1), group("failover", 2)}, []int64{1}},
	}
	for _, tc := range cases {
		got := tunnelLBRequiredServerIDs(tc.hops)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
			}
		}
	}
}

func TestProbeTunnelCapabilitiesRequiresLBForGroupSenders(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	entryID := fixture.forward.Hops[0].ServerID
	exitID := fixture.forward.Hops[1].ServerID
	// Fake deployer has no ProbeLB: a route whose entry sends multi-target
	// specs must fail closed with an explicit tunnel_lb_v1 error.
	groupExit := []storage.TunnelTemplateHop{
		{Strategy: storage.TunnelStrategySingle, Members: []storage.TunnelHopMember{{ServerID: entryID}}},
		{Strategy: storage.TunnelStrategyFailover, Members: []storage.TunnelHopMember{{ServerID: exitID}, {ServerID: entryID}}},
	}
	err := fixture.handler.probeTunnelServerCapabilities(ctx, []int64{entryID, exitID}, groupExit)
	if err == nil || !strings.Contains(err.Error(), "tunnel_lb_v1") {
		t.Fatalf("group-exit probe err=%v want tunnel_lb_v1 capability error", err)
	}
	// Dual-entry with a single exit sends only single-target specs: ordinary
	// capability is enough.
	dualEntry := []storage.TunnelTemplateHop{
		{Strategy: storage.TunnelStrategyFailover, Members: []storage.TunnelHopMember{{ServerID: entryID}, {ServerID: exitID}}},
		{Strategy: storage.TunnelStrategySingle, Members: []storage.TunnelHopMember{{ServerID: exitID}}},
	}
	if err := fixture.handler.probeTunnelServerCapabilities(ctx, []int64{entryID, exitID}, dualEntry); err != nil {
		t.Fatalf("dual-entry single-exit probe: %v", err)
	}
}
