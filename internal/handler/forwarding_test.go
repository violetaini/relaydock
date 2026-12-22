package handler

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

type fakeForwardTunnelDeployer struct {
	mu                 sync.Mutex
	generation         map[string]int64
	state              map[string]string
	applyCalls         int
	suspendCalls       int
	removeCalls        int
	failApplyServer    int64
	failSuspendOnce    bool
	portConflictServer int64
	portConflictOnce   bool
	failRemoveResource string
	failRemoveOnce     bool
	specs              []ForwardTunnelSpec
	operations         []string
}

type blockingProbeForwardTunnelDeployer struct {
	*fakeForwardTunnelDeployer
	probeOnce sync.Once
	entered   chan struct{}
	release   chan struct{}
}

func (d *blockingProbeForwardTunnelDeployer) Probe(ctx context.Context, _ int64) error {
	d.probeOnce.Do(func() { close(d.entered) })
	select {
	case <-d.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func newFakeForwardTunnelDeployer() *fakeForwardTunnelDeployer {
	return &fakeForwardTunnelDeployer{generation: map[string]int64{}, state: map[string]string{}}
}

func (d *fakeForwardTunnelDeployer) Probe(context.Context, int64) error { return nil }

func (d *fakeForwardTunnelDeployer) Apply(_ context.Context, spec ForwardTunnelSpec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.applyCalls++
	d.specs = append(d.specs, spec)
	d.operations = append(d.operations, "apply:"+spec.ResourceID)
	if d.portConflictOnce && d.portConflictServer == spec.ServerID {
		d.portConflictOnce = false
		return ErrForwardTunnelPortInUse
	}
	if d.failApplyServer == spec.ServerID {
		return errors.New("temporary apply failure")
	}
	current := d.generation[spec.ResourceID]
	if spec.Generation < current || (spec.Generation == current && d.state[spec.ResourceID] == "suspended") {
		return errors.New("generation conflict")
	}
	d.generation[spec.ResourceID] = spec.Generation
	d.state[spec.ResourceID] = "active"
	return nil
}

func (d *fakeForwardTunnelDeployer) Suspend(_ context.Context, _ int64, resourceID string, generation int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.suspendCalls++
	if d.failSuspendOnce {
		d.failSuspendOnce = false
		return errors.New("temporary suspend failure")
	}
	if generation < d.generation[resourceID] {
		return errors.New("stale generation")
	}
	d.generation[resourceID] = generation
	d.state[resourceID] = "suspended"
	return nil
}

func (d *fakeForwardTunnelDeployer) Remove(_ context.Context, _ int64, resourceID string, generation int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removeCalls++
	d.operations = append(d.operations, "remove:"+resourceID)
	if d.failRemoveOnce && d.failRemoveResource == resourceID {
		d.failRemoveOnce = false
		return errors.New("temporary remove failure")
	}
	if generation < d.generation[resourceID] {
		return errors.New("stale generation")
	}
	d.generation[resourceID], d.state[resourceID] = generation, "deleted"
	return nil
}

type forwardingHandlerFixture struct {
	repo        *storage.TrafficRepository
	handler     *ForwardingHandler
	deployer    *fakeForwardTunnelDeployer
	grant       *storage.UserTunnelGrant
	forward     *storage.UserForwardRule
	nodeID      int64
	selectionID int64
	dbPath      string
}

func newForwardingHandlerFixture(t *testing.T) forwardingHandlerFixture {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "forwarding-handler.db")
	repo, err := storage.NewTrafficRepository(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	ctx := context.Background()
	if err := repo.CreateUser(ctx, "admin", "admin@example.test", "Admin", "hash", storage.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateUser(ctx, "alice", "alice@example.test", "Alice", "hash", storage.RoleUser, ""); err != nil {
		t.Fatal(err)
	}
	servers := make([]storage.RemoteServer, 2)
	for i := range servers {
		servers[i] = storage.RemoteServer{Name: []string{"entry", "target"}[i], Token: []string{"entry-token", "target-token"}[i], Status: storage.RemoteServerStatusConnected, IPAddress: []string{"203.0.113.10", "198.51.100.20"}[i], XrayMode: "embedded"}
		if err := repo.CreateRemoteServer(ctx, &servers[i]); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.UpdateRemoteServerXrayStatus(ctx, servers[i].ID, true, "test"); err != nil {
			t.Fatal(err)
		}
	}
	node, err := repo.CreateNode(ctx, storage.Node{
		Username: "admin", NodeName: "Reality target", Protocol: "vless", Enabled: true,
		OriginalServer: servers[1].Name, InboundTag: "vless-reality",
		ClashConfig: `{"name":"Reality target","type":"vless","server":"198.51.100.20","port":443,"uuid":"admin-secret","servername":"www.example.com"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	offer, err := repo.CreateSelfServiceNodeOffer(ctx, node.ID, servers[1].ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	managedExpires := now.Add(2 * time.Hour)
	if _, err := repo.CreateUserServerGrant(ctx, storage.UserServerGrant{
		Username: "alice", ServerID: servers[1].ID, Enabled: true,
		StartsAt: now.Add(-time.Hour), ExpiresAt: &managedExpires, MaxActiveNodes: 1,
		BillingMode: storage.ManagedBillingDownload, ResetPolicy: storage.ManagedResetNone,
		ResetDay: 1, BillingTimezone: "Asia/Shanghai", CreatedBy: "admin",
	}); err != nil {
		t.Fatal(err)
	}
	activation, err := repo.ActivateUserNodeSelection(ctx, "alice", offer.ID, "alice", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.MarkUserInboundAccessSourceApplied(ctx, activation.Source.ID, activation.Source.Generation,
		storage.ManagedObservedActive, now); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUserInboundConfig(ctx, storage.UserInboundConfig{Username: "alice", ServerID: servers[1].ID, InboundTag: node.InboundTag, Protocol: "vless", CredentialJSON: `{"id":"alice-user-id"}`}); err != nil {
		t.Fatal(err)
	}
	credential, err := repo.GetUserInboundConfig(ctx, "alice", servers[1].ID, node.InboundTag)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SetUserNodeSelectionCredential(ctx, activation.Selection.ID, credential.ID); err != nil {
		t.Fatal(err)
	}
	tunnel, err := repo.CreateTunnelTemplate(ctx, storage.TunnelTemplate{Name: "two hop", State: storage.TunnelStateActive, BillingMode: storage.ManagedBillingDownload, TrafficMultiplierMilli: 1000, CreatedBy: "admin", Hops: []storage.TunnelTemplateHop{{ServerID: servers[0].ID}, {ServerID: servers[1].ID}}})
	if err != nil {
		t.Fatal(err)
	}
	expires := now.Add(time.Hour)
	billingMode := storage.ManagedBillingDownload
	grant, err := repo.CreateUserTunnelGrant(ctx, storage.UserTunnelGrant{Username: "alice", TunnelID: tunnel.ID, Enabled: true, StartsAt: now.Add(-time.Hour), ExpiresAt: &expires, MaxActiveForwards: 4, BillingModeOverride: &billingMode, AllowManagedTarget: true, CreatedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	forward, err := repo.CreateUserForward(ctx, storage.CreateUserForwardInput{Username: "alice", Name: "reality", GrantPublicID: grant.PublicID, TargetNodeID: node.ID, TargetHost: servers[1].IPAddress, TargetPort: 443, EffectiveExpiresAt: &expires, Actor: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	deployer := newFakeForwardTunnelDeployer()
	handler := NewForwardingHandler(repo, deployer)
	if err := handler.deployForward(ctx, forward); err != nil {
		t.Fatal(err)
	}
	forward, err = repo.GetUserForward(ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	return forwardingHandlerFixture{repo: repo, handler: handler, deployer: deployer, grant: grant, forward: forward, nodeID: node.ID, selectionID: activation.Selection.ID, dbPath: dbPath}
}

func TestUserForwardDTOBillsUploadMode(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	upload := storage.ManagedBillingUpload
	input := *fixture.grant
	input.BillingModeOverride = &upload
	if _, err := fixture.repo.UpdateUserTunnelGrant(ctx, fixture.grant.PublicID, "alice", input, fixture.grant.Version, "admin"); err != nil {
		t.Fatal(err)
	}
	entry := fixture.forward.Hops[0]
	if err := fixture.repo.UpsertNodeTraffic(ctx, entry.ServerID, entry.ResourceTag, "inbound", 30, 70, false); err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.SyncUserForwardUsage(ctx); err != nil {
		t.Fatal(err)
	}
	forward, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	dto := fixture.handler.userForwardDTO(ctx, *forward)
	if dto.UplinkBytes != 30 || dto.DownlinkBytes != 70 || dto.BilledBytes != 30 {
		t.Fatalf("upload DTO usage=%d/%d billed=%d want=30/70 billed=30", dto.UplinkBytes, dto.DownlinkBytes, dto.BilledBytes)
	}
}

func TestHandleUserTunnelGrantsIncludesPerForwardLimits(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	input := *fixture.grant
	input.PerForwardSpeedMbps = 42.5
	if _, err := fixture.repo.UpdateUserTunnelGrant(
		context.Background(), fixture.grant.PublicID, "alice", input, fixture.grant.Version, "admin",
	); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/user/tunnel-grants", nil)
	request = request.WithContext(auth.ContextWithUsername(request.Context(), "alice"))
	response := httptest.NewRecorder()
	fixture.handler.HandleUserTunnelGrants(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Grants []struct {
			PerForwardSpeedMbps       float64 `json:"per_forward_speed_mbps"`
			PerForwardConnectionLimit int     `json:"per_forward_connection_limit"`
		} `json:"grants"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Grants) != 1 {
		t.Fatalf("grants=%+v want one grant", payload.Grants)
	}
	if payload.Grants[0].PerForwardSpeedMbps != 42.5 || payload.Grants[0].PerForwardConnectionLimit != 0 {
		t.Fatalf("per-forward limits=%+v want speed=42.5 connection=0", payload.Grants[0])
	}
}

func TestForwardingReconcileGenerationSuspendResumeAndHealthyRenew(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	initialGeneration := fixture.forward.Generation
	fixture.handler.reconcileForwards(ctx)
	renewed, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Generation != initialGeneration {
		t.Fatalf("healthy renewal bumped generation: got=%d want=%d", renewed.Generation, initialGeneration)
	}
	disabled := *fixture.grant
	disabled.Enabled = false
	disabledGrant, err := fixture.repo.UpdateUserTunnelGrant(ctx, fixture.grant.PublicID, "alice", disabled, fixture.grant.Version, "admin")
	if err != nil {
		t.Fatal(err)
	}
	fixture.handler.reconcileForwards(ctx)
	suspended, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if suspended.DesiredState != storage.ForwardDesiredActive || suspended.ObservedState != storage.ForwardObservedSuspended || suspended.Generation <= initialGeneration {
		t.Fatalf("unexpected system suspension: %+v", suspended)
	}
	suspendGeneration := suspended.Generation
	enabled := *disabledGrant
	enabled.Enabled = true
	newExpiry := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	enabled.ExpiresAt = &newExpiry
	if _, err := fixture.repo.UpdateUserTunnelGrant(ctx, fixture.grant.PublicID, "alice", enabled, disabledGrant.Version, "admin"); err != nil {
		t.Fatal(err)
	}
	fixture.handler.reconcileForwards(ctx)
	resumed, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ObservedState != storage.ForwardObservedActive || resumed.Generation <= suspendGeneration {
		t.Fatalf("forward did not resume with a newer generation: %+v", resumed)
	}
	if resumed.EffectiveExpiresAt == nil || !resumed.EffectiveExpiresAt.Equal(newExpiry) {
		t.Fatalf("effective expiry=%v want=%v", resumed.EffectiveExpiresAt, newExpiry)
	}
	stableGeneration := resumed.Generation
	fixture.handler.reconcileForwards(ctx)
	stable, _ := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if stable.Generation != stableGeneration {
		t.Fatalf("second healthy renewal bumped generation: %d -> %d", stableGeneration, stable.Generation)
	}
}

func TestForwardingHealthyRenewFailureDoesNotSuspendExistingHops(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	beforeSuspends := fixture.deployer.suspendCalls
	fixture.deployer.failApplyServer = fixture.forward.Hops[0].ServerID
	if err := fixture.handler.deployForward(context.Background(), fixture.forward); err == nil {
		t.Fatal("expected renewal failure")
	}
	if fixture.deployer.suspendCalls != beforeSuspends {
		t.Fatalf("healthy renewal failure suspended existing hop: before=%d after=%d", beforeSuspends, fixture.deployer.suspendCalls)
	}
	latest, err := fixture.repo.GetUserForward(context.Background(), fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if latest.ObservedState != storage.ForwardObservedActive || fixture.handler.userForwardDTO(context.Background(), *latest).EntryHost == "" {
		t.Fatalf("healthy lease was hidden after renewal failure: %+v", latest)
	}
}

func TestForwardingInactiveProvisioningRetriesSameGeneration(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	fixture.deployer.failSuspendOnce = true
	if err := fixture.handler.suspendForward(context.Background(), fixture.forward, "alice"); err == nil {
		t.Fatal("expected first suspend failure")
	}
	pending, err := fixture.repo.GetUserForward(context.Background(), fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	generation := pending.Generation
	if pending.DesiredState != storage.ForwardDesiredInactive {
		t.Fatalf("desired=%s", pending.DesiredState)
	}
	fixture.handler.reconcileForwards(context.Background())
	suspended, err := fixture.repo.GetUserForward(context.Background(), fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if suspended.ObservedState != storage.ForwardObservedSuspended || suspended.Generation != generation {
		t.Fatalf("inactive retry changed generation or failed: %+v", suspended)
	}
}

func TestForwardingPortConflictReallocatesIdentityAndRetries(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	second, err := fixture.repo.CreateUserForward(ctx, storage.CreateUserForwardInput{
		Username: "alice", Name: "port retry", GrantPublicID: fixture.grant.PublicID,
		TargetNodeID: fixture.forward.TargetNodeID, TargetHost: fixture.forward.TargetHost,
		TargetPort: fixture.forward.TargetPort, EffectiveExpiresAt: fixture.grant.ExpiresAt, Actor: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	oldEntryPort := second.AllocatedEntryPort
	oldResourceIDs := make([]string, len(second.Hops))
	oldGenerations := make([]int64, len(second.Hops))
	for i := range second.Hops {
		oldResourceIDs[i], oldGenerations[i] = second.Hops[i].ResourceID, second.Hops[i].Generation
	}
	fixture.deployer.portConflictServer = second.Hops[0].ServerID
	fixture.deployer.portConflictOnce = true
	fixture.deployer.failRemoveResource = second.Hops[1].ResourceID
	fixture.deployer.failRemoveOnce = true
	if err := fixture.handler.deployForward(ctx, second); err != nil {
		t.Fatalf("deploy after port reallocation: %v", err)
	}
	updated, err := fixture.repo.GetUserForward(ctx, second.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if updated.ObservedState != storage.ForwardObservedActive || updated.AllocatedEntryPort == oldEntryPort {
		t.Fatalf("port conflict did not replace entry port: before=%d after=%d state=%s", oldEntryPort, updated.AllocatedEntryPort, updated.ObservedState)
	}
	for i := range updated.Hops {
		if updated.Hops[i].ResourceID == oldResourceIDs[i] || updated.Hops[i].Generation <= oldGenerations[i] {
			t.Fatalf("hop %d identity was not durably replaced: before=%s/%d after=%s/%d", i,
				oldResourceIDs[i], oldGenerations[i], updated.Hops[i].ResourceID, updated.Hops[i].Generation)
		}
	}
	if fixture.deployer.removeCalls < len(second.Hops)+1 {
		t.Fatalf("partial cleanup was not retried: remove calls=%d", fixture.deployer.removeCalls)
	}
}

func TestForwardNeedsPortConvergence(t *testing.T) {
	base := []storage.UserForwardHop{
		{Position: 0, ListenPort: 2033, NextPort: 2033},
		{Position: 1, ListenPort: 2033, NextPort: 443},
	}
	tests := []struct {
		name string
		hops []storage.UserForwardHop
		want bool
	}{
		{name: "common route", hops: base, want: false},
		{name: "decoupled connected route", hops: []storage.UserForwardHop{{Position: 0, ListenPort: 2033, NextPort: 2034}, {Position: 1, ListenPort: 2034, NextPort: 443}}, want: false},
		{name: "different intermediate next port", hops: []storage.UserForwardHop{{Position: 0, ListenPort: 2033, NextPort: 2040}, {Position: 1, ListenPort: 2033, NextPort: 443}}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rule := &storage.UserForwardRule{
				AllocatedEntryPort: test.hops[0].ListenPort,
				TargetPort:         443,
				Hops:               test.hops,
			}
			if got := forwardNeedsPortConvergence(rule); got != test.want {
				t.Fatalf("forwardNeedsPortConvergence()=%t want=%t", got, test.want)
			}
		})
	}
}

func TestForwardingLegacyRouteConvergesBeforeDeploymentAndCleansOldIdentities(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	oldPort := fixture.forward.Hops[0].ListenPort
	legacyPort := oldPort + 1
	if legacyPort > 65535 {
		legacyPort = oldPort - 1
	}
	disjointPort := legacyPort + 1
	if disjointPort > 65535 {
		disjointPort = legacyPort - 2
	}
	db, err := sql.Open("sqlite", fixture.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE user_forward_hops SET next_port=? WHERE id=?`, disjointPort, fixture.forward.Hops[0].ID); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE user_forward_hops SET listen_port=? WHERE id=?`, legacyPort, fixture.forward.Hops[1].ID); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !forwardNeedsPortConvergence(legacy) || legacy.RequestedEntryPort != 0 {
		t.Fatalf("legacy route was not recognized for automatic convergence: %+v", legacy)
	}
	oldResourceIDs := make(map[string]bool, len(legacy.Hops))
	for _, hop := range legacy.Hops {
		oldResourceIDs[hop.ResourceID] = true
	}
	fixture.deployer.mu.Lock()
	fixture.deployer.applyCalls = 0
	fixture.deployer.removeCalls = 0
	fixture.deployer.specs = nil
	fixture.deployer.operations = nil
	fixture.deployer.mu.Unlock()

	if err := fixture.handler.deployForward(ctx, legacy); err != nil {
		t.Fatalf("deploy converged legacy route: %v", err)
	}
	updated, err := fixture.repo.GetUserForward(ctx, legacy.PublicID, legacy.Username)
	if err != nil {
		t.Fatal(err)
	}
	if forwardNeedsPortConvergence(updated) {
		t.Fatalf("route did not converge: %+v", updated.Hops)
	}
	entryPort := updated.Hops[0].ListenPort
	if updated.AllocatedEntryPort != entryPort || entryPort == oldPort || entryPort == legacyPort {
		t.Fatalf("converged entry port=%d allocated=%d old=%d legacy=%d", entryPort, updated.AllocatedEntryPort, oldPort, legacyPort)
	}
	for i, hop := range updated.Hops {
		if oldResourceIDs[hop.ResourceID] {
			t.Fatalf("hop %d retained legacy identity %q", i, hop.ResourceID)
		}
	}

	fixture.deployer.mu.Lock()
	defer fixture.deployer.mu.Unlock()
	seenApply := false
	removeCount := 0
	for _, operation := range fixture.deployer.operations {
		switch {
		case strings.HasPrefix(operation, "apply:"):
			seenApply = true
		case strings.HasPrefix(operation, "remove:"):
			if seenApply {
				t.Fatalf("legacy cleanup ran after new deployment: operations=%v", fixture.deployer.operations)
			}
			removeCount++
		}
	}
	if removeCount != len(legacy.Hops) || len(fixture.deployer.specs) != len(updated.Hops) {
		t.Fatalf("cleanup/deploy calls: removes=%d applies=%d operations=%v", removeCount, len(fixture.deployer.specs), fixture.deployer.operations)
	}
	for resourceID := range oldResourceIDs {
		if fixture.deployer.state[resourceID] != "deleted" {
			t.Fatalf("legacy identity %q state=%q", resourceID, fixture.deployer.state[resourceID])
		}
	}
	for _, spec := range fixture.deployer.specs {
		if fixture.deployer.state[spec.ResourceID] != "active" {
			t.Fatalf("new deployment was not active: %+v state=%q", spec, fixture.deployer.state[spec.ResourceID])
		}
	}
}

func TestForwardingLegacyRouteDoesNotMoveExplicitPort(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	fixedPort := fixture.forward.Hops[0].ListenPort
	legacyPort := fixedPort + 1
	if legacyPort > 65535 {
		legacyPort = fixedPort - 1
	}
	db, err := sql.Open("sqlite", fixture.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE user_forward_rules SET requested_entry_port=? WHERE id=?`, fixedPort, fixture.forward.ID); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE user_forward_hops SET listen_port=? WHERE id=?`, legacyPort, fixture.forward.Hops[1].ID); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	legacy, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	fixture.deployer.mu.Lock()
	fixture.deployer.operations = nil
	fixture.deployer.mu.Unlock()
	if err := fixture.handler.deployForward(ctx, legacy); !errors.Is(err, storage.ErrForwardingConflict) {
		t.Fatalf("explicit inconsistent route error=%v", err)
	}
	latest, err := fixture.repo.GetUserForward(ctx, legacy.PublicID, legacy.Username)
	if err != nil {
		t.Fatal(err)
	}
	if latest.RequestedEntryPort != fixedPort || latest.Hops[1].ListenPort != legacyPort {
		t.Fatalf("explicit route was mutated: requested=%d hops=%+v", latest.RequestedEntryPort, latest.Hops)
	}
	fixture.deployer.mu.Lock()
	defer fixture.deployer.mu.Unlock()
	if len(fixture.deployer.operations) != 0 {
		t.Fatalf("explicit route performed remote mutations: %v", fixture.deployer.operations)
	}
}

func TestForwardingExplicitPortConflictDoesNotChangeRequestedPort(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	forward, err := fixture.repo.CreateUserForward(ctx, storage.CreateUserForwardInput{
		Username: "alice", Name: "fixed port", GrantPublicID: fixture.grant.PublicID,
		TargetNodeID: fixture.forward.TargetNodeID, TargetHost: fixture.forward.TargetHost,
		TargetPort: fixture.forward.TargetPort, RequestedEntryPort: 2033,
		EffectiveExpiresAt: fixture.grant.ExpiresAt, Actor: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.deployer.portConflictServer = forward.Hops[0].ServerID
	fixture.deployer.portConflictOnce = true
	if err := fixture.handler.deployForward(ctx, forward); !errors.Is(err, ErrForwardTunnelPortInUse) {
		t.Fatalf("explicit conflict error=%v", err)
	}
	if fixture.deployer.removeCalls != 0 {
		t.Fatalf("explicit conflict removed fixed identities: remove calls=%d", fixture.deployer.removeCalls)
	}
	updated, err := fixture.repo.GetUserForward(ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if updated.AllocatedEntryPort != 2033 || updated.RequestedEntryPort != 2033 {
		t.Fatalf("explicit port changed after conflict: requested=%d allocated=%d", updated.RequestedEntryPort, updated.AllocatedEntryPort)
	}
}

func TestForwardingExhaustedAutomaticRangeKeepsRetryableIdentity(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	forward, err := fixture.repo.CreateUserForward(ctx, storage.CreateUserForwardInput{
		Username: "alice", Name: "single candidate", GrantPublicID: fixture.grant.PublicID,
		TargetNodeID: fixture.forward.TargetNodeID, TargetHost: fixture.forward.TargetHost,
		TargetPort: fixture.forward.TargetPort, EffectiveExpiresAt: fixture.grant.ExpiresAt, Actor: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := fixture.repo.GetTunnelTemplateByID(ctx, fixture.grant.TunnelID)
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", fixture.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `UPDATE tunnel_templates SET port_range_start=?, port_range_end=? WHERE id=?`, forward.AllocatedEntryPort, forward.AllocatedEntryPort, tunnel.ID); err != nil {
		t.Fatal(err)
	}
	resourceIDs := make([]string, len(forward.Hops))
	for i := range forward.Hops {
		resourceIDs[i] = forward.Hops[i].ResourceID
	}
	fixture.deployer.portConflictServer = forward.Hops[0].ServerID
	fixture.deployer.portConflictOnce = true
	if err := fixture.handler.deployForward(ctx, forward); !errors.Is(err, storage.ErrForwardingLimit) {
		t.Fatalf("exhausted range error=%v", err)
	}
	if fixture.deployer.removeCalls != 0 {
		t.Fatalf("failed reallocation removed retryable identities: calls=%d", fixture.deployer.removeCalls)
	}
	updated, err := fixture.repo.GetUserForward(ctx, forward.PublicID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	for i := range updated.Hops {
		if updated.Hops[i].ResourceID != resourceIDs[i] {
			t.Fatalf("hop %d identity changed after failed reallocation", i)
		}
	}
}

func TestForwardClientConfigUsesUserCredentialView(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	response := httptest.NewRecorder()
	request := httptest.NewRequest("GET", "/api/user/forwards/"+fixture.forward.PublicID+"/client-config", nil)
	fixture.handler.writeForwardClientConfig(response, request, fixture.forward, "alice")
	if response.Code != 200 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if strings.Contains(body, "admin-secret") || !strings.Contains(body, "alice-user-id") {
		t.Fatalf("client config credential isolation failed: %s", body)
	}
}

func TestResolveManagedForwardTargetRejectsPackageOnlyVisibility(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	result, err := fixture.repo.DeactivateUserNodeSelection(ctx, "alice", fixture.selectionID, "alice",
		storage.ManagedSuspendUserDisabled, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.MarkUserInboundAccessSourceApplied(ctx, result.Source.ID, result.Source.Generation,
		storage.ManagedObservedInactive, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	packageID, err := fixture.repo.CreatePackage(ctx, storage.Package{
		Name: "legacy visibility", CycleDays: 30, ResetDay: 1,
		Nodes: []int64{fixture.nodeID}, TrafficMode: "oneway",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.PreparePackageAuthorizationTransition(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := fixture.repo.AssignPackageToUser(ctx, "alice", packageID, now.Add(-time.Hour), now.Add(time.Hour), false, 1); err != nil {
		t.Fatal(err)
	}
	visible, err := collectUserVisibleNodes(ctx, fixture.repo, "alice")
	if err != nil || len(visible) == 0 {
		t.Fatalf("package node is not visible for test setup: visible=%v err=%v", visible, err)
	}
	if _, _, _, _, err := fixture.handler.resolveManagedForwardTarget(ctx, "alice", fixture.nodeID); !errors.Is(err, storage.ErrForwardingForbidden) {
		t.Fatalf("package-only target error=%v, want forbidden", err)
	}
}

func TestResolveManagedForwardTargetAcceptsDirectOnlyAccess(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	result, err := fixture.repo.DeactivateUserNodeSelection(ctx, "alice", fixture.selectionID, "alice",
		storage.ManagedSuspendUserDisabled, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.MarkUserInboundAccessSourceApplied(ctx, result.Source.ID, result.Source.Generation,
		storage.ManagedObservedInactive, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().UTC().Add(90 * time.Minute)
	direct, _, err := fixture.repo.UpsertManualUserNodeGrant(ctx, "alice", fixture.nodeID, &expiresAt, "admin")
	if err != nil {
		t.Fatal(err)
	}
	credential, err := fixture.repo.GetUserInboundConfig(ctx, "alice", direct.Source.ServerID, direct.Source.InboundTag)
	if err != nil {
		t.Fatal(err)
	}
	if err := fixture.repo.SetUserNodeGrantCredential(ctx, direct.Grant.ID, credential.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.MarkUserInboundAccessSourceApplied(ctx, direct.Source.ID, direct.Source.Generation,
		storage.ManagedObservedActive, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	node, host, port, expiry, err := fixture.handler.resolveManagedForwardTarget(ctx, "alice", fixture.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if node.ID != fixture.nodeID || host != "198.51.100.20" || port != 443 {
		t.Fatalf("resolved target=%d %s:%d", node.ID, host, port)
	}
	if expiry == nil || !expiry.Equal(expiresAt) {
		t.Fatalf("expiry=%v want=%v", expiry, expiresAt)
	}
}

func TestTunnelSpecNormalizesPreviousHopHostCIDRs(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	if _, _, err := fixture.repo.UpdateRemoteServerHeartbeat(ctx, "entry-token", "::ffff:192.0.2.9", "2001:db8::9"); err != nil {
		t.Fatal(err)
	}
	spec, err := fixture.handler.tunnelSpec(ctx, fixture.forward, 1)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Network != "tcp_udp" {
		t.Fatalf("network=%q", spec.Network)
	}
	want := map[string]bool{"192.0.2.9/32": true, "2001:db8::9/128": true}
	if len(spec.SourceCIDRs) != len(want) {
		t.Fatalf("source CIDRs=%v", spec.SourceCIDRs)
	}
	for _, cidr := range spec.SourceCIDRs {
		if !want[cidr] {
			t.Fatalf("unexpected normalized CIDR %q in %v", cidr, spec.SourceCIDRs)
		}
	}
}

func TestForwardingHopRouteChainAndTCPUDPNetwork(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	if len(fixture.forward.Hops) < 2 {
		t.Fatalf("hops=%d", len(fixture.forward.Hops))
	}
	entryPort := fixture.forward.Hops[0].ListenPort
	if fixture.forward.AllocatedEntryPort != entryPort {
		t.Fatalf("allocated entry port=%d want=%d", fixture.forward.AllocatedEntryPort, entryPort)
	}
	for i, hop := range fixture.forward.Hops {
		if i+1 < len(fixture.forward.Hops) && hop.NextPort != fixture.forward.Hops[i+1].ListenPort {
			t.Fatalf("hop %d next port=%d want hop %d listen port %d", i, hop.NextPort, i+1, fixture.forward.Hops[i+1].ListenPort)
		}
	}
	fixture.deployer.mu.Lock()
	defer fixture.deployer.mu.Unlock()
	for _, spec := range fixture.deployer.specs {
		if spec.Network != "tcp_udp" {
			t.Fatalf("deployed network=%q", spec.Network)
		}
	}
}

func TestProbeTunnelServerCapabilitiesRejectsIPv6OnlyServer(t *testing.T) {
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "forwarding-ipv6.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	server := storage.RemoteServer{
		Name: "ipv6-only", Token: "ipv6-token", Status: storage.RemoteServerStatusConnected,
		IPAddressV6: "2001:db8::10", XrayMode: "embedded",
	}
	if err := repo.CreateRemoteServer(context.Background(), &server); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.UpdateRemoteServerXrayStatus(context.Background(), server.ID, true, "test"); err != nil {
		t.Fatal(err)
	}
	handler := NewForwardingHandler(repo, newFakeForwardTunnelDeployer())
	if err := handler.probeTunnelServerCapabilities(context.Background(), []int64{server.ID}); !errors.Is(err, ErrForwardTunnelCapability) {
		t.Fatalf("IPv6-only capability error=%v", err)
	}
}

func TestDecodeForwardingJSONRejectsTrailingValue(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"one"} {"name":"two"}`))
	var body struct {
		Name string `json:"name"`
	}
	if decodeForwardingJSON(response, request, &body) {
		t.Fatal("accepted a second JSON value")
	}
	if response.Code != 400 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestNormalizeForwardSourceCIDRsRejectsBroadMappedPrefix(t *testing.T) {
	if _, err := normalizeForwardSourceCIDRs([]string{"::ffff:192.0.2.1/64"}); !errors.Is(err, storage.ErrForwardingInvalid) {
		t.Fatalf("mapped /64 error=%v", err)
	}
	values, err := normalizeForwardSourceCIDRs([]string{"198.51.100.7", "198.51.100.7/32"})
	if err != nil || len(values) != 1 || values[0] != "198.51.100.7/32" {
		t.Fatalf("normalized=%v err=%v", values, err)
	}
}

func TestTunnelTemplateWritesHoldServerMutationLeasesAcrossProbeAndCommit(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			fixture := newForwardingHandlerFixture(t)
			template, err := fixture.repo.GetTunnelTemplateByID(context.Background(), fixture.grant.TunnelID)
			if err != nil {
				t.Fatal(err)
			}
			serverIDs := make([]int64, 0, len(template.Hops))
			for _, hop := range template.Hops {
				serverIDs = append(serverIDs, hop.ServerID)
			}
			blocking := &blockingProbeForwardTunnelDeployer{
				fakeForwardTunnelDeployer: newFakeForwardTunnelDeployer(),
				entered:                   make(chan struct{}), release: make(chan struct{}),
			}
			fixture.handler.SetTunnelDeployer(blocking)
			payload, err := json.Marshal(tunnelTemplateRequest{
				Name: "lease protected", State: storage.TunnelStateActive,
				BillingMode: storage.ManagedBillingDownload, TrafficMultiplierMilli: 1000,
				PortRangeStart: 22000, PortRangeEnd: 23000,
				ServerIDs: serverIDs, Version: template.Version,
			})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(method, "/api/admin/tunnel-templates", bytes.NewReader(payload))
			response := httptest.NewRecorder()
			handlerDone := make(chan struct{})
			go func() {
				if method == http.MethodPost {
					fixture.handler.HandleAdminTunnelTemplates(response, request)
				} else {
					request.SetPathValue("id", template.PublicID)
					fixture.handler.HandleAdminTunnelTemplate(response, request)
				}
				close(handlerDone)
			}()
			select {
			case <-blocking.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("template capability probe did not start")
			}

			exclusiveAcquired := make(chan struct{})
			exclusiveDone := make(chan error, 1)
			go func() {
				_, release, err := fixture.repo.AcquireRemoteServerExclusiveMutationLease(context.Background(), serverIDs[0])
				if err == nil {
					close(exclusiveAcquired)
					release()
				}
				exclusiveDone <- err
			}()
			select {
			case <-exclusiveAcquired:
				t.Fatal("exclusive delete lease entered while template write was between probe and commit")
			case <-time.After(100 * time.Millisecond):
			}

			close(blocking.release)
			select {
			case <-handlerDone:
			case <-time.After(2 * time.Second):
				t.Fatal("template handler did not release leases")
			}
			select {
			case err := <-exclusiveDone:
				if err != nil {
					t.Fatalf("exclusive lease failed after template handler: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("exclusive lease remained blocked after template handler")
			}
		})
	}
}

func TestForwardingUpdateNameAndTargetNode(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	// Create a forward first
	createReq := httptest.NewRequest(http.MethodPost, "/api/user/forwards", strings.NewReader(fmt.Sprintf(`{"name":"original-fwd","grant_id":"%s","target":{"type":"managed_node","node_id":%d},"network":"tcp_udp"}`, fixture.grant.PublicID, fixture.nodeID)))
	createReq = createReq.WithContext(auth.ContextWithUsername(createReq.Context(), "alice"))
	createRec := httptest.NewRecorder()
	fixture.handler.HandleUserForwards(createRec, createReq)
	if createRec.Code != http.StatusCreated && createRec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Forward userForwardResponse `json:"forward"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// Update name and entry port
	updateReq := httptest.NewRequest(http.MethodPut, "/api/user/forwards/"+created.Forward.ID, strings.NewReader(`{"name":"updated-fwd","requested_entry_port":2099,"target_node_id":`+fmt.Sprint(fixture.nodeID)+`,"source_cidrs":["10.0.0.1/32"]}`))
	updateReq.SetPathValue("id", created.Forward.ID)
	updateReq = updateReq.WithContext(auth.ContextWithUsername(updateReq.Context(), "alice"))
	updateRec := httptest.NewRecorder()
	fixture.handler.HandleUserForward(updateRec, updateReq)
	if updateRec.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", updateRec.Code, updateRec.Body.String())
	}
	var updated struct {
		Forward userForwardResponse `json:"forward"`
	}
	if err := json.Unmarshal(updateRec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Forward.Name != "updated-fwd" {
		t.Fatalf("expected updated-fwd, got %s", updated.Forward.Name)
	}
	if updated.Forward.AllocatedEntryPort != 2099 || updated.Forward.EntryPort != 2099 {
		t.Fatalf("expected entry port 2099, got allocated=%d entry=%d", updated.Forward.AllocatedEntryPort, updated.Forward.EntryPort)
	}
	if len(updated.Forward.SourceCIDRs) != 1 || updated.Forward.SourceCIDRs[0] != "10.0.0.1/32" {
		t.Fatalf("expected source cidr, got %v", updated.Forward.SourceCIDRs)
	}
}

func TestForwardingPackageGrantRejectEdit(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	db, err := sql.Open("sqlite", fixture.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ctx := context.Background()
	// Mark existing grant as source_type = 'package'
	_, err = db.ExecContext(ctx, `UPDATE user_tunnel_grants SET source_type = ? WHERE public_id = ?`,
		storage.GrantSourcePackage, fixture.grant.PublicID)
	if err != nil {
		t.Fatal(err)
	}

	// Admin attempts to edit the package grant -> must return 403 Forbidden
	putReq := httptest.NewRequest(http.MethodPut, "/api/admin/users/alice/tunnel-grants/"+fixture.grant.PublicID, strings.NewReader(`{"max_active_forwards":10}`))
	putReq.SetPathValue("username", "alice")
	putReq.SetPathValue("id", fixture.grant.PublicID)
	putReq = putReq.WithContext(auth.ContextWithUsername(putReq.Context(), "admin"))
	putRec := httptest.NewRecorder()
	fixture.handler.HandleAdminUserTunnelGrant(putRec, putReq)

	if putRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for package grant edit, got %d: %s", putRec.Code, putRec.Body.String())
	}
	if !strings.Contains(putRec.Body.String(), "套餐授权的隧道禁止在此修改") {
		t.Fatalf("expected package forbidden message, got %s", putRec.Body.String())
	}

	// Admin attempts to suspend the package grant -> must return 403 Forbidden
	actReq := httptest.NewRequest(http.MethodPost, "/api/admin/users/alice/tunnel-grants/"+fixture.grant.PublicID+"/actions/suspend", nil)
	actReq.SetPathValue("username", "alice")
	actReq.SetPathValue("id", fixture.grant.PublicID)
	actReq.SetPathValue("action", "suspend")
	actReq = actReq.WithContext(auth.ContextWithUsername(actReq.Context(), "admin"))
	actRec := httptest.NewRecorder()
	fixture.handler.HandleAdminUserTunnelGrantAction(actRec, actReq)

	if actRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for package grant action, got %d: %s", actRec.Code, actRec.Body.String())
	}

	// Admin attempts to delete the package grant -> must return 403 Forbidden
	delReq := httptest.NewRequest(http.MethodDelete, "/api/admin/users/alice/tunnel-grants/"+fixture.grant.PublicID, nil)
	delReq.SetPathValue("username", "alice")
	delReq.SetPathValue("id", fixture.grant.PublicID)
	delReq = delReq.WithContext(auth.ContextWithUsername(delReq.Context(), "admin"))
	delRec := httptest.NewRecorder()
	fixture.handler.HandleAdminUserTunnelGrant(delRec, delReq)

	if delRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for package grant delete, got %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestForwardingAdminAutoTunnelGrant(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)

	// Admin lists grants via GET /api/user/tunnel-grants -> should include synthetic grant for active template
	getReq := httptest.NewRequest(http.MethodGet, "/api/user/tunnel-grants", nil)
	getReq = getReq.WithContext(auth.ContextWithUsername(getReq.Context(), "admin"))
	getRec := httptest.NewRecorder()
	fixture.handler.HandleUserTunnelGrants(getRec, getReq)

	if getRec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	var resp struct {
		Grants []userTunnelGrantResponse `json:"grants"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range resp.Grants {
		if g.TunnelID == fmt.Sprint(fixture.grant.TunnelID) {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected admin to have auto access to tunnel %d, grants=%+v", fixture.grant.TunnelID, resp.Grants)
	}

	// Admin preflights forward with synthetic grant ID
	syntheticGrantID := fmt.Sprintf("admin_auto_%d", fixture.grant.TunnelID)
	preReq := httptest.NewRequest(http.MethodPost, "/api/user/forwards/preflight", strings.NewReader(fmt.Sprintf(`{"name":"admin-fwd","grant_id":"%s","target":{"type":"managed_node","node_id":%d},"network":"tcp_udp"}`, syntheticGrantID, fixture.nodeID)))
	preReq = preReq.WithContext(auth.ContextWithUsername(preReq.Context(), "admin"))
	preRec := httptest.NewRecorder()
	fixture.handler.HandleUserForwardPreflight(preRec, preReq)

	if preRec.Code != http.StatusOK {
		t.Fatalf("preflight status=%d body=%s", preRec.Code, preRec.Body.String())
	}

	// Admin creates forward with synthetic grant ID
	createReq := httptest.NewRequest(http.MethodPost, "/api/user/forwards", strings.NewReader(fmt.Sprintf(`{"name":"admin-fwd","grant_id":"%s","target":{"type":"managed_node","node_id":%d},"network":"tcp_udp"}`, syntheticGrantID, fixture.nodeID)))
	createReq = createReq.WithContext(auth.ContextWithUsername(createReq.Context(), "admin"))
	createRec := httptest.NewRecorder()
	fixture.handler.HandleUserForwards(createRec, createReq)

	if createRec.Code != http.StatusCreated && createRec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", createRec.Code, createRec.Body.String())
	}
}

func TestForwardingCustomPublicTarget(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	db, err := sql.Open("sqlite", fixture.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE user_tunnel_grants SET allow_custom_public_target=1 WHERE id=?`, fixture.grant.ID); err != nil {
		t.Fatal(err)
	}

	// 1. Preflight custom target
	preReq := httptest.NewRequest(http.MethodPost, "/api/user/forwards/preflight", strings.NewReader(fmt.Sprintf(`{"name":"custom-fwd","grant_id":"%s","target":{"type":"custom","host":"198.51.100.24","port":8443},"network":"tcp_udp"}`, fixture.grant.PublicID)))
	preReq = preReq.WithContext(auth.ContextWithUsername(preReq.Context(), "alice"))
	preRec := httptest.NewRecorder()
	fixture.handler.HandleUserForwardPreflight(preRec, preReq)
	if preRec.Code != http.StatusOK {
		t.Fatalf("preflight status=%d body=%s", preRec.Code, preRec.Body.String())
	}
	var preResp struct {
		Success bool `json:"success"`
		Target  struct {
			Type string `json:"type"`
			Host string `json:"host"`
			Port int    `json:"port"`
		} `json:"target"`
	}
	if err := json.Unmarshal(preRec.Body.Bytes(), &preResp); err != nil {
		t.Fatal(err)
	}
	if !preResp.Success || preResp.Target.Type != "custom" || preResp.Target.Host != "198.51.100.24" || preResp.Target.Port != 8443 {
		t.Fatalf("unexpected preflight response: %+v", preResp)
	}

	// 2. Create custom forward
	createReq := httptest.NewRequest(http.MethodPost, "/api/user/forwards", strings.NewReader(fmt.Sprintf(`{"name":"custom-fwd","grant_id":"%s","target":{"type":"custom","host":"198.51.100.24","port":8443},"network":"tcp_udp"}`, fixture.grant.PublicID)))
	createReq = createReq.WithContext(auth.ContextWithUsername(createReq.Context(), "alice"))
	createRec := httptest.NewRecorder()
	fixture.handler.HandleUserForwards(createRec, createReq)
	if createRec.Code != http.StatusCreated && createRec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Forward userForwardResponse `json:"forward"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Forward.TargetType != "custom" || created.Forward.TargetHost != "198.51.100.24" || created.Forward.TargetPort != 8443 {
		t.Fatalf("unexpected forward: %+v", created.Forward)
	}
	if created.Forward.TargetName != "198.51.100.24:8443" {
		t.Fatalf("expected target name 198.51.100.24:8443, got %s", created.Forward.TargetName)
	}

	// 3. Update custom forward target host and port
	updateReq := httptest.NewRequest(http.MethodPut, "/api/user/forwards/"+created.Forward.ID, strings.NewReader(`{"name":"custom-fwd-renamed","target_type":"custom","target_host":"api.example.com","target_port":9000}`))
	updateReq.SetPathValue("id", created.Forward.ID)
	updateReq = updateReq.WithContext(auth.ContextWithUsername(updateReq.Context(), "alice"))
	updateRec := httptest.NewRecorder()
	fixture.handler.HandleUserForward(updateRec, updateReq)
	if updateRec.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", updateRec.Code, updateRec.Body.String())
	}
	var updated struct {
		Forward userForwardResponse `json:"forward"`
	}
	if err := json.Unmarshal(updateRec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Forward.TargetHost != "api.example.com" || updated.Forward.TargetPort != 9000 {
		t.Fatalf("unexpected updated forward: %+v", updated.Forward)
	}

	// 4. Client config for custom target returns custom config object
	cfgReq := httptest.NewRequest(http.MethodGet, "/api/user/forwards/"+created.Forward.ID+"/client-config", nil)
	cfgReq.SetPathValue("id", created.Forward.ID)
	cfgReq.SetPathValue("action", "client-config")
	cfgReq = cfgReq.WithContext(auth.ContextWithUsername(cfgReq.Context(), "alice"))
	cfgRec := httptest.NewRecorder()
	fixture.handler.HandleUserForward(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("client-config status=%d body=%s", cfgRec.Code, cfgRec.Body.String())
	}
}

func TestForwardProbeHealthCheck(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)

	// Create a local TCP listener to simulate the forward entry port
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tcpPort := ln.Addr().(*net.TCPAddr).Port

	db, err := sql.Open("sqlite", fixture.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Update entry server IP to 127.0.0.1 and entry hop listen port to tcpPort
	entryServerID := fixture.forward.Hops[0].ServerID
	if _, err := db.Exec(`UPDATE remote_servers SET ip_address='127.0.0.1' WHERE id=?`, entryServerID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE user_forward_rules SET allocated_entry_port=? WHERE id=?`, tcpPort, fixture.forward.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE user_forward_hops SET listen_port=? WHERE forward_id=? AND position=0`, tcpPort, fixture.forward.ID); err != nil {
		t.Fatal(err)
	}

	// 1. Probe active responding port -> returns healthy
	probeReq := httptest.NewRequest(http.MethodPost, "/api/user/forwards/"+fixture.forward.PublicID+"/probe", nil)
	probeReq.SetPathValue("id", fixture.forward.PublicID)
	probeReq.SetPathValue("action", "probe")
	probeReq = probeReq.WithContext(auth.ContextWithUsername(probeReq.Context(), "alice"))
	probeRec := httptest.NewRecorder()
	fixture.handler.HandleUserForward(probeRec, probeReq)

	if probeRec.Code != http.StatusOK {
		t.Fatalf("probe status=%d body=%s", probeRec.Code, probeRec.Body.String())
	}

	var res ForwardProbeResponse
	if err := json.Unmarshal(probeRec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Success || res.Status != "healthy" || res.EntryPort != tcpPort {
		t.Fatalf("unexpected probe response: %+v", res)
	}
	if len(res.Segments) == 0 {
		t.Fatalf("expected probe segments to be populated, got: %+v", res)
	}
	hasEntry := false
	for _, seg := range res.Segments {
		if seg.Type == "entry" && seg.Success {
			hasEntry = true
			break
		}
	}
	if !hasEntry {
		t.Fatalf("expected healthy entry segment in: %+v", res.Segments)
	}

	// 2. Close listener -> probe returns error
	ln.Close()
	probeRec2 := httptest.NewRecorder()
	fixture.handler.HandleUserForward(probeRec2, probeReq)
	if probeRec2.Code != http.StatusOK {
		t.Fatalf("probe status=%d body=%s", probeRec2.Code, probeRec2.Body.String())
	}
	var res2 ForwardProbeResponse
	if err := json.Unmarshal(probeRec2.Body.Bytes(), &res2); err != nil {
		t.Fatal(err)
	}
	if res2.Success || res2.Status != "error" {
		t.Fatalf("expected closed port to fail probe, got: %+v", res2)
	}
}

func TestForwardingReconcileServerIPDrift(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()

	if err := fixture.handler.deployForward(ctx, fixture.forward); err != nil {
		t.Fatalf("deployForward failed: %v", err)
	}

	targetServerID := fixture.forward.Hops[1].ServerID
	newIP := "198.51.100.88"

	if err := fixture.handler.ReconcileServerIPDrift(ctx, targetServerID, newIP); err != nil {
		t.Fatalf("ReconcileServerIPDrift failed: %v", err)
	}

	updated, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward failed: %v", err)
	}
	if updated.Hops[0].NextHost != newIP {
		t.Fatalf("hop0 NextHost = %q, want %q", updated.Hops[0].NextHost, newIP)
	}
	if updated.ObservedState != storage.ForwardObservedActive {
		t.Fatalf("expected observed_state=active, got %s", updated.ObservedState)
	}
}

func TestForwardingReconcileDomainDrift(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()

	// Update forward target to custom with localhost
	customFwd, err := fixture.repo.UpdateUserForward(ctx, fixture.forward.PublicID, "alice", storage.UpdateUserForwardInput{
		Name: "custom-domain-fwd", TargetType: "custom", TargetHost: "localhost", TargetPort: 8080,
		RequestedEntryPort: 0, Actor: "alice",
	})
	if err != nil {
		t.Fatalf("UpdateUserForward failed: %v", err)
	}
	if err := fixture.handler.deployForward(ctx, customFwd); err != nil {
		t.Fatalf("deployForward failed: %v", err)
	}

	// Mock stale DNS cache (e.g. was pointing to old IP 192.0.2.1)
	fixture.handler.dnsCacheMu.Lock()
	fixture.handler.dnsTargetCache[customFwd.ID] = "192.0.2.1"
	fixture.handler.dnsCacheMu.Unlock()

	oldGen := customFwd.Generation

	// Run reconcileDomainDrift
	fixture.handler.reconcileDomainDrift(ctx)

	fixture.handler.dnsCacheMu.RLock()
	cachedIP := fixture.handler.dnsTargetCache[customFwd.ID]
	fixture.handler.dnsCacheMu.RUnlock()

	// localhost should resolve to 127.0.0.1 or ::1, which differs from 192.0.2.1
	if cachedIP == "192.0.2.1" {
		t.Fatalf("expected cached IP to change from 192.0.2.1, got %q", cachedIP)
	}

	reconciled, err := fixture.repo.GetUserForward(ctx, customFwd.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward failed: %v", err)
	}
	if reconciled.Generation <= oldGen {
		t.Fatalf("expected forward generation to increment on drift: %d <= %d", reconciled.Generation, oldGen)
	}
	if reconciled.ObservedState != storage.ForwardObservedActive {
		t.Fatalf("expected forward redeployed to active, got %s", reconciled.ObservedState)
	}
}

func TestForwardingReconcileUserForwardsOnStatusChange(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()

	// Initial state: forward is active
	fwd, err := fixture.repo.GetUserForward(ctx, fixture.forward.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward failed: %v", err)
	}
	if fwd.ObservedState != storage.ForwardObservedActive {
		t.Fatalf("expected initial forward active, got %s", fwd.ObservedState)
	}

	// 1. Disable alice's tunnel grant (simulating user disable or grant suspend)
	grant, err := fixture.repo.GetUserTunnelGrantByID(ctx, fwd.GrantID)
	if err != nil {
		t.Fatalf("GetUserTunnelGrantByID failed: %v", err)
	}
	grant.Enabled = false
	if _, err := fixture.repo.UpdateUserTunnelGrant(ctx, grant.PublicID, "alice", *grant, grant.Version, "admin"); err != nil {
		t.Fatalf("UpdateUserTunnelGrant failed: %v", err)
	}

	// Reconcile user forwards
	if err := fixture.handler.ReconcileUserForwards(ctx, "alice"); err != nil {
		t.Fatalf("ReconcileUserForwards failed: %v", err)
	}

	suspended, err := fixture.repo.GetUserForward(ctx, fwd.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward failed: %v", err)
	}
	if suspended.ObservedState != storage.ForwardObservedSuspended || suspended.SuspendReason != "grant_inactive" {
		t.Fatalf("expected forward suspended with grant_inactive, got %s (reason: %s)", suspended.ObservedState, suspended.SuspendReason)
	}

	// 2. Re-enable alice's tunnel grant
	grant, err = fixture.repo.GetUserTunnelGrantByID(ctx, fwd.GrantID)
	if err != nil {
		t.Fatalf("GetUserTunnelGrantByID failed: %v", err)
	}
	grant.Enabled = true
	if _, err := fixture.repo.UpdateUserTunnelGrant(ctx, grant.PublicID, "alice", *grant, grant.Version, "admin"); err != nil {
		t.Fatalf("UpdateUserTunnelGrant failed: %v", err)
	}

	// Reconcile user forwards again
	if err := fixture.handler.ReconcileUserForwards(ctx, "alice"); err != nil {
		t.Fatalf("ReconcileUserForwards failed: %v", err)
	}

	restored, err := fixture.repo.GetUserForward(ctx, fwd.PublicID, "alice")
	if err != nil {
		t.Fatalf("GetUserForward failed: %v", err)
	}
	if restored.ObservedState != storage.ForwardObservedActive {
		t.Fatalf("expected forward restored to active, got %s", restored.ObservedState)
	}
}

func TestAdminForwardsListsCleanupPendingAndForceCleanupsOfflineHop(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()

	// Make hop server 1 offline and simulate a stuck cleanup_pending deletion.
	offlineServerID := fixture.forward.Hops[1].ServerID
	if _, _, _, err := fixture.repo.MarkRemoteServerOfflineByID(ctx, offlineServerID); err != nil {
		t.Fatal(err)
	}
	fixture.deployer.failRemoveResource = fixture.forward.Hops[1].ResourceID
	fixture.deployer.failRemoveOnce = true
	delReq := httptest.NewRequest(http.MethodDelete, "/api/admin/forwards/"+fixture.forward.PublicID, nil)
	delReq.SetPathValue("id", fixture.forward.PublicID)
	errResp := httptest.NewRecorder()
	fixture.handler.HandleAdminForward(errResp, delReq)
	if errResp.Code == http.StatusOK {
		t.Fatalf("expected normal delete to fail while offline hop Remove fails, got 200")
	}

	// End-user list still hides desired_state=deleted forwards, while admin list exposes cleanup_pending.
	userList, err := fixture.repo.ListUserForwards(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(userList) != 0 {
		t.Fatalf("expected user forward list to hide deleted rule, got %d", len(userList))
	}
	adminListReq := httptest.NewRequest(http.MethodGet, "/api/admin/forwards", nil)
	adminListResp := httptest.NewRecorder()
	fixture.handler.HandleAdminForwards(adminListResp, adminListReq)
	if adminListResp.Code != http.StatusOK {
		t.Fatalf("admin forwards status=%d body=%s", adminListResp.Code, adminListResp.Body.String())
	}
	var listed struct {
		Success  bool `json:"success"`
		Forwards []struct {
			ID            string `json:"id"`
			ObservedState string `json:"observed_state"`
		} `json:"forwards"`
	}
	if err := json.Unmarshal(adminListResp.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Forwards) != 1 || listed.Forwards[0].ObservedState != storage.ForwardObservedCleanupPending {
		t.Fatalf("expected cleanup_pending forward in admin list, got %+v", listed.Forwards)
	}

	// Admin force-cleanup should remove online hop 0 via deployer, skip offline hop 1, and release ports.
	beforeRemoveCalls := fixture.deployer.removeCalls
	forceReq := httptest.NewRequest(http.MethodPost, "/api/admin/forwards/"+fixture.forward.PublicID+"/force-cleanup", bytes.NewReader([]byte(`{}`)))
	forceReq.SetPathValue("id", fixture.forward.PublicID)
	forceReq.SetPathValue("action", "force-cleanup")
	forceResp := httptest.NewRecorder()
	fixture.handler.HandleAdminForward(forceResp, forceReq)
	if forceResp.Code != http.StatusOK {
		t.Fatalf("force-cleanup status=%d body=%s", forceResp.Code, forceResp.Body.String())
	}
	if fixture.deployer.removeCalls != beforeRemoveCalls+1 {
		t.Fatalf("expected exactly online entry hop Remove call (+1), before=%d after=%d", beforeRemoveCalls, fixture.deployer.removeCalls)
	}
	afterList, err := fixture.repo.ListAdminForwards(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(afterList) != 0 {
		t.Fatalf("expected finalized forward out of admin active/cleanup_pending list, got %+v", afterList)
	}
}

func TestCleanupForwardingConflictsAndForceDeleteOfflineServer(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()

	// Take hop server 0 (entry) offline and wedge its forward rule in cleanup_pending.
	deadServerID := fixture.forward.Hops[0].ServerID
	if _, _, _, err := fixture.repo.MarkRemoteServerOfflineByID(ctx, deadServerID); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.repo.SetUserForwardDesired(ctx, fixture.forward.PublicID, "alice", storage.ForwardDesiredDeleted, storage.ForwardObservedCleanupPending, "none", "admin"); err != nil {
		t.Fatal(err)
	}

	xrayHandler := NewXrayServerHandler(fixture.repo, nil, nil)
	xrayHandler.SetForwardingHandler(fixture.handler)

	// 1. Delete impact must list exact tunnel template, cleanup_pending forward, and port allocation, and offer cleanup.
	impactReq := httptest.NewRequest(http.MethodGet, "/api/admin/remote-servers/delete-impact?server_id="+strconv.FormatInt(deadServerID, 10), nil)
	impactResp := httptest.NewRecorder()
	xrayHandler.GetRemoteServerDeleteImpact(impactResp, impactReq)
	if impactResp.Code != http.StatusOK {
		t.Fatalf("impact status=%d body=%s", impactResp.Code, impactResp.Body.String())
	}
	var impact RemoteServerDeleteImpactResponse
	if err := json.NewDecoder(impactResp.Body).Decode(&impact); err != nil {
		t.Fatal(err)
	}
	if impact.Blocker == nil || !impact.CanCleanupForwarding || impact.Conflicts == nil {
		t.Fatalf("expected forwarding conflict with CanCleanupForwarding=true, got %+v", impact)
	}
	if len(impact.Conflicts.TunnelTemplates) != 1 || len(impact.Conflicts.Forwards) != 1 || impact.Conflicts.PortAllocations == 0 {
		t.Fatalf("unexpected conflict details: %+v", impact.Conflicts)
	}

	// 2. Cleanup forwarding conflicts should remove online hop 1, finalize cleanup_pending forward, delete template, and release ports.
	beforeRemove := fixture.deployer.removeCalls
	cleanupBody, _ := json.Marshal(map[string]any{"id": deadServerID})
	cleanupReq := httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/cleanup-forwarding", bytes.NewReader(cleanupBody))
	cleanupResp := httptest.NewRecorder()
	xrayHandler.CleanupRemoteServerForwardingConflicts(cleanupResp, cleanupReq)
	if cleanupResp.Code != http.StatusOK {
		t.Fatalf("cleanup status=%d body=%s", cleanupResp.Code, cleanupResp.Body.String())
	}
	if fixture.deployer.removeCalls != beforeRemove+1 {
		t.Fatalf("expected online peer hop 1 Remove call (+1), before=%d after=%d", beforeRemove, fixture.deployer.removeCalls)
	}

	// 3. Delete impact after cleanup should allow force-deleting the offline server record cleanly.
	impactReq2 := httptest.NewRequest(http.MethodGet, "/api/admin/remote-servers/delete-impact?server_id="+strconv.FormatInt(deadServerID, 10), nil)
	impactResp2 := httptest.NewRecorder()
	xrayHandler.GetRemoteServerDeleteImpact(impactResp2, impactReq2)
	var impact2 RemoteServerDeleteImpactResponse
	if err := json.NewDecoder(impactResp2.Body).Decode(&impact2); err != nil {
		t.Fatal(err)
	}
	if !impact2.CanForceDelete || impact2.CanCleanupForwarding {
		t.Fatalf("expected CanForceDelete=true and no forwarding blocker after cleanup, got %+v", impact2)
	}

	forceBody, _ := json.Marshal(RemoteServerDeleteRequest{ID: deadServerID, Force: true})
	forceReq := httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/delete", bytes.NewReader(forceBody))
	forceResp := httptest.NewRecorder()
	xrayHandler.DeleteRemoteServer(forceResp, forceReq)
	if forceResp.Code != http.StatusOK {
		t.Fatalf("force delete status=%d body=%s", forceResp.Code, forceResp.Body.String())
	}
	if _, err := fixture.repo.GetRemoteServer(ctx, deadServerID); !errors.Is(err, storage.ErrRemoteServerNotFound) {
		t.Fatalf("dead server remained after cleanup+force delete: %v", err)
	}
}


func TestTunnelTemplateRequestDecodesFrontendHopPriority(t *testing.T) {
	body := `{"name":"DMIT入口","description":"","state":"active","billing_mode":"bidirectional","traffic_multiplier_milli":1000,"max_total_forwards":0,"port_range_start":1,"port_range_end":65535,"server_ids":[9],"hops":[{"strategy":"single","members":[{"server_id":9,"priority":0,"weight":1}]}],"version":3}`
	req := httptest.NewRequest(http.MethodPut, "/api/admin/tunnel-templates/40", strings.NewReader(body))
	rec := httptest.NewRecorder()
	var decoded tunnelTemplateRequest
	if !decodeForwardingJSON(rec, req, &decoded) {
		t.Fatalf("decode failed: %s", rec.Body.String())
	}
	if len(decoded.Hops) != 1 || len(decoded.Hops[0].Members) != 1 || decoded.Hops[0].Members[0].ServerID != 9 {
		t.Fatalf("unexpected decoded hops: %+v", decoded.Hops)
	}
}
