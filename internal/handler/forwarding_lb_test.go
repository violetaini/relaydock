package handler

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestForwardingGuardPayloadIncludesTargets(t *testing.T) {
	now := time.Now().UTC()
	spec := ForwardTunnelSpec{
		ResourceID: "rd_test", Generation: 1, ListenPort: 39500,
		TargetHost: "203.0.113.2", TargetPort: 39600,
		Targets: []ForwardTunnelTarget{
			{Host: "203.0.113.2", Port: 39600, Priority: 0, Weight: 2},
			{Host: "203.0.113.3", Port: 39600, Priority: 1, Weight: 1},
		},
		Strategy: "failover", HardNotAfter: &now, LeaseUntil: now,
	}
	payload := forwardingGuardApplyPayload(spec)
	targets, ok := payload["targets"].([]ForwardTunnelTarget)
	if !ok || len(targets) != 2 || payload["strategy"] != "failover" {
		t.Fatalf("payload targets missing: %+v", payload)
	}
	if targets[0].Port != targets[1].Port {
		t.Fatalf("group target ports differ: %+v", targets)
	}
	single := spec
	single.Targets = single.Targets[:1]
	single.Strategy = "single"
	if _, ok := forwardingGuardApplyPayload(single)["targets"]; ok {
		t.Fatal("single-target payload should stay legacy")
	}
}

func TestEnsureLBReadyRejectsOldGuard(t *testing.T) {
	deployer := &ForwardingGuardDeployer{ready: map[int64]forwardingGuardReadiness{
		7: {checkedAt: time.Now().UTC(), full: true, lb: false},
	}, now: time.Now}
	// ensureReady would hit the network via managed handler; instead verify
	// the cached-readiness branch by checking lb flag handling directly:
	// a multi-target spec must not silently pass when lb is false.
	// We simulate by pre-seeding and calling the capability check helper
	// through ensureLBReady with a nil managed handler expecting an error
	// (fail closed) rather than success.
	spec := ForwardTunnelSpec{ServerID: 7, Strategy: "failover", Targets: []ForwardTunnelTarget{
		{Host: "203.0.113.2", Port: 39600}, {Host: "203.0.113.3", Port: 39600},
	}}
	if err := deployer.ensureLBReady(context.Background(), spec); err == nil {
		t.Fatal("multi-target spec accepted without tunnel_lb_v1")
	}
	single := ForwardTunnelSpec{ServerID: 7, Strategy: "single", Targets: spec.Targets[:1]}
	if err := deployer.ensureLBReady(context.Background(), single); err != nil {
		t.Fatalf("single-target spec rejected: %v", err)
	}
}

func TestEnsureLBReadyRejectsLowestLatencyWithoutCapability(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	srv, err := fixture.repo.GetRemoteServer(context.Background(), fixture.forward.Hops[0].ServerID)
	if err != nil || srv == nil {
		t.Fatalf("GetRemoteServer: %v", err)
	}
	tokenHash := sha256.Sum256([]byte(srv.Token))
	managed := &ManagedNodesHandler{repo: fixture.repo}

	deployerOld := &ForwardingGuardDeployer{
		managed: managed,
		ready: map[int64]forwardingGuardReadiness{
			srv.ID: {checkedAt: time.Now().UTC(), tokenHash: tokenHash, full: true, lb: true, lbLatency: false},
		},
		now: time.Now,
	}
	spec := ForwardTunnelSpec{ServerID: srv.ID, Strategy: "lowest_latency", Targets: []ForwardTunnelTarget{
		{Host: "203.0.113.2", Port: 39600}, {Host: "203.0.113.3", Port: 39600},
	}}
	err = deployerOld.ensureLBReady(context.Background(), spec)
	if !errors.Is(err, ErrForwardTunnelCapability) {
		t.Fatalf("expected ErrForwardTunnelCapability without tunnel_lb_latency_v1, got %v", err)
	}

	deployerReady := &ForwardingGuardDeployer{
		managed: managed,
		ready: map[int64]forwardingGuardReadiness{
			srv.ID: {checkedAt: time.Now().UTC(), tokenHash: tokenHash, full: true, lb: true, lbLatency: true},
		},
		now: time.Now,
	}
	if err := deployerReady.ensureLBReady(context.Background(), spec); err != nil {
		t.Fatalf("lowest_latency spec rejected despite tunnel_lb_latency_v1: %v", err)
	}
}
