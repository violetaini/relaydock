package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/violetaini/relaydock/internal/expiryguard"
	"github.com/violetaini/relaydock/internal/storage"
)

type stubSourcePortDeployer struct {
	spStatus *expiryguard.SourcePortECMPStatus
}

func (s *stubSourcePortDeployer) Apply(context.Context, ForwardTunnelSpec) error      { return nil }
func (s *stubSourcePortDeployer) Suspend(context.Context, int64, string, int64) error { return nil }
func (s *stubSourcePortDeployer) Remove(context.Context, int64, string, int64) error  { return nil }
func (s *stubSourcePortDeployer) Probe(context.Context, int64) error                  { return nil }
func (s *stubSourcePortDeployer) SourcePortStatus(context.Context, int64, string) (*expiryguard.SourcePortECMPStatus, error) {
	return s.spStatus, nil
}

func TestSourcePortECMPForwardingDefaultAndSanitization(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	repo := fixture.repo
	fwd := fixture.forward

	if fwd.SourcePortECMPMode != storage.ForwardSourcePortECMPAuto {
		t.Fatalf("expected default source_port_ecmp_mode=auto, got %q", fwd.SourcePortECMPMode)
	}

	deployer := &stubSourcePortDeployer{
		spStatus: &expiryguard.SourcePortECMPStatus{
			Mode:    "auto",
			PortMin: 61000,
			PortMax: 65535,
			Targets: []expiryguard.SourcePortTargetStatus{
				{
					TargetID:       "primary",
					Host:           "198.51.100.20",
					Port:           20001,
					Mode:           "auto",
					EffectiveState: "active_band",
					ReadyPorts:     12,
					PoolGoal:       16,
					HitRatePercent: 92.5,
				},
			},
		},
	}
	h := NewForwardingHandler(repo, deployer)

	// Single-target entry hop 0 must receive SourcePortECMP={Mode:"auto"}.
	spec0, err := h.tunnelSpec(ctx, fwd, 0)
	if err != nil {
		t.Fatalf("tunnelSpec(0): %v", err)
	}
	if spec0.SourcePortECMP == nil || spec0.SourcePortECMP.Mode != "auto" {
		t.Fatalf("expected entry hop SourcePortECMP=auto, got %+v", spec0.SourcePortECMP)
	}
	// Exit hop 1 must NOT get SourcePortECMP.
	spec1, err := h.tunnelSpec(ctx, fwd, 1)
	if err != nil {
		t.Fatalf("tunnelSpec(1): %v", err)
	}
	if spec1.SourcePortECMP != nil {
		t.Fatalf("expected exit hop SourcePortECMP=nil, got %+v", spec1.SourcePortECMP)
	}

	// User-scope status MUST strip internal host/port.
	reqUser := httptest.NewRequest(http.MethodGet, "/api/user/forwards/"+fwd.PublicID+"/source-port-status", nil)
	reqUser.SetPathValue("id", fwd.PublicID)
	reqUser.SetPathValue("action", "source-port-status")
	recUser := httptest.NewRecorder()
	h.handleForwardItem(recUser, reqUser, "alice", false)
	if recUser.Code != http.StatusOK {
		t.Fatalf("user source-port-status code=%d body=%s", recUser.Code, recUser.Body.String())
	}
	var userPayload struct {
		SourcePortECMP *expiryguard.SourcePortECMPStatus `json:"source_port_ecmp"`
	}
	if err := json.Unmarshal(recUser.Body.Bytes(), &userPayload); err != nil || userPayload.SourcePortECMP == nil {
		t.Fatalf("decode user payload: %v body=%s", err, recUser.Body.String())
	}
	if userPayload.SourcePortECMP.Targets[0].Host != "" || userPayload.SourcePortECMP.Targets[0].Port != 0 {
		t.Fatalf("user status leaked internal host/port: %+v", userPayload.SourcePortECMP.Targets[0])
	}

	// Admin-scope status MUST include internal host/port.
	reqAdmin := httptest.NewRequest(http.MethodGet, "/api/admin/forwards/"+fwd.PublicID+"/source-port-status", nil)
	reqAdmin.SetPathValue("id", fwd.PublicID)
	reqAdmin.SetPathValue("action", "source-port-status")
	recAdmin := httptest.NewRecorder()
	h.handleForwardItem(recAdmin, reqAdmin, "", true)
	var adminPayload struct {
		SourcePortECMP *expiryguard.SourcePortECMPStatus `json:"source_port_ecmp"`
	}
	if err := json.Unmarshal(recAdmin.Body.Bytes(), &adminPayload); err != nil || adminPayload.SourcePortECMP == nil {
		t.Fatalf("decode admin payload: %v body=%s", err, recAdmin.Body.String())
	}
	if adminPayload.SourcePortECMP.Targets[0].Host != "198.51.100.20" || adminPayload.SourcePortECMP.Targets[0].Port != 20001 {
		t.Fatalf("admin status missing host/port: %+v", adminPayload.SourcePortECMP.Targets[0])
	}

	// Updating mode to "off" suppresses SourcePortECMP in tunnelSpec.
	updated, err := repo.UpdateUserForward(ctx, fwd.PublicID, "alice", storage.UpdateUserForwardInput{
		Name:               fwd.Name,
		TargetType:         fwd.TargetType,
		TargetNodeID:       fwd.TargetNodeID,
		TargetHost:         fwd.TargetHost,
		TargetPort:         fwd.TargetPort,
		SourcePortECMPMode: "off",
		Actor:              "alice",
	})
	if err != nil {
		t.Fatalf("UpdateUserForward: %v", err)
	}
	specOff, err := h.tunnelSpec(ctx, updated, 0)
	if err != nil || specOff.SourcePortECMP != nil {
		t.Fatalf("expected SourcePortECMP=nil when off, got %+v err=%v", specOff.SourcePortECMP, err)
	}

	// Multi-target LB/failover hop group MUST also receive SourcePortECMP alongside its 2 targets
	// so both round_robin members and pre/post-failover targets each have independent ECMP pools.
	fwdLB := *fwd
	fwdLB.SourcePortECMPMode = "auto"
	exitServerID := fwd.Hops[1].ServerID
	fwdLB.Hops = []storage.UserForwardHop{
		fwd.Hops[0],
		{Position: 1, MemberIndex: 0, ServerID: exitServerID, ListenPort: 20001, Strategy: "failover"},
		{Position: 1, MemberIndex: 1, ServerID: exitServerID, ListenPort: 20002, Strategy: "failover"},
	}
	specLB, err := h.tunnelSpec(ctx, &fwdLB, 0)
	if err != nil {
		t.Fatalf("tunnelSpec LB: %v", err)
	}
	if specLB.SourcePortECMP == nil || specLB.SourcePortECMP.Mode != "auto" || len(specLB.Targets) != 2 {
		t.Fatalf("expected LB/failover hop group to include SourcePortECMP=auto and 2 targets, got sp=%+v targets=%d", specLB.SourcePortECMP, len(specLB.Targets))
	}
}

type stubSourcePortDetailDeployer struct {
	stubSourcePortDeployer
	detail *SourcePortGuardDetail
}

func (s *stubSourcePortDetailDeployer) SourcePortStatusDetail(context.Context, int64, string) (*SourcePortGuardDetail, error) {
	return s.detail, nil
}

func TestSourcePortStatusReportsRoutingBlockedAndRelayHealth(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	fwd := fixture.forward
	deployer := &stubSourcePortDetailDeployer{
		detail: &SourcePortGuardDetail{
			GuardVersion: "v0.6.242",
			GuardCapable: true,
			Status: &expiryguard.SourcePortECMPStatus{
				Mode:    "auto",
				PortMin: 61000,
				PortMax: 65535,
				Targets: []expiryguard.SourcePortTargetStatus{
					{TargetID: "primary", Mode: "auto", EffectiveState: "passthrough_flat"},
				},
			},
			RelayHealth: &expiryguard.TunnelRelayHealth{
				LoopbackRoutable:  false,
				RoutingWarning:    "geoip:private -> blocked 拦截了回环中继",
				ActiveConnections: 2,
				TotalConnections:  19,
				UpstreamErrors:    1,
			},
		},
	}
	h := NewForwardingHandler(fixture.repo, deployer)
	req := httptest.NewRequest(http.MethodGet, "/api/admin/forwards/"+fwd.PublicID+"/source-port-status", nil)
	req.SetPathValue("id", fwd.PublicID)
	req.SetPathValue("action", "source-port-status")
	rec := httptest.NewRecorder()
	h.handleForwardItem(rec, req, "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Diagnostics []forwardSourcePortEntryDiag `json:"diagnostics"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.Diagnostics) != 1 {
		t.Fatalf("expected 1 diagnostic entry, got %d", len(payload.Diagnostics))
	}
	d := payload.Diagnostics[0]
	if d.Status != "routing_blocked" {
		t.Fatalf("expected status=routing_blocked, got %q", d.Status)
	}
	if d.RelayHealth == nil || d.RelayHealth.LoopbackRoutable || d.RelayHealth.ActiveConnections != 2 || d.RelayHealth.TotalConnections != 19 {
		t.Fatalf("unexpected relay_health: %+v", d.RelayHealth)
	}
}
