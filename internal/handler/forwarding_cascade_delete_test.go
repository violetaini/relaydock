package handler

import (
	"context"
	"errors"
	"testing"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestCascadeDeleteTunnelTemplateCleansForwards(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	templates, err := fixture.repo.ListTunnelTemplates(ctx)
	if err != nil || len(templates) != 1 {
		t.Fatalf("templates=%v err=%v", templates, err)
	}
	impact, err := fixture.handler.cascadeDeleteTunnelTemplate(ctx, templates[0].PublicID, "admin")
	if err != nil {
		t.Fatalf("cascade: %v", err)
	}
	if len(impact.Forwards) != 1 || len(impact.Grants) != 1 {
		t.Fatalf("impact: %+v", impact)
	}
	if fixture.deployer.removeCalls != len(fixture.forward.Hops) {
		t.Fatalf("removeCalls=%d want %d", fixture.deployer.removeCalls, len(fixture.forward.Hops))
	}
	if _, err := fixture.repo.GetTunnelTemplate(ctx, templates[0].PublicID); !errors.Is(err, storage.ErrTunnelTemplateNotFound) {
		t.Fatalf("template still exists err=%v", err)
	}
	forwards, err := fixture.repo.ListAdminForwards(ctx, "")
	if err != nil || len(forwards) != 0 {
		t.Fatalf("forwards left=%v err=%v", forwards, err)
	}
}

func TestCascadeDeleteTunnelTemplateAbortsOnNodeCleanupFailure(t *testing.T) {
	fixture := newForwardingHandlerFixture(t)
	ctx := context.Background()
	templates, err := fixture.repo.ListTunnelTemplates(ctx)
	if err != nil || len(templates) != 1 {
		t.Fatalf("templates=%v err=%v", templates, err)
	}
	fixture.deployer.failRemoveOnce = true
	fixture.deployer.failRemoveResource = fixture.forward.Hops[0].ResourceID
	if _, err := fixture.handler.cascadeDeleteTunnelTemplate(ctx, templates[0].PublicID, "admin"); err == nil {
		t.Fatal("cascade must abort when node cleanup fails")
	}
	if _, err := fixture.repo.GetTunnelTemplate(ctx, templates[0].PublicID); err != nil {
		t.Fatalf("template must survive aborted cascade: %v", err)
	}
	// Retry succeeds once the node is reachable again.
	if _, err := fixture.handler.cascadeDeleteTunnelTemplate(ctx, templates[0].PublicID, "admin"); err != nil {
		t.Fatalf("retry cascade: %v", err)
	}
	if _, err := fixture.repo.GetTunnelTemplate(ctx, templates[0].PublicID); !errors.Is(err, storage.ErrTunnelTemplateNotFound) {
		t.Fatalf("template still exists after retry err=%v", err)
	}
}
