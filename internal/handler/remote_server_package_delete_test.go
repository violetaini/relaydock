package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestPermanentServerDeleteWithPackage(t *testing.T) {
	for _, mode := range []string{"online", "offline", "failed uninstall", "restart"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			agent := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/child/warp/status":
					_, _ = w.Write([]byte(`{"success":true,"installed":false}`))
				case "/api/child/agent/uninstall-v2":
					dispatch, err := decodeUninstallDispatch(r)
					if err != nil {
						t.Error(err)
						return
					}
					if status, err := postUninstallCallback(dispatch, agentUninstallCallback{Success: mode != "failed uninstall", CleanupID: testCleanupID}); err != nil || status != http.StatusOK {
						t.Errorf("callback %d %v", status, err)
						return
					}
					writeDispatchAck(w, testCleanupID)
				default:
					t.Errorf("unexpected agent request %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			handler, repo, server := newAgentUninstallHandler(t, agent, &AgentCapabilities{AgentUninstallV2: true})
			if mode == "offline" {
				if _, _, _, err := repo.MarkRemoteServerOfflineByID(ctx, server.ID); err != nil {
					t.Fatal(err)
				}
			}
			pkgID, err := repo.CreatePackage(ctx, storage.Package{Name: "全球优质加速套餐", ServerGrants: []storage.PackageServerGrant{{ServerID: server.ID}}})
			if err != nil {
				t.Fatal(err)
			}
			id := strconv.FormatInt(server.ID, 10)
			preview := func(query string) RemoteServerDeleteImpactResponse {
				t.Helper()
				rec := httptest.NewRecorder()
				handler.GetRemoteServerDeleteImpact(rec, httptest.NewRequest(http.MethodGet, "/api/admin/remote-servers/delete-impact?server_id="+id+query, nil))
				var impact RemoteServerDeleteImpactResponse
				if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &impact) != nil || impact.Conflicts == nil || len(impact.Conflicts.Packages) != 1 || impact.Conflicts.Packages[0] != "全球优质加速套餐" {
					t.Fatal(rec.Body.String())
				}
				return impact
			}
			if impact := preview(""); impact.Blocker == nil || impact.CanForceDelete {
				t.Fatalf("missing normal blocker: %+v", impact)
			}
			impact := preview("&permanent=true")
			if mode == "offline" {
				if !impact.CanForceDelete || impact.Blocker == nil {
					t.Fatalf("offline: %+v", impact)
				}
			} else if impact.Blocker != nil || impact.Server.AgentUninstallV2 == nil || !*impact.Server.AgentUninstallV2 {
				t.Fatalf("permanent preview: %+v", impact)
			}
			if pkg, err := repo.GetPackage(ctx, pkgID); err != nil || len(pkg.ServerGrants) != 1 {
				t.Fatalf("preview modified package: %+v %v", pkg, err)
			}
			if mode == "restart" {
				token, pending, err := handler.registerAgentUninstall(server.ID, true)
				if err != nil {
					t.Fatal(err)
				}
				if err := repo.MarkRemoteServerDeletionDispatched(ctx, server.ID, agentUninstallTokenHash(token), testCleanupID); err != nil {
					t.Fatal(err)
				}
				handler.unregisterAgentUninstall(token, pending)
				restarted := NewXrayServerHandler(repo, nil, nil)
				restarted.finalizeConfirmedRemoteServerDeletion(server.ID)
				if _, err := repo.GetRemoteServer(ctx, server.ID); err != nil {
					t.Fatalf("deleted before callback: %v", err)
				}
				if _, err := repo.ConsumeRemoteServerDeletionCallback(ctx, agentUninstallTokenHash(token), testCleanupID, true, ""); err != nil {
					t.Fatal(err)
				}
				restarted.finalizeConfirmedRemoteServerDeletion(server.ID)
			} else {
				action := `"uninstall_agent":true`
				if mode == "offline" {
					action = `"force":true`
				}
				rec := httptest.NewRecorder()
				handler.DeleteRemoteServer(rec, httptest.NewRequest(http.MethodPost, "/api/admin/remote-servers/delete", strings.NewReader(`{"id":`+id+`,"permanent":true,`+action+`}`)))
				if mode == "failed uninstall" {
					if rec.Code == http.StatusOK {
						t.Fatal(rec.Body.String())
					}
					if _, err := repo.GetRemoteServer(ctx, server.ID); err != nil {
						t.Fatal(err)
					}
					if pkg, err := repo.GetPackage(ctx, pkgID); err != nil || len(pkg.ServerGrants) != 1 {
						t.Fatalf("uninstall failed but grant removed: %+v %v", pkg, err)
					}
					return
				}
				if rec.Code != http.StatusOK {
					t.Fatal(rec.Body.String())
				}
			}
			if _, err := repo.GetRemoteServer(ctx, server.ID); !errors.Is(err, storage.ErrRemoteServerNotFound) {
				t.Fatalf("server still present: %v", err)
			}
			if _, err := repo.GetRecycledRemoteServer(ctx, server.ID); !errors.Is(err, storage.ErrRemoteServerNotFound) {
				t.Fatalf("unexpected recycle: %v", err)
			}
			if pkg, err := repo.GetPackage(ctx, pkgID); err != nil || len(pkg.ServerGrants) != 0 {
				t.Fatalf("package: %+v %v", pkg, err)
			}
		})
	}
}
