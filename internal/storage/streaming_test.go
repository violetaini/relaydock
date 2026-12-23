package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestInsertStreamingResultsAcceptsUnsupportedStatus(t *testing.T) {
	repo, err := NewTrafficRepository(filepath.Join(t.TempDir(), "streaming.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	ctx := context.Background()
	server := RemoteServer{
		Name: "streaming-edge", Token: "streaming-edge-token", Status: RemoteServerStatusConnected,
		IPAddress: "198.51.100.94",
	}
	if err := repo.CreateRemoteServer(ctx, &server); err != nil {
		t.Fatalf("CreateRemoteServer: %v", err)
	}

	at := time.Now().Unix()
	if err := repo.InsertStreamingResults(ctx, []StreamingResult{
		{ServerID: server.ID, Service: "netflix", Stack: "ipv4", Status: "unsupported", Detail: "not offered", At: at},
		{ServerID: server.ID, Service: "netflix", Stack: "ipv6", Status: "unlocked", Region: "HK", At: at},
		{ServerID: server.ID, Service: "disney", Stack: "ipv4", Status: "bogus", At: at},
	}); err != nil {
		t.Fatalf("InsertStreamingResults: %v", err)
	}

	latest, err := repo.LatestStreamingResults(ctx)
	if err != nil {
		t.Fatalf("LatestStreamingResults: %v", err)
	}
	byStack := map[string]StreamingResult{}
	for _, res := range latest {
		byStack[res.Service+"/"+res.Stack] = res
	}
	got, ok := byStack["netflix/ipv4"]
	if !ok {
		t.Fatalf("unsupported result missing from latest: %+v", latest)
	}
	if got.Status != "unsupported" || got.Detail != "not offered" {
		t.Fatalf("unsupported result = %+v, want status unsupported with detail preserved", got)
	}
	if _, ok := byStack["disney/ipv4"]; ok {
		t.Fatalf("unknown status must still be rejected: %+v", latest)
	}
}
