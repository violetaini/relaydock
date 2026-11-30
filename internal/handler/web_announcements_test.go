package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
	"github.com/violetaini/relaydock/internal/tgbot/mmwxclient"
)

func TestWebAnnouncementAudienceReadAndWithdraw(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "web-announcements.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	for username, role := range map[string]string{"operator": storage.RoleAdmin, "member": storage.RoleUser, "visitor": storage.RoleUser, "disabled": storage.RoleUser} {
		if err := repo.CreateUser(ctx, username, username+"@example.test", username, "hash", role, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.UpdateUserStatus(ctx, "disabled", false); err != nil {
		t.Fatal(err)
	}
	node, err := repo.CreateNode(ctx, storage.Node{Username: "operator", NodeName: "Test node", Protocol: "ss", ParsedConfig: "{}", ClashConfig: "{}", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	packageID, err := repo.CreatePackage(ctx, storage.Package{Name: "Test package", CycleDays: 30, Nodes: []int64{node.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.AssignPackageToUser(ctx, "member", packageID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false, 1); err != nil {
		t.Fatal(err)
	}
	admin := NewTGBotAPIHandler(repo)
	request := func(username, method, body string, id ...int64) *httptest.ResponseRecorder {
		t.Helper()
		path := "/api/user/announcements"
		if len(id) > 0 {
			path += fmt.Sprintf("?id=%d", id[0])
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		out := httptest.NewRecorder()
		NewWebAnnouncementHandler(repo).ServeHTTP(out, req.WithContext(auth.ContextWithUsername(req.Context(), username)))
		if out.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", username, method, out.Code, out.Body)
		}
		return out
	}
	publish := func(body string) int64 {
		t.Helper()
		out := tgTestRequest(admin, "POST", "announcements", body)
		var payload struct{ ID int64 }
		if err := json.Unmarshal(out.Body.Bytes(), &payload); out.Code != 200 || err != nil || payload.ID == 0 {
			t.Fatalf("publish: %d %s", out.Code, out.Body)
		}
		return payload.ID
	}
	assertNotice := func(username string, id int64) {
		t.Helper()
		out := request(username, "GET", "")
		var payload struct {
			Announcement *struct{ ID int64 }
		}
		if err := json.Unmarshal(out.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if id == 0 && payload.Announcement != nil || id > 0 && (payload.Announcement == nil || payload.Announcement.ID != id) {
			t.Fatalf("next notice for %s, want %d: %s", username, id, out.Body)
		}
	}

	general := publish(`{"title":"Web only","body":"General","via_web":true,"expires_minutes":1440}`)
	targeted := publish(fmt.Sprintf(`{"body":"Targeted","node_id":%d,"via_web":true,"via_miniapp":true}`, node.ID))
	expired := time.Now().Add(-time.Hour)
	if _, err := repo.CreateAnnouncement(ctx, storage.Announcement{Body: "Expired", ViaWeb: true, ExpiresAt: &expired}); err != nil {
		t.Fatal(err)
	}
	tgOnly := publish(`{"body":"Old Telegram announcement"}`)
	preview := tgTestRequest(admin, "GET", fmt.Sprintf("announcements/preview?node_id=%d", node.ID), "")
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), `"web_recipients":1`) {
		t.Fatalf("preview: %d %s", preview.Code, preview.Body)
	}
	assertNotice("operator", 0)
	assertNotice("disabled", 0)
	assertNotice("member", targeted)
	assertNotice("visitor", general)
	request("visitor", "POST", fmt.Sprintf(`{"id":%d}`, targeted))
	request("member", "POST", fmt.Sprintf(`{"id":%d}`, targeted))
	request("member", "POST", fmt.Sprintf(`{"id":%d}`, targeted))
	assertNotice("member", general)
	assertNotice("visitor", general)
	out := tgTestRequest(admin, "POST", "announcements/withdraw-web", fmt.Sprintf(`{"id":%d}`, general))
	if out.Code != http.StatusOK {
		t.Fatalf("withdraw: %d %s", out.Code, out.Body)
	}
	assertNotice("member", 0)
	assertNotice("visitor", 0)
	if out := request("visitor", "GET", "", general); !strings.Contains(out.Body.String(), `"announcement":null`) {
		t.Fatalf("open popup after withdrawal: %s", out.Body)
	}

	items, err := repo.ListTGAnnouncementDelivery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		switch item.ID {
		case general:
			if !item.WebWithdrawn || item.ViaBot || item.ViaMiniapp || item.WebRead != 0 {
				t.Fatalf("web-only record: %+v", item)
			}
		case targeted:
			if item.WebRead != 1 || !item.ViaMiniapp || item.WebWithdrawn {
				t.Fatalf("targeted record: %+v", item)
			}
		case tgOnly:
			if item.ViaWeb || !item.ViaBot || !item.ViaMiniapp {
				t.Fatalf("legacy record: %+v", item)
			}
		}
	}

	out = tgTestRequest(admin, "PUT", fmt.Sprintf("announcements/web?id=%d", targeted),
		fmt.Sprintf(`{"title":"Edited web title","body":"Edited web body","node_id":0,"expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
	if out.Code != http.StatusOK {
		t.Fatalf("edit web copy: %d %s", out.Code, out.Body)
	}
	assertNotice("member", 0)
	assertNotice("visitor", targeted)
	if out := request("visitor", "GET", "", targeted); !strings.Contains(out.Body.String(), "Edited web body") {
		t.Fatalf("open popup did not read the edited content: %s", out.Body)
	}
	items, err = repo.ListTGAnnouncementDelivery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ID == targeted && (item.Body != "Targeted" || item.NodeID != node.ID || item.ExpiresAt != nil || item.Web == nil || item.Web.Body != "Edited web body" || item.Web.NodeID != 0 || item.Web.ExpiresAt == nil || item.WebRead != 1) {
			t.Fatalf("web changes affected other channel or lost receipts: %+v", item)
		}
	}
	if out := tgTestRequest(admin, "PUT", fmt.Sprintf("announcements/web?id=%d", tgOnly), `{"body":"Web copy"}`); out.Code != http.StatusNotFound {
		t.Fatalf("edit telegram-only announcement: %d %s", out.Code, out.Body)
	}

	if out := tgTestRequest(admin, "DELETE", fmt.Sprintf("announcements/web?id=%d", targeted), ""); out.Code != http.StatusConflict {
		t.Fatalf("must protect mixed channels from permanent delete: %d %s", out.Code, out.Body)
	}
	if out := tgTestRequest(admin, "POST", "announcements/withdraw-web", fmt.Sprintf(`{"id":%d}`, targeted)); out.Code != http.StatusOK {
		t.Fatalf("withdraw web from mixed announcement: %d %s", out.Code, out.Body)
	}
	assertNotice("visitor", 0)
	miniapp, err := repo.ListActiveAnnouncements(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	foundTargeted := false
	for _, item := range miniapp {
		foundTargeted = foundTargeted || item.ID == targeted
	}
	if !foundTargeted {
		t.Fatal("web withdrawal removed the Mini App channel")
	}

	active := publish(`{"title":"Delete this popup","body":"Web only","via_web":true}`)
	request("member", "POST", fmt.Sprintf(`{"id":%d}`, active))
	assertNotice("visitor", active)
	if out := tgTestRequest(admin, "DELETE", fmt.Sprintf("announcements/web?id=%d", active), ""); out.Code != http.StatusOK {
		t.Fatalf("delete active web-only announcement: %d %s", out.Code, out.Body)
	}
	if out := request("visitor", "GET", "", active); !strings.Contains(out.Body.String(), `"announcement":null`) {
		t.Fatalf("open popup after permanent deletion: %s", out.Body)
	}
	items, err = repo.ListTGAnnouncementDelivery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ID == active {
			t.Fatal("deleted announcement returned in management history")
		}
	}
}

func TestAnnouncementOverviewAndMiniAppRemoval(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "announcement-overview.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	h := NewTGBotAPIHandler(repo)
	create := func(item storage.Announcement) int64 {
		t.Helper()
		id, err := repo.CreateAnnouncement(ctx, item)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	single := create(storage.Announcement{Title: "Mini App only", ViaMiniapp: true})
	mixed := create(storage.Announcement{Title: "Mixed", ViaWeb: true, ViaBot: true, ViaMiniapp: true})
	expired := time.Now().Add(-time.Hour)
	edited := create(storage.Announcement{Title: "Expired base", ViaWeb: true, ExpiresAt: &expired})
	create(storage.Announcement{Title: "Expired Telegram", ViaMiniapp: true, ViaBot: true, ExpiresAt: &expired})
	if err := repo.EditWebAnnouncement(ctx, edited, storage.WebAnnouncementEdition{Title: "Web edition", Body: "Now visible"}); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkAnnouncementBotRecipientDelivered(ctx, mixed, 10); err != nil {
		t.Fatal(err)
	}
	overview := func() storage.AnnouncementOverview {
		t.Helper()
		out := tgTestRequest(h, "GET", "announcements", "")
		var payload struct{ Overview storage.AnnouncementOverview }
		if err := json.Unmarshal(out.Body.Bytes(), &payload); out.Code != http.StatusOK || err != nil {
			t.Fatalf("overview: %d %s", out.Code, out.Body)
		}
		return payload.Overview
	}
	if got := overview(); got.Total != 4 || got.Active != 3 || got.WebActive != 2 || got.MiniAppActive != 2 || got.BotSent != 1 {
		t.Fatalf("initial overview: %+v", got)
	}
	for _, id := range []int64{mixed, single} {
		out := tgTestRequest(h, "DELETE", fmt.Sprintf("announcements/miniapp?id=%d", id), "")
		want := fmt.Sprintf(`"deleted":%t`, id == single)
		if out.Code != http.StatusOK || !strings.Contains(out.Body.String(), want) {
			t.Fatalf("remove %d: %d %s", id, out.Code, out.Body)
		}
	}
	if out := tgTestRequest(h, "DELETE", fmt.Sprintf("announcements/miniapp?id=%d", edited), ""); out.Code != http.StatusNotFound {
		t.Fatalf("removed web-only publication: %d %s", out.Code, out.Body)
	}
	if got := overview(); got.Total != 3 || got.Active != 2 || got.WebActive != 2 || got.MiniAppActive != 0 || got.BotSent != 1 {
		t.Fatalf("overview after removal: %+v", got)
	}
	items, err := repo.ListTGAnnouncementDelivery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ID == mixed && (item.ViaMiniapp || !item.ViaWeb || !item.ViaBot || item.Sent != 1) {
			t.Fatalf("another channel or delivery changed: %+v", item)
		}
		if item.ID == single {
			t.Fatal("single-channel announcement remained")
		}
	}
}

func TestAnnouncementBotRecallQueuesOnlyTrackedUnexpiredMessages(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "announcement-recall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	h := NewTGBotAPIHandler(repo)
	bot := mmwxclient.NewInProcess(h, "test-service", 1)
	id, err := repo.CreateAnnouncement(ctx, storage.Announcement{Title: "Mixed", ViaWeb: true, ViaBot: true, ViaMiniapp: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first := mmwxclient.AnnouncementMessage{AnnouncementID: id, BotID: 7, ChatID: 1001, MessageID: 29, SentAt: now.Unix()}
	expired := first
	expired.MessageID, expired.SentAt = 28, now.Add(-49*time.Hour).Unix()
	for _, message := range []mmwxclient.AnnouncementMessage{first, first, expired} {
		if err := bot.RecordAnnouncementMessage(ctx, message); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.MarkAnnouncementBotRecipientDelivered(ctx, id, 1001); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkAnnouncementBotRecipientDelivered(ctx, id, 1002); err != nil {
		t.Fatal(err)
	}
	assertRecall := func(want storage.AnnouncementBotRecall) {
		t.Helper()
		items, err := repo.ListTGAnnouncementDelivery(ctx)
		if err != nil || len(items) != 1 || items[0].BotRecall != want || !items[0].ViaWeb || !items[0].ViaMiniapp || items[0].Sent != 2 {
			t.Fatalf("history = %+v, err = %v, want recall %+v", items, err, want)
		}
	}
	assertRecall(storage.AnnouncementBotRecall{Available: 1, Expired: 1, Untracked: 1})
	if out := tgTestRequest(h, "GET", "announcements/recall/pending?bot_id=7", ""); out.Code != http.StatusForbidden {
		t.Fatalf("browser accessed worker queue: %d %s", out.Code, out.Body)
	}
	if out := tgTestRequest(h, "POST", "announcements/delivered", fmt.Sprintf(`{"id":%d,"message":{"bot_id":7,"chat_id":1001,"message_id":39,"sent_at":%d}}`, id, now.Unix())); out.Code != http.StatusForbidden {
		t.Fatalf("browser inserted a message receipt: %d %s", out.Code, out.Body)
	}
	recall := func() {
		t.Helper()
		out := tgTestRequest(h, "POST", "announcements/recall", fmt.Sprintf(`{"id":%d}`, id))
		if out.Code != http.StatusAccepted {
			t.Fatalf("queue recall: %d %s", out.Code, out.Body)
		}
	}
	recall()
	assertRecall(storage.AnnouncementBotRecall{Requested: true, Pending: 1, Expired: 1, Untracked: 1})
	if sendable, err := bot.AnnouncementSendable(ctx, id); err != nil || sendable {
		t.Fatalf("can still send recalled announcement: %t, %v", sendable, err)
	}
	if items, err := repo.ListPendingBotAnnouncements(ctx); err != nil || len(items) != 0 {
		t.Fatalf("broadcast queue = %+v, %v", items, err)
	}
	if items, err := bot.PendingAnnouncementRecalls(ctx, 25); err != nil || len(items) != 0 {
		t.Fatalf("another bot can recall messages: %+v, %v", items, err)
	}
	if items, err := bot.PendingAnnouncementRecalls(ctx, 7); err != nil || len(items) != 1 || items[0] != first {
		t.Fatalf("recall queue = %+v, %v", items, err)
	}
	if err := bot.FinishAnnouncementRecall(ctx, first, false); err != nil {
		t.Fatal(err)
	}
	assertRecall(storage.AnnouncementBotRecall{Requested: true, Failed: 1, Expired: 1, Untracked: 1})
	recall()
	if err := bot.FinishAnnouncementRecall(ctx, first, true); err != nil {
		t.Fatal(err)
	}
	recall()
	assertRecall(storage.AnnouncementBotRecall{Requested: true, Deleted: 1, Expired: 1, Untracked: 1})
	late := first
	late.MessageID++
	if err := bot.RecordAnnouncementMessage(ctx, late); err != nil {
		t.Fatal(err)
	}
	assertRecall(storage.AnnouncementBotRecall{Requested: true, Pending: 1, Deleted: 1, Expired: 1, Untracked: 1})
}
