package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func tgTestRequest(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	result := httptest.NewRecorder()
	request := httptest.NewRequest(method, "/api/admin/tgbot/"+path, strings.NewReader(body))
	h.ServeHTTP(result, request.WithContext(auth.ContextWithUsername(request.Context(), "admin")))
	return result
}

func TestTGConsoleRegistrationBindingAndRenewal(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "tg-console.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	h := NewTGBotAPIHandler(repo)
	createCode := func(body string) string {
		t.Helper()
		result := tgTestRequest(h, "POST", "invites", body)
		if result.Code != 200 {
			t.Fatalf("create invite: %s", result.Body)
		}
		var out struct{ Code string }
		if err := json.Unmarshal(result.Body.Bytes(), &out); err != nil || out.Code == "" {
			t.Fatalf("bad create response %s", result.Body)
		}
		return out.Code
	}
	packageID, err := repo.CreatePackage(ctx, storage.Package{Name: "Monthly", CycleDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	register := createCode(fmt.Sprintf(`{"purpose":"register","package_id":%d,"max_uses":1}`, packageID))
	result := tgTestRequest(h, "POST", "bind", fmt.Sprintf(`{"code":%q,"telegram_id":1001,"telegram_handle":"aliceTG","username":"alice","password":"example123"}`, register))
	if result.Code != 200 {
		t.Fatalf("register: %s", result.Body)
	}
	account, err := repo.GetTGAccount(ctx, "alice")
	if err != nil || account.TelegramID != "1001" || account.Handle != "aliceTG" || account.BoundAt == nil {
		t.Fatalf("account = %#v, %v", account, err)
	}
	first, err := repo.GetUser(ctx, "alice")
	if err != nil || first.PackageEndDate == nil || !first.IsActive || first.PackageID != packageID {
		t.Fatalf("registered account is incomplete: %v", err)
	}
	renew := createCode(fmt.Sprintf(`{"purpose":"renew","package_id":%d,"bind_username":"alice","max_uses":10}`, packageID))
	for _, req := range []struct{ path, body string }{
		{"redeem", fmt.Sprintf(`{"code":%q,"telegram_id":1001}`, register)},
		{"bind", fmt.Sprintf(`{"code":%q,"telegram_id":1002,"username":"other"}`, renew)},
	} {
		if result := tgTestRequest(h, "POST", req.path, req.body); result.Code < 400 {
			t.Fatalf("code crossed purposes: %s", result.Body)
		}
	}
	redeemBody := fmt.Sprintf(`{"code":%q,"telegram_id":1001}`, renew)
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); statuses <- tgTestRequest(h, "POST", "redeem", redeemBody).Code }()
	}
	wg.Wait()
	close(statuses)
	successes := 0
	for status := range statuses {
		if status == 200 {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful concurrent renewals = %d", successes)
	}
	after, err := repo.GetUser(ctx, "alice")
	if err != nil || after.PackageEndDate == nil || !after.PackageEndDate.Equal(first.PackageEndDate.AddDate(0, 0, 30)) {
		t.Fatalf("renewal did not extend once: %v", err)
	}
	activities, err := repo.ListTGActivity(ctx, renew, "", false)
	if err != nil || len(activities) != 1 || activities[0].State != "success" || activities[0].At.IsZero() {
		t.Fatalf("activity = %#v, %v", activities, err)
	}
	if result := tgTestRequest(h, "POST", "account/unbind", `{"username":"alice","telegram_id":"1003"}`); result.Code < 400 {
		t.Fatal("stale confirmation cleared binding")
	}
	if result := tgTestRequest(h, "POST", "account/unbind", `{"username":"alice","telegram_id":"1001"}`); result.Code != 200 {
		t.Fatalf("unbind: %s", result.Body)
	}
	bind := createCode(`{"purpose":"bind","bind_username":"alice"}`)
	if result := tgTestRequest(h, "POST", "bind", fmt.Sprintf(`{"code":%q,"telegram_id":1003}`, bind)); result.Code != 200 {
		t.Fatalf("rebind: %s", result.Body)
	}
	if err := repo.DeleteInviteCode(ctx, renew); err != nil {
		t.Fatal(err)
	}
	activities, err = repo.ListTGActivity(ctx, renew, "", false)
	if err != nil || len(activities) != 1 || activities[0].Username != "alice" {
		t.Fatalf("deleting code erased history: %#v, %v", activities, err)
	}
}

func TestTGAnnouncementRetriesOnlyFailedAndKeepsAudience(t *testing.T) {
	ctx := context.Background()
	repo, err := storage.NewTrafficRepository(filepath.Join(t.TempDir(), "tg-targets.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	pkg, err := repo.CreatePackage(ctx, storage.Package{Name: "Test", CycleDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	addUser := func(name string, id int64) {
		t.Helper()
		if err := repo.CreateUser(ctx, name, name+"@seed.test", name, "hash", storage.RoleUser, ""); err != nil {
			t.Fatal(err)
		}
		if err := repo.AssignPackageToUser(ctx, name, pkg, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false, 1); err != nil {
			t.Fatal(err)
		}
		if err := repo.BindTelegram(ctx, name, id, name); err != nil {
			t.Fatal(err)
		}
	}
	addUser("alice", 501)
	addUser("bob", 502)
	h := NewTGBotAPIHandler(repo)
	result := tgTestRequest(h, "POST", "announcements", `{"title":"Notice","body":"maintenance","via_bot":true}`)
	var out struct{ ID int64 }
	if err := json.Unmarshal(result.Body.Bytes(), &out); result.Code != 200 || err != nil || out.ID == 0 {
		t.Fatalf("publish: %s", result.Body)
	}
	addUser("newuser", 503)
	if got := pendingAnnouncementRecipients(t, h); len(got) != 2 {
		t.Fatalf("audience changed after publication: %v", got)
	}
	body := func(id int64) string { return fmt.Sprintf(`{"id":%d,"telegram_id":%d}`, out.ID, id) }
	if result := tgTestRequest(h, "POST", "announcements/delivered", body(501)); result.Code != 200 {
		t.Fatal(result.Body)
	}
	if result := tgTestRequest(h, "POST", "announcements/failed", body(502)); result.Code != 200 {
		t.Fatal(result.Body)
	}
	if err := repo.MarkAnnouncementBotDelivered(ctx, out.ID); err != nil {
		t.Fatal(err)
	}
	items, err := repo.ListTGAnnouncementDelivery(ctx)
	if err != nil || len(items) != 1 || items[0].Sent != 1 || items[0].Failed != 1 || items[0].Pending != 0 {
		t.Fatalf("delivery status: %#v, %v", items, err)
	}
	if result := tgTestRequest(h, "POST", "announcements/retry", fmt.Sprintf(`{"id":%d}`, out.ID)); result.Code != 200 || !strings.Contains(result.Body.String(), `"queued":1`) {
		t.Fatal(result.Body)
	}
	if got := pendingAnnouncementRecipients(t, h); len(got) != 1 || got[0] != 502 {
		t.Fatalf("retry recipients = %v", got)
	}
}
