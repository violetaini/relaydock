package bot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	telegram "github.com/go-telegram/bot"
	"github.com/violetaini/relaydock/internal/tgbot/mmwxclient"
)

func TestAnnouncementWorkerCapturesAndDeletesTelegramMessage(t *testing.T) {
	sentAt := time.Now().Unix()
	var deleteCalls int
	telegramAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/sendMessage"):
			fmt.Fprintf(w, `{"ok":true,"result":{"message_id":29,"date":%d,"chat":{"id":1001,"type":"private"}}}`, sentAt)
		case strings.HasSuffix(r.URL.Path, "/deleteMessage"):
			deleteCalls++
			if err := r.ParseMultipartForm(4096); err != nil || r.FormValue("chat_id") != "1001" || r.FormValue("message_id") != "29" {
				t.Errorf("invalid delete payload: %v, %v", r.Form, err)
			}
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"Bad Request: message to delete not found"}`)
		default:
			t.Errorf("unexpected Telegram method %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer telegramAPI.Close()
	tg, err := telegram.New("7:test", telegram.WithSkipGetMe(), telegram.WithServerURL(telegramAPI.URL))
	if err != nil {
		t.Fatal(err)
	}
	var receipt mmwxclient.AnnouncementMessage
	var marked, recalled bool
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin/tgbot/announcements/pending":
			fmt.Fprint(w, `{"announcements":[{"id":11,"body":"A test","recipients":[1001]}]}`)
		case "/api/admin/tgbot/announcements/sendable":
			fmt.Fprint(w, `{"sendable":true}`)
		case "/api/admin/tgbot/announcements/delivered":
			var body struct {
				Message *mmwxclient.AnnouncementMessage `json:"message"`
				TGID    int64                           `json:"telegram_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if body.Message != nil {
				receipt = *body.Message
			}
			marked = marked || body.TGID == 1001
		case "/api/admin/tgbot/announcements/recall/pending":
			if r.URL.Query().Get("bot_id") != "7" {
				t.Errorf("unexpected bot scope: %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []mmwxclient.AnnouncementMessage{receipt}})
		case "/api/admin/tgbot/announcements/recall/result":
			var body struct {
				mmwxclient.AnnouncementMessage
				Deleted bool `json:"deleted"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AnnouncementMessage != receipt {
				t.Errorf("unexpected recall result %+v, %v", body, err)
			}
			recalled = body.Deleted
		default:
			t.Errorf("unexpected backend call %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	service := &Service{client: mmwxclient.NewInProcess(backend, "test-service", 2)}
	service.broadcastPendingAnnouncements(context.Background(), tg)
	expected := mmwxclient.AnnouncementMessage{AnnouncementID: 11, BotID: 7, ChatID: 1001, MessageID: 29, SentAt: sentAt}
	if receipt != expected || !marked {
		t.Fatalf("Telegram receipt = %+v, marked = %t", receipt, marked)
	}
	service.recallAnnouncementMessages(context.Background(), tg)
	if deleteCalls != 1 || !recalled {
		t.Fatalf("Telegram delete calls = %d, recalled = %t", deleteCalls, recalled)
	}
}
