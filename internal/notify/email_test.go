package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSendEmailResendAndSendGridAndMailgunAndWebhook(t *testing.T) {
	original := httpClient
	t.Cleanup(func() { httpClient = original })

	t.Run("resend", func(t *testing.T) {
		httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://api.resend.com/emails" {
				t.Fatalf("unexpected url: %s", req.URL.String())
			}
			if got := req.Header.Get("Authorization"); got != "Bearer re_secret_key" {
				t.Fatalf("unexpected auth header: %q", got)
			}
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["subject"] != "告警标题" {
				t.Fatalf("unexpected subject: %#v", body["subject"])
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"id":"1"}`))}, nil
		})}

		err := sendEmail(context.Background(), EmailConfig{
			Enabled:     true,
			Provider:    "resend",
			FromName:    "RelayDock",
			FromAddress: "noreply@example.com",
			To:          "admin@example.com, ops@example.com",
			APIKey:      "re_secret_key",
		}, "告警标题", "服务器离线")
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("sendgrid", func(t *testing.T) {
		httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://api.sendgrid.com/v3/mail/send" {
				t.Fatalf("unexpected url: %s", req.URL.String())
			}
			if got := req.Header.Get("Authorization"); got != "Bearer sg_secret_key" {
				t.Fatalf("unexpected auth header: %q", got)
			}
			return &http.Response{StatusCode: http.StatusAccepted, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
		})}

		err := sendEmail(context.Background(), EmailConfig{
			Enabled:     true,
			Provider:    "sendgrid",
			FromAddress: "noreply@example.com",
			To:          "admin@example.com",
			APIKey:      "sg_secret_key",
		}, "测试", "内容")
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("mailgun_eu", func(t *testing.T) {
		httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://api.eu.mailgun.net/v3/mg.example.com/messages" {
				t.Fatalf("unexpected url: %s", req.URL.String())
			}
			user, pass, ok := req.BasicAuth()
			if !ok || user != "api" || pass != "mg_secret_key" {
				t.Fatalf("unexpected basic auth: ok=%v user=%q pass=%q", ok, user, pass)
			}
			raw, _ := io.ReadAll(req.Body)
			form, _ := url.ParseQuery(string(raw))
			if form.Get("to") != "admin@example.com" || form.Get("subject") != "测试" {
				t.Fatalf("unexpected form: %#v", form)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"id":"ok"}`))}, nil
		})}

		err := sendEmail(context.Background(), EmailConfig{
			Enabled:       true,
			Provider:      "mailgun",
			FromAddress:   "noreply@mg.example.com",
			To:            "admin@example.com",
			APIKey:        "mg_secret_key",
			MailgunDomain: "mg.example.com",
			MailgunRegion: "eu",
		}, "测试", "内容")
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("webhook_redacts_secret_on_error", func(t *testing.T) {
		httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("rejected token hook_super_secret")),
			}, nil
		})}

		err := sendEmail(context.Background(), EmailConfig{
			Enabled:     true,
			Provider:    "webhook",
			FromAddress: "noreply@example.com",
			To:          "admin@example.com",
			APIKey:      "hook_super_secret",
			APIEndpoint: "https://mail.internal.local/send",
		}, "测试", "内容")
		if err == nil {
			t.Fatal("expected error")
		}
		if strings.Contains(err.Error(), "hook_super_secret") {
			t.Fatalf("secret leaked in error: %s", err.Error())
		}
	})
}

func TestEmailConfigReadyAndNotifierCheckEnabled(t *testing.T) {
	n := New(Config{
		Enabled: false,
		Email: EmailConfig{
			Enabled:      true,
			Provider:     "smtp",
			FromAddress:  "noreply@example.com",
			To:           "admin@example.com",
			SMTPHost:     "mail.example.com",
			SMTPSecurity: "tls",
		},
		NotifyServerOffline: true,
	})
	if ok, reason := n.CheckEnabled(EventServerOffline); !ok || reason != ReasonEnabled {
		t.Fatalf("expected email-only notifier to be enabled, got ok=%v reason=%q", ok, reason)
	}
}

func TestEmailHeaderSanitizationAndNotifierParallelSend(t *testing.T) {
	if got := formatFromHeader(EmailConfig{FromName: "Alert\r\nBcc: evil@example.com", FromAddress: "noreply@example.com\r\n"}); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("formatFromHeader retained CRLF: %q", got)
	}

	original := httpClient
	t.Cleanup(func() { httpClient = original })

	tgDone := make(chan struct{}, 1)
	httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.Contains(req.URL.Host, "api.telegram.org"):
			tgDone <- struct{}{}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
		default:
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
	})}

	n := New(Config{
		Enabled:             true,
		BotToken:            "123:abc",
		ChatID:              "456",
		NotifyServerOffline: true,
		Email: EmailConfig{
			Enabled:     true,
			Provider:    "webhook",
			FromAddress: "noreply@example.com",
			To:          "admin@example.com",
			APIKey:      "hook_key",
			APIEndpoint: "https://slow-mail.invalid/send",
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- n.Send(ctx, Event{Type: EventServerOffline, Title: "Offline", Message: "node1"})
	}()

	// Even when Email hangs on network I/O, Telegram must complete immediately without blocking behind Email.
	<-tgDone
	cancel()
	if err := <-errCh; err == nil {
		t.Fatal("expected email cancellation error while telegram succeeded")
	}
}
