package handler

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrandingAppearancePersistsAcrossHandlerReplacement(t *testing.T) {
	repo, _ := newProbePublicRepository(t)
	h := NewSystemSettingsHandler(repo, nil)
	w := httptest.NewRecorder()
	h.SetBranding(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"name":"Example","login_theme":"glass","login_title":"Welcome","login_kicker":"EXAMPLE","auto_sso":true,"font_preset":"classic-serif","tw_flag_style":"olympic"}`)))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	next := NewSystemSettingsHandler(repo, nil)
	w = httptest.NewRecorder()
	next.GetBrandingPublic(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	if v["auto_sso"] != true || v["login_theme"] != "glass" || v["font_preset"] != "classic-serif" || v["tw_flag_style"] != "olympic" {
		t.Fatal(v)
	}
	w = httptest.NewRecorder()
	next.SetBranding(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"tw_flag_style":"invalid"}`)))
	if w.Code != 400 {
		t.Fatal("invalid tw_flag_style accepted")
	}
	w = httptest.NewRecorder()
	next.SetBranding(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"login_theme":"<script>"}`)))
	if w.Code != 400 {
		t.Fatal("invalid theme accepted")
	}
}
func TestBrandingRandomBackgroundValidation(t *testing.T) {
	repo, _ := newProbePublicRepository(t)
	h := NewSystemSettingsHandler(repo, nil)
	w := httptest.NewRecorder()
	h.SetBranding(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"login_background_mode":"random","login_background_urls":["https://images.example/random","/wallpaper.jpg"]}`)))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	w = httptest.NewRecorder()
	h.GetBrandingPublic(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var b map[string]any
	json.Unmarshal(w.Body.Bytes(), &b)
	if b["login_theme"] != "glass" || b["login_background_mode"] != "random" || len(b["login_background_urls"].([]any)) != 2 {
		t.Fatal(b)
	}
	for _, body := range []string{`{"login_background_mode":"bad"}`, `{"login_background_urls":["javascript:alert(1)"]}`, `{"login_background_urls":["//untrusted.example/image"]}`} {
		w = httptest.NewRecorder()
		h.SetBranding(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatal("invalid background accepted", body)
		}
	}
}

func TestBrandingBackgroundDefaultDoesNotOverrideInstanceChoices(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored *string
		want   []string
	}{
		{name: "unconfigured", want: []string{"https://api.timelessq.com/bing/random"}},
		{name: "custom", stored: stringPtrForBackgroundTest(`["https://images.example/custom"]`), want: []string{"https://images.example/custom"}},
		{name: "cleared", stored: stringPtrForBackgroundTest(`[]`), want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, _ := newProbePublicRepository(t)
			if tc.stored != nil {
				if err := repo.SetSystemSetting(t.Context(), "branding_login_background_urls", *tc.stored); err != nil {
					t.Fatal(err)
				}
			}
			h := NewSystemSettingsHandler(repo, nil)
			w := httptest.NewRecorder()
			h.GetBrandingPublic(w, httptest.NewRequest(http.MethodGet, "/", nil))
			if w.Code != http.StatusOK {
				t.Fatal(w.Code, w.Body.String())
			}
			var got brandingSettings
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.LoginBackgroundURLs) != len(tc.want) {
				t.Fatal(got.LoginBackgroundURLs)
			}
			for i := range tc.want {
				if got.LoginBackgroundURLs[i] != tc.want[i] {
					t.Fatal(got.LoginBackgroundURLs)
				}
			}
		})
	}
}

func stringPtrForBackgroundTest(value string) *string { return &value }

func TestBrandingVideoModeAndWallpaperValidation(t *testing.T) {
	repo, _ := newProbePublicRepository(t)
	h := NewSystemSettingsHandler(repo, nil)

	w := httptest.NewRecorder()
	h.SetBranding(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"login_background_mode":"video"}`)))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	h.GetBrandingPublic(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	var got brandingSettings
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.LoginBackgroundMode != "video" {
		t.Fatalf("expected login_background_mode video, got %q", got.LoginBackgroundMode)
	}

	for _, invalid := range []string{"javascript:alert(1)", "//evil.example/bg.mp4"} {
		w = httptest.NewRecorder()
		h.SetLoginWallpaper(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"login_wallpaper":"`+invalid+`"}`)))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %q, got %d", invalid, w.Code)
		}
	}

	for _, valid := range []string{"/api/public/background-video/bg_0123456789abcdef.mp4", "https://cdn.example.com/bg.mp4"} {
		w = httptest.NewRecorder()
		h.SetLoginWallpaper(w, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"login_wallpaper":"`+valid+`"}`)))
		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 for %q, got %d %s", valid, w.Code, w.Body.String())
		}
	}
}

func TestBackgroundMediaUploadServeAndDelete(t *testing.T) {
	media := NewBackgroundMediaHandler(t.TempDir())
	adminHandler := media.AdminHandler()

	makeUploadReq := func(filename string, content []byte) *http.Request {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, err := writer.CreateFormFile("video", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/admin/system-settings/background-video", &body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		return req
	}

	// Invalid magic bytes should be rejected.
	w := httptest.NewRecorder()
	adminHandler.ServeHTTP(w, makeUploadReq("fake.mp4", []byte("not-a-real-mp4")))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid video magic, got %d %s", w.Code, w.Body.String())
	}

	// Valid MP4 header (ftyp box) should succeed.
	mp4Sample := []byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2', 0, 0, 0, 0}
	w = httptest.NewRecorder()
	adminHandler.ServeHTTP(w, makeUploadReq("bg.mp4", mp4Sample))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid mp4 upload, got %d %s", w.Code, w.Body.String())
	}
	var uploadRes struct {
		Success bool   `json:"success"`
		URL     string `json:"url"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &uploadRes); err != nil {
		t.Fatal(err)
	}
	if !uploadRes.Success || !strings.HasPrefix(uploadRes.URL, "/api/public/background-video/bg_") || !strings.HasSuffix(uploadRes.URL, ".mp4") {
		t.Fatalf("unexpected upload response: %+v", uploadRes)
	}

	// Range request should return 206 Partial Content.
	serveReq := httptest.NewRequest(http.MethodGet, uploadRes.URL, nil)
	serveReq.Header.Set("Range", "bytes=0-3")
	w = httptest.NewRecorder()
	media.HandlePublicServe(w, serveReq)
	if w.Code != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "video/mp4" {
		t.Fatalf("expected video/mp4 Content-Type, got %q", got)
	}
	if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff, got %q", got)
	}

	// Delete should remove the uploaded file.
	w = httptest.NewRecorder()
	adminHandler.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/api/admin/system-settings/background-video", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	media.HandlePublicServe(w, httptest.NewRequest(http.MethodGet, uploadRes.URL, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", w.Code)
	}
}
