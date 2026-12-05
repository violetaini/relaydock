package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestWebSSHFilesHandlerSecurityAndChunkTransfers(t *testing.T) {
	h := newWebSSHHandler()
	h.identity = func(_ context.Context, token string) (storage.User, bool) {
		return storage.User{Username: "founder", Role: storage.RoleAdmin, IsActive: true}, token == "founder-tok"
	}
	h.enabled = func(_ context.Context, id int64) (bool, bool, error) {
		return true, id == 7, nil
	}
	h.agentState = func(id int64) string {
		if id == 7 {
			return "ready"
		}
		return "offline"
	}
	h.filesCapable = func(id int64) bool { return id == 7 }

	// In-memory remote filesystem backing simulated WS RPC calls.
	remoteFiles := map[string][]byte{
		"/etc/relaydock/big.bin": append(bytes.Repeat([]byte("A"), webSSHFileChunkSize), []byte("tail-bytes")...),
	}

	h.callAgent = func(_ context.Context, serverID int64, method, path, query string, body []byte, _ time.Duration) (int, []byte, error) {
		if serverID != 7 {
			return http.StatusServiceUnavailable, nil, ErrWSRPCUnavailable
		}
		values, _ := url.ParseQuery(query)
		switch {
		case path == "/api/child/webssh/files" && method == http.MethodGet:
			resp, _ := json.Marshal(map[string]any{
				"success": true,
				"path":    "/etc/relaydock",
				"parent":  "/etc",
				"entries": []map[string]any{
					{"name": "big.bin", "path": "/etc/relaydock/big.bin", "is_dir": false, "size": len(remoteFiles["/etc/relaydock/big.bin"]), "mode": "-rw-r--r--", "mod_time": "2026-12-04 00:00:00"},
				},
			})
			return http.StatusOK, resp, nil

		case path == "/api/child/webssh/files/chunk" && method == http.MethodGet:
			filePath := values.Get("path")
			data, ok := remoteFiles[filePath]
			if !ok {
				return http.StatusNotFound, []byte(`{"error":"file not found"}`), &HTTPLikeError{Status: http.StatusNotFound, Body: []byte(`{"error":"file not found"}`)}
			}
			offset, _ := strconv.Atoi(values.Get("offset"))
			limit, _ := strconv.Atoi(values.Get("limit"))
			if limit <= 0 || limit > webSSHFileChunkSize {
				limit = webSSHFileChunkSize
			}
			end := offset + limit
			if end > len(data) {
				end = len(data)
			}
			chunk := data[offset:end]
			resp, _ := json.Marshal(map[string]any{
				"success":  true,
				"name":     "big.bin",
				"size":     len(data),
				"offset":   offset,
				"eof":      end >= len(data),
				"data_b64": base64.StdEncoding.EncodeToString(chunk),
			})
			return http.StatusOK, resp, nil

		case path == "/api/child/webssh/files/chunk" && method == http.MethodPost:
			var req struct {
				Path     string `json:"path"`
				Offset   int    `json:"offset"`
				Truncate bool   `json:"truncate"`
				DataB64  string `json:"data_b64"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				t.Fatalf("bad chunk upload JSON: %v", err)
			}
			decoded, err := base64.StdEncoding.DecodeString(req.DataB64)
			if err != nil {
				t.Fatal(err)
			}
			if req.Offset == 0 && req.Truncate {
				remoteFiles[req.Path] = append([]byte(nil), decoded...)
			} else {
				existing := remoteFiles[req.Path]
				if len(existing) < req.Offset+len(decoded) {
					grown := make([]byte, req.Offset+len(decoded))
					copy(grown, existing)
					existing = grown
				}
				copy(existing[req.Offset:], decoded)
				remoteFiles[req.Path] = existing
			}
			resp, _ := json.Marshal(map[string]any{"success": true, "written": len(decoded)})
			return http.StatusOK, resp, nil
		}
		return http.StatusNotFound, []byte(`{"error":"unknown"}`), nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/plugins/webssh/{id}/files", h.Files)
	mux.HandleFunc("POST /api/admin/plugins/webssh/{id}/files", h.Files)
	mux.HandleFunc("DELETE /api/admin/plugins/webssh/{id}/files", h.Files)
	mux.HandleFunc("GET /api/admin/plugins/webssh/{id}/files/download", h.FilesDownload)
	mux.HandleFunc("POST /api/admin/plugins/webssh/{id}/files/upload", h.FilesUpload)

	// 1. Non-founder, empty/anonymous & bad-origin checks
	for _, tok := range []string{"other", "", "service-tok"} {
		req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/admin/plugins/webssh/7/files", nil)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for token %q, got %d", tok, rec.Code)
		}
		dlReq := httptest.NewRequest(http.MethodGet, "https://panel.example/api/admin/plugins/webssh/7/files/download?path=/etc/relaydock/big.bin", nil)
		if tok != "" {
			dlReq.Header.Set("Authorization", "Bearer "+tok)
		}
		dlRec := httptest.NewRecorder()
		mux.ServeHTTP(dlRec, dlReq)
		if dlRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for download token %q, got %d", tok, dlRec.Code)
		}
	}

	// 2. Directory listing succeeds for founder
	req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/admin/plugins/webssh/7/files?path=/etc/relaydock", nil)
	req.Header.Set("Authorization", "Bearer founder-tok")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"big.bin"`) {
		t.Fatalf("list dir failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Multi-chunk download reassembles cleanly
	req = httptest.NewRequest(http.MethodGet, "https://panel.example/api/admin/plugins/webssh/7/files/download?path=/etc/relaydock/big.bin", nil)
	req.Header.Set("Authorization", "Bearer founder-tok")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("download status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !bytes.Equal(rec.Body.Bytes(), remoteFiles["/etc/relaydock/big.bin"]) {
		t.Fatalf("downloaded bytes mismatch: got %d want %d", rec.Body.Len(), len(remoteFiles["/etc/relaydock/big.bin"]))
	}

	// 4. Multi-chunk multipart upload streams safely & strips traversal
	uploadData := append(bytes.Repeat([]byte("Z"), webSSHFileChunkSize+17), []byte("end")...)
	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	_ = mw.WriteField("dir", "/etc/relaydock")
	fw, err := mw.CreateFormFile("file", `../../evil\payload.bin`)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(uploadData)
	_ = mw.Close()

	// Must enforce same-origin on upload
	badOriginReq := httptest.NewRequest(http.MethodPost, "https://panel.example/api/admin/plugins/webssh/7/files/upload", bytes.NewReader(bodyBuf.Bytes()))
	badOriginReq.Header.Set("Authorization", "Bearer founder-tok")
	badOriginReq.Header.Set("Origin", "https://evil.example")
	badOriginReq.Header.Set("Content-Type", mw.FormDataContentType())
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badOriginReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin upload, got %d", badRec.Code)
	}

	upReq := httptest.NewRequest(http.MethodPost, "https://panel.example/api/admin/plugins/webssh/7/files/upload", &bodyBuf)
	upReq.Header.Set("Authorization", "Bearer founder-tok")
	upReq.Header.Set("Origin", "https://panel.example")
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upRec := httptest.NewRecorder()
	mux.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", upRec.Code, upRec.Body.String())
	}
	if !bytes.Equal(remoteFiles["/etc/relaydock/payload.bin"], uploadData) {
		t.Fatalf("uploaded content mismatch: got %d bytes, want %d bytes", len(remoteFiles["/etc/relaydock/payload.bin"]), len(uploadData))
	}
}
