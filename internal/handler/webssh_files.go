package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	posixpath "path"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
)

const (
	webSSHFileChunkSize     = 256 << 10 // 256 KiB per WS RPC frame
	webSSHFileMaxUploadSize = 100 << 20 // 100 MiB upload cap per file
	webSSHFileRPCTimeout    = 20 * time.Second
)

func (h *WebSSHHandler) authorizeFiles(w http.ResponseWriter, r *http.Request, requireSameOrigin bool) (int64, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if requireSameOrigin && !webSSHSameOrigin(r) {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return 0, false
	}
	if _, ok := h.identity(r.Context(), auth.BearerToken(r)); !ok {
		writeJSONError(w, http.StatusForbidden, "forbidden")
		return 0, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)
		return 0, false
	}
	if !h.allows(r.Context(), id) {
		writeJSONError(w, http.StatusForbidden, "WebSSH is not authorized")
		return 0, false
	}
	if h.agentState != nil && h.agentState(id) != "ready" {
		writeJSONError(w, http.StatusServiceUnavailable, "WebSSH Agent 尚未就绪")
		return 0, false
	}
	if h.filesCapable != nil && !h.filesCapable(id) {
		writeJSONError(w, http.StatusServiceUnavailable, "当前 Agent 版本暂不支持文件管理，请先升级 Agent")
		return 0, false
	}
	if h.callAgent == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "WebSSH RPC channel unavailable")
		return 0, false
	}
	return id, true
}

func writeWebSSHAgentRPCError(w http.ResponseWriter, status int, body []byte, err error) {
	var httpErr *HTTPLikeError
	if errors.As(err, &httpErr) {
		if json.Valid(httpErr.Body) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(httpErr.Status)
			_, _ = w.Write(httpErr.Body)
			return
		}
		writeJSONError(w, httpErr.Status, strings.TrimSpace(string(httpErr.Body)))
		return
	}
	if errors.Is(err, ErrWSRPCUnavailable) {
		writeJSONError(w, http.StatusServiceUnavailable, "Agent WS 通道暂不可用")
		return
	}
	if status >= 400 && len(body) > 0 && json.Valid(body) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}
	writeJSONError(w, http.StatusBadGateway, err.Error())
}

func forwardAgentJSON(w http.ResponseWriter, status int, body []byte) {
	if status <= 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// Files lists directories or executes mkdir/rename/chmod/delete on the Agent over encrypted WS RPC.
func (h *WebSSHHandler) Files(w http.ResponseWriter, r *http.Request) {
	requireSameOrigin := r.Method != http.MethodGet
	serverID, ok := h.authorizeFiles(w, r, requireSameOrigin)
	if !ok {
		return
	}

	var reqBody []byte
	if r.Method == http.MethodPost {
		var err error
		reqBody, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid file action payload")
			return
		}
		if !json.Valid(reqBody) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
	} else if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}

	status, body, err := h.callAgent(r.Context(), serverID, r.Method, "/api/child/webssh/files", r.URL.RawQuery, reqBody, webSSHFileRPCTimeout)
	if err != nil {
		writeWebSSHAgentRPCError(w, status, body, err)
		return
	}
	forwardAgentJSON(w, status, body)
}

// FilesDownload streams a remote file to the admin browser in 256 KiB WS RPC chunks.
func (h *WebSSHHandler) FilesDownload(w http.ResponseWriter, r *http.Request) {
	serverID, ok := h.authorizeFiles(w, r, false)
	if !ok {
		return
	}
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if rawPath == "" || !strings.HasPrefix(rawPath, "/") {
		writeJSONError(w, http.StatusBadRequest, "absolute file path required")
		return
	}
	cleanPath := posixpath.Clean(rawPath)
	if cleanPath == "/" {
		writeJSONError(w, http.StatusBadRequest, "cannot download root directory")
		return
	}

	var offset int64
	headersSent := false
	flusher, canFlush := w.(http.Flusher)

	for {
		query := url.Values{}
		query.Set("path", cleanPath)
		query.Set("offset", strconv.FormatInt(offset, 10))
		query.Set("limit", strconv.Itoa(webSSHFileChunkSize))

		status, body, err := h.callAgent(r.Context(), serverID, http.MethodGet, "/api/child/webssh/files/chunk", query.Encode(), nil, webSSHFileRPCTimeout)
		if err != nil {
			if !headersSent {
				writeWebSSHAgentRPCError(w, status, body, err)
			}
			return
		}

		var chunk struct {
			Success bool   `json:"success"`
			Name    string `json:"name"`
			Size    int64  `json:"size"`
			Offset  int64  `json:"offset"`
			EOF     bool   `json:"eof"`
			DataB64 string `json:"data_b64"`
		}
		if err := json.Unmarshal(body, &chunk); err != nil {
			if !headersSent {
				writeJSONError(w, http.StatusBadGateway, "invalid chunk response from agent")
			}
			return
		}
		data, err := base64.StdEncoding.DecodeString(chunk.DataB64)
		if err != nil {
			if !headersSent {
				writeJSONError(w, http.StatusBadGateway, "invalid base64 chunk from agent")
			}
			return
		}

		if !headersSent {
			filename := sanitizeWebSSHDownloadName(chunk.Name, posixpath.Base(cleanPath))
			disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
			if disposition == "" {
				disposition = `attachment; filename="download.bin"`
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", disposition)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if chunk.Size >= 0 {
				w.Header().Set("Content-Length", strconv.FormatInt(chunk.Size, 10))
			}
			w.WriteHeader(http.StatusOK)
			headersSent = true
		}

		if len(data) > 0 {
			if _, writeErr := w.Write(data); writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
			offset += int64(len(data))
		}

		if chunk.EOF || len(data) == 0 {
			return
		}
	}
}

// FilesUpload streams a multipart uploaded file to the Agent in 256 KiB WS RPC chunks.
func (h *WebSSHHandler) FilesUpload(w http.ResponseWriter, r *http.Request) {
	serverID, ok := h.authorizeFiles(w, r, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, webSSHFileMaxUploadSize+(1<<20))

	reader, err := r.MultipartReader()
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "multipart/form-data required")
		return
	}

	targetDir := strings.TrimSpace(r.URL.Query().Get("dir"))
	var uploadedPath string
	var uploadedName string
	var totalBytes int64
	handledFile := false

	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "上传文件超过 100 MiB 限制")
				return
			}
			writeJSONError(w, http.StatusBadRequest, "read upload stream: "+err.Error())
			return
		}

		formName := part.FormName()
		if formName == "dir" && part.FileName() == "" {
			dirBytes, readErr := io.ReadAll(io.LimitReader(part, 4096))
			_ = part.Close()
			if readErr != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid target directory field")
				return
			}
			if strings.TrimSpace(targetDir) == "" {
				targetDir = strings.TrimSpace(string(dirBytes))
			}
			continue
		}

		if formName != "file" || part.FileName() == "" {
			_ = part.Close()
			continue
		}

		if targetDir == "" || !strings.HasPrefix(targetDir, "/") {
			_ = part.Close()
			writeJSONError(w, http.StatusBadRequest, "absolute target directory (?dir=...) required")
			return
		}
		cleanDir := posixpath.Clean(targetDir)
		safeName, nameErr := sanitizeWebSSHUploadFilename(part.FileName())
		if nameErr != nil {
			_ = part.Close()
			writeJSONError(w, http.StatusBadRequest, nameErr.Error())
			return
		}

		uploadedName = safeName
		uploadedPath = posixpath.Join(cleanDir, safeName)
		written, status, body, sendErr := h.streamPartToAgentChunks(r.Context(), serverID, uploadedPath, part)
		_ = part.Close()
		if sendErr != nil {
			writeWebSSHAgentRPCError(w, status, body, sendErr)
			return
		}
		totalBytes = written
		handledFile = true
		break
	}

	if !handledFile {
		writeJSONError(w, http.StatusBadRequest, "missing upload file field")
		return
	}

	respondJSON(w, http.StatusCreated, map[string]any{
		"success": true,
		"path":    uploadedPath,
		"name":    uploadedName,
		"size":    totalBytes,
	})
}

func (h *WebSSHHandler) streamPartToAgentChunks(
	ctx context.Context,
	serverID int64,
	targetPath string,
	src io.Reader,
) (int64, int, []byte, error) {
	buf := make([]byte, webSSHFileChunkSize)
	var offset int64
	chunkIndex := 0

	for {
		n, readErr := io.ReadFull(src, buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			var maxBytesErr *http.MaxBytesError
			if errors.As(readErr, &maxBytesErr) {
				return offset, http.StatusRequestEntityTooLarge, nil, &HTTPLikeError{
					Status: http.StatusRequestEntityTooLarge,
					Body:   []byte(`{"error":"上传文件超过 100 MiB 限制"}`),
				}
			}
			return offset, http.StatusBadRequest, nil, readErr
		}
		if offset+int64(n) > webSSHFileMaxUploadSize {
			return offset, http.StatusRequestEntityTooLarge, nil, &HTTPLikeError{
				Status: http.StatusRequestEntityTooLarge,
				Body:   []byte(`{"error":"上传文件超过 100 MiB 限制"}`),
			}
		}

		if n > 0 || chunkIndex == 0 {
			payload, err := json.Marshal(map[string]any{
				"path":     targetPath,
				"offset":   offset,
				"truncate": chunkIndex == 0,
				"data_b64": base64.StdEncoding.EncodeToString(buf[:n]),
			})
			if err != nil {
				return offset, http.StatusInternalServerError, nil, err
			}
			status, body, callErr := h.callAgent(ctx, serverID, http.MethodPost, "/api/child/webssh/files/chunk", "", payload, webSSHFileRPCTimeout)
			if callErr != nil {
				return offset, status, body, callErr
			}
			offset += int64(n)
			chunkIndex++
		}

		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			return offset, http.StatusOK, nil, nil
		}
	}
}

func sanitizeWebSSHUploadFilename(raw string) (string, error) {
	normalized := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	base := posixpath.Base(normalized)
	if base == "" || base == "." || base == ".." || base == "/" || strings.ContainsRune(base, '\x00') {
		return "", fmt.Errorf("invalid upload filename")
	}
	return base, nil
}

func sanitizeWebSSHDownloadName(primary, fallback string) string {
	for _, candidate := range []string{primary, fallback} {
		name := strings.ReplaceAll(strings.TrimSpace(candidate), "\\", "/")
		name = posixpath.Base(name)
		if name != "" && name != "." && name != ".." && name != "/" && !strings.ContainsAny(name, "\r\n\x00") {
			return name
		}
	}
	return "download.bin"
}
