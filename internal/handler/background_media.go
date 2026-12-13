package handler

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const backgroundVideoMaxBytes = 50 << 20 // 50 MiB

var safeBackgroundVideoRegex = regexp.MustCompile(`^bg_[a-f0-9]+\.(mp4|webm|mov)$`)

// BackgroundMediaHandler handles admin background video uploads and public Range-capable video serving.
type BackgroundMediaHandler struct {
	dir string
}

func NewBackgroundMediaHandler(dir string) *BackgroundMediaHandler {
	if strings.TrimSpace(dir) == "" {
		dir = "backgrounds"
	}
	_ = os.MkdirAll(dir, 0755)
	return &BackgroundMediaHandler{dir: dir}
}

func (h *BackgroundMediaHandler) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			h.handleUpload(w, r)
		case http.MethodDelete:
			h.handleDelete(w, r)
		default:
			http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		}
	})
}

func (h *BackgroundMediaHandler) handleUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, backgroundVideoMaxBytes+(2<<20))
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeBackgroundJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "视频文件过大（最大 50MB）或请求无效"})
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}

	file, header, err := r.FormFile("video")
	if err != nil {
		writeBackgroundJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "请选择要上传的视频文件"})
		return
	}
	defer file.Close()

	head := make([]byte, 32)
	n, readErr := io.ReadFull(file, head)
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) && !errors.Is(readErr, io.EOF) {
		writeBackgroundJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "读取视频文件失败"})
		return
	}
	head = head[:n]

	ext, err := detectBackgroundVideoExt(header.Filename, head)
	if err != nil {
		writeBackgroundJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": err.Error()})
		return
	}

	var randBytes [12]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		writeBackgroundJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": "生成文件名失败"})
		return
	}
	filename := "bg_" + hex.EncodeToString(randBytes[:]) + ext
	targetPath := filepath.Join(h.dir, filename)

	tmpFile, err := os.CreateTemp(h.dir, "upload-*.tmp")
	if err != nil {
		writeBackgroundJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": "创建临时文件失败"})
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		_ = tmpFile.Close()
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	reader := io.MultiReader(bytes.NewReader(head), file)
	written, err := io.Copy(tmpFile, io.LimitReader(reader, backgroundVideoMaxBytes+1))
	if err != nil {
		writeBackgroundJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": "保存视频文件失败"})
		return
	}
	if written > backgroundVideoMaxBytes {
		writeBackgroundJSON(w, http.StatusBadRequest, map[string]any{"success": false, "message": "视频文件不能超过 50MB"})
		return
	}
	if err := tmpFile.Close(); err != nil {
		writeBackgroundJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": "关闭临时文件失败"})
		return
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		writeBackgroundJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "message": "写入视频文件失败"})
		return
	}
	cleanupTmp = false
	_ = os.Chmod(targetPath, 0644)

	h.cleanOldVideos(filename)
	writeBackgroundJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"url":     "/api/public/background-video/" + filename,
		"message": "背景视频已上传",
	})
}

func (h *BackgroundMediaHandler) handleDelete(w http.ResponseWriter, r *http.Request) {
	h.cleanOldVideos("")
	writeBackgroundJSON(w, http.StatusOK, map[string]any{"success": true, "message": "已清理本地背景视频"})
}

func (h *BackgroundMediaHandler) HandlePublicServe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		return
	}
	rawName := strings.TrimPrefix(r.URL.Path, "/api/public/background-video/")
	rawName = strings.TrimSpace(rawName)
	if !safeBackgroundVideoRegex.MatchString(rawName) {
		http.NotFound(w, r)
		return
	}
	cleanName := filepath.Base(rawName)
	filePath := filepath.Join(h.dir, cleanName)
	stat, err := os.Stat(filePath)
	if err != nil || stat.IsDir() {
		http.NotFound(w, r)
		return
	}

	contentType := "video/mp4"
	switch strings.ToLower(filepath.Ext(cleanName)) {
	case ".webm":
		contentType = "video/webm"
	case ".mov":
		contentType = "video/quicktime"
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; media-src 'self'")
	w.Header().Set("Cache-Control", "public, max-age=86400, stale-while-revalidate=604800")
	http.ServeFile(w, r, filePath)
}

func (h *BackgroundMediaHandler) cleanOldVideos(keep string) {
	entries, err := os.ReadDir(h.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name != keep && safeBackgroundVideoRegex.MatchString(name) {
			_ = os.Remove(filepath.Join(h.dir, name))
		}
	}
}

func detectBackgroundVideoExt(filename string, head []byte) (string, error) {
	// WebM / Matroska EBML header
	if len(head) >= 4 && head[0] == 0x1A && head[1] == 0x45 && head[2] == 0xDF && head[3] == 0xA3 {
		return ".webm", nil
	}
	// ISO Base Media File Format (MP4 / M4V / QuickTime MOV)
	if len(head) >= 8 {
		box := string(head[4:8])
		if box == "ftyp" {
			if strings.EqualFold(filepath.Ext(filename), ".mov") {
				return ".mov", nil
			}
			return ".mp4", nil
		}
		if box == "moov" || box == "wide" || box == "free" || box == "mdat" {
			return ".mov", nil
		}
	}
	return "", errors.New("仅支持 MP4、WebM 或 MOV 格式的视频文件")
}

func writeBackgroundJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
