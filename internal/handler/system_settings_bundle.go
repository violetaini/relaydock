package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
)

// SettingsBundleEntry 描述系统设置聚合接口中的一个子项。
// 通过复用现有子 handler（共享外层已鉴权的 r.Context），保证聚合响应与单接口字段 100% 一致且零重复鉴权。
type SettingsBundleEntry struct {
	Key     string
	Path    string
	Handler http.Handler
}

// SystemSettingsBundleHandler 聚合系统设置页所需的全部只读配置，将 28 次串/并发 HTTP 请求压缩为 1 次。
type SystemSettingsBundleHandler struct {
	entries []SettingsBundleEntry
}

func NewSystemSettingsBundleHandler(entries []SettingsBundleEntry) *SystemSettingsBundleHandler {
	copied := make([]SettingsBundleEntry, len(entries))
	copy(copied, entries)
	return &SystemSettingsBundleHandler{entries: copied}
}

func (h *SystemSettingsBundleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "方法不允许", http.StatusMethodNotAllowed)
		return
	}

	data := make(map[string]json.RawMessage, len(h.entries))
	errKeys := make(map[string]string)

	for _, entry := range h.entries {
		if entry.Handler == nil || entry.Key == "" {
			continue
		}
		subReq := r.Clone(r.Context())
		subReq.Method = http.MethodGet
		subReq.Body = http.NoBody
		subReq.ContentLength = 0
		subReq.URL = &url.URL{Path: entry.Path}
		subReq.RequestURI = entry.Path

		rec := httptest.NewRecorder()
		entry.Handler.ServeHTTP(rec, subReq)

		body := bytes.TrimSpace(rec.Body.Bytes())
		if rec.Code >= http.StatusOK && rec.Code < http.StatusMultipleChoices && json.Valid(body) {
			raw := make([]byte, len(body))
			copy(raw, body)
			data[entry.Key] = json.RawMessage(raw)
		} else {
			errKeys[entry.Key] = http.StatusText(rec.Code)
		}
	}

	resp := map[string]any{
		"success": true,
		"data":    data,
	}
	if len(errKeys) > 0 {
		resp["errors"] = errKeys
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
