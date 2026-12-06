package main

import (
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

// withGzip 为文本、JS/CSS 静态资源及 JSON API 响应启用透明 gzip 压缩，
// 自动跳过 WebSocket 升级、SSE 流、已压缩内容及二进制下载，并完整保留 Flusher / Hijacker / Unwrap。
func withGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requestAcceptsGzip(r) || shouldSkipGzipRequest(r) {
			next.ServeHTTP(w, r)
			return
		}

		gw := &gzipResponseWriter{
			ResponseWriter: w,
		}
		defer gw.Close()
		next.ServeHTTP(gw, r)
	})
}

func requestAcceptsGzip(r *http.Request) bool {
	if r.Method == http.MethodHead {
		return false
	}
	ae := r.Header.Get("Accept-Encoding")
	if ae == "" {
		return false
	}
	for _, part := range strings.Split(ae, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		enc := part
		quality := 1.0
		if idx := strings.IndexByte(part, ';'); idx >= 0 {
			enc = strings.TrimSpace(part[:idx])
			params := strings.TrimSpace(part[idx+1:])
			for _, p := range strings.Split(params, ";") {
				p = strings.TrimSpace(p)
				if strings.HasPrefix(strings.ToLower(p), "q=") {
					if q, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64); err == nil {
						quality = q
					}
				}
			}
		}
		if strings.EqualFold(enc, "gzip") && quality > 0 {
			return true
		}
	}
	return false
}

func shouldSkipGzipRequest(r *http.Request) bool {
	if r.Header.Get("Upgrade") != "" {
		return true
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return true
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream") {
		return true
	}
	if r.Header.Get("X-Secure-Channel") != "" {
		return true
	}
	p := r.URL.Path
	if p == "/mcp" || strings.HasPrefix(p, "/ws/") || strings.HasSuffix(p, "/ws") || strings.HasSuffix(p, "-ws") || strings.Contains(p, "/stream") {
		return true
	}
	return false
}

func isCompressibleContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	if mediaType == "text/event-stream" {
		return false
	}
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/json",
		"application/javascript",
		"application/x-javascript",
		"application/xml",
		"application/xhtml+xml",
		"application/yaml",
		"application/x-yaml",
		"image/svg+xml":
		return true
	default:
		return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
	}
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	decided     bool
	compressing bool
	wroteHeader bool
	statusCode  int
}

func (w *gzipResponseWriter) decide(status int, sample []byte) {
	if w.decided {
		return
	}
	w.decided = true
	w.statusCode = status

	h := w.Header()
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status < 200) {
		return
	}
	if h.Get("Content-Encoding") != "" {
		return
	}
	if clStr := h.Get("Content-Length"); clStr != "" {
		if cl, err := strconv.ParseInt(clStr, 10, 64); err == nil && cl >= 0 && cl < 512 {
			return
		}
	}

	ct := h.Get("Content-Type")
	if ct == "" && len(sample) > 0 {
		ct = http.DetectContentType(sample)
		h.Set("Content-Type", ct)
	}
	if !isCompressibleContentType(ct) {
		return
	}

	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	h.Add("Vary", "Accept-Encoding")

	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(w.ResponseWriter)
	w.gz = gz
	w.compressing = true
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	// 如果响应已明确带有 Content-Type，立刻决策；否则留到首次 Write 嗅探
	if w.Header().Get("Content-Type") != "" || code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200) {
		w.decide(code, nil)
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.statusCode = code
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.decided {
		status := w.statusCode
		if status == 0 {
			status = http.StatusOK
		}
		w.decide(status, b)
		if !w.wroteHeader {
			w.wroteHeader = true
			w.ResponseWriter.WriteHeader(status)
		} else {
			w.ResponseWriter.WriteHeader(status)
		}
	}
	if w.compressing && w.gz != nil {
		return w.gz.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *gzipResponseWriter) Flush() {
	if w.compressing && w.gz != nil {
		_ = w.gz.Flush()
	}
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (w *gzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, errors.New("underlying ResponseWriter does not support Hijacker")
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) Close() {
	if !w.decided && w.wroteHeader && w.statusCode != 0 {
		w.ResponseWriter.WriteHeader(w.statusCode)
	}
	if w.gz != nil {
		_ = w.gz.Close()
		w.gz.Reset(io.Discard)
		gzipWriterPool.Put(w.gz)
		w.gz = nil
	}
}
