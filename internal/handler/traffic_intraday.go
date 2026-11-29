package handler

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func (h *TrafficSummaryHandler) ServeIntraday(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("only GET is supported"))
		return
	}
	ctx := r.Context()
	username := auth.UsernameFromContext(ctx)
	if username == "" {
		writeError(w, http.StatusUnauthorized, errors.New("authentication required"))
		return
	}
	user, err := h.repo.GetUser(ctx, username)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("cannot read traffic account"))
		return
	}
	if user.Role == storage.RoleAdmin {
		username = ""
	}

	now := time.Now()
	start, err := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if err != nil || start < now.Add(-26*time.Hour).Unix() || start > now.Unix() {
		writeError(w, http.StatusBadRequest, errors.New("since must be within the past 26 hours"))
		return
	}
	recordingSince, points, err := h.repo.ListIntradayTraffic(ctx, username, time.Unix(start, 0), now.Add(time.Second))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("cannot read intraday traffic"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"recording_since": recordingSince, "as_of": now.Unix(), "points": points})
}
