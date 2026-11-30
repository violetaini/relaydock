package handler

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/violetaini/relaydock/internal/auth"
	"github.com/violetaini/relaydock/internal/storage"
)

func NewWebAnnouncementHandler(repo *storage.TrafficRepository) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ctx := r.Context()
		username := auth.UsernameFromContext(ctx)

		switch r.Method {
		case http.MethodGet:
			var id int64
			if raw := r.URL.Query().Get("id"); raw != "" {
				var err error
				id, err = strconv.ParseInt(raw, 10, 64)
				if err != nil || id < 1 {
					writeBadRequest(w, "请选择公告")
					return
				}
			}
			item, err := repo.UnreadWebAnnouncement(ctx, username, id)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"announcement": item})
		case http.MethodPost:
			var request struct {
				ID int64 `json:"id"`
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.ID <= 0 {
				writeBadRequest(w, "请选择公告")
				return
			}
			if err := repo.MarkWebAnnouncementRead(ctx, username, request.ID); err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"success": true})
		default:
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}
