package handler

import (
	"errors"
	"net/http"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func NewUserManagementDeliveryHandler(repo *storage.TrafficRepository) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		ctx, username := r.Context(), r.PathValue("username")
		user, err := repo.GetUser(ctx, username)
		if err != nil || user.Role != storage.RoleUser || storage.IsReservedUsername(username) {
			writeError(w, 404, errors.New("普通用户不存在"))
			return
		}
		if !user.IsActive {
			writeError(w, 403, errors.New("账号已停用"))
			return
		}
		type item struct {
			ID       int64    `json:"id"`
			Name     string   `json:"name"`
			Type     string   `json:"type"`
			Filename string   `json:"filename"`
			Clients  []string `json:"available_clients,omitempty"`
		}
		items := []item{}
		files, err := repo.ListSubscribeFiles(ctx)
		if err != nil {
			writeError(w, 500, err)
			return
		}
		access := &SubscriptionHandler{repo: repo}
		for _, file := range files {
			if err := access.authorizeSubscriptionAccess(ctx, username, file, true); err != nil {
				if errors.Is(err, errSubscriptionAccessForbidden) {
					continue
				}
				writeError(w, 500, err)
				return
			}
			row := item{ID: file.ID, Name: file.Name, Type: file.Type, Filename: file.Filename}
			if file.Generation != nil {
				seen := map[string]bool{}
				for _, output := range file.Generation.Outputs {
					if output.Client != "" && !seen[output.Client] {
						row.Clients = append(row.Clients, output.Client)
						seen[output.Client] = true
					}
				}
			}
			items = append(items, row)
		}
		if packageAssignmentActive(user, time.Now()) {
			pkg, err := repo.GetPackage(ctx, user.PackageID)
			if err != nil {
				writeError(w, 500, err)
				return
			}
			items = append([]item{{ID: -1, Name: pkg.Name, Type: "package", Filename: "__package__"}}, items...)
		}
		token := ""
		if len(items) > 0 {
			token, err = repo.GetOrCreateUserToken(ctx, username)
			if err != nil {
				writeError(w, 500, err)
				return
			}
		}
		writeJSON(w, 200, map[string]any{"subscriptions": items, "token": token})
	})
}
