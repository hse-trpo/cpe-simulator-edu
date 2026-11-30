package simhttp

import (
	"encoding/json"
	"net/http"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
)

func readInterfaces(store *journal.Store, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		if !uuidPattern.MatchString(id) || r.URL.RawQuery != "" {
			http.Error(w, "Invalid device selector", http.StatusBadRequest)
			return
		}
		interfaces, ready := store.Interfaces(id)
		if !ready {
			http.Error(w, "Interfaces unavailable", http.StatusServiceUnavailable)
			return
		}
		profile, _ := store.Catalog().CommandProfile(id)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(struct {
			Version    string          `json:"version"`
			DeviceID   string          `json:"deviceId"`
			Profile    string          `json:"profile"`
			Supported  bool            `json:"supported"`
			Interfaces []cpe.Interface `json:"interfaces"`
		}{"nms-device-interfaces/1", id, profile, len(interfaces) != 0, interfaces})
	}
}
