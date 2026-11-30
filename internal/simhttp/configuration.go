package simhttp

import (
	"encoding/json"
	"net/http"

	"nms.local/simulator/internal/journal"
)

func readConfiguration[T any](store *journal.Store, token, version string, fetch func(string) (T, bool, bool)) http.HandlerFunc {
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
		snapshot, supported, ready := fetch(id)
		if !ready {
			http.Error(w, "Network snapshot unavailable", http.StatusServiceUnavailable)
			return
		}
		profile, _ := store.Catalog().CommandProfile(id)
		var observed *T
		if supported {
			observed = &snapshot
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(struct {
			Version   string `json:"version"`
			DeviceID  string `json:"deviceId"`
			Profile   string `json:"profile"`
			Supported bool   `json:"supported"`
			Snapshot  *T     `json:"snapshot"`
		}{version, id, profile, supported, observed})
	}
}
