package simhttp

import (
	"encoding/json"
	"net/http"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
)

func readLogs(store *journal.Store, token string) http.HandlerFunc {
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
		profile, _ := cpe.CommandProfile(id)
		entries := []journal.LogEntry{}
		supported := profile != ""
		if supported {
			var available bool
			entries, available = store.RecentLogs(id)
			if !available {
				http.Error(w, "Device log unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(struct {
			Version   string             `json:"version"`
			DeviceID  string             `json:"deviceId"`
			Supported bool               `json:"supported"`
			Entries   []journal.LogEntry `json:"entries"`
		}{"nms-edu-device-log/1", id, supported, entries})
	}
}
