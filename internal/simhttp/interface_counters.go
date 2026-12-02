package simhttp

import (
	"encoding/json"
	"net/http"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
)

func readInterfaceCounters(store *journal.Store, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		if !uuidPattern.MatchString(id) || r.URL.RawQuery != "" {
			http.Error(w, "Invalid device selector", http.StatusBadRequest)
			return
		}
		snapshot, ready := store.InterfaceCounters(id)
		if !ready {
			http.Error(w, "Interface counters unavailable", http.StatusServiceUnavailable)
			return
		}
		profile, _ := store.Catalog().CommandProfile(id)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Version   string                        `json:"version"`
			DeviceID  string                        `json:"deviceId"`
			Profile   string                        `json:"profile"`
			Supported bool                          `json:"supported"`
			Snapshot  *cpe.InterfaceCounterSnapshot `json:"snapshot"`
		}{"nms-device-interface-counters/1", id, profile, snapshot != nil, snapshot})
	}
}
