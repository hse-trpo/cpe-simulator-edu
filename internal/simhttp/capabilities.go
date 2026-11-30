package simhttp

import (
	"encoding/json"
	"net/http"

	"nms.local/simulator/internal/cpe"
)

const capabilitiesVersion = "nms-edu-capabilities/1"

func readCapabilities(token string, catalog cpe.Catalog) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		if !uuidPattern.MatchString(id) {
			http.Error(w, "Invalid device ID", http.StatusBadRequest)
			return
		}
		profile, kinds := catalog.CommandProfile(id)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(struct {
			Version  string   `json:"version"`
			DeviceID string   `json:"deviceId"`
			Profile  string   `json:"profile"`
			Commands []string `json:"commands"`
		}{Version: capabilitiesVersion, DeviceID: id, Profile: profile, Commands: kinds})
	}
}
