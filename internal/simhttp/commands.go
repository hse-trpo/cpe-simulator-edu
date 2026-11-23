package simhttp

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
	"regexp"
)

const commandVersion = "nms-edu-command/1"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func NewHandler(token string, store *journal.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /commands/v1", commandHandler(token))
	mux.HandleFunc("POST /commands/v2", manage(store, token))
	mux.HandleFunc("GET /commands/v2/results/{id}", lookup(store, token))
	return mux
}

func commandAuthorized(r *http.Request, token string) bool {
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) == 1
}

func commandHandler(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		var command struct {
			Version    string `json:"version"`
			DispatchID string `json:"dispatchId"`
			DeviceID   string `json:"deviceId"`
			Kind       string `json:"kind"`
			Scenario   string `json:"scenario"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&command) != nil || decoder.Decode(new(any)) != io.EOF ||
			command.Version != commandVersion || !uuidPattern.MatchString(command.DispatchID) ||
			!uuidPattern.MatchString(command.DeviceID) || command.Kind != "diagnostic.ping" {
			http.Error(w, "Invalid command", 400)
			return
		}
		// The probe is a registered lab fixture. No user-provided network
		// address is accepted and no network probe runs outside the CPE model.
		outcome, code := "refused", "device_unsupported"
		var rtt *int
		if cpe.KnownDevice(command.DeviceID) {
			switch command.Scenario {
			case "success":
				elapsed := 7
				outcome, code, rtt = "succeeded", "probe_reached", &elapsed
			case "refused":
				code = "probe_refused"
			case "no_response":
				waitWithoutReply(r)
				return
			default:
				http.Error(w, "Invalid scenario", 400)
				return
			}
		}
		result := map[string]any{"code": code}
		if rtt != nil {
			result["rttMillis"] = *rtt
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": commandVersion,
			"dispatchId": command.DispatchID, "deviceId": command.DeviceID, "outcome": outcome, "result": result})
	}
}
