package main

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"
)

const commandVersion = "nms-edu-command/1"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func serveCommands() error {
	token := os.Getenv("NMS_COMMAND_TOKEN")
	if len(token) != 64 {
		return errCommandToken
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /commands/v1", commandHandler(token))
	store, err := openCommandStore("/var/lib/simulator/commands.json")
	if err != nil {
		return err
	}
	mux.HandleFunc("POST /commands/v2", store.manage(token))
	mux.HandleFunc("GET /commands/v2/results/{id}", store.lookup(token))
	server := http.Server{Addr: ":8081", Handler: mux, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: 15 * time.Second}
	return server.ListenAndServe()
}

type tokenError struct{}

func (tokenError) Error() string { return "missing command service credential" }

var errCommandToken error = tokenError{}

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
		if knownDevice(command.DeviceID) {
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
