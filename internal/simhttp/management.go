package simhttp

import (
	"encoding/json"
	"io"
	"net/http"
	"nms.local/simulator/internal/journal"
	"nms.local/simulator/internal/protocol"
	"strings"
	"time"
)

func manage(s *journal.Store, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		var command protocol.Request
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&command) != nil || decoder.Decode(new(any)) != io.EOF ||
			command.Version != protocol.Version || !uuidPattern.MatchString(command.DispatchID) ||
			!uuidPattern.MatchString(command.DeviceID) || !strings.HasPrefix(string(command.Payload), "{") {
			http.Error(w, "Invalid command", 400)
			return
		}
		switch command.Kind {
		case "config.ntp", "device.reboot", "firmware.install":
		default:
			http.Error(w, "Invalid kind", 400)
			return
		}
		switch command.Scenario {
		case "success", "refused", "no_response", "apply_no_response":
		default:
			http.Error(w, "Invalid scenario", 400)
			return
		}
		reply, status := s.Execute(command)
		if status == journal.NoReply || (status == journal.Confirmed && command.Scenario == "apply_no_response") {
			waitWithoutReply(r)
			return
		}
		if status != journal.Confirmed {
			code := http.StatusServiceUnavailable
			if status == journal.Conflict {
				code = http.StatusConflict
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

func lookup(s *journal.Store, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		reply, status := s.Lookup(r.PathValue("id"))
		if status == journal.Unavailable {
			http.Error(w, "Receipt durability unconfirmed", 503)
			return
		}
		if status == journal.NoReply {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

func waitWithoutReply(r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(3 * time.Second):
	}
}
