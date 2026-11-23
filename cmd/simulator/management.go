package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

func (s *commandStore) manage(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		var command managementRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&command) != nil || decoder.Decode(new(any)) != io.EOF ||
			command.Version != managementVersion || !uuidPattern.MatchString(command.DispatchID) ||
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
		reply, status := s.execute(command)
		if status == 0 || (status == 200 && command.Scenario == "apply_no_response") {
			waitWithoutReply(r)
			return
		}
		if status != 200 {
			http.Error(w, http.StatusText(status), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	}
}

func (s *commandStore) lookup(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !commandAuthorized(r, token) {
			http.Error(w, "Unauthorized", 401)
			return
		}
		s.mu.Lock()
		err := s.confirmDirectory()
		entry, ok := s.Journal[r.PathValue("id")]
		s.mu.Unlock()
		if err != nil {
			http.Error(w, "Receipt durability unconfirmed", http.StatusServiceUnavailable)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(entry.Reply)
	}
}

func waitWithoutReply(r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(3 * time.Second):
	}
}
