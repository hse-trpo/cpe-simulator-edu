package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const managementVersion = "nms-edu-command/2"

type ntpConfig struct {
	Enabled bool     `json:"enabled"`
	Servers []string `json:"servers"`
}

type physicalState struct {
	StateRevision   int64      `json:"stateRevision"`
	NTPRevision     int64      `json:"ntpRevision"`
	NTP             *ntpConfig `json:"ntp"`
	FirmwareVersion string     `json:"firmwareVersion"`
	FirmwareSHA256  string     `json:"firmwareSha256"`
	RebootCount     int64      `json:"rebootCount"`
}

type managementRequest struct {
	Version    string          `json:"version"`
	DispatchID string          `json:"dispatchId"`
	DeviceID   string          `json:"deviceId"`
	Kind       string          `json:"kind"`
	Scenario   string          `json:"scenario"`
	Payload    json.RawMessage `json:"payload"`
}

type managementResult struct {
	Code  string         `json:"code"`
	State *physicalState `json:"state,omitempty"`
}

type managementReply struct {
	Version    string           `json:"version"`
	DispatchID string           `json:"dispatchId"`
	DeviceID   string           `json:"deviceId"`
	Outcome    string           `json:"outcome"`
	Result     managementResult `json:"result"`
}

type recordedDispatch struct {
	RequestHash string          `json:"requestHash"`
	Reply       managementReply `json:"reply"`
}

type commandStore struct {
	mu      sync.Mutex
	path    string
	State   map[string]physicalState    `json:"state"`
	Journal map[string]recordedDispatch `json:"journal"`
}

func openCommandStore(path string) (*commandStore, error) {
	store := &commandStore{path: path, State: map[string]physicalState{}, Journal: map[string]recordedDispatch{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, store); err != nil {
		return nil, err
	}
	if store.State == nil || store.Journal == nil {
		return nil, errors.New("invalid simulator state")
	}
	return store, nil
}

func (s *commandStore) save() error {
	f, err := os.CreateTemp(filepath.Dir(s.path), ".command-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(s); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	// The rename commits the complete state and receipt together. If the
	// directory fsync fails, keep the in-memory state and report uncertainty.
	dir, err := os.Open(filepath.Dir(s.path))
	if err == nil {
		defer dir.Close()
		_ = dir.Sync()
	}
	return nil
}

func knownDevice(id string) bool {
	return id == "10000000-0000-4000-8000-000000000001" ||
		id == "10000000-0000-4000-8000-000000000002"
}

func applyCommand(c managementRequest, state physicalState) (physicalState, string) {
	if !knownDevice(c.DeviceID) {
		return state, "device_unsupported"
	}
	if c.Scenario == "refused" {
		return state, "actuator_refused"
	}
	switch c.Kind {
	case "config.ntp":
		var payload struct {
			Revision int64      `json:"revision"`
			NTP      *ntpConfig `json:"ntp"`
		}
		if json.Unmarshal(c.Payload, &payload) != nil || payload.NTP == nil ||
			payload.Revision <= state.NTPRevision || len(payload.NTP.Servers) > 3 ||
			(payload.NTP.Enabled && len(payload.NTP.Servers) == 0) {
			return state, "obsolete_configuration"
		}
		state.NTPRevision = payload.Revision
		state.NTP = payload.NTP
	case "firmware.install":
		var payload struct {
			Version string `json:"version"`
			SHA256  string `json:"sha256"`
			Data    string `json:"data"`
		}
		if json.Unmarshal(c.Payload, &payload) != nil || payload.Version == "" {
			return state, "invalid_firmware"
		}
		data, err := base64.StdEncoding.DecodeString(payload.Data)
		digest := sha256.Sum256(data)
		if err != nil || len(data) == 0 || len(data) > 2048 || payload.SHA256 != hex.EncodeToString(digest[:]) {
			return state, "invalid_firmware"
		}
		state.FirmwareVersion, state.FirmwareSHA256 = payload.Version, payload.SHA256
	case "device.reboot":
		state.RebootCount++
	default:
		return state, "actuator_refused"
	}
	state.StateRevision++
	return state, "applied"
}

func (s *commandStore) execute(c managementRequest) (managementReply, int) {
	raw, err := json.Marshal(c)
	if err != nil {
		return managementReply{}, 400
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.Journal[c.DispatchID]; ok {
		if existing.RequestHash != hash {
			return managementReply{}, 409
		}
		return existing.Reply, 200
	}
	if c.Scenario == "no_response" {
		return managementReply{}, 0
	}
	old, known := s.State[c.DeviceID]
	next, code := applyCommand(c, old)
	reply := managementReply{Version: managementVersion, DispatchID: c.DispatchID, DeviceID: c.DeviceID,
		Outcome: "refused", Result: managementResult{Code: code}}
	if code == "applied" {
		reply.Outcome = "succeeded"
		reply.Result.State = &next
		s.State[c.DeviceID] = next
	}
	s.Journal[c.DispatchID] = recordedDispatch{RequestHash: hash, Reply: reply}
	if err := s.save(); err != nil {
		delete(s.Journal, c.DispatchID)
		if known {
			s.State[c.DeviceID] = old
		} else {
			delete(s.State, c.DeviceID)
		}
		return managementReply{}, 503
	}
	return reply, 200
}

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
		entry, ok := s.Journal[r.PathValue("id")]
		s.mu.Unlock()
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
