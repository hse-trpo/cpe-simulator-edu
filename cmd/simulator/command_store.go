package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

type recordedDispatch struct {
	RequestHash string          `json:"requestHash"`
	Reply       managementReply `json:"reply"`
}

// The mutex covers both simulated actuator state and its receipts.
type commandStore struct {
	mu               sync.Mutex
	path             string
	pendingDirectory bool
	syncDirectory    func(string) error
	State            map[string]physicalState    `json:"state"`
	Journal          map[string]recordedDispatch `json:"journal"`
}

func openCommandStore(path string) (*commandStore, error) {
	store := &commandStore{path: path, syncDirectory: syncCommandDirectory}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		store.State = make(map[string]physicalState)
		store.Journal = make(map[string]recordedDispatch)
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
	// A previous process may have exited after rename and before directory sync.
	store.pendingDirectory = true
	if err = store.confirmDirectory(); err != nil {
		return nil, fmt.Errorf("confirm simulator state: %w", err)
	}
	return store, nil
}

// The caller holds mu. An error before rename permits rollback in memory.
// After rename, retain the matching state and withhold receipts until sync succeeds.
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
	s.pendingDirectory = true
	return s.confirmDirectory()
}

func (s *commandStore) confirmDirectory() error {
	if !s.pendingDirectory {
		return nil
	}
	if err := s.syncDirectory(filepath.Dir(s.path)); err != nil {
		return err
	}
	s.pendingDirectory = false
	return nil
}

func syncCommandDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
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
	if err := s.confirmDirectory(); err != nil {
		return managementReply{}, http.StatusServiceUnavailable
	}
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
		if s.pendingDirectory {
			return managementReply{}, http.StatusServiceUnavailable
		}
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
