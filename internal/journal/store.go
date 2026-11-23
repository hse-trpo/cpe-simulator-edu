package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"nms.local/simulator/internal/cpe"
	"os"
	"path/filepath"
	"sync"
)

type recordedDispatch struct {
	RequestHash string    `json:"requestHash"`
	Reply       cpe.Reply `json:"reply"`
}

type document struct {
	State   map[string]cpe.State        `json:"state"`
	Journal map[string]recordedDispatch `json:"journal"`
}

// Store owns the actuator projection and its durable dispatch receipts.
type Store struct {
	mu               sync.Mutex
	path             string
	pendingDirectory bool
	syncDirectory    func(string) error
	data             document
}

func Open(path string) (*Store, error) {
	store := &Store{path: path, syncDirectory: syncCommandDirectory}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		store.data.State = make(map[string]cpe.State)
		store.data.Journal = make(map[string]recordedDispatch)
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &store.data); err != nil {
		return nil, err
	}
	if store.data.State == nil || store.data.Journal == nil {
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
func (s *Store) save() error {
	f, err := os.CreateTemp(filepath.Dir(s.path), ".command-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(s.data); err != nil {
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

func (s *Store) confirmDirectory() error {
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

func (s *Store) Execute(c cpe.Request) (cpe.Reply, Status) {
	raw, err := json.Marshal(c)
	if err != nil {
		return cpe.Reply{}, Conflict
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.Reply{}, Unavailable
	}
	if existing, ok := s.data.Journal[c.DispatchID]; ok {
		if existing.RequestHash != hash {
			return cpe.Reply{}, Conflict
		}
		return existing.Reply, Confirmed
	}
	if c.Scenario == "no_response" {
		return cpe.Reply{}, NoReply
	}
	old, known := s.data.State[c.DeviceID]
	next, code := cpe.Apply(c, old)
	reply := cpe.Reply{Version: cpe.Version, DispatchID: c.DispatchID, DeviceID: c.DeviceID,
		Outcome: "refused", Result: cpe.Result{Code: code}}
	if code == "applied" {
		reply.Outcome = "succeeded"
		reply.Result.State = &next
		s.data.State[c.DeviceID] = next
	}
	s.data.Journal[c.DispatchID] = recordedDispatch{RequestHash: hash, Reply: reply}
	if err := s.save(); err != nil {
		if s.pendingDirectory {
			return cpe.Reply{}, Unavailable
		}
		delete(s.data.Journal, c.DispatchID)
		if known {
			s.data.State[c.DeviceID] = old
		} else {
			delete(s.data.State, c.DeviceID)
		}
		return cpe.Reply{}, Unavailable
	}
	return reply, Confirmed
}

// Status describes the application outcome independently of the HTTP response.
type Status int

const (
	NoReply Status = iota
	Confirmed
	Conflict
	Unavailable
)

func (s *Store) Lookup(id string) (cpe.Reply, Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.Reply{}, Unavailable
	}
	entry, ok := s.data.Journal[id]
	if !ok {
		return cpe.Reply{}, NoReply
	}
	return entry.Reply, Confirmed
}
