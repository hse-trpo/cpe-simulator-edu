package main

import (
	"encoding/json"
	"errors"
	"fmt"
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
