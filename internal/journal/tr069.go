package journal

import (
	"cmp"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"nms.local/simulator/internal/cpe"
)

func (s *Store) TR069Profile(id string) (cpe.TR069Profile, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.TR069Profile{}, false, false
	}
	state, supported := s.catalog.TR069State(id, s.data.TR069[id])
	return state.Profile, supported, !supported || s.tr069Source
}

func (s *Store) TR069Observation(id string) (cpe.TR069Observation, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.TR069Observation{}, false, false
	}
	state, supported := s.catalog.TR069State(id, s.data.TR069[id])
	return state.Observation(), supported, !supported || s.tr069Source
}

// DueTR069 persists bounded reservations before returning work to the transport.
// A restarted process expires reservations instead of dispatching them again.
func (s *Store) DueTR069() ([]cpe.TR069Inform, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return nil, err
	}
	if !s.tr069Source {
		return nil, nil
	}
	now := s.tr069Clock()
	ids := slices.Collect(maps.Keys(s.data.TR069))
	slices.SortFunc(ids, func(a, b string) int {
		return cmp.Or(s.data.TR069[a].NextAt.Compare(s.data.TR069[b].NextAt), cmp.Compare(a, b))
	})
	before := make(map[string]cpe.TR069State)
	var due []cpe.TR069Inform
	for _, id := range ids {
		old := s.data.TR069[id]
		state, supported := s.catalog.TR069State(id, old)
		if !supported {
			continue
		}
		changed := state.ExpireInform(now)
		if len(due) < 4 {
			if attempt, ok := state.StartInform(id, now); ok {
				due = append(due, attempt)
				changed = true
			}
		}
		if changed {
			before[id], s.data.TR069[id] = old, state
		}
	}
	if len(before) != 0 {
		if err := s.save(); err != nil {
			if !s.pendingDirectory {
				maps.Copy(s.data.TR069, before)
			}
			return nil, err
		}
	}
	return due, nil
}

func (s *Store) FinishTR069(reply cpe.TR069Reply) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return err
	}
	id := reply.Inform.DeviceID
	old, exists := s.data.TR069[id]
	state, supported := s.catalog.TR069State(id, old)
	if !s.tr069Source || !exists || !supported || !state.FinishInform(reply, s.tr069Clock()) {
		return nil
	}
	s.data.TR069[id] = state
	if err := s.save(); err != nil {
		if !s.pendingDirectory {
			s.data.TR069[id] = old
		}
		return err
	}
	return nil
}

// EnableTR069 activates the source paired with a provisioned model ACS.
func (s *Store) EnableTR069() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tr069Source = true
}

// SetTR069Clock installs the controlled clock used by isolated live fixtures.
func (s *Store) SetTR069Clock(clock func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tr069Clock = clock
}

// UseTR069FixtureClock reads controlled time from a file in the isolated test stand.
func (s *Store) UseTR069FixtureClock(path string) error {
	last, err := readInformClock(path)
	if err != nil {
		return err
	}
	s.SetTR069Clock(func() time.Time {
		// A temporary fixture rewrite retains the last valid time.
		if now, err := readInformClock(path); err == nil {
			last = now
		}
		return last
	})
	return nil
}

func readInformClock(path string) (time.Time, error) {
	raw, err := os.ReadFile(path)
	if err == nil && len(raw) <= 64 {
		if at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw))); err == nil && !at.IsZero() {
			return at, nil
		}
	}
	return time.Time{}, errors.New("invalid TR-069 fixture clock")
}
