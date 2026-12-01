package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

func (s *Store) readVPN(id string) (cpe.VPNSnapshot, []cpe.VPNClosure, bool, bool) {
	if !s.mu.TryLock() {
		return cpe.VPNSnapshot{}, nil, false, false
	}
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.VPNSnapshot{}, nil, false, false
	}
	state := s.data.VPN[id]
	snapshot, supported := s.catalog.VPNConfiguration(id, state, time.Now().UTC())
	// History entries belong to this immutable committed value. ApplyVPN copies them before edits.
	return snapshot, state.History, supported, true
}

// VPN reads the confirmed configuration independent of the simulated link.
func (s *Store) VPN(id string) (cpe.VPNSnapshot, bool, bool) {
	state, _, supported, ready := s.readVPN(id)
	return state, supported, ready
}

// VPNObservation derives status, counters and history from one committed revision.
func (s *Store) VPNObservation(id string) (cpe.VPNObservation, bool, bool) {
	state, history, supported, ready := s.readVPN(id)
	if !supported {
		return cpe.VPNObservation{}, false, ready
	}
	return cpe.ObserveVPN(state, history), true, ready
}
