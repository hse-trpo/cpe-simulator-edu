package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// NAT reads the confirmed NAT and Firewall revisions under the journal lock.
func (s *Store) NAT(id string) (snapshot cpe.NATSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.NATSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.NAT(id, s.data.NAT[id], s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}

// NATObservation uses the same durable state and clock for both rule tables.
func (s *Store) NATObservation(id string) (snapshot cpe.NATObservation, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.NATObservation{}, false, false
	}
	snapshot, supported = s.catalog.NATObservation(id, s.data.NAT[id], s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}
