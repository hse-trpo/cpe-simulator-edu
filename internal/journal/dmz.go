package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// DMZ reads confirmed nodes and the associated Firewall revision together.
func (s *Store) DMZ(id string) (snapshot cpe.DMZSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.DMZSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.DMZ(id, s.data.DMZ[id], s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}

// DMZObservation evaluates one detached pair of durable rule revisions.
func (s *Store) DMZObservation(id string) (snapshot cpe.DMZObservation, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.DMZObservation{}, false, false
	}
	snapshot, supported = s.catalog.DMZObservation(id, s.data.DMZ[id], s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}
