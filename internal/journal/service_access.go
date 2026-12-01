package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// ServiceAccess reads service policies and the related Firewall revision together.
func (s *Store) ServiceAccess(id string) (snapshot cpe.ServiceAccessSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.ServiceAccessSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.ServiceAccess(id, s.data.ServiceAccess[id], s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}

// ServiceAccessObservation evaluates the declared attempts under one journal lock.
func (s *Store) ServiceAccessObservation(id string) (snapshot cpe.ServiceAccessObservation, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.ServiceAccessObservation{}, false, false
	}
	snapshot, supported = s.catalog.ObserveServiceAccess(id, s.data.ServiceAccess[id], s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}
