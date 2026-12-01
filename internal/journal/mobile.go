package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// MobileConfig reads the durable SIM profiles and preferred slot.
func (s *Store) MobileConfig(id string) (snapshot cpe.MobileConfig, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.MobileConfig{}, false, false
	}
	snapshot, supported = s.catalog.MobileConfig(id, s.data.Mobile[id], time.Now().UTC())
	return snapshot, supported, true
}

// MobileStatus observes the selected SIM, registration, RF and data session together.
func (s *Store) MobileStatus(id string) (snapshot cpe.MobileStatus, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.MobileStatus{}, false, false
	}
	snapshot, supported = s.catalog.MobileStatus(id, s.data.Mobile[id], time.Now().UTC())
	return snapshot, supported, true
}
