package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// QoS reads the configuration and its model activation from the same commit.
func (s *Store) QoS(id string) (snapshot cpe.QoSSnapshot, supported, ready bool) {
	if !s.mu.TryLock() {
		return cpe.QoSSnapshot{}, false, false
	}
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return cpe.QoSSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.QoSConfiguration(id, s.data.QoS[id], time.Now().UTC())
	return snapshot, supported, true
}

// QoSObservation calculates a bounded window after releasing the journal lock.
func (s *Store) QoSObservation(id string) (cpe.QoSObservation, bool, bool) {
	snapshot, supported, ready := s.QoS(id)
	if !supported {
		return cpe.QoSObservation{}, false, ready
	}
	return cpe.ObserveQoS(snapshot), true, ready
}
