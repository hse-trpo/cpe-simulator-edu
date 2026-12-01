package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

// Firewall reads the durable operator rules and immutable policies.
func (s *Store) Firewall(id string) (snapshot cpe.FirewallSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.FirewallSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.Firewall(id, s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}

// FirewallCounters reads synthetic aggregates tied to one durable revision.
func (s *Store) FirewallCounters(id string) (snapshot cpe.FirewallCounters, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.FirewallCounters{}, false, false
	}
	snapshot, supported = s.catalog.FirewallCounters(id, s.data.Firewall[id], time.Now().UTC())
	return snapshot, supported, true
}
