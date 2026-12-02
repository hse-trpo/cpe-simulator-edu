package journal

import (
	"time"

	"nms.local/simulator/internal/cpe"
)

type bootReceipt struct {
	DispatchID  string    `json:"dispatchId"`
	RebootCount int64     `json:"rebootCount"`
	BootedAt    time.Time `json:"bootedAt"`
}

// SystemBoot is the last confirmed model boot at the observation time.
type SystemBoot struct {
	BootedAt      time.Time `json:"bootedAt"`
	RebootCount   int64     `json:"rebootCount"`
	UptimeSeconds int64     `json:"uptimeSeconds"`
}

// SystemResourceSnapshot is allocated model memory and evidence for the current boot.
type SystemResourceSnapshot struct {
	ObservedAt time.Time   `json:"observedAt"`
	TotalBytes int64       `json:"totalBytes"`
	UsedBytes  int64       `json:"usedBytes"`
	Boot       *SystemBoot `json:"boot"`
}

func (s *Store) confirmedBoot(id string, state cpe.State, at time.Time) *SystemBoot {
	boot, ok := s.data.DeviceBoots[id]
	if !ok || boot.RebootCount < 1 || boot.RebootCount != state.RebootCount || boot.BootedAt.IsZero() ||
		boot.BootedAt.Nanosecond()%1000 != 0 || !counterDeviceID.MatchString(boot.DispatchID) || at.Before(boot.BootedAt) {
		return nil
	}
	_, offset := boot.BootedAt.Zone()
	if offset != 0 {
		return nil
	}
	record, ok := s.data.Journal[boot.DispatchID]
	receipt := record.Reply
	if !ok || receipt.DispatchID != boot.DispatchID || receipt.DeviceID != id ||
		receipt.Outcome != "succeeded" || receipt.Result.Code != "applied" ||
		receipt.Result.State == nil || receipt.Result.State.RebootCount != boot.RebootCount ||
		receipt.Result.State.StateRevision > state.StateRevision {
		return nil
	}
	seconds := at.Unix() - boot.BootedAt.Unix()
	if at.Nanosecond() < boot.BootedAt.Nanosecond() {
		seconds--
	}
	return &SystemBoot{BootedAt: boot.BootedAt.UTC(), RebootCount: boot.RebootCount, UptimeSeconds: seconds}
}

// SystemResources observes a bound model CPE without changing its durable state.
func (s *Store) SystemResources(id string) (SystemResourceSnapshot, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return SystemResourceSnapshot{}, false, false
	}
	at := s.resourceClock().UTC().Truncate(time.Microsecond)
	if at.Before(s.resourceObserved[id]) {
		return SystemResourceSnapshot{}, false, false
	}
	state := s.data.State[id]
	boot := s.confirmedBoot(id, state, at)
	memory, supported := s.catalog.SystemMemory(id, state, boot != nil && boot.UptimeSeconds < 15)
	if !supported {
		return SystemResourceSnapshot{}, false, true
	}

	s.resourceObserved[id] = at
	return SystemResourceSnapshot{ObservedAt: at, TotalBytes: memory.TotalBytes, UsedBytes: memory.UsedBytes, Boot: boot}, true, true
}
