package cpe

import (
	"crypto/rand"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"
)

const (
	CounterBaseline = "baseline"
	CounterReboot   = "reboot"
)

var counterEpochID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// CounterEpoch identifies one continuous segment of a device's counter model.
type CounterEpoch struct {
	ID        string    `json:"id"`
	StartedAt time.Time `json:"startedAt"`
	Reason    string    `json:"reason"`
}

// NewCounterEpoch creates an independent epoch for a durable baseline or reboot.
func NewCounterEpoch(at time.Time, reason string) CounterEpoch {
	var id [16]byte
	rand.Read(id[:])
	id[6] = 0x40 | (id[6] & 0x0f)
	id[8] = 0x80 | (id[8] & 0x3f)
	return CounterEpoch{
		ID:        fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		StartedAt: at.UTC().Truncate(time.Microsecond),
		Reason:    reason,
	}
}

// Valid checks the identity, expected reason and journal time precision.
func (e CounterEpoch) Valid(reason string) bool {
	_, offset := e.StartedAt.Zone()
	return counterEpochID.MatchString(e.ID) && !e.StartedAt.IsZero() && offset == 0 &&
		e.StartedAt.Nanosecond()%1000 == 0 && e.Reason == reason
}

// InterfaceCounters contains the exact completed-second model state of one port.
type InterfaceCounters struct {
	InterfaceID    string    `json:"interfaceId"`
	EpochID        string    `json:"epochId"`
	EpochStartedAt time.Time `json:"epochStartedAt"`
	EpochReason    string    `json:"epochReason"`
	CounterAt      time.Time `json:"counterAt"`
	RXBytes        string    `json:"rxBytes"`
	RXPackets      string    `json:"rxPackets"`
	RXErrors       string    `json:"rxErrors"`
	TXBytes        string    `json:"txBytes"`
	TXPackets      string    `json:"txPackets"`
	TXErrors       string    `json:"txErrors"`
}

// InterfaceCounterSnapshot distinguishes observation time from the counter boundary.
type InterfaceCounterSnapshot struct {
	ObservedAt time.Time           `json:"observedAt"`
	Ports      []InterfaceCounters `json:"ports"`
}

// HasInterfaceCounters exposes the passive model only for the managed Ethernet port.
func (c Catalog) HasInterfaceCounters(id string) bool {
	return c.variant(id) == ethernet
}

// ObserveInterfaceCounters counts successful 640-byte frames and separate receive
// and transmit errors in every completed second of the fixture's current epoch.
func ObserveInterfaceCounters(epoch CounterEpoch, at time.Time) (InterfaceCounterSnapshot, bool) {
	at = at.UTC().Truncate(time.Microsecond)
	if at.Before(epoch.StartedAt) {
		return InterfaceCounterSnapshot{}, false
	}
	seconds := at.Unix() - epoch.StartedAt.Unix()
	if at.Nanosecond() < epoch.StartedAt.Nanosecond() {
		seconds--
	}
	if seconds < 0 || uint64(seconds) > math.MaxUint64/6400 {
		return InterfaceCounterSnapshot{}, false
	}
	ticks := uint64(seconds)
	end := time.Unix(epoch.StartedAt.Unix()+seconds, int64(epoch.StartedAt.Nanosecond())).UTC()
	return InterfaceCounterSnapshot{ObservedAt: at, Ports: []InterfaceCounters{{
		InterfaceID: "lan1", EpochID: epoch.ID, EpochStartedAt: epoch.StartedAt, EpochReason: epoch.Reason,
		CounterAt: end, RXBytes: strconv.FormatUint(ticks*6400, 10), RXPackets: strconv.FormatUint(ticks*10, 10),
		RXErrors: strconv.FormatUint(ticks/8, 10), TXBytes: strconv.FormatUint(ticks*3840, 10),
		TXPackets: strconv.FormatUint(ticks*6, 10), TXErrors: strconv.FormatUint(ticks/11, 10),
	}}}, true
}
