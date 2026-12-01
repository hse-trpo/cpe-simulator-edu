package cpe

import "time"

const (
	vpnConnectDelay = 2 * time.Second
	vpnPeerTimeout  = 4 * time.Second
	vpnSampleLimit  = 12
)

// VPNByteCounts holds the directional counters for one time boundary.
type VPNByteCounts struct {
	RX int64 `json:"rxBytes"`
	TX int64 `json:"txBytes"`
}

var vpnTraffic = [...]VPNByteCounts{{125000, 62500}, {250000, 125000}, {0, 0}, {62500, 250000}, {180000, 30000}, {375000, 187500}}

// VPNStatus is the observable phase of one run, separate from a configuration receipt.
type VPNStatus struct {
	State       string         `json:"state"`
	Since       *time.Time     `json:"since"`
	ConnectedAt *time.Time     `json:"connectedAt"`
	Bytes       *VPNByteCounts `json:"bytes"`
}

func vpnStatus(run VPNRun, at time.Time) VPNStatus {
	if at.Before(run.ActivatedAt) {
		return VPNStatus{State: "pending_observation"}
	}
	if !run.Enabled {
		return VPNStatus{State: "disabled", Since: &run.ActivatedAt}
	}
	slot, _ := vpnSlot(run.SlotID)
	if run.Endpoint == slot.Endpoints[0] {
		connected := run.ActivatedAt.Add(vpnConnectDelay)
		if !at.Before(connected) {
			completed := int64(at.Sub(connected) / time.Second)
			bytes := vpnTotals(completed)
			return VPNStatus{"established", &connected, &connected, &bytes}
		}
	} else {
		timeout := run.ActivatedAt.Add(vpnPeerTimeout)
		if !at.Before(timeout) {
			return VPNStatus{State: "peer_unavailable", Since: &timeout}
		}
	}
	return VPNStatus{State: "connecting", Since: &run.ActivatedAt}
}

func vpnTotals(seconds int64) VPNByteCounts {
	var totals VPNByteCounts
	cycles, tail := seconds/int64(len(vpnTraffic)), int(seconds%int64(len(vpnTraffic)))
	for i, bytes := range vpnTraffic {
		number := cycles
		if i < tail {
			number++
		}
		totals.RX += bytes.RX * number
		totals.TX += bytes.TX * number
	}
	return totals
}

// VPNClosure records immutable terminal evidence about a replaced or deleted run.
type VPNClosure struct {
	SlotID      string    `json:"slotId"`
	RunID       int64     `json:"runId"`
	Name        string    `json:"name"`
	ActivatedAt time.Time `json:"activatedAt"`
	ClosedAt    time.Time `json:"closedAt"`
	Reason      string    `json:"reason"`
	VPNStatus
}

func closeVPNRun(run VPNRun, at time.Time, reason string) VPNClosure {
	return VPNClosure{run.SlotID, run.RunID, run.Name, run.ActivatedAt, at, reason, vpnStatus(run, at)}
}

func (v VPNClosure) valid() bool {
	_, found := vpnSlot(v.SlotID)
	if !found || v.RunID < 2 || !validConfigLabel(v.Name, 64) || !vpnUTC(v.ActivatedAt) || !vpnUTC(v.ClosedAt) ||
		v.ClosedAt.Before(v.ActivatedAt) || (v.Reason != "updated" && v.Reason != "deleted") ||
		v.Since == nil || !vpnUTC(*v.Since) || v.Since.After(v.ClosedAt) {
		return false
	}
	switch v.State {
	case "established":
		return v.ConnectedAt != nil && vpnUTC(*v.ConnectedAt) && v.ConnectedAt.Equal(v.ActivatedAt.Add(vpnConnectDelay)) &&
			v.Since.Equal(*v.ConnectedAt) &&
			v.Bytes != nil && *v.Bytes == vpnTotals(int64(v.ClosedAt.Sub(*v.ConnectedAt)/time.Second))
	case "peer_unavailable":
		return v.Since.Equal(v.ActivatedAt.Add(vpnPeerTimeout)) && v.ConnectedAt == nil && v.Bytes == nil
	case "connecting":
		return v.Since.Equal(v.ActivatedAt) && v.ClosedAt.Before(v.ActivatedAt.Add(vpnPeerTimeout)) && v.ConnectedAt == nil && v.Bytes == nil
	case "disabled":
		return v.Since.Equal(v.ActivatedAt) && v.ConnectedAt == nil && v.Bytes == nil
	}
	return false
}

// VPNSample contains completed one-second byte counts of an established run.
type VPNSample struct {
	EndedAt time.Time `json:"endedAt"`
	VPNByteCounts
}

// VPNConnection relates one exact slot generation to bounded observations.
type VPNConnection struct {
	SlotID string `json:"slotId"`
	RunID  int64  `json:"runId"`
	VPNStatus
	Samples []VPNSample `json:"samples"`
}

// VPNObservation is the current models and recent closed runs at one revision.
type VPNObservation struct {
	VPNSnapshot
	Connections []VPNConnection `json:"connections"`
	History     []VPNClosure    `json:"history"`
}

// ObserveVPN derives current connection and traffic facts without mutating state.
func ObserveVPN(snapshot VPNSnapshot, history []VPNClosure) VPNObservation {
	view := VPNObservation{snapshot, make([]VPNConnection, 0, len(snapshot.Profiles)), append([]VPNClosure{}, history...)}
	for _, run := range snapshot.Profiles {
		state := vpnStatus(run, snapshot.ObservedAt)
		conn := VPNConnection{run.SlotID, run.RunID, state, []VPNSample{}}
		if state.ConnectedAt != nil {
			completed := int64(snapshot.ObservedAt.Sub(*state.ConnectedAt) / time.Second)
			for i := max(0, completed-vpnSampleLimit); i < completed; i++ {
				at := state.ConnectedAt.Add(time.Duration(i+1) * time.Second)
				conn.Samples = append(conn.Samples, VPNSample{at, vpnTraffic[i%int64(len(vpnTraffic))]})
			}
		}
		view.Connections = append(view.Connections, conn)
	}
	return view
}
