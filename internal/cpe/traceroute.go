package cpe

import "slices"

// TracerouteKind identifies the bounded diagnostic reported by the model.
const TracerouteKind = "diagnostic.traceroute"

// TraceIntent selects a declared IPv4 destination with a per-hop budget.
type TraceIntent struct {
	DestinationID   string `json:"destinationId"`
	Destination     string `json:"destination"`
	MaxHops         int    `json:"maxHops"`
	TimeoutPerHopMs int    `json:"timeoutPerHopMs"`
}

// Valid checks the model's declared destinations and limits.
func (t TraceIntent) Valid() bool {
	allowed := t.DestinationID == "service-edge" && t.Destination == "203.0.113.10" ||
		t.DestinationID == "remote-check" && t.Destination == "203.0.113.250"
	return allowed && t.MaxHops >= 1 && t.MaxHops <= 6 && t.TimeoutPerHopMs >= 25 && t.TimeoutPerHopMs <= 100
}

// TraceHop records one response or the absence of a response for a TTL.
type TraceHop struct {
	Number    int     `json:"number"`
	Status    string  `json:"status"`
	Address   *string `json:"address"`
	RTTMillis *int    `json:"rttMillis"`
}

// TraceReceipt observes a completed diagnostic without changing configuration.
type TraceReceipt struct {
	Intent     TraceIntent `json:"intent"`
	Completion string      `json:"completion"`
	Hops       []TraceHop  `json:"hops"`
}

// Clone detaches the receipt from the journal's stored hop values.
func (t TraceReceipt) Clone() TraceReceipt {
	t.Hops = slices.Clone(t.Hops)
	for i := range t.Hops {
		hop := &t.Hops[i]
		if hop.Address != nil {
			address := *hop.Address
			hop.Address = &address
		}
		if hop.RTTMillis != nil {
			rtt := *hop.RTTMillis
			hop.RTTMillis = &rtt
		}
	}
	return t
}

type traceSample struct {
	status, address string
	ms              int
}

// Traceroute returns the declared model's topology for this request without sending packets.
func (c Catalog) Traceroute(id, scenario string, intent TraceIntent) (*TraceReceipt, string) {
	if c.variant(id) == "" {
		return nil, "device_unsupported"
	}
	if scenario == "refused" {
		return nil, "trace_refused"
	}
	if !intent.Valid() {
		return nil, "trace_refused"
	}
	path := []traceSample{
		{status: "reply", address: "192.0.2.1", ms: 4},
		{status: "no_reply"},
		{status: "reply", address: "198.51.100.1", ms: 40},
		{status: "destination", address: intent.Destination, ms: 19},
	}
	if intent.DestinationID == "remote-check" {
		path[3] = traceSample{status: "unreachable", address: "198.51.100.254", ms: 12}
	}
	trace := &TraceReceipt{Intent: intent, Completion: "hop_limit", Hops: make([]TraceHop, 0, intent.MaxHops)}
	for ttl := 1; ttl <= intent.MaxHops; ttl++ {
		hop := TraceHop{Number: ttl, Status: "no_reply"}
		if ttl <= len(path) {
			sample := path[ttl-1]
			if sample.status != "no_reply" && sample.ms <= intent.TimeoutPerHopMs {
				hop.Status, hop.Address, hop.RTTMillis = sample.status, &sample.address, &sample.ms
			}
		}
		trace.Hops = append(trace.Hops, hop)
		switch hop.Status {
		case "destination":
			trace.Completion = "reached"
			return trace, "trace_completed"
		case "unreachable":
			trace.Completion = "destination_unreachable"
			return trace, "trace_completed"
		}
	}
	return trace, "trace_completed"
}
