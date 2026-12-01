package cpe

import (
	"slices"
	"time"
)

// PerformanceKind identifies a bounded egress diagnostic on the model.
const PerformanceKind = "diagnostic.performance"

const (
	performanceIntervalMs       = 100
	payloadBytesPerMbpsInterval = 12500
)

// PerformanceIntent freezes the declared peer, interface and sample limits.
type PerformanceIntent struct {
	PeerID     string `json:"peerId"`
	Peer       string `json:"peer"`
	Interface  string `json:"interface"`
	DurationMs int    `json:"durationMs"`
	RateMbps   int    `json:"rateMbps"`
}

// Valid checks the model's declared one-way test and bounded UDP payload.
func (p PerformanceIntent) Valid() bool {
	return p.PeerID == "model-receiver" && p.Peer == "203.0.113.11" && p.Interface == "wan1" &&
		(p.DurationMs == 200 || p.DurationMs == 400) && (p.RateMbps == 1 || p.RateMbps == 2 || p.RateMbps == 4)
}

// PerformanceSample records offered and delivered UDP payload in one virtual interval.
type PerformanceSample struct {
	EndMs         int `json:"endMs"`
	OfferedBytes  int `json:"offeredBytes"`
	ReceivedBytes int `json:"receivedBytes"`
}

// PerformanceReceipt represents a bounded measurement and the policy used by the CPE.
type PerformanceReceipt struct {
	Intent      PerformanceIntent   `json:"intent"`
	CapturedAt  time.Time           `json:"capturedAt"`
	QoSRevision int64               `json:"qosRevision"`
	ClassID     *int64              `json:"classId"`
	LimitMbps   int                 `json:"limitMbps"`
	Samples     []PerformanceSample `json:"samples"`
}

// Clone keeps responses independent of the stored diagnostic receipt.
func (p PerformanceReceipt) Clone() PerformanceReceipt {
	p.Samples = slices.Clone(p.Samples)
	if p.ClassID != nil {
		id := *p.ClassID
		p.ClassID = &id
	}
	return p
}

// MeasurePerformance models a separate bounded UDP stream using the confirmed egress policy.
func (c Catalog) MeasurePerformance(id, scenario string, intent PerformanceIntent, state QoSState, at time.Time) (*PerformanceReceipt, string) {
	config, supported := c.QoSConfiguration(id, state, at.UTC())
	if !supported {
		return nil, "device_unsupported"
	}
	if scenario == "refused" || !intent.Valid() {
		return nil, "performance_refused"
	}
	result := &PerformanceReceipt{Intent: intent, CapturedAt: config.ObservedAt, QoSRevision: config.Revision,
		LimitMbps: config.Capacity, Samples: make([]PerformanceSample, 0, intent.DurationMs/performanceIntervalMs)}
	for _, class := range config.Classes {
		if class.Enabled && class.DSCP == 0 {
			classID := class.ID
			result.ClassID, result.LimitMbps = &classID, class.Limit
			break
		}
	}
	offered := intent.RateMbps * payloadBytesPerMbpsInterval
	received := min(intent.RateMbps, result.LimitMbps) * payloadBytesPerMbpsInterval
	for end := performanceIntervalMs; end <= intent.DurationMs; end += performanceIntervalMs {
		result.Samples = append(result.Samples, PerformanceSample{EndMs: end, OfferedBytes: offered, ReceivedBytes: received})
	}
	return result, "performance_completed"
}
