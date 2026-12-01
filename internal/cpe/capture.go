package cpe

import (
	"slices"
	"time"
)

// CaptureKind identifies a bounded header-only model operation.
const CaptureKind = "diagnostic.capture"

const captureRowLimit = 16

// CaptureIntent selects the allowed egress observation and modeled extent.
type CaptureIntent struct {
	Interface  string `json:"interface"`
	Direction  string `json:"direction"`
	Protocol   string `json:"protocol"`
	DurationMs int    `json:"durationMs"`
	MaxBytes   int    `json:"maxBytes"`
}

// Valid checks the fixed interface, filters, window and header byte budget.
func (c CaptureIntent) Valid() bool {
	direction := c.Direction == "rx" || c.Direction == "tx"
	protocol := c.Protocol == "tcp" || c.Protocol == "udp" || c.Protocol == "all"
	duration := c.DurationMs == 200 || c.DurationMs == 400
	budget := c.MaxBytes == 128 || c.MaxBytes == 256 || c.MaxBytes == 512
	return c.Interface == "wan1" && direction && protocol && duration && budget
}

// CapturedHeader contains an IPv4 transport header projection without packet data.
type CapturedHeader struct {
	Number     int    `json:"number"`
	OffsetMs   int    `json:"offsetMs"`
	Direction  string `json:"direction"`
	Protocol   string `json:"protocol"`
	Source     string `json:"source"`
	SourcePort int    `json:"sourcePort"`
	Target     string `json:"target"`
	TargetPort int    `json:"targetPort"`
}

// CaptureReceipt correlates the bounded model headers and stop reason to an intent.
type CaptureReceipt struct {
	Intent          CaptureIntent    `json:"intent"`
	CapturedAt      time.Time        `json:"capturedAt"`
	Completion      string           `json:"completion"`
	HeaderBytes     int              `json:"headerBytes"`
	NextHeaderBytes *int             `json:"nextHeaderBytes"`
	Rows            []CapturedHeader `json:"rows"`
}

// Clone keeps returned header data separate from stored evidence.
func (c CaptureReceipt) Clone() CaptureReceipt {
	c.Rows = slices.Clone(c.Rows)
	if c.NextHeaderBytes != nil {
		size := *c.NextHeaderBytes
		c.NextHeaderBytes = &size
	}
	return c
}

// Capture produces the model's declared headers without opening network sockets.
func (c Catalog) Capture(id, scenario string, intent CaptureIntent, at time.Time) (*CaptureReceipt, string) {
	if c.variant(id) != filtering {
		return nil, "device_unsupported"
	}
	if scenario == "refused" || !intent.Valid() {
		return nil, "capture_refused"
	}
	report := &CaptureReceipt{Intent: intent, CapturedAt: at.UTC(), Completion: "window_complete",
		Rows: make([]CapturedHeader, 0, captureRowLimit)}
	for offset := 10; offset <= intent.DurationMs; offset += 20 {
		header, size := modelHeader(intent.Direction, offset)
		if intent.Protocol != "all" && intent.Protocol != header.Protocol {
			continue
		}
		if len(report.Rows) >= captureRowLimit {
			report.Completion = "row_limit"
			break
		}
		if report.HeaderBytes+size > intent.MaxBytes {
			report.Completion, report.NextHeaderBytes = "byte_limit", &size
			break
		}
		header.Number = len(report.Rows) + 1
		report.Rows = append(report.Rows, header)
		report.HeaderBytes += size
	}
	return report, "capture_completed"
}

func modelHeader(direction string, offset int) (CapturedHeader, int) {
	source, target := "192.0.2.10", "203.0.113.11"
	sourcePort, targetPort := 40000+offset, 5000
	protocol, size := "udp", 28
	if direction == "rx" {
		source, target = target, source
		sourcePort, targetPort = targetPort, sourcePort
	} else if offset%60 == 10 {
		protocol, size, targetPort = "tcp", 40, 443
	}
	return CapturedHeader{OffsetMs: offset, Direction: direction, Protocol: protocol,
		Source: source, SourcePort: sourcePort, Target: target, TargetPort: targetPort}, size
}
