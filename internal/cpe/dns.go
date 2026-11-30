package cpe

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DNSChangeKind changes one static record on the device.
const DNSChangeKind = "config.dns"

const maxDNSRecords = 64

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// DNSRecord is a single static DNS entry for the wired fixture.
type DNSRecord struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	TTLSeconds int    `json:"ttlSeconds"`
	Enabled    bool   `json:"enabled"`
}

// DNSIntent identifies the previous record and optional replacement.
type DNSIntent struct {
	ExpectedRevision int64      `json:"expectedRevision"`
	Action           string     `json:"action"`
	Key              string     `json:"key"`
	Record           *DNSRecord `json:"record"`
}

// Clone detaches the pointer stored in a durable receipt.
func (i DNSIntent) Clone() DNSIntent {
	if i.Record != nil {
		record := *i.Record
		i.Record = &record
	}
	return i
}

// DNSState is the static configuration committed to the local journal.
type DNSState struct {
	Revision int64       `json:"revision"`
	Records  []DNSRecord `json:"records"`
}

// DNSSnapshot carries the configured records and the time they were read.
// It makes no claim about query resolution or caches.
type DNSSnapshot struct {
	DNSState
	ObservedAt time.Time `json:"observedAt"`
}

// DNS reads the active fixture's detached static configuration.
func (c Catalog) DNS(id string, state DNSState, now time.Time) (DNSSnapshot, bool) {
	if c.variant(id) != wired {
		return DNSSnapshot{}, false
	}
	return DNSSnapshot{DNSState: DNSState{Revision: max(1, state.Revision), Records: append([]DNSRecord{}, state.Records...)}, ObservedAt: now}, true
}

// ApplyDNS validates the full local name graph before changing a single record.
func (c Catalog) ApplyDNS(id, scenario string, intent DNSIntent, current DNSState) (DNSState, string) {
	if c.variant(id) != wired {
		return current, "device_unsupported"
	}
	if scenario == "refused" {
		return current, "actuator_refused"
	}
	revision := max(1, current.Revision)
	if intent.ExpectedRevision != revision {
		return current, "obsolete_configuration"
	}
	if revision >= maxSafeRevision {
		return current, "invalid_dns_change"
	}
	rows := slices.Clone(current.Records)
	index := slices.IndexFunc(rows, func(row DNSRecord) bool { return dnsKey(row) == intent.Key })
	if intent.Key != "" && index < 0 {
		return current, "invalid_dns_change"
	}
	switch intent.Action {
	case "delete_record":
		if index < 0 || intent.Record != nil {
			return current, "invalid_dns_change"
		}
		rows = slices.Delete(rows, index, index+1)
	case "save_record":
		if intent.Record == nil || !validDNSRecord(*intent.Record) {
			return current, "invalid_dns_change"
		}
		if index == -1 {
			if len(rows) >= maxDNSRecords {
				return current, "dns_capacity"
			}
			rows = append(rows, *intent.Record)
		} else {
			if rows[index] == *intent.Record {
				return current, "dns_unchanged"
			}
			rows[index] = *intent.Record
		}
	default:
		return current, "invalid_dns_change"
	}
	if !consistentDNS(rows) {
		return current, "dns_conflict"
	}
	return DNSState{Revision: revision + 1, Records: rows}, "applied"
}

func dnsKey(row DNSRecord) string { return row.Type + ":" + row.Name }

func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validDNSRecord(row DNSRecord) bool {
	if !validDNSName(row.Name) || row.TTLSeconds < 0 || row.TTLSeconds > 86400 {
		return false
	}
	if row.Type == "CNAME" {
		return validDNSName(row.Value)
	}
	address, err := netip.ParseAddr(row.Value)
	if err != nil || address.String() != row.Value || address.Zone() != "" {
		return false
	}
	return row.Type == "A" && address.Is4() || row.Type == "AAAA" && address.Is6() && !address.Is4In6()
}

func consistentDNS(rows []DNSRecord) bool {
	keys := make(map[string]bool, len(rows))
	aliases, addresses := make(map[string]string), make(map[string]bool)
	for _, row := range rows {
		key := dnsKey(row)
		if keys[key] {
			return false
		}
		keys[key] = true
		if row.Type == "CNAME" {
			aliases[row.Name] = row.Value
		} else {
			addresses[row.Name] = true
		}
	}
	// Each owner has at most one outgoing alias, including disabled entries.
	// Stop after the known local aliases; external targets are configuration only.
	const visiting, finished = 1, 2
	marks := make(map[string]int, len(aliases))
	trail := make([]string, 0, len(aliases))
	for owner := range aliases {
		if addresses[owner] {
			return false
		}
		trail = trail[:0]
		for node := owner; aliases[node] != "" && marks[node] != finished; node = aliases[node] {
			if marks[node] == visiting {
				return false
			}
			marks[node] = visiting
			trail = append(trail, node)
		}
		for _, node := range trail {
			marks[node] = finished
		}
	}
	return true
}
