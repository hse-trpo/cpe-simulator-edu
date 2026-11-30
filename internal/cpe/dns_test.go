package cpe

import "testing"

func TestStaticDNSRejectsMixedTypesAndAliasCyclesWithoutChangingRevision(t *testing.T) {
	catalog := wiredCatalog(t)
	add := func(state DNSState, row DNSRecord, want string) DNSState {
		t.Helper()
		intent := DNSIntent{ExpectedRevision: max(1, state.Revision), Action: "save_record", Record: &row}
		next, status := catalog.ApplyDNS(configuredID, "success", intent, state)
		if status != want || (status != "applied" && next.Revision != state.Revision) {
			t.Fatalf("record %+v returned %s at revision %d", row, status, next.Revision)
		}
		return next
	}
	state := add(DNSState{}, DNSRecord{"office.example", "A", "192.0.2.1", 0, true}, "applied")
	state = add(state, DNSRecord{"office.example", "AAAA", "2001:db8::1", 86400, true}, "applied")
	add(state, DNSRecord{"office.example", "A", "192.0.2.2", 60, true}, "dns_conflict")
	add(state, DNSRecord{"office.example", "CNAME", "elsewhere.example", 0, false}, "dns_conflict")
	add(state, DNSRecord{"office.example", "AAAA", "::ffff:192.0.2.1", 0, true}, "invalid_dns_change")
	state = add(state, DNSRecord{"a.example", "CNAME", "b.example", 0, true}, "applied")
	state = add(state, DNSRecord{"b.example", "CNAME", "c.example", 0, true}, "applied")
	add(state, DNSRecord{"c.example", "CNAME", "a.example", 0, false}, "dns_conflict")
	add(state, DNSRecord{"loop.example", "CNAME", "loop.example", 0, true}, "dns_conflict")
	if next, code := catalog.ApplyDNS(configuredID, "success", DNSIntent{1, "delete_record", "A:office.example", nil}, state); code != "obsolete_configuration" || next.Revision != state.Revision {
		t.Fatalf("old revision was not fenced: %s (%d)", code, next.Revision)
	}
	if next, code := catalog.ApplyDNS(configuredID, "success", DNSIntent{state.Revision, "delete_record", "A:office.example", nil}, state); code != "applied" || len(next.Records) != len(state.Records)-1 {
		t.Fatalf("valid delete failed: %s (%+v)", code, next)
	}
}
