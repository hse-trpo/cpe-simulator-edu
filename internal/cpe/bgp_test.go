package cpe

import (
	"testing"
	"time"
)

func TestBGPObservationEstablishesSeparatelyAndWithdrawsOnLeaseExpiry(t *testing.T) {
	catalog := wiredCatalog(t)
	start := time.Unix(150, 0).UTC()
	wan := WANState{Revision: 7, Channels: []WANChannel{
		{WANConfig{Name: "Upstream", Interface: "wan1", Mode: "dhcp", Distance: 1, Enabled: true}, start},
		{WANConfig{Name: "Backup", Interface: "wan2", Mode: "static", Address: "203.0.113.10/31", Gateway: "203.0.113.11", Distance: 2, Enabled: true}, start},
	}}
	routes := RouteState{Revision: 9, Routes: []RouteConfig{
		{"Static backup", "198.51.100.0/24", "203.0.113.11", "main", 30, true},
	}}
	settings := BGPPeer{"Peer", "192.0.2.1", 64513, true}
	peer, code := catalog.ApplyBGP(configuredID, "success", BGPIntent{1, "save_peer", &settings}, BGPState{}, start)
	if code != "applied" || peer.Revision != 2 {
		t.Fatalf("configuration did not apply: %+v %s", peer, code)
	}
	read := func(at time.Time) BGPRoutingSnapshot {
		t.Helper()
		view, supported := catalog.RoutesWithBGP(configuredID, routes, wan, LANState{}, peer, at)
		if !supported || view.Revision != routes.Revision || view.BGPRevision != peer.Revision {
			t.Fatalf("unexpected support or configuration revisions at %s: %+v", at, view)
		}
		return view
	}
	view := read(start)
	if view.Session.Status != "unreachable" || len(view.Learned) != 0 || view.RecheckAt == nil || !view.RecheckAt.Equal(start.Add(leaseDelay)) {
		t.Fatalf("configuration receipt or WAN acquisition made routes appear too early: %+v", view)
	}
	view = read(start.Add(leaseDelay))
	if view.Session.Status != "connecting" || len(view.Learned) != 0 || view.Static[0].Status != "preferred" {
		t.Fatalf("routes appeared before the separate handshake: %+v", view)
	}
	up := start.Add(leaseDelay + peerHandshake)
	view = read(up)
	if view.Session.Status != "established" || view.Session.EstablishedAt == nil || !view.Session.EstablishedAt.Equal(up) ||
		len(view.Learned) != 2 || view.Learned[0].Status != "preferred" || view.Learned[1].Status != "preferred" || view.Static[0].Status != "standby" {
		t.Fatalf("missing accepted prefixes or a local AS loop was retained: %+v", view)
	}
	view = read(start.Add(leaseRenewal + leaseDuration))
	if view.Session.Status != "unreachable" || view.Session.EstablishedAt != nil || len(view.Learned) != 0 || view.Static[0].Status != "preferred" {
		t.Fatalf("established routes were retained after loss of attachment: %+v", view)
	}
}

func TestBGPUsesDirectPointToPointAndKeepsStaticOnEqualDistance(t *testing.T) {
	catalog := wiredCatalog(t)
	start := time.Unix(150, 0).UTC()
	wan := WANState{Channels: []WANChannel{
		{WANConfig{Name: "Backup", Interface: "wan2", Mode: "static", Address: "203.0.113.10/31", Gateway: "203.0.113.11", Distance: 2, Enabled: true}, start},
	}}
	routes := RouteState{Routes: []RouteConfig{{"Equal", "198.51.100.0/24", "203.0.113.11", "main", bgpDistance, true}}}
	settings := BGPPeer{"Peer", "203.0.113.11", 64513, true}
	peer, code := catalog.ApplyBGP(configuredID, "success", BGPIntent{1, "save_peer", &settings}, BGPState{}, start)
	if code != "applied" {
		t.Fatal(code)
	}
	view, _ := catalog.RoutesWithBGP(configuredID, routes, wan, LANState{}, peer, start.Add(peerHandshake))
	if view.Session.Status != "as_mismatch" || len(view.Learned) != 0 {
		t.Fatalf("mismatched remote ASN retained a session: %+v", view)
	}
	settings.RemoteASN = 64514
	peer, code = catalog.ApplyBGP(configuredID, "success", BGPIntent{2, "save_peer", &settings}, peer, start)
	view, _ = catalog.RoutesWithBGP(configuredID, routes, wan, LANState{}, peer, start.Add(peerHandshake))
	if code != "applied" || view.Session.Status != "established" || view.Session.Egress != "wan2" || len(view.Learned) != 1 ||
		view.Learned[0].Status != "standby" || view.Static[0].Status != "preferred" {
		t.Fatalf("invalid /31 session or tie preference: %+v", view)
	}
}
