package cpe

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

// BGPChangeKind configures the wired fixture's direct eBGP peer.
const BGPChangeKind = "config.bgp"

const localASN = 64512
const localRouterID = "192.0.2.254"
const bgpDistance = 20
const peerHandshake = time.Second
const lastPrivateASN = 65534

// BGPPeer records one operator-configured direct eBGP neighbor.
type BGPPeer struct {
	Name          string `json:"name"`
	RemoteAddress string `json:"remoteAddress"`
	RemoteASN     int    `json:"remoteASN"`
	Enabled       bool   `json:"enabled"`
}

// BGPIntent changes the administrative peer at the expected revision.
type BGPIntent struct {
	ExpectedRevision int64    `json:"expectedRevision"`
	Action           string   `json:"action"`
	Peer             *BGPPeer `json:"peer"`
}

// Clone detaches the nested value used by durable dispatch replay.
func (i BGPIntent) Clone() BGPIntent {
	if i.Peer != nil {
		peer := *i.Peer
		i.Peer = &peer
	}
	return i
}

// BGPState stores the peer and the start of its modeled connection timeline.
type BGPState struct {
	Revision     int64     `json:"revision"`
	Peer         *BGPPeer  `json:"peer"`
	ConfiguredAt time.Time `json:"configuredAt"`
}

// BGPSession is a locally observed model session, separate from a config receipt.
type BGPSession struct {
	Status        string     `json:"status"`
	Egress        string     `json:"egress"`
	EstablishedAt *time.Time `json:"establishedAt"`
}

// LearnedRoute is one accepted prefix from the identified synthetic neighbor.
type LearnedRoute struct {
	Prefix     string    `json:"prefix"`
	NextHop    string    `json:"nextHop"`
	Egress     string    `json:"egress"`
	RemoteASN  int       `json:"remoteASN"`
	ASPath     []int     `json:"asPath"`
	Distance   int       `json:"distance"`
	ReceivedAt time.Time `json:"receivedAt"`
	Status     string    `json:"status"`
}

// BGPRoutingSnapshot joins the modeled session and route selection at one time.
type BGPRoutingSnapshot struct {
	RouteSnapshot
	BGPRevision int64          `json:"bgpRevision"`
	LocalASN    int            `json:"localASN"`
	RouterID    string         `json:"routerId"`
	Peer        *BGPPeer       `json:"peer"`
	Session     BGPSession     `json:"session"`
	Learned     []LearnedRoute `json:"learned"`
}

// ApplyBGP updates only peer configuration and does not establish a session.
func (c Catalog) ApplyBGP(id, scenario string, intent BGPIntent, state BGPState, at time.Time) (BGPState, string) {
	if c.variant(id) != wired {
		return state, "device_unsupported"
	}
	if scenario == "refused" {
		return state, "actuator_refused"
	}
	revision := max(1, state.Revision)
	if intent.ExpectedRevision != revision {
		return state, "obsolete_configuration"
	}
	if revision >= maxSafeRevision || !validBGPIntent(intent) {
		return state, "invalid_bgp_change"
	}
	if state.Peer == nil && intent.Peer == nil || state.Peer != nil && intent.Peer != nil && *state.Peer == *intent.Peer {
		return state, "bgp_unchanged"
	}
	// An operator-facing rename leaves the connection timeline intact.
	if state.Peer != nil && intent.Peer != nil && state.Peer.RemoteASN == intent.Peer.RemoteASN &&
		state.Peer.RemoteAddress == intent.Peer.RemoteAddress && state.Peer.Enabled == intent.Peer.Enabled {
		at = state.ConfiguredAt
	}
	return BGPState{Revision: revision + 1, Peer: intent.Clone().Peer, ConfiguredAt: at}, "applied"
}

func validBGPIntent(intent BGPIntent) bool {
	if intent.Action == "clear_peer" {
		return intent.Peer == nil
	}
	peer := intent.Peer
	if intent.Action != "save_peer" || peer == nil || !wanName.MatchString(peer.Name) ||
		strings.TrimSpace(peer.Name) != peer.Name || peer.RemoteASN <= localASN || peer.RemoteASN > lastPrivateASN {
		return false
	}
	return validBGPAddress(peer.RemoteAddress)
}

func validBGPAddress(raw string) bool {
	address, err := netip.ParseAddr(raw)
	if err != nil || !address.Is4() || address.String() != raw || !address.IsGlobalUnicast() || raw == localRouterID {
		return false
	}
	for _, reserved := range routingReserved {
		if reserved.Contains(address) {
			return false
		}
	}
	return true
}

// RoutesWithBGP projects the session and all eligible IPv4 routes under one observation.
func (c Catalog) RoutesWithBGP(id string, routes RouteState, wan WANState, lan LANState, bgp BGPState, at time.Time) (BGPRoutingSnapshot, bool) {
	snapshot, supported := c.Routes(id, routes, wan, lan, at)
	if !supported {
		return BGPRoutingSnapshot{}, false
	}
	view := BGPRoutingSnapshot{RouteSnapshot: snapshot, BGPRevision: max(1, bgp.Revision), LocalASN: localASN,
		RouterID: localRouterID, Session: BGPSession{Status: "unconfigured"}, Learned: []LearnedRoute{}}
	if bgp.Peer == nil {
		return view, true
	}
	peer := *bgp.Peer
	view.Peer = &peer
	view.observePeer(peer, bgp.ConfiguredAt, wan, at)
	view.rankLearned()
	return view, true
}

type offeredRoute struct {
	prefix string
	path   []int
}

type peerFixture struct {
	port   string
	asn    int
	routes []offeredRoute
}

func knownPeer(address string) peerFixture {
	switch address {
	case "192.0.2.1":
		return peerFixture{"wan1", 64513, []offeredRoute{
			{"198.51.100.0/24", []int{64513}},
			{"198.51.100.45/32", []int{64513, 64530}},
			{"198.51.100.128/25", []int{64513, localASN}},
		}}
	case "203.0.113.11":
		return peerFixture{"wan2", 64514, []offeredRoute{{"198.51.100.0/24", []int{64514}}}}
	}
	return peerFixture{}
}

func (v *BGPRoutingSnapshot) observePeer(peer BGPPeer, configured time.Time, wan WANState, at time.Time) {
	v.Session.Status = "disabled"
	if !peer.Enabled {
		return
	}
	egress := directEgress(peer.RemoteAddress, v.Connected)
	v.Session.Egress = egress
	v.Session.Status = "unreachable"
	fixture := knownPeer(peer.RemoteAddress)
	if egress == "" {
		for _, channel := range wan.Channels {
			if fixture.port == channel.Interface && fixture.asn == peer.RemoteASN && channel.Enabled && channel.Mode == "dhcp" {
				acquire := channel.ConfiguredAt.Add(leaseDelay)
				if at.Before(acquire) {
					v.trackEvent(acquire)
				}
			}
		}
		return
	}
	v.Session.Status = "peer_unavailable"
	if fixture.port != egress {
		return
	}
	v.Session.Status = "as_mismatch"
	if fixture.asn != peer.RemoteASN {
		return
	}
	for _, channel := range wan.Channels {
		if channel.Interface != egress {
			continue
		}
		attached := channel.ConfiguredAt
		if channel.Mode == "dhcp" {
			attached = attached.Add(leaseDelay)
		}
		if attached.After(configured) {
			configured = attached
		}
	}
	connected := configured.Add(peerHandshake)
	if at.Before(connected) {
		v.Session.Status = "connecting"
		v.trackEvent(connected)
		return
	}
	v.Session.Status, v.Session.EstablishedAt = "established", &connected
	for _, route := range fixture.routes {
		if len(route.path) == 0 || len(route.path) > 8 || route.path[0] != peer.RemoteASN || slices.Contains(route.path, localASN) ||
			!validRoute(RouteConfig{"Learned", route.prefix, peer.RemoteAddress, "main", bgpDistance, true}) {
			continue
		}
		v.Learned = append(v.Learned, LearnedRoute{Prefix: route.prefix, NextHop: peer.RemoteAddress, Egress: egress, RemoteASN: peer.RemoteASN,
			ASPath: slices.Clone(route.path), Distance: bgpDistance, ReceivedAt: connected, Status: "standby"})
	}
}

func (v *BGPRoutingSnapshot) trackEvent(at time.Time) {
	if v.RecheckAt == nil || at.Before(*v.RecheckAt) {
		v.RecheckAt = &at
	}
}

func (v *BGPRoutingSnapshot) rankLearned() {
	connected := make(map[string]bool, len(v.Connected))
	for _, row := range v.Connected {
		connected[row.Prefix] = true
	}
	staticWinner := make(map[string]int, len(v.Static))
	for i, row := range v.Static {
		if row.Status == "preferred" {
			staticWinner[row.Prefix] = i
		}
	}
	for i := range v.Learned {
		row := &v.Learned[i]
		if connected[row.Prefix] {
			continue
		}
		if index, exists := staticWinner[row.Prefix]; exists {
			// The fixture keeps the static route on an equal distance.
			if v.Static[index].Distance <= row.Distance {
				continue
			}
			v.Static[index].Status = "standby"
		}
		row.Status = "preferred"
	}
}
