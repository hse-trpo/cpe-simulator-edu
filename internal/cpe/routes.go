package cpe

import (
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// RouteChangeKind changes one static route in the wired fixture's main table.
const RouteChangeKind = "config.route"

const maxStaticRoutes = 64

var routingReserved = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// RouteConfig holds the operator's administrative route settings.
type RouteConfig struct {
	Description string `json:"description"`
	Prefix      string `json:"prefix"`
	NextHop     string `json:"nextHop"`
	Table       string `json:"table"`
	Distance    int    `json:"distance"`
	Enabled     bool   `json:"enabled"`
}

// RouteIntent targets the original prefix and next hop within one revision.
type RouteIntent struct {
	ExpectedRevision int64        `json:"expectedRevision"`
	Action           string       `json:"action"`
	Key              string       `json:"key"`
	Route            *RouteConfig `json:"route"`
}

// Clone detaches the value from a stored command receipt.
func (i RouteIntent) Clone() RouteIntent {
	if i.Route != nil {
		row := *i.Route
		i.Route = &row
	}
	return i
}

// RouteState stores only administrative configuration and its revision.
type RouteState struct {
	Revision int64         `json:"revision"`
	Routes   []RouteConfig `json:"routes"`
}

// ConnectedNetwork identifies a currently projected directly attached network.
type ConnectedNetwork struct {
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Prefix    string `json:"prefix"`
}

// WANDefault is the selected default from the separately owned WAN view.
type WANDefault struct {
	Interface string `json:"interface"`
	NextHop   string `json:"nextHop"`
	Distance  int    `json:"distance"`
}

// StaticRouteObservation separates configured values from simulated selection.
type StaticRouteObservation struct {
	RouteConfig
	Status string `json:"status"`
	Egress string `json:"egress"`
}

// RouteSnapshot projects configured and connected routes from one device state.
type RouteSnapshot struct {
	Revision   int64                    `json:"revision"`
	ObservedAt time.Time                `json:"observedAt"`
	RecheckAt  *time.Time               `json:"recheckAt"`
	Connected  []ConnectedNetwork       `json:"connected"`
	WANDefault *WANDefault              `json:"wanDefault"`
	Static     []StaticRouteObservation `json:"static"`
}

// Routes derives main-table preference from currently eligible LAN and WAN links.
// The caller observes all three configurations under the same journal lock.
func (c Catalog) Routes(id string, state RouteState, wanState WANState, lanState LANState, at time.Time) (RouteSnapshot, bool) {
	wan, supported := c.WAN(id, wanState, at)
	if !supported {
		return RouteSnapshot{}, false
	}
	view := RouteSnapshot{Revision: max(1, state.Revision), ObservedAt: at,
		Connected: []ConnectedNetwork{}, Static: make([]StaticRouteObservation, 0, len(state.Routes))}
	if lanState.Config != nil {
		view.Connected = appendNetwork(view.Connected, lanState.Config.Interface, lanState.Config.Address)
	}
	for _, uplink := range wan.Channels {
		if !uplink.Enabled || uplink.Link != "up" || uplink.EffectiveAddress == "" {
			continue
		}
		view.Connected = appendNetwork(view.Connected, uplink.Interface, uplink.EffectiveAddress)
		if uplink.Selected {
			view.WANDefault = &WANDefault{Interface: uplink.Interface, NextHop: uplink.EffectiveGateway, Distance: uplink.Distance}
		}
		if uplink.Lease != nil && (view.RecheckAt == nil || uplink.Lease.ExpiresAt.Before(*view.RecheckAt)) {
			expires := uplink.Lease.ExpiresAt
			view.RecheckAt = &expires
		}
	}
	view.Static = projectStaticRoutes(view.Static, state.Routes, view.Connected)
	return view, true
}

func appendNetwork(rows []ConnectedNetwork, port, address string) []ConnectedNetwork {
	prefix, err := netip.ParsePrefix(address)
	if err != nil {
		return rows
	}
	return append(rows, ConnectedNetwork{Interface: port, Address: address, Prefix: prefix.Masked().String()})
}

func projectStaticRoutes(observed []StaticRouteObservation, rows []RouteConfig, networks []ConnectedNetwork) []StaticRouteObservation {
	connected := make(map[string]bool, len(networks))
	for _, network := range networks {
		connected[network.Prefix] = true
	}
	preferred := make(map[string]int, len(rows))
	for _, config := range rows {
		row := StaticRouteObservation{RouteConfig: config, Status: "disabled"}
		if config.Enabled {
			row.Status = "unresolved"
			row.Egress = directEgress(config.NextHop, networks)
			if row.Egress != "" {
				row.Status = "standby"
				best, seen := preferred[config.Prefix]
				if !connected[config.Prefix] && (!seen || config.Distance < observed[best].Distance) {
					preferred[config.Prefix] = len(observed)
				}
			}
		}
		observed = append(observed, row)
	}
	for _, index := range preferred {
		observed[index].Status = "preferred"
	}
	return observed
}

func directEgress(hop string, networks []ConnectedNetwork) string {
	address, err := netip.ParseAddr(hop)
	if err != nil {
		return ""
	}
	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network.Address)
		if err == nil && prefix.Contains(address) && prefix.Addr() != address && usableHost(prefix, address) {
			return network.Interface
		}
	}
	return ""
}

// ApplyRoute changes the configuration without promising a usable next hop.
func (c Catalog) ApplyRoute(id, scenario string, intent RouteIntent, state RouteState) (RouteState, string) {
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
	if revision >= maxSafeRevision {
		return state, "invalid_route_change"
	}
	rows := slices.Clone(state.Routes)
	index := slices.IndexFunc(rows, func(row RouteConfig) bool { return routeKey(row) == intent.Key })
	if intent.Key != "" && index < 0 {
		return state, "invalid_route_change"
	}
	switch intent.Action {
	case "delete_route":
		if intent.Route != nil || index < 0 {
			return state, "invalid_route_change"
		}
		rows = slices.Delete(rows, index, index+1)
	case "save_route":
		if intent.Route == nil || !validRoute(*intent.Route) {
			return state, "invalid_route_change"
		}
		if index < 0 && len(rows) >= maxStaticRoutes {
			return state, "route_capacity"
		}
		if index >= 0 && rows[index] == *intent.Route {
			return state, "route_unchanged"
		}
		for i, row := range rows {
			if i != index && routeConflict(*intent.Route, row) {
				return state, "route_conflict"
			}
		}
		if index < 0 {
			rows = append(rows, *intent.Route)
		} else {
			rows[index] = *intent.Route
		}
	default:
		return state, "invalid_route_change"
	}
	return RouteState{Revision: revision + 1, Routes: rows}, "applied"
}

func routeKey(row RouteConfig) string { return row.Prefix + "@" + row.NextHop }

func routeConflict(a, b RouteConfig) bool {
	return a.Prefix == b.Prefix && (a.NextHop == b.NextHop || a.Enabled && b.Enabled && a.Distance == b.Distance)
}

func validRoute(row RouteConfig) bool {
	if row.Table != "main" || row.Distance < 1 || row.Distance > 255 || len(row.Description) < 1 || len(row.Description) > 160 ||
		!utf8.ValidString(row.Description) || strings.TrimSpace(row.Description) != row.Description || strings.ContainsFunc(row.Description, unicode.IsControl) {
		return false
	}
	destination, err := netip.ParsePrefix(row.Prefix)
	if err != nil || !destination.Addr().Is4() || destination.Bits() == 0 || destination.Masked().String() != row.Prefix {
		return false
	}
	hop, err := netip.ParseAddr(row.NextHop)
	if err != nil || !hop.Is4() || hop.String() != row.NextHop || !hop.IsGlobalUnicast() {
		return false
	}
	for _, reserved := range routingReserved {
		if destination.Overlaps(reserved) || reserved.Contains(hop) {
			return false
		}
	}
	return true
}
