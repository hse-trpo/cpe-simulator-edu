package cpe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const manifestVersion = "nms-sim-profiles/1"
const commandProfile = "nms-edu-cpe/v1"
const maxManifestBytes = 16 * 1024
const maxManifestDevices = 128

type variant string

const (
	basic          variant = "basic"
	ethernet       variant = "ethernet"
	switching      variant = "switching"
	wired          variant = "wired"
	wifiAP         variant = "wifi-ap"
	mobile         variant = "mobile"
	mobileFallback variant = "mobile-fallback"
	filtering      variant = "filtering"
	filteringNoWAN variant = "filtering-no-wan"
)

var manifestID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// Catalog binds UUIDs to capability variants for one simulator process.
// Its zero value supports only the built-in fixtures.
type Catalog struct {
	devices map[string]variant
}

// ReadCatalog loads bounded versioned TSV without accepting overrides of the fixtures.
func ReadCatalog(r io.Reader) (Catalog, error) {
	limited := &io.LimitedReader{R: r, N: maxManifestBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 128), 256)
	if !scanner.Scan() || scanner.Text() != manifestVersion {
		return Catalog{}, errors.New("invalid simulator profile manifest header")
	}
	catalog := Catalog{devices: make(map[string]variant)}
	for line := 2; scanner.Scan(); line++ {
		id, raw, found := strings.Cut(scanner.Text(), "\t")
		mode := variant(raw)
		if !found || !manifestID.MatchString(id) || catalog.variant(id) != "" ||
			(mode != basic && mode != ethernet && mode != switching && mode != wired && mode != wifiAP && mode != mobile && mode != mobileFallback && !supportsFiltering(mode)) || len(catalog.devices) >= maxManifestDevices {
			return Catalog{}, fmt.Errorf("invalid simulator profile manifest line %d", line)
		}
		catalog.devices[id] = mode
	}
	if scanner.Err() != nil || limited.N == 0 {
		return Catalog{}, errors.New("cannot read bounded simulator profile manifest")
	}
	return catalog, nil
}

func (c Catalog) variant(id string) variant {
	switch id {
	case alphaDeviceID:
		return ethernet
	case betaDeviceID:
		return basic
	default:
		return c.devices[id]
	}
}

func supportsFiltering(mode variant) bool { return mode == filtering || mode == filteringNoWAN }

// CommandProfile describes the operations available for a bound synthetic device.
func (c Catalog) CommandProfile(id string) (string, []string) {
	mode := c.variant(id)
	if mode == "" {
		return "", []string{}
	}
	commands := []string{"diagnostic.ping", "config.ntp", "device.reboot", "firmware.install"}
	commands = append(commands, TracerouteKind)
	switch mode {
	case ethernet:
		commands = append(commands, InterfaceMTUKind)
	case switching:
		commands = append(commands, VLANChangeKind, BridgeChangeKind, BridgePortChangeKind)
	case filtering, filteringNoWAN:
		commands = append(commands, FirewallChangeKind, NATChangeKind, DMZChangeKind, ServiceAccessChangeKind)
		if mode == filtering {
			commands = append(commands, QoSChangeKind, VPNChangeKind, PerformanceKind, CaptureKind, SNMPChangeKind, SNMPPollKind, TR069ChangeKind)
		}
	case mobile, mobileFallback:
		commands = append(commands, MobileChangeKind)
	case wifiAP:
		commands = append(commands, WiFiChangeKind)
	case wired:
		commands = append(commands, WANChangeKind, LANChangeKind, DNSChangeKind, RouteChangeKind, BGPChangeKind)
	}
	return commandProfile, commands
}
