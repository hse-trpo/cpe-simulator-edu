package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/protocol"
)

type recordedDispatch struct {
	RequestHash string         `json:"requestHash"`
	Reply       protocol.Reply `json:"reply"`
}

type document struct {
	CaptureArtifacts  map[string]*cpe.CaptureReceipt    `json:"captureArtifacts,omitempty"`
	Logs              map[string][]LogEntry             `json:"logs,omitempty"`
	State             map[string]cpe.State              `json:"state"`
	Journal           map[string]recordedDispatch       `json:"journal"`
	InterfaceMTU      map[string]cpe.InterfaceMTU       `json:"interfaceMtu,omitempty"`
	InterfaceCounters interfaceCounterEpochs            `json:"interfaceCounters,omitzero"`
	DeviceBoots       map[string]bootReceipt            `json:"deviceBoots,omitempty"`
	VLAN              map[string]cpe.VLANState          `json:"vlan,omitempty"`
	WAN               map[string]cpe.WANState           `json:"wan,omitempty"`
	LAN               map[string]cpe.LANState           `json:"lan,omitempty"`
	DNS               map[string]cpe.DNSState           `json:"dns,omitempty"`
	Routes            map[string]cpe.RouteState         `json:"routes,omitempty"`
	BGP               map[string]cpe.BGPState           `json:"bgp,omitempty"`
	WiFi              map[string]cpe.WiFiState          `json:"wifi,omitempty"`
	Mobile            map[string]cpe.MobileState        `json:"mobile,omitempty"`
	Firewall          map[string]cpe.FirewallState      `json:"firewall,omitempty"`
	NAT               map[string]cpe.NATState           `json:"nat,omitempty"`
	DMZ               map[string]cpe.DMZState           `json:"dmz,omitempty"`
	VPN               map[string]cpe.VPNState           `json:"vpn,omitempty"`
	QoS               map[string]cpe.QoSState           `json:"qos,omitempty"`
	ServiceAccess     map[string]cpe.ServiceAccessState `json:"serviceAccess,omitempty"`
	TR069             map[string]cpe.TR069State         `json:"tr069,omitempty"`
	SNMPAgents        map[string]cpe.SNMPAgent          `json:"snmpAgents,omitempty"`
	SNMPPolls         map[string]cpe.SNMPPoll           `json:"snmpPolls,omitempty"`
}

// Store owns the actuator projection and its durable dispatch receipts.
type Store struct {
	catalog                  cpe.Catalog
	mu                       sync.Mutex
	path                     string
	pendingDirectory         bool
	syncDirectory            func(string) error
	captureClock             func() time.Time
	snmpClock                func() time.Time
	tr069Clock               func() time.Time
	interfaceCounterClock    func() time.Time
	interfaceCounterObserved map[string]time.Time
	resourceClock            func() time.Time
	resourceObserved         map[string]time.Time
	tr069Source              bool
	data                     document
}

// Open loads the existing receipt format and confirms its directory before use.
// An incomplete document fails closed, preserving its bytes for diagnosis.
func Open(path string, catalog cpe.Catalog) (*Store, error) {
	store := &Store{path: path, catalog: catalog, syncDirectory: syncCommandDirectory, captureClock: time.Now, snmpClock: time.Now, tr069Clock: time.Now,
		interfaceCounterClock: time.Now, interfaceCounterObserved: make(map[string]time.Time),
		resourceClock: time.Now, resourceObserved: make(map[string]time.Time)}
	store.data.CaptureArtifacts = make(map[string]*cpe.CaptureReceipt)
	store.data.InterfaceMTU = make(map[string]cpe.InterfaceMTU)
	store.data.VLAN = make(map[string]cpe.VLANState)
	store.data.WAN = make(map[string]cpe.WANState)
	store.data.LAN = make(map[string]cpe.LANState)
	store.data.DNS = make(map[string]cpe.DNSState)
	store.data.Routes = make(map[string]cpe.RouteState)
	store.data.BGP = make(map[string]cpe.BGPState)
	store.data.WiFi = make(map[string]cpe.WiFiState)
	store.data.Mobile = make(map[string]cpe.MobileState)
	store.data.Firewall = make(map[string]cpe.FirewallState)
	store.data.NAT = make(map[string]cpe.NATState)
	store.data.DMZ = make(map[string]cpe.DMZState)
	store.data.VPN = make(map[string]cpe.VPNState)
	store.data.QoS = make(map[string]cpe.QoSState)
	store.data.ServiceAccess = make(map[string]cpe.ServiceAccessState)
	store.data.TR069 = make(map[string]cpe.TR069State)
	store.data.SNMPAgents = make(map[string]cpe.SNMPAgent)
	store.data.SNMPPolls = make(map[string]cpe.SNMPPoll)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		store.data.State = make(map[string]cpe.State)
		store.data.Journal = make(map[string]recordedDispatch)
		store.data.Logs = make(map[string][]LogEntry)
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(raw, &store.data); err != nil {
		return nil, err
	}
	if store.data.State == nil || store.data.Journal == nil {
		return nil, errors.New("invalid simulator state")
	}
	if store.data.Logs == nil {
		store.data.Logs = make(map[string][]LogEntry)
	}
	if store.data.InterfaceMTU == nil || store.data.VLAN == nil || store.data.WAN == nil || store.data.LAN == nil || store.data.DNS == nil || store.data.Routes == nil || store.data.BGP == nil || store.data.WiFi == nil || store.data.Mobile == nil || store.data.Firewall == nil || store.data.NAT == nil || store.data.DMZ == nil || store.data.ServiceAccess == nil || store.data.QoS == nil || store.data.VPN == nil {
		return nil, errors.New("invalid simulator network state")
	}
	for _, profile := range store.data.Mobile {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator mobile configuration")
		}
	}
	for _, profile := range store.data.Firewall {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator firewall configuration")
		}
	}
	for _, profile := range store.data.NAT {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator NAT configuration")
		}
	}
	for _, profile := range store.data.DMZ {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator DMZ configuration")
		}
	}
	for _, profile := range store.data.VPN {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator VPN configuration")
		}
	}
	for _, profile := range store.data.QoS {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator QoS configuration")
		}
	}
	for id, state := range store.data.TR069 {
		if !state.Valid(id) {
			return nil, errors.New("invalid simulator TR-069 state")
		}
	}
	if err = validateSNMP(store.data.SNMPAgents, store.data.SNMPPolls); err != nil {
		return nil, err
	}
	for _, profile := range store.data.ServiceAccess {
		if !profile.Valid() {
			return nil, errors.New("invalid simulator service access configuration")
		}
	}
	// A previous process may have exited after rename and before directory sync.
	store.pendingDirectory = true
	if err = store.confirmDirectory(); err != nil {
		return nil, fmt.Errorf("confirm simulator state: %w", err)
	}
	if store.data.CaptureArtifacts == nil {
		store.data.CaptureArtifacts = make(map[string]*cpe.CaptureReceipt)
	}
	if err := store.validateCaptureStorage(); err != nil {
		return nil, err
	}
	if err := store.PurgeExpiredCaptures(); err != nil {
		return nil, fmt.Errorf("expire simulator captures: %w", err)
	}
	return store, nil
}

// The caller holds mu. An error before rename permits rollback in memory.
// After rename, retain the matching state and withhold receipts until sync succeeds.
func (s *Store) save() error {
	f, err := os.CreateTemp(filepath.Dir(s.path), ".command-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(s.data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	s.pendingDirectory = true
	return s.confirmDirectory()
}

func (s *Store) confirmDirectory() error {
	if !s.pendingDirectory {
		return nil
	}
	if err := s.syncDirectory(filepath.Dir(s.path)); err != nil {
		return err
	}
	s.pendingDirectory = false
	return nil
}

func syncCommandDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Execute atomically records the actuator projection and its receipt.
// A repeated dispatch has the same wire hash and never repeats its effect.
// Confirmed replies are detached snapshots, and failed sync withholds confirmation.
func (s *Store) Execute(c protocol.Request) (protocol.Reply, Status) {
	isInterface := c.Version == protocol.InterfaceVersion
	configuration := c.Version == protocol.ConfigVersion
	isDiagnostic := c.Version == protocol.DiagnosticVersion
	var trace cpe.TraceIntent
	var performance cpe.PerformanceIntent
	var capture cpe.CaptureIntent
	var snmpPoll cpe.SNMPPollIntent
	if isDiagnostic {
		var valid bool
		switch c.Kind {
		case cpe.TracerouteKind:
			trace, valid = protocol.DecodeTraceIntent(c.Payload)
		case cpe.PerformanceKind:
			performance, valid = protocol.DecodePerformanceIntent(c.Payload)
		case cpe.CaptureKind:
			capture, valid = protocol.DecodeCaptureIntent(c.Payload)
		case cpe.SNMPPollKind:
			snmpPoll, valid = protocol.DecodeSNMPPollIntent(c.Payload)
		}
		if !valid {
			return protocol.Reply{}, InvalidRequest
		}
	}
	var vlanChange cpe.VLANIntent
	var bridgeChange cpe.BridgeIntent
	var wanChange cpe.WANIntent
	var lanChange cpe.LANIntent
	var dnsChange cpe.DNSIntent
	var routeChange cpe.RouteIntent
	var bgpChange cpe.BGPIntent
	var wifiChange cpe.WiFiIntent
	var mobileChange cpe.MobileIntent
	var firewallChange cpe.FirewallIntent
	var natChange cpe.NATIntent
	var dmzChange cpe.DMZIntent
	var vpnChange cpe.VPNIntent
	var qosChange cpe.QoSIntent
	var serviceChange cpe.ServiceAccessIntent
	var snmpChange cpe.SNMPIntent
	var tr069Change cpe.TR069Intent
	if configuration {
		var valid bool
		switch c.Kind {
		case cpe.VLANChangeKind:
			vlanChange, valid = protocol.DecodeVLANIntent(c.Payload)
		case cpe.WANChangeKind:
			wanChange, valid = protocol.DecodeWANIntent(c.Payload)
		case cpe.LANChangeKind:
			lanChange, valid = protocol.DecodeLANIntent(c.Payload)
		case cpe.DNSChangeKind:
			dnsChange, valid = protocol.DecodeDNSIntent(c.Payload)
		case cpe.RouteChangeKind:
			routeChange, valid = protocol.DecodeRouteIntent(c.Payload)
		case cpe.BGPChangeKind:
			bgpChange, valid = protocol.DecodeBGPIntent(c.Payload)
		case cpe.WiFiChangeKind:
			wifiChange, valid = protocol.DecodeWiFiIntent(c.Payload)
		case cpe.MobileChangeKind:
			mobileChange, valid = protocol.DecodeMobileIntent(c.Payload)
		case cpe.FirewallChangeKind:
			firewallChange, valid = protocol.DecodeFirewallIntent(c.Payload)
		case cpe.NATChangeKind:
			natChange, valid = protocol.DecodeNATIntent(c.Payload)
		case cpe.DMZChangeKind:
			dmzChange, valid = protocol.DecodeDMZIntent(c.Payload)
		case cpe.VPNChangeKind:
			vpnChange, valid = protocol.DecodeVPNIntent(c.Payload)
		case cpe.QoSChangeKind:
			qosChange, valid = protocol.DecodeQoSIntent(c.Payload)
		case cpe.ServiceAccessChangeKind:
			serviceChange, valid = protocol.DecodeServiceAccessIntent(c.Payload)
		case cpe.TR069ChangeKind:
			tr069Change, valid = protocol.DecodeTR069Intent(c.Payload)
		case cpe.SNMPChangeKind:
			snmpChange, valid = protocol.DecodeSNMPIntent(c.Payload)
		default:
			bridgeChange, valid = protocol.DecodeBridgeIntent(c.Kind, c.Payload)
		}
		if !valid {
			return protocol.Reply{}, InvalidRequest
		}
	}
	var interfaceChange cpe.InterfaceMTUChange
	if isInterface {
		var valid bool
		interfaceChange, valid = protocol.DecodeInterfaceMTU(c.Payload)
		if !valid || c.Kind != cpe.InterfaceMTUKind {
			return protocol.Reply{}, InvalidRequest
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return protocol.Reply{}, Conflict
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return protocol.Reply{}, Unavailable
	}
	if existing, ok := s.data.Journal[c.DispatchID]; ok {
		if existing.RequestHash != hash {
			return protocol.Reply{}, Conflict
		}
		return s.recordedReply(existing)
	}
	if c.Scenario == "no_response" {
		return protocol.Reply{}, NoReply
	}
	old, known := s.data.State[c.DeviceID]
	oldMTU, hadMTU := s.data.InterfaceMTU[c.DeviceID]
	oldVLAN, hadVLAN := s.data.VLAN[c.DeviceID]
	oldWAN, hadWAN := s.data.WAN[c.DeviceID]
	oldLAN, hadLAN := s.data.LAN[c.DeviceID]
	oldDNS, hadDNS := s.data.DNS[c.DeviceID]
	oldRoute, hadRoute := s.data.Routes[c.DeviceID]
	oldBGP, hadBGP := s.data.BGP[c.DeviceID]
	oldWiFi, hadWiFi := s.data.WiFi[c.DeviceID]
	oldMobile, hadMobile := s.data.Mobile[c.DeviceID]
	oldFirewall, hadFirewall := s.data.Firewall[c.DeviceID]
	oldNAT, hadNAT := s.data.NAT[c.DeviceID]
	oldDMZ, hadDMZ := s.data.DMZ[c.DeviceID]
	oldVPN, hadVPN := s.data.VPN[c.DeviceID]
	oldQoS, hadQoS := s.data.QoS[c.DeviceID]
	oldService, hadService := s.data.ServiceAccess[c.DeviceID]
	oldTR069, hadTR069 := s.data.TR069[c.DeviceID]
	oldSNMP, hadSNMP := s.data.SNMPAgents[c.DeviceID]
	oldPoll, hadPoll := s.data.SNMPPolls[c.DeviceID]
	reply := protocol.Reply{Version: protocol.Version, DispatchID: c.DispatchID, DeviceID: c.DeviceID,
		Outcome: "refused"}
	var captureBefore map[string]*cpe.CaptureReceipt
	switch {
	case isDiagnostic && c.Kind == cpe.TracerouteKind:
		receipt, code := s.catalog.Traceroute(c.DeviceID, c.Scenario, trace)
		reply.Version, reply.Kind, reply.Result.Code = protocol.DiagnosticVersion, c.Kind, code
		if receipt != nil {
			reply.Outcome, reply.Result.Trace = "succeeded", receipt
		}
	case isDiagnostic && c.Kind == cpe.PerformanceKind:
		receipt, code := s.catalog.MeasurePerformance(c.DeviceID, c.Scenario, performance, oldQoS, time.Now())
		reply.Version, reply.Kind, reply.Result.Code = protocol.DiagnosticVersion, c.Kind, code
		if receipt != nil {
			reply.Outcome, reply.Result.Performance = "succeeded", receipt
		}
	case isDiagnostic && c.Kind == cpe.SNMPPollKind:
		poll, code := s.catalog.PollSNMP(c.DeviceID, c.Scenario, snmpPoll, oldSNMP, oldPoll, s.snmpClock())
		reply.Version, reply.Kind, reply.Result.Code = protocol.DiagnosticVersion, c.Kind, code
		if poll != nil {
			reply.Outcome, reply.Result.SNMPPoll = "succeeded", poll
			s.data.SNMPPolls[c.DeviceID] = poll.Clone()
		}
	case isDiagnostic && c.Kind == cpe.CaptureKind:
		now := s.captureClock().UTC()
		captureBefore = maps.Clone(s.data.CaptureArtifacts)
		s.pruneExpiredCaptures(now)
		receipt, code := s.catalog.Capture(c.DeviceID, c.Scenario, capture, now)
		reply.Version, reply.Kind, reply.Result.Code = protocol.DiagnosticVersion, c.Kind, code
		if receipt != nil {
			if len(s.data.CaptureArtifacts) >= sourceCaptureLimit {
				reply.Result.Code = "capture_capacity"
			} else {
				s.data.CaptureArtifacts[c.DispatchID] = receipt
				reply.Outcome = "succeeded"
			}
		}
	case configuration && c.Kind == cpe.VLANChangeKind:
		next, code := s.catalog.ApplyVLAN(c.DeviceID, c.Scenario, vlanChange, oldVLAN)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.VLAN = &protocol.VLANReceipt{Intent: vlanChange, Revision: next.L2Revision}
			s.data.VLAN[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.WANChangeKind:
		next, code := s.catalog.ApplyWAN(c.DeviceID, c.Scenario, wanChange, oldWAN, oldLAN, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.WAN = &protocol.WANReceipt{Intent: wanChange, Revision: next.Revision}
			s.data.WAN[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.LANChangeKind:
		next, code := s.catalog.ApplyLAN(c.DeviceID, c.Scenario, lanChange, oldLAN, oldWAN, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.LAN = &protocol.LANReceipt{Intent: lanChange, Revision: next.Revision}
			s.data.LAN[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.DNSChangeKind:
		next, code := s.catalog.ApplyDNS(c.DeviceID, c.Scenario, dnsChange, oldDNS)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.DNS = &protocol.DNSReceipt{Intent: dnsChange, Revision: next.Revision}
			s.data.DNS[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.RouteChangeKind:
		next, code := s.catalog.ApplyRoute(c.DeviceID, c.Scenario, routeChange, oldRoute)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.Route = &protocol.RouteReceipt{Intent: routeChange, Revision: next.Revision}
			s.data.Routes[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.BGPChangeKind:
		next, code := s.catalog.ApplyBGP(c.DeviceID, c.Scenario, bgpChange, oldBGP, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.BGP = &protocol.BGPReceipt{Intent: bgpChange, Revision: next.Revision}
			s.data.BGP[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.WiFiChangeKind:
		next, code := s.catalog.ApplyWiFi(c.DeviceID, c.Scenario, wifiChange, oldWiFi, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.WiFi = &protocol.WiFiReceipt{Intent: wifiChange, Revision: next.Revision}
			s.data.WiFi[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.MobileChangeKind:
		next, code := s.catalog.ApplyMobile(c.DeviceID, c.Scenario, mobileChange, oldMobile, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.Mobile = &protocol.MobileReceipt{Intent: mobileChange, Revision: next.Revision}
			s.data.Mobile[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.VPNChangeKind:
		next, code := s.catalog.ApplyVPN(c.DeviceID, c.Scenario, vpnChange, oldVPN, time.Now())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.VPN = &protocol.VPNReceipt{Intent: vpnChange, Revision: next.Revision}
			s.data.VPN[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.QoSChangeKind:
		next, id, code := s.catalog.ApplyQoS(c.DeviceID, c.Scenario, qosChange, oldQoS, time.Now())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.QoS = &protocol.QoSReceipt{Intent: qosChange, ClassID: id, Revision: next.Revision}
			s.data.QoS[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.TR069ChangeKind:
		var next cpe.TR069State
		code := "tr069_snapshot_unavailable"
		if s.tr069Source {
			next, code = s.catalog.ApplyTR069(c.DeviceID, c.Scenario, tr069Change, oldTR069, s.tr069Clock())
		}
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.TR069 = &protocol.TR069Receipt{Intent: tr069Change, Revision: next.Profile.Revision}
			s.data.TR069[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.SNMPChangeKind:
		next, code := s.catalog.ApplySNMP(c.DeviceID, c.Scenario, snmpChange, oldSNMP)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.SNMP = &protocol.SNMPReceipt{Intent: snmpChange, Revision: next.Revision}
			s.data.SNMPAgents[c.DeviceID] = next
			delete(s.data.SNMPPolls, c.DeviceID)
		}
	case configuration && c.Kind == cpe.ServiceAccessChangeKind:
		next, code := s.catalog.ApplyServiceAccess(c.DeviceID, c.Scenario, serviceChange, oldService)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.ServiceAccess = &protocol.ServiceAccessReceipt{Intent: serviceChange, Revision: next.Revision}
			s.data.ServiceAccess[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.DMZChangeKind:
		next, id, code := s.catalog.ApplyDMZ(c.DeviceID, c.Scenario, dmzChange, oldDMZ)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.DMZ = &protocol.DMZReceipt{Intent: dmzChange, NodeID: id, Revision: next.Revision}
			s.data.DMZ[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.NATChangeKind:
		next, id, code := s.catalog.ApplyNAT(c.DeviceID, c.Scenario, natChange, oldNAT)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.NAT = &protocol.NATReceipt{Intent: natChange, RuleID: id, Revision: next.Revision}
			s.data.NAT[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.FirewallChangeKind:
		next, id, code := s.catalog.ApplyFirewall(c.DeviceID, c.Scenario, firewallChange, oldFirewall, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.Firewall = &protocol.FirewallReceipt{Intent: firewallChange, RuleID: id, Revision: next.Revision}
			s.data.Firewall[c.DeviceID] = next
		}
	case configuration:
		next, code := s.catalog.ApplyBridge(c.DeviceID, c.Kind, c.Scenario, bridgeChange, oldVLAN)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.Bridge = &protocol.BridgeReceipt{Intent: bridgeChange, Revision: next.L2Revision}
			s.data.VLAN[c.DeviceID] = next
		}
	case isInterface:
		next, code := s.catalog.ApplyInterfaceMTU(c.DeviceID, c.Scenario, interfaceChange, oldMTU)
		reply.Version, reply.Kind, reply.Result.Code = protocol.InterfaceVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.Interface = &protocol.InterfaceReceipt{InterfaceMTUChange: interfaceChange, Revision: next.Revision}
			s.data.InterfaceMTU[c.DeviceID] = next
		}
	default:
		next, code := s.catalog.Apply(protocol.Normalize(c), old)
		reply.Result.Code = code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.State = &next
			s.data.State[c.DeviceID] = next
		}
	}
	recordedBoot := c.Kind == "device.reboot" && reply.Outcome == "succeeded"
	oldBoot, hadBoot := s.data.DeviceBoots[c.DeviceID]
	if recordedBoot {
		if s.data.DeviceBoots == nil {
			s.data.DeviceBoots = make(map[string]bootReceipt)
		}
		s.data.DeviceBoots[c.DeviceID] = bootReceipt{
			DispatchID: c.DispatchID, RebootCount: reply.Result.State.RebootCount,
			BootedAt: s.resourceClock().UTC().Truncate(time.Microsecond),
		}
	}
	resetCounters := recordedBoot && s.catalog.HasInterfaceCounters(c.DeviceID) && s.data.InterfaceCounters.Baseline.ID != ""
	oldEpoch, hadEpoch := s.data.InterfaceCounters.Reboots[c.DeviceID]
	if resetCounters {
		if s.data.InterfaceCounters.Reboots == nil {
			s.data.InterfaceCounters.Reboots = make(map[string]cpe.CounterEpoch)
		}
		s.data.InterfaceCounters.Reboots[c.DeviceID] = cpe.NewCounterEpoch(s.interfaceCounterClock(), cpe.CounterReboot)
	}
	s.data.Journal[c.DispatchID] = recordedDispatch{RequestHash: hash, Reply: reply}
	oldLogs := s.recordLog(c.DeviceID, c.Kind, reply.Outcome)
	if err := s.save(); err != nil {
		if s.pendingDirectory {
			return protocol.Reply{}, Unavailable
		}
		delete(s.data.Journal, c.DispatchID)
		if recordedBoot {
			restoreEntry(s.data.DeviceBoots, c.DeviceID, oldBoot, hadBoot)
		}
		if resetCounters {
			restoreEntry(s.data.InterfaceCounters.Reboots, c.DeviceID, oldEpoch, hadEpoch)
		}
		if captureBefore != nil {
			s.data.CaptureArtifacts = captureBefore
		}
		if c.Kind == cpe.SNMPPollKind || c.Kind == cpe.SNMPChangeKind {
			restoreEntry(s.data.SNMPPolls, c.DeviceID, oldPoll, hadPoll)
		}
		if configuration && reply.Outcome == "succeeded" {
			switch c.Kind {
			case cpe.WANChangeKind:
				restoreEntry(s.data.WAN, c.DeviceID, oldWAN, hadWAN)
			case cpe.LANChangeKind:
				restoreEntry(s.data.LAN, c.DeviceID, oldLAN, hadLAN)
			case cpe.DNSChangeKind:
				restoreEntry(s.data.DNS, c.DeviceID, oldDNS, hadDNS)
			case cpe.RouteChangeKind:
				restoreEntry(s.data.Routes, c.DeviceID, oldRoute, hadRoute)
			case cpe.BGPChangeKind:
				restoreEntry(s.data.BGP, c.DeviceID, oldBGP, hadBGP)
			case cpe.WiFiChangeKind:
				restoreEntry(s.data.WiFi, c.DeviceID, oldWiFi, hadWiFi)
			case cpe.MobileChangeKind:
				restoreEntry(s.data.Mobile, c.DeviceID, oldMobile, hadMobile)
			case cpe.FirewallChangeKind:
				restoreEntry(s.data.Firewall, c.DeviceID, oldFirewall, hadFirewall)
			case cpe.NATChangeKind:
				restoreEntry(s.data.NAT, c.DeviceID, oldNAT, hadNAT)
			case cpe.DMZChangeKind:
				restoreEntry(s.data.DMZ, c.DeviceID, oldDMZ, hadDMZ)
			case cpe.VPNChangeKind:
				restoreEntry(s.data.VPN, c.DeviceID, oldVPN, hadVPN)
			case cpe.QoSChangeKind:
				restoreEntry(s.data.QoS, c.DeviceID, oldQoS, hadQoS)
			case cpe.TR069ChangeKind:
				restoreEntry(s.data.TR069, c.DeviceID, oldTR069, hadTR069)
			case cpe.SNMPChangeKind:
				restoreEntry(s.data.SNMPAgents, c.DeviceID, oldSNMP, hadSNMP)
			case cpe.ServiceAccessChangeKind:
				restoreEntry(s.data.ServiceAccess, c.DeviceID, oldService, hadService)
			default:
				restoreEntry(s.data.VLAN, c.DeviceID, oldVLAN, hadVLAN)
			}
		}
		if oldLogs == nil {
			delete(s.data.Logs, c.DeviceID)
		} else {
			s.data.Logs[c.DeviceID] = oldLogs
		}
		if known {
			s.data.State[c.DeviceID] = old
		} else {
			delete(s.data.State, c.DeviceID)
		}
		if hadMTU {
			s.data.InterfaceMTU[c.DeviceID] = oldMTU
		} else {
			delete(s.data.InterfaceMTU, c.DeviceID)
		}
		return protocol.Reply{}, Unavailable
	}
	return s.recordedReply(s.data.Journal[c.DispatchID])
}

func restoreEntry[T any](items map[string]T, id string, value T, existed bool) {
	if existed {
		items[id] = value
	} else {
		delete(items, id)
	}
}

// Status describes the application outcome independently of the HTTP response.
type Status int

const (
	// NoReply means the synthetic scenario has no confirmed receipt to return.
	NoReply Status = iota
	// Confirmed means the result is available from the durable journal.
	Confirmed
	// Conflict means the dispatch ID was reused for different input.
	Conflict
	// Unavailable means the journal could not confirm a durable result.
	Unavailable
	// InvalidRequest is a malformed versioned intent with no accepted effect.
	InvalidRequest
	// Expired means only the original dispatch tombstone remains.
	Expired
)

// Catalog returns the immutable capability binding shared by the wire routes and journal.
func (s *Store) Catalog() cpe.Catalog { return s.catalog }

// Interfaces returns the durable interface state without blocking on an in-flight write.
func (s *Store) Interfaces(id string) ([]cpe.Interface, bool) {
	if !s.mu.TryLock() {
		return nil, false
	}
	defer s.mu.Unlock()
	if s.pendingDirectory {
		return nil, false
	}
	observedAt := time.Now().UTC()
	if wan, supported := s.catalog.WAN(id, s.data.WAN[id], observedAt); supported {
		ports := make([]cpe.Interface, 0, len(wan.Ports)+1)
		for _, port := range wan.Ports {
			row := cpe.Interface{ID: port, Kind: "ethernet", Revision: wan.Revision, MTU: 1500,
				Link: "up", SpeedMbps: 1000, Addresses: []string{}}
			for _, channel := range wan.Channels {
				if channel.Interface == port && channel.EffectiveAddress != "" {
					row.Addresses = append(row.Addresses, channel.EffectiveAddress)
				}
			}
			ports = append(ports, row)
		}
		lan, _ := s.catalog.LAN(id, s.data.LAN[id], observedAt)
		local := cpe.Interface{ID: lan.Interface, Kind: "ethernet", Revision: lan.Revision, MTU: 1500,
			Link: "up", SpeedMbps: 1000, Addresses: []string{}}
		if lan.Config != nil {
			local.Addresses = append(local.Addresses, lan.Config.Address)
		}
		return append(ports, local), true
	}
	return s.catalog.Interfaces(id, s.data.InterfaceMTU[id]), true
}

// Lookup returns a detached durable receipt without executing the command.
func (s *Store) Lookup(id string) (protocol.Reply, Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmDirectory() != nil {
		return protocol.Reply{}, Unavailable
	}
	entry, ok := s.data.Journal[id]
	if !ok {
		return protocol.Reply{}, NoReply
	}
	return s.recordedReply(entry)
}

// VLAN returns a detached configuration only after the journal is durable.
func (s *Store) VLAN(id string) (snapshot cpe.VLANSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.VLANSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.VLAN(id, s.data.VLAN[id])
	return snapshot, supported, true
}

// Bridge returns a detached bridge and port snapshot only after journal durability.
func (s *Store) Bridge(id string) (snapshot cpe.BridgeSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.BridgeSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.Bridge(id, s.data.VLAN[id])
	return snapshot, supported, true
}

// WAN returns one snapshot of configured and observed wired uplinks.
func (s *Store) WAN(id string) (snapshot cpe.WANSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.WANSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.WAN(id, s.data.WAN[id], time.Now().UTC())
	return snapshot, supported, true
}

// LAN reads local addressing and leases after confirming journal durability.
func (s *Store) LAN(id string) (snapshot cpe.LANSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.LANSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.LAN(id, s.data.LAN[id], time.Now().UTC())
	return snapshot, supported, true
}

// DNS reads the latest confirmed static DNS configuration.
func (s *Store) DNS(id string) (snapshot cpe.DNSSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.DNSSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.DNS(id, s.data.DNS[id], time.Now().UTC())
	return snapshot, supported, true
}

// Routes reads configured and observed routing from a single durable journal snapshot.
func (s *Store) Routes(id string) (snapshot cpe.RouteSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.RouteSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.Routes(id, s.data.Routes[id], s.data.WAN[id], s.data.LAN[id], time.Now().UTC())
	return snapshot, supported, true
}

// RoutesWithBGP reads the common current table and peer from one durable journal observation.
func (s *Store) RoutesWithBGP(id string) (snapshot cpe.BGPRoutingSnapshot, supported, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.confirmDirectory(); err != nil {
		return cpe.BGPRoutingSnapshot{}, false, false
	}
	snapshot, supported = s.catalog.RoutesWithBGP(id, s.data.Routes[id], s.data.WAN[id], s.data.LAN[id], s.data.BGP[id], time.Now().UTC())
	return snapshot, supported, true
}
