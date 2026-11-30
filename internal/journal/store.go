package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	Logs         map[string][]LogEntry       `json:"logs,omitempty"`
	State        map[string]cpe.State        `json:"state"`
	Journal      map[string]recordedDispatch `json:"journal"`
	InterfaceMTU map[string]cpe.InterfaceMTU `json:"interfaceMtu,omitempty"`
	VLAN         map[string]cpe.VLANState    `json:"vlan,omitempty"`
	WAN          map[string]cpe.WANState     `json:"wan,omitempty"`
}

// Store owns the actuator projection and its durable dispatch receipts.
type Store struct {
	catalog          cpe.Catalog
	mu               sync.Mutex
	path             string
	pendingDirectory bool
	syncDirectory    func(string) error
	data             document
}

// Open loads the existing receipt format and confirms its directory before use.
// An incomplete document fails closed, preserving its bytes for diagnosis.
func Open(path string, catalog cpe.Catalog) (*Store, error) {
	store := &Store{path: path, catalog: catalog, syncDirectory: syncCommandDirectory}
	store.data.InterfaceMTU = make(map[string]cpe.InterfaceMTU)
	store.data.VLAN = make(map[string]cpe.VLANState)
	store.data.WAN = make(map[string]cpe.WANState)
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
	if store.data.InterfaceMTU == nil || store.data.VLAN == nil || store.data.WAN == nil {
		return nil, errors.New("invalid simulator network state")
	}
	// A previous process may have exited after rename and before directory sync.
	store.pendingDirectory = true
	if err = store.confirmDirectory(); err != nil {
		return nil, fmt.Errorf("confirm simulator state: %w", err)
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
	var vlanChange cpe.VLANIntent
	var bridgeChange cpe.BridgeIntent
	var wanChange cpe.WANIntent
	if configuration {
		var valid bool
		switch c.Kind {
		case cpe.VLANChangeKind:
			vlanChange, valid = protocol.DecodeVLANIntent(c.Payload)
		case cpe.WANChangeKind:
			wanChange, valid = protocol.DecodeWANIntent(c.Payload)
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
		return existing.Reply.Clone(), Confirmed
	}
	if c.Scenario == "no_response" {
		return protocol.Reply{}, NoReply
	}
	old, known := s.data.State[c.DeviceID]
	oldMTU, hadMTU := s.data.InterfaceMTU[c.DeviceID]
	oldVLAN, hadVLAN := s.data.VLAN[c.DeviceID]
	oldWAN, hadWAN := s.data.WAN[c.DeviceID]
	reply := protocol.Reply{Version: protocol.Version, DispatchID: c.DispatchID, DeviceID: c.DeviceID,
		Outcome: "refused"}
	switch {
	case configuration && c.Kind == cpe.VLANChangeKind:
		next, code := s.catalog.ApplyVLAN(c.DeviceID, c.Scenario, vlanChange, oldVLAN)
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.VLAN = &protocol.VLANReceipt{Intent: vlanChange, Revision: next.L2Revision}
			s.data.VLAN[c.DeviceID] = next
		}
	case configuration && c.Kind == cpe.WANChangeKind:
		next, code := s.catalog.ApplyWAN(c.DeviceID, c.Scenario, wanChange, oldWAN, time.Now().UTC())
		reply.Version, reply.Kind, reply.Result.Code = protocol.ConfigVersion, c.Kind, code
		if code == "applied" {
			reply.Outcome = "succeeded"
			reply.Result.WAN = &protocol.WANReceipt{Intent: wanChange, Revision: next.Revision}
			s.data.WAN[c.DeviceID] = next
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
	s.data.Journal[c.DispatchID] = recordedDispatch{RequestHash: hash, Reply: reply}
	oldLogs := s.recordLog(c.DeviceID, c.Kind, reply.Outcome)
	if err := s.save(); err != nil {
		if s.pendingDirectory {
			return protocol.Reply{}, Unavailable
		}
		delete(s.data.Journal, c.DispatchID)
		if configuration && c.Kind == cpe.WANChangeKind && reply.Outcome == "succeeded" {
			if hadWAN {
				s.data.WAN[c.DeviceID] = oldWAN
			} else {
				delete(s.data.WAN, c.DeviceID)
			}
		} else if configuration && reply.Outcome == "succeeded" {
			if hadVLAN {
				s.data.VLAN[c.DeviceID] = oldVLAN
			} else {
				delete(s.data.VLAN, c.DeviceID)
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
	return reply.Clone(), Confirmed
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
	if wan, supported := s.catalog.WAN(id, s.data.WAN[id], time.Now().UTC()); supported {
		ports := make([]cpe.Interface, 0, len(wan.Ports))
		for _, id := range wan.Ports {
			row := cpe.Interface{ID: id, Kind: "ethernet", Revision: wan.Revision, MTU: 1500,
				Link: "up", SpeedMbps: 1000, Addresses: []string{}}
			for _, channel := range wan.Channels {
				if channel.Interface == id && channel.EffectiveAddress != "" {
					row.Addresses = append(row.Addresses, channel.EffectiveAddress)
				}
			}
			ports = append(ports, row)
		}
		return ports, true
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
	return entry.Reply.Clone(), Confirmed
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
