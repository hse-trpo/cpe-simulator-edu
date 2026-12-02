package cpe

// SystemMemory is the model's RAM allocation in bytes.
type SystemMemory struct {
	TotalBytes int64
	UsedBytes  int64
}

// SystemMemory reports the allocation model for a bound NMS-01 CPE.
func (c Catalog) SystemMemory(id string, state State, starting bool) (SystemMemory, bool) {
	if c.variant(id) == "" {
		return SystemMemory{}, false
	}
	const mib = 1 << 20
	used := int64(64 * mib)
	if state.FirmwareVersion != "" {
		used += 8 * mib
	}
	if state.NTP != nil && state.NTP.Enabled {
		used += 4 * mib
	}
	if starting {
		used += 16 * mib
	}
	return SystemMemory{TotalBytes: 256 * mib, UsedBytes: used}, true
}
