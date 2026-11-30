package cpe

import (
	"slices"
	"strings"
	"testing"
)

const configuredID = "9a400000-0000-4000-8000-000000000033"

func TestCatalogSharesTheConfiguredBehavior(t *testing.T) {
	for _, mode := range []string{"basic", "ethernet"} {
		catalog, err := ReadCatalog(strings.NewReader(manifestVersion + "\n" + configuredID + "\t" + mode + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		profile, kinds := catalog.CommandProfile(configuredID)
		if profile != commandProfile || !slices.Contains(kinds, "diagnostic.ping") {
			t.Fatalf("profile=%q commands=%v", profile, kinds)
		}
		outcome, err := catalog.Probe(configuredID, "success")
		if err != nil || outcome.Outcome != "succeeded" {
			t.Fatalf("outcome=%+v err=%v", outcome, err)
		}
		_, result := catalog.Apply(Command{DeviceID: configuredID, Kind: "device.reboot"}, State{})
		if result != "applied" {
			t.Fatal(result)
		}
		_, result = catalog.ApplyInterfaceMTU(configuredID, "success", InterfaceMTUChange{"lan1", 1, 1420}, InterfaceMTU{})
		ethernet := mode == "ethernet"
		if (result == "applied") != ethernet || (len(catalog.Interfaces(configuredID, InterfaceMTU{})) != 0) != ethernet ||
			slices.Contains(kinds, InterfaceMTUKind) != ethernet {
			t.Fatalf("inconsistent interface capability for %s", mode)
		}
	}
}

func TestCatalogRejectsInvalidManifest(t *testing.T) {
	valid := configuredID + "\tbasic\n"
	for _, content := range []string{
		"", "nms-sim-profiles/2\n" + valid, manifestVersion + "\n" + valid + valid,
		manifestVersion + "\n" + alphaDeviceID + "\tbasic\n",
		manifestVersion + "\n" + configuredID + "\tother\n",
		manifestVersion + "\n" + configuredID + "\tbasic\textra\n",
		manifestVersion + "\n" + strings.Repeat("x", maxManifestBytes+1),
	} {
		if _, err := ReadCatalog(strings.NewReader(content)); err == nil {
			t.Fatal("invalid simulator manifest was accepted")
		}
	}
}
