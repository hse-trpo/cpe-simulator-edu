package signals

import (
	"io"
	"strings"
	"testing"
)

func TestEnrolledSourceIdentitySurvivesKeyRotation(t *testing.T) {
	const placement = "00000000-0000-4000-8000-000000000001.10000000-0000-4000-8000-000000000005"
	var previous string
	for _, digit := range []string{"a", "b"} {
		credential := "cpe.v1." + placement + "." + strings.Repeat(digit, 64)
		config := Config{OpenCredential: func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(credential + "\n")), nil
		}}
		token, identity, err := signalCredential("enrolled", config)
		if err != nil || token != credential {
			t.Fatal("the configured credential was not loaded")
		}
		if previous != "" && identity != previous {
			t.Fatal("rotation changed the event identity")
		}
		previous = identity
	}
}

func TestEnrolledSourceRejectsMalformedOrOversizedFile(t *testing.T) {
	for _, input := range []string{"x", strings.Repeat("x", 161)} {
		config := Config{OpenCredential: func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(input)), nil
		}}
		if token, identity, err := signalCredential("enrolled", config); err == nil || token != "" || identity != "" {
			t.Fatal("invalid input selected a signal identity")
		}
	}
}
