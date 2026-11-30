package signals

import (
	"errors"
	"io"
	"regexp"
	"strings"
)

const deviceUUID = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var enrolledCredential = regexp.MustCompile(`^cpe\.v1\.(` + deviceUUID + `)\.(` + deviceUUID + `)\.[0-9a-f]{64}$`)

func signalCredential(source string, config Config) (string, string, error) {
	var token string
	switch source {
	case "alpha":
		token = config.AlphaToken
	case "beta":
		token = config.BetaToken
	case "enrolled":
		return readEnrolledCredential(config)
	default:
		return "", "", errors.New("unknown signal source")
	}
	if len(token) != 48 {
		return "", "", errors.New("missing simulator credential configuration")
	}
	return token, source, nil
}

func readEnrolledCredential(config Config) (string, string, error) {
	if config.OpenCredential == nil {
		return "", "", errors.New("missing enrolled signal credential file")
	}
	file, err := config.OpenCredential()
	if err != nil {
		return "", "", errors.New("cannot open enrolled signal credential file")
	}
	defer file.Close()
	const maximumBytes = 160
	data, err := io.ReadAll(io.LimitReader(file, maximumBytes+1))
	if err != nil || len(data) > maximumBytes {
		return "", "", errors.New("cannot read enrolled signal credential")
	}
	token := strings.TrimSpace(string(data))
	parts := enrolledCredential.FindStringSubmatch(token)
	if parts == nil {
		return "", "", errors.New("invalid enrolled signal credential")
	}
	// The identity is stable across key rotation so emitted event IDs are too.
	return token, parts[1] + "/" + parts[2], nil
}
