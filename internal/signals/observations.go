package signals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const observationVersion = "nms-edu-observation/1"
const temperatureVersion = "nms-edu-temperature/1"

var temperaturePattern = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,3})(\.[0-9]{1,2})?$`)

// RunObservation parses the observation flags and submits a signal with the configured client.
func RunObservation(ctx context.Context, args []string, out io.Writer, config Config) error {
	flags := flag.NewFlagSet("observation", flag.ContinueOnError)
	source := flags.String("source", "alpha", "alpha, beta or enrolled")
	seq := flags.Int64("seq", 0, "positive observation sequence")
	kind := flags.String("kind", "cpu.sample", "cpu.sample, link.up, link.down or temperature.sample")
	cpu := flags.String("cpu", "missing", "percent or missing")
	temperature := flags.String("temperature-c", "missing", "degrees Celsius or missing")
	eventTime := flags.String("event-at", "", "RFC3339 event time")
	if err := flags.Parse(args); err != nil {
		return err
	}
	eventAt, err := time.Parse(time.RFC3339Nano, *eventTime)
	if err != nil || *seq < 1 || flags.NArg() > 0 {
		return errors.New("invalid sequence or timestamp")
	}
	switch *kind {
	case "cpu.sample", "link.up", "link.down", "temperature.sample":
	default:
		return errors.New("unknown observation kind")
	}
	if *kind != "temperature.sample" && *temperature != "missing" {
		return errors.New("temperature requires temperature.sample")
	}
	var value *int
	if *cpu != "missing" {
		n, err := strconv.Atoi(*cpu)
		if err != nil || n < 0 || n > 100 || *kind != "cpu.sample" {
			return errors.New("invalid CPU percentage")
		}
		value = &n
	}
	token, identity, err := signalCredential(*source, config)
	if err != nil {
		return err
	}
	namespace := "observation/"
	version := observationVersion
	measurement := map[string]any{"cpuPercent": value}
	if *kind == "temperature.sample" {
		namespace = "temperature/"
		version = temperatureVersion
		var reading json.RawMessage = []byte("null")
		if *temperature != "missing" {
			degrees, err := strconv.ParseFloat(*temperature, 64)
			if err != nil || !temperaturePattern.MatchString(*temperature) || degrees < -273.15 || degrees > 1000 {
				return errors.New("invalid temperature in degrees Celsius")
			}
			reading = []byte(*temperature)
		}
		measurement = map[string]any{"temperatureC": reading}
	}
	sample := message(namespace+identity, *seq, eventAt)
	measurement["version"] = version
	measurement["eventId"] = sample.EventID
	measurement["sequence"] = sample.Sequence
	measurement["kind"] = *kind
	measurement["eventAt"] = sample.EventAt
	payload, err := json.Marshal(measurement)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://api:8080/gateway/v1/observations", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := config.Client.Do(req)
	if err != nil {
		return fmt.Errorf("observation not confirmed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("observation not confirmed: HTTP %d", resp.StatusCode)
	}
	const maxConfirmationBytes = 4096
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxConfirmationBytes+1))
	if err != nil {
		return fmt.Errorf("read observation confirmation; outcome unknown: %w", err)
	}
	if len(body) > maxConfirmationBytes {
		return errors.New("oversized observation confirmation; outcome unknown")
	}
	var ack struct {
		EventID string `json:"eventId"`
		Outcome string `json:"outcome"`
	}
	if json.Unmarshal(body, &ack) != nil || ack.EventID != sample.EventID {
		return errors.New("observation confirmation mismatch")
	}
	switch ack.Outcome {
	case "stored", "duplicate", "stale":
		return json.NewEncoder(out).Encode(ack)
	default:
		return errors.New("unrecognized observation outcome")
	}
}
