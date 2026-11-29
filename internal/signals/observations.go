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
	"strconv"
	"time"
)

const observationVersion = "nms-edu-observation/1"

// RunObservation parses the observation flags and submits a signal with the configured client.
func RunObservation(ctx context.Context, args []string, out io.Writer, config Config) error {
	flags := flag.NewFlagSet("observation", flag.ContinueOnError)
	source := flags.String("source", "alpha", "alpha or beta")
	seq := flags.Int64("seq", 0, "positive observation sequence")
	kind := flags.String("kind", "cpu.sample", "cpu.sample, link.up or link.down")
	cpu := flags.String("cpu", "missing", "percent or missing")
	eventTime := flags.String("event-at", "", "RFC3339 event time")
	if err := flags.Parse(args); err != nil {
		return err
	}
	eventAt, err := time.Parse(time.RFC3339Nano, *eventTime)
	if err != nil || *seq < 1 || flags.NArg() > 0 {
		return errors.New("invalid sequence or timestamp")
	}
	var token string
	switch *source {
	case "alpha":
		token = config.AlphaToken
	case "beta":
		token = config.BetaToken
	}
	if len(token) != 48 {
		return errors.New("unknown source or missing credential")
	}
	switch *kind {
	case "cpu.sample", "link.up", "link.down":
	default:
		return errors.New("unknown observation kind")
	}
	var value *int
	if *cpu != "missing" {
		n, err := strconv.Atoi(*cpu)
		if err != nil || n < 0 || n > 100 || *kind != "cpu.sample" {
			return errors.New("invalid CPU percentage")
		}
		value = &n
	}
	sample := message("observation/"+*source, *seq, eventAt)
	payload, err := json.Marshal(map[string]any{"version": observationVersion, "eventId": sample.EventID,
		"sequence": sample.Sequence, "kind": *kind, "cpuPercent": value, "eventAt": sample.EventAt})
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
