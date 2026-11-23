package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const endpoint = "http://api:8080/gateway/v1/heartbeat"
const version = "nms-edu-heartbeat/1"

type heartbeat struct {
	Version  string    `json:"version"`
	EventID  string    `json:"eventId"`
	Sequence int64     `json:"sequence"`
	EventAt  time.Time `json:"eventAt"`
}

func message(source string, seq int64, eventAt time.Time) heartbeat {
	key := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", source, seq)))
	key[6] = key[6]&0x0f | 0x40
	key[8] = key[8]&0x3f | 0x80
	id := fmt.Sprintf("%x-%x-%x-%x-%x", key[:4], key[4:6], key[6:8], key[8:10], key[10:16])
	return heartbeat{version, id, seq, eventAt.UTC().Truncate(time.Microsecond)}
}

func send(ctx context.Context, client *http.Client, token string, event heartbeat, out io.Writer) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("transport failed; outcome unknown: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return err
	}
	if len(body) > 4096 {
		return errors.New("oversized response; outcome unknown")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("heartbeat not confirmed: HTTP %d (%s)", resp.StatusCode, bytes.TrimSpace(body))
	}
	var ack struct {
		EventID string `json:"eventId"`
		Outcome string `json:"outcome"`
	}
	if err := json.Unmarshal(body, &ack); err != nil || ack.EventID != event.EventID {
		return errors.New("invalid confirmation; outcome unknown")
	}
	switch ack.Outcome {
	case "stored", "duplicate", "stale":
		_, err := fmt.Fprintf(out, "%s\n", bytes.TrimSpace(body))
		return err
	default:
		return errors.New("unrecognized confirmation; outcome unknown")
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("simulator", flag.ContinueOnError)
	source := flags.String("source", "alpha", "registered source: alpha or beta")
	seq := flags.Int64("seq", 0, "positive sequence (required)")
	eventTime := flags.String("event-at", "", "RFC3339 event timestamp (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	var credentialName string
	switch *source {
	case "alpha":
		credentialName = "NMS_ALPHA_DEVICE_TOKEN"
	case "beta":
		credentialName = "NMS_BETA_DEVICE_TOKEN"
	default:
		return errors.New("unknown fixture source")
	}
	token := os.Getenv(credentialName)
	if len(token) != 48 {
		return errors.New("missing simulator credential configuration")
	}
	eventAt, err := time.Parse(time.RFC3339Nano, *eventTime)
	if err != nil || *seq < 1 || flags.NArg() != 0 {
		return errors.New("expected -seq with a positive number and -event-at with RFC3339 time")
	}
	client := &http.Client{
		Timeout: 6 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{},
	}
	return send(ctx, client, token, message(*source, *seq, eventAt), out)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "observation" {
		if err := runObservation(context.Background(), os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "serve" {
		if err := serveCommands(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
