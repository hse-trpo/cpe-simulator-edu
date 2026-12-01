package simhttp

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"nms.local/simulator/internal/cpe"
)

const endpoint = "http://model-acs:8082/inform/v1"

type Journal interface {
	DueTR069() ([]cpe.TR069Inform, error)
	FinishTR069(cpe.TR069Reply) error
}

func decode(body io.Reader, target any) bool {
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}

// ModelACSHandler chooses an outcome independently of the payload supplied by the device.
func ModelACSHandler(token, outcome string) (http.Handler, error) {
	if len(token) != 64 || (outcome != "answered" && outcome != "refused" && outcome != "silent") {
		return nil, errors.New("invalid model ACS configuration")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /inform/v1", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var inform cpe.TR069Inform
		if !decode(http.MaxBytesReader(w, r.Body, 4096), &inform) || !inform.Valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if outcome == "silent" {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cpe.TR069Reply{Inform: inform, Outcome: outcome})
	})
	return mux, nil
}

// RunModelInform schedules Inform attempts independently of requests to the command service.
func RunModelInform(ctx context.Context, store Journal, token string, report func(error)) {
	client := &http.Client{Timeout: cpe.TR069ReplyWindow,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			attempts, err := store.DueTR069()
			if err != nil {
				report(err)
				continue
			}
			var group sync.WaitGroup
			for _, attempt := range attempts {
				group.Go(func() {
					if reply, ok := deliver(ctx, client, token, attempt); ok {
						if err := store.FinishTR069(reply); err != nil {
							report(err)
						}
					}
				})
			}
			group.Wait()
		}
	}
}

func deliver(ctx context.Context, client *http.Client, token string, attempt cpe.TR069Inform) (cpe.TR069Reply, bool) {
	var reply cpe.TR069Reply
	body, err := json.Marshal(attempt)
	if err != nil {
		return reply, false
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return reply, false
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return reply, false
	}
	defer response.Body.Close()
	ok := response.StatusCode == http.StatusOK &&
		strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") &&
		decode(io.LimitReader(response.Body, 4097), &reply)
	return reply, ok
}

// ServeModelACS runs the isolated model responder until the process shuts down.
func ServeModelACS(ctx context.Context, token, outcome string) error {
	if outcome == "" {
		outcome = "answered"
	}
	handler, err := ModelACSHandler(token, outcome)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: ":8082", Handler: handler, ReadHeaderTimeout: time.Second,
		ReadTimeout: 2 * time.Second, WriteTimeout: 4 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
