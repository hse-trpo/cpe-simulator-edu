package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nms.local/simulator/internal/cpe"
	"nms.local/simulator/internal/journal"
	"nms.local/simulator/internal/signals"
	"nms.local/simulator/internal/simhttp"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 1 && args[0] == "acs" {
		return simhttp.ServeModelACS(ctx, os.Getenv("NMS_MODEL_ACS_TOKEN"), os.Getenv("NMS_MODEL_ACS_OUTCOME"))
	}
	signalsConfig := signals.Config{
		AlphaToken: os.Getenv("NMS_ALPHA_DEVICE_TOKEN"), BetaToken: os.Getenv("NMS_BETA_DEVICE_TOKEN"),
		OpenCredential: func() (io.ReadCloser, error) {
			return os.Open(os.Getenv("NMS_SIM_SIGNAL_CREDENTIAL_FILE"))
		},
		Client: &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
	}

	defer signalsConfig.Client.CloseIdleConnections()
	if len(args) > 0 && args[0] == "observation" {
		return signals.RunObservation(ctx, args[1:], os.Stdout, signalsConfig)
	}
	if len(args) != 1 || args[0] != "serve" {
		return signals.RunHeartbeat(ctx, args, os.Stdout, signalsConfig)
	}
	token := os.Getenv("NMS_COMMAND_TOKEN")
	if len(token) != 64 {
		return errors.New("missing command service credential")
	}
	var catalog cpe.Catalog
	if path := os.Getenv("NMS_SIM_PROFILES_FILE"); path != "" {
		file, err := os.Open(path)
		if err != nil {
			return errors.New("cannot open simulator profile manifest")
		}
		catalog, err = cpe.ReadCatalog(file)
		file.Close()
		if err != nil {
			return err
		}
	}
	store, err := journal.Open("/var/lib/simulator/commands.json", catalog)
	if err != nil {
		return err
	}
	if err := store.EnableInterfaceCounters(); err != nil {
		return err
	}
	if modelToken := os.Getenv("NMS_MODEL_ACS_TOKEN"); modelToken != "" {
		if len(modelToken) != 64 {
			return errors.New("invalid model ACS credential")
		}
		if path := os.Getenv("NMS_SIM_TR069_CLOCK_FILE"); path != "" {
			if err := store.UseTR069FixtureClock(path); err != nil {
				return err
			}
		}
		store.EnableTR069()
		go simhttp.RunModelInform(ctx, store, modelToken, func(_ error) {
			fmt.Fprintln(os.Stderr, "TR-069 journal update failed")
		})
	}
	server := &http.Server{Addr: ":8081", Handler: simhttp.NewHandler(token, store),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 4 * time.Second, IdleTimeout: 15 * time.Second}
	served := make(chan error, 1)
	go func() { served <- server.ListenAndServe() }()
	retention := time.NewTicker(15 * time.Second)
	defer retention.Stop()
	for {
		select {
		case <-retention.C:
			if err := store.PurgeExpiredCaptures(); err != nil {
				fmt.Fprintln(os.Stderr, "capture retention cleanup failed")
			}
		case err := <-served:
			return err
		case <-ctx.Done():
			drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := server.Shutdown(drain); err != nil {
				_ = server.Close()
				return err
			}
			err := <-served
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		}
	}
}
