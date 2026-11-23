package signals

import "net/http"

// Config supplies dependencies chosen by the process composition root.
type Config struct {
	AlphaToken, BetaToken string
	Client                *http.Client
}
