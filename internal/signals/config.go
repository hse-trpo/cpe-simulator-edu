package signals

import (
	"io"
	"net/http"
)

// Config supplies dependencies chosen by the process composition root.
type Config struct {
	AlphaToken, BetaToken string
	Client                *http.Client
	OpenCredential        func() (io.ReadCloser, error)
}
