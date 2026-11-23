package signals

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestHeartbeatConfirmation(t *testing.T) {
	at := time.Unix(1760000000, 0)
	event := message("alpha", 123, at)
	if event != message("alpha", 123, at) || event.EventID == message("beta", 123, at).EventID ||
		event.EventID == message("alpha", 124, at).EventID {
		t.Fatal("event identity is not stable and scoped")
	}
	for _, tc := range []struct {
		status int
		id     string
	}{
		{200, event.EventID},
		{200, "other"},
		{503, event.EventID},
	} {
		client := &http.Client{Transport: fakeTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != endpoint || req.Header.Get("Authorization") != "Bearer fixture" {
				t.Fatal("incorrect transport destination or credential")
			}
			body := fmt.Sprintf(`{"outcome":"stored","eventId":%q}`, tc.id)
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		var out bytes.Buffer
		err := send(context.Background(), client, "fixture", event, &out)
		ok := tc.status == 200 && tc.id == event.EventID
		if ok != (err == nil) || ok != (out.Len() > 0) {
			t.Errorf("status=%d id=%s err=%v printed=%t", tc.status, tc.id, err, out.Len() > 0)
		}
	}
}
