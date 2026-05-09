package forwarder

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestForwardSuccessReturnsUpstreamBody(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Equal(body, []byte(`{"image":"ok"}`)) {
			t.Errorf("upstream got body %q", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"parsed":true}`))
	}))
	t.Cleanup(upstream.Close)

	f, err := New(Config{
		Endpoint:   upstream.URL + "/v1/parse",
		Timeout:    2 * time.Second,
		MaxRetries: 0,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := f.Forward(context.Background(), Request{
		PathAndArgs: "/v1/parse",
		Body:        []byte(`{"image":"ok"}`),
	})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if resp.Status != http.StatusOK {
		t.Errorf("status = %d", resp.Status)
	}
	if string(resp.Body) != `{"parsed":true}` {
		t.Errorf("body = %s", resp.Body)
	}
}

func TestForwardTimesOutOnSlowUpstream(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(500 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
			return
		}
	}))
	t.Cleanup(upstream.Close)

	f, err := New(Config{
		Endpoint:   upstream.URL + "/v1/parse",
		Timeout:    50 * time.Millisecond,
		MaxRetries: 0,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = f.Forward(context.Background(), Request{
		PathAndArgs: "/v1/parse",
		Body:        []byte(`{}`),
	})
	if !errors.Is(err, ErrUpstreamTimeout) {
		t.Fatalf("want ErrUpstreamTimeout, got %v", err)
	}
}

func TestForwardRetriesTransientFailures(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	}))
	t.Cleanup(upstream.Close)

	f, err := New(Config{
		Endpoint:     upstream.URL + "/v1/parse",
		Timeout:      500 * time.Millisecond,
		MaxRetries:   3,
		RetryBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := f.Forward(context.Background(), Request{
		PathAndArgs: "/v1/parse",
		Body:        []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if resp.Status != http.StatusOK {
		t.Errorf("status = %d", resp.Status)
	}
	if got := attempts.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

func TestForwardSurfacesPermanent4xxWithoutRetry(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(upstream.Close)

	f, err := New(Config{
		Endpoint:     upstream.URL + "/v1/parse",
		Timeout:      500 * time.Millisecond,
		MaxRetries:   3,
		RetryBackoff: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	resp, err := f.Forward(context.Background(), Request{
		PathAndArgs: "/v1/parse",
		Body:        []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	if resp.Status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.Status)
	}
	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1 (no retry on 4xx)", got)
	}
}

func TestNewRejectsBadEndpoint(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		ep   string
	}{
		{name: "empty", ep: ""},
		{name: "no_scheme", ep: "127.0.0.1:8080/v1/parse"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(Config{Endpoint: tc.ep, Timeout: time.Second})
			if !errors.Is(err, ErrInvalidEndpoint) {
				t.Fatalf("want ErrInvalidEndpoint, got %v", err)
			}
		})
	}
}
