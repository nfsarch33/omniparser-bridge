package bridge

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/nfsarch33/omniparser-bridge/internal/forwarder"
	"github.com/nfsarch33/omniparser-bridge/internal/signing"
)

func TestHealthzReturnsOK(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestParseAcceptsValidSignature(t *testing.T) {
	t.Parallel()
	upstreamHits := make(chan []byte, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		upstreamHits <- buf
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"parsed":true}`))
	}))
	t.Cleanup(upstream.Close)

	fwd, err := forwarder.New(forwarder.Config{Endpoint: upstream.URL + "/v1/parse", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("forwarder.New: %v", err)
	}
	signer := newTestSigner(t)
	server := New(Config{
		Signer:       signer,
		Forwarder:    fwd,
		ReplayWindow: time.Minute,
		Now:          func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})

	body := []byte(`{"image":"data:image/png;base64,xx"}`)
	envelope, _ := signer.Sign(signing.SignInput{
		Body:        body,
		PathAndArgs: "/v1/parse",
		IssuedAt:    time.Unix(1700000000, 0).UTC(),
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/parse", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerIssuedAt, strconv.FormatInt(envelope.IssuedAt.Unix(), 10))
	req.Header.Set(headerSignature, envelope.Signature)
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); got != `{"parsed":true}` {
		t.Errorf("body = %s", got)
	}
	select {
	case <-upstreamHits:
	case <-time.After(time.Second):
		t.Fatalf("upstream never received the proxied request")
	}
}

func TestParseRejectsTamperedBody(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, nil)
	signer := server.cfg.Signer

	envelope, _ := signer.Sign(signing.SignInput{
		Body:        []byte(`{"a":1}`),
		PathAndArgs: "/v1/parse",
		IssuedAt:    time.Unix(1700000000, 0).UTC(),
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/parse", bytes.NewReader([]byte(`{"a":2}`))) // tampered
	req.Header.Set(headerIssuedAt, strconv.FormatInt(envelope.IssuedAt.Unix(), 10))
	req.Header.Set(headerSignature, envelope.Signature)
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestParseRejectsMissingHeaders(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/parse", bytes.NewReader([]byte(`{}`)))
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestParseRejectsStaleEnvelope(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	now := time.Unix(1700000300, 0).UTC()
	server := New(Config{
		Signer:       signer,
		Forwarder:    noopForwarder(t),
		ReplayWindow: time.Minute,
		Now:          func() time.Time { return now },
	})

	envelope, _ := signer.Sign(signing.SignInput{
		Body:        []byte(`{}`),
		PathAndArgs: "/v1/parse",
		IssuedAt:    time.Unix(1700000000, 0).UTC(), // 5 min stale
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/parse", bytes.NewReader([]byte(`{}`)))
	req.Header.Set(headerIssuedAt, strconv.FormatInt(envelope.IssuedAt.Unix(), 10))
	req.Header.Set(headerSignature, envelope.Signature)
	server.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func newTestServer(t *testing.T, fwd *forwarder.Forwarder) *Server {
	t.Helper()
	if fwd == nil {
		fwd = noopForwarder(t)
	}
	signer := newTestSigner(t)
	return New(Config{
		Signer:       signer,
		Forwarder:    fwd,
		ReplayWindow: time.Minute,
		Now:          func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})
}

func newTestSigner(t *testing.T) *signing.Signer {
	t.Helper()
	key := bytes.Repeat([]byte("a"), 32)
	signer, err := signing.NewSigner(key)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return signer
}

func noopForwarder(t *testing.T) *forwarder.Forwarder {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	}))
	t.Cleanup(upstream.Close)
	fwd, err := forwarder.New(forwarder.Config{Endpoint: upstream.URL + "/v1/parse", Timeout: time.Second})
	if err != nil {
		t.Fatalf("forwarder.New: %v", err)
	}
	return fwd
}

var _ = context.Background
