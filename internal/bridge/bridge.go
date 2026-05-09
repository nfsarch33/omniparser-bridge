// Package bridge wires the signing verifier and the OmniParser
// forwarder behind a tiny HTTP surface. The server intentionally
// exposes the smallest contract that satisfies the v2.10.1 plan:
//
//	GET  /healthz   -- liveness probe (200 OK).
//	POST /v1/parse  -- signed proxy to the local OmniParser worker.
//
// Each non-healthz request must carry the X-OmniBridge-Issued-At and
// X-OmniBridge-Signature headers; the bridge verifies the envelope
// (HMAC + replay window) before any I/O is performed against the
// upstream so an attacker cannot consume OmniParser CPU by feeding
// malformed but well-shaped requests.
package bridge

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/nfsarch33/omniparser-bridge/internal/forwarder"
	"github.com/nfsarch33/omniparser-bridge/internal/signing"
)

// Header names. The X-OmniBridge prefix avoids colliding with
// upstream OmniParser headers and stays grep-friendly in logs.
const (
	headerIssuedAt  = "X-OmniBridge-Issued-At"
	headerSignature = "X-OmniBridge-Signature"
)

// MaxBodyBytes caps each inbound request body. OmniParser requests
// carry small base64 payloads; 8 MiB is generous and shields the
// bridge from accidental large-blob denial-of-service.
const MaxBodyBytes = 8 << 20

// Config wires every dependency. All fields are required.
type Config struct {
	Signer       *signing.Signer
	Forwarder    *forwarder.Forwarder
	ReplayWindow time.Duration
	Logger       *slog.Logger
	Now          func() time.Time
}

// Server is the HTTP surface.
type Server struct {
	cfg Config
}

// New constructs a Server. Defaults: ReplayWindow=60s, Logger=slog.Default,
// Now=time.Now.UTC.
func New(cfg Config) *Server {
	if cfg.ReplayWindow <= 0 {
		cfg.ReplayWindow = 60 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Server{cfg: cfg}
}

// Handler returns the http.Handler. Callers can wrap with
// observability middleware (e.g. otelhttp) before binding to a
// listener.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/v1/parse", s.handleParse)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleParse(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	issuedAt, sig, err := readSigHeaders(r)
	if err != nil {
		s.cfg.Logger.Warn("bridge.headers_missing", "error", err.Error(), "path", r.URL.Path)
		http.Error(w, "missing or malformed signature headers", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	pathAndArgs := r.URL.Path
	if r.URL.RawQuery != "" {
		pathAndArgs += "?" + r.URL.RawQuery
	}

	if _, err := s.cfg.Signer.Verify(signing.VerifyInput{
		Body:         body,
		PathAndArgs:  pathAndArgs,
		IssuedAt:     issuedAt,
		Signature:    sig,
		Now:          s.cfg.Now(),
		ReplayWindow: s.cfg.ReplayWindow,
	}); err != nil {
		s.cfg.Logger.Warn("bridge.signature_rejected", "error", err.Error(), "path", pathAndArgs)
		http.Error(w, classifySigError(err), http.StatusUnauthorized)
		return
	}

	resp, err := s.cfg.Forwarder.Forward(r.Context(), forwarder.Request{
		PathAndArgs: pathAndArgs,
		Body:        body,
		Headers:     r.Header,
	})
	if err != nil {
		s.cfg.Logger.Error("bridge.forward_failed", "error", err.Error(), "path", pathAndArgs)
		if errors.Is(err, forwarder.ErrUpstreamTimeout) {
			http.Error(w, "upstream timeout", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "upstream failure", http.StatusBadGateway)
		return
	}
	for k, vs := range resp.Headers {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
}

func readSigHeaders(r *http.Request) (time.Time, string, error) {
	rawTS := r.Header.Get(headerIssuedAt)
	if rawTS == "" {
		return time.Time{}, "", errors.New("missing issued-at header")
	}
	secs, err := strconv.ParseInt(rawTS, 10, 64)
	if err != nil {
		return time.Time{}, "", errors.New("issued-at header is not a unix timestamp")
	}
	sig := r.Header.Get(headerSignature)
	if sig == "" {
		return time.Time{}, "", errors.New("missing signature header")
	}
	return time.Unix(secs, 0).UTC(), sig, nil
}

func classifySigError(err error) string {
	switch {
	case errors.Is(err, signing.ErrSignatureMismatch):
		return "signature mismatch"
	case errors.Is(err, signing.ErrReplayWindowExceeded):
		return "replay window exceeded"
	case errors.Is(err, signing.ErrSignatureMalformed):
		return "signature malformed"
	default:
		return "signature verification failed"
	}
}
