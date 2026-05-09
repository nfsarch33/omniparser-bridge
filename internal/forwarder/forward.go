// Package forwarder copies signed POST requests through to the local
// OmniParser worker process. It owns the upstream HTTP client, the
// per-request timeout budget, and the retry policy for transient
// 5xx / network errors.
//
// The forwarder is deliberately small: every other resilience concern
// (rate limiting, signature verification, audit logging) lives in
// the bridge server so the forwarder remains a single-purpose adapter
// that is easy to swap when the OmniParser deploy shape changes.
package forwarder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Sentinel errors. ErrUpstreamTimeout is returned when the upstream
// fails to respond inside the configured Timeout. Callers should map
// it to HTTP 504 Gateway Timeout.
var (
	ErrInvalidEndpoint = errors.New("forwarder: invalid endpoint")
	ErrUpstreamTimeout = errors.New("forwarder: upstream timeout")
)

// Config is the construction-time configuration for a Forwarder.
type Config struct {
	// Endpoint is the absolute URL of the local OmniParser HTTP
	// surface, e.g. "http://127.0.0.1:8501/v1/parse".
	Endpoint string
	// Timeout is the per-request budget. Default 30 s when zero.
	Timeout time.Duration
	// MaxRetries caps the retry attempts on transient upstream
	// failures (network errors + 5xx). 0 means no retries.
	MaxRetries int
	// RetryBackoff is the fixed delay between retries. Default 200 ms
	// when zero.
	RetryBackoff time.Duration
	// Client overrides the underlying http.Client. Tests use this to
	// swap in a deterministic transport. Production callers leave
	// nil and Forwarder builds its own.
	Client *http.Client
}

// Request models the inbound proxied call. Headers carries everything
// other than the signature envelope (which the bridge server strips
// before calling the forwarder).
type Request struct {
	PathAndArgs string
	Body        []byte
	Headers     http.Header
}

// Response is the upstream's response copied into memory.
type Response struct {
	Status  int
	Body    []byte
	Headers http.Header
}

// Forwarder is the tiny adapter described in the package doc.
type Forwarder struct {
	cfg    Config
	client *http.Client
}

// New constructs a Forwarder. Returns ErrInvalidEndpoint when the
// endpoint is empty or missing a scheme so callers fail loudly at
// boot rather than at first request.
func New(cfg Config) (*Forwarder, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, fmt.Errorf("%w: empty", ErrInvalidEndpoint)
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidEndpoint, err.Error())
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: must include scheme + host", ErrInvalidEndpoint)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.RetryBackoff <= 0 {
		cfg.RetryBackoff = 200 * time.Millisecond
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	return &Forwarder{cfg: cfg, client: client}, nil
}

// Forward proxies one inbound request to the OmniParser endpoint.
// Retries are applied to network errors and 5xx responses up to
// MaxRetries times. 4xx responses are surfaced verbatim because they
// represent client-fault input that retrying cannot fix.
func (f *Forwarder) Forward(ctx context.Context, req Request) (Response, error) {
	var lastErr error
	attempts := f.cfg.MaxRetries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		resp, retryable, err := f.attempt(ctx, req)
		if err == nil && !retryable {
			return resp, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("forwarder: upstream status %d", resp.Status)
		}
		if !retryable || attempt+1 == attempts {
			if err != nil {
				return Response{}, err
			}
			return resp, nil
		}
		select {
		case <-time.After(f.cfg.RetryBackoff):
		case <-ctx.Done():
			return Response{}, ctx.Err()
		}
	}
	return Response{}, lastErr
}

// attempt issues a single upstream call and reports whether the
// outcome is retryable.
func (f *Forwarder) attempt(ctx context.Context, req Request) (Response, bool, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, f.cfg.Endpoint, bytes.NewReader(req.Body))
	if err != nil {
		return Response{}, false, fmt.Errorf("forwarder: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", contentTypeOr(req.Headers, "application/json"))
	for k, vs := range req.Headers {
		if strings.HasPrefix(strings.ToLower(k), "x-ombridge-") {
			continue
		}
		if strings.EqualFold(k, "Content-Type") {
			continue
		}
		for _, v := range vs {
			httpReq.Header.Add(k, v)
		}
	}

	resp, err := f.client.Do(httpReq)
	if err != nil {
		if isTimeoutErr(err) || errors.Is(err, context.DeadlineExceeded) {
			return Response{}, true, fmt.Errorf("%w: %s", ErrUpstreamTimeout, err.Error())
		}
		return Response{}, true, fmt.Errorf("forwarder: do: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return Response{}, true, fmt.Errorf("forwarder: read upstream: %w", err)
	}
	out := Response{Status: resp.StatusCode, Body: body, Headers: resp.Header.Clone()}
	if resp.StatusCode >= 500 {
		return out, true, nil
	}
	return out, false, nil
}

func contentTypeOr(h http.Header, fallback string) string {
	if h == nil {
		return fallback
	}
	if v := h.Get("Content-Type"); v != "" {
		return v
	}
	return fallback
}

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	type timeouter interface{ Timeout() bool }
	var to timeouter
	if errors.As(err, &to) && to.Timeout() {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "timeout")
}
