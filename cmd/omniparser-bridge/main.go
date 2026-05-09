// Command omniparser-bridge is a small signed-HMAC proxy that lets
// MacBook agents call a wsl1-resident OmniParser worker without
// publishing the wsl1 endpoint on argv.
//
// The bridge is configured exclusively via environment variables so
// it composes cleanly with `runx` aliases on the caller side. See
// README.md for the full env reference and the deploy contract.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/nfsarch33/omniparser-bridge/internal/bridge"
	"github.com/nfsarch33/omniparser-bridge/internal/forwarder"
	"github.com/nfsarch33/omniparser-bridge/internal/lifecycle"
	"github.com/nfsarch33/omniparser-bridge/internal/signing"
)

const version = "0.1.0"

const (
	envPort         = "OMNIPARSER_BRIDGE_PORT"
	envSecret       = "OMNIPARSER_BRIDGE_SECRET"
	envEndpoint     = "OMNIPARSER_LOCAL_ENDPOINT"
	envReplay       = "OMNIPARSER_BRIDGE_REPLAY_SECONDS"
	envTimeout      = "OMNIPARSER_BRIDGE_TIMEOUT_SECONDS"
	envMaxRetries   = "OMNIPARSER_BRIDGE_MAX_RETRIES"
	envRetrySleep   = "OMNIPARSER_BRIDGE_RETRY_BACKOFF_MS"
	envShutdownSecs = "OMNIPARSER_BRIDGE_SHUTDOWN_SECONDS"
)

func main() {
	wantVersion := flag.Bool("version", false, "Print version and exit.")
	flag.Parse()
	if *wantVersion {
		fmt.Printf("omniparser-bridge %s\n", version)
		return
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if code := run(logger); code != 0 {
		os.Exit(code)
	}
}

func run(logger *slog.Logger) int {
	addr, err := loadAddr()
	if err != nil {
		logger.Error("config.bad_addr", "error", err)
		return 2
	}
	secret, err := loadSecret()
	if err != nil {
		logger.Error("config.bad_secret", "error", err)
		return 2
	}
	endpoint, err := loadEndpoint()
	if err != nil {
		logger.Error("config.bad_endpoint", "error", err)
		return 2
	}

	signer, err := signing.NewSigner(secret)
	if err != nil {
		logger.Error("signer.init_failed", "error", err)
		return 2
	}
	fwd, err := forwarder.New(forwarder.Config{
		Endpoint:     endpoint,
		Timeout:      durationFromEnv(envTimeout, 30*time.Second),
		MaxRetries:   intFromEnv(envMaxRetries, 0),
		RetryBackoff: durationFromEnvMillis(envRetrySleep, 200*time.Millisecond),
	})
	if err != nil {
		logger.Error("forwarder.init_failed", "error", err)
		return 2
	}

	server := bridge.New(bridge.Config{
		Signer:       signer,
		Forwarder:    fwd,
		ReplayWindow: durationFromEnv(envReplay, 60*time.Second),
		Logger:       logger,
	})

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	manager := lifecycle.New(logger, durationFromEnv(envShutdownSecs, 30*time.Second))
	manager.Register("http-server", lifecycle.CloserFunc(func(ctx context.Context) error {
		return httpSrv.Shutdown(ctx)
	}))

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	logger.Info("bridge.starting", "addr", addr, "version", version)
	if err := manager.Run(ctx, func(ctx context.Context) error {
		err := httpSrv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}); err != nil {
		logger.Error("bridge.run_error", "error", err)
		return 1
	}
	logger.Info("bridge.stopped")
	return 0
}

func loadAddr() (string, error) {
	port := strDefault(os.Getenv(envPort), "8090")
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("invalid %s=%q: %w", envPort, port, err)
	}
	return ":" + port, nil
}

func loadSecret() ([]byte, error) {
	raw := os.Getenv(envSecret)
	if raw == "" {
		return nil, fmt.Errorf("%s must be set (>=32 bytes)", envSecret)
	}
	return []byte(raw), nil
}

func loadEndpoint() (string, error) {
	raw := os.Getenv(envEndpoint)
	if raw == "" {
		return "", fmt.Errorf("%s must be set (e.g. http://127.0.0.1:8501/v1/parse)", envEndpoint)
	}
	return raw, nil
}

func strDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func durationFromEnv(name string, fallback time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		return fallback
	}
	return time.Duration(secs) * time.Second
}

func durationFromEnvMillis(name string, fallback time.Duration) time.Duration {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return fallback
	}
	return time.Duration(ms) * time.Millisecond
}

func intFromEnv(name string, fallback int) int {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return fallback
	}
	return v
}
