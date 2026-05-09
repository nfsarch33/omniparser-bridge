// Package lifecycle inlines the v2.10.0 ecommerce-stack
// lifecycle.Manager pattern into the omniparser-bridge so the bridge
// reaps cleanly on SIGTERM/SIGINT without taking on a dependency on
// the ecommerce module.
//
// The contract is identical: callers Register a Closer per
// dependency, then call Run with the long-lived workload (the HTTP
// server). On signal or workload exit, every Closer is invoked in
// reverse order with a shared shutdown deadline. Errors are joined
// via errors.Join.
package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Closer matches the ecommerce-stack contract.
type Closer interface {
	Close(ctx context.Context) error
}

// CloserFunc adapts a plain function to Closer.
type CloserFunc func(ctx context.Context) error

// Close invokes the underlying function.
func (f CloserFunc) Close(ctx context.Context) error { return f(ctx) }

// ErrShutdownTimeout is joined to the underlying ctx error when a
// Closer fails to honour the shutdown deadline.
var ErrShutdownTimeout = errors.New("lifecycle: shutdown deadline exceeded")

type entry struct {
	name   string
	closer Closer
}

// Manager coordinates startup workload + reverse-order shutdown.
type Manager struct {
	logger          *slog.Logger
	shutdownTimeout time.Duration
	mu              sync.Mutex
	entries         []entry
	shutdown        bool
}

// New returns a Manager. shutdownTimeout caps the total drain
// budget; it is passed unchanged to each Closer's context so they
// can honour it cooperatively.
func New(logger *slog.Logger, shutdownTimeout time.Duration) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	if shutdownTimeout <= 0 {
		shutdownTimeout = 30 * time.Second
	}
	return &Manager{logger: logger, shutdownTimeout: shutdownTimeout}
}

// Register appends a Closer. Nil closers are silently ignored so
// callers can register conditionally without nil checks.
func (m *Manager) Register(name string, closer Closer) {
	if closer == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.shutdown {
		ctx, cancel := context.WithTimeout(context.Background(), m.shutdownTimeout)
		defer cancel()
		_ = closer.Close(ctx)
		return
	}
	m.entries = append(m.entries, entry{name: name, closer: closer})
}

// Run executes work with a child context that cancels when work
// returns OR when parent is cancelled. After work returns the
// Manager drains every Closer in reverse registration order.
func (m *Manager) Run(parent context.Context, work func(ctx context.Context) error) error {
	m.mu.Lock()
	if m.shutdown {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	workCtx, cancelWork := context.WithCancel(parent)
	defer cancelWork()

	workErrCh := make(chan error, 1)
	go func() { workErrCh <- work(workCtx) }()

	var workErr error
	select {
	case workErr = <-workErrCh:
	case <-parent.Done():
		cancelWork()
		select {
		case workErr = <-workErrCh:
		case <-time.After(m.shutdownTimeout):
			workErr = fmt.Errorf("lifecycle: work did not return within %s of cancel: %w", m.shutdownTimeout, ErrShutdownTimeout)
		}
	}
	closeErr := m.shutdownNow()
	return errors.Join(workErr, closeErr)
}

// Shutdown forces the drain path without invoking Run.
func (m *Manager) Shutdown() error { return m.shutdownNow() }

func (m *Manager) shutdownNow() error {
	m.mu.Lock()
	if m.shutdown {
		m.mu.Unlock()
		return nil
	}
	m.shutdown = true
	entries := m.entries
	m.entries = nil
	m.mu.Unlock()

	if len(entries) == 0 {
		return nil
	}

	deadline := time.Now().Add(m.shutdownTimeout)
	var errs []error
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		remaining := time.Until(deadline)
		if remaining <= 0 {
			errs = append(errs, fmt.Errorf("lifecycle: %s skipped: %w", e.name, ErrShutdownTimeout))
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), remaining)
		start := time.Now()
		err := e.closer.Close(ctx)
		cancel()
		dur := time.Since(start)
		if err != nil {
			m.logger.Error("lifecycle.close_failed", "component", e.name, "duration_ms", dur.Milliseconds(), "error", err)
			errs = append(errs, fmt.Errorf("close %s: %w", e.name, err))
			continue
		}
		m.logger.Info("lifecycle.closed", "component", e.name, "duration_ms", dur.Milliseconds())
	}
	return errors.Join(errs...)
}
