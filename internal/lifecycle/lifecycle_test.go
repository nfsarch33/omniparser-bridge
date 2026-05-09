package lifecycle

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunDrainsClosersInReverseOrder(t *testing.T) {
	t.Parallel()
	m := New(silentLogger(), 2*time.Second)

	var seq atomic.Int64
	first, second := newRecordingCloser("first", &seq), newRecordingCloser("second", &seq)
	m.Register(first.name, first)
	m.Register(second.name, second)

	if err := m.Run(context.Background(), func(ctx context.Context) error {
		return nil
	}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := first.order.Load(); got != 2 {
		t.Errorf("first closed at order %d, want 2 (LIFO)", got)
	}
	if got := second.order.Load(); got != 1 {
		t.Errorf("second closed at order %d, want 1 (LIFO)", got)
	}
}

func TestRunCancelsWorkOnParentCancel(t *testing.T) {
	t.Parallel()
	m := New(silentLogger(), 2*time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	err := m.Run(ctx, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestShutdownIsIdempotent(t *testing.T) {
	t.Parallel()
	m := New(silentLogger(), time.Second)
	closer := newRecordingCloser("once", nil)
	m.Register(closer.name, closer)

	if err := m.Shutdown(); err != nil {
		t.Fatalf("first shutdown: %v", err)
	}
	if err := m.Shutdown(); err != nil {
		t.Fatalf("second shutdown: %v", err)
	}
	if got := closer.calls.Load(); got != 1 {
		t.Errorf("close calls = %d, want 1", got)
	}
}

type recordingCloser struct {
	name  string
	calls atomic.Int32
	order atomic.Int64
	seq   *atomic.Int64
}

func newRecordingCloser(name string, seq *atomic.Int64) *recordingCloser {
	return &recordingCloser{name: name, seq: seq}
}

func (r *recordingCloser) Close(_ context.Context) error {
	r.calls.Add(1)
	if r.seq != nil {
		r.order.Store(r.seq.Add(1))
	}
	return nil
}

func silentLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}
