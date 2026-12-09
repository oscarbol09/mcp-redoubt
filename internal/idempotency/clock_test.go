package idempotency_test

import (
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/idempotency"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
)

// clockStore answers every acquisition as a fresh in-flight reservation and
// records the timestamp of every completion.
type clockStore struct {
	store.Store

	mu          sync.Mutex
	completedAt []time.Time
}

func (s *clockStore) AcquireIdempotency(string, time.Time, time.Duration) (store.IdempotencyRecord, bool, error) {
	return store.IdempotencyRecord{State: store.IdempotencyInFlight}, true, nil
}

func (s *clockStore) CompleteIdempotency(_ string, _ json.RawMessage, now time.Time, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completedAt = append(s.completedAt, now)
	return nil
}

func TestBreaker_LeaseCompleteUsesInjectedClock(t *testing.T) {
	t.Parallel()

	st := &clockStore{}
	b := idempotency.NewBreaker(st, idempotency.Options{TTL: 10 * time.Second})
	now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)
	b.SetClock(func() time.Time { return now })

	lease, replayed, err := b.AcquireAt("s1", "write_note", "sha256:aaa", now)
	if err != nil || replayed != nil || lease == nil {
		t.Fatalf("AcquireAt() = (%v, %v, %v)", lease, replayed, err)
	}

	// The call takes two seconds of the injected clock to finish.
	now = now.Add(2 * time.Second)
	if cerr := lease.Complete(&envelope.CallResult{Content: []envelope.ContentBlock{{Type: "text", Text: "ok"}}}); cerr != nil {
		t.Fatalf("Complete() error: %v", cerr)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.completedAt) != 1 {
		t.Fatalf("CompleteIdempotency() calls = %d, want 1", len(st.completedAt))
	}
	if got, want := st.completedAt[0], time.Date(2026, 11, 29, 19, 0, 2, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("CompleteIdempotency() now = %s, want %s", got, want)
	}
}

func TestBreaker_AcquireUsesInjectedClock(t *testing.T) {
	t.Parallel()

	st := &clockStore{}
	b := idempotency.NewBreaker(st, idempotency.Options{TTL: 10 * time.Second})
	now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)
	b.SetClock(func() time.Time { return now })

	lease, _, err := b.Acquire("s1", "write_note", "sha256:bbb")
	if err != nil || lease == nil {
		t.Fatalf("Acquire() = (%v, %v)", lease, err)
	}
	if cerr := lease.Complete(&envelope.CallResult{}); cerr != nil {
		t.Fatalf("Complete() error: %v", cerr)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.completedAt) != 1 || !st.completedAt[0].Equal(now) {
		t.Fatalf("CompleteIdempotency() timestamps = %v, want [%s]", st.completedAt, now)
	}
}

func TestBreaker_DefaultClockIsWallClock(t *testing.T) {
	t.Parallel()

	st := &clockStore{}
	b := idempotency.NewBreaker(st, idempotency.Options{TTL: 10 * time.Second})
	// Clock resolution differs between platforms, so allow a margin on both sides.
	before := time.Now().Add(-time.Second)

	lease, _, err := b.Acquire("s1", "write_note", "sha256:ccc")
	if err != nil || lease == nil {
		t.Fatalf("Acquire() = (%v, %v)", lease, err)
	}
	if cerr := lease.Complete(&envelope.CallResult{}); cerr != nil {
		t.Fatalf("Complete() error: %v", cerr)
	}
	after := time.Now().Add(time.Second)

	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.completedAt) != 1 || st.completedAt[0].Before(before) || st.completedAt[0].After(after) {
		t.Fatalf("CompleteIdempotency() timestamps = %v, want one wall-clock time between %s and %s", st.completedAt, before, after)
	}
}

func TestBreaker_EdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("release frees the reservation", func(t *testing.T) {
		t.Parallel()
		st := store.NewMemoryStore()
		b := idempotency.NewBreaker(st, idempotency.Options{TTL: 10 * time.Second})
		now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)

		lease, _, err := b.AcquireAt("s1", "write_note", "sha256:rel", now)
		if err != nil {
			t.Fatalf("AcquireAt() error: %v", err)
		}
		if rerr := lease.Release(); rerr != nil {
			t.Fatalf("Release() error: %v", rerr)
		}
		if _, _, err := b.AcquireAt("s1", "write_note", "sha256:rel", now); err != nil {
			t.Fatalf("AcquireAt() after Release() error: %v, err", err)
		}
	})

	t.Run("non-positive TTL disables suppression", func(t *testing.T) {
		t.Parallel()
		b := idempotency.NewBreaker(store.NewMemoryStore(), idempotency.Options{TTL: 0})
		lease, replayed, err := b.Acquire("s1", "write_note", "sha256:ttl")
		if lease != nil || replayed != nil || err != nil {
			t.Fatalf("Acquire() with TTL 0 = (%v, %v, %v), want (nil, nil, nil)", lease, replayed, err)
		}
	})

	t.Run("empty session falls back to the default bucket", func(t *testing.T) {
		t.Parallel()
		b := idempotency.NewBreaker(store.NewMemoryStore(), idempotency.Options{RequestsPerMinute: 60, Burst: 1})
		if err := b.AllowRate(""); err != nil {
			t.Fatalf("1st AllowRate(\"\") unexpected error: %v", err)
		}
		if err := b.AllowRate("default"); !errors.Is(err, envelope.ErrRateLimited) {
			t.Fatalf("AllowRate(\"default\") err = %v, want %v", err, envelope.ErrRateLimited)
		}
	})

	t.Run("replay mode does not replay an in-flight call", func(t *testing.T) {
		t.Parallel()
		st := store.NewMemoryStore()
		b := idempotency.NewBreaker(st, idempotency.Options{TTL: 10 * time.Second, Mode: idempotency.ModeReplay})
		now := time.Date(2026, 11, 29, 19, 0, 0, 0, time.UTC)

		if _, _, err := b.AcquireAt("s1", "write_note", "sha256:flight", now); err != nil {
			t.Fatalf("first AcquireAt() error: %v", err)
		}
		_, replayed, err := b.AcquireAt("s1", "write_note", "sha256:flight", now.Add(time.Second))
		if !errors.Is(err, envelope.ErrDuplicateCall) || replayed != nil {
			t.Fatalf("in-flight AcquireAt() = (%v, %v), want (%v, nil)", replayed, err, envelope.ErrDuplicateCall)
		}
	})
}
