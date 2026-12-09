package idempotency

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/Oscarbol09/mcp-redoubt/internal/envelope"
	"github.com/Oscarbol09/mcp-redoubt/internal/store"
	"golang.org/x/time/rate"
)

// Mode determines what happens when a duplicate tool call arrives inside the TTL window.
type Mode string

const (
	ModeBlock  Mode = "block"
	ModeReplay Mode = "replay"
)

// Options configures retry-storm suppression and per-session rate limits.
type Options struct {
	TTL               time.Duration
	Mode              Mode
	RequestsPerMinute float64
	Burst             int
}

// Lease represents an exclusive execution slot for a canonical tool invocation.
type Lease struct {
	store store.Store
	key   string
	ttl   time.Duration
	now   func() time.Time
}

// Complete stores the result for replay (when enabled) or marks the key completed inside TTL.
func (l *Lease) Complete(res *envelope.CallResult) error {
	if l == nil || l.store == nil {
		return nil
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return fmt.Errorf("marshal call result: %w", err)
	}
	return l.store.CompleteIdempotency(l.key, raw, l.now(), l.ttl)
}

// Release frees an in-flight reservation after a transient upstream failure.
func (l *Lease) Release() error {
	if l == nil || l.store == nil {
		return nil
	}
	return l.store.ReleaseIdempotency(l.key)
}

// Breaker enforces per-session rate limits and TTL-window duplicate suppression.
type Breaker struct {
	store store.Store
	opts  Options

	// nowFn supplies the timestamps written to the store. It is the wall
	// clock unless replaced through SetClock.
	nowFn func() time.Time

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

// NewBreaker creates a Breaker backed by store.
func NewBreaker(st store.Store, opts Options) *Breaker {
	if opts.Mode == "" {
		opts.Mode = ModeBlock
	}
	if opts.RequestsPerMinute <= 0 {
		opts.RequestsPerMinute = 60
	}
	if opts.Burst <= 0 {
		opts.Burst = 10
	}
	return &Breaker{
		store:    st,
		opts:     opts,
		nowFn:    time.Now().UTC,
		limiters: make(map[string]*rate.Limiter),
	}
}

// SetClock replaces the clock the Breaker stamps its records with, so that
// Acquire and the Lease it hands out can be driven deterministically. A nil
// clock restores the wall clock.
func (b *Breaker) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now().UTC
	}
	b.nowFn = now
}

// AllowRate checks the per-session token bucket and returns ErrRateLimited when exhausted.
func (b *Breaker) AllowRate(sessionID string) error {
	if sessionID == "" {
		sessionID = "default"
	}
	b.mu.Lock()
	lim, ok := b.limiters[sessionID]
	if !ok {
		perSec := rate.Limit(b.opts.RequestsPerMinute / 60.0)
		lim = rate.NewLimiter(perSec, b.opts.Burst)
		b.limiters[sessionID] = lim
	}
	b.mu.Unlock()

	if !lim.Allow() {
		return fmt.Errorf("%w: session %q rate limit exceeded", envelope.ErrRateLimited, sessionID)
	}
	return nil
}

// Acquire reserves an idempotency slot at the Breaker's current time.
func (b *Breaker) Acquire(sessionID, toolName, argsHash string) (*Lease, *envelope.CallResult, error) {
	return b.AcquireAt(sessionID, toolName, argsHash, b.nowFn())
}

// AcquireAt reserves an idempotency slot at an explicit timestamp for deterministic testing.
func (b *Breaker) AcquireAt(sessionID, toolName, argsHash string, now time.Time) (*Lease, *envelope.CallResult, error) {
	if b.opts.TTL <= 0 || b.store == nil {
		return nil, nil, nil
	}
	key := fmt.Sprintf("%s:%s:%s", sessionID, toolName, argsHash)
	rec, acquired, err := b.store.AcquireIdempotency(key, now, b.opts.TTL)
	if err != nil {
		return nil, nil, fmt.Errorf("acquire idempotency key: %w", err)
	}
	if acquired {
		return &Lease{
			store: b.store,
			key:   key,
			ttl:   b.opts.TTL,
			now:   b.nowFn,
		}, nil, nil
	}

	if b.opts.Mode == ModeReplay && rec.State == store.IdempotencyCompleted && len(rec.Response) > 0 {
		var cached envelope.CallResult
		if err := json.Unmarshal(rec.Response, &cached); err == nil {
			return nil, &cached, nil
		}
	}
	return nil, nil, fmt.Errorf("%w: suppressed repeated call to %q (%s)", envelope.ErrDuplicateCall, toolName, argsHash)
}
