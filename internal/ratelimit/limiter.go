package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens     float64
	lastRefill time.Time
}

// TokenBucket provides thread-safe per-key rate limiting without external stores.
type TokenBucket struct {
	mu           sync.Mutex
	capacity     float64
	refillPerSec float64
	buckets      map[string]*bucket
}

// NewTokenBucket creates a limiter allowing burst capacity and steady refillPerSec tokens/s.
func NewTokenBucket(capacity int, refillPerSec float64) *TokenBucket {
	return &TokenBucket{
		capacity:     float64(capacity),
		refillPerSec: refillPerSec,
		buckets:      make(map[string]*bucket),
	}
}

// Allow consumes one token for key at time now, returning false when throttled.
func (tb *TokenBucket) Allow(key string, now time.Time) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	b, exists := tb.buckets[key]
	if !exists {
		tb.buckets[key] = &bucket{
			tokens:     tb.capacity - 1,
			lastRefill: now,
		}
		return tb.capacity >= 1
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * tb.refillPerSec
		if b.tokens > tb.capacity {
			b.tokens = tb.capacity
		}
		b.lastRefill = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}
