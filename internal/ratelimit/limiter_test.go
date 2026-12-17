package ratelimit

import (
	"testing"
	"time"
)

func TestTokenBucketBurstAndRefill(t *testing.T) {
	limiter := NewTokenBucket(2, 1.0)
	t0 := time.Unix(1760000000, 0)

	if !limiter.Allow("10.0.0.1", t0) {
		t.Fatal("1st request should pass")
	}
	if !limiter.Allow("10.0.0.1", t0) {
		t.Fatal("2nd burst request should pass")
	}
	if limiter.Allow("10.0.0.1", t0) {
		t.Fatal("3rd immediate request should be throttled")
	}

	// After 1 second, 1 token refills.
	if !limiter.Allow("10.0.0.1", t0.Add(1*time.Second)) {
		t.Fatal("request after 1s refill should pass")
	}
	// Independent client key retains full bucket.
	if !limiter.Allow("10.0.0.2", t0) {
		t.Fatal("separate key should have independent bucket")
	}
}
