package main

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	defaultEmailCooldown      = 60 * time.Second
	defaultMaxPendingPerEmail = 3
	defaultRateLimiterMaxKeys = 10000
	rateLimiterSweepInterval  = 256

	// Per-account login failure limits (sliding window).
	loginIPAccountMaxFailures = 5
	loginAccountMaxFailures   = 15
	loginFailureWindow        = 15 * time.Minute

	// Authenticated current-password verification & self password-change limits.
	passwordVerifyMaxFailures  = 5
	passwordVerifyWindow       = 15 * time.Minute
	passwordChangeMaxAttempts  = 5
	passwordChangeWindow       = 15 * time.Minute
	twoFactorVerifyMaxFailures = 5
	twoFactorVerifyWindow      = 15 * time.Minute

	// Public (non-admin) signup limits.
	signupIPAttemptLimit  = 20
	signupIPAttemptWindow = 15 * time.Minute
	signupIPCreateLimit   = 5
	signupIPCreateWindow  = 1 * time.Hour

	// Per-email send cap for forgot-password requests (defense-in-depth alongside active-token cooldown).
	forgotPasswordEmailLimit  = 5
	forgotPasswordEmailWindow = 15 * time.Minute

	// Non-admin booking/cancellation mutation limit.
	bookingMutationLimit  = 20
	bookingMutationWindow = 1 * time.Minute

	// Owner SMTP test email rate limit per organization.
	smtpTestLimit  = 5
	smtpTestWindow = 15 * time.Minute
)

// slidingWindowLimiter tracks event timestamps per key within a rolling window
// with bounded memory usage and injectable clock support for deterministic tests.
type slidingWindowLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	maxKeys int
	now     func() time.Time
	entries map[string][]time.Time
	ops     int
}

func newSlidingWindowLimiter(limit int, window time.Duration, now func() time.Time) *slidingWindowLimiter {
	if now == nil {
		now = time.Now
	}
	return &slidingWindowLimiter{
		limit:   limit,
		window:  window,
		maxKeys: defaultRateLimiterMaxKeys,
		now:     now,
		entries: make(map[string][]time.Time),
	}
}

func (l *slidingWindowLimiter) enabled() bool {
	return l != nil && l.limit > 0 && l.window > 0
}

func (l *slidingWindowLimiter) pruneLocked(key string, now time.Time) []time.Time {
	ts := l.entries[key]
	if len(ts) == 0 {
		return nil
	}
	cutoff := now.Add(-l.window)
	firstValid := 0
	for firstValid < len(ts) && !ts[firstValid].After(cutoff) {
		firstValid++
	}
	if firstValid == len(ts) {
		delete(l.entries, key)
		return nil
	}
	if firstValid > 0 {
		remaining := make([]time.Time, len(ts)-firstValid)
		copy(remaining, ts[firstValid:])
		l.entries[key] = remaining
		return remaining
	}
	return ts
}

func (l *slidingWindowLimiter) sweepLocked(now time.Time) {
	cutoff := now.Add(-l.window)
	for key, ts := range l.entries {
		firstValid := 0
		for firstValid < len(ts) && !ts[firstValid].After(cutoff) {
			firstValid++
		}
		if firstValid == len(ts) {
			delete(l.entries, key)
		} else if firstValid > 0 {
			remaining := make([]time.Time, len(ts)-firstValid)
			copy(remaining, ts[firstValid:])
			l.entries[key] = remaining
		}
	}

	if l.maxKeys > 0 && len(l.entries) >= l.maxKeys {
		// Evict the entry whose most recent event is oldest to keep memory strictly bounded.
		var oldestKey string
		var oldestTime time.Time
		first := true
		for key, ts := range l.entries {
			last := ts[len(ts)-1]
			if first || last.Before(oldestTime) {
				oldestKey = key
				oldestTime = last
				first = false
			}
		}
		if !first {
			delete(l.entries, oldestKey)
		}
	}
}

func (l *slidingWindowLimiter) retryAfterLocked(ts []time.Time, now time.Time) time.Duration {
	if len(ts) == 0 {
		return time.Second
	}
	retryAfter := ts[0].Add(l.window).Sub(now)
	if retryAfter < time.Second {
		return time.Second
	}
	return retryAfter
}

// Check returns whether key is currently under the limit without recording an event.
func (l *slidingWindowLimiter) Check(key string) (bool, time.Duration) {
	if !l.enabled() || key == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	ts := l.pruneLocked(key, now)
	if len(ts) >= l.limit {
		return false, l.retryAfterLocked(ts, now)
	}
	return true, 0
}

// Record appends an event for key in the current window.
func (l *slidingWindowLimiter) Record(key string) {
	if !l.enabled() || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.ops++
	if l.ops >= rateLimiterSweepInterval || (l.maxKeys > 0 && len(l.entries) >= l.maxKeys) {
		l.ops = 0
		l.sweepLocked(now)
	}

	ts := l.pruneLocked(key, now)
	if len(ts) >= l.limit {
		copy(ts, ts[len(ts)-l.limit+1:])
		ts[l.limit-1] = now
		l.entries[key] = ts[:l.limit]
		return
	}
	l.entries[key] = append(ts, now)
}

// Allow checks whether key is under the limit and, if so, records an event atomically.
func (l *slidingWindowLimiter) Allow(key string) (bool, time.Duration) {
	if !l.enabled() || key == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.ops++
	if l.ops >= rateLimiterSweepInterval || (l.maxKeys > 0 && len(l.entries) >= l.maxKeys) {
		l.ops = 0
		l.sweepLocked(now)
	}

	ts := l.pruneLocked(key, now)
	if len(ts) >= l.limit {
		return false, l.retryAfterLocked(ts, now)
	}
	l.entries[key] = append(ts, now)
	return true, 0
}

// Reset clears recorded events for key.
func (l *slidingWindowLimiter) Reset(key string) {
	if l == nil || key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func setRetryAfterHeader(w http.ResponseWriter, retryAfter time.Duration) {
	if w == nil {
		return
	}
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
}
