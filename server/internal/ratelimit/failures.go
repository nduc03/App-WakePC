// Package ratelimit throttles clients that keep sending wrong codes.
package ratelimit

import (
	"sync"
	"time"
)

type entry struct {
	count int
	start time.Time
}

// Failures counts failed attempts per client in a fixed window.
type Failures struct {
	mu sync.Mutex
	m  map[string]*entry
}

func NewFailures() *Failures { return &Failures{m: map[string]*entry{}} }

// Blocked reports whether client is locked out and for how long.
func (f *Failures) Blocked(client string, max int, window time.Duration, now time.Time) (time.Duration, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.m[client]
	if e == nil {
		return 0, false
	}
	end := e.start.Add(window)
	if now.After(end) {
		delete(f.m, client)
		return 0, false
	}
	if max > 0 && e.count >= max {
		return end.Sub(now), true
	}
	return 0, false
}

// Status reports how many failures client has in the current window, when
// that window ends (relative to now) and whether the client is locked out.
func (f *Failures) Status(client string, max int, window time.Duration, now time.Time) (count int, resetIn time.Duration, blocked bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.m[client]
	if e == nil {
		return 0, 0, false
	}
	end := e.start.Add(window)
	if now.After(end) {
		delete(f.m, client)
		return 0, 0, false
	}
	return e.count, end.Sub(now), max > 0 && e.count >= max
}

// Reset forgets all failures of client (e.g. after a successful login).
func (f *Failures) Reset(client string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, client)
}

// Fail records a failed attempt.
func (f *Failures) Fail(client string, window time.Duration, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.m[client]
	if e == nil || now.After(e.start.Add(window)) {
		e = &entry{start: now}
		f.m[client] = e
	}
	e.count++
	// Opportunistic cleanup so the map cannot grow without bound.
	if len(f.m) > 1024 {
		for k, v := range f.m {
			if now.After(v.start.Add(window)) {
				delete(f.m, k)
			}
		}
	}
}
