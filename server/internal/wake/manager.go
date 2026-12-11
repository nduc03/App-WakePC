// Package wake tracks wake sessions: after the magic packet is sent, a
// goroutine probes the target every poll interval and publishes status
// updates to any number of subscribers (WebSocket clients).
package wake

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"wakepc/internal/probe"
)

type State string

const (
	Waking  State = "waking"
	Online  State = "online"
	Timeout State = "timeout"
	Error   State = "error"
)

func (s State) Terminal() bool { return s != Waking }

// Status is the JSON object pushed over WebSocket / returned by /status.
type Status struct {
	Type      string `json:"type"`
	WakeID    string `json:"wake_id"`
	State     State  `json:"state"`
	Attempts  int    `json:"attempts"`
	ElapsedMS int64  `json:"elapsed_ms"`
	TimeoutMS int64  `json:"timeout_ms"`
	Message   string `json:"message"`
	Target    string `json:"target"`
	// Via names the probe method that saw the machine (online only),
	// e.g. "icmp" or "tcp:445".
	Via string `json:"via,omitempty"`
}

// Session is one wake attempt.
type Session struct {
	ID      string
	Ticket  string
	Started time.Time

	mu         sync.Mutex
	status     Status
	subs       map[chan Status]struct{}
	done       chan struct{}
	finishedAt time.Time
}

func (s *Session) Snapshot() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	if !st.State.Terminal() {
		st.ElapsedMS = time.Since(s.Started).Milliseconds()
	}
	return st
}

// Done is closed when the session reaches a terminal state.
func (s *Session) Done() <-chan struct{} { return s.done }

// Subscribe returns a channel of status updates. The channel is closed when
// the session ends; the final state is available via Snapshot.
func (s *Session) Subscribe() (<-chan Status, func()) {
	ch := make(chan Status, 8)
	s.mu.Lock()
	if s.status.State.Terminal() {
		s.mu.Unlock()
		close(ch)
		return ch, func() {}
	}
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
		s.mu.Unlock()
	}
}

func (s *Session) publish(st Status, terminal bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status.State.Terminal() {
		return
	}
	s.status = st
	for ch := range s.subs {
		select {
		case ch <- st:
		default: // slow subscriber: it will catch up from Snapshot
		}
	}
	if terminal {
		s.finishedAt = time.Now()
		for ch := range s.subs {
			close(ch)
		}
		s.subs = map[chan Status]struct{}{}
		close(s.done)
	}
}

// Config holds what a session needs to run.
type Config struct {
	TargetName   string
	TargetIP     string
	Prober       probe.Prober
	PollInterval time.Duration
	Timeout      time.Duration
	// Resend re-sends the magic packet at the given offsets (NICs sometimes
	// miss the first one). May be nil.
	Resend   func() error
	ResendAt []time.Duration
}

// Manager owns all sessions.
type Manager struct {
	Log      *slog.Logger
	OnFinish func(s *Session, final Status) // e.g. persist to DB

	mu       sync.Mutex
	byTicket map[string]*Session
	active   *Session
}

func NewManager(log *slog.Logger) *Manager {
	m := &Manager{Log: log, byTicket: map[string]*Session{}}
	go m.gc()
	return m
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewWakeID returns a short random id for logs.
func NewWakeID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

// Start creates a session and begins polling in the background.
func (m *Manager) Start(wakeID string, cfg Config) *Session {
	s := &Session{
		ID:      wakeID,
		Ticket:  randToken(16),
		Started: time.Now(),
		subs:    map[chan Status]struct{}{},
		done:    make(chan struct{}),
	}
	s.status = Status{
		Type: "status", WakeID: wakeID, State: Waking,
		TimeoutMS: cfg.Timeout.Milliseconds(), Target: cfg.TargetName,
		Message: "Đã gửi magic packet, đang chờ máy phản hồi…",
	}
	m.mu.Lock()
	m.byTicket[s.Ticket] = s
	m.active = s
	m.mu.Unlock()
	go m.run(s, cfg)
	return s
}

// Get returns the session for a ticket (nil if unknown/expired).
func (m *Manager) Get(ticket string) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byTicket[ticket]
}

// Active returns the currently polling session, if any.
func (m *Manager) Active() *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil && !m.active.Snapshot().State.Terminal() {
		return m.active
	}
	return nil
}

func (m *Manager) run(s *Session, cfg Config) {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	probeTimeout := cfg.PollInterval - 100*time.Millisecond
	if probeTimeout < 500*time.Millisecond {
		probeTimeout = 500 * time.Millisecond
	}
	if probeTimeout > 2*time.Second {
		probeTimeout = 2 * time.Second
	}

	ticker := time.NewTicker(cfg.PollInterval)
	defer ticker.Stop()
	resendIdx := 0
	attempts := 0
	consecutiveErr := 0

	finish := func(state State, msg, via string) {
		st := s.Snapshot()
		st.State = state
		st.Via = via
		st.Attempts = attempts
		st.ElapsedMS = time.Since(s.Started).Milliseconds()
		st.Message = msg
		s.publish(st, true)
		m.Log.Info("wake finished", "wake_id", s.ID, "state", state, "attempts", attempts,
			"elapsed", time.Since(s.Started).Round(time.Millisecond), "via", via)
		if m.OnFinish != nil {
			m.OnFinish(s, st)
		}
	}

	for {
		up, via, err := cfg.Prober.Probe(ctx, cfg.TargetIP, probeTimeout)
		attempts++
		if up {
			finish(Online, fmt.Sprintf("%s đã bật (sau %s)", cfg.TargetName,
				time.Since(s.Started).Round(time.Second)), via)
			return
		}
		if ctx.Err() != nil {
			finish(Timeout, fmt.Sprintf("Không thấy %s phản hồi sau %s", cfg.TargetName,
				cfg.Timeout.Round(time.Second)), "")
			return
		}
		msg := fmt.Sprintf("Đang chờ %s phản hồi… (lần thử %d)", cfg.TargetName, attempts)
		if err != nil {
			consecutiveErr++
			msg = "Lỗi kiểm tra trạng thái: " + err.Error()
			m.Log.Warn("probe error", "wake_id", s.ID, "err", err)
			if consecutiveErr >= 5 {
				finish(Error, msg, "")
				return
			}
		} else {
			consecutiveErr = 0
		}
		st := s.Snapshot()
		st.Attempts = attempts
		st.Message = msg
		s.publish(st, false)

		if cfg.Resend != nil && resendIdx < len(cfg.ResendAt) && time.Since(s.Started) >= cfg.ResendAt[resendIdx] {
			resendIdx++
			if err := cfg.Resend(); err != nil {
				m.Log.Warn("resend magic packet failed", "wake_id", s.ID, "err", err)
			}
		}

		select {
		case <-ctx.Done():
			finish(Timeout, fmt.Sprintf("Không thấy %s phản hồi sau %s", cfg.TargetName,
				cfg.Timeout.Round(time.Second)), "")
			return
		case <-ticker.C:
		}
	}
}

// gc drops finished sessions after 10 minutes.
func (m *Manager) gc() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for range t.C {
		m.mu.Lock()
		for k, s := range m.byTicket {
			s.mu.Lock()
			old := !s.finishedAt.IsZero() && time.Since(s.finishedAt) > 10*time.Minute
			s.mu.Unlock()
			if old {
				delete(m.byTicket, k)
				if m.active == s {
					m.active = nil
				}
			}
		}
		m.mu.Unlock()
	}
}
