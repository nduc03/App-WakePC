// Package api implements the REST + WebSocket endpoints used by the Android
// client. See docs/PROTOCOL.md.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"wakepc/internal/app"
	"wakepc/internal/probe"
	"wakepc/internal/ratelimit"
	"wakepc/internal/store"
	"wakepc/internal/totp"
	"wakepc/internal/wake"
	"wakepc/internal/wol"
)

type Server struct {
	Store          *store.Store
	Wake           *wake.Manager
	Failures       *ratelimit.Failures
	ClientIPHeader     string // e.g. CF-Connecting-IP when behind Cloudflare
	BasePath           string // optional URL path prefix when behind a proxy that keeps it (e.g. "/wake")
	Version            string
	Log                *slog.Logger
	Now                func() time.Time
	StatusProbeTimeout time.Duration // timeout for GET /api/v1/status (default 1.5s)
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Register mounts the API routes on mux (at BasePath if set, or root).
func (s *Server) Register(mux *http.ServeMux) {
	p, _ := app.NormalizeBasePath(s.BasePath)
	mux.HandleFunc("GET "+p+"/api/v1/health", s.health)
	mux.HandleFunc("GET "+p+"/api/v1/status", s.targetStatus)
	mux.HandleFunc("GET "+p+"/api/v1/ratelimit", s.rateLimit)
	mux.HandleFunc("POST "+p+"/api/v1/totp/check", s.check)
	mux.HandleFunc("POST "+p+"/api/v1/wake", s.wake)
	mux.HandleFunc("GET "+p+"/api/v1/wake/ws", s.wakeWS)
	mux.HandleFunc("GET "+p+"/api/v1/wake/status", s.wakeStatus)
}

// ---------------------------------------------------------------- helpers

type apiError struct {
	status  int
	code    string
	message string
	extra   map[string]any
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, e *apiError) {
	body := map[string]any{"ok": false, "error": e.code, "message": e.message}
	for k, v := range e.extra {
		body[k] = v
	}
	if ra, ok := e.extra["retry_after"].(int); ok {
		w.Header().Set("Retry-After", strconv.Itoa(ra))
	}
	writeJSON(w, e.status, body)
}

func ceilSec(d time.Duration) int { return int(math.Ceil(d.Seconds())) }

func (s *Server) clientID(r *http.Request) string {
	return ratelimit.ClientIP(r, s.ClientIPHeader)
}

type codeReq struct {
	KID  string `json:"kid"`
	Code string `json:"code"`
}

type authResult struct {
	key    *store.Key
	step   int64
	offset int
	set    store.Settings
}

// authenticate parses {kid, code}, applies the failure limiter and verifies.
func (s *Server) authenticate(r *http.Request) (*authResult, *apiError) {
	ctx := r.Context()
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return nil, &apiError{status: 500, code: "internal", message: "Lỗi đọc cấu hình"}
	}
	client := s.clientID(r)
	window := time.Duration(set.FailureWindowSec) * time.Second
	now := s.now()
	if ra, blocked := s.Failures.Blocked(client, set.MaxFailures, window, now); blocked {
		return nil, &apiError{status: 429, code: "too_many_failures",
			message: "Sai mã quá nhiều lần, thử lại sau",
			extra:   map[string]any{"retry_after": ceilSec(ra)}}
	}

	var req codeReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil ||
		req.KID == "" || req.Code == "" {
		return nil, &apiError{status: 400, code: "bad_request", message: "Thiếu kid hoặc code"}
	}
	key, err := s.Store.KeyByKID(ctx, req.KID)
	if err != nil {
		s.Log.Error("load key", "err", err)
		return nil, &apiError{status: 500, code: "internal", message: "Lỗi đọc token"}
	}
	if key == nil {
		s.Failures.Fail(client, window, now)
		return nil, &apiError{status: 410, code: "unknown_key",
			message: "Token không còn trên server (đã reset?) — hãy quét lại QR"}
	}
	step, offset, ok := totp.Verify(key.Secret, key.Params, req.Code, now, key.Skew)
	if !ok {
		s.Failures.Fail(client, window, now)
		return nil, &apiError{status: 401, code: "invalid_code",
			message: "Mã không đúng — kiểm tra đồng bộ giờ hoặc token"}
	}
	return &authResult{key: key, step: step, offset: offset, set: set}, nil
}

// ---------------------------------------------------------------- handlers

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "version": s.Version, "server_time": s.now().UnixMilli()})
}

// targetStatus probes the target once to report whether it is already on
// (no code needed, not counted as a wake or auth attempt).
func (s *Server) targetStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	target, err := s.Store.Target(ctx)
	if err != nil {
		writeErr(w, &apiError{status: 500, code: "internal", message: "Lỗi đọc cấu hình máy đích"})
		return
	}
	if target == nil {
		writeErr(w, &apiError{status: 503, code: "not_configured", message: "Server chưa cấu hình máy đích"})
		return
	}
	prober, err := probe.New(target.Probe)
	if err != nil {
		writeErr(w, &apiError{status: 500, code: "internal", message: err.Error()})
		return
	}
	timeout := s.StatusProbeTimeout
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	up, via, err := prober.Probe(ctx, target.IP, timeout)
	if err != nil {
		s.Log.Warn("status probe error", "err", err)
		writeErr(w, &apiError{status: 500, code: "probe_failed", message: "Lỗi kiểm tra trạng thái: " + err.Error()})
		return
	}
	res := map[string]any{
		"ok":          true,
		"online":      up,
		"target":      target.Name,
		"wake_active": s.Wake.Active() != nil,
		"server_time": s.now().UnixMilli(),
	}
	if up && via != "" {
		res["via"] = via
	}
	writeJSON(w, 200, res)
}

// rateLimit reports both limits without needing a code (and without
// counting as an attempt): the global wake cooldown and the caller's
// wrong-code counter.
func (s *Server) rateLimit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	set, err := s.Store.Settings(ctx)
	if err != nil {
		writeErr(w, &apiError{status: 500, code: "internal", message: "Lỗi đọc cấu hình"})
		return
	}
	now := s.now()
	cooldown := map[string]any{"limit_sec": set.CooldownSec, "retry_after": 0, "last_wake_at": nil}
	last, ok, err := s.Store.LastWakeAt(ctx)
	if err != nil {
		writeErr(w, &apiError{status: 500, code: "internal", message: "Lỗi đọc trạng thái"})
		return
	}
	if ok {
		cooldown["last_wake_at"] = last.UnixMilli()
		if d := last.Add(time.Duration(set.CooldownSec) * time.Second).Sub(now); d > 0 {
			cooldown["retry_after"] = ceilSec(d)
		}
	}
	window := time.Duration(set.FailureWindowSec) * time.Second
	count, resetIn, blocked := s.Failures.Status(s.clientID(r), set.MaxFailures, window, now)
	failures := map[string]any{
		"count": count, "max": set.MaxFailures, "window_sec": set.FailureWindowSec,
		"blocked": blocked, "retry_after": 0,
	}
	if blocked {
		failures["retry_after"] = ceilSec(resetIn)
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "server_time": now.UnixMilli(),
		"cooldown": cooldown, "failures": failures,
		"wake_active": s.Wake.Active() != nil,
	})
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	a, e := s.authenticate(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	name := ""
	if t, _ := s.Store.Target(r.Context()); t != nil {
		name = t.Name
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "offset_steps": a.offset, "server_time": s.now().UnixMilli(), "target": name,
	})
}

func (s *Server) wake(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	target, err := s.Store.Target(ctx)
	if err != nil {
		writeErr(w, &apiError{status: 500, code: "internal", message: "Lỗi đọc cấu hình máy đích"})
		return
	}
	if target == nil {
		writeErr(w, &apiError{status: 503, code: "not_configured", message: "Server chưa cấu hình máy đích"})
		return
	}
	prober, err := probe.New(target.Probe)
	if err != nil {
		writeErr(w, &apiError{status: 500, code: "internal", message: err.Error()})
		return
	}

	a, e := s.authenticate(r)
	if e != nil {
		writeErr(w, e)
		return
	}

	wakeID := wake.NewWakeID()
	client := s.clientID(r)
	send := func() error { return wol.Send(target.MAC, target.Broadcast, target.WOLPort, 3) }
	err = s.Store.StartWake(ctx, store.StartWakeRequest{
		KID: a.key.KID, Step: a.step, Now: s.now(),
		Cooldown: time.Duration(a.set.CooldownSec) * time.Second,
		WakeID:   wakeID, Client: client,
	}, send)

	var cd *store.CooldownError
	switch {
	case err == nil:
	case errors.Is(err, store.ErrCodeReused):
		writeErr(w, &apiError{status: 401, code: "code_reused",
			message: "Mã này đã được dùng, đợi mã kế tiếp"})
		return
	case errors.Is(err, store.ErrUnknownKey):
		writeErr(w, &apiError{status: 410, code: "unknown_key", message: "Token đã bị reset — hãy quét lại QR"})
		return
	case errors.As(err, &cd):
		extra := map[string]any{"retry_after": ceilSec(cd.RetryAfter)}
		if act := s.Wake.Active(); act != nil {
			extra["ticket"] = act.Ticket
			extra["wake_id"] = act.ID
			extra["timeout_sec"] = a.set.WakeTimeoutSec
		}
		writeErr(w, &apiError{status: 429, code: "cooldown",
			message: "Vừa bật máy xong, đợi hết thời gian chờ", extra: extra})
		return
	default:
		s.Log.Error("start wake", "err", err)
		writeErr(w, &apiError{status: 500, code: "wol_failed", message: "Gửi magic packet thất bại: " + err.Error()})
		return
	}

	s.Log.Info("magic packet sent", "wake_id", wakeID, "mac", target.MAC, "ip", target.IP,
		"client", client, "probe", prober.Name())

	sess := s.Wake.Start(wakeID, wake.Config{
		TargetName:   target.Name,
		TargetIP:     target.IP,
		Prober:       prober,
		PollInterval: time.Duration(a.set.PollIntervalMS) * time.Millisecond,
		Timeout:      time.Duration(a.set.WakeTimeoutSec) * time.Second,
		Resend:       func() error { return wol.Send(target.MAC, target.Broadcast, target.WOLPort, 1) },
		ResendAt:     []time.Duration{3 * time.Second, 10 * time.Second},
	})

	writeJSON(w, 202, map[string]any{
		"ok": true, "wake_id": wakeID, "ticket": sess.Ticket,
		"ws_path": "/api/v1/wake/ws", "status_path": "/api/v1/wake/status",
		"timeout_sec": a.set.WakeTimeoutSec, "poll_interval_ms": a.set.PollIntervalMS,
		"cooldown_sec": a.set.CooldownSec, "target": target.Name,
	})
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) *wake.Session {
	ticket := r.URL.Query().Get("ticket")
	sess := s.Wake.Get(ticket)
	if ticket == "" || sess == nil {
		writeErr(w, &apiError{status: 404, code: "unknown_ticket", message: "Phiên theo dõi không tồn tại hoặc đã hết hạn"})
		return nil
	}
	return sess
}

func (s *Server) wakeStatus(w http.ResponseWriter, r *http.Request) {
	if sess := s.session(w, r); sess != nil {
		writeJSON(w, 200, sess.Snapshot())
	}
}

func (s *Server) wakeWS(w http.ResponseWriter, r *http.Request) {
	sess := s.session(w, r)
	if sess == nil {
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Native app clients send no Origin; browsers are not a use case.
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		s.Log.Warn("ws accept", "err", err)
		return
	}
	defer c.CloseNow()

	// CloseRead handles control frames (ping/pong/close) for us and cancels
	// ctx when the client goes away.
	ctx := c.CloseRead(r.Context())
	updates, unsubscribe := sess.Subscribe()
	defer unsubscribe()

	send := func(st wake.Status) error {
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return wsjson.Write(wctx, c, st)
	}
	finishIfDone := func(st wake.Status) bool {
		if st.State.Terminal() {
			c.Close(websocket.StatusNormalClosure, string(st.State))
			return true
		}
		return false
	}

	first := sess.Snapshot()
	if err := send(first); err != nil || finishIfDone(first) {
		return
	}

	// Keep-alive for proxies (Cloudflare drops idle WS after ~100 s); status
	// messages already flow every poll interval, this is belt and braces.
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case st, ok := <-updates:
			if !ok {
				st = sess.Snapshot()
			}
			if err := send(st); err != nil {
				return
			}
			if finishIfDone(st) {
				return
			}
		case <-ping.C:
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := c.Ping(pctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}
