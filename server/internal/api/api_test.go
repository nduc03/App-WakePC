package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"wakepc/internal/app"
	"wakepc/internal/pairing"
	"wakepc/internal/ratelimit"
	"wakepc/internal/store"
	"wakepc/internal/totp"
	"wakepc/internal/wake"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type env struct {
	t     *testing.T
	srv   *httptest.Server
	info  pairing.Info
	clock *clock
	st    *store.Store
}

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	// "Target" = a local TCP listener, so the probe succeeds deterministically.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	// Magic packets go to a local UDP sink instead of the LAN broadcast.
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })

	tgt, err := app.ValidateTarget(app.TargetInput{
		Name: "TestPC", MAC: "02:00:00:00:00:01", IP: "127.0.0.1",
		Broadcast: "127.0.0.1", WOLPort: sink.LocalAddr().(*net.UDPAddr).Port,
		Probe: "tcp:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port),
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := app.Reset(context.Background(), st, tgt)
	if err != nil {
		t.Fatal(err)
	}

	clk := &clock{t: time.Now()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := wake.NewManager(log)
	s := &Server{Store: st, Wake: mgr, Failures: ratelimit.NewFailures(), Version: "test", Log: log, Now: clk.Now}
	mux := http.NewServeMux()
	s.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, info: info, clock: clk, st: st}
}

func (e *env) code(offsetSteps int64) string {
	step := totp.Step(e.clock.Now(), e.info.Params.Period) + offsetSteps
	c, err := totp.Generate(e.info.Secret, e.info.Params, step)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) post(path, kid, code string) (int, map[string]any) {
	body, _ := json.Marshal(map[string]string{"kid": kid, "code": code})
	resp, err := http.Post(e.srv.URL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestHealth(t *testing.T) {
	e := setup(t)
	resp, err := http.Get(e.srv.URL + "/api/v1/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("health: %v %v", err, resp)
	}
}

func TestCheckDoesNotConsume(t *testing.T) {
	e := setup(t)
	c := e.code(0)
	for i := 0; i < 3; i++ {
		if st, m := e.post("/api/v1/totp/check", e.info.KID, c); st != 200 || m["offset_steps"].(float64) != 0 {
			t.Fatalf("check #%d: %d %v", i, st, m)
		}
	}
	// The same code still works for a real wake afterwards.
	if st, m := e.post("/api/v1/wake", e.info.KID, c); st != 202 {
		t.Fatalf("wake after check: %d %v", st, m)
	}
}

func TestCheckErrors(t *testing.T) {
	e := setup(t)
	if st, m := e.post("/api/v1/totp/check", e.info.KID, "0000000000"); st != 401 || m["error"] != "invalid_code" {
		t.Fatalf("bad code: %d %v", st, m)
	}
	if st, m := e.post("/api/v1/totp/check", "NOPE", e.code(0)); st != 410 || m["error"] != "unknown_key" {
		t.Fatalf("unknown kid: %d %v", st, m)
	}
	if st, _ := e.post("/api/v1/totp/check", "", ""); st != 400 {
		t.Fatalf("empty: %d", st)
	}
}

func TestWakeFlowWebSocketReplayCooldown(t *testing.T) {
	e := setup(t)
	c := e.code(0)
	st, m := e.post("/api/v1/wake", e.info.KID, c)
	if st != 202 {
		t.Fatalf("wake: %d %v", st, m)
	}
	ticket := m["ticket"].(string)

	// WebSocket: must end with "online" and a normal closure.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/v1/wake/ws?ticket=" + ticket
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"CF-Access-Client-Id": {"x"}}, // custom headers pass through
	})
	if err != nil {
		t.Fatal(err)
	}
	var last wake.Status
	for {
		var s wake.Status
		if err := wsjson.Read(ctx, conn, &s); err != nil {
			if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				t.Fatalf("ws read: %v", err)
			}
			break
		}
		last = s
	}
	if last.State != wake.Online || !strings.HasPrefix(last.Via, "tcp:") {
		t.Fatalf("final state %q via %q (%s)", last.State, last.Via, last.Message)
	}

	// Reconnect after the end: still gets the final state.
	resp, err := http.Get(e.srv.URL + "/api/v1/wake/status?ticket=" + ticket)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("status: %v %v", err, resp)
	}
	resp.Body.Close()

	// Replay of the very same code → code_reused.
	if st, m := e.post("/api/v1/wake", e.info.KID, c); st != 401 || m["error"] != "code_reused" {
		t.Fatalf("replay: %d %v", st, m)
	}

	// Next step, still inside cooldown → 429 with retry_after.
	e.clock.Add(time.Duration(e.info.Params.Period) * time.Second)
	st, m = e.post("/api/v1/wake", e.info.KID, e.code(0))
	if st != 429 || m["error"] != "cooldown" || m["retry_after"].(float64) <= 0 {
		t.Fatalf("cooldown: %d %v", st, m)
	}

	// After the cooldown window a fresh code works again.
	e.clock.Add(61 * time.Second)
	if st, m := e.post("/api/v1/wake", e.info.KID, e.code(0)); st != 202 {
		t.Fatalf("after cooldown: %d %v", st, m)
	}

	logs, err := e.st.RecentWakes(context.Background(), 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("wake_log: %v %d", err, len(logs))
	}
}

func TestFailureLockout(t *testing.T) {
	e := setup(t)
	for i := 0; i < 10; i++ {
		e.post("/api/v1/totp/check", e.info.KID, "0000000000")
	}
	st, m := e.post("/api/v1/totp/check", e.info.KID, e.code(0))
	if st != 429 || m["error"] != "too_many_failures" {
		t.Fatalf("lockout: %d %v", st, m)
	}
	e.clock.Add(301 * time.Second)
	if st, m := e.post("/api/v1/totp/check", e.info.KID, e.code(0)); st != 200 {
		t.Fatalf("after window: %d %v", st, m)
	}
}

func TestUnknownTicket(t *testing.T) {
	e := setup(t)
	resp, err := http.Get(e.srv.URL + "/api/v1/wake/ws?ticket=nope")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("want 404, got %d", resp.StatusCode)
	}
}

func (e *env) rateLimit() map[string]any {
	e.t.Helper()
	resp, err := http.Get(e.srv.URL + "/api/v1/ratelimit")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		e.t.Fatalf("ratelimit: %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		e.t.Fatal(err)
	}
	return m
}

func TestRateLimitEndpoint(t *testing.T) {
	e := setup(t)
	m := e.rateLimit()
	cd, fl := m["cooldown"].(map[string]any), m["failures"].(map[string]any)
	if cd["retry_after"].(float64) != 0 || cd["last_wake_at"] != nil || cd["limit_sec"].(float64) != 60 {
		t.Fatalf("fresh cooldown: %v", cd)
	}
	if fl["count"].(float64) != 0 || fl["blocked"].(bool) || fl["max"].(float64) != 10 {
		t.Fatalf("fresh failures: %v", fl)
	}

	// Two wrong codes are counted for this client; asking does not add more.
	e.post("/api/v1/totp/check", e.info.KID, "0000000000")
	e.post("/api/v1/totp/check", e.info.KID, "0000000000")
	for i := 0; i < 3; i++ {
		if fl = e.rateLimit()["failures"].(map[string]any); fl["count"].(float64) != 2 || fl["blocked"].(bool) {
			t.Fatalf("after 2 failures: %v", fl)
		}
	}

	// A real wake starts the cooldown.
	if st, m := e.post("/api/v1/wake", e.info.KID, e.code(0)); st != 202 {
		t.Fatalf("wake: %d %v", st, m)
	}
	e.clock.Add(20 * time.Second)
	cd = e.rateLimit()["cooldown"].(map[string]any)
	if ra := cd["retry_after"].(float64); ra < 39 || ra > 41 || cd["last_wake_at"] == nil {
		t.Fatalf("cooldown after 20s: %v", cd)
	}
	e.clock.Add(41 * time.Second)
	if cd = e.rateLimit()["cooldown"].(map[string]any); cd["retry_after"].(float64) != 0 {
		t.Fatalf("cooldown over: %v", cd)
	}

	// Lockout is reported with its remaining time.
	for i := 0; i < 10; i++ {
		e.post("/api/v1/totp/check", e.info.KID, "0000000000")
	}
	if fl = e.rateLimit()["failures"].(map[string]any); !fl["blocked"].(bool) || fl["retry_after"].(float64) <= 0 {
		t.Fatalf("lockout: %v", fl)
	}
}

func TestAPIBasePath(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &Server{
		Store: st, Wake: wake.NewManager(log), Failures: ratelimit.NewFailures(),
		BasePath: "/wake/", Version: "test", Log: log,
	}
	mux := http.NewServeMux()
	s.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/wake/api/v1/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("prefixed health: %v %v", err, resp)
	}
	resp.Body.Close()

	resp, err = http.Get(srv.URL + "/api/v1/health")
	if err != nil || resp.StatusCode != 404 {
		t.Fatalf("unprefixed health should be 404: %v %v", err, resp)
	}
	resp.Body.Close()
}

func TestTargetStatusEndpoint(t *testing.T) {
	// Online target (local TCP listener from setup).
	e := setup(t)
	resp, err := http.Get(e.srv.URL + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status online: want 200, got %d", resp.StatusCode)
	}
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m["ok"] != true || m["online"] != true || m["target"] != "TestPC" {
		t.Fatalf("unexpected online payload: %v", m)
	}
	if via, _ := m["via"].(string); !strings.HasPrefix(via, "tcp:") {
		t.Fatalf("expected tcp via, got %v", m)
	}
	if st, _ := m["server_time"].(float64); st <= 0 {
		t.Fatalf("expected positive server_time, got %v", m)
	}

	// Offline target (sim:60 never replies within 100ms).
	tgt, err := app.ValidateTarget(app.TargetInput{
		Name: "SleepPC", MAC: "02:00:00:00:00:02", IP: "127.0.0.1",
		Broadcast: "127.0.0.1", WOLPort: 9, Probe: "sim:60",
	})
	if err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(filepath.Join(t.TempDir(), "offline.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st2.Close() })
	if _, err := app.Reset(context.Background(), st2, tgt); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srvOffline := &Server{
		Store: st2, Wake: wake.NewManager(log), Failures: ratelimit.NewFailures(),
		Version: "test", Log: log, StatusProbeTimeout: 100 * time.Millisecond,
	}
	mux := http.NewServeMux()
	srvOffline.Register(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	resp2, err := http.Get(ts.URL + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("status offline: want 200, got %d", resp2.StatusCode)
	}
	var m2 map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&m2); err != nil {
		t.Fatal(err)
	}
	if m2["ok"] != true || m2["online"] != false || m2["target"] != "SleepPC" {
		t.Fatalf("unexpected offline payload: %v", m2)
	}
	if _, hasVia := m2["via"]; hasVia {
		t.Fatalf("offline response should not include via: %v", m2)
	}

	// Unconfigured server → 503 not_configured.
	stEmpty, err := store.Open(filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stEmpty.Close() })
	srvEmpty := &Server{Store: stEmpty, Wake: wake.NewManager(log), Failures: ratelimit.NewFailures(), Version: "test", Log: log}
	muxEmpty := http.NewServeMux()
	srvEmpty.Register(muxEmpty)
	tsEmpty := httptest.NewServer(muxEmpty)
	t.Cleanup(tsEmpty.Close)

	resp3, err := http.Get(tsEmpty.URL + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != 503 {
		t.Fatalf("unconfigured status: want 503, got %d", resp3.StatusCode)
	}
}

func TestWakeMessageOmitsAttemptCount(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "wake-msg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Close() })
	tgt, err := app.ValidateTarget(app.TargetInput{
		Name: "SlowPC", MAC: "02:00:00:00:00:03", IP: "127.0.0.1",
		Broadcast: "127.0.0.1", WOLPort: sink.LocalAddr().(*net.UDPAddr).Port,
		Probe: "sim:10",
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := app.Reset(context.Background(), st, tgt)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(context.Background(), "poll_interval_ms", "150"); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := wake.NewManager(log)
	s := &Server{Store: st, Wake: mgr, Failures: ratelimit.NewFailures(), Version: "test", Log: log}
	mux := http.NewServeMux()
	s.Register(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	step := totp.Step(time.Now(), info.Params.Period)
	code, err := totp.Generate(info.Secret, info.Params, step)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"kid": info.KID, "code": code})
	resp, err := http.Post(ts.URL+"/api/v1/wake", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var wakeRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&wakeRes)
	ticket := wakeRes["ticket"].(string)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/api/v1/wake/ws?ticket=" + ticket
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	// Wait until at least 1 probe attempt has completed.
	for {
		var status wake.Status
		if err := wsjson.Read(ctx, conn, &status); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(status.Message, "lần thử") {
			t.Fatalf("wake message should not contain attempt count: %q", status.Message)
		}
		if status.Attempts >= 1 {
			break
		}
	}
}
