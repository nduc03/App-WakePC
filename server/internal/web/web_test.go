package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"wakepc/internal/app"
	"wakepc/internal/store"
)

type harness struct {
	t   *testing.T
	st  *store.Store
	srv *httptest.Server
	c   *http.Client
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := &Server{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test"}
	mux := http.NewServeMux()
	s.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return &harness{t: t, st: st, srv: srv, c: c}
}

func (h *harness) get(path string) (int, string, string) {
	h.t.Helper()
	resp, err := h.c.Get(h.srv.URL + path)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(b)
}

func (h *harness) post(path string, form url.Values) (int, string, string) {
	h.t.Helper()
	resp, err := h.c.PostForm(h.srv.URL+path, form)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(b)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// csrf loads path and returns the CSRF token embedded in its form.
func (h *harness) csrf(path string) string {
	h.t.Helper()
	code, _, body := h.get(path)
	m := csrfRe.FindStringSubmatch(body)
	if code != 200 || m == nil {
		h.t.Fatalf("GET %s: %d, no csrf token", path, code)
	}
	return m[1]
}

func expect(t *testing.T, what string, code int, loc string, wantCode int, wantLoc string) {
	t.Helper()
	if code != wantCode || (wantLoc != "" && loc != wantLoc) {
		t.Fatalf("%s: got %d %q, want %d %q", what, code, loc, wantCode, wantLoc)
	}
}

func TestAdminFlow(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	temp, err := app.EnsureAdminPassword(ctx, h.st)
	if err != nil || len(temp) != 6 {
		t.Fatalf("temp password %q, err %v", temp, err)
	}

	code, loc, _ := h.get("/")
	expect(t, "anonymous /", code, loc, 303, "/login")
	_, _, body := h.get("/login")
	if !strings.Contains(body, "mật khẩu tạm") {
		t.Fatal("login page should mention the temporary password")
	}

	code, _, _ = h.post("/login", url.Values{"password": {"wrong"}})
	expect(t, "wrong password", code, "", 401, "")
	code, loc, _ = h.post("/login", url.Values{"password": {temp}})
	expect(t, "temp login", code, loc, 303, "/account")

	// Forced password change before anything else.
	code, loc, _ = h.get("/")
	expect(t, "/ while must-change", code, loc, 303, "/account")
	tok := h.csrf("/account")
	code, _, _ = h.post("/account", url.Values{"csrf": {tok}, "new": {temp}, "confirm": {temp}})
	expect(t, "same as temp", code, "", 400, "")
	code, _, _ = h.post("/account", url.Values{"new": {"pw1"}, "confirm": {"pw1"}})
	expect(t, "missing csrf", code, "", 403, "")
	code, loc, _ = h.post("/account", url.Values{"csrf": {tok}, "new": {"pw1"}, "confirm": {"pw1"}})
	expect(t, "set password", code, loc, 303, "/")
	if v, must, _ := h.st.AdminPassword(ctx); must || !app.IsHashed(v) {
		t.Fatalf("password should be hashed and not must-change: %q %v", v, must)
	}

	// No target yet → every page is forced to /reset (first-time setup mode).
	for _, p := range []string{"/", "/setup"} {
		code, loc, _ = h.get(p)
		expect(t, p+" without target", code, loc, 303, "/reset")
	}
	_, _, body = h.get("/reset")
	if !strings.Contains(body, "Thiết lập lần đầu") || strings.Contains(body, `name="password"`) ||
		!strings.Contains(body, "https://example.com") {
		t.Fatal("setup mode: needs MAC field, example Base URL, no password")
	}
	tok = h.csrf("/reset")
	code, _, _ = h.post("/reset", url.Values{"csrf": {tok}, "mac": {"aa-bb-cc-dd-ee-ff"},
		"ip": {"192.168.1.205"}, "base_url": {"ftp://x"}})
	expect(t, "bad base url", code, "", 400, "")
	code, loc, _ = h.post("/reset", url.Values{"csrf": {tok}, "mac": {"aa-bb-cc-dd-ee-ff"},
		"ip": {"192.168.1.205"}, "name": {"Test PC"}, "base_url": {"https://wake.home.test/"}})
	expect(t, "setup", code, loc, 303, "/paired")
	code, _, body = h.get("/paired")
	if code != 200 || !strings.Contains(body, "wakepc://pair?") ||
		!strings.Contains(body, "url=https%3A%2F%2Fwake.home.test") {
		t.Fatalf("paired page must carry the Base URL (code %d)", code)
	}
	key1, _ := h.st.ActiveKey(ctx)
	code, loc, _ = h.get("/paired")
	expect(t, "QR second time", code, loc, 303, "/")
	code, _, body = h.get("/")
	if code != 200 || strings.Contains(body, "wakepc://") || !strings.Contains(body, "AA:BB:CC:DD:EE:FF") ||
		strings.Contains(body, "địa chỉ mẫu") {
		t.Fatalf("dashboard must show target, no pairing URI, no placeholder warning (code %d)", code)
	}

	// Reset needs the password again; updates IP and issues a new key.
	tok = h.csrf("/reset")
	code, _, _ = h.post("/reset", url.Values{"csrf": {tok}, "ip": {"192.168.1.50"}, "password": {"nope"}})
	expect(t, "reset wrong password", code, "", 401, "")
	code, loc, _ = h.post("/reset", url.Values{"csrf": {tok}, "ip": {"192.168.1.50"}, "password": {"pw1"},
		"base_url": {"https://wake.home.test"}})
	expect(t, "reset", code, loc, 303, "/paired")
	if code, _, _ := h.get("/paired"); code != 200 {
		t.Fatal("paired after reset")
	}
	tgt, _ := h.st.Target(ctx)
	key2, _ := h.st.ActiveKey(ctx)
	if tgt.IP != "192.168.1.50" || tgt.MAC != "AA:BB:CC:DD:EE:FF" || tgt.Name != "Test PC" || key2.KID == key1.KID {
		t.Fatalf("reset result: %+v key %s→%s", tgt, key1.KID, key2.KID)
	}

	// Logout, then the username is the MAC (any notation).
	tok = h.csrf("/")
	code, loc, _ = h.post("/logout", url.Values{"csrf": {tok}})
	expect(t, "logout", code, loc, 303, "/login")
	code, loc, _ = h.get("/")
	expect(t, "after logout", code, loc, 303, "/login")
	code, _, _ = h.post("/login", url.Values{"username": {"11:22:33:44:55:66"}, "password": {"pw1"}})
	expect(t, "wrong MAC", code, "", 401, "")
	code, loc, _ = h.post("/login", url.Values{"username": {"aabbccddeeff"}, "password": {"pw1"}})
	expect(t, "MAC login", code, loc, 303, "/")

	// Changing the MAC (= username) revokes the token and forces /reset.
	tok = h.csrf("/account")
	code, loc, _ = h.post("/account", url.Values{"csrf": {tok}, "mac": {"02:00:00:00:00:01"}, "current": {"pw1"}})
	expect(t, "change MAC", code, loc, 303, "/reset")
	if tgt, _ := h.st.Target(ctx); tgt.MAC != "02:00:00:00:00:01" {
		t.Fatalf("MAC not updated: %s", tgt.MAC)
	}
	if k, _ := h.st.ActiveKey(ctx); k != nil {
		t.Fatal("changing MAC must revoke the token")
	}
	code, loc, _ = h.get("/")
	expect(t, "/ without token", code, loc, 303, "/reset")
	_, _, body = h.get("/reset")
	if !strings.Contains(body, "Chưa có token") || strings.Contains(body, `name="password"`) {
		t.Fatal("no-token mode: notice, no password confirmation")
	}
	tok = h.csrf("/reset")
	code, loc, _ = h.post("/reset", url.Values{"csrf": {tok}, "ip": {"192.168.1.50"},
		"base_url": {"https://wake.home.test"}})
	expect(t, "reset after MAC change", code, loc, 303, "/paired")
	if k, _ := h.st.ActiveKey(ctx); k == nil {
		t.Fatal("new token expected")
	}
	if tgt, _ := h.st.Target(ctx); tgt.MAC != "02:00:00:00:00:01" {
		t.Fatalf("reset must keep the new MAC: %s", tgt.MAC)
	}

	// Settings page: Base URL + wake timeout.
	tok = h.csrf("/settings")
	code, _, _ = h.post("/settings", url.Values{"csrf": {tok}, "base_url": {"https://wake.home.test"}, "wake_timeout_sec": {"5"}})
	expect(t, "timeout too small", code, "", 400, "")
	code, _, body = h.post("/settings", url.Values{"csrf": {tok}, "base_url": {"https://new.home.test/"}, "wake_timeout_sec": {"240"}})
	if code != 200 || !strings.Contains(body, "Đã lưu") {
		t.Fatalf("settings save: %d", code)
	}
	if set, _ := h.st.Settings(ctx); set.BaseURL != "https://new.home.test" || set.WakeTimeoutSec != 240 {
		t.Fatalf("settings not saved: %+v", set)
	}
}

func TestPlainPasswordInDBIsRehashed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := h.st.SetAdminPassword(ctx, "typed-by-hand", false); err != nil {
		t.Fatal(err)
	}
	code, loc, _ := h.post("/login", url.Values{"password": {"typed-by-hand"}})
	expect(t, "plain login", code, loc, 303, "/")
	if v, _, _ := h.st.AdminPassword(ctx); !app.IsHashed(v) || !app.CheckPassword(v, "typed-by-hand") {
		t.Fatalf("not re-hashed: %q", v)
	}
}

func TestLoginLockout(t *testing.T) {
	h := newHarness(t)
	if _, err := app.EnsureAdminPassword(context.Background(), h.st); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < loginMaxFailures; i++ {
		h.post("/login", url.Values{"password": {"bad"}})
	}
	code, _, _ := h.post("/login", url.Values{"password": {"bad"}})
	expect(t, "locked", code, "", 429, "")
}

func TestAdminBasePathMounted(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if err := st.SetAdminPassword(ctx, "pw1", false); err != nil {
		t.Fatal(err)
	}

	s := &Server{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test", BasePath: "/admin/"}
	mux := http.NewServeMux()
	s.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	h := &harness{t: t, st: st, srv: srv, c: c}

	// Root should NOT serve admin when mounted on a shared mux with BasePath.
	code, _, _ := h.get("/")
	expect(t, "root 404", code, "", 404, "")

	// Both /admin and /admin/ redirect anonymous visitors to /admin/login.
	code, loc, _ := h.get("/admin")
	expect(t, "anonymous /admin", code, loc, 303, "/admin/login")
	code, loc, _ = h.get("/admin/")
	expect(t, "anonymous /admin/", code, loc, 303, "/admin/login")

	// Login page renders prefixed form action and static assets.
	code, _, body := h.get("/admin/login")
	if code != 200 || !strings.Contains(body, `action="/admin/login"`) || !strings.Contains(body, `href="/admin/static/app.css"`) {
		t.Fatalf("login page missing /admin prefix (code %d)", code)
	}

	// Static asset works under /admin/static/.
	code, _, body = h.get("/admin/static/app.js")
	if code != 200 || !strings.Contains(body, "navigator.clipboard") {
		t.Fatalf("static asset under /admin: %d", code)
	}

	// Login sets cookie scoped to /admin and redirects to /admin/.
	resp, err := c.PostForm(srv.URL+"/admin/login", url.Values{"password": {"pw1"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	expect(t, "login under /admin", resp.StatusCode, resp.Header.Get("Location"), 303, "/admin/")
	var gotCookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == cookieName {
			gotCookie = ck
		}
	}
	if gotCookie == nil || gotCookie.Path != "/admin" {
		t.Fatalf("cookie path = %+v, want /admin", gotCookie)
	}

	// Logged in without target redirects to /admin/reset, and /admin/reset renders prefixed links.
	code, loc, _ = h.get("/admin/")
	expect(t, "/admin/ without target", code, loc, 303, "/admin/reset")
	code, _, body = h.get("/admin/reset")
	if code != 200 || !strings.Contains(body, `action="/admin/reset"`) || !strings.Contains(body, `action="/admin/logout"`) {
		t.Fatalf("reset page missing /admin prefix (code %d)", code)
	}

	// Logout redirects to /admin/login.
	tok := h.csrf("/admin/reset")
	code, loc, _ = h.post("/admin/logout", url.Values{"csrf": {tok}})
	expect(t, "logout under /admin", code, loc, 303, "/admin/login")
}

func TestAdminDedicatedHandlerStrippedProxy(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SetAdminPassword(context.Background(), "pw1", false); err != nil {
		t.Fatal(err)
	}

	// Simulates Nginx `location /admin/ { proxy_pass http://127.0.0.1:8081/; }`
	// which strips /admin before forwarding to the dedicated admin handler.
	s := &Server{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "test", BasePath: "/admin"}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)

	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	h := &harness{t: t, st: st, srv: srv, c: c}

	code, loc, _ := h.get("/")
	expect(t, "stripped /", code, loc, 303, "/admin/login")
	code, _, body := h.get("/login")
	if code != 200 || !strings.Contains(body, `action="/admin/login"`) || !strings.Contains(body, `href="/admin/static/app.css"`) {
		t.Fatalf("stripped /login missing /admin prefix (code %d)", code)
	}
	code, _, _ = h.get("/static/app.css")
	expect(t, "stripped static", code, "", 200, "")
}

func TestAdminForwardedPrefixAndHost(t *testing.T) {
	h := newHarness(t)
	if err := h.st.SetAdminPassword(context.Background(), "pw1", false); err != nil {
		t.Fatal(err)
	}

	// Valid X-Forwarded-Prefix when BasePath is not configured.
	req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/", nil)
	req.Header.Set("X-Forwarded-Prefix", "/admin")
	resp, err := h.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	expect(t, "forwarded prefix redirect", resp.StatusCode, resp.Header.Get("Location"), 303, "/admin/login")

	// Malicious X-Forwarded-Prefix must be ignored.
	req, _ = http.NewRequest(http.MethodGet, h.srv.URL+"/", nil)
	req.Header.Set("X-Forwarded-Prefix", "//evil.com")
	resp, err = h.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	expect(t, "malicious prefix ignored", resp.StatusCode, resp.Header.Get("Location"), 303, "/login")

	// X-Forwarded-Host is accepted by sameOrigin when proxy doesn't preserve Host.
	form := url.Values{"password": {"pw1"}}.Encode()
	req, _ = http.NewRequest(http.MethodPost, h.srv.URL+"/login", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://wake.example.com")
	req.Header.Set("X-Forwarded-Host", "wake.example.com")
	req.Header.Set("X-Forwarded-Prefix", "/admin")
	resp, err = h.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	expect(t, "login with forwarded host+prefix", resp.StatusCode, resp.Header.Get("Location"), 303, "/admin/")
}
