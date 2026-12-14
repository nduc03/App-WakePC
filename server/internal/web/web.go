// Package web serves the small admin UI (separate port from the API).
//
// Login: username = MAC address of the target machine, password stored in the
// DB (random 6 chars on first start, must be changed on first login). Before
// a target exists only the password is checked.
//
// The pairing QR is shown exactly once, right after a token is created on
// the reset page; there is no way to display it again other than resetting.
// Without a target or without a token (first start, MAC changed) every page
// redirects to the reset page, which doubles as the first-time setup.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"html/template"
	"io/fs"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"wakepc/internal/app"
	"wakepc/internal/ratelimit"
	"wakepc/internal/store"
	"wakepc/internal/wol"
)

//go:embed templates/*.html static/*
var assets embed.FS

const (
	cookieName       = "wakepc_admin"
	sessionTTL       = 8 * time.Hour
	loginMaxFailures = 10
	loginWindow      = 5 * time.Minute
)

type Server struct {
	Store          *store.Store
	Log            *slog.Logger
	Version        string
	ClientIPHeader string // e.g. CF-Connecting-IP when behind cloudflared
	BasePath       string // optional URL path prefix when behind a path-based proxy, e.g. "/admin"
	// WakeActive reports whether a wake session is in progress (optional).
	WakeActive func() bool
	Now        func() time.Time

	once     sync.Once
	basePath string
	inner    *http.ServeMux
	tpl      *template.Template
	failures *ratelimit.Failures
	mu       sync.Mutex
	sessions map[string]*session
}

type session struct {
	id      string
	csrf    string
	expires time.Time
	pairURI string // one-time pairing URI to show on /paired
}

type ctxKey struct{}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) init() {
	s.once.Do(func() {
		if norm, err := app.NormalizeBasePath(s.BasePath); err == nil {
			s.basePath = norm
		}
		s.sessions = map[string]*session{}
		s.failures = ratelimit.NewFailures()
		funcs := template.FuncMap{
			"fmtTime": func(t time.Time) string {
				if t.IsZero() {
					return "—"
				}
				return t.Local().Format("2006-01-02 15:04:05")
			},
			"dur": func(a time.Time, b *time.Time) string {
				if b == nil {
					return ""
				}
				return b.Sub(a).Round(time.Second).String()
			},
			"val": func(f url.Values, key, def string) string {
				if f != nil {
					if _, ok := f[key]; ok {
						return f.Get(key)
					}
				}
				return def
			},
		}
		s.tpl = template.Must(template.New("").Funcs(funcs).ParseFS(assets, "templates/*.html"))
		s.inner = http.NewServeMux()
		s.registerRoutes(s.inner)
	})
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	static, _ := fs.Sub(assets, "static")
	mux.Handle("GET /static/", s.headers(http.StripPrefix("/static/", http.FileServerFS(static))))
	mux.Handle("GET /login", s.headers(http.HandlerFunc(s.loginForm)))
	mux.Handle("POST /login", s.headers(http.HandlerFunc(s.loginSubmit)))
	mux.Handle("POST /logout", s.auth(s.logout))
	mux.Handle("GET /{$}", s.auth(s.index))
	mux.Handle("GET /setup", s.auth(func(w http.ResponseWriter, r *http.Request, _ *session) {
		s.redirect(w, r, "/reset")
	}))
	mux.Handle("GET /reset", s.auth(s.resetForm))
	mux.Handle("POST /reset", s.auth(s.resetSubmit))
	mux.Handle("GET /paired", s.auth(s.paired))
	mux.Handle("GET /account", s.auth(s.accountForm))
	mux.Handle("POST /account", s.auth(s.accountSubmit))
	mux.Handle("GET /settings", s.auth(s.settingsForm))
	mux.Handle("POST /settings", s.auth(s.settingsSubmit))
}

// Register mounts the admin routes on mux (at BasePath if set, or root).
func (s *Server) Register(mux *http.ServeMux) {
	s.init()
	if s.basePath == "" {
		s.registerRoutes(mux)
		return
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2, _ := stripBasePath(r, s.basePath)
		s.inner.ServeHTTP(w, r2)
	})
	mux.Handle(s.basePath, h)
	mux.Handle(s.basePath+"/", h)
}

// Handler returns a standalone http.Handler for a dedicated admin port.
// When BasePath is set it accepts both prefixed paths (e.g. Cloudflare Tunnel
// or proxy without rewrite) and stripped paths (e.g. Nginx proxy_pass with
// trailing slash), always generating links, redirects and cookies under BasePath.
func (s *Server) Handler() http.Handler {
	s.init()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r2, ok := stripBasePath(r, s.basePath); ok {
			r = r2
		}
		s.inner.ServeHTTP(w, r)
	})
}

func stripBasePath(r *http.Request, base string) (*http.Request, bool) {
	if base == "" {
		return r, true
	}
	if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
		return r, false
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path = strings.TrimPrefix(r.URL.Path, base)
	if r2.URL.Path == "" {
		r2.URL.Path = "/"
	}
	if r.URL.RawPath != "" {
		if r.URL.RawPath == base || strings.HasPrefix(r.URL.RawPath, base+"/") {
			r2.URL.RawPath = strings.TrimPrefix(r.URL.RawPath, base)
			if r2.URL.RawPath == "" {
				r2.URL.RawPath = "/"
			}
		} else {
			r2.URL.RawPath = ""
		}
	}
	return r2, true
}

func firstHeader(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// prefix returns the external URL path prefix for links, redirects and cookies.
// Explicit BasePath takes precedence; otherwise a valid X-Forwarded-Prefix
// header from a stripping reverse proxy is honoured.
func (s *Server) prefix(r *http.Request) string {
	if s.basePath != "" {
		return s.basePath
	}
	raw := firstHeader(r.Header.Get("X-Forwarded-Prefix"))
	if !strings.HasPrefix(raw, "/") {
		return ""
	}
	if p, err := app.NormalizeBasePath(raw); err == nil {
		return p
	}
	return ""
}

func (s *Server) path(r *http.Request, p string) string {
	return s.prefix(r) + p
}

func (s *Server) cookiePath(r *http.Request) string {
	if p := s.prefix(r); p != "" {
		return p
	}
	return "/"
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, p string) {
	http.Redirect(w, r, s.path(r, p), http.StatusSeeOther)
}

// Pages reachable while there is no target / no token yet.
var allowedWithoutToken = map[string]bool{
	"/reset": true, "/paired": true, "/account": true, "/logout": true, "/settings": true,
}

// ------------------------------------------------------------------ plumbing

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// auth requires a valid session; POSTs also need the session CSRF token and
// a same-origin Origin header. While the admin password is still the
// temporary one, every page except /account and /logout redirects there.
func (s *Server) auth(h func(http.ResponseWriter, *http.Request, *session)) http.Handler {
	return s.headers(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := s.current(r)
		if sess == nil {
			if r.Method == http.MethodGet {
				s.redirect(w, r, "/login")
			} else {
				http.Error(w, "Phiên đăng nhập đã hết hạn — đăng nhập lại", http.StatusForbidden)
			}
			return
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "Form lỗi", http.StatusBadRequest)
				return
			}
			if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.csrf)) != 1 || !sameOrigin(r) {
				http.Error(w, "CSRF token không hợp lệ — tải lại trang rồi thử lại", http.StatusForbidden)
				return
			}
		}
		if r.URL.Path != "/account" && r.URL.Path != "/logout" {
			if _, must, err := s.Store.AdminPassword(r.Context()); err == nil && must {
				s.redirect(w, r, "/account")
				return
			}
		}
		if !allowedWithoutToken[r.URL.Path] && r.Method == http.MethodGet {
			t, err1 := s.Store.Target(r.Context())
			k, err2 := s.Store.ActiveKey(r.Context())
			if err1 == nil && err2 == nil && (t == nil || k == nil) {
				s.redirect(w, r, "/reset")
				return
			}
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, sess)), sess)
	}))
}

func (s *Server) current(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[c.Value]
	if sess == nil {
		return nil
	}
	if s.now().After(sess.expires) {
		delete(s.sessions, c.Value)
		return nil
	}
	return sess
}

func (s *Server) newSession(w http.ResponseWriter, r *http.Request) *session {
	now := s.now()
	sess := &session{id: randToken(32), csrf: randToken(24), expires: now.Add(sessionTTL)}
	s.mu.Lock()
	for id, v := range s.sessions {
		if now.After(v.expires) {
			delete(s.sessions, id)
		}
	}
	s.sessions[sess.id] = sess
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: sess.id, Path: s.cookiePath(r), MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r),
	})
	return sess
}

// dropOtherSessions logs out every session except keep (after a password
// or username change).
func (s *Server) dropOtherSessions(keep *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.sessions {
		if keep == nil || id != keep.id {
			delete(s.sessions, id)
		}
	}
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(firstHeader(r.Header.Get("X-Forwarded-Proto")), "https")
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return true // old browsers / curl; CSRF token still required
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	if xfh := firstHeader(r.Header.Get("X-Forwarded-Host")); xfh != "" && strings.EqualFold(u.Host, xfh) {
		return true
	}
	return false
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, sess *session, data map[string]any) {
	data["Version"] = s.Version
	data["Base"] = s.prefix(r)
	if sess != nil {
		data["CSRF"] = sess.csrf
		data["LoggedIn"] = true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
	}
	if err := s.tpl.ExecuteTemplate(w, name, data); err != nil {
		s.Log.Error("render", "tpl", name, "err", err)
	}
}

func (s *Server) dbError(w http.ResponseWriter, err error) {
	s.Log.Error("admin db", "err", err)
	http.Error(w, "Lỗi đọc/ghi DB: "+err.Error(), http.StatusInternalServerError)
}

// ensurePassword makes sure a password exists (the row may have been deleted
// by hand while running) and logs the temporary one.
func (s *Server) ensurePassword(ctx context.Context) {
	created, err := s.Store.InitAdminPassword(ctx, app.RandomPassword(6))
	if err != nil {
		s.Log.Error("init admin password", "err", err)
		return
	}
	if created {
		if v, _, err := s.Store.AdminPassword(ctx); err == nil {
			s.Log.Warn("đã tạo mật khẩu admin tạm thời — đăng nhập và đổi ngay", "password", v)
		}
	}
}

// --------------------------------------------------------------------- login

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if s.current(r) != nil {
		s.redirect(w, r, "/")
		return
	}
	s.ensurePassword(r.Context())
	s.renderLogin(w, r, 0, "", "")
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, user, errMsg string) {
	t, err := s.Store.Target(r.Context())
	if err != nil {
		s.dbError(w, err)
		return
	}
	_, must, _ := s.Store.AdminPassword(r.Context())
	s.render(w, r, status, "login.html", nil, map[string]any{
		"Title": "Đăng nhập", "HasTarget": t != nil, "TempPassword": must,
		"User": user, "Error": errMsg,
	})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := r.ParseForm(); err != nil || !sameOrigin(r) {
		http.Error(w, "Yêu cầu không hợp lệ", http.StatusBadRequest)
		return
	}
	client := ratelimit.ClientIP(r, s.ClientIPHeader)
	now := s.now()
	user := strings.TrimSpace(r.PostFormValue("username"))
	if ra, blocked := s.failures.Blocked(client, loginMaxFailures, loginWindow, now); blocked {
		s.renderLogin(w, r, http.StatusTooManyRequests, user,
			"Sai quá nhiều lần — thử lại sau "+strconv.Itoa(int(math.Ceil(ra.Seconds())))+" giây")
		return
	}
	stored, must, err := s.Store.AdminPassword(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	t, err := s.Store.Target(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	pw := r.PostFormValue("password")
	userOK := t == nil || app.SameMAC(user, t.MAC)
	if !app.CheckPassword(stored, pw) || !userOK {
		s.failures.Fail(client, loginWindow, now)
		s.Log.Warn("admin login failed", "client", client, "user", user)
		s.renderLogin(w, r, http.StatusUnauthorized, user, "Sai tên đăng nhập (MAC) hoặc mật khẩu")
		return
	}
	s.failures.Reset(client)
	// A plain password typed into the DB by hand: hash it now. The temporary
	// one stays plain until changed so it can be re-logged after a restart.
	if !app.IsHashed(stored) && !must {
		if err := app.SetAdminPassword(ctx, s.Store, pw); err != nil {
			s.Log.Error("rehash admin password", "err", err)
		}
	}
	s.newSession(w, r)
	s.Log.Info("admin login", "client", client)
	switch {
	case must:
		s.redirect(w, r, "/account")
	default:
		s.redirect(w, r, "/")
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, sess *session) {
	s.mu.Lock()
	delete(s.sessions, sess.id)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: s.cookiePath(r), MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: isHTTPS(r)})
	s.redirect(w, r, "/login")
}

// ----------------------------------------------------------------- dashboard

func (s *Server) index(w http.ResponseWriter, r *http.Request, sess *session) {
	ctx := r.Context()
	t, err := s.Store.Target(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	k, err := s.Store.ActiveKey(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if t == nil || k == nil {
		s.redirect(w, r, "/reset")
		return
	}
	set, err := s.Store.Settings(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	wakes, _ := s.Store.RecentWakes(ctx, 10)
	cooldownLeft := 0
	if last, ok, _ := s.Store.LastWakeAt(ctx); ok {
		if d := last.Add(time.Duration(set.CooldownSec) * time.Second).Sub(s.now()); d > 0 {
			cooldownLeft = int(math.Ceil(d.Seconds()))
		}
	}
	active := s.WakeActive != nil && s.WakeActive()
	s.render(w, r, 0, "index.html", sess, map[string]any{
		"Title": "Tổng quan", "Target": t, "Key": k, "Settings": set, "Wakes": wakes,
		"CooldownLeft": cooldownLeft, "WakeActive": active,
		"BaseURLPlaceholder": set.BaseURL == "" || app.IsPlaceholderURL(set.BaseURL),
	})
}

// ------------------------------------------------- reset token (and setup)

// targetForm drives target.html in its three modes:
//
//	Setup   no target yet (first start): MAC is entered here
//	NoKey   target exists but no token (MAC just changed, key deleted)
//	normal  replacing a working token: the admin password is asked again
type targetForm struct {
	Target  *store.Target
	HasKey  bool
	BaseURL string
	Form    url.Values
	Error   string
}

func (s *Server) renderTarget(w http.ResponseWriter, r *http.Request, status int, sess *session, f targetForm) {
	title := "Reset token"
	if f.Target == nil {
		title = "Thiết lập lần đầu"
	}
	s.render(w, r, status, "target.html", sess, map[string]any{
		"Title": title, "Setup": f.Target == nil, "NoKey": f.Target != nil && !f.HasKey,
		"NeedPassword": f.HasKey, "Target": f.Target, "Form": f.Form, "Error": f.Error,
		"BaseURL": f.BaseURL, "BaseURLPlaceholder": f.BaseURL == "" || app.IsPlaceholderURL(f.BaseURL),
	})
}

// loadTargetForm reads the current target, whether a token exists and the
// Base URL.
func (s *Server) loadTargetForm(ctx context.Context) (targetForm, error) {
	var f targetForm
	t, err := s.Store.Target(ctx)
	if err != nil {
		return f, err
	}
	k, err := s.Store.ActiveKey(ctx)
	if err != nil {
		return f, err
	}
	set, err := s.Store.Settings(ctx)
	if err != nil {
		return f, err
	}
	return targetForm{Target: t, HasKey: k != nil, BaseURL: set.BaseURL}, nil
}

func (s *Server) resetForm(w http.ResponseWriter, r *http.Request, sess *session) {
	f, err := s.loadTargetForm(r.Context())
	if err != nil {
		s.dbError(w, err)
		return
	}
	s.renderTarget(w, r, 0, sess, f)
}

func parseTargetInput(f url.Values) (app.TargetInput, error) {
	in := app.TargetInput{
		Name: f.Get("name"), MAC: f.Get("mac"), IP: f.Get("ip"),
		Broadcast: f.Get("broadcast"), Probe: f.Get("probe"),
	}
	if p := strings.TrimSpace(f.Get("wol_port")); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return in, errInvalidPort
		}
		in.WOLPort = n
	}
	return in, nil
}

type webError string

func (e webError) Error() string { return string(e) }

const errInvalidPort = webError("Cổng WOL không hợp lệ")

// resetSubmit issues a new token and saves IP / name / Base URL / advanced
// fields. On first setup it also takes the MAC; afterwards the MAC (= login
// name) is changed on the account page, which revokes the token and sends
// the admin back here.
func (s *Server) resetSubmit(w http.ResponseWriter, r *http.Request, sess *session) {
	ctx := r.Context()
	form, err := s.loadTargetForm(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	f := r.PostForm
	form.Form = f
	fail := func(status int, msg string) {
		form.Error = msg
		s.renderTarget(w, r, status, sess, form)
	}
	// Replacing a working token needs the password again; first setup and
	// "no token yet" do not (nothing to lose, the admin just logged in).
	if form.HasKey && !s.checkCurrentPassword(r, f.Get("password")) {
		fail(http.StatusUnauthorized, "Mật khẩu xác nhận không đúng")
		return
	}
	in, err := parseTargetInput(f)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if cur := form.Target; cur != nil {
		in.MAC = cur.MAC
		if strings.TrimSpace(in.Name) == "" {
			in.Name = cur.Name
		}
	}
	t, err := app.ValidateTarget(in)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	base, err := app.NormalizeBaseURL(f.Get("base_url"))
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	// Base URL first: it is embedded in the new QR.
	if err := s.Store.SetSetting(ctx, "base_url", base); err != nil {
		s.dbError(w, err)
		return
	}
	info, err := app.Reset(ctx, s.Store, t)
	if err != nil {
		s.Log.Error("reset", "err", err)
		fail(http.StatusInternalServerError, "Lỗi lưu DB: "+err.Error())
		return
	}
	s.Log.Info("token reset", "kid", info.KID, "target", t.Name, "mac", t.MAC, "ip", t.IP,
		"base_url", base, "client", ratelimit.ClientIP(r, s.ClientIPHeader))
	s.mu.Lock()
	sess.pairURI = info.URI()
	s.mu.Unlock()
	s.redirect(w, r, "/paired")
}

// paired shows the pairing QR once and forgets it.
func (s *Server) paired(w http.ResponseWriter, r *http.Request, sess *session) {
	s.mu.Lock()
	uri := sess.pairURI
	sess.pairURI = ""
	s.mu.Unlock()
	if uri == "" {
		s.redirect(w, r, "/")
		return
	}
	png, err := qrcode.Encode(uri, qrcode.Medium, 360)
	if err != nil {
		http.Error(w, "Lỗi tạo QR: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.render(w, r, 0, "paired.html", sess, map[string]any{
		"Title": "Mã ghép cặp",
		"URI":   uri,
		"QR":    template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)),
	})
}

// ------------------------------------------------------------------- account

func (s *Server) checkCurrentPassword(r *http.Request, pw string) bool {
	stored, _, err := s.Store.AdminPassword(r.Context())
	return err == nil && app.CheckPassword(stored, pw)
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, status int, sess *session, f url.Values, errMsg, okMsg string) {
	t, err := s.Store.Target(r.Context())
	if err != nil {
		s.dbError(w, err)
		return
	}
	_, must, _ := s.Store.AdminPassword(r.Context())
	s.render(w, r, status, "account.html", sess, map[string]any{
		"Title": "Tài khoản", "Target": t, "Must": must, "Form": f, "Error": errMsg, "OK": okMsg,
	})
}

func (s *Server) accountForm(w http.ResponseWriter, r *http.Request, sess *session) {
	s.renderAccount(w, r, 0, sess, nil, "", "")
}

// accountSubmit changes the password and/or the MAC. A new MAC means a new
// machine, so it revokes the token and redirects to the reset page.
func (s *Server) accountSubmit(w http.ResponseWriter, r *http.Request, sess *session) {
	ctx := r.Context()
	f := r.PostForm
	stored, must, err := s.Store.AdminPassword(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	t, err := s.Store.Target(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	fail := func(status int, msg string) { s.renderAccount(w, r, status, sess, f, msg, "") }

	// Forced change right after logging in with the temporary password: no
	// need to type it again.
	if !must && !app.CheckPassword(stored, f.Get("current")) {
		fail(http.StatusUnauthorized, "Mật khẩu hiện tại không đúng")
		return
	}
	newPw, confirm := f.Get("new"), f.Get("confirm")
	if must && newPw == "" {
		fail(http.StatusBadRequest, "Cần đặt mật khẩu mới thay cho mật khẩu tạm")
		return
	}
	if newPw != confirm {
		fail(http.StatusBadRequest, "Mật khẩu nhập lại không khớp")
		return
	}
	if must && app.CheckPassword(stored, newPw) {
		fail(http.StatusBadRequest, "Mật khẩu mới phải khác mật khẩu tạm")
		return
	}

	var newMAC string
	if t != nil {
		if m := strings.TrimSpace(f.Get("mac")); m != "" && !app.SameMAC(m, t.MAC) {
			norm, err := wol.NormalizeMAC(m)
			if err != nil {
				fail(http.StatusBadRequest, err.Error())
				return
			}
			newMAC = norm
		}
	}
	if newPw == "" && newMAC == "" {
		fail(http.StatusBadRequest, "Không có gì thay đổi")
		return
	}

	if newPw != "" {
		if err := app.SetAdminPassword(ctx, s.Store, newPw); err != nil {
			s.dbError(w, err)
			return
		}
		s.Log.Info("admin password changed")
	}
	if newMAC != "" {
		if err := s.Store.ChangeMAC(ctx, newMAC); err != nil {
			s.dbError(w, err)
			return
		}
		s.Log.Info("target MAC changed, token revoked", "old", t.MAC, "new", newMAC)
	}
	s.dropOtherSessions(sess)
	switch {
	case newMAC != "":
		s.redirect(w, r, "/reset") // no token now → set up a new one
	case must:
		s.redirect(w, r, "/")
	default:
		s.renderAccount(w, r, 0, sess, nil, "", "Đã đổi mật khẩu.")
	}
}

// ------------------------------------------------------------------ settings

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, status int, sess *session, f url.Values, errMsg, okMsg string) {
	set, err := s.Store.Settings(r.Context())
	if err != nil {
		s.dbError(w, err)
		return
	}
	s.render(w, r, status, "settings.html", sess, map[string]any{
		"Title": "Cài đặt", "Settings": set, "Form": f, "Error": errMsg, "OK": okMsg,
		"BaseURLPlaceholder": set.BaseURL == "" || app.IsPlaceholderURL(set.BaseURL),
	})
}

func (s *Server) settingsForm(w http.ResponseWriter, r *http.Request, sess *session) {
	s.renderSettings(w, r, 0, sess, nil, "", "")
}

func (s *Server) settingsSubmit(w http.ResponseWriter, r *http.Request, sess *session) {
	ctx := r.Context()
	f := r.PostForm
	base, err := app.NormalizeBaseURL(f.Get("base_url"))
	if err != nil {
		s.renderSettings(w, r, http.StatusBadRequest, sess, f, err.Error(), "")
		return
	}
	timeout, err := app.ParseTimeoutSec(f.Get("wake_timeout_sec"))
	if err != nil {
		s.renderSettings(w, r, http.StatusBadRequest, sess, f, err.Error(), "")
		return
	}
	prev, err := s.Store.Settings(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if err := s.Store.SetSetting(ctx, "base_url", base); err != nil {
		s.dbError(w, err)
		return
	}
	if err := s.Store.SetSetting(ctx, "wake_timeout_sec", strconv.Itoa(timeout)); err != nil {
		s.dbError(w, err)
		return
	}
	s.Log.Info("settings changed", "base_url", base, "wake_timeout_sec", timeout)
	msg := "Đã lưu."
	if base != prev.BaseURL {
		msg += " Base URL mới chỉ vào QR tạo từ lần reset sau — điện thoại đã ghép cặp thì sửa Base URL trong app (hoặc reset token để quét QR mới)."
	}
	s.renderSettings(w, r, 0, sess, nil, "", msg)
}
