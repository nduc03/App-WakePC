// Command wakepc is a self-contained Wake-on-LAN server with TOTP auth.
//
//	wakepc [serve]  run HTTP API + admin UI (default)
//	wakepc reset    reset token from the terminal (headless setup), prints QR once
//	wakepc show     print the current configuration (never the secret)
//	wakepc passwd   reset / set the admin UI password
//	wakepc version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"wakepc/internal/api"
	"wakepc/internal/app"
	"wakepc/internal/pairing"
	"wakepc/internal/ratelimit"
	"wakepc/internal/store"
	"wakepc/internal/wake"
	"wakepc/internal/web"
)

// Set via -ldflags "-X main.version=..."
var version = "0.1.0-dev"

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "reset":
		err = reset(args)
	case "show":
		err = show(args)
	case "passwd":
		err = passwd(args)
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `wakepc %s — bật PC từ xa qua Wake-on-LAN, xác thực TOTP

Usage:
  wakepc [serve] [-db FILE] [-listen ADDR] [-admin-listen ADDR] [-admin-path PATH] [-api-path PATH] [-client-ip-header NAME]
  wakepc reset   [-db FILE] -mac MAC -ip IP [-name NAME] [-url BASE_URL] [-broadcast ADDR] [-port N] [-probe M]
  wakepc show    [-db FILE]
  wakepc passwd  [-db FILE] [-set PASSWORD]   (không -set: tạo mật khẩu tạm 6 ký tự)
  wakepc version

Env: WAKEPC_DB, WAKEPC_LISTEN, WAKEPC_ADMIN_LISTEN, WAKEPC_ADMIN_PATH, WAKEPC_API_PATH, WAKEPC_CLIENT_IP_HEADER
`, version)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dbPath := fs.String("db", env("WAKEPC_DB", "wakepc.db"), "SQLite database file")
	listen := fs.String("listen", env("WAKEPC_LISTEN", ":8080"), "API listen address (expose this one via Cloudflare Tunnel)")
	adminListen := fs.String("admin-listen", env("WAKEPC_ADMIN_LISTEN", ":8081"),
		"admin UI listen address; same as -listen to share one port, 'off' to disable")
	adminPath := fs.String("admin-path", env("WAKEPC_ADMIN_PATH", ""),
		"URL path prefix for admin UI behind a path-based proxy (e.g. /admin)")
	apiPath := fs.String("api-path", env("WAKEPC_API_PATH", ""),
		"URL path prefix for API behind a path-based proxy that keeps the prefix (e.g. /wake)")
	ipHeader := fs.String("client-ip-header", env("WAKEPC_CLIENT_IP_HEADER", ""),
		"trusted header(s) carrying the real client IP, separated by ';' in priority order (e.g. CF-Connecting-IP;X-Forwarded-For)")
	jsonLog := fs.Bool("log-json", false, "log as JSON")
	_ = fs.Parse(args)

	normAdminPath, err := app.NormalizeBasePath(*adminPath)
	if err != nil {
		return fmt.Errorf("-admin-path: %w", err)
	}
	normAPIPath, err := app.NormalizeBasePath(*apiPath)
	if err != nil {
		return fmt.Errorf("-api-path: %w", err)
	}

	var handler slog.Handler = slog.NewTextHandler(os.Stderr, nil)
	if *jsonLog {
		handler = slog.NewJSONHandler(os.Stderr, nil)
	}
	log := slog.New(handler)

	st, err := store.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("open db %s: %w", *dbPath, err)
	}
	defer st.Close()

	mgr := wake.NewManager(log)
	mgr.OnFinish = func(s *wake.Session, final wake.Status) {
		var onlineAt *time.Time
		if final.State == wake.Online {
			t := s.Started.Add(time.Duration(final.ElapsedMS) * time.Millisecond)
			onlineAt = &t
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := st.FinishWake(ctx, s.ID, string(final.State), onlineAt, final.Message); err != nil {
			log.Error("log wake result", "err", err)
		}
	}

	apiSrv := &api.Server{
		Store: st, Wake: mgr, Failures: ratelimit.NewFailures(),
		ClientIPHeader: *ipHeader, BasePath: normAPIPath, Version: version, Log: log,
	}
	webSrv := &web.Server{
		Store: st, Log: log, Version: version, ClientIPHeader: *ipHeader,
		BasePath:   normAdminPath,
		WakeActive: func() bool { return mgr.Active() != nil },
	}

	apiMux := http.NewServeMux()
	apiSrv.Register(apiMux)

	var servers []*http.Server
	roles := map[*http.Server]string{}
	if *adminListen == *listen {
		webSrv.Register(apiMux)
		s := newHTTPServer(*listen, apiMux)
		servers, roles[s] = append(servers, s), "api+admin"
	} else {
		s := newHTTPServer(*listen, apiMux)
		servers, roles[s] = append(servers, s), "api"
		if *adminListen != "off" && *adminListen != "" {
			a := newHTTPServer(*adminListen, webSrv.Handler())
			servers, roles[a] = append(servers, a), "admin"
		}
	}

	if *adminListen != "off" && *adminListen != "" {
		if pw, err := app.EnsureAdminPassword(context.Background(), st); err != nil {
			return fmt.Errorf("admin password: %w", err)
		} else if pw != "" {
			log.Warn("mật khẩu admin tạm thời — đăng nhập admin UI và đổi ngay", "password", pw, "admin", *adminListen)
		}
	}
	if _, _, _, ok, _ := app.Current(context.Background(), st); !ok {
		log.Warn("chưa có token — mở admin UI để thiết lập lần đầu", "admin", *adminListen)
	}

	errc := make(chan error, len(servers))
	for _, s := range servers {
		attrs := []any{"role", roles[s], "addr", s.Addr, "db", *dbPath, "version", version}
		if normAdminPath != "" && (roles[s] == "admin" || roles[s] == "api+admin") {
			attrs = append(attrs, "admin_path", normAdminPath)
		}
		if normAPIPath != "" && (roles[s] == "api" || roles[s] == "api+admin") {
			attrs = append(attrs, "api_path", normAPIPath)
		}
		log.Info("listening", attrs...)
		go func(s *http.Server) {
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(s)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errc:
		return err
	}
	shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shCtx)
	}
	return nil
}

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
}

func printPairing(info pairing.Info) error {
	uri := info.URI()
	q, err := qrcode.New(uri, qrcode.Low)
	if err != nil {
		return err
	}
	fmt.Println(q.ToSmallString(false))
	fmt.Println(uri)
	return nil
}

func reset(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ExitOnError)
	dbPath := fs.String("db", env("WAKEPC_DB", "wakepc.db"), "SQLite database file")
	mac := fs.String("mac", "", "target MAC address (required)")
	ip := fs.String("ip", "", "target IPv4 address (required)")
	name := fs.String("name", "", "display name")
	bcast := fs.String("broadcast", "", "broadcast address (default 255.255.255.255)")
	port := fs.Int("port", 0, "WOL UDP port (default 9)")
	probeM := fs.String("probe", "", "auto | icmp | exec | tcp:PORT (comma-separated)")
	baseURL := fs.String("url", "", "Base URL app dùng (nhúng vào QR), vd https://wake.your-domain.com")
	_ = fs.Parse(args)
	if *mac == "" || *ip == "" {
		return errors.New("cần -mac và -ip")
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	in := app.TargetInput{Name: *name, MAC: *mac, IP: *ip, Broadcast: *bcast, WOLPort: *port, Probe: *probeM}
	if cur, _ := st.Target(ctx); cur != nil {
		if in.Name == "" {
			in.Name = cur.Name
		}
		if in.Broadcast == "" {
			in.Broadcast = cur.Broadcast
		}
		if in.WOLPort == 0 {
			in.WOLPort = cur.WOLPort
		}
		if in.Probe == "" {
			in.Probe = cur.Probe
		}
	}
	t, err := app.ValidateTarget(in)
	if err != nil {
		return err
	}
	if *baseURL != "" {
		u, err := app.NormalizeBaseURL(*baseURL)
		if err != nil {
			return err
		}
		if err := st.SetSetting(ctx, "base_url", u); err != nil {
			return err
		}
	}
	info, err := app.Reset(ctx, st, t)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Đã tạo token mới (kid=%s) cho %s %s/%s\n", info.KID, t.Name, t.MAC, t.IP)
	return printPairing(info)
}

func show(args []string) error {
	fs := flag.NewFlagSet("show", flag.ExitOnError)
	dbPath := fs.String("db", env("WAKEPC_DB", "wakepc.db"), "SQLite database file")
	_ = fs.Parse(args)
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	_, t, k, ok, err := app.Current(ctx, st)
	if err != nil {
		return err
	}
	if t != nil {
		fmt.Printf("Máy đích : %s  MAC %s  IP %s  broadcast %s:%d  probe %s\n",
			t.Name, t.MAC, t.IP, t.Broadcast, t.WOLPort, t.Probe)
	}
	if !ok {
		return errors.New("chưa có token — chạy `wakepc reset -mac ... -ip ...` hoặc dùng admin UI")
	}
	fmt.Printf("Token    : kid %s  %s/%d/%s/%ds  tạo lúc %s\n", k.KID, k.Params.Alg, k.Params.Len,
		k.Params.Enc, k.Params.Period, k.CreatedAt.Local().Format("2006-01-02 15:04:05"))
	if set, err := st.Settings(ctx); err == nil {
		fmt.Printf("Base URL : %s  · chờ máy lên tối đa %ds\n", set.BaseURL, set.WakeTimeoutSec)
	}
	fmt.Println("QR chỉ hiển thị một lần khi tạo — muốn ghép cặp lại thì reset token.")
	return nil
}

func passwd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ExitOnError)
	dbPath := fs.String("db", env("WAKEPC_DB", "wakepc.db"), "SQLite database file")
	set := fs.String("set", "", "đặt mật khẩu này (bỏ trống = tạo mật khẩu tạm, bắt đổi khi đăng nhập)")
	_ = fs.Parse(args)
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if *set != "" {
		if err := app.SetAdminPassword(ctx, st, *set); err != nil {
			return err
		}
		fmt.Println("Đã đặt mật khẩu admin.")
		return nil
	}
	pw, err := app.ResetAdminPassword(ctx, st)
	if err != nil {
		return err
	}
	fmt.Printf("Mật khẩu admin tạm: %s (đổi khi đăng nhập). Server đang chạy dùng ngay, không cần khởi động lại.\n", pw)
	return nil
}
