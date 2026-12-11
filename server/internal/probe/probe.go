// Package probe checks whether the target machine is up.
//
// target.probe is a comma-separated list of methods; all of them run in
// parallel on every poll and the first reply wins, so one blocked method
// (e.g. Windows Firewall dropping ping) does not hide a machine that is up:
//
//	auto      = icmp + tcp on DefaultTCPPorts (default)
//	icmp      ICMP echo: unprivileged socket → raw socket → system `ping`
//	exec      system `ping` binary only (like the original bash script)
//	tcp:PORT  TCP connect; "connection refused" (RST) also proves the OS is
//	          up. More ports: tcp:22,445 or tcp:22,tcp:445
//	sim:N     testing only — pretends the machine came up N seconds after
//	          the first probe (demo the app without a real PC)
//
// Examples: "auto", "icmp,tcp:22", "auto,tcp:8080".
//
// ARP is deliberately not used: many NICs answer ARP while the PC sleeps
// (ARP offload), which would report a sleeping machine as up.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// DefaultTCPPorts are operating-system services (not apps) that are often
// reachable on a home LAN, or at least answer with RST when nothing listens:
// SSH, MS-RPC, NetBIOS, SMB, RDP, WSD (Windows network discovery).
// App-specific ports (Sunshine, RustDesk, …) depend on the machine — add them
// explicitly, e.g. "auto,tcp:47989".
var DefaultTCPPorts = []int{22, 135, 139, 445, 3389, 5357}

// Prober reports whether ip answered within timeout, and through which
// method ("icmp", "tcp:445", …) when it did.
type Prober interface {
	Probe(ctx context.Context, ip string, timeout time.Duration) (up bool, via string, err error)
	Name() string
}

// New builds a prober from a method list (see package doc).
func New(spec string) (Prober, error) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" {
		s = "auto"
	}
	var (
		probers         []Prober
		ports           []int
		useICMP, useExe bool
		afterTCP        bool
	)
	addPort := func(v string) error {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n <= 0 || n > 65535 {
			return fmt.Errorf("probe %q: cổng %q không hợp lệ", spec, v)
		}
		if !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
		return nil
	}
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		wasTCP := afterTCP
		afterTCP = false
		switch {
		case tok == "":
		case tok == "auto":
			useICMP = true
			for _, p := range DefaultTCPPorts {
				_ = addPort(strconv.Itoa(p))
			}
		case tok == "icmp":
			useICMP = true
		case tok == "exec":
			useExe = true
		case strings.HasPrefix(tok, "tcp:"):
			if err := addPort(strings.TrimPrefix(tok, "tcp:")); err != nil {
				return nil, err
			}
			afterTCP = true
		case wasTCP && isDigits(tok): // "tcp:22,445"
			if err := addPort(tok); err != nil {
				return nil, err
			}
			afterTCP = true
		case strings.HasPrefix(tok, "sim:"):
			n, err := strconv.Atoi(strings.TrimPrefix(tok, "sim:"))
			if err != nil || n < 0 {
				return nil, fmt.Errorf("probe %q: số giây không hợp lệ", spec)
			}
			probers = append(probers, &simProber{after: time.Duration(n) * time.Second})
		default:
			return nil, fmt.Errorf("probe %q: %q không hỗ trợ (auto | icmp | exec | tcp:PORT | sim:N, phân cách bằng dấu phẩy)", spec, tok)
		}
	}
	if useICMP {
		probers = append(probers, &icmpProber{})
	}
	if useExe {
		probers = append(probers, execProber{})
	}
	if len(ports) > 0 {
		probers = append(probers, tcpProber{ports: ports})
	}
	switch len(probers) {
	case 0:
		return nil, fmt.Errorf("probe %q: không có phương pháp nào", spec)
	case 1:
		return probers[0], nil
	}
	return multiProber(probers), nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- multi

// multiProber runs every method concurrently; the first "up" wins. It only
// reports an error when every method failed with an error (none could even
// tell "down"), so a method that is blocked or unavailable is harmless.
type multiProber []Prober

func (m multiProber) Name() string {
	names := make([]string, len(m))
	for i, p := range m {
		names[i] = p.Name()
	}
	return strings.Join(names, " + ")
}

func (m multiProber) Probe(ctx context.Context, ip string, timeout time.Duration) (bool, string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type res struct {
		up  bool
		via string
		err error
	}
	ch := make(chan res, len(m))
	for _, p := range m {
		go func(p Prober) {
			up, via, err := p.Probe(ctx, ip, timeout)
			ch <- res{up, via, err}
		}(p)
	}
	var errs []error
	clean := false
	for range m {
		r := <-ch
		if r.up {
			return true, r.via, nil
		}
		if r.err != nil {
			errs = append(errs, r.err)
		} else {
			clean = true
		}
	}
	if clean {
		return false, "", nil
	}
	return false, "", errors.Join(errs...)
}

// ---------------------------------------------------------------- sim

type simProber struct {
	after time.Duration
	mu    sync.Mutex
	start time.Time
}

func (s *simProber) Name() string { return fmt.Sprintf("sim(%s)", s.after) }

func (s *simProber) Probe(ctx context.Context, _ string, timeout time.Duration) (bool, string, error) {
	s.mu.Lock()
	if s.start.IsZero() {
		s.start = time.Now()
	}
	up := time.Since(s.start) >= s.after
	s.mu.Unlock()
	if !up {
		// Behave like a real probe that waits for a reply that never comes.
		select {
		case <-ctx.Done():
		case <-time.After(timeout):
		}
	}
	return up, "sim", nil
}

// ---------------------------------------------------------------- icmp

// icmpProber picks the best available ICMP mechanism once: unprivileged
// "ping" socket (net.ipv4.ping_group_range), raw socket (CAP_NET_RAW), or
// the system ping binary as last resort.
type icmpProber struct {
	once sync.Once
	mode string // "udp", "raw", "exec"
}

func (a *icmpProber) Name() string {
	a.once.Do(a.detect)
	return "icmp(" + a.mode + ")"
}

func (a *icmpProber) detect() {
	if c, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		c.Close()
		a.mode = "udp"
		return
	}
	if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
		c.Close()
		a.mode = "raw"
		return
	}
	a.mode = "exec"
}

func (a *icmpProber) Probe(ctx context.Context, ip string, timeout time.Duration) (bool, string, error) {
	a.once.Do(a.detect)
	var up bool
	var err error
	switch a.mode {
	case "udp":
		up, err = icmpPing(ctx, ip, timeout, false)
	case "raw":
		up, err = icmpPing(ctx, ip, timeout, true)
	default:
		up, _, err = execProber{}.Probe(ctx, ip, timeout)
	}
	return up, "icmp", err
}

var seqCounter atomic.Uint32

func icmpPing(ctx context.Context, ipStr string, timeout time.Duration, raw bool) (bool, error) {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false, fmt.Errorf("IP %q không phải IPv4", ipStr)
	}
	network := "udp4"
	if raw {
		network = "ip4:icmp"
	}
	c, err := icmp.ListenPacket(network, "0.0.0.0")
	if err != nil {
		return false, err
	}
	defer c.Close()

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.SetDeadline(deadline)

	id := os.Getpid() & 0xffff
	seq := int(seqCounter.Add(1) & 0xffff)
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho, Code: 0,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("wakepc-probe")},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return false, err
	}
	var dst net.Addr = &net.UDPAddr{IP: ip}
	if raw {
		dst = &net.IPAddr{IP: ip}
	}
	if _, err := c.WriteTo(b, dst); err != nil {
		// e.g. "no route to host" — treat as down, not as a hard error.
		return false, nil
	}

	buf := make([]byte, 1500)
	for {
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return false, nil
			}
			return false, err
		}
		rm, err := icmp.ParseMessage(1, buf[:n])
		if err != nil || rm.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := rm.Body.(*icmp.Echo)
		if !ok || echo.Seq != seq {
			continue
		}
		if raw && echo.ID != id {
			continue // unprivileged sockets get their ID rewritten by the kernel
		}
		var peerIP net.IP
		switch p := peer.(type) {
		case *net.UDPAddr:
			peerIP = p.IP
		case *net.IPAddr:
			peerIP = p.IP
		}
		if peerIP.Equal(ip) {
			return true, nil
		}
	}
}

// ---------------------------------------------------------------- exec

type execProber struct{}

func (execProber) Name() string { return "exec" }

func (e execProber) Probe(ctx context.Context, ip string, timeout time.Duration) (bool, string, error) {
	up, err := e.ping(ctx, ip, timeout)
	return up, "ping", err
}

func (execProber) ping(ctx context.Context, ip string, timeout time.Duration) (bool, error) {
	if net.ParseIP(ip) == nil {
		return false, fmt.Errorf("IP %q không hợp lệ", ip)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(int(timeout.Milliseconds())), ip)
	case "darwin":
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-t", "1", ip)
	default:
		secs := int(timeout.Round(time.Second).Seconds())
		if secs < 1 {
			secs = 1
		}
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", strconv.Itoa(secs), ip)
	}
	out, err := cmd.Output()
	if runtime.GOOS == "windows" {
		// Windows ping can exit 0 on "Destination host unreachable".
		return err == nil && strings.Contains(strings.ToUpper(string(out)), "TTL="), nil
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return false, nil // non-zero exit = no reply
		}
		return false, fmt.Errorf("chạy ping thất bại: %w", err)
	}
	return true, nil
}

// ---------------------------------------------------------------- tcp

type tcpProber struct{ ports []int }

func (t tcpProber) Name() string {
	ps := make([]string, len(t.ports))
	for i, p := range t.ports {
		ps[i] = strconv.Itoa(p)
	}
	return "tcp:" + strings.Join(ps, ",")
}

func (t tcpProber) Probe(ctx context.Context, ip string, timeout time.Duration) (bool, string, error) {
	ch := make(chan int, len(t.ports)) // port that proved "up", or 0
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for _, p := range t.ports {
		go func(port int) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
			switch {
			case err == nil:
				c.Close()
				ch <- port
			case isConnRefused(err):
				// RST from the host: the OS is up, the port is just closed.
				ch <- port
			default:
				ch <- 0
			}
		}(p)
	}
	for range t.ports {
		if port := <-ch; port != 0 {
			return true, "tcp:" + strconv.Itoa(port), nil
		}
	}
	return false, "", nil
}

func isConnRefused(err error) bool {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	// WSAECONNREFUSED on Windows (dev machines); never a valid errno on Linux.
	return errors.As(err, &errno) && errno == 10061
}
