package probe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewSpecs(t *testing.T) {
	for _, m := range []string{"udp:9", "tcp:", "tcp:0", "tcp:70000", "sim:-1", "nope", "445", "icmp,445", ","} {
		if _, err := New(m); err == nil {
			t.Errorf("%q should be rejected", m)
		}
	}
	cases := map[string]string{
		"":                 "icmp(*) + tcp:22,135,139,445,3389,5357",
		"auto":             "icmp(*) + tcp:22,135,139,445,3389,5357",
		"AUTO, tcp:8080":   "icmp(*) + tcp:22,135,139,445,3389,5357,8080",
		"icmp":             "icmp(*)",
		"exec":             "exec",
		"tcp:22":           "tcp:22",
		"tcp:3389,445":     "tcp:3389,445",
		"tcp:22,tcp:22,22": "tcp:22",
		"icmp,tcp:22,445":  "icmp(*) + tcp:22,445",
		"sim:3":            "sim(3s)",
	}
	for spec, want := range cases {
		p, err := New(spec)
		if err != nil {
			t.Errorf("%q: %v", spec, err)
			continue
		}
		// icmp(mode) depends on the host; compare with the mode masked.
		got := p.Name()
		if i := strings.Index(got, "icmp("); i >= 0 {
			j := strings.Index(got[i:], ")")
			got = got[:i] + "icmp(*)" + got[i+j+1:]
		}
		if got != want {
			t.Errorf("%q: name %q, want %q", spec, got, want)
		}
	}
}

func TestTCPProbe(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	p, _ := New("tcp:" + strconv.Itoa(port))
	if up, via, _ := p.Probe(context.Background(), "127.0.0.1", time.Second); !up || via != "tcp:"+strconv.Itoa(port) {
		t.Fatalf("listening port should be up (via %q)", via)
	}
	ln.Close()
	// Closed port on a live host → RST → still "up".
	if up, _, _ := p.Probe(context.Background(), "127.0.0.1", time.Second); !up {
		t.Fatal("connection refused should count as up")
	}
	// TEST-NET-1 never answers.
	if up, _, _ := p.Probe(context.Background(), "192.0.2.1", 300*time.Millisecond); up {
		t.Fatal("192.0.2.1 should be down")
	}
}

// Linux: unprivileged ICMP (or raw/exec fallback). Windows dev box: raw/exec.
func TestICMPLoopback(t *testing.T) {
	p, _ := New("icmp")
	up, via, err := p.Probe(context.Background(), "127.0.0.1", 2*time.Second)
	if err != nil || !up || via != "icmp" {
		t.Fatalf("127.0.0.1 via %s: up=%v via=%q err=%v", p.Name(), up, via, err)
	}
	t.Logf("mode: %s", p.Name())
	if up, _, _ := p.Probe(context.Background(), "192.0.2.1", 500*time.Millisecond); up {
		t.Fatal("192.0.2.1 should be down")
	}
}

func TestAutoLoopback(t *testing.T) {
	p, _ := New("auto")
	if up, via, err := p.Probe(context.Background(), "127.0.0.1", 2*time.Second); err != nil || !up {
		t.Fatalf("auto 127.0.0.1: up=%v via=%q err=%v", up, via, err)
	}
	start := time.Now()
	if up, _, _ := p.Probe(context.Background(), "192.0.2.1", 500*time.Millisecond); up {
		t.Fatal("192.0.2.1 should be down")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("combined probe must respect the timeout, took %s", d)
	}
}

type fakeProber struct {
	up    bool
	err   error
	delay time.Duration
	name  string
}

func (f fakeProber) Name() string { return f.name }
func (f fakeProber) Probe(ctx context.Context, _ string, timeout time.Duration) (bool, string, error) {
	select {
	case <-time.After(f.delay):
	case <-ctx.Done():
		return false, "", nil
	}
	if f.up {
		return true, f.name, nil
	}
	return false, "", f.err
}

func TestMultiProber(t *testing.T) {
	boom := errors.New("blocked")
	ctx := context.Background()

	// A method that errors (e.g. ICMP not permitted) must not hide one that works.
	m := multiProber{fakeProber{err: boom, name: "a"}, fakeProber{up: true, delay: 50 * time.Millisecond, name: "b"}}
	if up, via, err := m.Probe(ctx, "x", time.Second); !up || via != "b" || err != nil {
		t.Fatalf("err+up: %v %q %v", up, via, err)
	}
	// Error + clean "down" = down, no error.
	m = multiProber{fakeProber{err: boom, name: "a"}, fakeProber{name: "b"}}
	if up, _, err := m.Probe(ctx, "x", time.Second); up || err != nil {
		t.Fatalf("err+down: %v %v", up, err)
	}
	// Only errors → error surfaces.
	m = multiProber{fakeProber{err: boom, name: "a"}, fakeProber{err: boom, name: "b"}}
	if _, _, err := m.Probe(ctx, "x", time.Second); !errors.Is(err, boom) {
		t.Fatalf("all errors: %v", err)
	}
	// First "up" wins without waiting for slow methods.
	m = multiProber{fakeProber{up: true, delay: 5 * time.Second, name: "slow"}, fakeProber{up: true, delay: 10 * time.Millisecond, name: "fast"}}
	start := time.Now()
	if up, via, _ := m.Probe(ctx, "x", 10*time.Second); !up || via != "fast" || time.Since(start) > time.Second {
		t.Fatalf("first up: %v %q after %s", up, via, time.Since(start))
	}
}

func TestSimProbe(t *testing.T) {
	p, _ := New("sim:1")
	if up, _, _ := p.Probe(context.Background(), "x", 10*time.Millisecond); up {
		t.Fatal("not yet")
	}
	time.Sleep(1100 * time.Millisecond)
	if up, _, _ := p.Probe(context.Background(), "x", 10*time.Millisecond); !up {
		t.Fatal("should be up after 1s")
	}
}
