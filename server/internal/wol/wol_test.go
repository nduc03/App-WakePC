package wol

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestParseMAC(t *testing.T) {
	for _, s := range []string{"AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "AABB.CCDD.EEFF", "aabbccddeeff"} {
		got, err := NormalizeMAC(s)
		if err != nil || got != "AA:BB:CC:DD:EE:FF" {
			t.Errorf("%s -> %q, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "AA:BB:CC:DD:EE", "ZZ:BB:CC:DD:EE:FF"} {
		if _, err := ParseMAC(s); err == nil {
			t.Errorf("%q should fail", s)
		}
	}
}

// Unicast WOL to a closed port must not fail on the repeated sends
// (regression: connected UDP sockets surface ICMP port-unreachable).
func TestRepeatToClosedPort(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close() // nothing listens there any more
	if err := Send("AA:BB:CC:DD:EE:FF", "127.0.0.1", port, 3); err != nil {
		t.Fatalf("repeat send to closed port: %v", err)
	}
}

func TestMagicPacketOverLoopback(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if err := Send("AA:BB:CC:DD:EE:FF", "127.0.0.1", port, 1); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 200)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != 102 || !bytes.Equal(buf[:6], bytes.Repeat([]byte{0xff}, 6)) ||
		!bytes.Equal(buf[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}) {
		t.Fatalf("bad packet % x", buf[:n])
	}
}
