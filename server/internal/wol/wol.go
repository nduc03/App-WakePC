// Package wol sends Wake-on-LAN magic packets natively (no `wol` binary).
package wol

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// ParseMAC accepts AA:BB:CC:DD:EE:FF, AA-BB-..., AABB.CCDD.EEFF or AABBCCDDEEFF.
func ParseMAC(s string) (net.HardwareAddr, error) {
	clean := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.TrimSpace(s))
	if len(clean) != 12 {
		return nil, fmt.Errorf("địa chỉ MAC %q không hợp lệ", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("địa chỉ MAC %q không hợp lệ", s)
	}
	return net.HardwareAddr(b), nil
}

// NormalizeMAC returns the canonical upper-case colon form.
func NormalizeMAC(s string) (string, error) {
	m, err := ParseMAC(s)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(m.String()), nil
}

// MagicPacket builds 6×0xFF followed by the MAC repeated 16 times.
func MagicPacket(mac net.HardwareAddr) []byte {
	var buf bytes.Buffer
	buf.Write(bytes.Repeat([]byte{0xff}, 6))
	for i := 0; i < 16; i++ {
		buf.Write(mac)
	}
	return buf.Bytes()
}

// Send transmits the magic packet `repeat` times to broadcast:port via UDP.
// Go enables SO_BROADCAST on UDP sockets by default.
func Send(macStr, broadcast string, port, repeat int) error {
	mac, err := ParseMAC(macStr)
	if err != nil {
		return err
	}
	if broadcast == "" {
		broadcast = "255.255.255.255"
	}
	if port <= 0 {
		port = 9
	}
	if repeat <= 0 {
		repeat = 1
	}
	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(broadcast, strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("broadcast %q: %w", broadcast, err)
	}
	// Unconnected socket: with a connected one, an ICMP "port unreachable"
	// (e.g. unicast WOL to a PC that is already on) makes the *next* write
	// fail with ECONNREFUSED even though the packet went out fine.
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	pkt := MagicPacket(mac)
	for i := 0; i < repeat; i++ {
		if _, err := conn.WriteToUDP(pkt, addr); err != nil {
			return err
		}
		if i < repeat-1 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}
