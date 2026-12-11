// Package app holds use-cases shared by the web UI and the CLI.
package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"

	"wakepc/internal/pairing"
	"wakepc/internal/probe"
	"wakepc/internal/store"
	"wakepc/internal/totp"
	"wakepc/internal/wol"
)

// TargetInput is what the reset form / CLI collects.
type TargetInput struct {
	Name      string
	MAC       string
	IP        string
	Broadcast string
	WOLPort   int
	Probe     string
}

// ValidateTarget normalises and checks a target.
func ValidateTarget(in TargetInput) (store.Target, error) {
	var t store.Target
	mac, err := wol.NormalizeMAC(in.MAC)
	if err != nil {
		return t, err
	}
	ip := net.ParseIP(strings.TrimSpace(in.IP)).To4()
	if ip == nil {
		return t, fmt.Errorf("địa chỉ IP %q không phải IPv4 hợp lệ", in.IP)
	}
	t.MAC, t.IP = mac, ip.String()
	t.Name = strings.TrimSpace(in.Name)
	if t.Name == "" {
		t.Name = "PC"
	}
	t.Broadcast = strings.TrimSpace(in.Broadcast)
	if t.Broadcast == "" {
		t.Broadcast = "255.255.255.255"
	}
	if net.ParseIP(t.Broadcast).To4() == nil {
		return t, fmt.Errorf("địa chỉ broadcast %q không hợp lệ", in.Broadcast)
	}
	t.WOLPort = in.WOLPort
	if t.WOLPort == 0 {
		t.WOLPort = 9
	}
	if t.WOLPort < 1 || t.WOLPort > 65535 {
		return t, errors.New("cổng WOL phải trong 1..65535")
	}
	t.Probe = strings.TrimSpace(in.Probe)
	if t.Probe == "" {
		t.Probe = "auto"
	}
	if _, err := probe.New(t.Probe); err != nil {
		return t, err
	}
	return t, nil
}

func newKID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	out := make([]byte, 8)
	for i, v := range b {
		out[i] = totp.AlphabetC32[int(v)%32]
	}
	return string(out)
}

// Reset saves the target and generates a brand-new key using the current
// totp_* settings. Old keys stop working immediately.
func Reset(ctx context.Context, st *store.Store, t store.Target) (pairing.Info, error) {
	set, err := st.Settings(ctx)
	if err != nil {
		return pairing.Info{}, err
	}
	secret, err := totp.NewSecret(set.TOTP.Alg)
	if err != nil {
		return pairing.Info{}, err
	}
	k := store.Key{KID: newKID(), Secret: secret, Params: set.TOTP, Skew: set.TOTPSkew}
	if err := st.Reset(ctx, t, k); err != nil {
		return pairing.Info{}, err
	}
	return pairing.Info{KID: k.KID, Secret: secret, Params: k.Params, Name: t.Name, BaseURL: set.BaseURL}, nil
}

// Current returns pairing info for the active key (ok=false if not set up).
func Current(ctx context.Context, st *store.Store) (info pairing.Info, t *store.Target, k *store.Key, ok bool, err error) {
	if t, err = st.Target(ctx); err != nil || t == nil {
		return
	}
	if k, err = st.ActiveKey(ctx); err != nil || k == nil {
		return
	}
	set, err := st.Settings(ctx)
	if err != nil {
		return
	}
	info = pairing.Info{KID: k.KID, Secret: k.Secret, Params: k.Params, Name: t.Name, BaseURL: set.BaseURL}
	return info, t, k, true, nil
}
