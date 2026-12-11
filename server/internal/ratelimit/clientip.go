package ratelimit

import (
	"net"
	"net/http"
	"strings"
)

// ClientIP identifies the client for rate limiting. trustedHeader (e.g.
// CF-Connecting-IP) is only honoured when configured, because behind
// cloudflared every request comes from localhost.
func ClientIP(r *http.Request, trustedHeader string) string {
	if trustedHeader != "" {
		if v := strings.TrimSpace(strings.Split(r.Header.Get(trustedHeader), ",")[0]); v != "" {
			return v
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
