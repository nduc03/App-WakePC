package ratelimit

import (
	"net"
	"net/http"
	"strings"
)

// ClientIP identifies the client for rate limiting. trustedHeader may contain
// one or more header names separated by ';' in priority order (e.g.
// "CF-Connecting-IP;X-Forwarded-For"); the first header with a non-empty value
// wins. Only honoured when configured, because behind cloudflared every request
// comes from localhost.
func ClientIP(r *http.Request, trustedHeader string) string {
	for _, h := range strings.Split(trustedHeader, ";") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if v := strings.TrimSpace(strings.Split(r.Header.Get(h), ",")[0]); v != "" {
			return v
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
