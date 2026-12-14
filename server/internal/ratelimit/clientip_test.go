package ratelimit

import (
	"net/http"
	"testing"
)

func TestClientIP(t *testing.T) {
	tests := []struct {
		name          string
		remoteAddr    string
		headers       map[string]string
		trustedHeader string
		want          string
	}{
		{
			name:          "no trusted header uses RemoteAddr host",
			remoteAddr:    "192.168.1.10:54321",
			headers:       map[string]string{"CF-Connecting-IP": "1.2.3.4"},
			trustedHeader: "",
			want:          "192.168.1.10",
		},
		{
			name:          "single header",
			remoteAddr:    "127.0.0.1:54321",
			headers:       map[string]string{"CF-Connecting-IP": "1.2.3.4"},
			trustedHeader: "CF-Connecting-IP",
			want:          "1.2.3.4",
		},
		{
			name:       "multiple headers respect priority order",
			remoteAddr: "127.0.0.1:54321",
			headers: map[string]string{
				"CF-Connecting-IP": "1.2.3.4",
				"X-Forwarded-For":  "5.6.7.8, 10.0.0.1",
			},
			trustedHeader: "CF-Connecting-IP;X-Forwarded-For",
			want:          "1.2.3.4",
		},
		{
			name:       "multiple headers reversed priority",
			remoteAddr: "127.0.0.1:54321",
			headers: map[string]string{
				"CF-Connecting-IP": "1.2.3.4",
				"X-Forwarded-For":  "5.6.7.8, 10.0.0.1",
			},
			trustedHeader: "X-Forwarded-For;CF-Connecting-IP",
			want:          "5.6.7.8",
		},
		{
			name:       "fallback to second header when first is absent",
			remoteAddr: "127.0.0.1:54321",
			headers: map[string]string{
				"X-Forwarded-For": "5.6.7.8, 10.0.0.1",
			},
			trustedHeader: "CF-Connecting-IP; X-Forwarded-For",
			want:          "5.6.7.8",
		},
		{
			name:       "fallback to second header when first is blank",
			remoteAddr: "127.0.0.1:54321",
			headers: map[string]string{
				"CF-Connecting-IP": "   ",
				"X-Forwarded-For":  "5.6.7.8",
			},
			trustedHeader: ";CF-Connecting-IP;;X-Forwarded-For;",
			want:          "5.6.7.8",
		},
		{
			name:          "fallback to RemoteAddr when none of the headers are present",
			remoteAddr:    "10.0.0.2:12345",
			headers:       map[string]string{},
			trustedHeader: "CF-Connecting-IP;X-Forwarded-For",
			want:          "10.0.0.2",
		},
		{
			name:          "RemoteAddr without port",
			remoteAddr:    "10.0.0.2",
			headers:       map[string]string{},
			trustedHeader: "CF-Connecting-IP",
			want:          "10.0.0.2",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			if got := ClientIP(req, tc.trustedHeader); got != tc.want {
				t.Fatalf("ClientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}
