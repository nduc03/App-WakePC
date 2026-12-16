// Command wakepc-client is a tiny CLI twin of the Android app, handy for
// testing the server end-to-end (including through Cloudflare Tunnel/Access):
//
//	wakepc-client -url https://wake.example.com -pair 'wakepc://pair?...' \
//	    -H 'CF-Access-Client-Id: xxx' -H 'CF-Access-Client-Secret: yyy' health|status|ratelimit|check|wake
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"wakepc/internal/pairing"
	"wakepc/internal/totp"
)

type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error { *h = append(*h, v); return nil }

func main() {
	var headers headerList
	base := flag.String("url", "http://localhost:8080", "server base URL")
	pair := flag.String("pair", os.Getenv("WAKEPC_PAIR"), "pairing URI (or env WAKEPC_PAIR)")
	flag.Var(&headers, "H", "extra header 'Name: value' (repeatable)")
	flag.Parse()
	cmd := flag.Arg(0)
	if cmd == "" {
		cmd = "check"
	}
	if err := run(cmd, strings.TrimRight(*base, "/"), *pair, headers); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(cmd, base, pair string, hs headerList) error {
	h := http.Header{}
	for _, l := range hs {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return fmt.Errorf("header %q phải có dạng 'Name: value'", l)
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	switch cmd {
	case "health":
		return do(http.MethodGet, base+"/api/v1/health", h, nil, nil)
	case "status":
		return do(http.MethodGet, base+"/api/v1/status", h, nil, nil)
	case "ratelimit":
		return do(http.MethodGet, base+"/api/v1/ratelimit", h, nil, nil)
	}
	info, err := pairing.Parse(pair)
	if err != nil {
		return fmt.Errorf("pairing: %w", err)
	}
	code, err := totp.Generate(info.Secret, info.Params, totp.Step(time.Now(), info.Params.Period))
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"kid": info.KID, "code": code})
	switch cmd {
	case "check":
		return do(http.MethodPost, base+"/api/v1/totp/check", h, body, nil)
	case "wake":
		var res struct {
			Ticket     string `json:"ticket"`
			WSPath     string `json:"ws_path"`
			TimeoutSec int    `json:"timeout_sec"`
		}
		if err := do(http.MethodPost, base+"/api/v1/wake", h, body, &res); err != nil {
			return err
		}
		return watch(base, res.WSPath, res.Ticket, time.Duration(res.TimeoutSec+15)*time.Second, h)
	}
	return fmt.Errorf("lệnh %q không hỗ trợ (health|status|ratelimit|check|wake)", cmd)
}

func do(method, u string, h http.Header, body []byte, out any) error {
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = h.Clone()
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	fmt.Printf("%s %s -> %d %s\n", method, u, resp.StatusCode, strings.TrimSpace(string(raw)))
	if resp.StatusCode >= 300 {
		return errors.New(resp.Status)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func watch(base, path, ticket string, timeout time.Duration, h http.Header) error {
	u, err := url.Parse(base + path)
	if err != nil {
		return err
	}
	u.Scheme = map[string]string{"https": "wss", "http": "ws"}[u.Scheme]
	u.RawQuery = url.Values{"ticket": {ticket}}.Encode()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		if resp != nil {
			return fmt.Errorf("ws dial %s: %w (HTTP %d)", u.Redacted(), err, resp.StatusCode)
		}
		return fmt.Errorf("ws dial: %w", err)
	}
	defer c.CloseNow()
	fmt.Println("WebSocket connected:", u.Scheme+"://"+u.Host+u.Path)
	for {
		var st map[string]any
		if err := wsjson.Read(ctx, c, &st); err != nil {
			if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
				fmt.Println("WebSocket closed normally")
				return nil
			}
			return err
		}
		fmt.Printf("[%6.1fs] %-7v %v\n", st["elapsed_ms"].(float64)/1000, st["state"], st["message"])
	}
}
