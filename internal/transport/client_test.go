package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func options(target string) Options {
	return Options{Target: target, Authorized: true, MaxRequests: 16, MaxBodyBytes: 4096, Timeout: time.Second, Interval: 100 * time.Millisecond}
}
func TestClientRefusesUnauthorizedAndUnsafeURLs(t *testing.T) {
	for _, target := range []string{"http://user:pass@localhost/mcp", "file:///etc/passwd", "http://localhost/mcp?token=x", "http://localhost/#x"} {
		if _, err := New(options(target)); err == nil {
			t.Errorf("accepted %q", target)
		}
	}
	o := options("http://localhost/mcp")
	o.Authorized = false
	if _, err := New(o); err == nil {
		t.Fatal("authorization not enforced")
	}
	o = options("http://localhost/mcp")
	o.Token = "example"
	if _, err := New(o); err == nil {
		t.Fatal("credentials allowed over plaintext")
	}
}
func TestNoExecutionAndExactScope(t *testing.T) {
	var hits atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	defer s.Close()
	c, err := New(options(s.URL + "/mcp"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, method := range []string{"tools/call", "resources/read", "prompts/get", "sampling/createMessage", "tasks/get", "initialize"} {
		if _, err := c.List(context.Background(), method, ""); err == nil {
			t.Errorf("accepted %s", method)
		}
	}
	if _, err := c.Initialize(context.Background(), s.URL+"/outside"); err == nil {
		t.Fatal("outside path accepted")
	}
	if _, err := c.Metadata(context.Background(), s.URL+"/outside"); err == nil {
		t.Fatal("outside metadata accepted")
	}
	if hits.Load() != 0 {
		t.Fatal("unsafe request reached server")
	}
}
func TestHandshakeSessionAndPaginatedSSE(t *testing.T) {
	var methods []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
		}
		methods = append(methods, q.Method)
		if q.Method == "initialize" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "private-session-id")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}`, q.ID)
			return
		}
		if r.Header.Get("Mcp-Session-Id") != "private-session-id" || r.Header.Get("MCP-Protocol-Version") != "2025-11-25" {
			t.Error("missing session/version")
		}
		if q.Method == "notifications/initialized" {
			w.WriteHeader(202)
			return
		}
		if q.Method != "tools/list" || q.Params["cursor"] != "next" {
			t.Error("incorrect enumeration")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"sampling/createMessage\",\"id\":99}\n\n")
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[]}}\n\n", q.ID)
		w.(http.Flusher).Flush()
	}))
	defer s.Close()
	c, err := New(options(s.URL + "/mcp"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	init, err := c.Initialize(context.Background(), s.URL+"/mcp")
	if err != nil || init.Name != "fixture" || init.SessionLength != 18 {
		t.Fatalf("%+v %v", init, err)
	}
	if err := c.Initialized(context.Background()); err != nil {
		t.Fatal(err)
	}
	b, err := c.List(context.Background(), "tools/list", "next")
	if err != nil || !strings.Contains(string(b), "tools") {
		t.Fatalf("%s %v", b, err)
	}
	if len(methods) != 3 || c.Requests() != 3 {
		t.Fatalf("requests: %v", methods)
	}
}
func TestRedirectBudgetAndSizeLimits(t *testing.T) {
	var escaped atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { escaped.Add(1) }))
	defer other.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 302) }))
	defer s.Close()
	o := options(s.URL)
	o.MaxRequests = 1
	c, _ := New(o)
	defer c.Close()
	if _, err := c.Metadata(context.Background(), s.URL); err == nil {
		t.Fatal("redirect accepted")
	}
	if _, err := c.Metadata(context.Background(), s.URL); err == nil {
		t.Fatal("budget not enforced")
	}
	if escaped.Load() != 0 || c.Requests() != 1 {
		t.Fatal("redirect followed or budget exceeded")
	}
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, strings.Repeat(" ", 4097))
	}))
	defer big.Close()
	bc, _ := New(options(big.URL))
	defer bc.Close()
	if _, err := bc.Metadata(context.Background(), big.URL); err == nil {
		t.Fatal("oversized response accepted")
	}
}
func TestInitializeServerInfoVersion(t *testing.T) {
	// The official Python SDK (mcp 2.x) sends an empty version unless one is configured.
	for _, c := range []struct {
		serverInfo string
		ok         bool
	}{
		{`{"name":"x","version":"1.0"}`, true},
		{`{"name":"x","version":""}`, true},
		{`{"name":"x"}`, false},
		{`{"name":"","version":"1"}`, false},
		{`{"name":"x","version":1}`, false},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":%s}}`, c.serverInfo)
		}))
		cl, _ := New(options(s.URL))
		_, err := cl.Initialize(context.Background(), s.URL)
		if (err == nil) != c.ok {
			t.Errorf("serverInfo %s: err=%v, want ok=%t", c.serverInfo, err, c.ok)
		}
		cl.Close()
		s.Close()
	}
}
func TestMalformedMCPAndCancelledRateWait(t *testing.T) {
	for _, body := range []string{`{"jsonrpc":"2.0","id":9,"result":{}}`, `{"jsonrpc":"1.0","id":1,"result":{}}`, `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1}}`, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2099-01-01","capabilities":{},"serverInfo":{"name":"x","version":"1"}}}`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, body)
		}))
		c, _ := New(options(s.URL))
		if _, err := c.Initialize(context.Background(), s.URL); err == nil {
			t.Fatal("invalid MCP accepted")
		}
		c.Close()
		s.Close()
	}
	l := NewLimiter(time.Second)
	if err := l.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if l.Wait(ctx) == nil || time.Since(start) > 100*time.Millisecond {
		t.Fatal("cancellation ignored")
	}
}
func TestAddressPolicy(t *testing.T) {
	for _, ip := range []string{"169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "::ffff:169.254.169.254"} {
		if SafeAddress(ip) {
			t.Errorf("unsafe address %s", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "8.8.8.8"} {
		if !SafeAddress(ip) {
			t.Errorf("safe authorized address blocked %s", ip)
		}
	}
}

func TestSSEStandardLineEndings(t *testing.T) {
	for _, ending := range []string{"\r", "\n", "\r\n"} {
		b, err := readSSE(strings.NewReader("\ufeffdata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"+ending+ending), 4096, 1)
		if err != nil || string(b) != "{}" {
			t.Fatalf("ending %q: %s %v", ending, b, err)
		}
	}
}
