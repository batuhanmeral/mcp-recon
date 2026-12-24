package transport

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
	for _, ip := range []string{"169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "::ffff:169.254.169.254", "fd00:ec2::254", "fd20:ce::254", "100.100.100.200", "0.1.2.3", "0.255.255.255", "240.0.0.1", "255.255.255.255", "198.18.0.1", "198.19.255.255", "64:ff9b::a9fe:a9fe", "64:ff9b::f000:1", "64:ff9b:1:a9fe:a9:fe00::", "64:ff9b:1:a9fe:a9:fe00:808:808", "64:ff9b:1::a9fe:a9fe", "64:ff9b:1:808:8:800::", "64:ff9b:1:a00:0:100::", "2002:a9fe:a9fe::1", "2002:6464:64c8::1", "::a9fe:a9fe", "::ffff:100.100.100.200", "::c612:1", "::", "ff02::1", "invalid"} {
		if SafeAddress(ip) {
			t.Errorf("unsafe address %s", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "172.16.1.1", "8.8.8.8", "100.64.0.1", "100.100.100.199", "100.100.100.201", "198.17.255.255", "198.20.0.0", "fd00::1", "fd00:ec2::253", "fd20:ce::253", "fc00::1", "2001:4860:4860::8888", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::808:808", "64:ff9b::808:808", "64:ff9b::a00:1", "2002:808:808::1", "2002:c0a8:101::1"} {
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

func modernDiscoveryResult() string {
	return `{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"fixture","version":""}}}`
}

func TestModernListingsAndNoPeerExecution(t *testing.T) {
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var q struct {
			ID     int
			Method string
			Params map[string]any
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Error(err)
		}
		if r.Header.Get("Mcp-Method") != q.Method || r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Session-Id") != "" {
			t.Error("invalid headers")
		}
		if _, ok := q.Params["_meta"].(map[string]any); !ok {
			t.Error("missing per-request metadata")
		}
		if q.Method == "server/discover" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, q.ID, modernDiscoveryResult())
			return
		}
		if q.Method != "tools/list" || q.Params["cursor"] != "next" {
			t.Errorf("unexpected RPC: %+v", q)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"elicitation/create\",\"id\":99}\n\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n")
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"resultType\":\"complete\",\"tools\":[]}}\n\n", q.ID)
	}))
	defer s.Close()
	c, _ := New(options(s.URL))
	defer c.Close()
	if _, err := c.Negotiate(context.Background(), s.URL); err != nil {
		t.Fatal(err)
	}
	if err := c.Initialized(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"tools/call", "resources/read", "prompts/get", "subscriptions/listen", "server/discover", "sampling/createMessage"} {
		if _, err := c.List(context.Background(), method, ""); err == nil {
			t.Errorf("allowed %s", method)
		}
	}
	if _, err := c.List(context.Background(), "tools/list", "next"); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || c.Requests() != 2 {
		t.Fatalf("unexpected requests: %d", calls)
	}
}

func TestNegotiationFallbackAndBudget(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		status, code, budget, want int
	}{
		// Per the 2026-07-28 Streamable HTTP backward-compatibility rules only a
		// 400 without a recognized modern error leads to initialize; a plain
		// 404/405 points at legacy HTTP+SSE (unsupported) or a non-MCP path,
		// so a fallback would only spend another request.
		{"legacy400", 400, 0, 4, 2}, {"plain404", 404, 0, 4, 1}, {"plain405", 405, 0, 4, 1},
		{"legacyMethod", 200, -32601, 4, 2}, {"legacyInvalid", 400, -32600, 4, 2},
		{"budgetOne", 400, 0, 1, 1}, {"headerMismatch", 400, -32020, 4, 1},
		{"missingCapability", 400, -32021, 4, 1}, {"unsupportedVersion", 400, -32022, 4, 1},
		{"modernMethod", 404, -32601, 4, 1}, {"auth", 401, 0, 4, 1}, {"forbidden", 403, 0, 4, 1},
		{"overload", 429, 0, 4, 1}, {"serverFailure", 500, 0, 4, 1}, {"redirect", 307, 0, 4, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var q struct {
					ID     int
					Method string
					Params map[string]any
				}
				json.NewDecoder(r.Body).Decode(&q)
				if calls == 1 {
					if q.Method != "server/discover" {
						t.Errorf("probe=%s", q.Method)
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					if tc.code != 0 {
						fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":%d,"message":"fixture","data":{"supported":["2099-01-01"]}}}`, q.ID, tc.code)
					}
					return
				}
				if q.Method != "initialize" || r.Header.Get("MCP-Protocol-Version") != "" || r.Header.Get("Mcp-Session-Id") != "" || q.Params["_meta"] != nil {
					t.Errorf("bad fallback: %+v", q)
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"old","version":"1"},"capabilities":{}}}`, q.ID)
			}))
			defer s.Close()
			o := options(s.URL)
			o.MaxRequests = tc.budget
			c, _ := New(o)
			defer c.Close()
			v, err := c.Negotiate(context.Background(), s.URL)
			if calls != tc.want || c.Requests() != tc.want {
				t.Errorf("calls=%d requests=%d", calls, c.Requests())
			}
			if tc.want == 2 {
				if err != nil || v.ProtocolVersion != "2025-03-26" {
					t.Errorf("fallback=%+v %v", v, err)
				}
			} else if err == nil {
				t.Error("failure accepted")
			}
		})
	}
}

func TestModernHTTPErrorWithNullIDDoesNotDowngrade(t *testing.T) {
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":null,"error":{"code":-32020,"message":"missing header"}}`)
	}))
	defer s.Close()
	c, _ := New(options(s.URL))
	defer c.Close()
	_, err := c.Negotiate(context.Background(), s.URL)
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}

func TestModernListRequiresCompleteResult(t *testing.T) {
	for _, result := range []string{`{"tools":[]}`, `{"resultType":"input_required","tools":[],"inputRequests":[]}`} {
		t.Run(result, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var q struct {
					ID     int
					Method string
				}
				json.NewDecoder(r.Body).Decode(&q)
				w.Header().Set("Content-Type", "application/json")
				body := result
				if q.Method == "server/discover" {
					body = modernDiscoveryResult()
				}
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, q.ID, body)
			}))
			defer s.Close()
			c, _ := New(options(s.URL))
			defer c.Close()
			if _, err := c.Negotiate(context.Background(), s.URL); err != nil {
				t.Fatal(err)
			}
			if _, err := c.List(context.Background(), "tools/list", ""); err == nil {
				t.Fatal("non-complete modern result accepted")
			}
		})
	}
}

func TestAddressPolicyDenialIsTerminalAndDoesNotSpendRequests(t *testing.T) {
	// This literal is already rejected by the old policy, so the regression
	// never connects to a metadata endpoint even before the fix.
	target := "http://169.254.169.254/mcp"
	o := options(target)
	o.MaxRequests = 1
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 3; i++ {
		_, err = c.Metadata(context.Background(), target)
		if err == nil || !strings.Contains(err.Error(), "address policy") {
			t.Errorf("attempt %d: policy rejection masked: %v", i, err)
		}
	}
	if c.Requests() != 0 {
		t.Fatalf("rejected address spent %d request slots", c.Requests())
	}
}

// startDNS serves A queries for any name with answer from a local UDP
// fixture and swaps net.DefaultResolver for the test. With silent set, it
// reads queries but never replies. No external DNS is involved.
func startDNS(t *testing.T, answer [4]byte, silent bool, extra ...[4]byte) *atomic.Int32 {
	t.Helper()
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			if silent || n < 17 {
				continue
			}
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			if end+5 > n {
				continue
			}
			end += 5
			qtype := binary.BigEndian.Uint16(buf[end-4 : end-2])
			response := append([]byte(nil), buf[:end]...)
			binary.BigEndian.PutUint16(response[2:4], 0x8180)
			binary.BigEndian.PutUint16(response[6:8], 0)
			binary.BigEndian.PutUint16(response[8:10], 0)
			binary.BigEndian.PutUint16(response[10:12], 0)
			if qtype == 1 {
				binary.BigEndian.PutUint16(response[6:8], uint16(1+len(extra)))
				response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, answer[0], answer[1], answer[2], answer[3])
				for _, ip := range extra {
					response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, ip[0], ip[1], ip[2], ip[3])
				}
			}
			_, _ = dns.WriteTo(response, addr)
		}
	}()
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		// A canceled lookup can still dial during cleanup. net.Dialer would read
		// net.DefaultResolver then and race with the restore below.
		return net.DialUDP("udp", nil, dns.LocalAddr().(*net.UDPAddr))
	}}
	t.Cleanup(func() {
		net.DefaultResolver = original
		dns.Close()
		<-done
	})
	return &queries
}

func TestDNSAddressPolicyDenial(t *testing.T) {
	queries := startDNS(t, [4]byte{169, 254, 169, 254}, false)
	target := "http://policy-fixture.invalid/mcp"
	c, err := New(options(target))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 3; i++ {
		_, err := c.Metadata(context.Background(), target)
		if err == nil || !strings.Contains(err.Error(), "address policy") {
			t.Errorf("DNS policy rejection masked: %v", err)
		}
	}
	if c.Requests() != 0 || queries.Load() < 1 || queries.Load() > 2 {
		t.Fatalf("requests=%d DNS queries=%d", c.Requests(), queries.Load())
	}
}

func TestDNSResolutionHonorsTimeout(t *testing.T) {
	startDNS(t, [4]byte{127, 0, 0, 1}, true)
	target := "http://slow-dns.invalid/mcp"
	o := options(target)
	o.Timeout = 100 * time.Millisecond
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	begin := time.Now()
	_, err = c.Metadata(context.Background(), target)
	if err == nil || time.Since(begin) > time.Second {
		t.Fatalf("DNS lookup ignored the request timeout: %v after %s", err, time.Since(begin))
	}
}

func TestCanceledResolutionIsNotCached(t *testing.T) {
	startDNS(t, [4]byte{127, 0, 0, 1}, false)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(s.URL, "http://"))
	target := "http://cancel-fixture.invalid:" + port + "/openapi.json"
	c, err := New(options(target))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Metadata(canceled, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled resolution reported as %v", err)
	}
	if _, err := c.Metadata(context.Background(), target); err != nil {
		t.Fatalf("canceled resolution was cached: %v", err)
	}
}

func TestEmbeddedIPv4Forms(t *testing.T) {
	for _, ip := range []string{
		// Local-use NAT64 64:ff9b:1::/48 may be subdivided (RFC 8215), so the
		// embedded IPv4 is ambiguous: every layout is rejected, including
		// ones that decode to public or RFC 1918 addresses under /48.
		"64:ff9b:1:808:a9fe:a9:fe00:0", "64:ff9b:1:808:8:a9:fea9:fe00", "64:ff9b:1:808:8:800:a9fe:a9fe",
		"64:ff9b:1::", "64:ff9b:1:8:8:800::", "64:ff9b:1:808:8:800:a9:fea9",
		"64:ff9b:1:808:8:800::", "64:ff9b:1:a00:0:100::", "64:ff9b:1:ae0:1:100::",
		"::ffff:0:a9fe:a9fe",                   // SIIT IPv4-translated
		"2001:0:4136:e378:8000:63bf:5601:5601", // Teredo client 169.254.169.254
		"2001:0:a9fe:a9fe:8000:63bf:f7f7:f7f7", // Teredo server 169.254.169.254
		"2a00:1450::5efe:a9fe:a9fe",            // ISATAP
		"2a00:1450::200:5efe:a9fe:a9fe",        // ISATAP, universal bit
	} {
		if SafeAddress(ip) {
			t.Errorf("embedded unsafe IPv4 allowed: %s", ip)
		}
	}
	for _, ip := range []string{
		"::ffff:0:808:808", "2001:0:4136:e378:8000:63bf:f7f7:f7f7", "2a00:1450::5efe:808:808",
	} {
		if !SafeAddress(ip) {
			t.Errorf("embedded public IPv4 blocked: %s", ip)
		}
	}
}

func TestMidLookupCancellationIsNotCached(t *testing.T) {
	queries := startDNS(t, [4]byte{127, 0, 0, 1}, true)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(s.URL, "http://"))
	target := "http://mid-cancel.invalid:" + port + "/openapi.json"
	c, err := New(options(target))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for queries.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if _, err := c.Metadata(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-lookup cancellation reported as %v", err)
	}
	startDNS(t, [4]byte{127, 0, 0, 1}, false)
	if _, err := c.Metadata(context.Background(), target); err != nil {
		t.Fatalf("mid-lookup cancellation was cached: %v", err)
	}
}

func TestDNSFallsBackAndPinsSuccessfulAddress(t *testing.T) {
	startDNS(t, [4]byte{127, 0, 0, 2}, false, [4]byte{127, 0, 0, 1})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	target := "http://fallback.test:" + port
	c, err := New(options(target))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 2; i++ {
		if _, err := c.Metadata(context.Background(), target); err != nil {
			t.Fatal(err)
		}
		c.transport.CloseIdleConnections()
	}
}

func TestSilentAddressLeavesTimeForTheNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn, address, err := dialFirst(ctx, 10*time.Millisecond, []string{"silent", "good"}, func(ctx context.Context, _, address string) (net.Conn, error) {
		if address == "silent" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return client, ctx.Err()
	})
	if err != nil || conn != client || address != "good" {
		t.Fatalf("address=%q err=%v", address, err)
	}
}

func TestManyAddressesKeepAMinimumDialTime(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _, _ = dialFirst(ctx, 30*time.Second, make([]string, 16), func(ctx context.Context, _, _ string) (net.Conn, error) {
		if deadline, _ := ctx.Deadline(); time.Until(deadline) < 20*time.Second {
			t.Errorf("attempt got only %s", time.Until(deadline))
		}
		return nil, errors.New("refused")
	})
}

func TestInitializedReportsRPCErrorInSuccessStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"no"}}`))
	}))
	defer srv.Close()
	c, err := New(options(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.endpoint, c.version = srv.URL+"/", legacyVersions[0]
	var rpc *RPCError
	if err := c.Initialized(context.Background()); !errors.As(err, &rpc) || rpc.Code != -32600 {
		t.Fatalf("got %v", err)
	}
}

func TestInitializedAcceptsAnySuccessStatus(t *testing.T) {
	for status, ok := range map[int]bool{200: true, 202: true, 204: true, 400: false, 500: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		c, err := New(options(srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		c.endpoint, c.version = srv.URL+"/", legacyVersions[0]
		if err := c.Initialized(context.Background()); (err == nil) != ok {
			t.Errorf("status %d: %v", status, err)
		}
		c.Close()
		srv.Close()
	}
}

func TestOAuthMetadataScopeAndCredentials(t *testing.T) {
	var hits int
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Mcp-Session-Id") != "" {
			t.Errorf("metadata leaked credentials or method: %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	o := options(s.URL + "/mcp")
	o.Token = "fixture-token"
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.transport.TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig
	for _, path := range []string{"/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server/tenant", "/.well-known/openid-configuration/tenant", "/tenant/.well-known/openid-configuration"} {

		var err error
		if path == "/tenant/.well-known/openid-configuration" {
			_, err = c.OAuthIssuerMetadata(context.Background(), s.URL+path, s.URL+"/tenant")
		} else {
			_, err = c.OAuthMetadata(context.Background(), s.URL+path)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	before := hits
	for _, raw := range []string{s.URL + "/outside", s.URL + "/.well-known/oauth-authorization-serverevil", s.URL + "/.well-known/oauth-protected-resource/../outside", s.URL + "/.well-known/oauth-protected-resource/%2e%2e/outside", s.URL + "/.well-known/oauth-protected-resource?x=1", "https://localhost:1/.well-known/oauth-protected-resource"} {
		if _, err := c.OAuthMetadata(context.Background(), raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, err := c.request(context.Background(), s.URL+"/.well-known/oauth-protected-resource", "POST", nil, nil); err == nil {
		t.Fatal("general allowlist widened")
	}
	if hits != before {
		t.Fatal("forbidden request reached server")
	}
}

func TestOAuthMetadataBudgetRedirectAndAddressPolicy(t *testing.T) {
	var hits int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; http.Redirect(w, r, "/outside", 302) }))
	defer s.Close()
	o := options(s.URL + "/mcp")
	o.MaxRequests = 1
	c, _ := New(o)
	defer c.Close()
	if _, err := c.OAuthMetadata(context.Background(), s.URL+"/.well-known/oauth-protected-resource"); err == nil {
		t.Fatal("redirect accepted")
	}
	if _, err := c.OAuthMetadata(context.Background(), s.URL+"/.well-known/oauth-protected-resource"); err == nil {
		t.Fatal("budget exceeded")
	}
	if hits != 1 {
		t.Fatalf("hits %d", hits)
	}
	c2, _ := New(options("http://169.254.169.254/mcp"))
	defer c2.Close()
	if _, err := c2.OAuthMetadata(context.Background(), "http://169.254.169.254/.well-known/oauth-protected-resource"); !errors.Is(err, ErrAddressPolicy) {
		t.Fatalf("policy: %v", err)
	}
	if c2.Requests() != 0 {
		t.Fatal("policy rejection consumed budget")
	}
}

func TestOAuthMetadataKeepsBudgetAndAddressPolicy(t *testing.T) {
	var hits int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	o := options(s.URL + "/mcp")
	o.MaxRequests = 1
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw := s.URL + "/.well-known/oauth-protected-resource"
	if _, err = c.OAuthMetadata(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if _, err = c.OAuthMetadata(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatal("budget not enforced", err)
	}
	if hits != 1 || c.Requests() != 1 {
		t.Fatal("budget exceeded")
	}
	c.resolve = func(context.Context) error { return ErrAddressPolicy }
	if _, err = c.OAuthMetadata(context.Background(), raw); !errors.Is(err, ErrAddressPolicy) {
		t.Fatal("address policy bypassed", err)
	}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodOptions} {
		if _, err = c.request(context.Background(), raw, method, nil, nil); err == nil {
			t.Errorf("general scope widened: %s", method)
		}
	}
	if hits != 1 {
		t.Fatal("forbidden request reached server")
	}
}

func TestOAuthRejectsAmbiguousSegmentsAndUnicodeHosts(t *testing.T) {
	for _, p := range []string{"/.well-known/oauth-protected-resource/..;/..;/admin/secret", "/..;/internal/api/.well-known/openid-configuration", "//evil.example/a/b/.well-known/openid-configuration", "/.well-known/oauth-protected-resource//mcp", "/.well-known/oauth-protected-resource/.private", "/.well-known/oauth-protected-resource/mcp;v=1", "/.well-known/oauth-protected-resource/mcp/"} {
		if OAuthMetadataPath(p) {
			t.Errorf("unsafe path accepted %q", p)
		}
	}
	for _, host := range []string{"K.example", "ſ.example"} {
		if _, err := New(options("https://" + host + "/mcp")); err == nil {
			t.Errorf("Unicode host accepted %s", host)
		}
	}
	var hits int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer s.Close()
	c, _ := New(options(s.URL + "/mcp"))
	defer c.Close()
	if _, err := c.OAuthMetadata(context.Background(), s.URL+"/.well-known/oauth-protected-resource/..;/admin"); err == nil {
		t.Fatal("ambiguous path allowed")
	}
	if hits != 0 {
		t.Fatal("ambiguous path reached server")
	}
}

func TestMetadataErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		body, typ string
		want      error
	}{
		{"html", "text/html", ErrMetadataNotJSON}, {"{", "application/json", ErrInvalidMetadataJSON},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.typ)
			fmt.Fprint(w, tc.body)
		}))
		c, _ := New(options(s.URL))
		_, err := c.Metadata(context.Background(), s.URL)
		c.Close()
		s.Close()
		if !errors.Is(err, tc.want) {
			t.Errorf("classification %v wanted %v", err, tc.want)
		}
	}
}

func TestOAuthSuffixRequiresIssuerContextAndDepthLimit(t *testing.T) {
	var calls int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	c, _ := New(options(s.URL + "/mcp"))
	defer c.Close()
	for _, p := range []string{"/tenant/.well-known/openid-configuration", "/" + strings.Repeat("tenant/", 9) + ".well-known/openid-configuration"} {
		if _, err := c.OAuthMetadata(context.Background(), s.URL+p); err == nil {
			t.Errorf("unbound suffix accepted %s", p)
		}
	}
	if calls != 0 {
		t.Errorf("unbound requests reached server: %d", calls)
	}
	if OAuthMetadataPath("/" + strings.Repeat("tenant/", 9) + ".well-known/openid-configuration") {
		t.Fatal("issuer depth above eight accepted")
	}
}

func TestOAuthIssuerMetadataBinding(t *testing.T) {
	var calls int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Error("unsafe metadata request")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer s.Close()
	c, _ := New(options(s.URL + "/mcp"))
	defer c.Close()
	for _, tc := range []struct{ endpoint, issuer string }{
		{s.URL + "/other/.well-known/openid-configuration", s.URL + "/tenant"},
		{s.URL + "/tenant/.well-known/openid-configuration", "https://outside.example/tenant"},
		{s.URL + "/" + strings.Repeat("tenant/", 9) + ".well-known/openid-configuration", s.URL + "/" + strings.TrimSuffix(strings.Repeat("tenant/", 9), "/")},
	} {
		if _, err := c.OAuthIssuerMetadata(context.Background(), tc.endpoint, tc.issuer); err == nil {
			t.Errorf("unbound candidate %s", tc.endpoint)
		}
	}
	if calls != 0 {
		t.Fatal("invalid issuer binding reached server")
	}
	issuer := s.URL + "/" + strings.TrimSuffix(strings.Repeat("tenant/", 8), "/")
	if _, err := c.OAuthIssuerMetadata(context.Background(), issuer+"/.well-known/openid-configuration", issuer); err != nil {
		t.Fatal(err)
	}
	explicit, _ := New(options(s.URL + "/tenant/.well-known/openid-configuration"))
	defer explicit.Close()
	if _, err := explicit.OAuthMetadata(context.Background(), s.URL+"/tenant/.well-known/openid-configuration"); err != nil {
		t.Fatal("explicit authorized AS target rejected", err)
	}
	if calls != 2 {
		t.Fatalf("positive controls sent %d requests", calls)
	}
}
