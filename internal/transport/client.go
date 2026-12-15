// Package transport exposes metadata-only requests. It cannot invoke MCP tools,
// retrieve resource contents, run prompts, or launch local processes.
package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/model"
)

type Options struct {
	Target       string
	Authorized   bool
	Paths        []string
	Token        string
	MaxRequests  int
	MaxBodyBytes int64
	Timeout      time.Duration
	Interval     time.Duration
	Limiter      *Limiter
}

type Limiter struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func NewLimiter(interval time.Duration) *Limiter { return &Limiter{interval: interval} }
func (l *Limiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	at := l.next
	if at.Before(now) {
		at = now
	}
	l.next = at.Add(l.interval)
	l.mu.Unlock()
	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return ctx.Err()
	}
}

type Observation struct {
	Status  int
	Headers map[string]string
	TLS     *model.TLS
	Body    json.RawMessage
}

// Supported versions are defined here, newest first in each era.
const modernVersion = "2026-07-28"

var legacyVersions = [...]string{"2025-11-25", "2025-06-18", "2025-03-26"}

type Initialization struct {
	Stateless                                    bool
	Name, Version, ProtocolVersion, Instructions string
	Capabilities                                 map[string]any
	SessionLength                                int
	Observation                                  Observation
}
type HTTPError struct {
	Status int
	RPC    *RPCError
}

func (e *HTTPError) Unwrap() error {
	if e.RPC != nil {
		return e.RPC
	}
	return nil
}

func (e *HTTPError) Error() string {
	if e.RPC != nil {
		return fmt.Sprintf("HTTP status %d: %s", e.Status, e.RPC)
	}
	return fmt.Sprintf("HTTP status %d", e.Status)
}

type RPCError struct{ Code int }

func (e *RPCError) Error() string { return fmt.Sprintf("JSON-RPC error %d", e.Code) }

type Client struct {
	opts                       Options
	http                       *http.Client
	transport                  *http.Transport
	allowed                    map[string]bool
	limiter                    *Limiter
	endpoint, session, version string
	sequence                   int
	requests                   int
	Last                       Observation
}

func canonical(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("target must be an HTTP(S) URL without credentials, query, or fragment")
	}
	if strings.ContainsAny(u.Host, "\\ \t\r\n") {
		return "", errors.New("invalid host")
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", errors.New("invalid port")
		}
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

func New(o Options) (*Client, error) {
	if !o.Authorized {
		return nil, errors.New("explicit authorization required")
	}
	target, err := canonical(o.Target)
	if err != nil {
		return nil, err
	}
	u, _ := url.Parse(target)
	if o.MaxRequests < 1 || o.MaxRequests > 100 || o.MaxBodyBytes < 1 || o.MaxBodyBytes > 8<<20 || o.Timeout < time.Millisecond || o.Timeout > 60*time.Second || o.Interval < 100*time.Millisecond {
		return nil, errors.New("invalid transport limits")
	}
	if strings.ContainsAny(o.Token, "\r\n") || (o.Token != "" && u.Scheme != "https") {
		return nil, errors.New("credentials require HTTPS and a valid single-line token")
	}
	allowed := map[string]bool{target: true}
	for _, p := range o.Paths {
		if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "?#\\") || strings.Contains(p, "..") {
			return nil, errors.New("invalid discovery path")
		}
		v := *u
		v.Path = p
		v.RawPath = ""
		allowed[v.String()] = true
	}
	// Resolve once per target, then pin the connection address. Do not inherit
	// environment proxies, which could silently widen the authorized boundary.
	var resolve sync.Once
	var address string
	var resolveErr error
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 64 << 10, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 5 * time.Second, DisableCompression: true}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(addr)
		if e != nil || !strings.EqualFold(h, u.Hostname()) || p != port {
			return nil, errors.New("connection outside authorized origin")
		}
		resolve.Do(func() {
			ips, e := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
			if e != nil {
				resolveErr = errors.New("target DNS lookup failed")
				return
			}
			for _, ip := range ips {
				if !SafeAddress(ip.IP.String()) {
					resolveErr = errors.New("target resolves to a prohibited special-use address")
					return
				}
			}
			if len(ips) == 0 {
				resolveErr = errors.New("target has no addresses")
				return
			}
			address = net.JoinHostPort(ips[0].IP.String(), port)
		})
		if resolveErr != nil {
			return nil, resolveErr
		}
		return (&net.Dialer{Timeout: o.Timeout}).DialContext(ctx, "tcp", address)
	}
	l := o.Limiter
	if l == nil {
		l = NewLimiter(o.Interval)
	}
	return &Client{opts: o, allowed: allowed, transport: tr, limiter: l, http: &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func SafeAddress(s string) bool {
	ip, e := netip.ParseAddr(s)
	if e != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || (ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast())
}
func (c *Client) Close()        { c.transport.CloseIdleConnections() }
func (c *Client) Requests() int { return c.requests }
func (c *Client) scoped(raw string) (string, error) {
	v, e := canonical(raw)
	if e != nil || !c.allowed[v] {
		return "", errors.New("request outside authorized endpoint paths")
	}
	return v, nil
}
func (c *Client) request(ctx context.Context, raw, method string, payload []byte, extra http.Header) (*http.Response, error) {
	endpoint, e := c.scoped(raw)
	if e != nil {
		return nil, e
	}
	if c.requests >= c.opts.MaxRequests {
		return nil, errors.New("request budget exhausted")
	}
	if e = c.limiter.Wait(ctx); e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if e != nil {
		return nil, errors.New("invalid request")
	}
	req.Header.Set("User-Agent", "mcp-recon/"+model.Version)
	req.Header.Set("Accept", "application/json, text/event-stream")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.opts.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.opts.Token)
	}
	if c.session != "" && endpoint == c.endpoint {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	if c.version != "" && endpoint == c.endpoint {
		req.Header.Set("MCP-Protocol-Version", c.version)
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	c.requests++
	resp, e := c.http.Do(req)
	if e != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("HTTP request failed (connection, verified TLS, or timeout)")
	}
	c.Last = observe(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		he := &HTTPError{Status: resp.StatusCode}
		// Modern HTTP errors carry protocol evidence. Inspect only bounded JSON
		// bodies on RPC POSTs; authentication and redirect semantics stay HTTP.
		if c.version == modernVersion && method == http.MethodPost && (resp.StatusCode == 400 || resp.StatusCode == 404) {
			typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if typ == "application/json" {
				body, err := readBounded(resp.Body, c.opts.MaxBodyBytes)
				if err != nil {
					return nil, err
				}
				// A server may reject headers before extracting the request ID.
				// Accept null only on this non-success HTTP error path.
				var envelope map[string]json.RawMessage
				if json.Unmarshal(body, &envelope) == nil && bytes.Equal(bytes.TrimSpace(envelope["id"]), []byte("null")) {
					envelope["id"] = json.RawMessage(strconv.Itoa(c.sequence))
					body, _ = json.Marshal(envelope)
				}
				_, _, err = decodeRPC(body, c.sequence, false)
				var re *RPCError
				if errors.As(err, &re) {
					he.RPC = re
				}
			}
		}
		return nil, he
	}
	return resp, nil
}
func observe(resp *http.Response) Observation {
	o := Observation{Status: resp.StatusCode, Headers: map[string]string{}}
	for _, key := range []string{"Content-Type", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Strict-Transport-Security", "X-Content-Type-Options", "WWW-Authenticate"} {
		if v := resp.Header.Get(key); v != "" {
			o.Headers[strings.ToLower(key)] = v
		}
	}
	if resp.TLS != nil {
		o.TLS = &model.TLS{Version: resp.TLS.Version, Verified: len(resp.TLS.VerifiedChains) > 0}
		if len(resp.TLS.PeerCertificates) > 0 {
			o.TLS.ExpiresAt = resp.TLS.PeerCertificates[0].NotAfter
		}
	}
	return o
}
func readBounded(r io.Reader, max int64) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, max+1))
	if e != nil {
		return nil, errors.New("response body read failed")
	}
	if int64(len(b)) > max {
		return nil, errors.New("response exceeds byte limit")
	}
	return b, nil
}
func (c *Client) Metadata(ctx context.Context, endpoint string) (Observation, error) {
	resp, e := c.request(ctx, endpoint, http.MethodGet, nil, nil)
	if e != nil {
		return c.Last, e
	}
	defer resp.Body.Close()
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if typ != "application/json" && !strings.HasSuffix(typ, "+json") {
		return c.Last, errors.New("metadata response is not JSON")
	}
	b, e := readBounded(resp.Body, c.opts.MaxBodyBytes)
	if e != nil {
		return c.Last, e
	}
	if !json.Valid(b) {
		return c.Last, errors.New("invalid JSON metadata")
	}
	o := c.Last
	o.Body = b
	return o, nil
}
func (c *Client) CORS(ctx context.Context) (Observation, error) {
	if c.endpoint == "" {
		return Observation{}, errors.New("MCP not initialized")
	}
	h := http.Header{"Origin": []string{"https://mcp-recon.invalid"}, "Access-Control-Request-Method": []string{"POST"}, "Access-Control-Request-Headers": []string{"content-type,mcp-protocol-version"}}
	resp, e := c.request(ctx, c.endpoint, http.MethodOptions, nil, h)
	if e != nil {
		return c.Last, e
	}
	resp.Body.Close()
	return c.Last, nil
}
func supportedLegacy(version string) bool {
	for _, v := range legacyVersions {
		if v == version {
			return true
		}
	}
	return false
}

// Negotiate follows the 2026-07-28 HTTP binding and mcp 2.3.0's auto
// client: one server/discover probe first saves the legacy handshake on
// modern/dual-era servers and supplies identity, capabilities and instructions.
// Unlike the SDK's broad RPC-error fallback, recognized modern errors are
// terminal per the HTTP spec: do not hide header/capability/version failures
// with a downgrade. We support one modern revision, so retrying it is pointless.
// Every probe and legacy fallback uses the same request budget and scope.
func (c *Client) Negotiate(ctx context.Context, endpoint string) (Initialization, error) {
	c.endpoint, c.session, c.version = "", "", ""
	canonicalEndpoint, err := c.scoped(endpoint)
	if err != nil {
		return Initialization{}, err
	}
	c.endpoint, c.version = canonicalEndpoint, modernVersion
	b, _, err := c.rpc(ctx, endpoint, "server/discover", map[string]any{})
	if err != nil {
		c.endpoint, c.version = "", ""
		var re *RPCError
		var he *HTTPError
		if errors.As(err, &re) && (re.Code == -32020 || re.Code == -32021 || re.Code == -32022) {
			return Initialization{}, err
		}
		if errors.As(err, &he) {
			// Streamable HTTP backward compatibility: only a 400 without a
			// recognized modern error identifies a legacy session-based
			// server. Plain 404/405 means legacy HTTP+SSE (not enumerated)
			// or no MCP endpoint, where initialize would only waste budget.
			if he.Status != 400 {
				return Initialization{}, err
			}
		} else if !errors.As(err, &re) || (re.Code != -32601 && re.Code != -32600) {
			return Initialization{}, err
		}
		return c.Initialize(ctx, endpoint)
	}
	var v struct {
		ResultType        string         `json:"resultType"`
		SupportedVersions []string       `json:"supportedVersions"`
		Capabilities      map[string]any `json:"capabilities"`
		Instructions      string         `json:"instructions"`
		Meta              struct {
			ServerInfo struct {
				Name    string  `json:"name"`
				Version *string `json:"version"`
			} `json:"io.modelcontextprotocol/serverInfo"`
		} `json:"_meta"`
	}
	// No session is adopted, even if a peer erroneously returns its header.
	c.endpoint, c.version = "", ""
	if json.Unmarshal(b, &v) != nil || v.ResultType != "complete" || v.Capabilities == nil || v.Meta.ServerInfo.Name == "" || v.Meta.ServerInfo.Version == nil {
		return Initialization{}, errors.New("invalid MCP discovery result")
	}
	for _, version := range v.SupportedVersions {
		if version == modernVersion {
			c.endpoint, c.version = canonicalEndpoint, modernVersion
			return Initialization{Stateless: true, Name: v.Meta.ServerInfo.Name, Version: *v.Meta.ServerInfo.Version, ProtocolVersion: modernVersion, Capabilities: v.Capabilities, Instructions: v.Instructions, Observation: c.Last}, nil
		}
	}
	for _, version := range v.SupportedVersions {
		if supportedLegacy(version) {
			return c.Initialize(ctx, endpoint)
		}
	}
	return Initialization{}, errors.New("unsupported negotiated MCP version")
}

func (c *Client) Initialize(ctx context.Context, endpoint string) (Initialization, error) {
	// Candidate failure must never carry a previous endpoint's session.
	c.endpoint = ""
	c.session = ""
	c.version = ""
	b, resp, e := c.rpc(ctx, endpoint, "initialize", map[string]any{"protocolVersion": legacyVersions[0], "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "mcp-recon", "version": model.Version}})
	if e != nil {
		return Initialization{}, e
	}
	var v struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		ServerInfo      struct {
			Name string `json:"name"`
			// Required by the schema but may be empty: the official Python SDK
			// (mcp 2.x) sends "" unless the server author configures a version.
			Version *string `json:"version"`
		} `json:"serverInfo"`
		Instructions string `json:"instructions"`
	}
	if e = json.Unmarshal(b, &v); e != nil || v.Capabilities == nil || v.ServerInfo.Name == "" || v.ServerInfo.Version == nil {
		return Initialization{}, errors.New("invalid MCP initialization result")
	}
	if !supportedLegacy(v.ProtocolVersion) {
		return Initialization{}, errors.New("unsupported negotiated MCP version")
	}
	session := resp.Header.Get("Mcp-Session-Id")
	if len(session) > 1024 {
		return Initialization{}, errors.New("invalid MCP session identifier")
	}
	for _, r := range session {
		if r < 33 || r > 126 {
			return Initialization{}, errors.New("invalid MCP session identifier")
		}
	}
	c.endpoint, _ = canonical(endpoint)
	c.session = session
	c.version = v.ProtocolVersion
	return Initialization{Name: v.ServerInfo.Name, Version: *v.ServerInfo.Version, ProtocolVersion: v.ProtocolVersion, Capabilities: v.Capabilities, Instructions: v.Instructions, SessionLength: len(session), Observation: c.Last}, nil
}
func (c *Client) Initialized(ctx context.Context) error {
	if c.endpoint == "" {
		return errors.New("MCP not initialized")
	}
	if c.version == modernVersion {
		return nil
	}
	b := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	resp, e := c.request(ctx, c.endpoint, http.MethodPost, b, nil)
	if e != nil {
		return e
	}
	resp.Body.Close()
	if resp.StatusCode != 202 {
		return errors.New("initialized notification was not accepted with HTTP 202")
	}
	return nil
}
func (c *Client) List(ctx context.Context, method, cursor string) (json.RawMessage, error) {
	switch method {
	case "tools/list", "resources/list", "resources/templates/list", "prompts/list":
	default:
		return nil, errors.New("RPC method forbidden: only inventory listing is allowed")
	}
	if c.endpoint == "" {
		return nil, errors.New("MCP not initialized")
	}
	if len(cursor) > 4096 {
		return nil, errors.New("pagination cursor too long")
	}
	p := map[string]any{}
	if cursor != "" {
		p["cursor"] = cursor
	}
	b, _, e := c.rpc(ctx, c.endpoint, method, p)
	if e == nil && c.version == modernVersion {
		var result struct {
			ResultType string `json:"resultType"`
		}
		if json.Unmarshal(b, &result) != nil || result.ResultType != "complete" {
			return nil, errors.New("modern inventory result is not complete")
		}
	}
	return b, e
}
func (c *Client) rpc(ctx context.Context, endpoint, method string, params map[string]any) (json.RawMessage, *http.Response, error) {
	h := http.Header{}
	if c.version == modernVersion {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    modernVersion,
			"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "mcp-recon", "version": model.Version},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}
		h.Set("Mcp-Method", method)
	}
	c.sequence++
	id := c.sequence
	b, e := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if e != nil {
		return nil, nil, e
	}
	resp, e := c.request(ctx, endpoint, http.MethodPost, b, h)
	if e != nil {
		return nil, nil, e
	}
	defer resp.Body.Close()
	typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if typ == "text/event-stream" {
		v, e := readSSE(resp.Body, c.opts.MaxBodyBytes, id)
		return v, resp, e
	}
	if typ != "application/json" {
		return nil, resp, errors.New("MCP response has unsupported content type")
	}
	b, e = readBounded(resp.Body, c.opts.MaxBodyBytes)
	if e != nil {
		return nil, resp, e
	}
	v, _, e := decodeRPC(b, id, false)
	return v, resp, e
}
func decodeRPC(b []byte, id int, stream bool) (json.RawMessage, bool, error) {
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Result  json.RawMessage `json:"result"`
		Error   *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &msg) != nil || msg.JSONRPC != "2.0" {
		return nil, false, errors.New("invalid JSON-RPC envelope")
	}
	if stream && msg.Method != "" {
		return nil, false, nil
	} // Never service peer requests, including sampling or elicitation.
	var got int
	if json.Unmarshal(msg.ID, &got) != nil || got != id {
		return nil, false, errors.New("JSON-RPC response ID mismatch")
	}
	if (len(msg.Result) > 0) == (msg.Error != nil) || msg.Method != "" {
		return nil, false, errors.New("invalid JSON-RPC result/error envelope")
	}
	if msg.Error != nil {
		return nil, true, &RPCError{Code: msg.Error.Code}
	}
	if len(msg.Result) == 0 || msg.Result[0] != '{' {
		return nil, true, errors.New("JSON-RPC result must be an object")
	}
	return msg.Result, true, nil
}
func readSSE(r io.Reader, max int64, id int) (json.RawMessage, error) {
	lr := &io.LimitedReader{R: r, N: max + 1}
	s := bufio.NewScanner(lr)
	s.Split(splitSSELines)
	firstLine := true
	s.Buffer(make([]byte, 4096), int(max)+1)
	var data strings.Builder
	dispatch := func() (json.RawMessage, bool, error) {
		if data.Len() == 0 {
			return nil, false, nil
		}
		b := strings.TrimSuffix(data.String(), "\n")
		data.Reset()
		return decodeRPC([]byte(b), id, true)
	}
	for s.Scan() {
		if lr.N <= 0 {
			return nil, errors.New("SSE response exceeds byte limit")
		}
		line := s.Text()
		if firstLine {
			line = strings.TrimPrefix(line, "\ufeff")
			firstLine = false
		}
		if line == "" {
			b, done, e := dispatch()
			if e != nil || done {
				return b, e
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			v := strings.TrimPrefix(line, "data:")
			v = strings.TrimPrefix(v, " ")
			data.WriteString(v)
			data.WriteByte('\n')
		}
	}
	if s.Err() != nil || lr.N <= 0 {
		return nil, errors.New("SSE stream read failed or exceeded byte limit")
	}
	if b, done, e := dispatch(); done || e != nil {
		return b, e
	}
	return nil, errors.New("SSE ended without matching response")
}

// splitSSELines accepts all SSE line endings, including a CR split across reads.
func splitSSELines(data []byte, atEOF bool) (int, []byte, error) {
	for i, b := range data {
		if b == '\n' {
			return i + 1, data[:i], nil
		}
		if b == '\r' {
			if i+1 == len(data) && !atEOF {
				return 0, nil, nil
			}
			n := i + 1
			if n < len(data) && data[n] == '\n' {
				n++
			}
			return n, data[:i], nil
		}
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}
