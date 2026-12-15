package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
)

func scanConfig(target string) config.Config {
	c := config.Defaults()
	c.Authorized = true
	c.Targets = []string{target}
	c.IntervalMS = 100
	return c
}
func checkStatus(r model.Result, id string) string {
	for _, c := range r.Checks {
		if c.ID == id {
			return c.Status
		}
	}
	return ""
}
func runOne(t *testing.T, c config.Config) model.Result {
	t.Helper()
	rs, e := Run(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if len(rs) != 1 {
		t.Fatalf("results %d", len(rs))
	}
	return rs[0]
}
func rpcResult(w http.ResponseWriter, id any, result any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}
func initResult(caps map[string]any) map[string]any {
	return map[string]any{"protocolVersion": "2025-11-25", "serverInfo": map[string]any{"name": "fixture", "version": "1.0"}, "capabilities": caps}
}
func rpcRequest(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	var req map[string]any
	if e := json.NewDecoder(r.Body).Decode(&req); e != nil {
		t.Errorf("bad request: %v", e)
	}
	return req
}
func TestAuthorizationAndTokenValidationPrecedeNetwork(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer s.Close()
	c := scanConfig(s.URL)
	c.Authorized = false
	if _, e := Run(context.Background(), c); e == nil {
		t.Fatal("unauthorized scan accepted")
	}
	c.Authorized = true
	c.TokenEnv = "SCANNER_TEST_TOKEN"
	t.Setenv(c.TokenEnv, "fixture-token")
	if _, e := Run(context.Background(), c); e == nil {
		t.Fatal("HTTP token accepted")
	}
	c.Targets = []string{"https://localhost:1"}
	t.Setenv(c.TokenEnv, "")
	if _, e := Run(context.Background(), c); e == nil {
		t.Fatal("missing token accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("validation performed network")
	}
}
func TestMCPInventoryOnlyAndExactScope(t *testing.T) {
	var mu sync.Mutex
	methods := []string{}
	paths := []string{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.Method == "OPTIONS" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.WriteHeader(204)
			return
		}
		req := rpcRequest(t, r)
		method, _ := req["method"].(string)
		mu.Lock()
		methods = append(methods, method)
		mu.Unlock()
		switch method {
		case "server/discover":
			w.WriteHeader(400)
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "fixture-session-identifier")
			rpcResult(w, req["id"], initResult(map[string]any{"tools": map[string]any{}, "resources": map[string]any{}, "prompts": map[string]any{}}))
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/list":
			rpcResult(w, req["id"], map[string]any{"tools": []any{map[string]any{"name": "list_files", "inputSchema": map[string]any{"type": "object"}}}})
		case "resources/list":
			rpcResult(w, req["id"], map[string]any{"resources": []any{map[string]any{"name": "docs", "uri": "file:///safe"}}})
		case "resources/templates/list":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "error": map[string]any{"code": -32601, "message": "absent"}})
		case "prompts/list":
			rpcResult(w, req["id"], map[string]any{"prompts": []any{map[string]any{"name": "summarize"}}})
		default:
			t.Errorf("forbidden method %s", method)
			w.WriteHeader(500)
		}
	}))
	defer s.Close()
	r := runOne(t, scanConfig(s.URL+"/private"))
	if !r.Confirmed || r.Status != "complete" || r.Protocol != "mcp" || r.ServerName != "fixture" {
		t.Fatalf("bad result %+v", r)
	}
	if len(r.Inventory.Tools) != 1 || len(r.Inventory.Resources) != 1 || len(r.Inventory.Prompts) != 1 || checkStatus(r, "resources/templates/list") != "skipped" {
		t.Fatalf("bad inventory %+v", r)
	}
	if r.Metadata["session_id_length"] != 26 {
		t.Errorf("session length metadata %v", r.Metadata)
	}
	if r.Headers["access-control-allow-origin"] != "*" || len(r.Findings) == 0 {
		t.Fatal("observations not audited")
	}
	for _, p := range paths {
		if p != "/private" {
			t.Errorf("scope widened %s", p)
		}
	}
	for _, m := range methods {
		if strings.Contains(m, "call") || strings.Contains(m, "read") || strings.Contains(m, "get") {
			t.Errorf("execution method %s", m)
		}
	}
}
func TestDiscoverOnlyInitializes(t *testing.T) {
	calls := 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != "POST" {
			t.Errorf("discovery sent %s", r.Method)
			return
		}
		q := rpcRequest(t, r)
		switch q["method"] {
		case "server/discover":
			w.WriteHeader(400)
		case "initialize":
			rpcResult(w, q["id"], initResult(map[string]any{"tools": map[string]any{}}))
		case "notifications/initialized":
			w.WriteHeader(202)
		default:
			t.Errorf("discovery enumerated")
		}
	}))
	defer s.Close()
	c := scanConfig(s.URL)
	c.Mode = "discover"
	r := runOne(t, c)
	if calls != 3 || !r.Confirmed || r.Status != "complete" || len(r.Findings) != 0 || r.Risk.Level != "not-assessed" {
		t.Fatalf("bad discover result %+v calls %d", r, calls)
	}
}
func TestPaginationPartialAndGlobalItemLimit(t *testing.T) {
	for _, kind := range []string{"repeat", "limit", "malformed", "pages"} {
		t.Run(kind, func(t *testing.T) {
			pages := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "OPTIONS" {
					w.WriteHeader(405)
					return
				}
				q := rpcRequest(t, r)
				switch q["method"] {
				case "server/discover":
					w.WriteHeader(400)
				case "initialize":
					rpcResult(w, q["id"], initResult(map[string]any{"tools": map[string]any{}, "resources": map[string]any{}}))
				case "notifications/initialized":
					w.WriteHeader(202)
				case "tools/list":
					pages++
					result := map[string]any{"tools": []any{map[string]any{"name": "first", "inputSchema": map[string]any{"type": "object"}}}, "nextCursor": "again"}
					if kind == "limit" {
						delete(result, "nextCursor")
					}
					if kind == "malformed" && pages == 2 {
						result = map[string]any{"tools": nil}
					}
					rpcResult(w, q["id"], result)
				case "resources/list":
					rpcResult(w, q["id"], map[string]any{"resources": []any{map[string]any{"name": "second", "uri": "file:///x"}}})
				case "resources/templates/list":
					rpcResult(w, q["id"], map[string]any{"resourceTemplates": []any{}})
				}
			}))
			defer s.Close()
			c := scanConfig(s.URL + "/mcp")
			if kind == "limit" {
				c.MaxItems = 1
			}
			if kind == "pages" {
				c.MaxPages = 1
			}
			r := runOne(t, c)
			if r.Status != "incomplete" || len(r.Inventory.Tools) < 1 || len(r.Errors) == 0 {
				t.Fatalf("partial not retained %+v", r)
			}
			if kind == "limit" && len(r.Inventory.Tools)+len(r.Inventory.Resources) > 1 {
				t.Fatal("global limit exceeded")
			}
			if pages > 2 {
				t.Fatal("unbounded pagination")
			}
		})
	}
}
func TestUnknownAndAuthenticationAreNotConfirmation(t *testing.T) {
	for _, status := range []int{200, 401, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				w.Write([]byte(`{"message":"ordinary web service"}`))
			}))
			defer s.Close()
			r := runOne(t, scanConfig(s.URL+"/unknown"))
			if r.Confirmed || r.Status != "incomplete" || len(r.Errors) == 0 {
				t.Fatalf("false confirmation %+v", r)
			}
			if status != 200 && (!r.AuthRequired || calls != 1) {
				t.Fatalf("authentication retried %+v %d", r, calls)
			}
		})
	}
}
func TestMetadataAndNoReferencedLinks(t *testing.T) {
	cases := []struct {
		name, body, protocol string
		items, public        int
	}{{"a2a", `{"name":"agent","version":"1","skills":[{"id":"help","name":"Help"}],"url":"http://127.0.0.1:1/execute","securitySchemes":{"bearer":{"type":"http"}}}`, "a2a", 1, 0}, {"openapi", `{"openapi":"3.1.0","info":{"title":"API","version":"1"},"security":[{"token":[]}],"paths":{"/safe":{"get":{}},"/public":{"post":{"security":[]}},"/optional":{"get":{"security":[{}, {"token":[]}]}},"/ref":{"$ref":"http://127.0.0.1:1/elsewhere"}}}`, "openapi", 3, 2}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "GET" || r.URL.Path != "/description.json" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			}))
			defer s.Close()
			r := runOne(t, scanConfig(s.URL+"/description.json"))
			if !r.Confirmed || r.Protocol != tc.protocol || calls != 1 {
				t.Fatalf("bad metadata %+v", r)
			}
			if tc.protocol == "a2a" {
				if len(r.Inventory.Skills) != tc.items || r.Metadata["a2a_security_declared"] != false {
					t.Fatalf("bad a2a %+v", r)
				}
			} else {
				if len(r.Inventory.Operations) != tc.items || r.Metadata["openapi_unauthenticated_operations"] != tc.public {
					t.Fatalf("bad OpenAPI %+v", r)
				}
			}
		})
	}
}
func TestMalformedMetadataNotClean(t *testing.T) {
	for _, body := range []string{`{"name":"agent","version":"1","skills":null}`, `{"openapi":"3.1.0","info":{"title":"API","version":"1"},"paths":{"/x":{"get":true}}}`, `{"name":"agent","version":"1","skills":[{"id":"x"}]}`} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(body))
		}))
		r := runOne(t, scanConfig(s.URL+"/description.json"))
		s.Close()
		if r.Status != "incomplete" || len(r.Errors) == 0 {
			t.Fatalf("malformed metadata clean %+v", r)
		}
	}
}
func TestGlobalLimiterAndResultOrder(t *testing.T) {
	var mu sync.Mutex
	times := []time.Time{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		q := rpcRequest(t, r)
		if q["method"] == "server/discover" {
			w.WriteHeader(400)
		} else if q["method"] == "initialize" {
			rpcResult(w, q["id"], initResult(map[string]any{}))
		} else {
			w.WriteHeader(202)
		}
	}))
	defer s.Close()
	c := scanConfig(s.URL + "/one")
	c.Targets = append(c.Targets, s.URL+"/two")
	c.Mode = "discover"
	rs, e := Run(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	if len(rs) != 2 || rs[0].Target != c.Targets[0] || rs[1].Target != c.Targets[1] {
		t.Fatal("order changed")
	}
	for i := 1; i < len(times); i++ {
		if times[i].Sub(times[i-1]) < 70*time.Millisecond {
			t.Fatalf("global limiter absent %v", times)
		}
	}
}

// Losing the modern discovery path must fail even when a dual-era peer can
// answer initialize; the reported version and request count expose downgrades.
func TestMCPProtocolEras(t *testing.T) {
	for _, era := range []string{"modern", "legacy", "dual"} {
		t.Run(era, func(t *testing.T) {
			var methods []string
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != "/mcp" {
					t.Errorf("scope escaped: %s", r.URL.Path)
				}
				if r.Method == "OPTIONS" {
					w.WriteHeader(405)
					return
				}
				if r.Method != "POST" {
					w.WriteHeader(405)
					return
				}
				q := rpcRequest(t, r)
				method, _ := q["method"].(string)
				methods = append(methods, method)
				caps := map[string]any{"tools": map[string]any{}, "resources": map[string]any{}, "prompts": map[string]any{}}
				if method == "server/discover" && era == "legacy" {
					w.WriteHeader(400)
					return
				}
				if method == "initialize" {
					if era == "modern" {
						w.WriteHeader(400)
						return
					}
					w.Header().Set("Mcp-Session-Id", "short")
					rpcResult(w, q["id"], initResult(caps))
					return
				}
				if method == "notifications/initialized" {
					w.WriteHeader(202)
					return
				}
				if era != "legacy" {
					p, _ := q["params"].(map[string]any)
					meta, _ := p["_meta"].(map[string]any)
					info, _ := meta["io.modelcontextprotocol/clientInfo"].(map[string]any)
					capabilities, ok := meta["io.modelcontextprotocol/clientCapabilities"].(map[string]any)
					if meta["io.modelcontextprotocol/protocolVersion"] != "2026-07-28" || info["name"] != "mcp-recon" || info["version"] == nil || !ok || len(capabilities) != 0 || r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != method || r.Header.Get("Mcp-Session-Id") != "" {
						t.Errorf("invalid modern envelope: %+v headers=%v", q, r.Header)
					}
				} else if r.Header.Get("Mcp-Session-Id") != "short" {
					t.Error("legacy session missing")
				}
				switch method {
				case "server/discover":
					w.Header().Set("Mcp-Session-Id", "ignore-me")
					rpcResult(w, q["id"], map[string]any{"resultType": "complete", "supportedVersions": []string{"2026-07-28"}, "capabilities": caps, "_meta": map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": "fixture", "version": ""}}, "instructions": "metadata only"})
				case "tools/list":
					rpcResult(w, q["id"], map[string]any{"resultType": "complete", "tools": []any{map[string]any{"name": "tool", "inputSchema": map[string]any{"type": "object"}}}})
				case "resources/list":
					rpcResult(w, q["id"], map[string]any{"resultType": "complete", "resources": []any{map[string]any{"name": "resource", "uri": "file:///example"}}})
				case "resources/templates/list":
					rpcResult(w, q["id"], map[string]any{"resultType": "complete", "resourceTemplates": []any{map[string]any{"name": "template", "uriTemplate": "notes://{id}"}}})
				case "prompts/list":
					rpcResult(w, q["id"], map[string]any{"resultType": "complete", "prompts": []any{map[string]any{"name": "prompt"}}})
				default:
					t.Errorf("forbidden method reached server: %s", method)
					w.WriteHeader(500)
				}
			}))
			defer s.Close()
			r := runOne(t, scanConfig(s.URL+"/mcp"))
			version, count := "2026-07-28", 6
			if era == "legacy" {
				version, count = "2025-11-25", 8
			}
			if !r.Confirmed || r.Status != "complete" || r.ProtocolVersion != version || r.ServerName != "fixture" || calls != count || r.Requests != count {
				t.Fatalf("era=%s calls=%d methods=%v result=%+v", era, calls, methods, r)
			}
			if len(r.Inventory.Tools) != 1 || len(r.Inventory.Resources) != 1 || len(r.Inventory.Templates) != 1 || len(r.Inventory.Prompts) != 1 {
				t.Fatalf("inventory=%+v", r.Inventory)
			}
			if era != "legacy" {
				if _, exists := r.Metadata["session_id_length"]; exists {
					t.Error("modern session recorded")
				}
				if r.Instructions != "metadata only" || checkStatus(r, "server/discover") != "passed" || checkStatus(r, "notifications/initialized") != "" {
					t.Errorf("modern discovery not reported: %+v", r)
				}
				for _, f := range r.Findings {
					if f.ID == "SESSION-SHORT" {
						t.Error("modern session audited")
					}
				}
			}
		})
	}
}

func TestInventoryTreeLimits(t *testing.T) {
	for _, field := range []string{"inputSchema", "annotations", "arguments"} {
		for _, shape := range []string{"wide", "deep"} {
			t.Run(field+"/"+shape, func(t *testing.T) {
				tree := "[" + strings.Repeat("[],", 20000) + "[]]"
				if shape == "deep" {
					tree = strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34)
				}
				method, collection, cap := "tools/list", "tools", "tools"
				value := `{"type":"object","nested":` + tree + `}`
				if field == "arguments" {
					method, collection, cap = "prompts/list", "prompts", "prompts"
					value = `[{"name":"arg","nested":` + tree + `}]`
				}
				item := json.RawMessage(`{"name":"bounded","` + field + `":` + value + `}`)
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
					if req.Method == "OPTIONS" {
						w.WriteHeader(405)
						return
					}
					q := rpcRequest(t, req)
					switch q["method"] {
					case "server/discover":
						w.WriteHeader(400)
					case "initialize":
						rpcResult(w, q["id"], initResult(map[string]any{cap: map[string]any{}}))
					case "notifications/initialized":
						w.WriteHeader(202)
					case method:
						rpcResult(w, q["id"], map[string]any{collection: []json.RawMessage{item}})
					default:
						t.Errorf("unexpected method %v", q["method"])
					}
				}))
				defer s.Close()
				r := runOne(t, scanConfig(s.URL+"/mcp"))
				if r.Status != "incomplete" || checkStatus(r, method) != "error" {
					t.Fatalf("tree limit must fail enumeration: status=%s check=%s", r.Status, checkStatus(r, method))
				}
				data, _ := json.Marshal(r.Inventory)
				if len(data) > 1024 || !strings.Contains(string(data), "omitted") {
					t.Fatalf("oversized tree retained: %d bytes", len(data))
				}
				want := "INVENTORY-METADATA-LIMIT"
				if field == "inputSchema" {
					want = "TOOL-SCHEMA-INVALID"
				}
				found := false
				for _, f := range r.Findings {
					if f.ID == want {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing %s finding", want)
				}
			})
		}
	}
}

func TestInventoryTreeAllocationBound(t *testing.T) {
	raw := json.RawMessage(`{"name":"wide","inputSchema":{"type":"object","items":[` + strings.Repeat("[],", 50000) + `[]]}}`)
	allocs := testing.AllocsPerRun(3, func() {
		r := newResult("http://127.0.0.1/mcp")
		_ = appendItem(&r, "tools/list", raw)
	})
	if allocs > 20000 {
		t.Fatalf("pathological schema allocated %.0f objects; limit 20000", allocs)
	}
}

func TestInventoryByteBudget(t *testing.T) {
	for _, shape := range []string{"pages", "small-items", "across-collections"} {
		t.Run(shape, func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == "OPTIONS" {
					w.WriteHeader(405)
					return
				}
				q := rpcRequest(t, req)
				switch q["method"] {
				case "server/discover":
					w.WriteHeader(400)
				case "initialize":
					rpcResult(w, q["id"], initResult(map[string]any{"tools": map[string]any{}, "resources": map[string]any{}}))
				case "notifications/initialized":
					w.WriteHeader(202)
				case "tools/list":
					calls++
					items := []any{map[string]any{"name": "first", "description": strings.Repeat("x", 80)}}
					result := map[string]any{"tools": items}
					if shape == "pages" {
						result["nextCursor"] = "next"
					}
					if shape == "small-items" {
						result["tools"] = []any{map[string]any{"name": "a"}, map[string]any{"name": "b"}, map[string]any{"name": "c"}, map[string]any{"name": "d"}}
					}
					rpcResult(w, q["id"], result)
				case "resources/list":
					calls++
					rpcResult(w, q["id"], map[string]any{"resources": []any{map[string]any{"name": "r", "uri": "file:///x", "description": strings.Repeat("x", 80)}}})
				case "resources/templates/list":
					calls++
					rpcResult(w, q["id"], map[string]any{"resourceTemplates": []any{}})
				}
			}))
			defer s.Close()
			c := scanConfig(s.URL + "/mcp")
			// Decode via JSON so this regression runs against the old Config too.
			budget := 150
			if shape == "small-items" {
				budget = 30
			}
			b, _ := json.Marshal(map[string]int{"max_inventory_bytes": budget})
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			r := runOne(t, c)
			method := "tools/list"
			if shape == "across-collections" {
				method = "resources/list"
			}
			if r.Status != "incomplete" || checkStatus(r, method) != "error" || !strings.Contains(strings.Join(r.Errors, " "), "inventory byte budget") {
				t.Fatalf("byte budget not enforced: status=%s errors=%v", r.Status, r.Errors)
			}
			if calls > 2 || len(r.Inventory.Resources) != 0 {
				t.Fatalf("enumeration continued after byte budget: calls=%d", calls)
			}
		})
	}
}

func TestModernNegotiationErrorsStopDiscovery(t *testing.T) {
	for _, code := range []int{-32020, -32021, -32022, -32601} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.Header().Set("Content-Type", "application/json")
				status := 400
				if code == -32601 {
					status = 404
				}
				w.WriteHeader(status)
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"error":{"code":%d,"message":"modern rejection"}}`, code)
			}))
			defer s.Close()
			r := runOne(t, scanConfig(s.URL+"/mcp"))
			if calls != 1 || r.Status != "incomplete" || !strings.Contains(strings.Join(r.Errors, " "), fmt.Sprint(code)) {
				t.Fatalf("calls=%d result=%+v", calls, r)
			}
		})
	}
}

func TestInventoryManyItemsAllocationBound(t *testing.T) {
	body := json.RawMessage(`{"tools":[` + strings.Repeat(`{"name":"x"},`, 100000) + `{"name":"last"}]}`)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "OPTIONS" {
			w.WriteHeader(405)
			return
		}
		q := rpcRequest(t, req)
		switch q["method"] {
		case "server/discover":
			w.WriteHeader(400)
		case "initialize":
			rpcResult(w, q["id"], initResult(map[string]any{"tools": map[string]any{}}))
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/list":
			rpcResult(w, q["id"], body)
		}
	}))
	defer s.Close()
	c := scanConfig(s.URL + "/mcp")
	c.MaxItems = 1
	allocs := testing.AllocsPerRun(2, func() {
		r := runOne(t, c)
		if r.Status != "incomplete" || len(r.Inventory.Tools) != 1 {
			t.Fatalf("item limit failed")
		}
	})
	if allocs > 20000 {
		t.Fatalf("unused inventory items allocated %.0f objects; limit 20000", allocs)
	}
}

func TestInventoryTreeLimitsCannotBeBypassed(t *testing.T) {
	large := `{"type":"object","items":[` + strings.Repeat("[],", 50000) + `[]]}`
	for _, key := range []string{"InputSchema", "INPUTSCHEMA", "Annotations"} {
		t.Run(key, func(t *testing.T) {
			r := newResult("http://127.0.0.1/mcp")
			err := appendItem(&r, "tools/list", json.RawMessage(`{"name":"x","`+key+`":`+large+`}`))
			if err == nil {
				t.Fatal("case variant bypassed metadata limit")
			}
			data, _ := json.Marshal(r.Inventory)
			if len(data) > 1024 {
				t.Fatal("oversized case-variant metadata retained")
			}
		})
	}
	// The last duplicate wins, but earlier duplicates must not be expanded first.
	raw := json.RawMessage(`{"name":"x","inputSchema":` + large + `,"inputSchema":{"type":"object"}}`)
	allocs := testing.AllocsPerRun(3, func() {
		r := newResult("http://127.0.0.1/mcp")
		if err := appendItem(&r, "tools/list", raw); err != nil {
			t.Fatal(err)
		}
	})
	if allocs > 20000 {
		t.Fatalf("duplicate field expanded before bounded value: %.0f allocations", allocs)
	}
}

func TestInventoryOmissionConsumesItemLimit(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "OPTIONS" {
			w.WriteHeader(405)
			return
		}
		q := rpcRequest(t, req)
		switch q["method"] {
		case "server/discover":
			w.WriteHeader(400)
		case "initialize":
			rpcResult(w, q["id"], initResult(map[string]any{"tools": map[string]any{}, "resources": map[string]any{}}))
		case "notifications/initialized":
			w.WriteHeader(202)
		case "tools/list":
			rpcResult(w, q["id"], json.RawMessage(`{"tools":[{"name":"x","inputSchema":{"items":[`+strings.Repeat("[],", 5000)+`[]]}}]}`))
		case "resources/list":
			rpcResult(w, q["id"], map[string]any{"resources": []any{map[string]string{"name": "r", "uri": "file:///x"}}})
		case "resources/templates/list":
			rpcResult(w, q["id"], map[string]any{"resourceTemplates": []any{}})
		}
	}))
	defer s.Close()
	c := scanConfig(s.URL + "/mcp")
	c.MaxItems = 1
	r := runOne(t, c)
	if len(r.Inventory.Tools) != 1 || len(r.Inventory.Resources) != 0 {
		t.Fatalf("omitted metadata bypassed global item limit")
	}
}

func TestInventoryTreeCaseAliasesCannotMerge(t *testing.T) {
	r := newResult("http://127.0.0.1/mcp")
	raw := json.RawMessage(`{"name":"x","inputSchema":{"a":[` + strings.Repeat("0,", 3000) + `0]},"INPUTSCHEMA":{"b":[` + strings.Repeat("0,", 3000) + `0]}}`)
	if err := appendItem(&r, "tools/list", raw); err == nil {
		t.Fatal("individually bounded aliases merged into an oversized tree")
	}
}

func TestMetadataTreeLimitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"nodes-at-limit", `[` + strings.Repeat("0,", 4094) + `0]`, true},
		{"nodes-over-limit", `[` + strings.Repeat("0,", 4095) + `0]`, false},
		{"depth-at-limit", strings.Repeat("[", 32) + `0` + strings.Repeat("]", 32), true},
		{"depth-over-limit", strings.Repeat("[", 33) + `0` + strings.Repeat("]", 33), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := boundedMetadataTree(json.RawMessage(tc.raw)); (err == nil) != tc.valid {
				t.Fatalf("valid=%t error=%v", tc.valid, err)
			}
		})
	}
}

func TestAddressPolicyFailureIsVisibleAndTerminal(t *testing.T) {
	for _, target := range []string{"http://169.254.169.254", "http://169.254.169.254/openapi.json"} {
		c := scanConfig(target)
		c.MaxRequests = 1
		r := runOne(t, c)
		if r.Status != "incomplete" || checkStatus(r, "discovery") != "error" || r.Requests != 0 || len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "address policy") {
			t.Fatalf("policy rejection lost or retried: status=%s requests=%d errors=%v", r.Status, r.Requests, r.Errors)
		}
	}
}

func TestDiscoveryPreservesNegotiationAndFallbackErrors(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint(legacy), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					http.Error(w, "bad", 400)
					return
				}
				req := rpcRequest(t, r)
				if legacy && req["method"] == "server/discover" {
					http.Error(w, "legacy", 400)
					return
				}
				rpcResult(w, req["id"], map[string]any{})
			}))
			defer srv.Close()
			cfg := scanConfig(srv.URL)
			cfg.Paths = []string{"/"}
			result := runOne(t, cfg)
			joined := strings.Join(result.Errors, " ")
			expected := "invalid MCP discovery result"
			if legacy {
				expected = "invalid MCP initialization result"
			}
			want := "discovery: / server/discover: " + expected + "; / GET: HTTP status 400"
			if joined != want {
				t.Fatalf("got %q want %q", joined, want)
			}
		})
	}
}

func TestDiscoveryRetainsEarlierEndpointNegotiationError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.Error(w, "missing", 404)
			return
		}
		if r.Method == "GET" {
			http.Error(w, "bad", 400)
			return
		}
		req := rpcRequest(t, r)
		rpcResult(w, req["id"], map[string]any{})
	}))
	defer srv.Close()
	cfg := scanConfig(srv.URL)
	cfg.Paths = []string{"/other.json"}
	result := runOne(t, cfg)
	want := "discovery: / server/discover: invalid MCP discovery result; / GET: HTTP status 400; /other.json GET: HTTP status 404"
	if got := strings.Join(result.Errors, " "); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
