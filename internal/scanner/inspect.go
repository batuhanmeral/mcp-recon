package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/audit"
	"github.com/batuhanmeral/mcp-recon/internal/model"
	"github.com/batuhanmeral/mcp-recon/internal/transport"
)

const (
	inspectMaxItems = 5000
	inspectMaxBytes = 32 << 20
)

var listings = []struct{ method, key string }{
	{"tools/list", "tools"},
	{"resources/list", "resources"},
	{"resources/templates/list", "resourceTemplates"},
	{"prompts/list", "prompts"},
}

// Inspect audits saved MCP listings without a network connection or a process
// launch. Each document holds one or more JSON values: list results, JSON-RPC
// responses, or a transcript that mixes requests and responses.
func Inspect(name string, documents [][]byte) model.Result {
	r := newResult(name)
	r.Protocol, r.Status, r.Offline = "mcp", "complete", true
	v := inspection{r: &r, items: inspectMaxItems, bytes: inspectMaxBytes, state: map[string]*listingState{}, requests: map[string]request{}}
	for _, listing := range listings {
		v.state[listing.method] = &listingState{}
	}
	for _, document := range documents {
		d := json.NewDecoder(bytes.NewReader(document))
		for {
			var value json.RawMessage
			err := d.Decode(&value)
			if err == io.EOF {
				break
			}
			if err != nil {
				err = errors.New("input is not valid JSON")
			} else {
				err = v.message(value)
			}
			if err != nil {
				// Stop here: one error per document keeps the report bounded.
				failure(&r, "inspect", err)
				break
			}
		}
	}
	for _, listing := range listings {
		state := v.state[listing.method]
		switch {
		case state.err != nil:
			failure(&r, listing.method, state.err)
		case !state.read:
			check(&r, listing.method, "skipped", "The input holds no such listing.")
		case state.more:
			failure(&r, listing.method, errors.New("the listing is truncated: its last saved page has a nextCursor"))
		default:
			check(&r, listing.method, "passed", "Saved listing read within the inspection limits.")
			r.Confirmed = true
		}
	}
	if !r.Confirmed && len(r.Errors) == 0 {
		failure(&r, "inspect", errors.New("no tools, resources, resourceTemplates or prompts listing found"))
	}
	r.DurationMS = time.Since(r.StartedAt).Milliseconds()
	audit.Analyze(&r)
	return r
}

type listingState struct {
	read bool  // at least one page was read
	more bool  // the last page announced another one
	err  error // first failure, kept even if a later listing succeeds
}

func (s *listingState) fail(err error) {
	if s.err == nil {
		s.err = err
	}
}

// request is what a transcript tells about the response with the same ID.
type request struct {
	method string
	cursor bool
}

type inspection struct {
	r        *model.Result
	items    int
	bytes    int64
	state    map[string]*listingState
	requests map[string]request
}

func (v *inspection) message(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if raw[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(raw, &batch) != nil {
			return errors.New("input is not valid JSON")
		}
		for _, item := range batch {
			if item = bytes.TrimSpace(item); len(item) == 0 || item[0] != '{' {
				return errors.New("a JSON array must contain MCP messages")
			}
			if err := v.message(item); err != nil {
				return err
			}
		}
		return nil
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return errors.New("input must contain JSON objects")
	}
	id := string(object["id"])
	if method, ok := object["method"]; ok {
		v.request(id, method, object["params"])
		return nil
	}
	origin, matched := v.requests[id]
	if failed, ok := object["error"]; ok && !null(failed) {
		return v.rpcError(failed, origin, matched)
	}
	_, rpc := object["jsonrpc"]
	result, wrapped := object["result"] // MCP Inspector prints {"result": ...}.
	if rpc || wrapped {
		object = nil
		if json.Unmarshal(result, &object) != nil || object == nil {
			return errors.New("result must be an object")
		}
	}
	known, err := v.server(object)
	if err != nil {
		return err
	}
	for _, listing := range listings {
		items, ok := object[listing.key]
		if !ok {
			continue
		}
		known = true
		// A transcript can hold the same listing twice. The request tells whether
		// this page continues a listing; without one, the previous page does.
		fresh := !v.state[listing.method].more
		if matched {
			fresh = !origin.cursor
		}
		v.page(listing.method, items, object["nextCursor"], fresh)
	}
	if !known && !rpc {
		return errors.New("a JSON object is neither an MCP listing nor a JSON-RPC message")
	}
	return nil
}

func null(raw json.RawMessage) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

func (v *inspection) request(id string, method, params json.RawMessage) {
	if id == "" {
		return // Notification.
	}
	var origin request
	var p struct {
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(method, &origin.method) // An unusable name matches no listing.
	_ = json.Unmarshal(params, &p)             // Absent parameters mean the first page.
	origin.cursor = p.Cursor != ""
	v.requests[id] = origin
}

// rpcError fails the listing that a server refused. A server that does not
// implement an optional listing answers -32601, which leaves it skipped. Errors
// of requests that are not listings do not affect the inventory.
func (v *inspection) rpcError(raw json.RawMessage, origin request, matched bool) error {
	var e struct {
		Code int `json:"code"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return errors.New("JSON-RPC error must be an object")
	}
	if e.Code == -32601 {
		return nil
	}
	err := &transport.RPCError{Code: e.Code}
	if !matched {
		return err
	}
	if state := v.state[origin.method]; state != nil {
		state.fail(err)
	}
	return nil
}

func (v *inspection) page(method string, items, next json.RawMessage, fresh bool) {
	state := v.state[method]
	if fresh && state.read {
		// The latest listing describes the server; an older one would only
		// produce duplicates.
		v.items += v.drop(method)
	}
	state.read, state.more = true, false
	if next != nil {
		var cursor string
		if null(next) || json.Unmarshal(next, &cursor) != nil {
			state.fail(errors.New("pagination cursor must be a string"))
		}
		state.more = cursor != ""
	}
	if err := appendItems(v.r, method, items, &v.items, &v.bytes); err != nil {
		state.fail(err)
	}
}

func (v *inspection) drop(method string) (dropped int) {
	i := &v.r.Inventory
	switch method {
	case "tools/list":
		dropped, i.Tools = len(i.Tools), i.Tools[:0]
	case "resources/list":
		dropped, i.Resources = len(i.Resources), i.Resources[:0]
	case "resources/templates/list":
		dropped, i.Templates = len(i.Templates), i.Templates[:0]
	case "prompts/list":
		dropped, i.Prompts = len(i.Prompts), i.Prompts[:0]
	}
	return dropped
}

// server reads identity fields from an initialize or server/discover result.
func (v *inspection) server(object map[string]json.RawMessage) (bool, error) {
	known := false
	type identity struct{ Name, Version string }
	var info identity
	var meta struct {
		ServerInfo identity `json:"io.modelcontextprotocol/serverInfo"`
	}
	if raw, ok := object["serverInfo"]; ok && json.Unmarshal(raw, &info) == nil {
		known = true
	} else if raw, ok := object["_meta"]; ok && json.Unmarshal(raw, &meta) == nil {
		info = meta.ServerInfo // Stateless protocol revisions.
	}
	if info.Name != "" {
		v.r.ServerName, v.r.ServerVersion = info.Name, info.Version
	}
	for key, dst := range map[string]*string{"instructions": &v.r.Instructions, "protocolVersion": &v.r.ProtocolVersion} {
		if raw, ok := object[key]; ok {
			if json.Unmarshal(raw, dst) != nil {
				return true, errors.New(key + " must be a string")
			}
			known = true
		}
	}
	var versions []string
	if raw, ok := object["supportedVersions"]; ok && json.Unmarshal(raw, &versions) == nil && len(versions) > 0 {
		v.r.ProtocolVersion, known = versions[0], true
	}
	if raw, ok := object["capabilities"]; ok {
		if err := boundedMetadataTree(raw); err != nil {
			return true, errors.New("server capabilities exceed 4096 nodes or depth 32")
		}
		v.r.Capabilities = nil
		if json.Unmarshal(raw, &v.r.Capabilities) != nil {
			return true, errors.New("capabilities must be an object")
		}
		known = true
	}
	return known, nil
}
