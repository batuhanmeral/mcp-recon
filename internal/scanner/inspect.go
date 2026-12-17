package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/audit"
	"github.com/batuhanmeral/mcp-recon/internal/model"
)

const (
	inspectMaxItems = 5000
	inspectMaxBytes = 16 << 20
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
	v := inspection{r: &r, items: inspectMaxItems, bytes: inspectMaxBytes, pages: map[string]int{}, open: map[string]int{}, failed: map[string]bool{}}
	for _, document := range documents {
		d := json.NewDecoder(bytes.NewReader(document))
		for {
			var value json.RawMessage
			err := d.Decode(&value)
			if err == io.EOF {
				break
			}
			if err != nil {
				failure(&r, "inspect", errors.New("input is not valid JSON"))
				break
			}
			if err := v.message(value); err != nil {
				failure(&r, "inspect", err)
			}
		}
	}
	for _, listing := range listings {
		switch {
		case v.failed[listing.method]:
		case v.pages[listing.method] == 0:
			check(&r, listing.method, "skipped", "The input holds no such listing.")
		case v.open[listing.method] == v.pages[listing.method]:
			failure(&r, listing.method, errors.New("the last page is missing: every saved page has a nextCursor"))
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

type inspection struct {
	r           *model.Result
	items       int
	bytes       int64
	pages, open map[string]int // pages read, and pages that announce another one
	failed      map[string]bool
}

func (v *inspection) message(raw json.RawMessage) error {
	raw = bytes.TrimSpace(raw)
	if raw[0] == '[' {
		var batch []json.RawMessage
		if json.Unmarshal(raw, &batch) != nil {
			return errors.New("input is not valid JSON")
		}
		for _, item := range batch {
			if len(item) == 0 || item[0] != '{' {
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
	_, rpc := object["jsonrpc"]
	_, wrapped := object["result"] // MCP Inspector prints {"result": ...}.
	if rpc || wrapped {
		if _, failed := object["error"]; failed {
			// Servers answer -32601 to optional listings; the missing listing is
			// reported as skipped, so the transcript stays usable.
			return nil
		}
		result, ok := object["result"]
		if !ok {
			return nil // A request or notification from a transcript.
		}
		object = nil
		if json.Unmarshal(result, &object) != nil {
			return errors.New("result must be an object")
		}
	}
	known := v.server(object)
	for _, listing := range listings {
		items, ok := object[listing.key]
		if !ok {
			continue
		}
		known = true
		v.pages[listing.method]++
		var cursor string
		if next, ok := object["nextCursor"]; ok && json.Unmarshal(next, &cursor) == nil && cursor != "" {
			v.open[listing.method]++
		}
		if err := appendItems(v.r, listing.method, items, &v.items, &v.bytes); err != nil {
			v.failed[listing.method] = true
			failure(v.r, listing.method, err)
		}
	}
	if !known && !rpc {
		return errors.New("a JSON object is neither an MCP listing nor a JSON-RPC message")
	}
	return nil
}

// server reads identity fields from an initialize or server/discover result.
func (v *inspection) server(object map[string]json.RawMessage) bool {
	known := false
	var info struct{ Name, Version string }
	if raw, ok := object["serverInfo"]; ok && json.Unmarshal(raw, &info) == nil {
		v.r.ServerName, v.r.ServerVersion, known = info.Name, info.Version, true
	}
	for key, dst := range map[string]*string{"instructions": &v.r.Instructions, "protocolVersion": &v.r.ProtocolVersion} {
		if raw, ok := object[key]; ok && json.Unmarshal(raw, dst) == nil {
			known = true
		}
	}
	if raw, ok := object["capabilities"]; ok && boundedMetadataTree(raw) == nil && json.Unmarshal(raw, &v.r.Capabilities) == nil {
		known = true
	}
	return known
}
