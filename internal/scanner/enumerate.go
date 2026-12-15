package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
	"github.com/batuhanmeral/mcp-recon/internal/transport"
)

func enumerate(ctx context.Context, client *transport.Client, cfg config.Config, r *model.Result) {
	remaining := cfg.MaxItems
	for _, listing := range []struct{ cap, method, key string }{{"tools", "tools/list", "tools"}, {"resources", "resources/list", "resources"}, {"resources", "resources/templates/list", "resourceTemplates"}, {"prompts", "prompts/list", "prompts"}} {
		capability, advertised := r.Capabilities[listing.cap]
		if !advertised {
			check(r, listing.method, "skipped", "Capability was not advertised.")
			continue
		}
		if _, ok := capability.(map[string]any); !ok {
			failure(r, listing.method, errors.New("advertised capability must be an object"))
			continue
		}
		if remaining == 0 {
			failure(r, listing.method, errors.New("global inventory item limit reached before enumeration"))
			continue
		}
		err := enumerateList(ctx, client, cfg, r, listing.method, listing.key, &remaining)
		if err != nil {
			var rpcErr *transport.RPCError
			if listing.method == "resources/templates/list" && errors.As(err, &rpcErr) && rpcErr.Code == -32601 {
				check(r, listing.method, "skipped", "Optional resource template listing is not implemented.")
			} else {
				failure(r, listing.method, err)
			}
		} else {
			check(r, listing.method, "passed", "Advertised inventory enumerated within configured limits.")
		}
	}
}
func enumerateList(ctx context.Context, client *transport.Client, cfg config.Config, r *model.Result, method, key string, remaining *int) error {
	cursor := ""
	seen := map[string]bool{}
	for page := 0; page < cfg.MaxPages; page++ {
		body, err := client.List(ctx, method, cursor)
		observation(r, client.Last)
		if err != nil {
			return err
		}
		var response map[string]json.RawMessage
		if json.Unmarshal(body, &response) != nil {
			return errors.New("invalid inventory response")
		}
		raw, exists := response[key]
		if !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return errors.New("inventory collection is missing or null")
		}
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return errors.New("inventory collection must be an array")
		}
		for _, item := range items {
			if *remaining == 0 {
				return errors.New("global inventory item limit reached")
			}
			if err = appendItem(r, method, item); err != nil {
				return err
			}
			*remaining--
		}
		next := ""
		if value, exists := response["nextCursor"]; exists {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, &next) != nil {
				return errors.New("pagination cursor must be a string")
			}
		}
		if next == "" {
			return nil
		}
		if len(next) > 4096 {
			return errors.New("pagination cursor exceeds limit")
		}
		if seen[next] {
			return errors.New("repeated pagination cursor")
		}
		seen[next] = true
		cursor = next
		if *remaining == 0 {
			return errors.New("global inventory item limit reached with more pages available")
		}
	}
	return errors.New("pagination page limit reached with more pages available")
}
func appendItem(r *model.Result, method string, raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return errors.New("inventory entry must be an object")
	}
	var name string
	if json.Unmarshal(object["name"], &name) != nil || name == "" {
		return errors.New("inventory entry requires a nonempty string name")
	}
	// json.Unmarshal rejects mismatched scalar, object and array types. Explicit
	// null optional values are rejected as well rather than silently becoming zeroes.
	for _, key := range []string{"description", "inputSchema", "annotations", "uri", "uriTemplate", "arguments"} {
		if v, ok := object[key]; ok && bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errors.New("inventory entry contains a null metadata field")
		}
	}
	switch method {
	case "tools/list":
		var v model.Tool
		if json.Unmarshal(raw, &v) != nil {
			return errors.New("invalid tool metadata field types")
		}
		r.Inventory.Tools = append(r.Inventory.Tools, v)
	case "resources/list", "resources/templates/list":
		var v model.Resource
		if json.Unmarshal(raw, &v) != nil {
			return errors.New("invalid resource metadata field types")
		}
		if method == "resources/list" {
			if v.URI == "" {
				return errors.New("resource metadata requires a URI")
			}
			r.Inventory.Resources = append(r.Inventory.Resources, v)
		} else {
			if v.URITemplate == "" {
				return errors.New("resource template metadata requires a URI template")
			}
			r.Inventory.Templates = append(r.Inventory.Templates, v)
		}
	case "prompts/list":
		var v model.Prompt
		if json.Unmarshal(raw, &v) != nil {
			return errors.New("invalid prompt metadata field types")
		}
		for _, arg := range v.Arguments {
			if n, ok := arg["name"].(string); !ok || n == "" {
				return errors.New("prompt argument requires a name")
			}
			if req, exists := arg["required"]; exists {
				if _, ok := req.(bool); !ok {
					return errors.New("prompt argument required flag must be boolean")
				}
			}
		}
		r.Inventory.Prompts = append(r.Inventory.Prompts, v)
	}
	return nil
}
