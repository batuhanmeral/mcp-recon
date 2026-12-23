package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
	"github.com/batuhanmeral/mcp-recon/internal/transport"
)

func enumerate(ctx context.Context, client *transport.Client, cfg config.Config, r *model.Result) {
	remaining := cfg.MaxItems
	remainingBytes := cfg.MaxInventoryBytes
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
		err := enumerateList(ctx, client, cfg, r, listing.method, listing.key, &remaining, &remainingBytes)
		if err != nil {
			var rpcErr *transport.RPCError
			if listing.method == "resources/templates/list" && errors.As(err, &rpcErr) && rpcErr.Code == -32601 {
				check(r, listing.method, "skipped", "Optional resource template listing is not implemented.")
			} else {
				failure(r, listing.method, err)
				if errors.Is(err, errInventoryBudget) {
					return
				}
			}
		} else {
			check(r, listing.method, "passed", "Advertised inventory enumerated within configured limits.")
		}
	}
}
func enumerateList(ctx context.Context, client *transport.Client, cfg config.Config, r *model.Result, method, key string, remaining *int, remainingBytes *int64) error {
	cursor := ""
	seen := map[string]bool{}
	var omitted error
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
		if err := appendItems(r, method, raw, remaining, remainingBytes); errors.Is(err, errMetadataTree) {
			omitted = err
		} else if err != nil {
			return err
		}
		next := ""
		if value, exists := response["nextCursor"]; exists {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, &next) != nil {
				return errors.New("pagination cursor must be a string")
			}
		}
		if next == "" {
			return omitted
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

// appendItems retains the entries of one JSON array within the shared item and
// byte budgets. An entry with an omitted field is kept and reading continues, so
// one oversized schema cannot hide the entries after it; the omission is
// returned at the end.
func appendItems(r *model.Result, method string, raw json.RawMessage, remaining *int, remainingBytes *int64) error {
	// Decode one entry at a time: a bounded response may still contain
	// millions of tiny entries that must not all allocate RawMessages.
	items := json.NewDecoder(bytes.NewReader(raw))
	opening, err := items.Token()
	if err != nil || opening != json.Delim('[') {
		return errors.New("inventory collection must be an array")
	}
	var omitted error
	for items.More() {
		if *remaining == 0 {
			return errors.New("global inventory item limit reached")
		}
		var item json.RawMessage
		if err := items.Decode(&item); err != nil {
			return errors.New("invalid inventory entry")
		}
		// Charge raw entry bytes before expanding arbitrary JSON trees. The
		// shared budget includes every collection and previously retained page.
		if int64(len(item)) > *remainingBytes {
			return errInventoryBudget
		}
		*remainingBytes -= int64(len(item))
		*remaining-- // Omission markers are retained inventory entries too.
		if err = appendItem(r, method, item); errors.Is(err, errMetadataTree) {
			omitted = err
		} else if err != nil {
			return err
		}
	}
	return omitted
}

// Limits apply before decoding into map[string]any. Counting tokens avoids
// allocating one Go object per attacker-controlled array element or map entry.
const maxMetadataNodes = 4096
const maxMetadataDepth = 32

var errInventoryBudget = errors.New("global inventory byte budget exceeded")
var errMetadataTree = errors.New("inventory metadata tree exceeds 4096 nodes or depth 32; field omitted")

func boundedMetadataTree(raw json.RawMessage) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	depth, nodes := 0, 0
	for {
		token, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if delim, ok := token.(json.Delim); ok {
			if delim == '}' || delim == ']' {
				depth--
				continue
			}
			depth++
		}
		nodes++
		if depth > maxMetadataDepth || nodes > maxMetadataNodes {
			return errMetadataTree
		}
	}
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
	var limited bool
	// Only complex fields retained by the model need expansion checks. Unknown
	// extensions remain raw and are discarded, as before.
	fields := []string{"_meta"}
	if method == "tools/list" {
		fields = append(fields, "inputSchema", "outputSchema", "annotations")
	}
	if method == "prompts/list" {
		fields = append(fields, "arguments")
	}
	seenFields := map[string]bool{}
	for field, value := range object {
		if strings.EqualFold(field, "capability_hints") {
			delete(object, field) // Derived by the analyzer; a server cannot supply it.
			continue
		}
		for _, retained := range fields {
			// encoding/json matches struct fields case-insensitively too.
			if !strings.EqualFold(field, retained) {
				continue
			}
			if seenFields[retained] {
				return errors.New("ambiguous inventory metadata field aliases")
			}
			seenFields[retained] = true
			if err := boundedMetadataTree(value); err != nil {
				if !errors.Is(err, errMetadataTree) {
					return errors.New("invalid inventory metadata tree")
				}
				limited = true
				marker := `{"x-mcp-recon-omitted":"metadata tree limit exceeded"}`
				if retained == "arguments" {
					marker = `[{"name":"[omitted]","x-mcp-recon-omitted":"metadata tree limit exceeded"}]`
				}
				object[field] = json.RawMessage(marker)
			}
		}
	}
	// Decode only the checked values, never the original bytes: earlier duplicate
	// fields in the original JSON could otherwise expand before being overwritten.
	var err error
	raw, err = json.Marshal(object)
	if err != nil {
		return errors.New("invalid inventory metadata")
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
	if limited {
		recorded := false
		for _, c := range r.Checks {
			recorded = recorded || c.ID == "inventory-metadata-limit"
		}
		if !recorded {
			failure(r, "inventory-metadata-limit", errMetadataTree)
		}
		return errMetadataTree
	}
	return nil
}
