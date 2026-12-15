package scanner

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
)

func parseMetadata(body []byte, cfg config.Config, r *model.Result) (bool, error) {
	var data map[string]any
	if json.Unmarshal(body, &data) != nil || data == nil {
		return false, errors.New("metadata must be an object")
	}
	if _, ok := data["openapi"]; ok {
		return true, parseOpenAPI(data, cfg, r)
	}
	if _, ok := data["swagger"]; ok {
		return true, parseOpenAPI(data, cfg, r)
	}
	if _, ok := data["skills"]; ok {
		return true, parseA2A(data, cfg, r)
	}
	return false, errors.New("metadata does not identify A2A or OpenAPI")
}
func textField(m map[string]any, key string) string { s, _ := m[key].(string); return s }
func parseA2A(data map[string]any, cfg config.Config, r *model.Result) error {
	name, version := textField(data, "name"), textField(data, "version")
	skills, ok := data["skills"].([]any)
	if name == "" || version == "" || !ok {
		return errors.New("A2A card requires name, version, and a skills array")
	}
	// Validate every retained skill before treating a generic document as A2A.
	for _, raw := range skills {
		skill, ok := raw.(map[string]any)
		if !ok || textField(skill, "id") == "" || textField(skill, "name") == "" {
			return errors.New("A2A skill requires string id and name")
		}
	}
	r.Protocol = "a2a"
	r.ProtocolVersion = textField(data, "protocolVersion")
	r.ServerName = name
	r.ServerVersion = version
	r.Confirmed = true
	r.Inventory.Skills = []map[string]any{}
	declared := false
	for _, key := range []string{"security", "securityRequirements"} {
		if v, exists := data[key]; exists {
			requirements, ok := v.([]any)
			if !ok {
				return errors.New("A2A security requirements must be an array")
			}
			declared = declared || len(requirements) > 0
		}
	}
	r.Metadata["a2a_security_declared"] = declared
	if cfg.Mode == "discover" {
		return nil
	}
	for _, raw := range skills {
		if len(r.Inventory.Skills) >= cfg.MaxItems {
			return errors.New("A2A skill inventory item limit reached")
		}
		r.Inventory.Skills = append(r.Inventory.Skills, raw.(map[string]any))
	}
	return nil
}
func parseOpenAPI(data map[string]any, cfg config.Config, r *model.Result) error {
	version := textField(data, "openapi")
	if !strings.HasPrefix(version, "3.") {
		version = textField(data, "swagger")
		if version != "2.0" {
			return errors.New("unsupported OpenAPI descriptor version")
		}
	}
	info, ok := data["info"].(map[string]any)
	if !ok || textField(info, "title") == "" || textField(info, "version") == "" {
		return errors.New("OpenAPI info requires title and version")
	}
	paths, ok := data["paths"].(map[string]any)
	if !ok {
		return errors.New("OpenAPI paths must be an object")
	}
	r.Protocol = "openapi"
	r.ProtocolVersion = version
	r.ServerName = textField(info, "title")
	r.ServerVersion = textField(info, "version")
	r.Confirmed = true
	r.Inventory.Operations = []string{}
	inherited, err := securityRequired(data)
	if err != nil {
		return err
	}
	public := 0
	r.Metadata["openapi_unauthenticated_operations"] = 0
	names := make([]string, 0, len(paths))
	for name := range paths {
		names = append(names, name)
	}
	sort.Strings(names)
	unresolved := false
	for _, path := range names {
		if strings.HasPrefix(path, "x-") {
			continue
		}
		if !strings.HasPrefix(path, "/") {
			return errors.New("OpenAPI path must begin with a slash")
		}
		descriptor, ok := paths[path].(map[string]any)
		if !ok {
			return errors.New("OpenAPI path descriptor must be an object")
		}
		if _, exists := descriptor["$ref"]; exists {
			unresolved = true
		}
		for _, method := range []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"} {
			value, exists := descriptor[method]
			if !exists {
				continue
			}
			op, ok := value.(map[string]any)
			if !ok {
				return errors.New("OpenAPI operation descriptor must be an object")
			}
			required := inherited
			if _, exists := op["security"]; exists {
				required, err = securityRequired(op)
				if err != nil {
					return err
				}
			}
			if cfg.Mode == "discover" {
				continue
			}
			if len(r.Inventory.Operations) >= cfg.MaxItems {
				return errors.New("OpenAPI operation inventory item limit reached")
			}
			r.Inventory.Operations = append(r.Inventory.Operations, strings.ToUpper(method)+" "+path)
			if !required {
				public++
				r.Metadata["openapi_unauthenticated_operations"] = public
			}
		}
	}
	if unresolved {
		check(r, "openapi/references", "skipped", "Referenced path descriptors were not fetched or resolved.")
		return errors.New("referenced OpenAPI paths were not enumerated")
	}
	return nil
}

// Each security-array item is an OR alternative. An empty object or an empty
// array permits unauthenticated requests; an absent operation field inherits.
func securityRequired(data map[string]any) (bool, error) {
	raw, exists := data["security"]
	if !exists {
		return false, nil
	}
	alternatives, ok := raw.([]any)
	if !ok {
		return false, errors.New("OpenAPI security must be an array")
	}
	if len(alternatives) == 0 {
		return false, nil
	}
	required := true
	for _, raw := range alternatives {
		schemes, ok := raw.(map[string]any)
		if !ok {
			return false, errors.New("OpenAPI security requirement must be an object")
		}
		if len(schemes) == 0 {
			required = false
		}
		for _, rawScopes := range schemes {
			scopes, ok := rawScopes.([]any)
			if !ok {
				return false, errors.New("OpenAPI security scopes must be an array")
			}
			for _, scope := range scopes {
				if _, ok := scope.(string); !ok {
					return false, errors.New("OpenAPI security scope must be a string")
				}
			}
		}
	}
	return required, nil
}
