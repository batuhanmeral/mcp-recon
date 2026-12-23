package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/batuhanmeral/mcp-recon/internal/model"
)

const MaxBaselineBytes = 32 << 20

type Change struct {
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	// Fields names the top-level fields that differ in a modified entry.
	Fields []string `json:"fields,omitempty"`
}

type identity struct{ target, kind, name string }

type Diff struct {
	Added    []Change `json:"added"`
	Removed  []Change `json:"removed"`
	Modified []Change `json:"modified"`
}

// Drift reports whether the two scans differ.
func (d Diff) Drift() bool { return len(d.Added)+len(d.Removed)+len(d.Modified) > 0 }

// Load accepts only the versioned JSON report format, with a fixed size limit
// and strict field validation. Comparison separately requires complete scans.
func Load(path string) ([]model.Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxBaselineBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBaselineBytes {
		return nil, errors.New("baseline exceeds size limit")
	}
	var envelope Envelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("invalid baseline: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("baseline must contain exactly one JSON object")
	}
	if envelope.SchemaVersion != SchemaVersion {
		return nil, errors.New("unsupported baseline schema version")
	}
	if envelope.Results == nil {
		return nil, errors.New("baseline results must be an array")
	}
	for _, r := range envelope.Results {
		if r.SchemaVersion != SchemaVersion {
			return nil, errors.New("unsupported result schema version")
		}
		if r.Target == "" {
			return nil, errors.New("baseline target is required")
		}
	}
	return sanitized(envelope.Results), nil
}

// Compare reports server, inventory and finding changes only for complete scans. Missing
// previously scanned targets are errors, because absence is not proof of removal.
func Compare(before, after []model.Result) (Diff, error) {
	diff := Diff{Added: []Change{}, Removed: []Change{}, Modified: []Change{}}
	for _, set := range [][]model.Result{before, after} {
		seen := map[string]bool{}
		for _, r := range set {
			if r.Status != "complete" {
				return diff, errors.New("baseline comparison requires complete scans")
			}
			if r.Target == "" || seen[r.Target] {
				return diff, errors.New("baseline comparison requires unique nonempty targets")
			}
			seen[r.Target] = true
		}
	}
	targets := map[string]bool{}
	for _, r := range after {
		targets[r.Target] = true
	}
	for _, r := range before {
		// A client configuration that no longer exists is a removal: the local
		// audit lists files and cannot confuse an outage with an absence.
		if !targets[r.Target] && r.Protocol != "local-mcp" {
			return diff, errors.New("current scan is missing a baseline target")
		}
	}
	old, err := indexInventory(sanitized(before))
	if err != nil {
		return diff, err
	}
	current, err := indexInventory(sanitized(after))
	if err != nil {
		return diff, err
	}
	for key, value := range current {
		previous, ok := old[key]
		if !ok {
			diff.Added = append(diff.Added, key.change())
		} else if previous != value {
			change := key.change()
			change.Fields = changedFields(previous, value)
			diff.Modified = append(diff.Modified, change)
		}
	}
	for key := range old {
		if _, ok := current[key]; !ok {
			diff.Removed = append(diff.Removed, key.change())
		}
	}
	for _, list := range [][]Change{diff.Added, diff.Removed, diff.Modified} {
		sort.Slice(list, func(i, j int) bool {
			a, b := list[i], list[j]
			if a.Target != b.Target {
				return a.Target < b.Target
			}
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			return a.Name < b.Name
		})
	}
	return diff, nil
}

func (k identity) change() Change { return Change{Target: k.target, Kind: k.kind, Name: k.name} }

// changedFields compares two JSON objects key by key. Other values have no
// fields to name and return nil.
func changedFields(before, after string) []string {
	var a, b map[string]json.RawMessage
	if json.Unmarshal([]byte(before), &a) != nil || json.Unmarshal([]byte(after), &b) != nil {
		return nil
	}
	var fields []string
	for name, value := range a {
		if !bytes.Equal(value, b[name]) {
			fields = append(fields, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			fields = append(fields, name)
		}
	}
	sort.Strings(fields)
	return fields
}

func indexInventory(results []model.Result) (map[identity]string, error) {
	index := map[identity]string{}
	for _, r := range results {
		add := func(kind, name string, value any) error {
			key := identity{r.Target, kind, name}
			if _, ok := index[key]; ok {
				return fmt.Errorf("duplicate %s identity in baseline", kind)
			}
			data, err := json.Marshal(value)
			if err != nil {
				return err
			}
			index[key] = string(data)
			return nil
		}
		// A server can keep its tools and still change what it tells the model.
		for _, v := range []struct{ name, value string }{{"name", r.ServerName}, {"version", r.ServerVersion}, {"protocol_version", r.ProtocolVersion}, {"instructions", r.Instructions}} {
			if v.value != "" {
				if err := add("server", v.name, v.value); err != nil {
					return nil, err
				}
			}
		}
		if len(r.Capabilities) > 0 {
			if err := add("server", "capabilities", r.Capabilities); err != nil {
				return nil, err
			}
		}
		if r.Protocol == "local-mcp" {
			if err := add("local_config", "file", r.Status); err != nil {
				return nil, err
			}
			var servers []map[string]any
			data, err := json.Marshal(r.Metadata["servers"])
			if err != nil || json.Unmarshal(data, &servers) != nil {
				return nil, errors.New("invalid local server inventory in baseline")
			}
			for _, v := range servers {
				name, _ := v["name"].(string)
				if err := add("local_server", name, v); err != nil {
					return nil, err
				}
			}
		}
		for _, v := range r.Inventory.Tools {
			v.CapabilityHints = nil // Derived from fields that are compared already.
			if err := add("tool", v.Name, v); err != nil {
				return nil, err
			}
		}
		for _, v := range r.Inventory.Resources {
			if err := add("resource", v.URI+"|"+v.Name, v); err != nil {
				return nil, err
			}
		}
		for _, v := range r.Inventory.Templates {
			if err := add("resource_template", v.URITemplate+"|"+v.Name, v); err != nil {
				return nil, err
			}
		}
		for _, v := range r.Inventory.Prompts {
			if err := add("prompt", v.Name, v); err != nil {
				return nil, err
			}
		}
		for _, v := range r.Inventory.Skills {
			name, _ := v["name"].(string)
			if name == "" {
				name, _ = v["id"].(string)
			}
			if name == "" {
				return nil, errors.New("skill requires a name or id for comparison")
			}
			if err := add("skill", name, v); err != nil {
				return nil, err
			}
		}
		for _, v := range r.Inventory.Operations {
			if err := add("operation", v, v); err != nil {
				return nil, err
			}
		}
		for _, v := range r.Findings {
			if err := add("finding", v.ID+"|"+v.Subject, v); err != nil {
				return nil, err
			}
		}
	}
	return index, nil
}
