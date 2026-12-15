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
}
type Diff struct {
	Added    []Change `json:"added"`
	Removed  []Change `json:"removed"`
	Modified []Change `json:"modified"`
}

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

// Compare reports inventory and finding changes only for complete scans. Missing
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
		if !targets[r.Target] {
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
			diff.Added = append(diff.Added, key)
		} else if previous != value {
			diff.Modified = append(diff.Modified, key)
		}
	}
	for key := range old {
		if _, ok := current[key]; !ok {
			diff.Removed = append(diff.Removed, key)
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

func indexInventory(results []model.Result) (map[Change]string, error) {
	index := map[Change]string{}
	for _, r := range results {
		add := func(kind, name string, value any) error {
			key := Change{r.Target, kind, name}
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
		for _, v := range r.Inventory.Tools {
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
