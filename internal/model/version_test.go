package model

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	info := func(v string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: v}}, true
		}
	}
	none := func() (*debug.BuildInfo, bool) { return nil, false }
	cases := []struct {
		name, linked string
		read         func() (*debug.BuildInfo, bool)
		want         string
	}{
		{"linker flag wins", "v1.2.3", info("v9.9.9"), "1.2.3"},
		{"linker flag without prefix", "1.2.3", none, "1.2.3"},
		{"go install module version", "dev", info("v1.4.0"), "1.4.0"},
		{"local build", "dev", info("(devel)"), "dev"},
		{"empty build info version", "dev", info(""), "dev"},
		{"no build info", "dev", none, "dev"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := resolveVersion(c.linked, c.read); got != c.want {
				t.Fatalf("resolveVersion(%q) = %q, want %q", c.linked, got, c.want)
			}
		})
	}
}
