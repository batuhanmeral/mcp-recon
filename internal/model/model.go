// Package model defines the scanner's versioned, transport-independent report contract.
package model

import (
	"runtime/debug"
	"strings"
	"time"
)

// Version is the scanner release version. Release builds set it with
// -ldflags "-X github.com/batuhanmeral/mcp-recon/internal/model.Version=1.2.3";
// Other builds fall back to the embedded module version: the release tag for
// "go install module@vX.Y.Z", or a VCS pseudo-version for local builds with
// Go 1.24+. It stays "dev" only when no build information is available.
var Version = "dev"

func init() { Version = resolveVersion(Version, debug.ReadBuildInfo) }

func resolveVersion(linked string, read func() (*debug.BuildInfo, bool)) string {
	if linked != "dev" {
		return strings.TrimPrefix(linked, "v")
	}
	if info, ok := read(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return linked
}

type Tool struct {
	Name         string         `json:"name"`
	Title        string         `json:"title,omitempty"`
	Description  string         `json:"description,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
	Meta         map[string]any `json:"_meta,omitempty"`
	// CapabilityHints is derived by the analyzer and never read from a server.
	CapabilityHints []string `json:"capability_hints,omitempty"`
}
type Resource struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	URI         string         `json:"uri,omitempty"`
	URITemplate string         `json:"uriTemplate,omitempty"`
	Description string         `json:"description,omitempty"`
	Meta        map[string]any `json:"_meta,omitempty"`
}
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []map[string]any `json:"arguments,omitempty"`
	Meta        map[string]any   `json:"_meta,omitempty"`
}
type Inventory struct {
	Tools      []Tool           `json:"tools"`
	Resources  []Resource       `json:"resources"`
	Templates  []Resource       `json:"resource_templates"`
	Prompts    []Prompt         `json:"prompts"`
	Skills     []map[string]any `json:"skills,omitempty"`
	Operations []string         `json:"operations,omitempty"`
}
type Finding struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Category    string `json:"category"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	Subject     string `json:"subject,omitempty"`
}
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"` // passed, finding, skipped, error
	Detail string `json:"detail,omitempty"`
}

// Risk summarizes findings: Level is the most severe one, never a computed score.
type Risk struct {
	Level  string         `json:"level"`
	Counts map[string]int `json:"counts"`
}
type TLS struct {
	Version   uint16    `json:"version,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Verified  bool      `json:"verified"`
}
type Result struct {
	SchemaVersion   string            `json:"schema_version"`
	Target          string            `json:"target"`
	Endpoint        string            `json:"endpoint,omitempty"`
	Protocol        string            `json:"protocol"`
	ProtocolVersion string            `json:"protocol_version,omitempty"`
	ServerName      string            `json:"server_name,omitempty"`
	ServerVersion   string            `json:"server_version,omitempty"`
	Confirmed       bool              `json:"confirmed"`
	Status          string            `json:"status"` // complete, incomplete
	Authenticated   bool              `json:"authenticated"`
	AuthRequired    bool              `json:"auth_required"`
	Offline         bool              `json:"offline,omitempty"` // read from files, not from a live server
	Instructions    string            `json:"instructions,omitempty"`
	Capabilities    map[string]any    `json:"capabilities,omitempty"`
	Inventory       Inventory         `json:"inventory"`
	Headers         map[string]string `json:"headers,omitempty"`
	Metadata        map[string]any    `json:"metadata,omitempty"`
	TLS             *TLS              `json:"tls,omitempty"`
	Findings        []Finding         `json:"findings"`
	Checks          []Check           `json:"checks"`
	Risk            Risk              `json:"risk"`
	Requests        int               `json:"requests"`
	StartedAt       time.Time         `json:"started_at"`
	DurationMS      int64             `json:"duration_ms"`
	Errors          []string          `json:"errors,omitempty"`
}
