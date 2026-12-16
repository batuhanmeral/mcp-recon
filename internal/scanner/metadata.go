package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
	"github.com/batuhanmeral/mcp-recon/internal/transport"
)

func parseMetadata(body []byte, cfg config.Config, r *model.Result) (bool, error) {
	if issuer, ok := metadataIssuer(r.Endpoint); ok {
		r.Protocol = "oauth"
		data, err := oauthDocument(body)
		if err != nil {
			if cfg.Mode == "scan" {
				oauthIssue(r, "OAUTH-AS-METADATA-INVALID")
				check(r, "oauth/as-metadata", "error", err.Error())
			}
			return true, err
		}
		r.Confirmed = true
		if cfg.Mode == "scan" {
			validateAS(data, issuer, r)
		}
		return true, nil
	}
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

const outsideOAuthOrigin = "outside authorized origin; scan it as a separate authorized target"

func oauthOrigin(u *url.URL) string { return u.Scheme + "://" + u.Host }
func sameOAuthOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if u.Port() != "" {
			return u.Port()
		}
		if u.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return a.Scheme == b.Scheme && strings.IndexFunc(a.Hostname()+b.Hostname(), func(r rune) bool { return r > 127 }) < 0 && strings.ToLower(a.Hostname()) == strings.ToLower(b.Hostname()) && port(a) == port(b)
}
func oauthURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.IndexFunc(u.Hostname(), func(r rune) bool { return r > 127 }) >= 0 || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("invalid OAuth metadata URL")
	}
	return u, nil
}

// RFC 8414 section 3 and OIDC Discovery section 4 use different path
// transformations. Reverse only registered, explicitly targeted AS paths.
func metadataIssuer(endpoint string) (string, bool) {
	u, err := oauthURL(endpoint)
	if err != nil {
		return "", false
	}
	p := u.EscapedPath()
	for _, prefix := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return oauthOrigin(u) + strings.TrimPrefix(p, prefix), true
		}
	}
	suffix := "/.well-known/openid-configuration"
	if strings.HasSuffix(p, suffix) {
		return oauthOrigin(u) + strings.TrimSuffix(p, suffix), true
	}
	return "", false
}

// Parse comma-separated auth parameters without treating text inside a quoted
// realm as a parameter. Backslash escapes follow the HTTP quoted-string grammar.
func resourceMetadataChallenge(header string) (string, bool) {
	var parts []string
	start := 0
	quoted, escaped := false, false
	for i, ch := range header {
		if escaped {
			escaped = false
			continue
		}
		if quoted && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			quoted = !quoted
		}
		if ch == ',' && !quoted {
			parts = append(parts, header[start:i])
			start = i + 1
		}
	}
	parts = append(parts, header[start:])
	challenge := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if i := strings.IndexAny(part, " \t"); i >= 0 && !strings.Contains(part[:i], "=") && !strings.HasPrefix(strings.TrimSpace(part[i:]), "=") {
			challenge = true
			part = strings.TrimSpace(part[i:])
		}
		key, value, ok := strings.Cut(part, "=")
		if !challenge || !ok || !strings.EqualFold(strings.TrimSpace(key), "resource_metadata") {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") {
			if len(value) < 2 || !strings.HasSuffix(value, "\"") {
				return "", true
			}
			value = value[1 : len(value)-1]
			var out strings.Builder
			for i := 0; i < len(value); i++ {
				if value[i] == '\\' {
					i++
					if i == len(value) {
						return "", true
					}
				}
				out.WriteByte(value[i])
			}
			value = out.String()
		}
		return value, true
	}
	return "", false
}

func oauthDocument(body []byte) (map[string]any, error) {
	var data map[string]any
	if json.Unmarshal(body, &data) != nil || data == nil {
		return nil, fmt.Errorf("%w: OAuth metadata must be an object", transport.ErrInvalidMetadataJSON)
	}
	return data, nil
}
func oauthFetch(ctx context.Context, c *transport.Client, endpoint, issuer string) (map[string]any, error) {
	var obs transport.Observation
	var err error
	if issuer == "" {
		obs, err = c.OAuthMetadata(ctx, endpoint)
	} else {
		obs, err = c.OAuthIssuerMetadata(ctx, endpoint, issuer)
	}
	if err != nil {
		return nil, err
	}
	if obs.Status != 200 {
		return nil, errors.New("OAuth metadata requires HTTP 200")
	}
	return oauthDocument(obs.Body)
}
func oauthMissing(err error) bool {
	var he *transport.HTTPError
	return errors.Is(err, transport.ErrMetadataNotJSON) || (errors.As(err, &he) && (he.Status == 404 || he.Status == 410))
}
func oauthInvalidJSON(err error) bool { return errors.Is(err, transport.ErrInvalidMetadataJSON) }

// This optional audit preserves the MCP collection status: metadata errors have
// their own coverage checks and cannot invalidate an already collected inventory.
// MCP 2025-11-25 discovery order also preserves the oldest revision's RFC 8414
// preference; the scanner deliberately inspects only the first advertised AS.
func inspectOAuth(ctx context.Context, c *transport.Client, r *model.Result) {
	endpoint, _ := url.Parse(c.UnauthorizedEndpoint)
	origin := oauthOrigin(endpoint)
	advertised, present := resourceMetadataChallenge(c.UnauthorizedChallenge)
	candidates := []string{}
	if present {
		if v, e := url.Parse(advertised); e == nil && (v.RawQuery != "" || v.ForceQuery) {
			check(r, "oauth/prm", "skipped", "OAuth metadata URLs with query strings are outside the authorized scanner scope.")
			return
		}
		u, err := oauthURL(advertised)
		if err != nil {
			check(r, "oauth/prm", "error", err.Error())
			return
		}
		if !sameOAuthOrigin(endpoint, u) {
			check(r, "oauth/prm", "skipped", outsideOAuthOrigin)
			return
		}
		candidates = append(candidates, advertised)
	} else {
		path := endpoint.EscapedPath()
		if path == "/" {
			path = ""
		}
		if path != "" {
			candidates = append(candidates, origin+"/.well-known/oauth-protected-resource"+path)
		}
		candidates = append(candidates, origin+"/.well-known/oauth-protected-resource")
	}

	invalid := false
	for i, candidate := range candidates {
		attempt := "oauth/prm/" + strconv.Itoa(i+1)
		data, err := oauthFetch(ctx, c, candidate, "")
		if err != nil {
			check(r, attempt, "error", err.Error())
			if oauthMissing(err) {
				continue
			}
			if oauthInvalidJSON(err) {
				invalid = true
				continue
			}
			check(r, "oauth/prm", "error", err.Error())
			return
		}
		expected := c.UnauthorizedEndpoint
		if !present {
			expected = origin + strings.TrimPrefix(strings.TrimPrefix(candidate, origin), "/.well-known/oauth-protected-resource")
		}
		servers, ok := data["authorization_servers"].([]any)
		first := ""
		if len(servers) > 0 {
			first, _ = servers[0].(string)
		}
		if !oauthResourceEqual(textField(data, "resource"), expected) || !ok || first == "" {
			invalid = true
			check(r, attempt, "error", "Metadata advertises a missing or mismatched resource, or no authorization server.")
			continue
		}
		issuer, err := oauthURL(first)
		if err != nil {
			invalid = true
			check(r, attempt, "error", err.Error())
			continue
		}
		check(r, "oauth/prm", "passed", "Protected resource metadata validated.")
		if !sameOAuthOrigin(endpoint, issuer) {
			check(r, "oauth/as-metadata", "skipped", outsideOAuthOrigin)
			return
		}
		discoverAS(ctx, c, first, issuer, r)
		return
	}
	if invalid {
		oauthIssue(r, "OAUTH-PRM-INVALID")
		check(r, "oauth/prm", "error", "No valid protected resource metadata document remained.")
	} else {
		oauthIssue(r, "OAUTH-PRM-MISSING")
		check(r, "oauth/prm", "passed", "No protected resource metadata was found at the authorized discovery locations.")
	}
}

func discoverAS(ctx context.Context, c *transport.Client, expected string, issuer *url.URL, r *model.Result) {
	origin := oauthOrigin(issuer)
	path := strings.TrimSuffix(issuer.EscapedPath(), "/")
	candidates := []string{origin + "/.well-known/oauth-authorization-server" + path, origin + "/.well-known/openid-configuration" + path}
	if path != "" {
		candidates = append(candidates, origin+path+"/.well-known/openid-configuration")
	}
	last := "Authorization server metadata was not found."
	invalid := false
	for i, candidate := range candidates {
		data, err := oauthFetch(ctx, c, candidate, expected)
		if err == nil {
			if validAS(data, expected, r.Target) {
				validateAS(data, expected, r)
				return
			}
			invalid = true
			err = errors.New("Metadata advertises a missing or mismatched issuer, or endpoints without HTTPS (except loopback).")
		} else if oauthInvalidJSON(err) {
			invalid = true
		}
		last = err.Error()
		check(r, "oauth/as-metadata/"+strconv.Itoa(i+1), "error", last)
		if errors.Is(err, transport.ErrAddressPolicy) || strings.Contains(last, "budget") || ctx.Err() != nil {
			// Remaining candidates were not assessed; do not turn a partial audit
			// into a claim that no valid discovery document exists.
			invalid = false
			break
		}
	}
	if invalid {
		oauthIssue(r, "OAUTH-AS-METADATA-INVALID")
	}
	check(r, "oauth/as-metadata", "error", last)
}
func secureOAuthEndpoint(raw string, allowHTTP bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.IndexFunc(u.Hostname(), func(r rune) bool { return r > 127 }) >= 0 || u.User != nil || u.Fragment != "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return allowHTTP && u.Scheme == "http" && (strings.ToLower(u.Hostname()) == "localhost" || (ip != nil && ip.IsLoopback()))
}
func validAS(data map[string]any, expected, target string) bool {
	if target == "" {
		target = expected
	}
	u, err := oauthURL(target)
	allowHTTP := false
	if err == nil {
		ip := net.ParseIP(u.Hostname())
		allowHTTP = strings.ToLower(u.Hostname()) == "localhost" || (ip != nil && ip.IsLoopback())
	}
	issuer, err := oauthURL(textField(data, "issuer"))
	return err == nil && issuer != nil && secureOAuthEndpoint(expected, allowHTTP) && textField(data, "issuer") == expected && secureOAuthEndpoint(textField(data, "authorization_endpoint"), allowHTTP) && secureOAuthEndpoint(textField(data, "token_endpoint"), allowHTTP)
}
func validateAS(data map[string]any, expected string, r *model.Result) bool {
	if !validAS(data, expected, r.Target) {
		oauthIssue(r, "OAUTH-AS-METADATA-INVALID")
		check(r, "oauth/as-metadata", "error", "Metadata advertises a missing or mismatched issuer, or endpoints without HTTPS (except loopback).")
		return false
	}
	check(r, "oauth/as-metadata", "passed", "Authorization server metadata issuer and endpoint URLs validated.")
	methods, ok := data["code_challenge_methods_supported"].([]any)
	s256 := false
	for _, method := range methods {
		if method == "S256" {
			s256 = true
		}
	}
	if !ok || !s256 {
		oauthIssue(r, "OAUTH-PKCE-S256-MISSING")
		check(r, "oauth/pkce", "passed", "Metadata does not advertise the PKCE S256 method.")
	} else {
		check(r, "oauth/pkce", "passed", "Metadata advertises the PKCE S256 method.")
	}
	return true
}

// OAuth rule observations are checks, not extra fields in report metadata.
func oauthIssue(r *model.Result, id string) {
	check(r, "oauth/"+strings.ToLower(strings.TrimPrefix(id, "OAUTH-")), "passed", "Metadata audit identified "+id+".")
}

// Compatibility is deliberately limited to an empty root path versus slash
// and an explicit default port. Preserve every other byte of the identifiers.
func oauthResourceEqual(a, b string) bool {
	normalize := func(raw string) (string, bool) {
		u, err := oauthURL(raw)
		if err != nil {
			return "", false
		}
		start := strings.Index(raw, "://") + 3
		if start < 3 {
			return "", false
		}
		end := len(raw)
		if i := strings.IndexAny(raw[start:], "/?#"); i >= 0 {
			end = start + i
		}
		authority := raw[start:end]
		if (u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") {
			authority = strings.TrimSuffix(authority, ":"+u.Port())
		}
		path := raw[end:]
		if path == "/" {
			path = ""
		}
		return raw[:start] + authority + path, true
	}
	aa, okA := normalize(a)
	bb, okB := normalize(b)
	return okA && okB && aa == bb
}
