// Package scanner coordinates bounded, explicitly authorized metadata collection.
package scanner

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/batuhanmeral/mcp-recon/internal/audit"
	"github.com/batuhanmeral/mcp-recon/internal/config"
	"github.com/batuhanmeral/mcp-recon/internal/model"
	"github.com/batuhanmeral/mcp-recon/internal/transport"
)

// Run validates scope and credential configuration before any network access.
// Results preserve normalized target order; a single limiter covers all workers.
func Run(ctx context.Context, cfg config.Config) ([]model.Result, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	token, err := cfg.Token()
	if err != nil {
		return nil, err
	}
	results := make([]model.Result, len(cfg.Targets))
	limiter := transport.NewLimiter(time.Duration(cfg.IntervalMS) * time.Millisecond)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for n := 0; n < cfg.Concurrency; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = scanTarget(ctx, cfg, cfg.Targets[i], token, limiter)
			}
		}()
	}
	for i := range cfg.Targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results, nil
}
func newResult(target string) model.Result {
	return model.Result{SchemaVersion: "1.0", Target: target, Protocol: "unknown", Status: "incomplete", StartedAt: time.Now().UTC(), Metadata: map[string]any{}, Headers: map[string]string{}, Inventory: model.Inventory{Tools: []model.Tool{}, Resources: []model.Resource{}, Templates: []model.Resource{}, Prompts: []model.Prompt{}}, Findings: []model.Finding{}, Checks: []model.Check{}, Errors: []string{}, Risk: model.Risk{Level: "not-assessed", Counts: map[string]int{}}}
}
func scanTarget(ctx context.Context, cfg config.Config, target, token string, limiter *transport.Limiter) (r model.Result) {
	r = newResult(target)
	defer func() {
		r.DurationMS = time.Since(r.StartedAt).Milliseconds()
		if cfg.Mode == "scan" {
			audit.Analyze(&r)
		}
	}()
	u, _ := url.Parse(target)
	paths := []string{}
	if u.Path == "" || u.Path == "/" {
		paths = cfg.Paths
	}
	client, err := transport.New(transport.Options{Target: target, Authorized: cfg.Authorized, Paths: paths, Token: token, MaxRequests: cfg.MaxRequests, MaxBodyBytes: cfg.MaxBodyBytes, Timeout: time.Duration(cfg.TimeoutSeconds) * time.Second, Interval: time.Duration(cfg.IntervalMS) * time.Millisecond, Limiter: limiter})
	if err != nil {
		failure(&r, "discovery", err)
		return
	}
	defer client.Close()
	defer func() {
		if cfg.Mode == "scan" && client.UnauthorizedEndpoint != "" {
			inspectOAuth(ctx, client, &r)
		}
		r.Requests = client.Requests()
	}()
	candidates := []string{target}
	seen := map[string]bool{canonicalEndpoint(target): true}
	for _, p := range paths {
		candidate := *u
		candidate.Path = p
		candidate.RawPath = ""
		s := candidate.String()
		if !seen[canonicalEndpoint(s)] {
			candidates = append(candidates, s)
			seen[canonicalEndpoint(s)] = true
		}
	}
	var lastErr error
	var discoveryErrors []string
	seenErrors := map[string]bool{}
	recordError := func(endpoint, stage string, err error) error {
		u, _ := url.Parse(endpoint)
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		message := path + " " + stage + ": " + strings.Join(strings.Fields(err.Error()), " ")
		if !seenErrors[message] {
			discoveryErrors = append(discoveryErrors, message)
			seenErrors[message] = true
		}
		return errors.New(strings.Join(discoveryErrors, "; "))
	}
	for _, endpoint := range candidates {
		if ctx.Err() != nil {
			lastErr = recordError(endpoint, "discovery", ctx.Err())
			break
		}
		r.Endpoint = canonicalEndpoint(endpoint)
		candidateURL, _ := url.Parse(endpoint)
		_, asMetadata := metadataIssuer(endpoint)
		publicMetadata := asMetadata || transport.OAuthMetadataPath(candidateURL.EscapedPath())
		if !publicMetadata && !strings.HasSuffix(strings.ToLower(candidateURL.Path), ".json") {
			init, err := client.Negotiate(ctx, endpoint)
			observation(&r, client.Last)
			if err == nil {
				r.Confirmed = true
				r.Protocol = "mcp"
				r.Status = "complete"
				r.Authenticated = token != ""
				r.ServerName = init.Name
				r.ServerVersion = init.Version
				r.ProtocolVersion = init.ProtocolVersion
				r.Instructions = init.Instructions
				r.Capabilities = init.Capabilities
				if init.SessionLength > 0 {
					r.Metadata["session_id_length"] = init.SessionLength
				}
				if init.Stateless {
					check(&r, "server/discover", "passed", "Stateless MCP discovery response validated.")
				} else {
					check(&r, "initialize", "passed", "MCP initialization response validated.")
					if err = client.Initialized(ctx); err != nil {
						observation(&r, client.Last)
						failure(&r, "notifications/initialized", err)
						return
					}
					check(&r, "notifications/initialized", "passed", "Initialization notification accepted.")
				}
				if cfg.Mode == "discover" {
					return
				}
				enumerate(ctx, client, cfg, &r)
				cors, err := client.CORS(ctx)
				observation(&r, cors)
				if err != nil {
					var he *transport.HTTPError
					if errors.As(err, &he) && (he.Status == 403 || he.Status == 405) {
						check(&r, "cors", "skipped", "Server declined the OPTIONS observation.")
					} else {
						failure(&r, "cors", err)
					}
				} else {
					check(&r, "cors", "passed", "Response headers observed with an untrusted Origin; no browser exploit tested.")
				}
				return
			}
			lastErr = recordError(endpoint, "server/discover", err)
			var rpcErr *transport.RPCError
			var httpErr *transport.HTTPError
			if errors.As(err, &rpcErr) && (rpcErr.Code == -32020 || rpcErr.Code == -32021 || rpcErr.Code == -32022 || (errors.As(err, &httpErr) && httpErr.Status == 404)) {
				failure(&r, "server/discover", lastErr)
				return
			}
			if authenticationError(&r, err) || errors.Is(err, transport.ErrAddressPolicy) {
				failure(&r, "discovery", lastErr)
				return
			}
		}
		var obs transport.Observation
		var err error
		if publicMetadata {
			obs, err = client.OAuthMetadata(ctx, endpoint)
		} else {
			obs, err = client.Metadata(ctx, endpoint)
		}
		observation(&r, obs)
		if err != nil {
			if _, isAS := metadataIssuer(endpoint); isAS && cfg.Mode == "scan" {
				if oauthInvalidJSON(err) {
					oauthIssue(&r, "OAUTH-AS-METADATA-INVALID")
				}
				check(&r, "oauth/as-metadata", "error", err.Error())
			}
			lastErr = recordError(endpoint, "GET", err)
			if authenticationError(&r, err) || errors.Is(err, transport.ErrAddressPolicy) {
				failure(&r, "discovery", lastErr)
				return
			}
			continue
		}
		recognized, err := parseMetadata(obs.Body, cfg, &r)
		if recognized {
			r.Authenticated = token != ""
			if err != nil {
				failure(&r, "metadata", recordError(endpoint, "GET", err))
			} else {
				r.Status = "complete"
				check(&r, "metadata", "passed", "Protocol descriptor validated without following referenced URLs.")
			}
			return
		}
		if err != nil {
			lastErr = recordError(endpoint, "GET", err)
		} else {
			lastErr = recordError(endpoint, "GET", errors.New("response does not identify a supported protocol"))
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no supported endpoint discovered")
	}
	failure(&r, "discovery", lastErr)
	return
}
func canonicalEndpoint(s string) string {
	u, _ := url.Parse(s)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}
func observation(r *model.Result, o transport.Observation) {
	if o.Status > 0 {
		r.Metadata["http_status"] = o.Status
	}
	for k, v := range o.Headers {
		r.Headers[k] = v
	}
	if o.TLS != nil {
		r.TLS = o.TLS
	}
}
func authenticationError(r *model.Result, err error) bool {
	var he *transport.HTTPError
	if errors.As(err, &he) && (he.Status == 401 || he.Status == 403) {
		r.AuthRequired = true
		return true
	}
	return false
}
func check(r *model.Result, id, status, detail string) {
	r.Checks = append(r.Checks, model.Check{ID: id, Status: status, Detail: detail})
}
func failure(r *model.Result, id string, err error) {
	r.Status = "incomplete"
	r.Errors = append(r.Errors, id+": "+err.Error())
	check(r, id, "error", err.Error())
	authenticationError(r, err)
}
