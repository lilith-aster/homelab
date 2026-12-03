package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Config is the gateway's JSON configuration file.
type Config struct {
	// Listen is the gateway's HTTP address.
	Listen string `json:"listen"`
	// PublicURL is the origin users reach the environment at, e.g.
	// https://t3.internal.example. Pairing links and client.json use it, and
	// state-changing requests must come from it.
	PublicURL string `json:"public_url"`
	// T3URL is where the t3 server listens inside the pod.
	T3URL string `json:"t3_url"`
	// T3Home is the t3 data directory (T3CODE_HOME) that `t3 pair` mints in.
	T3Home string `json:"t3_home"`
	// T3Binary is the t3 executable; defaults to "t3".
	T3Binary string `json:"t3_binary"`
	// Identity says where the OIDC ID token is and how to verify it.
	Identity IdentityConfig `json:"identity"`
	// LogoutPath is the front proxy's OIDC logout path, linked from the UI.
	LogoutPath string `json:"logout_path"`
	// Relay configures management of the mcpfwd relay's config file.
	Relay RelayConfig `json:"relay"`
	// Policies map identities to what they may do; the first match wins and
	// an identity without a match is refused.
	Policies []Policy `json:"policies"`
}

// IdentityConfig: the front proxy runs the OIDC login and stores the ID
// token in Cookie; the gateway verifies it (ES256) against JWKSURL.
type IdentityConfig struct {
	Cookie      string `json:"cookie"`
	Issuer      string `json:"issuer"`
	Audience    string `json:"audience"`
	JWKSURL     string `json:"jwks_url"`
	UserClaim   string `json:"user_claim"`
	GroupsClaim string `json:"groups_claim"`
}

type RelayConfig struct {
	// ConfigPath is the relay config file the gateway owns. The relay watches
	// it, so users added or rotated here take effect without a restart.
	ConfigPath string `json:"config_path"`
	// SeedPath, when ConfigPath does not exist yet, is copied to create it.
	SeedPath string `json:"seed_path"`
	// Socket is the relay's local unix socket, used for connection status.
	Socket string `json:"socket"`
	// Defaults fill a newly created relay config when there is no seed.
	Listen    string `json:"listen"`
	LocalMode string `json:"local_mode"`
}

type Policy struct {
	Name string `json:"name"`
	// Users and Groups match the identity; either list matching is enough.
	// Group names match with or without a trailing "@domain".
	Users  []string `json:"users"`
	Groups []string `json:"groups"`
	// Browser is the pairing used to sign this browser in to t3.
	Browser PairPolicy `json:"browser"`
	// Device is the pairing link shown for the T3 Code app on other devices.
	Device PairPolicy `json:"device"`
	// MCPFwd enables self-service mcpfwd tokens; nil disables it.
	MCPFwd *MCPFwdPolicy `json:"mcpfwd"`
}

type PairPolicy struct {
	// TTL of the pairing token, e.g. "2m". Empty means t3's default.
	TTL string `json:"ttl"`
	// Scopes granted; empty means t3's default set.
	Scopes []string `json:"scopes"`
	// Disabled turns this kind of pairing off for the policy.
	Disabled bool `json:"disabled"`
}

type MCPFwdPolicy struct {
	// RelayUser is the relay user name; "{user}" is replaced with the
	// identity's user name.
	RelayUser string `json:"relay_user"`
	// Exec is the "exec" default written into a downloaded client.json.
	Exec bool `json:"exec"`
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{
		Listen:     ":8080",
		T3URL:      "http://127.0.0.1:3773",
		T3Binary:   "t3",
		LogoutPath: "/_gw/logout",
		Identity: IdentityConfig{
			UserClaim:   "preferred_username",
			GroupsClaim: "groups",
		},
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	if c.PublicURL == "" || c.T3Home == "" {
		return nil, fmt.Errorf("%s: public_url and t3_home are required", path)
	}
	if id := c.Identity; id.Cookie == "" || id.Issuer == "" || id.Audience == "" || id.JWKSURL == "" {
		return nil, fmt.Errorf("%s: identity needs cookie, issuer, audience and jwks_url", path)
	}
	for i, p := range c.Policies {
		for _, pp := range []PairPolicy{p.Browser, p.Device} {
			if pp.TTL != "" {
				if _, err := time.ParseDuration(pp.TTL); err != nil {
					return nil, fmt.Errorf("policy %d (%s): ttl %q: %w", i, p.Name, pp.TTL, err)
				}
			}
		}
		if p.MCPFwd != nil && p.MCPFwd.RelayUser == "" {
			return nil, fmt.Errorf("policy %d (%s): mcpfwd.relay_user is required", i, p.Name)
		}
	}
	return c, nil
}

// Identity is the signed-in user as the front proxy reports it.
type Identity struct {
	User   string   `json:"user"`
	Email  string   `json:"email,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

func (c *Config) match(id Identity) *Policy {
	for i := range c.Policies {
		p := &c.Policies[i]
		for _, u := range p.Users {
			if u == id.User {
				return p
			}
		}
		for _, want := range p.Groups {
			for _, g := range id.Groups {
				if g == want || shortName(g) == shortName(want) {
					return p
				}
			}
		}
	}
	return nil
}

func shortName(s string) string {
	if i := strings.IndexByte(s, '@'); i >= 0 {
		return s[:i]
	}
	return s
}

func (p *Policy) relayUser(id Identity) string {
	if p.MCPFwd == nil {
		return ""
	}
	return strings.ReplaceAll(p.MCPFwd.RelayUser, "{user}", shortName(id.User))
}
