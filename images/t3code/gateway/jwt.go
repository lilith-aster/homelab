package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// idTokenVerifier checks the OIDC ID token the front proxy keeps in a
// cookie. The gateway verifies it itself rather than trusting headers, since
// everything else in the pod can reach the gateway without the proxy.
type idTokenVerifier struct {
	cfg    IdentityConfig
	client *http.Client

	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time
}

func newVerifier(cfg IdentityConfig) *idTokenVerifier {
	return &idTokenVerifier{cfg: cfg, client: &http.Client{Timeout: 10 * time.Second}}
}

var errNoToken = errors.New("no ID token")

func (v *idTokenVerifier) identity(r *http.Request) (Identity, error) {
	c, err := r.Cookie(v.cfg.Cookie)
	if err != nil || c.Value == "" {
		return Identity{}, errNoToken
	}
	claims, err := v.verify(r.Context(), c.Value)
	if err != nil {
		return Identity{}, err
	}
	id := Identity{
		User:  claimString(claims[v.cfg.UserClaim]),
		Email: claimString(claims["email"]),
	}
	switch g := claims[v.cfg.GroupsClaim].(type) {
	case []any:
		for _, x := range g {
			if s := claimString(x); s != "" {
				id.Groups = append(id.Groups, s)
			}
		}
	case string:
		id.Groups = []string{g}
	}
	if id.User == "" {
		return Identity{}, fmt.Errorf("ID token has no %q claim", v.cfg.UserClaim)
	}
	return id, nil
}

func claimString(v any) string {
	s, _ := v.(string)
	return s
}

func (v *idTokenVerifier) verify(ctx context.Context, token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil {
		return nil, fmt.Errorf("token header: %w", err)
	}
	if header.Alg != "ES256" {
		return nil, fmt.Errorf("unsupported alg %q", header.Alg)
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("bad signature")
	}
	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil {
		return nil, fmt.Errorf("token claims: %w", err)
	}
	if claims["iss"] != v.cfg.Issuer {
		return nil, errors.New("wrong issuer")
	}
	if !audienceHas(claims["aud"], v.cfg.Audience) {
		return nil, errors.New("wrong audience")
	}
	const skew = 60
	now := float64(time.Now().Unix())
	exp, ok := claims["exp"].(float64)
	if !ok || now > exp+skew {
		return nil, errors.New("token expired")
	}
	if nbf, ok := claims["nbf"].(float64); ok && now+skew < nbf {
		return nil, errors.New("token not yet valid")
	}
	return claims, nil
}

func audienceHas(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if x == want {
				return true
			}
		}
	}
	return false
}

func decodeSegment(seg string, v any) error {
	data, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// key returns the signing key for kid, refetching the JWKS when the kid is
// unknown (key rotation), at most once every 30 seconds.
func (v *idTokenVerifier) key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k := v.lookup(kid); k != nil {
		return k, nil
	}
	if time.Since(v.fetched) < 30*time.Second {
		return nil, fmt.Errorf("unknown key %q", kid)
	}
	v.fetched = time.Now()
	keys, err := v.fetchJWKS(ctx)
	if err != nil {
		return nil, err
	}
	v.keys = keys
	if k := v.lookup(kid); k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("unknown key %q", kid)
}

func (v *idTokenVerifier) lookup(kid string) *ecdsa.PublicKey {
	if k, ok := v.keys[kid]; ok {
		return k
	}
	if kid == "" && len(v.keys) == 1 {
		for _, k := range v.keys {
			return k
		}
	}
	return nil
}

func (v *idTokenVerifier) fetchJWKS(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch JWKS: %s", resp.Status)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("JWKS: %w", err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS has no usable P-256 keys")
	}
	return keys, nil
}
