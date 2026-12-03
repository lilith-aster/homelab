package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestVerifier(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b64 := base64.RawURLEncoding.EncodeToString
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
			"x": b64(key.X.FillBytes(make([]byte, 32))), "y": b64(key.Y.FillBytes(make([]byte, 32))),
		}}})
	}))
	defer jwks.Close()

	cfg := IdentityConfig{Cookie: "id", Issuer: "https://idp/t3", Audience: "t3code", JWKSURL: jwks.URL,
		UserClaim: "preferred_username", GroupsClaim: "groups"}
	sign := func(k *ecdsa.PrivateKey, kid string, claims map[string]any) string {
		h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid})
		c, _ := json.Marshal(claims)
		in := b64(h) + "." + b64(c)
		d := sha256.Sum256([]byte(in))
		r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
		return in + "." + b64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	}
	good := map[string]any{"iss": cfg.Issuer, "aud": "t3code", "exp": time.Now().Add(time.Hour).Unix(),
		"preferred_username": "lilith", "groups": []string{"t3code_users@idm"}}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = v
		return m
	}

	cases := []struct {
		name  string
		token string
		ok    bool
	}{
		{"valid", sign(key, "k1", good), true},
		{"wrong key", sign(other, "k1", good), false},
		{"unknown kid", sign(key, "k2", good), false},
		{"expired", sign(key, "k1", with("exp", time.Now().Add(-time.Hour).Unix())), false},
		{"wrong aud", sign(key, "k1", with("aud", "other")), false},
		{"aud list", sign(key, "k1", with("aud", []string{"x", "t3code"})), true},
		{"wrong iss", sign(key, "k1", with("iss", "https://evil")), false},
		{"garbage", "a.b.c", false},
	}
	v := newVerifier(cfg)
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(&http.Cookie{Name: "id", Value: tc.token})
		id, err := v.identity(req)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if tc.ok && (id.User != "lilith" || len(id.Groups) != 1) {
			t.Errorf("%s: identity = %+v", tc.name, id)
		}
	}
	if _, err := v.identity(httptest.NewRequest("GET", "/", nil)); err != errNoToken {
		t.Errorf("no cookie: err = %v", err)
	}
}

func TestLocalPath(t *testing.T) {
	for in, want := range map[string]string{
		"/_gw/pair?x=1": "/_gw/pair?x=1", "//evil.com": "/fb", "https://evil": "/fb",
		"/\\evil": "/fb", "": "/fb", "relative": "/fb",
	} {
		if got := localPath(in, "/fb"); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}
