package main

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"rsc.io/qr"
)

//go:embed ui/*.html
var uiFS embed.FS

var pages = template.Must(template.ParseFS(uiFS, "ui/*.html"))

const base = "/_gw"

// t3 pages whose flow state lives in the URL; full-page loads of these
// always go through to t3.
var t3FlowPaths = map[string]bool{
	"/connect":       true,
	"/connect-agent": true,
	"/approve-agent": true,
	"/guest":         true,
}

func (g *Gateway) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+base+"/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })

	// Unprotected: finishes a pairing link in this browser, or starts the
	// signed-in flow through /_gw/login.
	mux.HandleFunc("GET "+base+"/pair", g.handlePairPage)

	// Protected by the front proxy's OIDC.
	mux.HandleFunc("GET "+base+"/{$}", g.withIdentity(g.handleIndex))
	mux.HandleFunc("GET "+base+"/login", g.withIdentity(g.handleLogin))
	mux.HandleFunc("GET "+base+"/api/me", g.withIdentity(g.handleMe))
	mux.HandleFunc("POST "+base+"/api/pair", g.withIdentity(g.sameOrigin(g.handlePair)))
	mux.HandleFunc("GET "+base+"/mcpfwd", g.withIdentity(g.handleMCPFwdPage))
	mux.HandleFunc("GET "+base+"/api/mcpfwd", g.withIdentity(g.handleMCPFwd))
	mux.HandleFunc("GET "+base+"/api/mcpfwd/client.json", g.withIdentity(g.handleClientJSON))
	mux.HandleFunc("POST "+base+"/api/mcpfwd/token", g.withIdentity(g.sameOrigin(g.handleRotate)))
	mux.HandleFunc(base+"/", http.NotFound)

	// Everything else: full-page browser loads the proxy routes here.
	mux.HandleFunc("/", g.handleDocument)
	return mux
}

// --- identity and request guards ---

type identified func(w http.ResponseWriter, r *http.Request, id Identity, p *Policy)

// withIdentity requires a valid ID token and a policy that admits it.
func (g *Gateway) withIdentity(next identified) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := g.verifier.identity(r)
		if err != nil {
			if !errors.Is(err, errNoToken) {
				slog.Warn("ID token rejected", "err", err)
			}
			http.Error(w, "not signed in", http.StatusUnauthorized)
			return
		}
		p := g.cfg.match(id)
		if p == nil {
			slog.Warn("no policy matches", "user", id.User, "groups", id.Groups)
			http.Error(w, fmt.Sprintf("%s is not allowed to use this environment", id.User), http.StatusForbidden)
			return
		}
		next(w, r, id, p)
	}
}

// sameOrigin refuses state-changing requests that do not come from the
// gateway's own pages.
func (g *Gateway) sameOrigin(next identified) identified {
	return func(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
		if r.Header.Get("Origin") != g.cfg.PublicURL {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next(w, r, id, p)
	}
}

// --- pages ---

type pageData struct {
	Nonce      string
	LogoutPath string
	User       string
	Policy     string
	Browser    bool
	Device     bool
	MCPFwd     bool
	RelayUser  string
}

func (g *Gateway) render(w http.ResponseWriter, name string, d pageData) {
	var nonce [16]byte
	rand.Read(nonce[:])
	d.Nonce = base64.RawStdEncoding.EncodeToString(nonce[:])
	d.LogoutPath = g.cfg.LogoutPath
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name+".html", d); err != nil {
		slog.Error("render", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self' data:; style-src 'nonce-"+d.Nonce+"'; script-src 'nonce-"+d.Nonce+"'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Write(buf.Bytes())
}

func (g *Gateway) handlePairPage(w http.ResponseWriter, r *http.Request) {
	g.render(w, "pair", pageData{})
}

func (g *Gateway) handleIndex(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	g.render(w, "index", pageData{
		User:      id.User,
		Policy:    p.Name,
		Browser:   !p.Browser.Disabled,
		Device:    !p.Device.Disabled,
		MCPFwd:    p.MCPFwd != nil,
		RelayUser: p.relayUser(id),
	})
}

func (g *Gateway) handleMCPFwdPage(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	g.render(w, "mcpfwd", pageData{
		User:      id.User,
		Policy:    p.Name,
		MCPFwd:    p.MCPFwd != nil,
		RelayUser: p.relayUser(id),
	})
}

// handleLogin exists so that an unauthenticated page can send the browser
// through the proxy's OIDC flow and come back to `next`.
func (g *Gateway) handleLogin(w http.ResponseWriter, r *http.Request, _ Identity, _ *Policy) {
	http.Redirect(w, r, localPath(r.URL.Query().Get("next"), base+"/"), http.StatusFound)
}

// localPath accepts only same-site absolute paths, to avoid open redirects.
func localPath(next, fallback string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		return fallback
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return fallback
	}
	return next
}

// --- API ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func apiError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

type meResponse struct {
	Identity Identity     `json:"identity"`
	Policy   string       `json:"policy"`
	Browser  bool         `json:"browser"`
	Device   bool         `json:"device"`
	MCPFwd   *mcpfwdState `json:"mcpfwd,omitempty"`
}

type mcpfwdState struct {
	RelayUser   string       `json:"relay_user"`
	HasToken    bool         `json:"has_token"`
	Status      *RelayStatus `json:"status"`
	StatusError string       `json:"status_error,omitempty"`
}

// mcpfwdState reads the user's relay token and connection status; the token
// is returned separately so callers decide whether to expose it.
func (g *Gateway) mcpfwdState(r *http.Request, id Identity, p *Policy) (*mcpfwdState, string) {
	ru := p.relayUser(id)
	st := &mcpfwdState{RelayUser: ru}
	tok, err := g.relay.token(ru)
	if err != nil {
		slog.Error("relay config", "err", err)
		st.StatusError = "relay config unreadable"
	}
	st.HasToken = tok != ""
	if s, err := g.relay.status(r.Context(), ru); err != nil {
		st.StatusError = "relay unreachable"
	} else {
		st.Status = s
	}
	return st, tok
}

func (g *Gateway) handleMe(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	resp := meResponse{Identity: id, Policy: p.Name, Browser: !p.Browser.Disabled, Device: !p.Device.Disabled}
	if p.MCPFwd != nil {
		resp.MCPFwd, _ = g.mcpfwdState(r, id, p)
	}
	writeJSON(w, http.StatusOK, resp)
}

type mcpfwdResponse struct {
	*mcpfwdState
	Token  string      `json:"token,omitempty"`
	Client *clientJSON `json:"client,omitempty"`
}

// handleMCPFwd returns the user's own relay token and a matching
// client.json. A plain GET is safe here: without CORS another site cannot
// read the response.
func (g *Gateway) handleMCPFwd(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	if p.MCPFwd == nil {
		apiError(w, http.StatusForbidden, "mcpfwd is disabled for you")
		return
	}
	st, tok := g.mcpfwdState(r, id, p)
	resp := mcpfwdResponse{mcpfwdState: st, Token: tok}
	if tok != "" {
		c := g.clientJSON(st.RelayUser, tok, p)
		resp.Client = &c
	}
	writeJSON(w, http.StatusOK, resp)
}

type pairRequest struct {
	Kind string `json:"kind"` // "browser" or "device"
}

type pairResponse struct {
	*Pairing
	QR string `json:"qr,omitempty"` // PNG data URI of the pairing URL
}

func (g *Gateway) handlePair(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	var req pairRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		apiError(w, http.StatusBadRequest, "bad request")
		return
	}
	var pp PairPolicy
	switch req.Kind {
	case "browser":
		pp = p.Browser
	case "device":
		pp = p.Device
	default:
		apiError(w, http.StatusBadRequest, "kind must be browser or device")
		return
	}
	if pp.Disabled {
		apiError(w, http.StatusForbidden, req.Kind+" pairing is disabled for you")
		return
	}
	label := fmt.Sprintf("%s (%s, via gateway)", id.User, req.Kind)
	pair, err := g.mintPairing(r.Context(), pp, label)
	if err != nil {
		slog.Error("mint pairing", "user", id.User, "err", err)
		apiError(w, http.StatusBadGateway, "could not mint a pairing token; is t3 running?")
		return
	}
	slog.Info("pairing minted", "user", id.User, "kind", req.Kind, "expires", pair.ExpiresAt)
	resp := pairResponse{Pairing: pair}
	if req.Kind == "device" {
		if code, err := qr.Encode(pair.PairingURL, qr.M); err == nil {
			resp.QR = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

type clientJSON struct {
	Server     string         `json:"server"`
	User       string         `json:"user"`
	Token      string         `json:"token"`
	Exec       bool           `json:"exec"`
	MCPServers map[string]any `json:"mcpServers"`
}

func (g *Gateway) clientJSON(user, token string, p *Policy) clientJSON {
	return clientJSON{Server: g.cfg.PublicURL, User: user, Token: token, Exec: p.MCPFwd.Exec, MCPServers: map[string]any{}}
}

func (g *Gateway) handleClientJSON(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	if p.MCPFwd == nil {
		apiError(w, http.StatusForbidden, "mcpfwd is disabled for you")
		return
	}
	ru := p.relayUser(id)
	tok, err := g.relay.token(ru)
	if err != nil {
		slog.Error("relay config", "err", err)
		apiError(w, http.StatusInternalServerError, "relay config unreadable")
		return
	}
	if tok == "" {
		apiError(w, http.StatusNotFound, "no token yet; issue one first")
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="client.json"`)
	writeJSON(w, http.StatusOK, g.clientJSON(ru, tok, p))
}

func (g *Gateway) handleRotate(w http.ResponseWriter, r *http.Request, id Identity, p *Policy) {
	if p.MCPFwd == nil {
		apiError(w, http.StatusForbidden, "mcpfwd is disabled for you")
		return
	}
	ru := p.relayUser(id)
	tok, err := g.relay.rotate(ru)
	if err != nil {
		slog.Error("rotate relay token", "user", ru, "err", err)
		apiError(w, http.StatusInternalServerError, "could not write the relay config")
		return
	}
	slog.Info("relay token issued", "identity", id.User, "relay_user", ru)
	writeJSON(w, http.StatusOK, g.clientJSON(ru, tok, p))
}

// --- document gate ---

// handleDocument serves full-page browser loads outside /_gw. A browser with
// a t3 session goes through to t3; one without is sent to the gateway's
// pairing page, which replaces t3's own.
func (g *Gateway) handleDocument(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/pair" && r.URL.RawQuery == "":
		// Pairing links keep their #token fragment across the redirect.
		http.Redirect(w, r, base+"/pair", http.StatusFound)
		return
	case path == "/pair" || t3FlowPaths[path]:
		g.proxy.ServeHTTP(w, r)
		return
	}
	ok, err := g.hasT3Session(r)
	if err != nil {
		// Fail open to t3, which enforces its own auth anyway.
		slog.Warn("t3 session check", "err", err)
		g.proxy.ServeHTTP(w, r)
		return
	}
	if ok {
		g.proxy.ServeHTTP(w, r)
		return
	}
	next := r.URL.RequestURI()
	target := base + "/pair"
	if next != "/" {
		target += "?" + url.Values{"next": {next}}.Encode()
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (g *Gateway) hasT3Session(r *http.Request) (bool, error) {
	if r.Header.Get("Cookie") == "" {
		return false, nil
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, g.t3.JoinPath("/api/auth/session").String(), nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Cookie", r.Header.Get("Cookie"))
	req.Host = r.Host
	resp, err := g.httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("t3 session: %s", resp.Status)
	}
	var s struct {
		Authenticated bool `json:"authenticated"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&s); err != nil {
		return false, err
	}
	return s.Authenticated, nil
}
