package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPagesRender(t *testing.T) {
	g := &Gateway{cfg: &Config{LogoutPath: "/_gw/logout"}}
	for _, name := range []string{"index", "pair", "mcpfwd"} {
		for _, enabled := range []bool{true, false} {
			w := httptest.NewRecorder()
			g.render(w, name, pageData{User: "lilith", Policy: "owner", Browser: enabled, Device: enabled, MCPFwd: enabled, RelayUser: "lilith"})
			body := w.Body.String()
			if w.Code != 200 || !strings.Contains(body, "</html>") {
				t.Errorf("%s (enabled=%v): status %d", name, enabled, w.Code)
			}
			if !strings.Contains(w.Header().Get("Content-Security-Policy"), "nonce-") {
				t.Errorf("%s: no CSP nonce", name)
			}
		}
	}
}
