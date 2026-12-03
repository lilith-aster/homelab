// t3gw is the sign-in gateway in front of a remote T3 Code server.
//
// The front proxy (Envoy Gateway) runs the OIDC login for /_gw/* and keeps
// the ID token in a cookie, which t3gw verifies itself. For signed-in users
// t3gw mints t3 pairing tokens (`t3 pair`), signs browsers in to t3, and
// hands out mcpfwd relay tokens by editing the relay's config file, which
// the relay watches.
//
// The proxy also sends full-page browser loads (Sec-Fetch-Dest: document)
// here. A browser that already has a t3 session is proxied through to t3;
// one without is sent to /_gw/pair instead of t3's own pairing page.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"

type Gateway struct {
	cfg         *Config
	t3          *url.URL
	proxy       *httputil.ReverseProxy
	relay       *relayStore
	verifier    *idTokenVerifier
	privateHome string
	httpClient  *http.Client
}

func main() {
	configPath := flag.String("config", "/etc/t3gw/config.json", "gateway config file")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))

	cfg, err := loadConfig(*configPath)
	if err != nil {
		slog.Error("config", "err", err)
		os.Exit(1)
	}
	g, err := newGateway(cfg)
	if err != nil {
		slog.Error("init", "err", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           g.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	slog.Info("t3gw listening", "addr", cfg.Listen, "version", version)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("serve", "err", err)
		os.Exit(1)
	}
}

func newGateway(cfg *Config) (*Gateway, error) {
	t3, err := url.Parse(cfg.T3URL)
	if err != nil {
		return nil, err
	}
	home, err := os.MkdirTemp("", "t3gw-home-")
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		cfg:         cfg,
		t3:          t3,
		relay:       &relayStore{cfg: cfg.Relay},
		verifier:    newVerifier(cfg.Identity),
		privateHome: home,
		httpClient:  &http.Client{Timeout: 5 * time.Second},
	}
	if err := g.relay.init(); err != nil {
		return nil, err
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(t3)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
		FlushInterval: -1,
	}
	return g, nil
}
