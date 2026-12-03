package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var pairingTokenRE = regexp.MustCompile(`^[A-Za-z0-9]{12}$`)

type Pairing struct {
	Token      string `json:"token"`
	ExpiresAt  string `json:"expires_at"`
	PairingURL string `json:"pairing_url"`
	AppLink    string `json:"app_link"`
}

// mintPairing runs `t3 pair` against the shared t3 home. The CLI writes the
// pairing link straight into the running server's state, so no t3 credential
// is needed here.
func (g *Gateway) mintPairing(ctx context.Context, pp PairPolicy, label string) (*Pairing, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{"pair", "--base-dir", g.cfg.T3Home, "--label", label, "--log-level", "error"}
	if pp.TTL != "" {
		args = append(args, "--ttl", pp.TTL)
	}
	for _, s := range pp.Scopes {
		args = append(args, "--scope", s)
	}
	cmd := exec.CommandContext(ctx, g.cfg.T3Binary, args...)
	// Run outside any project tree so t3 does not pick a worktree's home,
	// with a private HOME so nothing in the agents' home configures it.
	cmd.Dir = "/"
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + g.privateHome,
		"T3CODE_HOME=" + g.cfg.T3Home,
		"T3CODE_TELEMETRY_ENABLED=false",
		"NO_COLOR=1",
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("t3 pair: %w: %s", err, strings.TrimSpace(lastLine(errOut.String()+out.String())))
	}
	p := &Pairing{}
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		line := sc.Text()
		if v, ok := strings.CutPrefix(line, "Token: "); ok {
			p.Token = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Expires: "); ok {
			p.ExpiresAt = strings.TrimSpace(v)
		}
	}
	if !pairingTokenRE.MatchString(p.Token) {
		return nil, fmt.Errorf("t3 pair: no token in output")
	}
	p.PairingURL = g.cfg.PublicURL + "/pair#" + url.Values{"token": {p.Token}}.Encode()
	p.AppLink = "t3code://pair?" + url.Values{"pairingUrl": {p.PairingURL}}.Encode()
	return p, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
