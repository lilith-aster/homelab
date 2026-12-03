package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// relayStore owns the mcpfwd relay config file. It edits only the "users"
// map and keeps every other field as found. Writes replace the file
// atomically; the relay picks them up by watching it.
type relayStore struct {
	cfg RelayConfig
	mu  sync.Mutex
}

func (s *relayStore) init() error {
	if s.cfg.ConfigPath == "" {
		return nil
	}
	if _, err := os.Stat(s.cfg.ConfigPath); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	doc := map[string]any{}
	if s.cfg.SeedPath != "" {
		data, err := os.ReadFile(s.cfg.SeedPath)
		switch {
		case err == nil:
			if err := json.Unmarshal(data, &doc); err != nil {
				return fmt.Errorf("relay seed %s: %w", s.cfg.SeedPath, err)
			}
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
	}
	setDefault(doc, "listen", s.cfg.Listen)
	setDefault(doc, "local", s.cfg.Socket)
	setDefault(doc, "local_mode", s.cfg.LocalMode)
	if _, ok := doc["users"].(map[string]any); !ok {
		doc["users"] = map[string]any{}
	}
	if err := os.MkdirAll(filepath.Dir(s.cfg.ConfigPath), 0o750); err != nil {
		return err
	}
	return writeJSONAtomic(s.cfg.ConfigPath, doc)
}

func setDefault(doc map[string]any, key, value string) {
	if _, ok := doc[key]; !ok && value != "" {
		doc[key] = value
	}
}

func (s *relayStore) read() (map[string]any, map[string]any, error) {
	data, err := os.ReadFile(s.cfg.ConfigPath)
	if err != nil {
		return nil, nil, err
	}
	doc := map[string]any{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", s.cfg.ConfigPath, err)
	}
	users, _ := doc["users"].(map[string]any)
	if users == nil {
		users = map[string]any{}
		doc["users"] = users
	}
	return doc, users, nil
}

func (s *relayStore) token(user string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, users, err := s.read()
	if err != nil {
		return "", err
	}
	t, _ := users[user].(string)
	return t, nil
}

// rotate gives user a fresh token, replacing any old one, and returns it.
func (s *relayStore) rotate(user string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, users, err := s.read()
	if err != nil {
		return "", err
	}
	tok := uuidV4() // the relay expects UUID tokens
	users[user] = tok
	if err := writeJSONAtomic(s.cfg.ConfigPath, doc); err != nil {
		return "", err
	}
	return tok, nil
}

func uuidV4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func writeJSONAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".relay-*.json")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RelayStatus is the relay's view of one user's client connection.
type RelayStatus struct {
	Client  string    `json:"client"`
	Host    string    `json:"host,omitempty"`
	Since   time.Time `json:"since"`
	Servers []string  `json:"servers"`
}

// status asks the relay's local socket about user; nil means not connected.
func (s *relayStore) status(ctx context.Context, user string) (*RelayStatus, error) {
	if s.cfg.Socket == "" {
		return nil, errors.New("relay socket not configured")
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", s.cfg.Socket)
		}},
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://mcpfwd/", nil)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("relay: %s", resp.Status)
	}
	var all map[string]*RelayStatus
	if err := json.Unmarshal(body, &all); err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	return all[user], nil
}
