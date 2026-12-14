// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"time"
)

var ErrIdentity = errors.New("client identity or trust configuration unavailable")
var ErrBackend = errors.New("OpenBao request failed")
var ErrRecord = errors.New("credential record invalid or expired")
var ErrBusy = errors.New("the server's request limit is reached; wait a minute and try again")
var ErrDenied = errors.New("no access is currently granted; request it with triniumctl request")

func printable(s string) bool {
	if s == "" || len(s) > 8192 {
		return false
	}
	for i := range len(s) {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}

// session holds one profile's trust and identity for the life of a command.
type session struct {
	h    http.Client
	tr   *http.Transport
	c    Config
	raw  []byte
	auth map[string]string
}

func open(dir string, c Config) (*session, error) {
	ca, err := readFile(filepath.Join(dir, "ca.pem"), 1<<20)
	if err != nil {
		return nil, ErrIdentity
	}
	raw, err := identity(dir, c.Protection)
	if err != nil {
		return nil, ErrIdentity
	}
	var cert []byte
	if c.Auth == "cert" {
		if cert, err = readFile(filepath.Join(dir, "client.pem"), 1<<20); err != nil {
			clear(raw)
			return nil, ErrIdentity
		}
	}
	return connect(c, ca, cert, raw)
}

// connect takes ownership of raw and clears it on failure or close.
func connect(c Config, ca, cert, raw []byte) (*session, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		clear(raw)
		return nil, ErrIdentity
	}
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	s := &session{c: c, raw: raw}
	switch c.Auth {
	case "cert":
		pair, err := tls.X509KeyPair(cert, raw)
		if err != nil {
			clear(raw)
			return nil, ErrIdentity
		}
		cfg.Certificates = []tls.Certificate{pair}
		s.auth = map[string]string{"name": c.Role}
	case "approle":
		if !printable(string(raw)) {
			clear(raw)
			return nil, ErrIdentity
		}
		s.auth = map[string]string{"role_id": c.Role, "secret_id": string(raw)}
	default:
		clear(raw)
		return nil, BadConfig
	}
	s.tr = &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384}
	s.h = http.Client{Transport: s.tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s, nil
}

func (s *session) close() {
	s.tr.CloseIdleConnections()
	clear(s.raw)
	clear(s.auth)
}

// call sends one request to a literal path built from validated configuration.
// Inline authentication creates no session; it is used when token is empty
// and inline is set. The login request itself carries neither.
func (s *session) call(ctx context.Context, method, path string, body []byte, token string, inline bool, max int64) (int, []byte, error) {
	var payload *bytes.Reader
	if body == nil {
		payload = bytes.NewReader(nil)
	} else {
		payload = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.c.Address+"/v1/"+path, payload)
	if err != nil {
		return 0, nil, BadConfig
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	} else if inline {
		req.Header.Set("X-Vault-Inline-Auth-Path", "auth/"+s.c.Auth+"/login")
		for key, value := range s.auth {
			b, _ := json.Marshal(map[string]string{"key": key, "value": value})
			req.Header.Set("X-Vault-Inline-Auth-Parameter-"+key, base64.RawURLEncoding.EncodeToString(b))
		}
	}
	resp, err := s.h.Do(req)
	if err != nil {
		return 0, nil, ErrBackend
	}
	defer resp.Body.Close()
	out, err := limited(resp.Body, max)
	if err != nil {
		clear(out)
		return 0, nil, ErrBackend
	}
	return resp.StatusCode, out, nil
}

// login obtains an ordinary session token. Leased responses require one.
func (s *session) login(ctx context.Context) (string, error) {
	body, _ := json.Marshal(s.auth)
	defer clear(body)
	status, out, err := s.call(ctx, "POST", "auth/"+s.c.Auth+"/login", body, "", false, 65536)
	defer clear(out)
	if err != nil || status != http.StatusOK {
		return "", ErrBackend
	}
	var reply struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	if json.Unmarshal(out, &reply) != nil || !printable(reply.Auth.Token) {
		return "", ErrBackend
	}
	return reply.Auth.Token, nil
}

// revokeSelf reports whether the server confirmed the session has ended.
func (s *session) revokeSelf(ctx context.Context, token string) bool {
	status, out, err := s.call(ctx, "POST", "auth/token/revoke-self", []byte("{}"), token, false, 4096)
	clear(out)
	return err == nil && (status == 204 || status == 200)
}

// Retrieve reads a stored PAT with inline authentication.
func Retrieve(dir string, c Config, r Route) (string, error) {
	// Only the configured route selected by Match reaches this function.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	s, err := open(dir, c)
	if err != nil {
		return "", err
	}
	defer s.close()
	status, body, err := s.call(ctx, "GET", "trinium/data/"+r.Key(), nil, "", true, 65536)
	defer clear(body)
	if err != nil || status != http.StatusOK {
		return "", ErrBackend
	}
	var rec struct {
		Data struct {
			Data struct {
				Username string `json:"username"`
				Password string `json:"password"`
				Expires  string `json:"expires_at"`
			} `json:"data"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &rec) != nil {
		return "", ErrRecord
	}
	data := rec.Data.Data
	if data.Username != r.Username || !printable(data.Password) || !unexpired(data.Expires, true) {
		return "", ErrRecord
	}
	return data.Password, nil
}

func unexpired(stamp string, optional bool) bool {
	if stamp == "" {
		return optional
	}
	t, err := time.Parse(time.RFC3339, stamp)
	return err == nil && time.Now().Before(t)
}

// Mint returns a short-lived token for the first access level the server
// currently grants. The session token is deliberately left to expire: its
// expiry revokes the lease, and the plugin then revokes the token upstream.
func Mint(dir string, c Config, r Route) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := open(dir, c)
	if err != nil {
		return "", err
	}
	defer s.close()
	return s.mint(ctx, r)
}

// Pin narrows the levels tried to one, so a caller can ask for read access
// during a write window. It cannot add a level the profile does not list.
func (r Route) Pin(lv string) (Route, error) {
	if lv == "" {
		return r, nil
	}
	if !contains(r.Access, lv) {
		return r, ErrContext
	}
	r.Access = []string{lv}
	return r, nil
}

func (s *session) mint(ctx context.Context, r Route) (string, error) {
	token, err := s.login(ctx)
	if err != nil {
		return "", err
	}
	return s.mintWith(ctx, r, token)
}

// mintWith asks for the route's levels in order under an existing session.
func (s *session) mintWith(ctx context.Context, r Route, token string) (string, error) {
	for _, lv := range r.Access {
		status, body, err := s.call(ctx, "GET", r.TokenPath(lv), nil, token, false, 1<<20)
		if err != nil {
			return "", err
		}
		if status == http.StatusForbidden {
			clear(body)
			continue
		}
		var rec struct {
			Data struct {
				Token   string `json:"token"`
				Expires string `json:"expires_at"`
			} `json:"data"`
		}
		bad := status != http.StatusOK
		parsed := !bad && json.Unmarshal(body, &rec) == nil
		clear(body)
		if bad {
			return "", ErrBackend
		}
		if !parsed || !printable(rec.Data.Token) || len(rec.Data.Token) > 1024 || !unexpired(rec.Data.Expires, false) {
			return "", ErrRecord
		}
		return rec.Data.Token, nil
	}
	// Nothing was leased, so the unused session can be ended now.
	s.revokeSelf(ctx, token)
	return "", ErrDenied
}

// Ask is the access request an agent files for the operator to review.
type Ask struct {
	V       int    `json:"v"`
	Mount   string `json:"mount"`
	Set     string `json:"set"`
	Level   string `json:"level"`
	Host    string `json:"host"`
	Path    string `json:"path"`
	Minutes int    `json:"minutes"`
	Reason  string `json:"reason"`
}

// MinMinutes and MaxMinutes bound a requested window.
const MinMinutes, MaxMinutes = 5, 24 * 60

func NewAsk(r Route, lv string, minutes int, reason string) (Ask, error) {
	if !r.App() || !contains(r.Levels(), lv) || minutes < MinMinutes || minutes > MaxMinutes || len(reason) > 200 {
		return Ask{}, BadConfig
	}
	for i := range len(reason) {
		if reason[i] < 32 || reason[i] > 126 {
			return Ask{}, BadConfig
		}
	}
	return Ask{V: 2, Mount: r.Mount(), Set: r.SetName(lv), Level: lv, Host: r.Host, Path: r.Path, Minutes: minutes, Reason: reason}, nil
}

// Request files the ask under this role with a create-only write.
func Request(dir string, c Config, a Ask) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	s, err := open(dir, c)
	if err != nil {
		return "", err
	}
	defer s.close()
	return s.request(ctx, a)
}

func (s *session) request(ctx context.Context, a Ask) (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", ErrBackend
	}
	name := hex.EncodeToString(id[:])
	body, _ := json.Marshal(map[string]any{"options": map[string]int{"cas": 0}, "data": a})
	status, out, err := s.call(ctx, "POST", s.c.RequestPath(name), body, "", true, 65536)
	clear(out)
	if err == nil && status == http.StatusTooManyRequests {
		// The operator's rate limit on the request path.
		return "", ErrBusy
	}
	if err != nil || status != http.StatusOK {
		return "", ErrBackend
	}
	return name, nil
}

// Grant reports whether one route level can be minted right now.
type Grant struct {
	Route   int
	Level   string
	Granted bool
}

// Access asks the server which levels are open without minting anything.
func Access(dir string, c Config) ([]Grant, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := open(dir, c)
	if err != nil {
		return nil, err
	}
	defer s.close()
	return s.access(ctx)
}

func (s *session) access(ctx context.Context) ([]Grant, error) {
	var grants []Grant
	var paths []string
	for i, r := range s.c.Routes {
		if !r.App() {
			continue
		}
		for _, lv := range r.Levels() {
			grants = append(grants, Grant{Route: i, Level: lv})
			paths = append(paths, r.TokenPath(lv))
		}
	}
	if len(paths) == 0 {
		return nil, nil
	}
	// The server resolves this from a stored session, so inline
	// authentication is refused here. Nothing is leased: end it afterwards.
	token, err := s.login(ctx)
	if err != nil {
		return nil, err
	}
	defer s.revokeSelf(ctx, token)
	body, _ := json.Marshal(map[string][]string{"paths": paths})
	status, out, err := s.call(ctx, "POST", "sys/capabilities-self", body, token, false, 1<<20)
	if err != nil || status != http.StatusOK {
		return nil, ErrBackend
	}
	var reply struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(out, &reply) != nil {
		return nil, ErrBackend
	}
	for i, path := range paths {
		var caps []string
		if json.Unmarshal(reply.Data[path], &caps) == nil {
			grants[i].Granted = contains(caps, "read") || contains(caps, "root")
		}
	}
	return grants, nil
}

// Lease is one minted API token and the session that holds it. Releasing
// it ends the session, which revokes the token at the provider.
type Lease struct {
	Token string
	s     *session
	vault string
}

// Acquire mints a token for exactly one API level of the route. Unlike the
// Git path there is no second level to fall back to.
func Acquire(dir string, c Config, r Route, lv string) (*Lease, error) {
	if !r.App() || !contains(r.Api, lv) {
		return nil, ErrContext
	}
	s, err := open(dir, c)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := s.acquire(ctx, r, lv)
	if err != nil {
		s.close()
		return nil, err
	}
	return l, nil
}

func (s *session) acquire(ctx context.Context, r Route, lv string) (*Lease, error) {
	only := r
	only.Access = []string{lv}
	vault, err := s.login(ctx)
	if err != nil {
		return nil, err
	}
	token, err := s.mintWith(ctx, only, vault)
	if err != nil {
		// mintWith ends the session itself when nothing was granted.
		if err != ErrDenied {
			// A fresh deadline: the one above may be what just ran out.
			end, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			s.revokeSelf(end, vault)
			cancel()
		}
		return nil, err
	}
	return &Lease{Token: token, s: s, vault: vault}, nil
}

// Release ends the session and clears the token. It reports whether the
// server confirmed the end; if not, the token lasts until the session
// expires. It is safe to call twice.
func (l *Lease) Release() bool {
	if l == nil || l.s == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ended := l.s.revokeSelf(ctx, l.vault)
	l.s.close()
	l.Token, l.vault, l.s = "", "", nil
	return ended
}
