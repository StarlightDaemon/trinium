// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"path/filepath"
	"time"
)

// Check is one diagnostic result. Status is "ok", "warn" or "FAIL".
type Check struct{ Name, Status, Detail string }

// Doctor inspects the profile, identity, server and current access without
// reading any stored credential or minting a token.
func Doctor(dir string) []Check {
	var out []Check
	add := func(name, status, detail string) { out = append(out, Check{name, status, detail}) }
	c, err := Load(dir)
	if err != nil {
		add("profile", "FAIL", "config.json is missing, malformed or not private to this account")
		return out
	}
	apps := 0
	for _, r := range c.Routes {
		if r.App() {
			apps++
		}
	}
	add("profile", "ok", fmt.Sprintf("role %s, %d route(s), %d of them short-lived token routes", c.Role, len(c.Routes), apps))
	if c.Auth == "cert" {
		out = append(out, certificate(dir))
	}
	s, err := open(dir, c)
	if err != nil {
		add("identity", "FAIL", "ca.pem, client.pem or the protected identity cannot be used on this machine")
		return out
	}
	defer s.close()
	add("identity", "ok", "trust anchor and protected identity loaded")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if !s.health(ctx, add) {
		return out
	}
	if apps == 0 {
		add("access", "ok", "stored-token routes are not read here; test one with git ls-remote")
		return out
	}
	grants, err := s.access(ctx)
	if err != nil {
		add("login", "FAIL", "the server did not accept this machine's identity, role or policy")
		return out
	}
	add("login", "ok", "the server accepted this machine's identity")
	for _, g := range grants {
		r := c.Routes[g.Route]
		state, status := "not granted", "ok"
		if g.Granted {
			state = "granted"
		} else if contains(r.Standing, g.Level) {
			// Standing access should always be open; the role's policy is behind the profile.
			state, status = "not granted although the profile lists it as standing", "warn"
		}
		add("access", status, fmt.Sprintf("%d %s/%s %s: %s", g.Route, r.Host, r.Path, g.Level, state))
	}
	return out
}

func certificate(dir string) Check {
	raw, err := readFile(filepath.Join(dir, "client.pem"), 1<<20)
	if err != nil {
		return Check{"certificate", "FAIL", "client.pem cannot be read"}
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return Check{"certificate", "FAIL", "client.pem is not a PEM certificate"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Check{"certificate", "FAIL", "client.pem cannot be parsed"}
	}
	left := time.Until(cert.NotAfter)
	day := cert.NotAfter.UTC().Format("2006-01-02")
	switch {
	case left <= 0:
		return Check{"certificate", "FAIL", "expired on " + day}
	case time.Now().Before(cert.NotBefore):
		return Check{"certificate", "FAIL", "not valid yet; check this machine's clock"}
	case left < 14*24*time.Hour:
		return Check{"certificate", "warn", "expires on " + day + "; renew it soon"}
	}
	return Check{"certificate", "ok", "valid until " + day}
}

// health asks the unauthenticated status endpoint and compares clocks.
func (s *session) health(ctx context.Context, add func(string, string, string)) bool {
	status, body, err := s.call(ctx, "GET", "sys/health", nil, "", false, 65536)
	if err != nil {
		add("server", "FAIL", "no verified TLS connection to "+s.c.Address)
		return false
	}
	var h struct {
		Sealed  bool   `json:"sealed"`
		Init    bool   `json:"initialized"`
		Version string `json:"version"`
		Time    int64  `json:"server_time_utc"`
	}
	if json.Unmarshal(body, &h) != nil || h.Time == 0 {
		add("server", "FAIL", "unexpected reply from the status endpoint")
		return false
	}
	if status == http.StatusServiceUnavailable || h.Sealed || !h.Init {
		add("server", "FAIL", "the server is sealed or not initialized")
		return false
	}
	version := ""
	for i := range len(h.Version) {
		if b := h.Version[i]; i < 32 && (b == '.' || b == '-' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z') {
			version += string(b)
		}
	}
	add("server", "ok", "reachable and unsealed, version "+version)
	skew := time.Since(time.Unix(h.Time, 0))
	if skew < 0 {
		skew = -skew
	}
	if skew > time.Minute {
		add("clock", "warn", fmt.Sprintf("this machine and the server differ by about %d s; windows follow the server", int(skew.Seconds())))
	} else {
		add("clock", "ok", "within a minute of the server")
	}
	return true
}
