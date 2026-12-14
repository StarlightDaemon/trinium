// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var BadConfig = errors.New("invalid Trinium configuration")
var atom = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var level = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)

// A route without a type is a stored-PAT route. An "app" route mints a
// short-lived token from a server-side permission set per access level.
type Route struct {
	Provider string   `json:"provider"`
	Host     string   `json:"host"`
	Path     string   `json:"path"`
	Username string   `json:"username"`
	Type     string   `json:"type,omitempty"`
	Access   []string `json:"access,omitempty"`
	Standing []string `json:"standing,omitempty"`
	// Fetch, when set, is what ordinary Git operations may ask for. The
	// remaining access levels are then reachable only through the push
	// address, which Git selects for pushes and names with PushUser.
	Fetch []string `json:"fetch,omitempty"`
	// Api levels are for the provider's web API. The Git helper never asks
	// for them; only triniumctl exec does, for one named level at a time.
	Api []string `json:"api,omitempty"`
}

// PushUser is the user name in the managed push address of a split route.
// It never reaches the provider: the helper answers with the route's own.
const PushUser = "trinium-push"

type Config struct {
	Address    string  `json:"address"`
	Role       string  `json:"role"`
	Auth       string  `json:"auth"`
	Protection string  `json:"protection"`
	Routes     []Route `json:"routes"`
}

func Directory() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(base) {
		return "", BadConfig
	}
	return filepath.Join(base, "trinium"), nil
}

func authority(s string) bool {
	host, port, hasPort := strings.Cut(s, ":")
	if len(host) > 253 || len(host) == 0 {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	if hasPort {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
	}
	// Disallow ambiguous dotted or integer IPv4 spellings.
	if strings.Trim(host, "0123456789.") == "" && net.ParseIP(host) == nil {
		return false
	}
	return true
}

func (r Route) Valid() bool {
	parts := strings.Split(r.Path, "/")
	if len(parts) < 2 || len(r.Path) > 1024 || !authority(r.Host) || !atom.MatchString(r.Provider) || !atom.MatchString(r.Username) || r.Username == PushUser {
		return false
	}
	for _, part := range parts {
		if !atom.MatchString(part) {
			return false
		}
	}
	switch r.Type {
	case "", "pat":
		return len(r.Access) == 0 && len(r.Standing) == 0 && len(r.Fetch) == 0 && len(r.Api) == 0
	case "app":
		// Installation tokens authenticate over HTTPS under this fixed name.
		if r.Username != "x-access-token" || len(r.Path) > 200 || len(r.Access) == 0 || len(r.Access) > 8 || !levels(r.Access, nil) {
			return false
		}
		// A split must leave at least one level for the push address. Git
		// rewrites push addresses by text prefix, so a split path must end
		// in .git or it would also catch a sibling such as project-tools.
		if len(r.Fetch) >= len(r.Access) || !levels(r.Fetch, r.Access) || len(r.Fetch) > 0 && !strings.HasSuffix(r.Path, ".git") {
			return false
		}
		// Git and API levels share one name space of permission sets, so a
		// name may appear in only one list.
		if len(r.Api) > 8 || !levels(r.Levels(), nil) {
			return false
		}
		return levels(r.Standing, r.Levels())
	}
	return false
}

// Levels lists every level of the route: Git access first, then API.
func (r Route) Levels() []string {
	return append(append([]string{}, r.Access...), r.Api...)
}

// Split reports whether pushes are separated from other Git operations.
func (r Route) Split() bool { return len(r.Fetch) > 0 }

// levels requires well-formed, distinct names drawn from within when given.
func levels(list, within []string) bool {
	seen := map[string]bool{}
	for _, name := range list {
		if !level.MatchString(name) || seen[name] {
			return false
		}
		seen[name] = true
		if within != nil && !contains(within, name) {
			return false
		}
	}
	return true
}
func contains(list []string, name string) bool {
	for _, v := range list {
		if v == name {
			return true
		}
	}
	return false
}

func (r Route) App() bool { return r.Type == "app" }

// Key is evaluated only for a route originating in the trusted local config.
func (r Route) Key() string {
	return strings.Join([]string{"git", r.Provider, r.Host, r.Path, r.Username, "pat"}, "/")
}

// Mount is the plugin mount holding the provider's App configuration.
func (r Route) Mount() string { return "trinium-" + r.Provider }

// SetName is the server-side permission set for this repository and level.
// The digest separates paths that join to the same dotted text.
func (r Route) SetName(lv string) string {
	sum := sha256.Sum256([]byte(r.Host + "/" + r.Path))
	return strings.ReplaceAll(r.Path, "/", ".") + "." + lv + "." + hex.EncodeToString(sum[:6])
}
func (r Route) TokenPath(lv string) string { return r.Mount() + "/token/" + r.SetName(lv) }

func stanza(path, capability string) string {
	return fmt.Sprintf("path %q {\n  capabilities = [%q]\n}\n", path, capability)
}
func (r Route) Policy() string {
	if !r.App() {
		return stanza("trinium/data/"+r.Key(), "read")
	}
	var b strings.Builder
	for _, lv := range r.Standing {
		b.WriteString(stanza(r.TokenPath(lv), "read"))
	}
	return b.String()
}

// RequestPath is where this role may file one access request.
func (c Config) RequestPath(id string) string { return "trinium/data/requests/" + c.Role + "/" + id }

// Policy is the complete standing policy for the reviewed profile. Windows
// approved later live in the separate policy named by GrantPolicy.
func (c Config) Policy() string {
	var b strings.Builder
	app := false
	for _, r := range c.Routes {
		b.WriteString(r.Policy())
		app = app || r.App()
	}
	if app {
		b.WriteString(stanza(c.RequestPath("+"), "create"))
		b.WriteString(stanza("sys/capabilities-self", "update"))
		b.WriteString(stanza("auth/token/revoke-self", "update"))
	}
	return b.String()
}
func (c Config) GrantPolicy() string { return "trinium-grant." + c.Role }

func Load(dir string) (Config, error) {
	var c Config
	if err := checkProfile(dir); err != nil {
		return c, BadConfig
	}
	b, err := readFile(filepath.Join(dir, "config.json"), 1<<20)
	if err != nil {
		return c, BadConfig
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return c, BadConfig
	}
	u, err := url.Parse(c.Address)
	if err != nil || u.Scheme != "https" || !authority(u.Host) || c.Address != "https://"+u.Host || !atom.MatchString(c.Role) {
		return c, BadConfig
	}
	if c.Auth != "cert" && c.Auth != "approle" {
		return c, BadConfig
	}
	if c.Protection != "os" && c.Protection != "systemd-runtime" {
		return c, BadConfig
	}
	if len(c.Routes) == 0 {
		return c, BadConfig
	}
	seen := map[[3]string]bool{}
	for _, r := range c.Routes {
		id := [3]string{r.Host, r.Path, r.Username}
		if !r.Valid() || seen[id] {
			return c, BadConfig
		}
		seen[id] = true
		// The role names a policy and a request path. OpenBao lower-cases
		// policy names, so mixed case could alias another role's grants.
		if r.App() && (c.Role != strings.ToLower(c.Role) || strings.HasPrefix(c.Role, "trinium-grant")) {
			return c, BadConfig
		}
	}
	return c, nil
}

func readFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return limited(f, max)
}
func limited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if int64(len(b)) > max {
		return nil, errors.New("size limit exceeded")
	}
	return b, err
}
