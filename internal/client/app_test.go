// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func appRoute() Route {
	return Route{Provider: "github", Host: "github.com", Path: "example/project.git", Username: "x-access-token",
		Type: "app", Access: []string{"write", "read"}, Standing: []string{"read"}}
}

// The Python operator tool asserts the same vector.
func TestSetNameVector(t *testing.T) {
	r := appRoute()
	if got := r.SetName("read"); got != "example.project.git.read.05fd132a159b" {
		t.Fatal(got)
	}
	if r.TokenPath("write") != "trinium-github/token/example.project.git.write.05fd132a159b" {
		t.Fatal(r.TokenPath("write"))
	}
	a, b := r, r
	a.Path, b.Path = "x/a.b/c", "x/a/b.c"
	if a.SetName("read") == b.SetName("read") {
		t.Fatal("joined paths collide")
	}
	if !regexp.MustCompile(`^\w(([\w-.]+)?\w)?$`).MatchString(r.SetName("read")) {
		t.Fatal("name outside the server's segment grammar")
	}
}

func TestAppProfile(t *testing.T) {
	if !appRoute().Valid() {
		t.Fatal("rejected valid app route")
	}
	for name, change := range map[string]func(*Route){
		"pat with access":   func(r *Route) { r.Type = "" },
		"pat with standing": func(r *Route) { r.Type, r.Access = "pat", nil },
		"unknown type":      func(r *Route) { r.Type = "oauth" },
		"no access":         func(r *Route) { r.Access, r.Standing = nil, nil },
		"duplicate level":   func(r *Route) { r.Access = []string{"read", "read"} },
		"bad level":         func(r *Route) { r.Access = []string{"Read"} },
		"glob level":        func(r *Route) { r.Access = []string{"*"} },
		"standing outside":  func(r *Route) { r.Standing = []string{"admin"} },
		"long path":         func(r *Route) { r.Path = "o/" + strings.Repeat("r", 200) },
		"other username":    func(r *Route) { r.Username = "build" },
	} {
		r := appRoute()
		change(&r)
		if r.Valid() {
			t.Fatal("accepted " + name)
		}
	}
	c := sample()
	c.Routes = append(c.Routes, appRoute())
	b, _ := json.Marshal(c)
	dir := t.TempDir()
	// The profile check refuses a directory another account could write.
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatal("rejected mixed profile")
	}
}

func TestPolicy(t *testing.T) {
	c := sample()
	old := "path \"trinium/data/git/forgejo/git.example:443/Group/Sub/Repo.git/build/pat\" {\n  capabilities = [\"read\"]\n}\n"
	if c.Policy() != old {
		t.Fatal("stored-PAT policy changed")
	}
	c.Routes = append(c.Routes, appRoute())
	p := c.Policy()
	for _, want := range []string{old,
		"path \"trinium-github/token/example.project.git.read.05fd132a159b\" {\n  capabilities = [\"read\"]\n}\n",
		"path \"trinium/data/requests/machine/+\" {\n  capabilities = [\"create\"]\n}\n",
		"path \"sys/capabilities-self\"", "path \"auth/token/revoke-self\""} {
		if !strings.Contains(p, want) {
			t.Fatal("missing " + want)
		}
	}
	if strings.Contains(p, ".write.") || strings.Contains(p, "*") || strings.Contains(p, "trinium-github/token\"") {
		t.Fatal("standing policy is too wide")
	}
	if c.GrantPolicy() != "trinium-grant.machine" {
		t.Fatal(c.GrantPolicy())
	}
}

type fake struct {
	mu      sync.Mutex
	seen    []string
	inline  []bool
	tokens  []string
	bodies  []string
	replies map[string]func(http.ResponseWriter)
	queue   func(http.ResponseWriter)
}

func reply(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.seen = append(f.seen, r.Method+" "+r.URL.Path)
	f.inline = append(f.inline, r.Header.Get("X-Vault-Inline-Auth-Path") != "")
	f.tokens = append(f.tokens, r.Header.Get("X-Vault-Token"))
	f.bodies = append(f.bodies, string(body))
	f.mu.Unlock()
	if h, ok := f.replies[r.URL.Path]; ok {
		h(w)
		return
	}
	// Request records use a random final segment.
	if strings.HasPrefix(r.URL.Path, "/v1/trinium/data/requests/machine/") {
		if f.queue != nil {
			f.queue(w)
			return
		}
		reply(200, `{"data":{"version":1}}`)(w)
		return
	}
	w.WriteHeader(404)
}

const sessionToken = "s.fixture-session"
const login = `{"auth":{"client_token":"` + sessionToken + `"}}`

func lab(t *testing.T, replies map[string]func(http.ResponseWriter)) (*fake, *session, context.Context) {
	t.Helper()
	f := &fake{replies: replies}
	if _, ok := replies["/v1/auth/approle/login"]; !ok {
		replies["/v1/auth/approle/login"] = reply(200, login)
	}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	c := Config{Address: srv.URL, Role: "machine", Auth: "approle", Protection: "os", Routes: []Route{sample().Routes[0], appRoute()}}
	s, err := connect(c, ca, nil, []byte("fixture-secret-id"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return f, s, ctx
}

func minted(token string, in time.Duration) string {
	return `{"lease_id":"x","data":{"token":"` + token + `","expires_at":"` + time.Now().Add(in).UTC().Format(time.RFC3339) + `"}}`
}

const writePath = "/v1/trinium-github/token/example.project.git.write.05fd132a159b"
const readPath = "/v1/trinium-github/token/example.project.git.read.05fd132a159b"

func TestMintOrderAndSession(t *testing.T) {
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){
		writePath: reply(403, `{"errors":["permission denied"]}`),
		readPath:  reply(200, minted("ghs_fixtureread", time.Hour)),
	})
	got, err := s.mint(ctx, appRoute())
	if err != nil || got != "ghs_fixtureread" {
		t.Fatal(got, err)
	}
	want := []string{"POST /v1/auth/approle/login", "GET " + writePath, "GET " + readPath}
	if strings.Join(f.seen, ",") != strings.Join(want, ",") {
		t.Fatal(f.seen)
	}
	// The login carries credentials in its body only; later calls carry the
	// session token and never the identity. A leased session is not revoked.
	if f.inline[0] || f.inline[1] || f.inline[2] || f.tokens[0] != "" || f.tokens[1] != sessionToken || f.tokens[2] != sessionToken {
		t.Fatal("unexpected authentication headers")
	}
	if !strings.Contains(f.bodies[0], "fixture-secret-id") || strings.Contains(f.bodies[1]+f.bodies[2], "fixture-secret-id") {
		t.Fatal("identity sent to the wrong request")
	}
}

func TestMintPrefersFirstGranted(t *testing.T) {
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){
		writePath: reply(200, minted("ghs_fixturewrite", time.Hour)),
		readPath:  reply(200, minted("ghs_fixtureread", time.Hour)),
	})
	if got, err := s.mint(ctx, appRoute()); err != nil || got != "ghs_fixturewrite" || len(f.seen) != 2 {
		t.Fatal(got, err, f.seen)
	}
}

func TestMintDeniedEndsSession(t *testing.T) {
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){
		writePath:                      reply(403, ""),
		readPath:                       reply(403, ""),
		"/v1/auth/token/revoke-self":   reply(204, ""),
		"/v1/trinium-github/token":     reply(200, minted("ghs_bare", time.Hour)),
		"/v1/trinium-github/token/any": reply(200, minted("ghs_other", time.Hour)),
	})
	if _, err := s.mint(ctx, appRoute()); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if f.seen[len(f.seen)-1] != "POST /v1/auth/token/revoke-self" || len(f.seen) != 4 {
		t.Fatal(f.seen)
	}
}

func TestMintFailsClosed(t *testing.T) {
	long := strings.Repeat("x", 2000)
	for name, first := range map[string]func(http.ResponseWriter){
		"server error":  reply(500, ""),
		"not found":     reply(404, `{"errors":["permission set missing"]}`),
		"expired":       reply(200, minted("ghs_old", -time.Minute)),
		"no expiry":     reply(200, `{"data":{"token":"ghs_x"}}`),
		"empty token":   reply(200, minted("", time.Hour)),
		"spaced token":  reply(200, minted("ghs x", time.Hour)),
		"long token":    reply(200, minted(long, time.Hour)),
		"not json":      reply(200, "ghs_plain"),
		"wrapped reply": reply(200, `{"wrap_info":{"token":"w"}}`),
		"redirect": func(w http.ResponseWriter) {
			w.Header().Set("Location", readPath)
			w.WriteHeader(307)
		},
	} {
		f, s, ctx := lab(t, map[string]func(http.ResponseWriter){
			writePath: first,
			readPath:  reply(200, minted("ghs_fixtureread", time.Hour)),
		})
		got, err := s.mint(ctx, appRoute())
		if err == nil || got != "" || errors.Is(err, ErrDenied) {
			t.Fatal(name, got, err)
		}
		// Only an explicit denial may move on to a lower level.
		for _, call := range f.seen {
			if call == "GET "+readPath {
				t.Fatal(name + " fell through to another level")
			}
		}
		if strings.Contains(err.Error(), "ghs_") {
			t.Fatal("diagnostic exposes a token")
		}
	}
	_, s, ctx := lab(t, map[string]func(http.ResponseWriter){"/v1/auth/approle/login": reply(403, "")})
	if _, err := s.mint(ctx, appRoute()); !errors.Is(err, ErrBackend) {
		t.Fatal(err)
	}
}

func TestRequest(t *testing.T) {
	r := appRoute()
	for name, bad := range map[string]func() (Ask, error){
		"pat route":   func() (Ask, error) { return NewAsk(sample().Routes[0], "read", 60, "") },
		"level":       func() (Ask, error) { return NewAsk(r, "admin", 60, "") },
		"too short":   func() (Ask, error) { return NewAsk(r, "write", 4, "") },
		"long window": func() (Ask, error) { return NewAsk(r, "write", 24*60+1, "") },
		"escape":      func() (Ask, error) { return NewAsk(r, "write", 60, "x\x1b[2J") },
		"newline":     func() (Ask, error) { return NewAsk(r, "write", 60, "a\nb") },
		"non-ascii":   func() (Ask, error) { return NewAsk(r, "write", 60, "café") },
		"long reason": func() (Ask, error) { return NewAsk(r, "write", 60, strings.Repeat("r", 201)) },
	} {
		if _, err := bad(); err == nil {
			t.Fatal("accepted " + name)
		}
	}
	ask, err := NewAsk(r, "write", 45, "merge fix for issue 12")
	if err != nil {
		t.Fatal(err)
	}
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){})
	id, err := s.request(ctx, ask)
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Fatal(id, err)
	}
	if len(f.seen) != 1 || f.seen[0] != "POST /v1/trinium/data/requests/machine/"+id || !f.inline[0] || f.tokens[0] != "" {
		t.Fatal(f.seen, f.inline)
	}
	// The operator's rate limit is reported as such, any other refusal is not.
	f.queue = reply(429, `{"errors":["request path \"trinium/data/requests\": rate limit quota exceeded"]}`)
	if _, err := s.request(ctx, ask); err != ErrBusy {
		t.Fatal("rate limit not reported", err)
	}
	f.queue = reply(403, `{"errors":["permission denied"]}`)
	if _, err := s.request(ctx, ask); err != ErrBackend {
		t.Fatal(err)
	}
	f.queue = nil
	var sent struct {
		Options struct {
			Cas *int `json:"cas"`
		} `json:"options"`
		Data map[string]any `json:"data"`
	}
	if json.Unmarshal([]byte(f.bodies[0]), &sent) != nil || sent.Options.Cas == nil || *sent.Options.Cas != 0 {
		t.Fatal("request is not create-only")
	}
	want := map[string]any{"v": 2.0, "mount": "trinium-github", "set": "example.project.git.write.05fd132a159b", "level": "write",
		"host": "github.com", "path": "example/project.git", "minutes": 45.0, "reason": "merge fix for issue 12"}
	if len(sent.Data) != len(want) {
		t.Fatal(sent.Data)
	}
	for k, v := range want {
		if sent.Data[k] != v {
			t.Fatal(k, sent.Data[k])
		}
	}
	if strings.Contains(f.bodies[0], "fixture-secret-id") {
		t.Fatal("identity stored in request record")
	}
}

func TestAccess(t *testing.T) {
	caps := `{"data":{"trinium-github/token/example.project.git.write.05fd132a159b":["deny"],` +
		`"trinium-github/token/example.project.git.read.05fd132a159b":["read"]}}`
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){
		"/v1/sys/capabilities-self":  reply(200, caps),
		"/v1/auth/token/revoke-self": reply(204, ""),
	})
	grants, err := s.access(ctx)
	if err != nil || len(grants) != 2 {
		t.Fatal(grants, err)
	}
	if grants[0] != (Grant{1, "write", false}) || grants[1] != (Grant{1, "read", true}) {
		t.Fatal(grants)
	}
	// A session is opened, asked once and closed. Nothing is minted.
	want := "POST /v1/auth/approle/login,POST /v1/sys/capabilities-self,POST /v1/auth/token/revoke-self"
	if strings.Join(f.seen, ",") != want || f.tokens[1] != sessionToken {
		t.Fatal(f.seen)
	}
}

func TestPinAndRole(t *testing.T) {
	r := appRoute()
	if p, err := r.Pin("read"); err != nil || len(p.Access) != 1 || p.Access[0] != "read" || len(r.Access) != 2 {
		t.Fatal("pin did not narrow a copy")
	}
	if _, err := r.Pin("admin"); err == nil {
		t.Fatal("pin added a level")
	}
	for _, role := range []string{"Machine", "trinium-grant.other"} {
		c := sample()
		c.Role = role
		c.Routes = append(c.Routes, appRoute())
		b, _ := json.Marshal(c)
		dir := t.TempDir()
		os.Chmod(dir, 0700)
		os.WriteFile(filepath.Join(dir, "config.json"), b, 0600)
		if _, err := Load(dir); err == nil {
			t.Fatal("accepted role " + role)
		}
	}
}

func apiRoute() Route {
	r := appRoute()
	r.Api = []string{"ci", "pr"}
	r.Standing = []string{"read", "ci"}
	return r
}

func TestApiProfile(t *testing.T) {
	r := apiRoute()
	if !r.Valid() || strings.Join(r.Levels(), ",") != "write,read,ci,pr" {
		t.Fatal("api route rejected", r.Levels())
	}
	if !strings.Contains(r.Policy(), r.TokenPath("ci")) || strings.Contains(r.Policy(), r.TokenPath("pr")) {
		t.Fatal(r.Policy())
	}
	for name, change := range map[string]func(*Route){
		"overlap with access": func(r *Route) { r.Api = []string{"read"} },
		"duplicate":           func(r *Route) { r.Api = []string{"ci", "ci"} },
		"malformed":           func(r *Route) { r.Api = []string{"CI"} },
		"too many":            func(r *Route) { r.Api = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} },
		"standing unknown":    func(r *Route) { r.Standing = []string{"issues"} },
	} {
		r := apiRoute()
		change(&r)
		if r.Valid() {
			t.Fatal("accepted " + name)
		}
	}
	pat := sample().Routes[0]
	pat.Api = []string{"ci"}
	if pat.Valid() {
		t.Fatal("stored-token route accepted api levels")
	}
	// The Git helper is never offered an API level, by match or by pin.
	c := Config{Routes: []Route{r}}
	got, err := c.Match(Context{Host: r.Host, Path: r.Path, Username: r.Username})
	if err != nil || strings.Join(got.Access, ",") != "write,read" {
		t.Fatal(got.Access, err)
	}
	if _, err := got.Pin("pr"); err != ErrContext {
		t.Fatal("git path pinned to an api level")
	}
	if _, err := NewAsk(r, "pr", 30, ""); err != nil {
		t.Fatal("api level cannot be requested", err)
	}
}

func TestAcquire(t *testing.T) {
	r := apiRoute()
	good := `{"data":{"token":"ghs_apitoken","expires_at":"2999-01-01T00:00:00Z"}}`
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){"/v1/" + r.TokenPath("pr"): reply(200, good)})
	lease, err := s.acquire(ctx, r, "pr")
	if err != nil || lease.Token != "ghs_apitoken" {
		t.Fatal(err)
	}
	// Exactly the named level was asked for, under a session, and nothing was revoked yet.
	if len(f.seen) != 2 || f.seen[1] != "GET /v1/"+r.TokenPath("pr") || f.tokens[1] == "" {
		t.Fatal(f.seen)
	}
	lease.Release()
	lease.Release()
	if len(f.seen) != 3 || f.seen[2] != "POST /v1/auth/token/revoke-self" || lease.Token != "" {
		t.Fatal("release did not end the session exactly once", f.seen)
	}
	// A refusal ends the unused session and never tries another level.
	f, s, ctx = lab(t, map[string]func(http.ResponseWriter){"/v1/" + r.TokenPath("pr"): reply(403, "")})
	if _, err := s.acquire(ctx, r, "pr"); err != ErrDenied {
		t.Fatal(err)
	}
	if len(f.seen) != 3 || f.seen[2] != "POST /v1/auth/token/revoke-self" {
		t.Fatal(f.seen)
	}
	// A malformed reply fails closed and still ends the session.
	f, s, ctx = lab(t, map[string]func(http.ResponseWriter){"/v1/" + r.TokenPath("pr"): reply(200, `{"data":{"token":"x y","expires_at":"2999-01-01T00:00:00Z"}}`)})
	if _, err := s.acquire(ctx, r, "pr"); err != ErrRecord {
		t.Fatal(err)
	}
	if f.seen[len(f.seen)-1] != "POST /v1/auth/token/revoke-self" {
		t.Fatal(f.seen)
	}
	// Git levels and unknown levels are not API levels.
	for _, lv := range []string{"write", "read", "admin", ""} {
		if _, err := Acquire(t.TempDir(), Config{}, r, lv); err != ErrContext {
			t.Fatal(lv, err)
		}
	}
}

// A server that offers nothing newer than TLS 1.2 is refused before any
// request, so no secret is sent over the older protocol.
func TestRequiresTLS13(t *testing.T) {
	requests := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		io.WriteString(w, login)
	}))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	c := Config{Address: srv.URL, Role: "machine", Auth: "approle", Protection: "os", Routes: []Route{appRoute()}}
	s, err := connect(c, ca, nil, []byte("fixture-secret-id"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.login(ctx); err != ErrBackend {
		t.Fatalf("login over TLS 1.2: %v", err)
	}
	if _, err := s.mint(ctx, appRoute()); err != ErrBackend {
		t.Fatalf("mint over TLS 1.2: %v", err)
	}
	if requests != 0 {
		t.Fatalf("%d request(s) reached a TLS 1.2 server", requests)
	}
}
