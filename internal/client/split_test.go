// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func splitRoute() Route {
	r := appRoute()
	r.Fetch = []string{"read"}
	return r
}

func TestSplitProfile(t *testing.T) {
	if !splitRoute().Valid() || !splitRoute().Split() || appRoute().Split() {
		t.Fatal("split route rejected or misreported")
	}
	for name, change := range map[string]func(*Route){
		"fetch outside access": func(r *Route) { r.Fetch = []string{"admin"} },
		"fetch covers access":  func(r *Route) { r.Fetch = []string{"write", "read"} },
		"duplicate fetch":      func(r *Route) { r.Fetch = []string{"read", "read"} },
		"malformed fetch":      func(r *Route) { r.Fetch = []string{"Read"} },
		"path without .git":    func(r *Route) { r.Path = "example/project" },
	} {
		r := splitRoute()
		change(&r)
		if r.Valid() {
			t.Fatal("accepted " + name)
		}
	}
	pat := sample().Routes[0]
	pat.Fetch = []string{"read"}
	if pat.Valid() {
		t.Fatal("stored-token route accepted fetch levels")
	}
	pat = sample().Routes[0]
	pat.Username = PushUser
	if pat.Valid() {
		t.Fatal("reserved push user accepted as an account name")
	}
}

func TestSplitMatch(t *testing.T) {
	plain, split := appRoute(), splitRoute()
	c := Config{Routes: []Route{split}}
	q := Context{Host: split.Host, Path: split.Path, Username: split.Username}
	got, err := c.Match(q)
	if err != nil || len(got.Access) != 1 || got.Access[0] != "read" {
		t.Fatal("ordinary operation is not limited to fetch levels", got.Access, err)
	}
	q.Username = PushUser
	got, err = c.Match(q)
	if err != nil || len(got.Access) != 1 || got.Access[0] != "write" || got.Username != "x-access-token" {
		t.Fatal("push address did not select the remaining levels", got.Access, got.Username, err)
	}
	// The stored route is not changed by matching.
	if len(c.Routes[0].Access) != 2 {
		t.Fatal("match modified the profile")
	}
	// Without a split the push name is an unknown account.
	if _, err := (Config{Routes: []Route{plain}}).Match(q); err != ErrContext {
		t.Fatal("push user matched a route that is not split")
	}
	q.Path = "example/other.git"
	if _, err := c.Match(q); err != ErrContext {
		t.Fatal("push user matched another repository")
	}
	// A stored-token account on the same repository is unaffected and the
	// push name still reaches only the split route.
	pat := Route{Provider: "github", Host: split.Host, Path: split.Path, Username: "build-account"}
	both := Config{Routes: []Route{pat, split}}
	got, err = both.Match(Context{Host: split.Host, Path: split.Path, Username: PushUser})
	if err != nil || !got.App() || len(got.Access) != 1 || got.Access[0] != "write" {
		t.Fatal(got, err)
	}
	if got, err = both.Match(Context{Host: split.Host, Path: split.Path, Username: "build-account"}); err != nil || got.App() {
		t.Fatal(got, err)
	}
	// A pin can only narrow within what the operation was offered.
	fetch, _ := c.Match(Context{Host: split.Host, Path: split.Path, Username: split.Username})
	if _, err := fetch.Pin("write"); err != ErrContext {
		t.Fatal("pin widened a fetch to a push level")
	}
	if pinned, err := fetch.Pin("read"); err != nil || len(pinned.Access) != 1 {
		t.Fatal(pinned, err)
	}
}

// A push during a closed window ends with the helper's own refusal and
// never falls back to a read token.
func TestSplitPushDenied(t *testing.T) {
	split := splitRoute()
	c := Config{Routes: []Route{split}}
	push, _ := c.Match(Context{Host: split.Host, Path: split.Path, Username: PushUser})
	f, s, ctx := lab(t, map[string]func(http.ResponseWriter){
		"/v1/" + split.TokenPath("write"): reply(403, ""),
	})
	if _, err := s.mint(ctx, push); err != ErrDenied {
		t.Fatal(err)
	}
	for _, seen := range f.seen {
		if strings.Contains(seen, split.SetName("read")) {
			t.Fatal("push asked for a read token")
		}
	}
}

func TestSplitGitConfig(t *testing.T) {
	var b bytes.Buffer
	WriteGitConfig(&b, []Route{splitRoute()})
	want := "[url \"https://trinium-push@github.com/example/project.git\"]\n    pushInsteadOf = https://github.com/example/project.git\n"
	if !strings.Contains(b.String(), want) {
		t.Fatal(b.String())
	}
	b.Reset()
	WriteGitConfig(&b, []Route{appRoute()})
	if strings.Contains(b.String(), "pushInsteadOf") {
		t.Fatal("push address written for a route that is not split")
	}
}
