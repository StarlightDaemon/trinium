// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bytes"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// plain is the only text a validated name may contain. It has no quote,
// space, line break, backslash or OpenBao path wildcard (* and +), so a
// name cannot change the meaning of the Git configuration, policy or
// request path it is written into.
var plain = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)

// Whatever Git or another program sends, the parser must not crash, and a
// request it accepts must be complete and free of line breaks.
func FuzzParse(f *testing.F) {
	f.Add([]byte("protocol=https\nhost=forge.example\npath=one/two\nusername=user\n\n"))
	f.Add([]byte("protocol=https\r\nhost=git.example:443\r\npath=Group/Sub/Repo.git\r\nusername=build\r\nwwwauth[]=Basic\r\n\r\n"))
	f.Add([]byte("capability[]=authtype\nstate[]=x\nprotocol=https\nhost=h\npath=p\nusername=u\n"))
	f.Add([]byte("protocol=https\nhost=a\nhost=b\npath=p\nusername=u\n"))
	f.Add([]byte("protocol=http\nhost=h\npath=p\nusername=u\npassword=x\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := Parse(bytes.NewReader(in))
		if err != nil {
			return
		}
		for _, v := range []string{c.Host, c.Path, c.Username} {
			if v == "" || strings.ContainsAny(v, "\n\r\x00") || len(v) > 8192 {
				t.Fatalf("accepted an unsafe field %q", v)
			}
		}
		// An accepted request is one the configuration could name exactly.
		for _, line := range []string{"host=" + c.Host, "path=" + c.Path, "username=" + c.Username, "protocol=https"} {
			if !bytes.Contains(in, []byte(line)) {
				t.Fatalf("accepted a field that was not sent: %q", line)
			}
		}
	})
}

func list(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// A route that passes validation is written into Git configuration, an
// OpenBao policy and server paths. Every name in it must be plain text.
func FuzzRouteValid(f *testing.F) {
	f.Add("forgejo", "git.example:443", "Group/Sub/Repo.git", "build", "", "", "", "", "")
	f.Add("github", "github.com", "example/project.git", "x-access-token", "app", "write,read", "read", "read", "issues")
	f.Add("github", "github.com", "example/project", "x-access-token", "app", "read", "", "", "")
	f.Add("github", "github.com", "a/../b", "x-access-token", "pat", "", "", "", "")
	f.Add("github", "git hub.com", "a/b\n[core]", "x\"y", "app", "read,*", "+", "read", "read")
	f.Fuzz(func(t *testing.T, provider, host, path, user, kind, access, standing, fetch, api string) {
		r := Route{Provider: provider, Host: host, Path: path, Username: user, Type: kind,
			Access: list(access), Standing: list(standing), Fetch: list(fetch), Api: list(api)}
		if !r.Valid() {
			return
		}
		names := append([]string{r.Provider, r.Host, r.Path, r.Username}, r.Levels()...)
		names = append(append(names, r.Standing...), r.Fetch...)
		for _, s := range names {
			if !plain.MatchString(s) {
				t.Fatalf("valid route holds an unsafe name %q", s)
			}
		}
		if strings.ContainsAny(r.Provider+r.Username+strings.Join(r.Levels(), ""), "/:") {
			t.Fatal("a single name holds a separator")
		}
		for _, part := range strings.Split(r.Path, "/") {
			if part == "" || part[0] == '.' || part[0] == '-' {
				t.Fatalf("valid route holds an unsafe path part %q", part)
			}
		}
		if r.Username == PushUser {
			t.Fatal("the reserved push name was accepted as a user name")
		}
		if !r.App() && len(r.Levels())+len(r.Standing)+len(r.Fetch) != 0 {
			t.Fatal("a stored-token route holds access levels")
		}
		for _, lv := range append(append([]string{}, r.Standing...), r.Fetch...) {
			if !contains(r.Levels(), lv) {
				t.Fatalf("level %q is not one of the route's levels", lv)
			}
		}
		// The managed Git configuration has a fixed shape per route.
		var out bytes.Buffer
		WriteGitConfig(&out, []Route{r})
		want := 12
		if r.Split() {
			want += 2
		}
		if got := strings.Count(out.String(), "\n"); got != want {
			t.Fatalf("Git configuration has %d lines, want %d:\n%s", got, want, out.String())
		}
		if strings.Contains(r.Policy(), "*") || strings.Contains(r.Policy(), "+") {
			t.Fatal("policy holds a wildcard")
		}
	})
}

// An accepted server or host name is exactly the host part of an address.
func FuzzAuthority(f *testing.F) {
	for _, s := range []string{"bao.example:8200", "github.com", "127.0.0.1", "127.01.1.1", "user@bao", "host:00080", "a_b", "host/x", "[::1]:8200", "xn--bcher-kva.example"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !authority(s) {
			return
		}
		if !plain.MatchString(s) || strings.Contains(s, "/") {
			t.Fatalf("accepted an unsafe authority %q", s)
		}
		u, err := url.Parse("https://" + s)
		if err != nil || u.Host != s || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("accepted %q, which does not parse back to itself", s)
		}
	})
}
