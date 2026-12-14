// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sample() Config {
	return Config{Address: "https://bao.example:8200", Role: "machine", Auth: "cert", Protection: "os",
		Routes: []Route{{Provider: "forgejo", Host: "git.example:443", Path: "Group/Sub/Repo.git", Username: "build"}}}
}
func TestExactContext(t *testing.T) {
	c := sample()
	q, err := Parse(strings.NewReader("protocol=https\r\nhost=git.example:443\r\npath=Group/Sub/Repo.git\r\nusername=build\r\nwwwauth[]=Basic\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Match(q)
	if err != nil || r.Key() != "git/forgejo/git.example:443/Group/Sub/Repo.git/build/pat" {
		t.Fatal("incorrect mapping")
	}
	for _, s := range []string{"group/Sub/Repo.git", "Group/Sub/Repo", "Group/Sub/Repo.git/child", "Group%2fSub/Repo.git"} {
		q.Path = s
		if _, err := c.Match(q); err == nil {
			t.Fatal("unexpected match")
		}
	}
}
func TestInvalidProtocol(t *testing.T) {
	valid := "protocol=https\nhost=forge.example\npath=one/two\nusername=user\n"
	for _, s := range []string{strings.Replace(valid, "https", "http", 1), valid + "url=https://other/\n", valid + "password=x\n",
		valid + "path=other\n", valid + "host=foo\rbar\n", valid + "x\x00=y\n", "protocol=https\n", "username=\n", strings.Repeat("x", 100000)} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Fatal("accepted invalid request")
		}
	}
}
func TestConfig(t *testing.T) {
	for _, bad := range []string{"HTTP://bao", "https://bao/", "https://user@bao", "https://example:00080", "https://host?x",
		"https://foo_abc", "https://127.01.1.1", "https://host#frag", "https://host:65536"} {
		c := sample()
		c.Address = bad
		dir := t.TempDir()
		b, _ := json.Marshal(c)
		if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil {
			t.Fatal("accepted invalid address")
		}
	}
	for _, path := range []string{"/a/b", "a/b/", "a//b", "a/..", "a/%2f", "a/?", "a/*", "a/\u00e9", "a/\\b", "a/+", "a/b\n"} {
		r := sample().Routes[0]
		r.Path = path
		if r.Valid() {
			t.Fatal("accepted unsafe policy path")
		}
	}
	c := sample()
	c.Routes = append(c.Routes, c.Routes[0])
	b, _ := json.Marshal(c)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.json"), b, 0600)
	if _, err := Load(dir); err == nil {
		t.Fatal("accepted duplicate context")
	}
}
func TestSharedRouteNeedsUser(t *testing.T) {
	r := sample().Routes[0]
	other := r
	other.Username = "another"
	var b bytes.Buffer
	WriteGitConfig(&b, []Route{r, other})
	if strings.Contains(b.String(), "username =") || strings.Count(b.String(), "helper = trinium") != 1 {
		t.Fatal("ambiguous default user or duplicate chain")
	}
}
func FuzzProtocol(f *testing.F) {
	f.Add("protocol=https\nhost=h\npath=a/b\nusername=u\n\n")
	f.Fuzz(func(t *testing.T, s string) {
		q, err := Parse(strings.NewReader(s))
		if err == nil {
			if q.Host == "" || q.Path == "" || q.Username == "" {
				t.Fatal("incomplete context")
			}
		}
	})
}
