// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

var ErrContext = errors.New("credential context refused")

type Context struct{ Host, Path, Username string }

func Parse(r io.Reader) (Context, error) {
	var c Context
	seen := map[string]bool{}
	in := bufio.NewReaderSize(r, 8192)
	total := 0
	for {
		line, err := in.ReadSlice('\n')
		total += len(line)
		if total > 65536 {
			return c, ErrContext
		}
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return c, ErrContext
		}
		s := strings.TrimSuffix(string(line), "\n")
		s = strings.TrimSuffix(s, "\r")
		if s == "" {
			break
		}
		if strings.ContainsAny(s, "\r\x00") {
			return c, ErrContext
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return c, ErrContext
		}
		switch k {
		case "wwwauth[]", "capability[]", "state[]":
			continue
		case "protocol", "host", "path", "username":
			if seen[k] || v == "" {
				return c, ErrContext
			}
			seen[k] = true
		default:
			return c, ErrContext
		}
		switch k {
		case "protocol":
			if v != "https" {
				return c, ErrContext
			}
		case "host":
			c.Host = v
		case "path":
			c.Path = v
		case "username":
			c.Username = v
		}
	}
	if !seen["protocol"] || !seen["host"] || !seen["path"] || !seen["username"] {
		return c, ErrContext
	}
	return c, nil
}

func (c Config) Match(q Context) (Route, error) {
	for _, r := range c.Routes {
		if q.Host != r.Host || q.Path != r.Path {
			continue
		}
		if q.Username == r.Username {
			if r.Split() {
				r.Access = r.Fetch
			}
			return r, nil
		}
		// Git names the push address of a split route with PushUser. A push
		// may ask only for the levels ordinary operations cannot, so a closed
		// window is reported here instead of as a refusal by the provider.
		if q.Username == PushUser && r.Split() {
			var rest []string
			for _, lv := range r.Access {
				if !contains(r.Fetch, lv) {
					rest = append(rest, lv)
				}
			}
			r.Access = rest
			return r, nil
		}
	}
	return Route{}, ErrContext
}
