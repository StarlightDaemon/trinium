// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	type result struct {
		ok   bool
		want string
	}
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		status int
		body   string
		result
	}{
		"healthy": {200, fmt.Sprintf(`{"initialized":true,"sealed":false,"version":"2.7.3","server_time_utc":%d}`, now), result{true, "ok server|ok clock"}},
		"standby": {429, fmt.Sprintf(`{"initialized":true,"sealed":false,"version":"2.7.3","server_time_utc":%d}`, now), result{true, "ok server|ok clock"}},
		"skewed":  {200, fmt.Sprintf(`{"initialized":true,"sealed":false,"version":"2.7.3","server_time_utc":%d}`, now-600), result{true, "ok server|warn clock"}},
		"sealed":  {503, fmt.Sprintf(`{"initialized":true,"sealed":true,"version":"2.7.3","server_time_utc":%d}`, now), result{false, "FAIL server"}},
		"garbage": {200, `<html>`, result{false, "FAIL server"}},
		"hostile": {200, fmt.Sprintf(`{"initialized":true,"sealed":false,"version":"2.7.3\u001b[2J;rm","server_time_utc":%d}`, now), result{true, "ok server|ok clock"}},
	} {
		f, s, ctx := lab(t, map[string]func(http.ResponseWriter){"/v1/sys/health": reply(c.status, c.body)})
		var got []string
		var detail string
		ok := s.health(ctx, func(n, st, d string) { got = append(got, st+" "+n); detail += d })
		if ok != c.ok || strings.Join(got, "|") != c.want {
			t.Fatal(name, ok, got)
		}
		if strings.ContainsAny(detail, "\x1b;") && name == "hostile" {
			t.Fatal("server text reached the terminal unfiltered: " + detail)
		}
		// The status check is unauthenticated and never inline.
		if len(f.seen) != 1 || f.tokens[0] != "" || f.inline[0] {
			t.Fatal(name, f.seen)
		}
	}
}
