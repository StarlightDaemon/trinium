// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import "testing"

func TestDuration(t *testing.T) {
	for text, want := range map[string]int{"5m": 5, "30m": 30, "1440m": 1440, "1h": 60, "24h": 1440, "2": 120} {
		if got, ok := duration(text); !ok || got != want {
			t.Fatal(text, got, ok)
		}
	}
	for _, text := range []string{"", "m", "h", "0", "0h", "4m", "1441m", "25h", "25", "-1h", "+1h", "01h", "1.5h", "1d", " 1h", "1h ", "4611686018427387905h", "99999999999999999999m"} {
		if got, ok := duration(text); ok {
			t.Fatal("accepted", text, got)
		}
	}
	if span(120) != "2 hour(s)" || span(90) != "90 minute(s)" {
		t.Fatal(span(120), span(90))
	}
}
