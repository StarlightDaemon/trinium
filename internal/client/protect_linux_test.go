// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestEnvelopeProtection(t *testing.T) {
	cases := map[string]bool{
		"ef4ac13679a9480ea7db68897f9f165d": true,
		"adbc4ca3efb64201ba881b6f2e4095ea": true,
		"55b9ed1d38594d43a8319d2ebb332ac6": false,
		"058469daf6f54324800549da0f8ea2fb": false,
		"00":                               false,
	}
	for id, want := range cases {
		raw, err := hex.DecodeString(id)
		if err != nil {
			t.Fatal(err)
		}
		data := []byte(base64.StdEncoding.EncodeToString(raw))
		if protectedEnvelope(data) != want {
			t.Fatalf("unexpected decision for format %s", id)
		}
	}
}
