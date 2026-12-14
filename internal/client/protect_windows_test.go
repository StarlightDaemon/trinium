// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bytes"
	"testing"
)

func TestUserDPAPI(t *testing.T) {
	raw := []byte("synthetic-account-identity")
	cipher, err := seal(raw)
	if err != nil {
		t.Fatal("DPAPI encryption failed")
	}
	if bytes.Contains(cipher, raw) {
		t.Fatal("plaintext in protected blob")
	}
	plain, err := unseal(cipher)
	if err != nil || !bytes.Equal(plain, raw) {
		t.Fatal("DPAPI round trip failed")
	}
	cipher[len(cipher)-1] ^= 1
	if _, err := unseal(cipher); err == nil {
		t.Fatal("accepted damaged blob")
	}
}
