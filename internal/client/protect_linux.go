// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func creds(data []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-creds", args...)
	cmd.Stdin = bytes.NewReader(data)
	return cmd.Output()
}

// systemd's non-root credential service selects its own wrapping scheme.
// Require a user-scoped host+TPM2 format before writing or accepting a blob.
// IDs are defined in systemd v257 src/shared/creds-util.h; systemd verifies
// the authenticated envelope, name and user binding during decryption.
func protectedEnvelope(b []byte) bool {
	var id [16]byte
	decoder := base64.NewDecoder(base64.StdEncoding, bytes.NewReader(b))
	if _, err := io.ReadFull(decoder, id[:]); err != nil {
		return false
	}
	switch hex.EncodeToString(id[:]) {
	case "ef4ac13679a9480ea7db68897f9f165d", "adbc4ca3efb64201ba881b6f2e4095ea":
		return true
	}
	return false
}
func seal(b []byte) ([]byte, error) {
	out, err := creds(b, "--user", "--name=trinium-identity", "encrypt", "-", "-")
	if err != nil || !protectedEnvelope(out) {
		return nil, ErrIdentity
	}
	return out, nil
}
func unseal(b []byte) ([]byte, error) {
	if !protectedEnvelope(b) {
		return nil, ErrIdentity
	}
	return creds(b, "--user", "--name=trinium-identity", "--newline=no", "decrypt", "-", "-")
}
func runtimeIdentity() ([]byte, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return nil, BadConfig
	}
	fd, err := unix.Open(filepath.Join(dir, "trinium-identity"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "runtime credential")
	defer f.Close()
	var fs unix.Statfs_t
	var st unix.Stat_t
	if unix.Fstatfs(fd, &fs) != nil || unix.Fstat(fd, &st) != nil || (fs.Type != unix.TMPFS_MAGIC && fs.Type != unix.RAMFS_MAGIC) || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe runtime credential")
	}
	return limited(f, 16384)
}

// The surrounding account home must also be private. Reject shared write
// access and symlinks on the managed profile and its security-critical files.
func checkProfile(dir string) error {
	for _, name := range []string{"", "config.json", "ca.pem", "client.pem", "identity.enc"} {
		var st unix.Stat_t
		err := unix.Lstat(filepath.Join(dir, name), &st)
		if err == unix.ENOENT && name != "" {
			continue
		}
		expected := uint32(unix.S_IFREG)
		if name == "" {
			expected = unix.S_IFDIR
		}
		if err != nil || st.Mode&unix.S_IFMT != expected || st.Mode&0022 != 0 || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
			return BadConfig
		}
	}
	return nil
}
