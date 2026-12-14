// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package client

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
)

func exclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
func Protect(dir string, raw []byte) error {
	if err := checkProfile(dir); err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > 16384 {
		return errors.New("invalid identity size")
	}
	encrypted, err := seal(raw)
	if err != nil {
		return err
	}
	return exclusive(filepath.Join(dir, "identity.enc"), encrypted)
}

// Enroll emits only a public CSR. The operator signs it using the existing CA.
func Enroll(dir, cn string) ([]byte, error) {
	if !atom.MatchString(cn) {
		return nil, BadConfig
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(raw)
	defer clear(der)
	if err = Protect(dir, raw); err != nil {
		return nil, err
	}
	return makeCSR(key, cn)
}

func identity(dir, mode string) ([]byte, error) {
	if mode == "systemd-runtime" {
		return runtimeIdentity()
	}
	b, err := readFile(filepath.Join(dir, "identity.enc"), 65536)
	if err != nil {
		return nil, err
	}
	return unseal(b)
}

func makeCSR(key crypto.Signer, cn string) ([]byte, error) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), nil
}

// ExistingCSR supports renewal or retry after the protected key was created.
func ExistingCSR(dir, cn string) ([]byte, error) {
	cfg, err := Load(dir)
	if err != nil || cfg.Auth != "cert" || !atom.MatchString(cn) {
		return nil, BadConfig
	}
	raw, err := identity(dir, cfg.Protection)
	if err != nil {
		return nil, ErrIdentity
	}
	defer clear(raw)
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, ErrIdentity
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrIdentity
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, ErrIdentity
	}
	return makeCSR(signer, cn)
}
