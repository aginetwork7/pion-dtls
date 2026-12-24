// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

// Package mldsasig isolates crypto/mldsa, which only exists since Go 1.27,
// so the module can keep its older go line. Toolchains older than Go 1.27
// build mldsasig_stub.go instead, and ML-DSA is then unsupported.
package mldsasig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
)

// Supported reports whether this build can use ML-DSA.
const Supported = true

// Inspect reports whether publicKey is an ML-DSA key and whether it is ML-DSA-87.
func Inspect(publicKey crypto.PublicKey) (isMLDSA, is87 bool) {
	key, ok := publicKey.(*mldsa.PublicKey)
	if !ok {
		return false, false
	}

	return true, key.Parameters() == mldsa.MLDSA87()
}

// Verify verifies pure ML-DSA over message with an empty context, as
// draft-ietf-tls-mldsa requires.
func Verify(publicKey crypto.PublicKey, message, signature []byte) error {
	key, ok := publicKey.(*mldsa.PublicKey)
	if !ok {
		return dtlserrors.ErrInvalidSignatureAlgorithm
	}
	if err := mldsa.Verify(key, message, signature, nil); err != nil {
		return dtlserrors.ErrKeySignatureMismatch
	}

	return nil
}

// IsMLDSA87Certificate reports whether a certificate is signed with ML-DSA-87.
func IsMLDSA87Certificate(algorithm x509.SignatureAlgorithm) bool {
	return algorithm == x509.MLDSA87
}
