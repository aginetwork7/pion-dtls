// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !go1.27

// Package mldsasig isolates crypto/mldsa (Go 1.27+). This is the stub for older
// toolchains: ML-DSA is unsupported and opting in fails with ErrMLDSAUnsupported.
package mldsasig

import (
	"crypto"
	"crypto/x509"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
)

// Supported reports whether this build can use ML-DSA: crypto/mldsa needs Go 1.27.
const Supported = false

// Inspect always reports false: ML-DSA keys cannot exist before Go 1.27.
func Inspect(crypto.PublicKey) (isMLDSA, is87 bool) { return false, false }

// Verify always fails: ML-DSA is unsupported before Go 1.27.
func Verify(crypto.PublicKey, []byte, []byte) error { return dtlserrors.ErrMLDSAUnsupported }

// IsMLDSA87Certificate always reports false: ML-DSA is unsupported before Go 1.27.
func IsMLDSA87Certificate(x509.SignatureAlgorithm) bool { return false }
