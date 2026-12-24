// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

package signaturehash

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/crypto/hash"
	"github.com/pion/dtls/v4/pkg/crypto/signature"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSA87Scheme(t *testing.T) {
	mldsa87 := Algorithm{Hash: hash.MLDSA, Signature: signature.MLDSA87}

	var parsed Algorithm
	require.NoError(t, parsed.Unmarshal(SchemeMLDSA87))
	assert.Equal(t, mldsa87, parsed)
	assert.Equal(t, []byte{0x09, 0x06}, parsed.Marshal())
	// Only the full 0x0906 code point is ML-DSA-87; its bytes must not pair with others.
	for _, scheme := range []tls.SignatureScheme{0x0406, 0x0903, 0x0907, 0x0904, 0x0905} {
		assert.Error(t, (&Algorithm{}).Unmarshal(scheme), "%#04x", uint16(scheme))
	}

	assert.NotContains(t, Algorithms(), mldsa87, "ML-DSA must stay out of the default list")
	defaults, err := ParseSignatureSchemes(nil, false)
	require.NoError(t, err)
	assert.NotContains(t, defaults, mldsa87)

	key87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	offered := []Algorithm{{hash.SHA256, signature.ECDSA}, mldsa87}

	selected, err := SelectSignatureScheme(offered, key87, protocol.Version1_3)
	require.NoError(t, err)
	assert.Equal(t, mldsa87, selected)
	_, err = SelectSignatureScheme(offered, key87, protocol.Version1_2)
	assert.ErrorIs(t, err, dtlserrors.ErrNoAvailableSignatureSchemes, "ML-DSA is DTLS 1.3 only")
	_, err = SelectSignatureScheme(offered, key44, protocol.Version1_3)
	assert.ErrorIs(t, err, dtlserrors.ErrNoAvailableSignatureSchemes, "0x0906 requires ML-DSA-87")
	_, err = SelectSignatureScheme(Algorithms(), key87, protocol.Version1_3)
	assert.ErrorIs(t, err, dtlserrors.ErrNoAvailableSignatureSchemes, "not selectable without opt-in")

	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key87.Public(), key87)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	fromCert, err := FromCertificate(cert)
	require.NoError(t, err)
	assert.Equal(t, mldsa87, fromCert)
}
