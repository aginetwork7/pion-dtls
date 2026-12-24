// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

package handshakecrypto_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	dtlscrypto "github.com/pion/dtls/v4/internal/handshakecrypto"
	"github.com/pion/dtls/v4/pkg/crypto/hash"
	"github.com/pion/dtls/v4/pkg/crypto/signature"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMLDSA87CertificateVerify(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	certificates := [][]byte{der}
	transcript := []byte("transcript")

	signed, err := dtlscrypto.GenerateCertificateVerify(transcript, key, hash.MLDSA, signature.MLDSA87)
	require.NoError(t, err)
	assert.Len(t, signed, mldsa.MLDSA87SignatureSize)
	// draft-ietf-tls-mldsa: pure ML-DSA over the message with an empty context.
	require.NoError(t, mldsa.Verify(key.PublicKey(), transcript, signed, nil))

	assert.NoError(t, dtlscrypto.VerifyCertificateVerify(transcript, hash.MLDSA, signature.MLDSA87, signed, certificates, protocol.Version1_3))
	assert.ErrorIs(t, dtlscrypto.VerifyCertificateVerify(transcript, hash.MLDSA, signature.MLDSA87, signed, certificates, protocol.Version1_2),
		dtlserrors.ErrInvalidSignatureAlgorithm)
	assert.ErrorIs(t, dtlscrypto.VerifyCertificateVerify([]byte("tampered"), hash.MLDSA, signature.MLDSA87, signed, certificates, protocol.Version1_3),
		dtlserrors.ErrKeySignatureMismatch)
	assert.ErrorIs(t, dtlscrypto.VerifyCertificateVerify(transcript, hash.SHA256, signature.ECDSA, signed, certificates, protocol.Version1_3),
		dtlserrors.ErrInvalidSignatureAlgorithm)

	key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	_, err = dtlscrypto.GenerateCertificateVerify(transcript, key44, hash.MLDSA, signature.MLDSA87)
	assert.ErrorIs(t, err, dtlserrors.ErrInvalidSignatureAlgorithm)
}
