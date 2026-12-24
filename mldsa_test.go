// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build go1.27

package dtls

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/crypto/elliptic"
	"github.com/pion/dtls/v4/pkg/crypto/selfsign"
	"github.com/pion/dtls/v4/pkg/crypto/signaturehash"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
	"github.com/pion/dtls/v4/pkg/protocol/extension"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mldsaTestServerName = "mldsa.test"

// mldsaSelfSigned returns a self-signed certificate whose key and signature are ML-DSA with params.
func mldsaSelfSigned(t *testing.T, params mldsa.Parameters) tls.Certificate {
	t.Helper()

	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: mldsaTestServerName},
		DNSNames:     []string{mldsaTestServerName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},

		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// mldsaHandshake runs DTLS 1.3 + X25519MLKEM768-only handshakes over an in-memory
// pipe and returns both handshake errors.
func mldsaHandshake(t *testing.T, clientOptions []ClientOption, serverOptions []ServerOption) (*Conn, *Conn, error, error) {
	t.Helper()

	for _, option := range []Option{
		WithMinVersion(protocol.Version1_3), WithMaxVersion(protocol.Version1_3),
		WithEllipticCurves(elliptic.X25519MLKEM768),
	} {
		clientOptions = append(clientOptions, option)
		serverOptions = append(serverOptions, option)
	}

	clientTransport, serverTransport := packetPipe()
	t.Cleanup(func() { _ = clientTransport.Close(); _ = serverTransport.Close() })
	client, err := Client(clientTransport, clientTransport.RemoteAddr(), clientOptions...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err := Server(serverTransport, serverTransport.RemoteAddr(), serverOptions...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clientErr, serverErr := make(chan error, 1), make(chan error, 1)
	go func() { clientErr <- client.HandshakeContext(ctx) }()
	go func() { serverErr <- server.HandshakeContext(ctx) }()

	return client, server, <-clientErr, <-serverErr
}

// offeredSignatureSchemes records the signature_algorithms the client puts on the wire.
func offeredSignatureSchemes(offered *[]uint16) ClientOption {
	return WithClientHelloMessageHook(func(hello handshake.MessageClientHello) handshake.Message {
		for _, ext := range hello.Extensions {
			if algorithms, ok := ext.(*extension.SignatureAlgorithms); ok {
				*offered = slices.Clone(algorithms.Schemes)
			}
		}

		return &hello
	})
}

func TestMLDSA87Handshake(t *testing.T) {
	serverCert := mldsaSelfSigned(t, mldsa.MLDSA87())
	roots := x509.NewCertPool()
	roots.AddCert(serverCert.Leaf)
	enable := WithSignatureSchemes(signaturehash.SchemeMLDSA87, tls.ECDSAWithP256AndSHA256)

	var offered []uint16
	client, server, clientErr, serverErr := mldsaHandshake(t,
		[]ClientOption{enable, WithRootCAs(roots), WithServerName(mldsaTestServerName), offeredSignatureSchemes(&offered)},
		[]ServerOption{enable, WithCertificates(serverCert)})
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)

	assert.Equal(t, []uint16{0x0906, 0x0403}, offered)
	state, ok := client.ConnectionState()
	require.True(t, ok)
	assert.Equal(t, protocol.Version1_3, state.NegotiatedVersion())
	assert.Equal(t, serverCert.Certificate, state.PeerCertificates)

	_, err := client.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 16)
	n, err := server.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf[:n]))
}

func TestMLDSA87DefaultOff(t *testing.T) {
	t.Run("ClientHello offers the unchanged default list", func(t *testing.T) {
		var offered []uint16
		ecdsaCert, err := selfsign.GenerateSelfSigned()
		require.NoError(t, err)
		_, _, clientErr, serverErr := mldsaHandshake(t,
			[]ClientOption{WithInsecureSkipVerify(true), offeredSignatureSchemes(&offered)},
			[]ServerOption{WithCertificates(ecdsaCert)})
		require.NoError(t, clientErr)
		require.NoError(t, serverErr)

		// The default signature_algorithms of upstream pion/dtls v4.0.3.
		assert.Equal(t, []uint16{0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601}, offered)
		assert.NotContains(t, offered, uint16(signaturehash.SchemeMLDSA87))
	})

	t.Run("ML-DSA key is rejected without opt-in", func(t *testing.T) {
		clientTransport, serverTransport := packetPipe()
		t.Cleanup(func() { _ = clientTransport.Close(); _ = serverTransport.Close() })
		_, err := Server(serverTransport, serverTransport.RemoteAddr(), WithCertificates(mldsaSelfSigned(t, mldsa.MLDSA87())))
		assert.ErrorIs(t, err, dtlserrors.ErrInvalidPrivateKey)
	})

	t.Run("ML-DSA-44 key is rejected even with opt-in", func(t *testing.T) {
		clientTransport, serverTransport := packetPipe()
		t.Cleanup(func() { _ = clientTransport.Close(); _ = serverTransport.Close() })
		_, err := Server(serverTransport, serverTransport.RemoteAddr(), WithCertificates(mldsaSelfSigned(t, mldsa.MLDSA44())),
			WithSignatureSchemes(signaturehash.SchemeMLDSA87))
		assert.ErrorIs(t, err, dtlserrors.ErrInvalidPrivateKey)
	})
}

// An opted-in server whose only certificate is ML-DSA-87 cannot authenticate to a
// default client; both ends must see a distinguishable insufficient_security alert.
func TestMLDSA87PeerWithoutSupport(t *testing.T) {
	enable := WithSignatureSchemes(signaturehash.SchemeMLDSA87, tls.ECDSAWithP256AndSHA256)
	_, _, clientErr, serverErr := mldsaHandshake(t,
		[]ClientOption{WithInsecureSkipVerify(true)},
		[]ServerOption{enable, WithCertificates(mldsaSelfSigned(t, mldsa.MLDSA87()))})

	require.ErrorIs(t, serverErr, dtlserrors.ErrNoAvailableSignatureSchemes)
	var received *alertError
	require.True(t, errors.As(clientErr, &received), "client error %v is not an alert", clientErr)
	assert.Equal(t, alert.Fatal, received.Level)
	assert.Equal(t, alert.InsufficientSecurity, received.Description)
}
