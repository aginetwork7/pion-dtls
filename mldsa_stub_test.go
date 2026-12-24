// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !go1.27

package dtls

import (
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/pion/dtls/v4/pkg/crypto/signaturehash"
	"github.com/stretchr/testify/assert"
)

// Without crypto/mldsa (Go < 1.27) opting in to ML-DSA must fail loudly at setup.
func TestMLDSA87OptInUnsupportedBeforeGo127(t *testing.T) {
	clientTransport, serverTransport := packetPipe()
	t.Cleanup(func() { _ = clientTransport.Close(); _ = serverTransport.Close() })
	_, err := Server(serverTransport, serverTransport.RemoteAddr(), WithSignatureSchemes(signaturehash.SchemeMLDSA87))
	assert.ErrorIs(t, err, dtlserrors.ErrMLDSAUnsupported)
	_, err = Client(clientTransport, clientTransport.RemoteAddr(), WithSignatureSchemes(signaturehash.SchemeMLDSA87))
	assert.ErrorIs(t, err, dtlserrors.ErrMLDSAUnsupported)
}
