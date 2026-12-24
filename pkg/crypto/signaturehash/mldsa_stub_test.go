// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

//go:build !go1.27

package signaturehash

import (
	"crypto/tls"
	"testing"

	dtlserrors "github.com/pion/dtls/v4/internal/errors"
	"github.com/stretchr/testify/assert"
)

func TestMLDSA87UnsupportedBeforeGo127(t *testing.T) {
	assert.ErrorIs(t, (&Algorithm{}).Unmarshal(SchemeMLDSA87), dtlserrors.ErrMLDSAUnsupported)
	_, err := ParseSignatureSchemes([]tls.SignatureScheme{SchemeMLDSA87}, false)
	assert.ErrorIs(t, err, dtlserrors.ErrMLDSAUnsupported)
}
