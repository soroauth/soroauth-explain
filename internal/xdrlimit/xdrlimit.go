// Package xdrlimit decodes untrusted base64 XDR within this project's own
// limits. The CLI decodes every input through it, and so does the snapshot
// pipeline (internal/snapshot), so a committed case is decoded exactly as the
// CLI decodes it: an input the CLI refuses is a case whose snapshot records
// that refusal, not one the snapshot renders and the CLI cannot.
//
// The limits are this project's own guarantee about hostile input, not
// borrowed ones: an entry arrives from whoever sent it, and the bound must not
// move because a dependency's constant did (CLAUDE.md §0).
//
// They match soroauth-go's (main, decode.go:35 MaxDecodeDepth = 64 and
// decode.go:39 MaxDecodeInputBytes = 1 << 20, read at 0a45f4c on 2026-09-28).
// If soroauth-go is ever re-pinned to a release with DecodeAuthorizationEntry,
// add a test asserting the two agree; do not swap one for the other.
package xdrlimit

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/stellar/go-stellar-sdk/xdr"
)

const (
	// MaxDepth bounds XDR nesting during decoding. The SDK's default is 1500
	// (go-xdr xdr3/decode.go:36), far past anything a valid entry needs, and
	// Explain refuses below this anyway (DefaultMaxDepth 32).
	MaxDepth = 64

	// MaxBytes bounds the decoded size of an input: 1 MiB.
	MaxBytes = 1 << 20
)

// ErrLimit marks an input refused by a decode limit, as distinct from input
// that is malformed.
var ErrLimit = errors.New("input exceeds a decode limit")

// MaxEncodedLen is the longest base64 input Decode accepts: the standard
// encoding of MaxBytes.
func MaxEncodedLen() int { return base64.StdEncoding.EncodedLen(MaxBytes) }

// Decode decodes untrusted base64 XDR into v within MaxBytes and MaxDepth.
// what names the input in errors ("entry", "envelope", "preimage").
//
// The length is checked first, before any base64 or XDR work, because
// SafeUnmarshalBase64WithOptions overwrites MaxInputLen with the decoded
// length of whatever it is handed and so can never refuse long input itself
// (go-stellar-sdk v0.9.0 xdr/main.go:68-69; the same ordering argument is
// made in soroauth-go main decode.go:66-68).
func Decode(what, encoded string, v any) error {
	if encoded == "" {
		return fmt.Errorf("decode %s: input is empty", what)
	}
	if len(encoded) > MaxEncodedLen() {
		return fmt.Errorf("decode %s: %d base64 bytes exceeds the %d-byte decoded limit: %w",
			what, len(encoded), MaxBytes, ErrLimit)
	}
	err := xdr.SafeUnmarshalBase64WithOptions(encoded, v, xdr.DecodeOptions{MaxDepth: MaxDepth})
	if errors.Is(err, xdr.ErrMaxDecodingDepthReached) {
		return fmt.Errorf("decode %s: nesting exceeds the %d-level limit: %w", what, MaxDepth, ErrLimit)
	}
	if err != nil {
		return fmt.Errorf("decode %s: %w", what, err)
	}
	return nil
}
