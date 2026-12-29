package explain

import (
	"encoding/hex"
	"fmt"

	soroauth "github.com/soroauth/soroauth-go"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"
)

// Preimage types, as Review.PreimageType reports them. They name the
// HashIdPreimage arm, which is what decides whether the signing address is
// part of the signed bytes (soroauth-go v0.1.0 preimage.go:55-65).
const (
	// PreimageSorobanAuthorization is ENVELOPE_TYPE_SOROBAN_AUTHORIZATION,
	// the legacy payload built for SOROBAN_CREDENTIALS_ADDRESS entries. It
	// does not name the signing address.
	PreimageSorobanAuthorization = "soroban_authorization"

	// PreimageSorobanAuthorizationWithAddress is
	// ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS (CAP-71-01), built for
	// SOROBAN_CREDENTIALS_ADDRESS_V2 and ..._ADDRESS_WITH_DELEGATES entries.
	// It binds the top-level address into the signed bytes.
	PreimageSorobanAuthorizationWithAddress = "soroban_authorization_with_address"
)

// Review is an account of what a signer is being asked to sign: the
// HashIdPreimage that soroauth-go hands every Signer, checked against the
// 32-byte payload that will actually be signed, and explained.
//
// It is the meeting point of the two libraries. soroauth-go proves that the
// right bytes get signed and passes a Signer both the preimage and its payload
// "so a remote or hardware signer can inspect the whole structure it is
// approving rather than blind-signing a digest" (soroauth-go v0.1.0
// signer.go:37-42). ExplainPreimage is that inspection.
//
// A Review exists only for a payload that matched its preimage: Payload is
// the SHA-256 of the preimage's XDR, recomputed here, so the actions below
// describe exactly the bytes behind that digest.
//
// Actions, Confidence and Unexplained are produced by the same walk Explain
// uses, so a review of an entry's preimage says exactly what Explain says
// about the entry's invocation tree. Notes holds what is specific to the
// payload (the network check, an expiration ledger of zero and, for the
// legacy format, the missing address); it never raises Confidence.
type Review struct {
	Payload          string     `json:"payload"`
	PreimageType     string     `json:"preimage_type"`
	AddressBound     bool       `json:"address_bound"`
	Subject          string     `json:"subject,omitempty"`
	NetworkChecked   bool       `json:"network_checked"`
	Nonce            int64      `json:"nonce"`
	ValidUntilLedger uint32     `json:"valid_until_ledger"`
	Confidence       Confidence `json:"confidence"`
	Actions          []Action   `json:"actions"`
	Unexplained      []string   `json:"unexplained,omitempty"`
	Notes            []string   `json:"notes,omitempty"`
}

// ExplainPreimage explains the signing preimage soroauth-go builds for an
// authorization entry (soroauth.Preimage), after checking that payload is its
// SHA-256 (soroauth.Payload).
//
// Its arguments are exactly what a soroauth.Signer's Sign method receives, so
// a signer can call it on what it is about to sign:
//
//	review, err := explain.ExplainPreimage(preimage, payload, explain.WithNetwork(passphrase))
//
// It refuses, rather than explains, in three cases:
//
//   - ErrPayloadMismatch: payload is not the hash of preimage. An explanation
//     of one set of bytes beside a signature over another is the blind
//     signing this exists to prevent.
//   - ErrNetworkMismatch: WithNetwork was given and the preimage is bound to
//     a different network. Asset labels are derived per network, and a
//     signature over another network's payload is not what the caller asked
//     to review.
//   - ErrNotAuthorizationPreimage: the preimage is not one of the two
//     authorization arms, so it does not authorize a Soroban invocation.
//
// Without WithNetwork, the network the payload is bound to is not checked,
// no contract is labelled, and a note says so. Like Explain, it never
// modifies its input and never reaches the network.
func ExplainPreimage(preimage xdr.HashIdPreimage, payload [32]byte, opts ...Option) (Review, error) {
	o, err := resolveOptions(opts)
	if err != nil {
		return Review{}, fmt.Errorf("explain: explain preimage: %w", err)
	}

	r := Review{Confidence: ConfidenceDecoded, Actions: []Action{}}
	var (
		networkID  xdr.Hash
		invocation xdr.SorobanAuthorizedInvocation
	)
	switch preimage.Type {
	case xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorization:
		p := preimage.SorobanAuthorization
		if p == nil {
			return Review{}, fmt.Errorf("explain: explain preimage: %w", emptyArm("soroban_authorization"))
		}
		r.PreimageType = PreimageSorobanAuthorization
		networkID, invocation = p.NetworkId, p.Invocation
		r.Nonce, r.ValidUntilLedger = int64(p.Nonce), uint32(p.SignatureExpirationLedger)
		r.Notes = append(r.Notes, "This payload uses the legacy format, which does not name the signing address, so this review cannot show which account it authorizes for.")

	case xdr.EnvelopeTypeEnvelopeTypeSorobanAuthorizationWithAddress:
		p := preimage.SorobanAuthorizationWithAddress
		if p == nil {
			return Review{}, fmt.Errorf("explain: explain preimage: %w", emptyArm("soroban_authorization_with_address"))
		}
		subject, err := formatAddress(p.Address, "preimage address")
		if err != nil {
			return Review{}, fmt.Errorf("explain: explain preimage: %w", err)
		}
		r.PreimageType = PreimageSorobanAuthorizationWithAddress
		r.AddressBound, r.Subject = true, subject
		networkID, invocation = p.NetworkId, p.Invocation
		r.Nonce, r.ValidUntilLedger = int64(p.Nonce), uint32(p.SignatureExpirationLedger)

	default:
		return Review{}, fmt.Errorf("explain: explain preimage: envelope type %d: %w", int32(preimage.Type), ErrNotAuthorizationPreimage)
	}

	if r.ValidUntilLedger == 0 {
		r.Notes = append(r.Notes, ExpirationZeroNote)
	}

	got, err := payloadOf(preimage)
	if err != nil {
		return Review{}, fmt.Errorf("explain: explain preimage: %w", err)
	}
	if got != payload {
		return Review{}, fmt.Errorf("explain: explain preimage: payload %s is not the hash of this preimage (%s): %w",
			hex.EncodeToString(payload[:]), hex.EncodeToString(got[:]), ErrPayloadMismatch)
	}
	r.Payload = hex.EncodeToString(payload[:])

	if o.network != "" {
		if want := xdr.Hash(network.ID(o.network)); networkID != want {
			return Review{}, fmt.Errorf("explain: explain preimage: payload is bound to network id %s, not to %q (%s): %w",
				hex.EncodeToString(networkID[:]), o.network, hex.EncodeToString(want[:]), ErrNetworkMismatch)
		}
		r.NetworkChecked = true
	} else {
		r.Notes = append(r.Notes, "No network passphrase was given, so the network this payload is bound to was not checked and no contract is labelled.")
	}

	w := newWalker(o.maxDepth, o.maxNodes)
	root, notes, err := w.explainInvocation(invocation, 1, o)
	if err != nil {
		return Review{}, fmt.Errorf("explain: explain preimage: %w", err)
	}
	r.Actions = []Action{root}
	r.Confidence = Floor(r.Confidence, root.Confidence)
	r.Unexplained = notes
	return r, nil
}

// payloadOf is soroauth.Payload for a preimage that may have been built in
// Go rather than decoded.
//
// The SDK's XDR encoder dereferences union arms and keys without a nil check:
// the preimage's own arm (go-stellar-sdk v0.9.0 xdr/xdr_generated.go:34799),
// and an account address with a nil ed25519 key anywhere in the invocation
// tree (xdr/account_id.go:28, the case internal/scaddr describes). A decoded
// preimage cannot hold either, and neither can one soroauth.Preimage built,
// since it encodes what it returns. A value built in Go can, and hashing it
// would panic. ExplainPreimage checks the preimage's own arm before it gets
// here; anything nil deeper in the tree is caught here and refused with
// ErrEmptyArm, because a payload that cannot be encoded cannot be the hash of
// anything a signer is handed.
func payloadOf(preimage xdr.HashIdPreimage) (payload [32]byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			payload, err = [32]byte{}, fmt.Errorf("preimage cannot be encoded: %w", ErrEmptyArm)
		}
	}()
	return soroauth.Payload(preimage)
}
